#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>

#include "kernel/swap.h"
#include "kernel/zswap.h"
#include "kernel/cgroup.h"
#include "fs/devices.h"
#include "fs/dev.h"
#include "kernel/fs.h"
#include "fs/path.h"
#include "kernel/calls.h"
#include "kernel/errno.h"
#include "kernel/task.h"
#include "kernel/mm.h"
#include "emu/memory.h"
#include "platform/platform.h"
#include "util/sync.h"
#include "misc.h"

// fs/real.h is not included here on purpose -- one declaration is a better
// trade than the whole filesystem header. host_unlinked_tmpfd creates a file in
// TMPDIR and unlinks it immediately, which is the shape the pager wants: the
// swap file must never be visible in the container, backed up, or reachable
// through the File Provider (section 3.11).
int host_unlinked_tmpfd(void);

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------
//
// One lock over the whole module. It is a LEAF: nothing else is taken under it,
// and it is NEVER held across I/O. swap_slot_write and swap_slot_read do their
// pread/pwrite outside it, which they can because a slot's owner is the frame
// that holds it and no two frames hold the same slot; swap_enable builds and
// reserves the area outside it and publishes the result under it; and the
// teardown paths detach the descriptor under it and ftruncate/close outside
// (swap_file_detach_locked and swap_file_dispose).
//
// The lock ordering that matters is the one this module does NOT participate
// in. The pager calls swap_slot_alloc under the address-space barrier and
// swap_slot_free under a mem write lock plus the per-frame lock, so this lock
// sits below all of them. It must therefore never call back into emu/memory.c
// or take a task lock while held. swap_disable is the exception and is written
// to drop it before it walks anything.
static lock_t swap_lock = LOCK_INITIALIZER;

// Serialises the whole of an enable against the whole of a disable, which
// swap_lock cannot: swap_disable has to DROP swap_lock to walk address spaces
// (it takes task and address-space locks, which sit above it), and a
// swap_enable arriving in that window used to create a file that the disable
// then closed, leaving swap_on true over no file at all -- a pager reporting
// itself on with nothing behind it.
//
// Strictly above swap_lock and above the address-space barrier. Nothing takes
// it from below: its only holders are swap_enable and swap_disable, reached
// from guest boot, the app's preferences, and a write to /proc/ish/swap, none
// of which hold a mem lock.
static lock_t swap_config_lock = LOCK_INITIALIZER;

// Read on the eviction path without the lock, so atomic. Eviction only; the
// fault path deliberately does not consult it (see the header).
static _Atomic bool swap_on;

static int swap_fd = -1;
// RAM-ONLY MODE. The area has slots but no file: every eviction must be taken
// by the compressed tier or refused, and nothing is ever written to storage.
//
// This is zram rather than zswap, and it exists because the two answer different
// worries. zswap needs a swap area, and creating one costs flash IMMEDIATELY --
// the file is F_PREALLOCATE'd and ftruncate'd to its full size before a single
// page is written. A user whose concern is wear or free space should not have to
// hand over a gigabyte of storage to enable the feature whose entire point is
// not writing to storage.
static bool swap_ram_only;

static uint64_t swap_slot_size;        // one host frame
static uint32_t swap_slot_count;       // slots in the area, INCLUDING slot 0
static uint32_t swap_slots_used;       // allocated, i.e. out on disk
static uint64_t *swap_free_bitmap;     // 1 = free
// "An area exists to allocate slots from", which is NOT the same as "a file is
// open" once RAM-only mode exists. The bitmap is allocated with the area and
// freed with it, in both modes, so it is the honest test. Every site that used
// to ask `swap_fd >= 0` to mean this now asks here; the sites that genuinely
// need a descriptor to do I/O still check the fd, and in RAM-only mode they are
// unreachable because the tier takes every slot.
static bool swap_area_live_locked(void) {
    return swap_free_bitmap != NULL;
}
static uint32_t swap_alloc_rover;      // where the last search stopped

static _Atomic uint64_t swap_stat_alloc_fail;
// Evictions refused because there was no swap area at all, as opposed to an
// area that is full. Distinct counters because they mean different things: one
// says the user did not ask for swap, the other says they asked for too little.
static _Atomic uint64_t swap_stat_no_area;
static _Atomic uint64_t swap_stat_io_errors;
static _Atomic uint64_t swap_stat_bytes_written;
// Bytes released by direct reclaim, i.e. by a guest allocation that would
// otherwise have been refused. Reported separately from total eviction because
// it is the number that says whether the feature is doing its job.
static _Atomic uint64_t swap_stat_direct_bytes;
// Guest pages moved, for /proc/vmstat. Monotonic since boot and deliberately
// NOT reset by swap_enable: /proc/vmstat counters never go backwards, and a
// guest that watched pswpout fall would be seeing something Linux cannot do.
static _Atomic uint64_t swap_stat_pswpin, swap_stat_pswpout;

// ---- the 24-hour write window ----------------------------------------------
//
// Paging writes to the user's flash. Apple's disk-writes exception threshold is
// folklore -- 1 GB a day is the figure that gets quoted -- so rather than trust
// it, the pager measures what it writes and stops evicting when the window is
// spent. Faults keep working: refusing to read a frame back would be a SIGBUS
// on good guest memory, and reads cost no writes anyway.
//
// 4 GiB, which is deliberately well above the quoted threshold rather than at
// it: this is a backstop against a pathological workload writing tens of
// gigabytes a day, not a policy that a normal one should ever meet. The
// thrash guard is what should stop a workload long before this does.
#define SWAP_WRITE_WINDOW_SECONDS (24 * 60 * 60)
static uint64_t swap_write_budget = 4ull * 1024 * 1024 * 1024;
static uint64_t swap_written_window;
static time_t swap_window_start;
static _Atomic uint64_t swap_stat_budget_refusals;

// ---- the suspension gate ----------------------------------------------------
//
// Its own mutex and condvar rather than swap_lock, and raw pthread rather than
// the tree's lock_t, because of where it is used: an expiring background-task
// assertion on an arbitrary queue with no `current` task. It must not be able
// to block behind a guest thread that is itself waiting to be suspended.
static pthread_mutex_t swap_quiesce_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t swap_quiesce_cond = PTHREAD_COND_INITIALIZER;
static bool swap_quiesced;          // no new eviction I/O may start
static int swap_writes_in_flight;

// Fault injection for the swap READ path, so the error handling can be tested
// at all. A slot read fails when the file is truncated, the volume errors, or
// the data is corrupt -- none of which a test can arrange from inside a guest,
// and an error path that has never run is one that is broken when it finally
// does. Set only on a launch that already offered guest control, so it is
// unreachable from an installed app.
static _Atomic bool swap_fail_reads;

// Set at startup when ISH_GUEST_SWAP_MB was present, which is the CLI and a
// developer's launch of the app (devicectl, or an Xcode scheme). See swap_guest_control_allowed().
static _Atomic bool swap_guest_control;

// The app's Settings, remembered even when they arrive before swap_startup().
static _Atomic bool swap_pref_seen;
static _Atomic bool swap_pref_enabled;
static _Atomic unsigned swap_pref_size_mb;

bool swap_enabled(void) {
    return atomic_load_explicit(&swap_on, memory_order_relaxed);
}

bool swap_guest_control_allowed(void) {
    return atomic_load_explicit(&swap_guest_control, memory_order_relaxed);
}

// ---------------------------------------------------------------------------
// The free bitmap
// ---------------------------------------------------------------------------

#define SWAP_BITS_PER_WORD 64

static bool swap_bit_test(uint32_t i) {
    return (swap_free_bitmap[i / SWAP_BITS_PER_WORD] >>
            (i % SWAP_BITS_PER_WORD)) & 1;
}
static void swap_bit_set(uint32_t i) {
    swap_free_bitmap[i / SWAP_BITS_PER_WORD] |=
        (uint64_t) 1 << (i % SWAP_BITS_PER_WORD);
}
static void swap_bit_clear(uint32_t i) {
    swap_free_bitmap[i / SWAP_BITS_PER_WORD] &=
        ~((uint64_t) 1 << (i % SWAP_BITS_PER_WORD));
}

// ---------------------------------------------------------------------------
// The file
// ---------------------------------------------------------------------------

// Reserve `bytes` of real blocks, so that a later pwrite cannot fail with
// ENOSPC halfway through an eviction that has already marked its entries
// absent. F_PREALLOCATE is the Darwin spelling; ftruncate alone would give a
// sparse file that reports the right size and has no blocks behind it.
//
// F_ALLOCATEALL rather than F_ALLOCATECONTIG: contiguity is a nice-to-have that
// fails outright on a fragmented volume, and section 3.11's concern is extent
// COUNT after churn, which the slot allocator's reuse policy governs far more
// than the initial layout does.
static int swap_reserve(int fd, uint64_t bytes) {
#ifdef F_PREALLOCATE
    fstore_t store = {
        .fst_flags = F_ALLOCATEALL,
        .fst_posmode = F_PEOFPOSMODE,
        .fst_offset = 0,
        .fst_length = (off_t) bytes,
    };
    if (fcntl(fd, F_PREALLOCATE, &store) != 0) {
        // Not fatal on its own: the ftruncate below still sets the size, and a
        // filesystem that cannot preallocate (or a Linux host, where this fcntl
        // does not exist) is not a reason to refuse swap. What it costs is the
        // guarantee that a later write has somewhere to go, so ENOSPC becomes
        // an I/O error at eviction instead of a refusal at enable.
        //
        // Recorded rather than silently accepted, because the failure it stops
        // being able to prevent is the one that matters.
        return errno == ENOSPC ? _ENOSPC : 0;
    }
#endif
    (void) fd;
    (void) bytes;
    return 0;
}

// Detach the area from the module under swap_lock and hand the descriptor and
// bitmap back to the caller, which disposes of them with the lock DROPPED.
//
// The split exists because ftruncate and close are I/O, and this module's whole
// lock story is that swap_lock is a leaf that is never held across I/O -- a
// claim that was not actually true while the close path did both under it.
static int swap_file_detach_locked(uint64_t **bitmap_out) {
    int fd = swap_fd;           // -1 in RAM-only mode; the caller must not close it
    *bitmap_out = swap_free_bitmap;
    swap_fd = -1;
    swap_free_bitmap = NULL;
    swap_ram_only = false;
    swap_slot_count = 0;
    zswap_set_slot_geometry(0, 0);      // drops the pool with the area
    swap_slots_used = 0;
    swap_alloc_rover = 0;
    swap_slot_size = 0;
    return fd;
}

static void swap_file_dispose(int fd, uint64_t *bitmap) {
    if (fd >= 0) {
        // Truncate before closing. The container's file is already unlinked,
        // so this is what hands its blocks back rather than waiting for the
        // process to exit. A file on external storage (swap_enable_fd) is not
        // unlinked and stays where the user put it, so truncating is also what
        // empties it of guest memory -- keys and passwords included.
        if (ftruncate(fd, 0) != 0) {
            // Nothing useful to do; the unlink still frees it at exit.
        }
        close(fd);
    }
    free(bitmap);
}

// ---------------------------------------------------------------------------
// Enable and disable
// ---------------------------------------------------------------------------

static void swap_disable_locked(void);
static void swap_kswapd_start_locked(void);
static void swap_kswapd_stop_locked(void);

static int swap_enable_locked(uint64_t bytes, bool ram_only, int host_fd) {
    uint64_t frame = mem_frame_size();
    if (frame == 0)
        return _EINVAL;
    // Rounded DOWN, and slot 0 is reserved, so the user gets whole frames of
    // usable area and never more than they asked for.
    uint64_t usable_slots = bytes / frame;
    if (usable_slots == 0)
        return _EINVAL;
    // +1 for the reserved slot 0. UINT32_MAX slots is 64 TiB; the clamp is
    // here so the arithmetic below cannot wrap rather than because anyone will
    // reach it.
    if (usable_slots >= UINT32_MAX - 1)
        return _EINVAL;
    uint32_t slots = (uint32_t) usable_slots + 1;

    lock(&swap_lock, 0);
    if (swap_area_live_locked()) {
        bool same_size = swap_slot_count == slots && swap_slot_size == frame;
        bool draining = !atomic_load_explicit(&swap_on, memory_order_relaxed);
        unlock(&swap_lock);
        if (same_size && !draining) {
            return 0;               // idempotent
        } else if (draining) {
            // A previous swap_disable could not get everything back, so the
            // file is still answering faults. Re-enabling over it would hand
            // out slots that those frames still name.
            return _EBUSY;
        }
        // A different size is a disable then an enable, and the disable has to
        // happen with swap_lock dropped because it walks address spaces. The
        // config lock is still held throughout, so nothing else can enable in
        // the gap.
        swap_disable_locked();
        lock(&swap_lock, 0);
        if (swap_area_live_locked()) {
            unlock(&swap_lock);
            return _EBUSY;          // still draining after the disable
        }
    }

    unlock(&swap_lock);

    // Built with swap_lock DROPPED: creating and reserving the area is
    // mkstemp + F_PREALLOCATE + ftruncate over as much as 16 GiB, and holding
    // a leaf lock that every fault path takes across that would stall the whole
    // guest. Nothing else can be enabling concurrently -- swap_config_lock is
    // held for the whole of this function -- and the state is published under
    // swap_lock at the end.
    uint64_t total = (uint64_t) slots * frame;
    uint32_t words = (slots + SWAP_BITS_PER_WORD - 1) / SWAP_BITS_PER_WORD;
    uint64_t *bitmap = calloc(words, sizeof(*bitmap));
    if (bitmap == NULL)
        return _ENOMEM;

    // RAM-only: no file at all. Not a zero-length one, not a sparse one -- the
    // point is that nothing is reserved and nothing can be written. Slots are
    // pure addressing here; the compressed pool is the only storage.
    //
    // External: host_fd >= 0 is a file the app opened on storage the user chose
    // (a USB drive, through a security-scoped URL), used instead of an unlinked
    // temp file in the container. Ownership passes to this module only on
    // SUCCESS -- from then on it is closed with the area (swap_file_dispose).
    // On failure it is still the caller's to close. The container's temp file
    // is this module's either way, so a failure closes that one here.
    int fd = -1;
    if (!ram_only) {
        if (host_fd >= 0)
            fd = host_fd;
        else
            fd = host_unlinked_tmpfd();
    }
    if (!ram_only && fd < 0) {
        free(bitmap);
        return fd;
    }
    int err = 0;
    // A file on external storage is not unlinked, so it can still hold a
    // previous run's pages -- a run that was killed never reached
    // swap_file_dispose's truncate. Empty it before the area is laid out, so
    // this run neither reads nor leaves behind anything it did not write.
    if (!ram_only && host_fd >= 0 && ftruncate(fd, 0) != 0)
        err = _EIO;
    if (!ram_only && err == 0) {
        err = swap_reserve(fd, total);
        if (err == 0 && ftruncate(fd, (off_t) total) != 0)
            err = errno == ENOSPC ? _ENOSPC : _EIO;
    }
    if (err != 0) {
        if (fd >= 0 && host_fd < 0)
            close(fd);              // ours; an external fd stays the caller's
        free(bitmap);
        return err;                 // never a smaller area than was asked for
    }

    lock(&swap_lock, 0);
    swap_fd = fd;
    swap_ram_only = ram_only;
    swap_slot_size = frame;
    swap_slot_count = slots;
    // Tell the compressed tier the shape of the area it is fronting. It drops
    // anything it held: those handles describe slots of the old geometry.
    zswap_set_slot_geometry(slots, frame);
    swap_slots_used = 0;
    swap_free_bitmap = bitmap;
    // Every slot free except 0, which is SWAP_SLOT_NONE and must never be
    // handed out.
    for (uint32_t i = 1; i < slots; i++)
        swap_bit_set(i);
    swap_alloc_rover = 1;
    atomic_store_explicit(&swap_stat_bytes_written, 0, memory_order_relaxed);
    atomic_store_explicit(&swap_on, true, memory_order_release);
    unlock(&swap_lock);
    swap_kswapd_start_locked();
    printk("swap: enabled, %llu MB in %u slots of %llu bytes\n",
           (unsigned long long) (total / (1024 * 1024)),
           slots - 1, (unsigned long long) frame);
    return 0;
}

static void swap_disable_locked(void) {
    // Drop any standing "release does not work" verdict. It has its own 60 s
    // deadline, but a user who turns swap off and straight back on -- which is
    // exactly what someone does after READING that verdict -- must not get a
    // pager that is still paused on the strength of the previous area's
    // measurements.
    swap_release_ineffective_reset();
    // Stop new eviction FIRST and outside everything else, so the walk below
    // is chasing a set that can only shrink.
    atomic_store_explicit(&swap_on, false, memory_order_release);
    // And stop kswapd before the page-in walk, or it would be evicting behind
    // the walk that is trying to bring everything back.
    swap_kswapd_stop_locked();

    lock(&swap_lock, 0);
    bool anything_to_do = swap_area_live_locked();
    unlock(&swap_lock);
    if (!anything_to_do)
        return;

    // Bring every evicted page back, one address space at a time.
    //
    // EVERY TASK, not just thread-group leaders. Summing leaders is the right
    // shape for counting address spaces once (fs/proc/root.c's
    // collect_mem_page_stats does exactly that), but this is not counting: an
    // address space has to be REACHED, and a thread group whose leader called
    // pthread_exit() has a live mm with no live leader. Missing one means
    // swapoff never brings its pages back, so swap_slots_used never reaches
    // zero, so the file is kept for ever and swap_enable refuses with EBUSY
    // from then on. Leaders-only is therefore wrong in the one direction that
    // matters, and duplicates are merely wasted work.
    //
    // Duplicates ARE the common case -- every thread of a group names the same
    // mm -- so they are filtered by mm pointer rather than paid for: the walk
    // takes the address-space barrier, which stops every thread of that
    // process, and doing it once per thread would be quadratic in an
    // 8-thread guest.
    //
    // The trylock-and-skip is the pattern collect_mem_page_stats documents at
    // length: do_exit spins in exit_wait_backoff() while holding general_lock,
    // and the snapshot reference we hold keeps that loop alive, so a blocking
    // lock here deadlocks. A task we cannot lock is mid-exit and its address
    // space is about to be torn down, which frees its slots anyway.
    struct task_snapshot snapshot = {0};
    if (task_snapshot_collect(&snapshot, false) == 0) {
        struct mm **seen = calloc(snapshot.count, sizeof(*seen));
        unsigned seen_count = 0;
        for (unsigned i = 0; i < snapshot.count; i++) {
            struct task *task = snapshot.tasks[i];
            if (trylock(&task->general_lock) != 0)
                continue;
            struct mm *mm = task->mm;
            if (mm != NULL)
                mm_retain(mm);
            unlock(&task->general_lock);
            if (mm == NULL)
                continue;
            bool already = false;
            if (seen != NULL) {
                for (unsigned j = 0; j < seen_count && !already; j++)
                    already = seen[j] == mm;
                if (!already)
                    seen[seen_count++] = mm;
            }
            // A failed calloc only costs repeated work, never correctness, so
            // it does not fail the swapoff.
            if (!already)
                swap_fault_mem_all(&mm->mem);
            mm_release(mm);
        }
        free(seen);
        task_snapshot_release(&snapshot);
    }

    lock(&swap_lock, 0);
    if (swap_slots_used != 0) {
        // Something is still out: an address space whose task was already
        // exiting when the snapshot was taken, or one that could not be locked.
        // KEEP THE FILE. Those frames are mprotect(PROT_NONE) with their bytes
        // only in this file, and closing it turns their next touch into a
        // permanent SIGSEGV on memory the guest mapped correctly.
        unlock(&swap_lock);
        printk("swap: disabled, but %u slots are still out; keeping the file "
               "open so those faults can still be answered\n", swap_slots_used);
        return;
    }
    uint64_t *bitmap = NULL;
    int fd = swap_file_detach_locked(&bitmap);
    unlock(&swap_lock);
    swap_file_dispose(fd, bitmap);
    printk("swap: disabled\n");
}

// The last enable attempt, so a refusal can say WHY. Without this the only
// guest-visible evidence that a user asked for swap and did not get it is
// `enabled no`, which is indistinguishable from never having asked -- and the
// most likely reason is the one the Settings picker cannot prevent: it offers
// sizes up to 16 GB on a device that may not have 16 GB free, and swap_reserve
// deliberately refuses rather than quietly handing back a smaller area.
// Relaxed atomics: written once per enable attempt under swap_config_lock,
// read by the status text with no lock, and a torn read here would only
// mis-describe an already-failed enable.
static _Atomic int swap_last_enable_err;
static _Atomic uint64_t swap_last_enable_bytes;

int swap_enable(uint64_t bytes) {
    lock(&swap_config_lock, 0);
    int err = swap_enable_locked(bytes, false, -1);
    atomic_store_explicit(&swap_last_enable_err, err, memory_order_relaxed);
    atomic_store_explicit(&swap_last_enable_bytes, bytes, memory_order_relaxed);
    unlock(&swap_config_lock);
    return err;
}

// Same, but with no backing file: every eviction must be taken by the
// compressed tier or refused. `bytes` is the ADDRESSABLE size -- how much guest
// memory may be evicted -- not the memory this will use, which is the
// compressed pool's own cap. See swap_ram_only.
int swap_enable_ram_only(uint64_t bytes) {

    lock(&swap_config_lock, 0);
    int err = swap_enable_locked(bytes, true, -1);
    atomic_store_explicit(&swap_last_enable_err, err, memory_order_relaxed);
    atomic_store_explicit(&swap_last_enable_bytes, bytes, memory_order_relaxed);
    unlock(&swap_config_lock);
    return err;
}

// swap_enable with the area in a file the caller opened (swap.h has the
// ownership rule: this module's on success, the caller's on failure).
int swap_enable_fd(int host_fd, uint64_t bytes) {
    if (host_fd < 0)
        return _EINVAL;
    lock(&swap_config_lock, 0);
    int err = swap_enable_locked(bytes, false, host_fd);
    atomic_store_explicit(&swap_last_enable_err, err, memory_order_relaxed);
    atomic_store_explicit(&swap_last_enable_bytes, bytes, memory_order_relaxed);
    unlock(&swap_config_lock);
    return err;
}

void swap_disable(void) {
    lock(&swap_config_lock, 0);
    swap_disable_locked();
    unlock(&swap_config_lock);
}

// ---------------------------------------------------------------------------
// Slots
// ---------------------------------------------------------------------------

int swap_slot_alloc(uint32_t *slot_out, bool pool_only) {
    lock(&swap_lock, 0);
    // The switch is tested HERE as well as at the top of a sweep. A sweep can
    // span a swapoff -- it walks a whole address space under the barrier, and
    // the swapoff is walking the others -- and a slot handed out after the
    // swapoff has already visited this address space would never be brought
    // back by it. swap_slots_used would then never reach zero, the file would
    // be kept for ever, and swap_enable would refuse with EBUSY from then on.
    // The 24-hour window, rolled here because this is the one place every
    // eviction passes through. Refusing the slot stops the eviction before any
    // I/O starts, which is what a budget should do -- checking after the write
    // would only measure the damage.
    time_t now = time(NULL);
    if (swap_window_start == 0 || now - swap_window_start >= SWAP_WRITE_WINDOW_SECONDS) {
        swap_window_start = now;
        swap_written_window = 0;
    }
    bool over_budget = !pool_only && swap_write_budget != 0 && swap_written_window >= swap_write_budget;
    if (over_budget) {
        unlock(&swap_lock);
        atomic_fetch_add_explicit(&swap_stat_budget_refusals, 1, memory_order_relaxed);
        return _ENOSPC;
    }
    if (!atomic_load_explicit(&swap_on, memory_order_acquire) ||
            !swap_area_live_locked()) {
        unlock(&swap_lock);
        // Counted, because "there was no area to evict into" and "the area the
        // user chose is full" are different things the /proc report should not
        // conflate -- and the first used to be invisible in every counter.
        atomic_fetch_add_explicit(&swap_stat_no_area, 1, memory_order_relaxed);
        return _ENOSPC;
    }
    // A rover rather than a scan from 0: reusing the slot that came free most
    // recently keeps the working set of the file small, which is what section
    // 3.11 cares about (extent count after churn), and makes the common
    // allocate-free-allocate cycle O(1).
    uint32_t start = swap_alloc_rover;
    if (start == 0 || start >= swap_slot_count)
        start = 1;
    uint32_t i = start;
    do {
        if (swap_bit_test(i)) {
            swap_bit_clear(i);
            swap_slots_used++;
            swap_alloc_rover = i + 1 >= swap_slot_count ? 1 : i + 1;
            unlock(&swap_lock);
            *slot_out = i;
            return 0;
        }
        i = i + 1 >= swap_slot_count ? 1 : i + 1;
    } while (i != start);
    unlock(&swap_lock);
    // The area the user asked for is full. Not an error: the caller simply
    // does not evict this frame.
    atomic_fetch_add_explicit(&swap_stat_alloc_fail, 1, memory_order_relaxed);
    return _ENOSPC;
}

void swap_slot_free(uint32_t slot) {
    if (slot == SWAP_SLOT_NONE)
        return;
    // Unconditional, and outside swap_lock: the tier is a no-op for a slot it
    // never held, and holding two locks across it would be an ordering rule
    // nobody needs. Missing this would leak the compressed object permanently,
    // because the slot number is the only thing that knows its handle.
    zswap_forget(slot);
    lock(&swap_lock, 0);
    if (swap_free_bitmap == NULL || slot >= swap_slot_count) {
        unlock(&swap_lock);
        return;
    }
    if (!swap_bit_test(slot)) {
        swap_bit_set(slot);
        if (swap_slots_used > 0)
            swap_slots_used--;
        // Hand it back to the rover, so the next eviction reuses these blocks
        // rather than extending the file's live footprint.
        swap_alloc_rover = slot;
    }
    bool drained = swap_slots_used == 0 &&
        !atomic_load_explicit(&swap_on, memory_order_relaxed) && swap_area_live_locked();
    int fd = -1;
    uint64_t *bitmap = NULL;
    if (drained) {
        // The last frame a stopped pager still had out has come home. Now the
        // file can go, which is what makes swap_disable's "keeping the file
        // open" state temporary rather than permanent.
        fd = swap_file_detach_locked(&bitmap);
    }
    unlock(&swap_lock);
    if (drained) {
        // Outside the lock: this is a caller on the fault path, and it must not
        // hold a leaf lock through an ftruncate.
        swap_file_dispose(fd, bitmap);
        printk("swap: the last outstanding slot came back; file released\n");
    }
}

// The descriptor is read under the lock and used outside it. That is safe
// because the file is only ever closed when no slot is out (swap_slot_free's
// drain, or swap_disable finding used == 0), and holding a slot is precisely
// what a caller of these two functions is doing.
static int swap_fd_for_slot(uint32_t slot, off_t *at_out, size_t len) {
    lock(&swap_lock, 0);
    int fd = swap_fd;
    bool ok = fd >= 0 && slot != SWAP_SLOT_NONE && slot < swap_slot_count &&
              len == swap_slot_size;
    off_t at = ok ? (off_t) slot * (off_t) swap_slot_size : 0;
    unlock(&swap_lock);
    if (!ok)
        return -1;
    *at_out = at;
    return fd;
}

bool swap_area_ram_only(void) {
    lock(&swap_lock, 0);
    bool ram_only = swap_ram_only;
    unlock(&swap_lock);
    return ram_only;
}

int swap_slot_write(uint32_t slot, const void *buf, size_t len, bool pool_only) {
    // The compressed tier gets first refusal. A frame it keeps costs no flash
    // write at all -- not against the 24-hour budget, not against the device's
    // wear -- and comes back roughly two orders of magnitude faster than one
    // read from the file. It declines for an incompressible frame or a full
    // pool, and then this proceeds exactly as it always did.
    //
    // Before the quiesce gate deliberately: that gate exists so the app is
    // never mid-WRITE when iOS freezes it, and this path does no I/O.
    enum zswap_result kept = zswap_store(slot, buf, len);
    if (kept == ZSWAP_STORED) {
        atomic_fetch_add_explicit(&swap_stat_pswpout, len / PAGE_SIZE,
                                  memory_order_relaxed);
        return 0;
    }
    // RAM-only: there is nowhere else for this frame to go. Refusing is the
    // correct and safe answer -- the caller frees the slot and leaves the frame
    // resident (emu/memory.c), so an incompressible frame or a full pool simply
    // stops being evictable rather than being lost or silently written
    // somewhere. This is the branch that makes a file-less area sound.
    if (pool_only || swap_area_ram_only())
        return kept == ZSWAP_POOR ? _E2BIG : _ENOSPC;
    off_t at;
    int fd = swap_fd_for_slot(slot, &at, len);
    if (fd < 0)
        return _EIO;
    // Claim a place in the suspension gate before any I/O starts. Refusing here
    // makes the caller give the slot straight back and leave the frame alone,
    // which is the right answer: an eviction is never urgent enough to be worth
    // being mid-write when the app is frozen.
    pthread_mutex_lock(&swap_quiesce_lock);
    if (swap_quiesced) {
        pthread_mutex_unlock(&swap_quiesce_lock);
        return _EAGAIN;
    }
    swap_writes_in_flight++;
    pthread_mutex_unlock(&swap_quiesce_lock);

    size_t done = 0;
    while (done < len) {
        ssize_t n = pwrite(fd, (const char *) buf + done, len - done,
                           at + (off_t) done);
        if (n <= 0) {
            atomic_fetch_add_explicit(&swap_stat_io_errors, 1, memory_order_relaxed);
            break;
        }
        done += (size_t) n;
    }
    int err = done == len ? 0 : _EIO;

    pthread_mutex_lock(&swap_quiesce_lock);
    if (--swap_writes_in_flight == 0)
        pthread_cond_broadcast(&swap_quiesce_cond);
    pthread_mutex_unlock(&swap_quiesce_lock);
    if (err != 0)
        return err;

    lock(&swap_lock, 0);
    swap_written_window += len;
    unlock(&swap_lock);
    atomic_fetch_add_explicit(&swap_stat_bytes_written, len, memory_order_relaxed);
    atomic_fetch_add_explicit(&swap_stat_pswpout, len / PAGE_SIZE, memory_order_relaxed);
    return 0;
}

// ---- the app off the screen ------------------------------------------------

static _Atomic bool swap_background;
static _Atomic uint64_t swap_background_from, swap_background_to;

void swap_background_begin(void) {
    if (atomic_exchange_explicit(&swap_background, true, memory_order_relaxed))
        return;
    uint64_t now = swap_footprint_live();
    // A verdict that releases do not work was reached with the screen being drawn
    // in the same footprint, and it can stand for half an hour. Ask again.
    swap_release_ineffective_reset();
    atomic_store_explicit(&swap_background_from, now, memory_order_relaxed);
    atomic_store_explicit(&swap_background_to, now, memory_order_relaxed);
}

bool swap_in_background(void) {
    return atomic_load_explicit(&swap_background, memory_order_relaxed);
}

// The figure that counts is the one the app is stopped at.
static void swap_background_measure(void) {
    if (atomic_load_explicit(&swap_background, memory_order_relaxed))
        atomic_store_explicit(&swap_background_to, swap_footprint_live(),
                memory_order_relaxed);
}

void swap_background_end(void) {
    // Not measured again if the app was stopped: it has been running since.
    pthread_mutex_lock(&swap_quiesce_lock);
    bool stopped = swap_quiesced;
    pthread_mutex_unlock(&swap_quiesce_lock);
    if (!stopped)
        swap_background_measure();
    if (!atomic_exchange_explicit(&swap_background, false, memory_order_relaxed) ||
            !zswap_enabled())
        return;
    printk("swap: in the background the app went from %llu MB to %llu MB\n",
           (unsigned long long) (atomic_load_explicit(&swap_background_from,
                   memory_order_relaxed) >> 20),
           (unsigned long long) (atomic_load_explicit(&swap_background_to,
                   memory_order_relaxed) >> 20));
}

bool swap_quiesce_begin(int timeout_ms) {
    struct timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += timeout_ms / 1000;
    deadline.tv_nsec += (long) (timeout_ms % 1000) * 1000000L;
    if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec++;
        deadline.tv_nsec -= 1000000000L;
    }
    pthread_mutex_lock(&swap_quiesce_lock);
    swap_quiesced = true;
    while (swap_writes_in_flight > 0) {
        if (pthread_cond_timedwait(&swap_quiesce_cond, &swap_quiesce_lock,
                                   &deadline) != 0)
            break;
    }
    bool drained = swap_writes_in_flight == 0;
    pthread_mutex_unlock(&swap_quiesce_lock);
    swap_background_measure();
    return drained;
}

void swap_quiesce_end(void) {
    pthread_mutex_lock(&swap_quiesce_lock);
    swap_quiesced = false;
    pthread_mutex_unlock(&swap_quiesce_lock);
}

// ---- swapon(2) / swapoff(2) ----------------------------------------------
//
// These were syscall_stub, i.e. ENOSYS, and that is the lie /proc/swaps was
// just fixed to stop telling: ENOSYS says this kernel has no swap support at
// all, while /proc/meminfo reports a SwapTotal and /proc/swaps lists an area.
// A guest cannot reconcile those, and no Linux produces them together.
//
// What they may DO is narrower than Linux, and deliberately. AOK's swap area is
// the user's decision, made in the app's Settings, and creating one spends
// their flash and their 24h write budget. So the guest gets the same gate
// /proc/ish/swap already uses -- swap_guest_control_allowed(), true only for a
// CLI or Xcode launch -- and EPERM otherwise.
//
// EPERM is honest where ENOSYS was not. It says "you may not do this here",
// which is true and is exactly what Linux returns to a caller without
// CAP_SYS_ADMIN; it does not claim the feature is absent.
static bool swap_path_is_ours(guest_addr_t path_addr) {
    char path[MAX_PATH];
    if (user_read_path(path_addr, path, sizeof(path)) != 0)
        return false;
    struct statbuf stat;
    if (generic_statat(AT_PWD, path, &stat, true) < 0)
        return false;
    // By device number, not by name: a guest may reach the node through any
    // path, a bind mount or a symlink, exactly as Linux resolves it.
    return S_ISBLK(stat.mode) &&
           stat.rdev == dev_make(AOKSWAP_MAJOR, DEV_AOKSWAP_MINOR);
}

dword_t sys_swapon(guest_addr_t path_addr, dword_t UNUSED(flags)) {
    STRACE("swapon(0x%x)", path_addr);
    if (!current_capable(CAP_SYS_ADMIN_))
        return _EPERM;
    // Resolve BEFORE the permission gate below, so a bad path is EINVAL for
    // everyone rather than EPERM for some -- Linux checks the area first too,
    // and it keeps the error from leaking whether guest control is on.
    if (!swap_path_is_ours(path_addr))
        return _EINVAL;             // not a swap area we know about
    if (!swap_guest_control_allowed())
        return _EPERM;
    if (swap_enabled())
        return _EBUSY;              // already swapping on it, as Linux says
    unsigned mb = atomic_load_explicit(&swap_pref_size_mb, memory_order_relaxed);
    if (mb == 0)
        return _EINVAL;             // no size has ever been chosen for the area
    // BYTES, not MB. swap_enable's argument is a byte count -- passing the
    // megabyte figure asked for a 256-byte area and got EINVAL back, which
    // read exactly like "swapon is not implemented".
    return swap_enable((uint64_t) mb * 1024 * 1024) == 0 ? 0 : _EINVAL;
}

dword_t sys_swapoff(guest_addr_t path_addr) {
    STRACE("swapoff(0x%x)", path_addr);
    if (!current_capable(CAP_SYS_ADMIN_))
        return _EPERM;
    if (!swap_path_is_ours(path_addr))
        return _EINVAL;
    if (!swap_guest_control_allowed())
        return _EPERM;
    if (!swap_enabled())
        return _EINVAL;             // not currently a swap area, as Linux says
    swap_disable();
    return 0;
}

// ---- /dev/aokswap0 -------------------------------------------------------
//
// The block device's view of the area. Everything here answers from the SAME
// numbers /proc/meminfo and /proc/ish/swap answer from, so the node's size,
// SwapTotal and the /proc/swaps row cannot disagree -- a device whose capacity
// contradicted SwapTotal would be a state Linux cannot produce.
//
// The descriptor is DUPPED under the lock rather than borrowed. swap_slot_read
// and swap_slot_write may borrow it because holding a slot is what keeps the
// file open (see swap_fd_for_slot), and a block-device reader holds no slot --
// so without the dup, swap_disable could close the file underneath a pread and
// the fd number could be reused by anything. The dup costs one syscall on a
// path nothing hot uses.
uint64_t swap_area_bytes(void) {
    lock(&swap_lock, 0);
    uint64_t slots = swap_slot_count > 0 ? swap_slot_count - 1 : 0;
    uint64_t bytes = slots * (uint64_t) swap_slot_size;
    unlock(&swap_lock);
    return bytes;
}

// Borrow the area's fd safely, or -1. Caller closes.
static int swap_area_fd_dup(uint64_t *size_out) {
    lock(&swap_lock, 0);
    int fd = swap_fd >= 0 ? dup(swap_fd) : -1;
    uint64_t slots = swap_slot_count > 0 ? swap_slot_count - 1 : 0;
    uint64_t bytes = slots * (uint64_t) swap_slot_size;
    unlock(&swap_lock);
    if (size_out != NULL)
        *size_out = bytes;
    return fd;
}

// Reads past the end return 0 -- EOF, not an error -- which is what a Linux
// block device does, and what an UNBOUND one (an idle /dev/loopN, verified)
// does for every read. That is exactly the state /dev/aokswap0 is in when the
// user has swap turned off, so "swap off" needs no special case here.
// Linux's swap header, in page 0, synthesised rather than stored.
//
// A swap device that carries no signature is one every tool refuses: `swapon
// --show` prints "not a valid swap partition", and blkid and lsblk cannot say
// what it is. Since /proc/swaps now calls this a partition, it has to look like
// one, or the surface has traded a missing fact for a false one again.
//
// Nothing is written to the file for this. AOK's slot 0 is already reserved and
// never allocated ("Slot 0 is not usable area and is not counted"), which is
// exactly the space Linux puts its header in, so the two layouts already agree
// and the header can simply be generated on read.
//
// Layout (include/linux/swap.h, union swap_header): 1024 bytes of bootbits,
// then version=1, last_page, nr_badpages, and the magic "SWAPSPACE2" in the
// last 10 bytes of the page. Page size here is the guest's 4096, which is what
// mkswap would have used.
#define SWAP_HEADER_PAGE 4096
static void swap_header_page(unsigned char *page, uint64_t area_bytes) {
    memset(page, 0, SWAP_HEADER_PAGE);
    uint32_t version = 1;
    // last_page is an INDEX, and counts the header page itself, so it is one
    // less than the number of pages the device holds.
    uint64_t pages = area_bytes / SWAP_HEADER_PAGE;
    uint32_t last_page = pages > 0 ? (uint32_t) (pages - 1) : 0;
    uint32_t nr_badpages = 0;
    memcpy(page + 1024, &version, sizeof(version));
    memcpy(page + 1024 + 4, &last_page, sizeof(last_page));
    memcpy(page + 1024 + 8, &nr_badpages, sizeof(nr_badpages));
    memcpy(page + SWAP_HEADER_PAGE - 10, "SWAPSPACE2", 10);
}

ssize_t swap_area_pread(void *buf, size_t len, off_t off) {
    uint64_t size = 0;
    int fd = swap_area_fd_dup(&size);
    if (fd < 0)
        return 0;               // no area: a zero-capacity device, so EOF
    ssize_t ret = 0;
    if (off < 0 || (uint64_t) off >= size) {
        ret = 0;
    } else {
        if ((uint64_t) off + len > size)
            len = (size_t) (size - (uint64_t) off);
        if (off < SWAP_HEADER_PAGE) {
            // Serve from the synthesised header, and stop at its end so the
            // caller comes back for the rest -- a short read is ordinary for a
            // block device and simpler than stitching two sources together.
            unsigned char page[SWAP_HEADER_PAGE];
            swap_header_page(page, size);
            size_t n = len;
            if (off + (off_t) n > SWAP_HEADER_PAGE)
                n = (size_t) (SWAP_HEADER_PAGE - off);
            memcpy(buf, page + off, n);
            ret = (ssize_t) n;
        } else {
            ret = pread(fd, buf, len, off);
            if (ret < 0)
                ret = _EIO;
        }
    }
    close(fd);
    return ret;
}

// Writable, and deliberately so. A read-only node would be the tidier answer
// and it is not an available one: Linux opens a swap device FMODE_WRITE, so a
// swap area on a read-only block device is a state it cannot be in. Root being
// able to scribble over its own paged-out memory through /dev/aokswap0 is the
// same footgun Linux hands root with /dev/sda, and inventing a protection Linux
// does not have would be the lie this whole surface exists to remove.
ssize_t swap_area_pwrite(const void *buf, size_t len, off_t off) {
    uint64_t size = 0;
    int fd = swap_area_fd_dup(&size);
    if (fd < 0)
        return _ENOSPC;         // zero-capacity device: nothing can be written
    ssize_t ret;
    if (off < 0 || (uint64_t) off >= size) {
        ret = _ENOSPC;
    } else {
        if ((uint64_t) off + len > size)
            len = (size_t) (size - (uint64_t) off);
        ret = pwrite(fd, buf, len, off);
        if (ret < 0)
            ret = _EIO;
    }
    close(fd);
    return ret;
}

int swap_slot_read(uint32_t slot, void *buf, size_t len) {
    if (atomic_load_explicit(&swap_fail_reads, memory_order_relaxed)) {
        atomic_fetch_add_explicit(&swap_stat_io_errors, 1, memory_order_relaxed);
        return _EIO;
    }
    // Served from RAM if the tier took it on the way out. After the
    // fault-injection knob above, so "every slot read will fail" keeps meaning
    // exactly that.
    if (zswap_load(slot, buf, len)) {
        atomic_fetch_add_explicit(&swap_stat_pswpin, len / PAGE_SIZE,
                                  memory_order_relaxed);
        return 0;
    }
    // RAM-only: the pool is the ONLY place this frame's bytes ever were. If the
    // tier does not have it, they are gone -- there is no file to fall through
    // to, and reading one would hand the guest whatever those blocks contained.
    // That is a bug in the tier or in slot accounting, not a recoverable state,
    // so say so as loudly as possible rather than returning plausible garbage.
    lock(&swap_lock, 0);
    bool ram_only = swap_ram_only;
    unlock(&swap_lock);
    if (ram_only) {
        printk("swap: BUG -- RAM-only slot %u is not in the compressed pool; "
               "its contents are gone and there is no file to read\n", slot);
        atomic_fetch_add_explicit(&swap_stat_io_errors, 1, memory_order_relaxed);
        return _EIO;
    }
    off_t at;
    int fd = swap_fd_for_slot(slot, &at, len);
    if (fd < 0)
        return _EIO;
    size_t done = 0;
    while (done < len) {
        ssize_t n = pread(fd, (char *) buf + done, len - done, at + (off_t) done);
        if (n <= 0) {
            atomic_fetch_add_explicit(&swap_stat_io_errors, 1, memory_order_relaxed);
            return _EIO;
        }
        done += (size_t) n;
    }
    atomic_fetch_add_explicit(&swap_stat_pswpin, len / PAGE_SIZE, memory_order_relaxed);
    return 0;
}

// ---------------------------------------------------------------------------
// Direct reclaim
// ---------------------------------------------------------------------------

// The slice one call will try for. Small enough that an mmap() does not stall
// for a second (100-200 MiB/s per process, so 32 MiB is 160-320 ms at worst),
// large enough to be worth the barrier it costs -- the barrier is scheduler
// bound and also costs every sibling thread of the process about 109 us of its
// own CPU, so reclaiming 64 KiB per acquisition would be nearly all overhead.
#define SWAP_RECLAIM_MIN_BYTES (4ull * 1024 * 1024)
#define SWAP_RECLAIM_MAX_BYTES (32ull * 1024 * 1024)

long swap_direct_reclaim(struct task *task, struct mem *mem, uint64_t want_bytes) {
    // Off is the default, and in it this is one relaxed atomic load on the
    // guest's mmap path and nothing else.
    if (!swap_enabled() || mem == NULL)
        return 0;
    if (want_bytes < SWAP_RECLAIM_MIN_BYTES)
        want_bytes = SWAP_RECLAIM_MIN_BYTES;
    if (want_bytes > SWAP_RECLAIM_MAX_BYTES)
        want_bytes = SWAP_RECLAIM_MAX_BYTES;
    uint64_t room = cgroup_swap_room(task);
    if (want_bytes > room)
        want_bytes = room;
    if (want_bytes == 0)
        return 0;
    long released = swap_evict_bytes(mem, want_bytes);
    if (released > 0)
        atomic_fetch_add_explicit(&swap_stat_direct_bytes, (uint64_t) released,
                memory_order_relaxed);
    return released > 0 ? released : 0;
}

// ---------------------------------------------------------------------------
// kswapd: background reclaim
// ---------------------------------------------------------------------------

// How often it looks, and how much it takes from one address space per pass.
//
// The slice is deliberately smaller than direct reclaim's: this runs while the
// guest is working, and every slice costs that process's threads a barrier.
// Steady and small beats occasional and large for something whose job is to
// keep the footprint down rather than to rescue a failing allocation.
#define SWAP_KSWAPD_INTERVAL_MS   500
// One pass takes at most `slice` from an address space, `target` from all of
// them, and visits `spaces`. It holds a task reference on every task in its
// snapshot, and do_exit blocks on those, so an unbounded pass would stall an
// exiting process for as long as it ran.
//
// The larger ones are for the pool alone. Compressing a frame takes some 10 us,
// so 8 MB stops a process for about 5 ms where the file would take 80. Memory is
// cold after three visits, so how many spaces a pass covers decides how long that
// takes: at 8 a pass, a desktop's thirty took 25 s to be called idle and ten
// minutes to give up 300 MB.
//
// Off the screen a pass covers them all, up to a number no desktop comes to. It
// was 32, and with 70 processes on an M4 iPad each had its turn every second or
// third pass, so the largest gave up 128 MB in 11 to 20 s and more. 32 of them
// take some 35 ms; what bounds a pass is `target`.
struct swap_pace {
    uint64_t slice, target;
    unsigned spaces;
};
#define SWAP_KSWAPD_MAX_SPACES 256
static const struct swap_pace swap_pace_file = { 4ull << 20, 16ull << 20, 8 };
static const struct swap_pace swap_pace_pool = { 8ull << 20, 32ull << 20, 16 };
static const struct swap_pace swap_pace_background =
    { 16ull << 20, 64ull << 20, SWAP_KSWAPD_MAX_SPACES };

static pthread_t swap_kswapd_thread;
static bool swap_kswapd_started;                  // swap_config_lock
static _Atomic bool swap_kswapd_stop;
static _Atomic bool swap_kswapd_alive;
static _Atomic uint64_t swap_stat_kswapd_passes;
// Wake-ups and actual sweeps are different numbers now that unpressured reclaim
// runs on a housekeeping cadence, and the gap between them IS the policy. Both
// are reported so it can be seen rather than inferred.
static _Atomic uint64_t swap_stat_kswapd_sweeps;
static _Atomic uint64_t swap_stat_kswapd_bytes;
static _Atomic uint64_t swap_stat_thrash_backoffs;
static _Atomic uint64_t swap_stat_thrash_out;     // bytes the last pause was judged on
static _Atomic uint64_t swap_stat_ledger_backoffs;
static _Atomic bool swap_thrashing;

// True when the app is close enough to its ceiling, or the machine short enough
// of memory, that reclaim is a rescue rather than housekeeping. The idle backoff
// must never apply here: a guest that is genuinely running out cannot afford to
// wait ten seconds for the next sweep, and in that state a pass that reclaims
// nothing means there was nothing to reclaim, not that there is no hurry.
//
// The watermark is DELIBERATELY ABOVE the one that refuses allocations. The
// guard fires when the app is within host_mem_headroom_floor() of its ceiling,
// and by then the guest is already being told no; a background reclaimer that
// waited for the same point would be no earlier than direct reclaim and would
// have no reason to exist. Two floors gives a band to work in.
static bool swap_kswapd_under_pressure(void) {
    uint64_t floor = host_mem_headroom_floor();
    if (floor == 0)
        return false;
    struct mem_budget budget = get_mem_budget();
    if (!budget.known || !budget.available_known)
        return false;
    return budget.available < floor * 2 || host_mem_machine_short();
}

// Where may this pass put what it takes?
//
// THE FILE is flash: metered against a 24-hour budget, worn by every write, and
// slow to read back. It waits until memory is really short.
//
// THE POOL HAS NO WATERMARK AT ALL, and that is the point rather than an
// oversight. None of the file's costs apply to it: a frame costs ~10 us to
// compress, once, and ~39 us if it is wanted again. There is nothing to wait
// for, and waiting costs lives: iOS ends an app for its size, and it does so
// for the machine's sake as often as for the app's own limit, so an app that
// starts to shrink near its limit starts too late. With no swap file it has
// always worked so. With one it used to wait for the file's watermark, which on
// an M4 iPad is 5 GB of 6: the pool stayed empty through a whole session, and
// turning swap on made compression do less.
//
// So the pool is filled whenever it HAS ROOM. The cap is a size the user chose
// in Settings, and filling it with cold frames is what choosing it asked for.
// What keeps that honest is not a headroom test but three mechanisms:
//
//   * the aging clock, which offers only frames that have read cold across
//     several sweeps, so hot memory is never a candidate, and holds a frame
//     longer each time it is wanted again too soon (SWAP_WAIT_*);
//   * the thrash guard, which pauses reclaim outright when evicted pages come
//     straight back, whatever the headroom says;
//   * the empty-sweep backoff in the kswapd loop, so a guest with nothing cold
//     costs one sweep every ten seconds rather than two a second.
enum swap_dest { SWAP_NOWHERE, SWAP_TO_POOL, SWAP_TO_ANY };

static enum swap_dest swap_kswapd_dest(bool pressured, bool background) {
    if (host_mem_headroom_floor() == 0)
        return SWAP_NOWHERE;           // guard disabled; no watermark to have
    struct mem_budget budget = get_mem_budget();
    if (!budget.known || !budget.available_known)
        return SWAP_NOWHERE;           // a reading nobody could take is not pressure

    // A full pool ends it, but for the file. Every further eviction would compress the frame, be
    // declined for want of room, and leave it resident -- the CPU is spent and
    // nothing moves. Cheap to check, and essential with no watermark keeping
    // kswapd asleep.
    //
    // Full is a refused store with nothing freed since, not pool_bytes at the
    // cap. That stays there while any slab has a frame in it, room or no room,
    // and it held kswapd off for the rest of the launch.
    //
    // Read outside swap_lock: zswap has its own lock, and the pool figures are
    // a hint either way -- a pass that races a free simply tries again in
    // 500 ms.
    struct zswap_stats z;
    zswap_get_stats(&z);
    bool pool = z.enabled && !z.full;
    // Off the screen the pool comes first even when memory is short: iOS may
    // stop the app at any moment, and a write to the file is slow.
    if (pressured && !(background && pool) && (pool || !swap_area_ram_only()))
        return SWAP_TO_ANY;
    return pool ? SWAP_TO_POOL : SWAP_NOWHERE;
}

// The thrash guard. If the pages this pass evicted come straight back, evicting
// more of them is worse than useless: it spends the write budget and the user's
// flash to move memory that is in use.
//
// Compared as a RATIO of what came straight back to what went out over the same
// window, not as an absolute rate, because the interesting quantity is "did we
// choose cold pages" and that is scale-free. The aging clock and each frame's
// own wait (emu/memory/swap.inc) are the per-frame answer to the same question;
// this is the whole-system backstop for when they are being fooled -- which the
// clock can be, since its signal is only stamped on a TLB fill -- and for
// reclaim in a hurry, which does not ask a frame's wait.
//
// Straight back is within ten seconds of going out. It used to be whatever came
// in during the window, and most of that had been away for minutes: an iPad
// paused reclaim 167 times in nine hours, over such as "14176 KB came straight
// back of 3200 KB put away".
//
// Passes to stay paused before trying again. The pause has to EXPIRE rather
// than wait to be cleared by evidence, because while it holds there is no
// evidence to be had: nothing is evicted, so out_delta is 0, so the ratio below
// is unjudgeable. Clearing on "no thrashing seen" would therefore never happen
// and the guard would latch for the life of the process -- measured, it did:
// one thrash episode on a hot 200 MiB working set left thrashing=yes for every
// subsequent pass, with background reclaim off for good.
//
// 20 passes at 500 ms is ten seconds, long enough that a genuinely hot working
// set is not re-probed constantly and short enough that a workload which has
// moved on gets reclaimed again promptly.
#define SWAP_THRASH_COOLDOWN_PASSES 20
// Off the screen two seconds: there may be few more, nothing goes to flash, and what
// was in use a moment ago is what comes back first. On an M4 iPad a pass that put
// 2.7 MB away as the app left had 120 MB of idle memory wait ten seconds.
#define SWAP_THRASH_COOLDOWN_BACKGROUND 4
static unsigned swap_thrash_cooldown;   // kswapd thread only

// How much has to have gone out before the ratio says anything, and how many
// passes it may take to come together (ten seconds). It used to be judged for
// each pass by itself, however little that had moved: on an M4 iPad 144 KB back
// of 240 KB out stopped reclaim for ten seconds, and just after the app had
// left the screen, when it has seconds to shrink in. Less than this in ten
// seconds costs too little to be worth stopping.
#define SWAP_THRASH_MIN_PAGES    (1024 * 1024 / PAGE_SIZE)
#define SWAP_THRASH_WINDOW_PASSES 20
static uint64_t swap_thrash_in, swap_thrash_out;    // kswapd thread only
static unsigned swap_thrash_passes;                 // kswapd thread only

static void swap_thrash_window_reset(void) {
    swap_thrash_in = swap_thrash_out = 0;
    swap_thrash_passes = 0;
}

// The empty-sweep backoff, which is what makes "no watermark" affordable.
//
// RAM-only reclaim no longer waits for pressure, so kswapd can find itself
// sweeping a guest that simply has nothing cold. A sweep is not free even when
// it evicts nothing: it takes a task snapshot and an address-space barrier per
// mm, and those cost the guest's own threads. Twice a second, forever, for no
// result, would be a real tax.
//
// So a pass that reclaims nothing doubles a skip count, up to ten seconds, and
// any pass that reclaims something clears it. A guest with cold memory is swept
// at the full rate; a guest without is sampled occasionally to find out whether
// that has changed. Never applied under real pressure -- see
// swap_kswapd_under_pressure.
#define SWAP_IDLE_BACKOFF_MAX_PASSES 20
static unsigned swap_idle_skip;         // kswapd thread only
static unsigned swap_idle_backoff;      // kswapd thread only

// Housekeeping cadence: how many 500 ms passes to skip between sweeps when
// there is no pressure.
//
// The backoff above only helps when reclaim finds NOTHING, and that is not the
// common case -- a guest usually has a trickle of newly-cold memory, so a
// productive pass every few seconds resets the counter and the sweep rate stays
// pinned at two a second. Measured: 60 passes in 30 s for 12 frames.
//
// A sweep is not free even when it is productive. It takes a task snapshot and
// an address-space barrier per mm, and that barrier is paid by the guest's own
// threads -- the same mechanism that makes mallocng's mmap/munmap churn
// expensive (see mem_quiesce). Filling a pool is housekeeping, not a rescue, so
// it runs at a quarter of the rate: 4 MB per slice every two seconds still
// fills a 494 MB pool in a few minutes, which is far faster than the memory
// goes cold in the first place.
//
// Under real pressure this does not apply and every pass sweeps. Nor does it
// when iOS has said that memory is low, or the app is off the screen: that is
// when size decides who is ended, and there may be seconds.
#define SWAP_HOUSEKEEPING_SKIP_PASSES 3
static unsigned swap_housekeeping_skip; // kswapd thread only

// Where the next pass starts in the task list. Every pass used to start at the
// top, and with more processes than one pass visits the rest were never swept.
static unsigned swap_space_hand;        // kswapd thread only
static unsigned swap_round_visited;     // kswapd thread only
static bool swap_round_found;           // kswapd thread only

// The latch now carries its own deadline (emu/memory.c), so nothing here has to
// clear it. This is only the transition LOGGER: it tells the user once when
// reclaim pauses and once when it resumes, which is the part they can act on.
//
// It used to own a cooldown counter, and that was a bug: the latch could then
// only ever be lifted by kswapd, so on a device where pthread_create for
// kswapd0 had failed -- direct-reclaim-only mode, which swap_enable explicitly
// supports and logs -- a single transient run switched direct reclaim off for
// the life of the process.
static bool swap_ledger_logged;         // kswapd thread only

static void swap_ledger_check(void) {
    bool now = swap_release_ineffective();
    if (now == swap_ledger_logged)
        return;
    swap_ledger_logged = now;
    if (now) {
        atomic_fetch_add_explicit(&swap_stat_ledger_backoffs, 1, memory_order_relaxed);
        printk("swap: released pages are not leaving the footprint; pausing reclaim "
               "(a debugger or memory-graph snapshot does this)\n");
    } else {
        printk("swap: released pages are leaving the footprint again; resuming reclaim\n");
    }
}

static void swap_thrash_check(uint64_t in_delta, uint64_t out_delta, bool background) {
    if (swap_thrash_cooldown > 0) {
        if (--swap_thrash_cooldown == 0)
            atomic_store_explicit(&swap_thrashing, false, memory_order_relaxed);
        return;
    }
    swap_thrash_in += in_delta;
    swap_thrash_out += out_delta;
    swap_thrash_passes++;
    if (swap_thrash_out < SWAP_THRASH_MIN_PAGES) {
        if (swap_thrash_passes >= SWAP_THRASH_WINDOW_PASSES)
            swap_thrash_window_reset();
        return;                        // too little was evicted to judge
    }
    in_delta = swap_thrash_in;
    out_delta = swap_thrash_out;
    swap_thrash_window_reset();
    // A ratio, not a rate: the question is "were those pages cold", which is
    // scale-free. The aging clock is the per-frame answer to the same question;
    // this is the whole-system backstop for when the clock is fooled, which it
    // can be, since its signal is only stamped on a TLB fill.
    if (in_delta * 2 <= out_delta)
        return;
    atomic_store_explicit(&swap_thrashing, true, memory_order_relaxed);
    swap_thrash_cooldown = background ? SWAP_THRASH_COOLDOWN_BACKGROUND : SWAP_THRASH_COOLDOWN_PASSES;
    atomic_store_explicit(&swap_stat_thrash_out, out_delta * PAGE_SIZE, memory_order_relaxed);
    // Said once. It is no fault, and can happen all day.
    if (atomic_fetch_add_explicit(&swap_stat_thrash_backoffs, 1, memory_order_relaxed) == 0)
        printk("swap: %llu KB was wanted again at once of %llu KB put away; background reclaim "
               "pauses for ten seconds when that happens, and /proc/ish/swap counts how often\n",
               (unsigned long long) in_delta * (PAGE_SIZE / 1024),
               (unsigned long long) out_delta * (PAGE_SIZE / 1024));
}

static void *swap_kswapd_main(void *UNUSED_ARG) {
    (void) UNUSED_ARG;
    // Darwin's pthread_setname_np names the CALLING thread and takes only the
    // name; every other platform takes the thread as well. Unguarded, this
    // built on the Mac and broke the Linux CI job on both gcc and clang -- the
    // second compiler that exists precisely to catch what the Mac build cannot
    // (see kernel/task.c's update_thread_name, which already does this).
#if __APPLE__
    pthread_setname_np("kswapd0");
#else
    pthread_setname_np(pthread_self(), "kswapd0");
#endif
    atomic_store_explicit(&swap_kswapd_alive, true, memory_order_release);
    uint64_t last_in = 0, last_out = 0;
    unsigned last_urgency = HOST_MEM_PRESSURE_NORMAL;
    bool was_background = false;
    while (!atomic_load_explicit(&swap_kswapd_stop, memory_order_acquire)) {
        struct timespec nap = { .tv_sec = SWAP_KSWAPD_INTERVAL_MS / 1000,
                                .tv_nsec = (long) (SWAP_KSWAPD_INTERVAL_MS % 1000) * 1000000L };
        nanosleep(&nap, NULL);
        if (atomic_load_explicit(&swap_kswapd_stop, memory_order_acquire))
            break;
        atomic_fetch_add_explicit(&swap_stat_kswapd_passes, 1, memory_order_relaxed);

        uint64_t in_now;
        swap_return_stats(NULL, &in_now);
        in_now /= PAGE_SIZE;
        uint64_t out_now = atomic_load_explicit(&swap_stat_pswpout, memory_order_relaxed);
        // What was in use on the screen says nothing about what is off it, and
        // there may be only seconds: start afresh as the app leaves, and leave
        // this pass, which was the screen's, out of it.
        bool background = atomic_load_explicit(&swap_background, memory_order_relaxed);
        if (background && !was_background) {
            swap_thrash_window_reset();
            last_in = in_now;
            last_out = out_now;
            if (swap_thrash_cooldown > 0) {
                swap_thrash_cooldown = 0;
                atomic_store_explicit(&swap_thrashing, false, memory_order_relaxed);
            }
        }
        was_background = background;

        // Judge the last pass before deciding whether to do another.
        swap_thrash_check(in_now - last_in, out_now - last_out, background);
        last_in = in_now;
        last_out = out_now;
        // Ticked every pass, before the enable check, so the cooldown expires
        // on wall-clock time rather than on how often reclaim is attempted.
        swap_ledger_check();

        if (!swap_enabled())
            continue;
        if (atomic_load_explicit(&swap_thrashing, memory_order_relaxed))
            continue;
        if (swap_release_ineffective())
            continue;
        // Never start eviction I/O while the app is being suspended. The gate
        // would refuse the write anyway, but taking an address-space barrier
        // for something certain to be refused is pure stall.
        pthread_mutex_lock(&swap_quiesce_lock);
        bool gated = swap_quiesced;
        pthread_mutex_unlock(&swap_quiesce_lock);
        if (gated)
            continue;
        bool pressured = swap_kswapd_under_pressure();
        unsigned urgency = background ? HOST_MEM_PRESSURE_CRITICAL + 1
                                      : host_mem_pressure_level();
        if (urgency > last_urgency)
            swap_idle_backoff = swap_idle_skip = 0;     // news: look again now
        last_urgency = urgency;
        if (!pressured) {
            if (swap_idle_skip > 0) {
                swap_idle_skip--;
                continue;
            }
            if (swap_housekeeping_skip > 0 && urgency == HOST_MEM_PRESSURE_NORMAL) {
                swap_housekeeping_skip--;
                continue;
            }
            if (urgency == HOST_MEM_PRESSURE_NORMAL)
                swap_housekeeping_skip = SWAP_HOUSEKEEPING_SKIP_PASSES;
        } else {
            swap_housekeeping_skip = 0;
        }
        enum swap_dest dest = swap_kswapd_dest(pressured, background);
        if (dest == SWAP_NOWHERE)
            continue;
        const struct swap_pace *pace = dest == SWAP_TO_ANY ? &swap_pace_file :
            background ? &swap_pace_background : &swap_pace_pool;

        // NO mm_retain ANYWHERE IN HERE: kswapd must never become the thread
        // that runs mem_destroy, having no `current` (swap.h). What keeps an
        // address space alive across its sweep is the mem PIN instead --
        // mem_ref_cnt_mod, which mm_release waits on before it tears the mem
        // down -- taken under the task's general_lock, so it is in place
        // before anyone can publish a different mm for that task.
        //
        // The task reference from the snapshot is NOT enough on its own, and
        // believing it was killed the app on an iPad. do_exit does wait for
        // those references before it releases the mm; EXEC does not. elf_exec
        // and the native exec both swap task->mm and mm_release the old one
        // with the task alive and referenced (kernel/exec.c), so an mm read
        // from a snapshot task can be a freed one by the time the sweep
        // reaches it. MEASURED 2026-09-06 on the A9 iPad, under a swap soak
        // whose logger forked date/grep/cut every 30 seconds:
        //
        //   kswapd0: EXC_BAD_ACCESS address 0, mem_pgdir_chunk_get <- mem_pt
        //   <- swap_frame_eligible <- swap_evict_common <- swap_evict_bytes
        //   <- swap_kswapd_main, with mem->pgdir_root NULL -- exactly what
        //   mem_destroy leaves behind.
        //
        // trylock, and skip the task on failure, for the reason fs/proc/root.c's
        // collect_mem_page_stats documents: do_exit spins in exit_wait_backoff()
        // with general_lock held, waiting for references that include the one
        // this snapshot holds, so a blocking lock here is a deadlock. A task
        // that cannot be locked is mid-exit and its address space is about to
        // go anyway.
        //
        // What the pin costs: an exec that races the sweep spins in mm_release
        // until the sweep of its OLD address space finishes, at most one slice,
        // and that slice's writes go to an address space nothing will fault
        // back in. Rare and bounded; the alternative was the crash above.
        atomic_fetch_add_explicit(&swap_stat_kswapd_sweeps, 1, memory_order_relaxed);
        struct task_snapshot snapshot = {0};
        if (task_snapshot_collect(&snapshot, false) != 0)
            continue;
        struct mm *seen[SWAP_KSWAPD_MAX_SPACES];
        unsigned seen_count = 0;
        uint64_t got = 0;
        bool more = false;
        unsigned visited = 0;
        if (swap_space_hand >= snapshot.count)
            swap_space_hand = 0;
        for (; visited < snapshot.count; visited++) {
            if (seen_count >= pace->spaces || got >= pace->target)
                break;
            if (atomic_load_explicit(&swap_kswapd_stop, memory_order_acquire))
                break;
            struct task *task = snapshot.tasks[(swap_space_hand + visited) % snapshot.count];
            if (trylock(&task->general_lock) != 0)
                continue;
            struct mm *mm = task->mm;
            if (mm != NULL)
                mem_ref_cnt_mod(&mm->mem, 1);
            unlock(&task->general_lock);
            if (mm == NULL)
                continue;
            // Every thread of a group names the same mm; sweep it once. (A
            // pointer in seen[] may by now name a freed mm whose address was
            // reused -- that only skips the newcomer for this pass.)
            bool already = false;
            for (unsigned j = 0; j < seen_count && !already; j++)
                already = seen[j] == mm;
            if (already) {
                mem_ref_cnt_mod(&mm->mem, -1);
                continue;
            }
            seen[seen_count++] = mm;
            uint64_t room = cgroup_swap_room(task);
            uint64_t want = room < pace->slice ? room : pace->slice;
            long released = want == 0 ? 0 :
                dest == SWAP_TO_ANY ? swap_evict_bytes(&mm->mem, want) :
                swap_evict_cold(&mm->mem, want, urgency != HOST_MEM_PRESSURE_NORMAL, &more);
            mem_ref_cnt_mod(&mm->mem, -1);
            if (released > 0)
                got += (uint64_t) released;
        }
        swap_space_hand += visited;
        swap_round_visited += visited;
        bool round_over = swap_round_visited >= snapshot.count;
        task_snapshot_release(&snapshot);
        if (got != 0)
            atomic_fetch_add_explicit(&swap_stat_kswapd_bytes, got, memory_order_relaxed);
        // Back off from a round that found nothing, so an idle guest is cheap;
        // reset the moment one finds something, so a busy one is not slowed.
        if (got != 0 || more) {
            swap_round_found = true;
            swap_idle_backoff = 0;
            swap_idle_skip = 0;
        }
        if (round_over) {
            if (!swap_round_found && !pressured) {
                swap_idle_backoff = swap_idle_backoff ? swap_idle_backoff * 2 : 1;
                if (swap_idle_backoff > SWAP_IDLE_BACKOFF_MAX_PASSES)
                    swap_idle_backoff = SWAP_IDLE_BACKOFF_MAX_PASSES;
                swap_idle_skip = swap_idle_backoff;
            }
            swap_round_visited = 0;
            swap_round_found = false;
        }
    }
    atomic_store_explicit(&swap_kswapd_alive, false, memory_order_release);
    return NULL;
}

// Both called with swap_config_lock held.
static void swap_kswapd_start_locked(void) {
    if (swap_kswapd_started)
        return;
    atomic_store_explicit(&swap_kswapd_stop, false, memory_order_release);
    if (pthread_create(&swap_kswapd_thread, NULL, swap_kswapd_main, NULL) != 0) {
        printk("swap: could not start background reclaim; direct reclaim only\n");
        return;
    }
    // Named so a thread dump says which thread this is. Darwin's
    // pthread_setname_np takes only a name and applies to the calling thread,
    // so kswapd names itself at the top of its own body instead -- see there.
    swap_kswapd_started = true;
}

static void swap_kswapd_stop_locked(void) {
    if (!swap_kswapd_started)
        return;
    atomic_store_explicit(&swap_kswapd_stop, true, memory_order_release);
    pthread_join(swap_kswapd_thread, NULL);
    swap_kswapd_started = false;
}

// ---------------------------------------------------------------------------
// Preferences
// ---------------------------------------------------------------------------

// RECORDS ONLY. Nothing here allocates, reserves or opens anything; only
// swap_startup() acts, and only on a launch that is actually going to run a
// guest.
//
// That separation is not tidiness. This is a KVO observer on the app's
// preferences, registered with NSKeyValueObservingOptionInitial, so it fires on
// every launch whether or not a guest ever boots. MEASURED when it did act
// here: an iPhone 17 simulator sitting on the Filesystems picker with no rootfs
// installed -- a launch that reached RecordBootFailure(_ENOENT) and never
// started a guest -- had a 536887296-byte swap file open in its container,
// because the observer had already called swap_enable(). lsof named it.
//
// It is also what section 3.13 asks for: swap is sized once at launch and is
// deliberately not resizable in place, so a preference changed now is a
// preference for the NEXT launch. A running pager is left alone, in both
// directions -- turning the switch off does not tear down an area whose frames
// the guest is still faulting on.
void swap_set_preference(bool enabled, unsigned size_mb) {
    atomic_store_explicit(&swap_pref_enabled, enabled, memory_order_relaxed);
    atomic_store_explicit(&swap_pref_size_mb, size_mb, memory_order_relaxed);
    atomic_store_explicit(&swap_pref_seen, true, memory_order_release);
}

// A file on external storage for swap_startup to use instead of the container,
// opened by the app from a security-scoped bookmark. -1 means none. Recorded,
// like the preference, before swap_startup() acts on it.
static int swap_external_fd = -1;

void swap_set_external_fd(int fd) {
    swap_external_fd = fd;
}

int swap_take_unused_external_fd(void) {
    int fd = swap_external_fd;
    swap_external_fd = -1;
    return fd;
}

// Compressed memory with no swap area behind it.
//
// The addressable size is derived from the pool's cap rather than asked for
// separately, and the MULTIPLIER IS USER-VISIBLE, which is the thing to get
// right. Two constraints pull against each other:
//
//   - Too small and slots become the binding constraint. Eviction stops dead
//     when they run out however much pool is left, which is the mistake the
//     device runs caught: a 256 MB area capped eviction at 256 MB regardless of
//     the pool.
//   - Too large and it lies. This is what /proc/meminfo reports as SwapTotal
//     and what /proc/swaps advertises, so ktop and free(1) print it. The first
//     version used 8x, and a 128 MB pool showed up on an iPad as "Swp
//     2.0M/1.00G" -- a gigabyte of swap the user does not have, on a device
//     where the whole point is that nothing is on storage at all.
//
// 4x. Above the 2.2-2.8x measured on real workloads, so the pool still fills
// before slots run out on anything typical, and close enough to reality that
// the reported total means something: a 128 MB pool advertises 512 MB, which is
// roughly what it can hold if the data compresses about as well as everything
// measured so far. Data that compresses BETTER than 4x will run out of slots
// first, and that is a real limit rather than a hidden one -- it shows up as
// SwapFree reaching zero, which is exactly where a user would look.
#define SWAP_RAM_ONLY_ADDRESSABLE_RATIO 4

static void swap_start_ram_only(unsigned pool_mb) {
    uint64_t addressable = (uint64_t) pool_mb *
        SWAP_RAM_ONLY_ADDRESSABLE_RATIO * 1024 * 1024;
    int err = swap_enable_ram_only(addressable);
    if (err < 0) {
        printk("zram: could not create a %u MB file-less area (%d)\n", pool_mb, err);
        return;
    }
    zswap_startup();
    if (!zswap_enabled()) {
        // The area exists but nothing can use it: every eviction would be
        // refused. Take it back down rather than leave a pager that cannot page.
        printk("zram: the compressed tier did not come up; disabling the area\n");
        swap_disable();
    }
}

void swap_startup(void) {
    // The launch's own answer first. The app records its Settings before every
    // boot, so asking those first left the variable unread in the app, however
    // it was launched: a device could never run the swap tests. Only a developer's
    // launch can carry a variable (devicectl, or an Xcode scheme).
    const char *mb = getenv("ISH_GUEST_SWAP_MB");
    bool launch_says = mb != NULL && mb[0] != '\0';
    if (!launch_says && atomic_load_explicit(&swap_pref_seen, memory_order_acquire)) {
        if (!atomic_load_explicit(&swap_pref_enabled, memory_order_relaxed)) {
            // Swap off. Compressed memory can still run on its own, with no
            // file and nothing ever written to storage -- which is the
            // configuration for a user whose worry is flash rather than RAM.
            unsigned pool_mb = zswap_requested_mb();
            if (pool_mb > 0)
                swap_start_ram_only(pool_mb);
            return;
        }
        unsigned mb = atomic_load_explicit(&swap_pref_size_mb, memory_order_relaxed);
        if (mb == 0) {
            // Refused rather than guessed, and said out loud. The UI is
            // required to ask for a size; picking one here would be AOK
            // deciding how much of the user's flash to write to. "Asked for
            // with no size" and "asked for and could not start" have to stay
            // distinguishable, which is why the app hands both halves across
            // rather than folding them into one flag.
            printk("swap: enabled in Settings but no size chosen; staying off\n");
            return;
        }
        // External fd: the iOS app restored a security-scoped bookmark and
        // opened the swap file on a USB drive. Use it instead of creating an
        // anonymous temp file in the container.
        int ext_fd = swap_external_fd;
        int err;
        if (ext_fd >= 0) {
            err = swap_enable_fd(ext_fd, (uint64_t) mb * 1024 * 1024);
            if (err == 0) {
                swap_external_fd = -1;  // ours now; see swap_enable_fd
                printk("swap: enabled on external storage (fd %d)\n", ext_fd);
            }
            // On failure it stays recorded, and the app takes it back with
            // swap_take_unused_external_fd() and closes it.
        } else {
            err = swap_enable((uint64_t) mb * 1024 * 1024);
        }
        if (err < 0)
            printk("swap: enable failed (%d)\n", err);
        else
            zswap_startup();    // only once there is an area for it to front
        return;
    }
    // The CLI's path, and a developer's launch of the app. Nothing on this branch
    // is reachable from the Home Screen, where the preference above is the only
    // way in.
    if (!launch_says)
        return;
    // The launch offered guest control, so /proc/ish/swap becomes writable for
    // root. Set even when the size below turns out to be 0 or garbage: what it
    // records is that this is a CLI or Xcode run, not that swap came up.
    atomic_store_explicit(&swap_guest_control, true, memory_order_relaxed);
    // The 24-hour write window, in MB. Only read on this branch, so an
    // installed app always gets the built-in backstop -- the knob exists to
    // make the budget reachable in a test, the way ISH_GUEST_MEM_BUDGET_MB
    // makes the jetsam guard reachable, since a real one would take a day and
    // four gigabytes of writes to hit.
    if (getenv("ISH_GUEST_SWAP_FAIL_READS") != NULL) {
        atomic_store_explicit(&swap_fail_reads, true, memory_order_relaxed);
        printk("swap: FAULT INJECTION -- every slot read will fail\n");
    }
    // The compressed tier's launch override. Settings is the shipping route
    // (zswap_startup, called from the boot path); this is the CLI and Xcode one,
    // and it wins because a developer who set it meant it.
    const char *zmb = getenv("ISH_GUEST_ZSWAP_MB");
    if (zmb != NULL && zmb[0] != '\0') {
        char *end;
        long z = strtol(zmb, &end, 10);
        // Recorded rather than applied, so there is exactly one place the tier
        // is brought up -- and it is after swap_enable below, because a pool
        // with no area in front of it has nothing to front. Same reason the
        // size is recorded as a preference just below.
        //
        // 0 is off, whatever Settings says, as ISH_GUEST_SWAP_MB=0 is. It was
        // ignored, so an app with the tier on in Settings kept it.
        if (*end == '\0' && z >= 0)
            zswap_set_preference(z > 0, (unsigned) z);
    }
    const char *budget = getenv("ISH_GUEST_SWAP_WRITE_BUDGET_MB");
    if (budget != NULL && budget[0] != '\0') {
        long mb_budget = strtol(budget, NULL, 10);
        if (mb_budget >= 0) {
            lock(&swap_lock, 0);
            swap_write_budget = (uint64_t) mb_budget * 1024 * 1024;
            unlock(&swap_lock);
        }
    }
    long want = strtol(mb, NULL, 10);
    // ISH_GUEST_SWAP_MB=0 with a tier size asks for RAM-only, the same shape
    // Settings gets when the swap switch is off and the compressed one is on.
    if (want <= 0) {
        unsigned pool_mb = zswap_requested_mb();
        if (pool_mb > 0)
            swap_start_ram_only(pool_mb);
        return;
    }
    // Record it as the preference as well. swapon(2) restores the area at the
    // size that was chosen for it, and on this branch the env knob IS that
    // choice -- without this, swapoff then swapon on the CLI could not come
    // back, which is the only place the pair can be exercised at all.
    if (want > 0)
        atomic_store_explicit(&swap_pref_size_mb, (unsigned) want, memory_order_relaxed);
    // ISH_GUEST_SWAP_FILE=<host path> puts the area in that file through
    // swap_enable_fd, the path the app takes for a USB drive -- so the CLI can
    // run it against a real exFAT or FAT32 volume (an hdiutil image) rather
    // than only against the container's unlinked APFS temp file.
    const char *file = getenv("ISH_GUEST_SWAP_FILE");
    int err;
    if (file != NULL && file[0] != '\0') {
        int fd = open(file, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        err = fd < 0 ? _EIO : swap_enable_fd(fd, (uint64_t) want * 1024 * 1024);
        if (fd >= 0 && err != 0)
            close(fd);
        if (err == 0)
            printk("swap: ISH_GUEST_SWAP_FILE=%s\n", file);
    } else {
        err = swap_enable((uint64_t) want * 1024 * 1024);
    }
    if (err < 0)
        printk("swap: ISH_GUEST_SWAP_MB=%s refused (%d)\n", mb, err);
    else
        zswap_startup();
}

// ---------------------------------------------------------------------------
// Counters
// ---------------------------------------------------------------------------

void swap_get_stats(struct swap_stats *out) {
    memset(out, 0, sizeof(*out));
    lock(&swap_lock, 0);
    out->slot_size = swap_slot_size;
    // Slot 0 is not usable area and is not counted, so SwapTotal is exactly
    // what the user asked for (rounded down to frames).
    out->slots_total = swap_slot_count > 0 ? swap_slot_count - 1 : 0;
    out->slots_free = out->slots_total - swap_slots_used;
    out->total_bytes = out->slots_total * swap_slot_size;
    out->free_bytes = out->slots_free * swap_slot_size;
    // Both read under the lock, and both from the same sample: reading
    // `enabled` after dropping it let /proc/ish/swap print a pair that was
    // never true at once -- "on" beside a slot count from before an enable, or
    // "off, draining" beside the totals of an area that had just been created.
    out->enabled = atomic_load_explicit(&swap_on, memory_order_relaxed);
    out->draining = swap_area_live_locked() && !out->enabled;
    out->ram_only = swap_ram_only;
    out->write_budget_bytes = swap_write_budget;
    out->written_window_bytes = swap_written_window;
    unlock(&swap_lock);
    out->alloc_failures = atomic_load_explicit(&swap_stat_alloc_fail, memory_order_relaxed);
    out->no_area = atomic_load_explicit(&swap_stat_no_area, memory_order_relaxed);
    out->direct_reclaim_bytes = atomic_load_explicit(&swap_stat_direct_bytes, memory_order_relaxed);
    out->pswpin_pages = atomic_load_explicit(&swap_stat_pswpin, memory_order_relaxed);
    out->pswpout_pages = atomic_load_explicit(&swap_stat_pswpout, memory_order_relaxed);
    out->cached_bytes = 0;      // no clean state yet; see the header
    out->budget_refusals = atomic_load_explicit(&swap_stat_budget_refusals, memory_order_relaxed);
    out->kswapd_running = atomic_load_explicit(&swap_kswapd_alive, memory_order_relaxed);
    out->thrashing = atomic_load_explicit(&swap_thrashing, memory_order_relaxed);
    out->kswapd_passes = atomic_load_explicit(&swap_stat_kswapd_passes, memory_order_relaxed);
    out->kswapd_sweeps = atomic_load_explicit(&swap_stat_kswapd_sweeps, memory_order_relaxed);
    out->kswapd_reclaimed_bytes = atomic_load_explicit(&swap_stat_kswapd_bytes, memory_order_relaxed);
    out->thrash_backoffs = atomic_load_explicit(&swap_stat_thrash_backoffs, memory_order_relaxed);
    out->thrash_last_bytes = atomic_load_explicit(&swap_stat_thrash_out, memory_order_relaxed);
    swap_return_stats(&out->returned_soon_bytes, NULL);
    out->release_ineffective = swap_release_ineffective();
    out->release_verdict = swap_release_verdict();
    out->ledger_backoffs = atomic_load_explicit(&swap_stat_ledger_backoffs, memory_order_relaxed);
    out->ledger_refused = swap_prototype_ledger_refused();
    pthread_mutex_lock(&swap_quiesce_lock);
    out->quiesced = swap_quiesced;
    pthread_mutex_unlock(&swap_quiesce_lock);
    if (!out->quiesced)
        swap_background_measure();
    out->background = atomic_load_explicit(&swap_background, memory_order_relaxed);
    out->background_from_bytes = atomic_load_explicit(&swap_background_from, memory_order_relaxed);
    out->background_to_bytes = atomic_load_explicit(&swap_background_to, memory_order_relaxed);
    out->io_errors = atomic_load_explicit(&swap_stat_io_errors, memory_order_relaxed);
    out->bytes_written = atomic_load_explicit(&swap_stat_bytes_written, memory_order_relaxed);
}

size_t swap_status_text(char *buf, size_t size) {
    if (buf == NULL || size == 0)
        return 0;
    struct swap_stats s;
    swap_get_stats(&s);

    // Only says anything when an enable was actually attempted AND refused.
    // A refusal with no explanation reads exactly like "swap was never turned
    // on", and the most likely cause is invisible from in here: the Settings
    // picker offers up to 16 GB whatever the device has free, and swap_reserve
    // refuses rather than handing back a smaller area than was asked for.
    char failure[160] = "";
    int last_err = atomic_load_explicit(&swap_last_enable_err, memory_order_relaxed);
    if (!s.enabled && last_err != 0) {
        unsigned long long mb =
            (unsigned long long) (atomic_load_explicit(&swap_last_enable_bytes,
                    memory_order_relaxed) / (1024 * 1024));
        const char *why = last_err == _ENOSPC ? "not enough free space for an area that size"
            : last_err == _EINVAL ? "size not usable"
            : last_err == _EBUSY  ? "the previous area is still draining"
            : last_err == _ENOMEM ? "out of memory"
            : "refused";
        snprintf(failure, sizeof(failure),
                 "last_enable      %llu MB requested, refused: %s\n", mb, why);
    }

    int n = snprintf(buf, size,
        "enabled          %s\n"
        "state            %s\n"
        "backing          %s\n"
        "slot_size        %llu\n"
        "slots_total      %llu\n"
        "slots_free       %llu\n"
        "total_bytes      %llu\n"
        "free_bytes       %llu\n"
        "bytes_written    %llu\n"
        "quiesced         %s  (suspension gate: no new eviction I/O)\n"
        "write_window     %llu of %llu bytes used in the last 24h\n"
        "budget_refusals  %llu  (evictions refused, the window is spent)\n"
        "kswapd           %s, %llu passes, %llu sweeps, %llu bytes reclaimed\n"
        "thrashing        %s  (%llu backoffs, the last over %llu KB put away)\n"
        "back_too_soon    %llu KB  (wanted again after less than 30 seconds, of %llu KB put away in all)\n"
        "release_works    %s  (%llu sweeps moved no footprint, %llu backoffs)\n"
        "background       %s  (last went from %llu MB to %llu MB off the screen)\n"
        "direct_reclaim   %llu  (bytes freed for an allocation that would have failed)\n"
        "alloc_failures   %llu  (evictions refused, the area is full)\n"
        "no_area          %llu  (evictions refused, there is no area)\n"
        "io_errors        %llu\n"
        "%s",
        s.enabled ? "yes" : "no",
        s.enabled ? "on" : (s.draining ? "off, draining" : "off"),
        // Say which one this is. "state on" with no file behind it would read
        // as "writing to flash" to anyone who did not know RAM-only mode
        // existed, which is the opposite of what it is doing.
        !s.enabled ? "none" :
            (s.ram_only ? "compressed memory only -- NO file, nothing is ever written to storage"
                        : "a swap file"),
        (unsigned long long) s.slot_size,
        (unsigned long long) s.slots_total,
        (unsigned long long) s.slots_free,
        (unsigned long long) s.total_bytes,
        (unsigned long long) s.free_bytes,
        (unsigned long long) s.bytes_written,
        s.quiesced ? "yes" : "no",
        (unsigned long long) s.written_window_bytes,
        (unsigned long long) s.write_budget_bytes,
        (unsigned long long) s.budget_refusals,
        s.kswapd_running ? "running" : "stopped",
        (unsigned long long) s.kswapd_passes,
        (unsigned long long) s.kswapd_sweeps,
        (unsigned long long) s.kswapd_reclaimed_bytes,
        s.thrashing ? "yes" : "no",
        (unsigned long long) s.thrash_backoffs,
        (unsigned long long) s.thrash_last_bytes / 1024,
        (unsigned long long) s.returned_soon_bytes / 1024,
        (unsigned long long) s.pswpout_pages * (PAGE_SIZE / 1024),
        s.release_ineffective ? "NO -- reclaim paused" :
            s.release_verdict == 0 ? "not measured yet" :
            s.release_verdict == 2 ? "last sweep released nothing" : "yes",
        (unsigned long long) s.ledger_refused,
        (unsigned long long) s.ledger_backoffs,
        s.background ? "yes" : "no",
        (unsigned long long) (s.background_from_bytes >> 20),
        (unsigned long long) (s.background_to_bytes >> 20),
        (unsigned long long) s.direct_reclaim_bytes,
        (unsigned long long) s.alloc_failures,
        (unsigned long long) s.no_area,
        (unsigned long long) s.io_errors,
        failure);
    if (n < 0)
        return 0;
    return (size_t) n >= size ? size - 1 : (size_t) n;
}
