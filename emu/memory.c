#ifndef _GNU_SOURCE // for dladdr/Dl_info (refcount-underflow diagnostic)
#define _GNU_SOURCE
#endif
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#include <time.h>

#define DEFAULT_CHANNEL memory
#include "debug.h"
#include "kernel/errno.h"
#include "kernel/signal.h"
#if __APPLE__
#include <mach/mach.h>
#endif
#include "emu/memory.h"
#include "fs/fd.h"
#include "emu/tlb.h"
#include "jit/jit.h"
#include "kernel/task.h"
#include "kernel/cgroup.h"
#include "kernel/swap.h"
#include "fs/fd.h"
#include "fs/mmap_cache.h"
#include "kernel/calls.h"
#include "util/sync.h"
#include "emu/host_fault.h"
#include <dlfcn.h>

// Time to wait between non blocking lock attempts
struct timespec lock_pause = {0 /*secs*/, WAIT_SLEEP /*nanosecs*/};

// --- mem-quiesce barrier instrumentation (dumped at exit if ISH_QUIESCE_STATS) ---
// Counts the stop-the-world barrier that every mmap/munmap/mprotect/brk/fork
// triggers. Relaxed atomics: cheap, identical overhead on baseline and fixed
// builds, so the A/B comparison stays honest.
_Atomic long quiesce_barriers;     // mem_write_lock_with_pokes entries
_Atomic long quiesce_writer_naps;  // writer-side nanosleep iterations
_Atomic long quiesce_reader_naps;  // reader-side nanosleep iterations (both sites)
_Atomic long quiesce_poke_calls;   // task_poke_shared_mem invocations
_Atomic long quiesce_poke_noop;    // ...that did nothing (pids_lock trylock failed)
_Atomic long quiesce_pokes_sent;   // SIGUSR1s actually delivered to siblings
_Atomic long quiesce_pokes_skipped;// siblings skipped because parked in a syscall
_Atomic long quiesce_growth_fast;  // pure-growth mmaps that skipped the barrier entirely

void quiesce_stats_dump(const char *tag) {
    fprintf(stderr,
        "[quiesce %s] barriers=%ld growth_fast=%ld writer_naps=%ld reader_naps=%ld "
        "poke_calls=%ld poke_noop=%ld pokes_sent=%ld pokes_skipped=%ld\n",
        tag ? tag : "",
        atomic_load_explicit(&quiesce_barriers, memory_order_relaxed),
        atomic_load_explicit(&quiesce_growth_fast, memory_order_relaxed),
        atomic_load_explicit(&quiesce_writer_naps, memory_order_relaxed),
        atomic_load_explicit(&quiesce_reader_naps, memory_order_relaxed),
        atomic_load_explicit(&quiesce_poke_calls, memory_order_relaxed),
        atomic_load_explicit(&quiesce_poke_noop, memory_order_relaxed),
        atomic_load_explicit(&quiesce_pokes_sent, memory_order_relaxed),
        atomic_load_explicit(&quiesce_pokes_skipped, memory_order_relaxed));
}

// Quiesce parking lot (see memory.h's mem_quiesce_wait). No missed wakeup:
// the parker re-checks quiesce_requested UNDER the mutex, and the release
// side broadcasts UNDER the same mutex after decrementing — if the parker
// saw the count still up, the writer's broadcast necessarily happens after
// the parker is in pthread_cond_wait. SIGUSR1 pokes landing on a parked
// thread just bounce off pthread_cond_wait's internal restart (the re-check
// loop absorbs spurious wakeups either way).
void mem_quiesce_park(struct mem *mem) {
    pthread_mutex_lock(&mem->quiesce_park_lock);
    while (atomic_load_explicit(&mem->quiesce_requested, memory_order_acquire) > 0)
        pthread_cond_wait(&mem->quiesce_park_cond, &mem->quiesce_park_lock);
    pthread_mutex_unlock(&mem->quiesce_park_lock);
}

void mem_quiesce_wake_parked(struct mem *mem) {
    pthread_mutex_lock(&mem->quiesce_park_lock);
    pthread_cond_broadcast(&mem->quiesce_park_cond);
    pthread_mutex_unlock(&mem->quiesce_park_lock);
}

// increment the change count
static void mem_changed(struct mem *mem);
// Swap-in with the address-space write lock already held; defined with the rest
// of the pager prototype at the end of this file, declared here because
// mem_ptr_fault needs it and sits above it.
static int swap_fault_page_locked(struct mem *mem, page_t page);
static struct mmu_ops mem_mmu_ops;
static _Atomic uint64_t next_mem_change_id = 1;
#define PGDIR_ROOT_INDEX(page) ((page) >> (MEM_PTDIR_BITS + MEM_PGDIR_MID_BITS))
#define PGDIR_MID_INDEX(page) (((page) >> MEM_PTDIR_BITS) & (MEM_PGDIR_MID_SIZE - 1))
#define PGDIR_LEAF_INDEX(page) ((page) & (MEM_PTDIR_SIZE - 1))
#define PGDIR_LEAF_BASE(root, mid) ((((page_t) (root) << MEM_PGDIR_MID_BITS) | (page_t) (mid)) << MEM_PTDIR_BITS)

// ---- occupancy bitmaps -----------------------------------------------------
//
// Which pages have an entry (pt_entry.data != NULL), kept as bits so that the
// walks that look for the next mapped or the next unmapped page -- the hole
// finder above all, which every mmap without MAP_FIXED runs over the whole
// address space -- cost a few words per region instead of an entry per page.
//
// They did cost an entry per page. pt_entry was 56 bytes then, with two lists the
// JIT no longer used, so finding the end of a 2 GiB mapping read 28 MB; and leaves are
// immortal, so finding the start of the next mapping read every entry of every
// leaf a process had EVER used, empty or not. Measured on an amd64 guest, one
// mmap(NULL, 4096) cost 0.02 ms alone, 11.8 ms beside a 2 GiB PROT_NONE
// MAP_SHARED memfd mapping, and 10.4 ms after that mapping was unmapped again.
// .NET maps its code heap exactly that way, and `dotnet --info` spent most of
// an hour in the walk. tests/manual/mmap_hole_scaling.
//
// Three levels, each exact:
//   pt_leaf.mapped       one bit per entry of the leaf
//   chunk->leaf_used     one bit per leaf: some entry of it is mapped
//   chunk->leaf_full     one bit per leaf: every entry of it is mapped
// A walk skips a chunk's empty leaves 64 at a time on leaf_used, its full ones
// 64 at a time on leaf_full, and lands in a leaf only to find the edge of a
// region in it, a ctz away. Unlike leaf_bitmap (which leaves EXIST, set-only),
// these are cleared as well as set.
//
// Maintained where pt_entry.data goes NULL <-> non-NULL, which is exactly where
// vm_entries moves: pt_map, pt_dup, pt_move and the fork copy set bits, and
// mem_pt_del clears them. A new site that publishes or clears an entry must
// call mem_pt_occupy / mem_pt_vacate too, or the hole finder will map over its
// page or never find a hole beside it. ISH_PT_OCCUPANCY_CHECK=1 compares every
// bit with its entry after each structural change, and dies on a mismatch.
//
// Every structural writer is serialised against every other (the write lock,
// or pt_alloc_lock for the growth path, which holds the read lock and so
// excludes the write-locked ones -- kernel/mmap.c mem_growth_lock), so there is
// only ever one writer of these words, and the summaries can be derived from
// the leaf without a race among writers. Readers that hold no lock -- /proc,
// the host-fault reverse map -- can see a page mid-change either way, as they
// can see its entry mid-change; the bits are atomic so that each word they read
// is one a writer wrote.
#define PT_LEAF_WORDS (MEM_PTDIR_SIZE / 64)
#define PGDIR_MID_WORDS (MEM_PGDIR_MID_SIZE / 64)

// A leaf is its entries followed by their bitmap. chunk->leaves[] keeps
// pointing at the entries, which are the first member, so every existing user
// of a leaf pointer is unchanged and pt_leaf_of recovers the rest.
struct pt_leaf {
    struct pt_entry entries[MEM_PTDIR_SIZE];
    _Atomic uint64_t mapped[PT_LEAF_WORDS];
};

static inline struct pt_leaf *pt_leaf_of(struct pt_entry *entries) {
    return (struct pt_leaf *) entries;
}

struct pt_directory_chunk {
    _Atomic(struct pt_entry *) leaves[MEM_PGDIR_MID_SIZE];
    // Set-only bitmap of which leaves[] slots are populated, scanned the same way
    // as the root bitmap: the mid directory is the second sparse level (8192
    // slots/chunk), and a high mapping (e.g. an amd64 PIE at mid ~5461) would
    // otherwise make a walk probe thousands of empty slots.
    _Atomic uint64_t leaf_bitmap[PGDIR_MID_WORDS];
    // Occupancy summaries of each leaf; see "occupancy bitmaps" above.
    _Atomic uint64_t leaf_used[PGDIR_MID_WORDS];
    _Atomic uint64_t leaf_full[PGDIR_MID_WORDS];
};

// Lowest index >= `from` of an `n`-bit atomic bitmap whose bit equals `want`,
// or `n` if there is none. `n` is a multiple of 64.
static inline page_t bitmap_next(_Atomic uint64_t *map, page_t n, page_t from, bool want) {
    if (from >= n)
        return n;
    page_t w = from / 64;
    uint64_t flip = want ? 0 : ~(uint64_t) 0;
    uint64_t bits = (atomic_load_explicit(&map[w], memory_order_acquire) ^ flip)
            & (~(uint64_t) 0 << (from % 64));
    while (bits == 0) {
        if (++w >= n / 64)
            return n;
        bits = atomic_load_explicit(&map[w], memory_order_acquire) ^ flip;
    }
    return w * 64 + (page_t) __builtin_ctzll(bits);
}

static inline bool bitmap_test(_Atomic uint64_t *map, page_t i) {
    return (atomic_load_explicit(&map[i / 64], memory_order_acquire) >> (i % 64)) & 1;
}

static bool pt_leaf_all(struct pt_leaf *leaf, uint64_t word) {
    for (unsigned w = 0; w < PT_LEAF_WORDS; w++)
        if (atomic_load_explicit(&leaf->mapped[w], memory_order_relaxed) != word)
            return false;
    return true;
}

static struct pt_directory_chunk *mem_pgdir_chunk_get(struct mem *mem, page_t page) {
    if (page >= mem->page_limit)
        return NULL;
    return atomic_load_explicit(&mem->pgdir_root[PGDIR_ROOT_INDEX(page)], memory_order_acquire);
}

static struct pt_directory_chunk *mem_pgdir_chunk_new(struct mem *mem, page_t page) {
    struct pt_directory_chunk *chunk = mem_pgdir_chunk_get(mem, page);
    if (chunk != NULL)
        return chunk;

    chunk = calloc(1, sizeof(*chunk));
    if (chunk == NULL)
        return NULL;
    atomic_fetch_add_explicit(&mem->pt_bytes, sizeof(*chunk), memory_order_relaxed);
    page_t root = PGDIR_ROOT_INDEX(page);
    atomic_store_explicit(&mem->pgdir_root[root], chunk, memory_order_release);
    // Record the root in the scan bitmap (after publishing the chunk, so any
    // observer that sees the bit and then loads the entry finds it non-NULL).
    atomic_fetch_or_explicit(&mem->pgdir_root_bitmap[root / 64],
            (uint64_t) 1 << (root % 64), memory_order_release);
    return chunk;
}

static struct pt_entry *mem_pt_leaf_get(struct mem *mem, page_t page) {
    struct pt_directory_chunk *chunk = mem_pgdir_chunk_get(mem, page);
    if (chunk == NULL)
        return NULL;
    return atomic_load_explicit(&chunk->leaves[PGDIR_MID_INDEX(page)], memory_order_acquire);
}

// A leaf lives as long as its address space, so they come side by side, sixteen at a
// time, out of memory that costs nothing until it is used. By itself each took 20 KB of
// the heap for its 16.1. Under the lock every structural writer has; all clear.
#define PT_SLAB_LEAVES 16
struct pt_leaf_slab {
    struct pt_leaf leaves[PT_SLAB_LEAVES];
    struct pt_leaf_slab *next;
};
static struct pt_leaf *pt_leaf_alloc(struct mem *mem) {
    if (mem->leaves_left == 0) {
        struct pt_leaf_slab *slab = mmap(NULL, sizeof(*slab), PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (slab == MAP_FAILED)
            return NULL;
        slab->next = mem->leaf_slabs;
        mem->leaf_slabs = slab;
        mem->leaves_left = PT_SLAB_LEAVES;
    }
    return &mem->leaf_slabs->leaves[PT_SLAB_LEAVES - mem->leaves_left--];
}

static struct pt_entry *mem_pt_leaf_new(struct mem *mem, page_t page) {
    struct pt_directory_chunk *chunk = mem_pgdir_chunk_new(mem, page);
    if (chunk == NULL)
        return NULL;

    _Atomic(struct pt_entry *) *slot = &chunk->leaves[PGDIR_MID_INDEX(page)];
    struct pt_entry *entries = atomic_load_explicit(slot, memory_order_acquire);
    if (entries != NULL)
        return entries;

    // A whole struct pt_leaf, bitmap included (all clear: nothing mapped yet).
    struct pt_leaf *leaf = pt_leaf_alloc(mem);
    if (leaf == NULL)
        return NULL;
    atomic_fetch_add_explicit(&mem->pt_bytes, sizeof(*leaf), memory_order_relaxed);
    entries = leaf->entries;
    page_t mid = PGDIR_MID_INDEX(page);
    atomic_store_explicit(slot, entries, memory_order_release);
    atomic_fetch_or_explicit(&chunk->leaf_bitmap[mid / 64],
            (uint64_t) 1 << (mid % 64), memory_order_release);
    return entries;
}

static struct pt_entry *mem_pt_raw(struct mem *mem, page_t page) {
    if (page >= mem->page_limit)
        return NULL;
    struct pt_entry *entries = mem_pt_leaf_get(mem, page);
    if (entries == NULL)
        return NULL;
    return &entries[PGDIR_LEAF_INDEX(page)];
}

// The occupancy bitmaps' two writers. `page` has just had its entry's data set
// (occupy) or cleared (vacate); its leaf exists, since the caller has just
// written the entry.
static void mem_pt_occupy(struct mem *mem, page_t page) {
    struct pt_directory_chunk *chunk = mem_pgdir_chunk_get(mem, page);
    page_t mid = PGDIR_MID_INDEX(page);
    struct pt_leaf *leaf = pt_leaf_of(
            atomic_load_explicit(&chunk->leaves[mid], memory_order_acquire));
    page_t i = PGDIR_LEAF_INDEX(page);
    uint64_t bit = (uint64_t) 1 << (i % 64);
    uint64_t old = atomic_fetch_or_explicit(&leaf->mapped[i / 64], bit, memory_order_release);
    if (old & bit)
        return;
    uint64_t mid_bit = (uint64_t) 1 << (mid % 64);
    // A word that was already non-zero means the leaf was already used. A zero
    // one may be the leaf's first entry or not; setting the bit again is free.
    if (old == 0)
        atomic_fetch_or_explicit(&chunk->leaf_used[mid / 64], mid_bit, memory_order_release);
    // The leaf can only have become full if this word just did.
    if ((old | bit) == ~(uint64_t) 0 && pt_leaf_all(leaf, ~(uint64_t) 0))
        atomic_fetch_or_explicit(&chunk->leaf_full[mid / 64], mid_bit, memory_order_release);
}

static void mem_pt_vacate(struct mem *mem, page_t page) {
    struct pt_directory_chunk *chunk = mem_pgdir_chunk_get(mem, page);
    page_t mid = PGDIR_MID_INDEX(page);
    struct pt_leaf *leaf = pt_leaf_of(
            atomic_load_explicit(&chunk->leaves[mid], memory_order_acquire));
    page_t i = PGDIR_LEAF_INDEX(page);
    uint64_t bit = (uint64_t) 1 << (i % 64);
    uint64_t old = atomic_fetch_and_explicit(&leaf->mapped[i / 64], ~bit, memory_order_release);
    if (!(old & bit))
        return;
    uint64_t mid_bit = (uint64_t) 1 << (mid % 64);
    // Only a leaf whose word was full can have been a full leaf.
    if (old == ~(uint64_t) 0)
        atomic_fetch_and_explicit(&chunk->leaf_full[mid / 64], ~mid_bit, memory_order_release);
    // ...and only one whose word just emptied can have become empty.
    if ((old & ~bit) == 0 && pt_leaf_all(leaf, 0))
        atomic_fetch_and_explicit(&chunk->leaf_used[mid / 64], ~mid_bit, memory_order_release);
}

// mem_pt_occupy for every page of [start, start + pages), a word at a time: the
// whole of a pt_map, which can be 512K pages.
static void mem_pt_occupy_range(struct mem *mem, page_t start, pages_t pages) {
    if (pages == 0)
        return;     // and must not mark start's leaf used
    page_t end = start + pages;
    for (page_t base = start - PGDIR_LEAF_INDEX(start); base < end; base += MEM_PTDIR_SIZE) {
        struct pt_directory_chunk *chunk = mem_pgdir_chunk_get(mem, base);
        page_t mid = PGDIR_MID_INDEX(base);
        struct pt_leaf *leaf = pt_leaf_of(
                atomic_load_explicit(&chunk->leaves[mid], memory_order_acquire));
        page_t lo = start > base ? start - base : 0;
        page_t hi = end < base + MEM_PTDIR_SIZE ? end - base : MEM_PTDIR_SIZE;
        for (page_t w = lo / 64; w * 64 < hi; w++) {
            page_t a = lo > w * 64 ? lo : w * 64;
            page_t b = hi < w * 64 + 64 ? hi : w * 64 + 64;
            uint64_t mask = b - a == 64 ? ~(uint64_t) 0
                : (((uint64_t) 1 << (b - a)) - 1) << (a % 64);
            atomic_fetch_or_explicit(&leaf->mapped[w], mask, memory_order_release);
        }
        uint64_t mid_bit = (uint64_t) 1 << (mid % 64);
        atomic_fetch_or_explicit(&chunk->leaf_used[mid / 64], mid_bit, memory_order_release);
        if (pt_leaf_all(leaf, ~(uint64_t) 0))
            atomic_fetch_or_explicit(&chunk->leaf_full[mid / 64], mid_bit, memory_order_release);
    }
}

// ISH_PT_OCCUPANCY_CHECK=1: after each structural primitive, compare every bit
// of the occupancy bitmaps with the entries they describe, and die naming the
// first page that disagrees. Costs a pass over every allocated leaf per mmap,
// munmap, mprotect and fork, so it is for a test run, not for use. It exists
// because a site that forgot to maintain the bits would not fail loudly: the
// hole finder would quietly map over a live page, or never find a hole.
static bool mem_pt_occupancy_check_enabled(void) {
    static int enabled = -1;
    if (enabled < 0) {
        const char *v = getenv("ISH_PT_OCCUPANCY_CHECK");
        enabled = (v != NULL && *v != '\0' && *v != '0') ? 1 : 0;
    }
    return enabled == 1;
}

static void mem_pt_occupancy_verify(struct mem *mem) {
    if (!mem_pt_occupancy_check_enabled())
        return;
    // The entry counter moves at exactly the sites the bits do, and RLIMIT_AS
    // and VmSize are read from it, so it is checked here too.
    size_t entries_seen = 0;
    for (page_t root = 0; root < MEM_PGDIR_ROOT_SIZE; root++) {
        struct pt_directory_chunk *chunk =
            atomic_load_explicit(&mem->pgdir_root[root], memory_order_acquire);
        if (chunk == NULL)
            continue;
        for (page_t mid = 0; mid < MEM_PGDIR_MID_SIZE; mid++) {
            struct pt_entry *entries =
                atomic_load_explicit(&chunk->leaves[mid], memory_order_acquire);
            bool used = bitmap_test(chunk->leaf_used, mid);
            bool full = bitmap_test(chunk->leaf_full, mid);
            page_t base = PGDIR_LEAF_BASE(root, mid);
            if (entries == NULL) {
                if (used || full)
                    die("pt occupancy: leaf at page %llx does not exist but reads %s",
                        (unsigned long long) base, used ? "used" : "full");
                continue;
            }
            struct pt_leaf *leaf = pt_leaf_of(entries);
            unsigned n = 0;
            for (page_t i = 0; i < MEM_PTDIR_SIZE; i++) {
                bool has = entries[i].data != NULL;
                if (has != bitmap_test(leaf->mapped, i))
                    die("pt occupancy: page %llx has %s entry but its bit is %s",
                        (unsigned long long) (base + i), has ? "an" : "no",
                        has ? "clear" : "set");
                n += has;
            }
            if (used != (n != 0) || full != (n == MEM_PTDIR_SIZE))
                die("pt occupancy: leaf at page %llx has %u entries but reads used=%d full=%d",
                    (unsigned long long) base, n, used, full);
            entries_seen += n;
        }
    }
    size_t counted = atomic_load_explicit(&mem->vm_entries, memory_order_relaxed);
    if (counted != entries_seen)
        die("pt occupancy: %zu entries in the page table but vm_entries is %zu",
            entries_seen, counted);
}

static bool mem_page_range_valid(struct mem *mem, page_t start, pages_t pages) {
    if (pages == 0)
        return true;
    if (start >= mem->page_limit)
        return false;
    return pages <= mem->page_limit - start;
}

static bool mem_can_mirror_host_page_protections(void) {
    // mprotect() works at host-page granularity. Guest page flags can only be
    // mirrored into host page protections when one guest page maps exactly one
    // host page. On iOS, host pages are commonly 16K while guest pages are 4K,
    // so the emulator must rely on guest page-table checks instead.
    return real_page_size == PAGE_SIZE;
}

static bool mem_host_page_mirroring_enabled(void) {
    static int enabled = -1;
    if (enabled == -1) {
        const char *forced = getenv("ISH_ENABLE_HOST_PAGE_MIRROR");
        const char *disabled = getenv("ISH_DISABLE_HOST_PAGE_MIRROR");
        if (forced != NULL && forced[0] != '\0' && forced[0] != '0') {
            enabled = 1;
        } else if (disabled != NULL && disabled[0] != '\0' && disabled[0] != '0') {
            enabled = 0;
        } else {
#if __APPLE__
            enabled = 0;
#else
            enabled = 1;
#endif
        }
    }
    return enabled == 1;
}

static bool mem_uses_host_page_mirroring(void) {
    return mem_can_mirror_host_page_protections() && mem_host_page_mirroring_enabled();
}

bool mem_host_page_mirroring_available(void) {
    return mem_uses_host_page_mirroring();
}

static void *mem_host_page_addr(struct pt_entry *entry) {
    if (entry == NULL || entry->data == NULL || entry->data->data == NULL)
        return NULL;
    void *data = (char *) entry->data->data + pt_offset(entry);
    return (void *) ((uintptr_t) data & ~(real_page_size - 1));
}

static size_t mem_host_page_index(struct pt_entry *entry) {
    if (entry == NULL || entry->data == NULL || entry->data->data == NULL)
        return 0;
    uintptr_t base = (uintptr_t) entry->data->data;
    uintptr_t addr = (uintptr_t) entry->data->data + pt_offset(entry);
    return (addr - base) / real_page_size;
}

// Debug bisect knob: keep mirroring "enabled" (host_page_prot tracking,
// requires_write_revalidate) but skip the actual host mprotect calls.
static bool mem_mirror_mprotect_disabled(void) {
    static int disabled = -1;
    if (disabled == -1) {
        const char *v = getenv("ISH_MIRROR_NO_MPROTECT");
        disabled = (v != NULL && v[0] != '\0' && v[0] != '0') ? 1 : 0;
    }
    return disabled == 1;
}

static int mem_mirror_host_page_protection(struct pt_entry *entry, int flags) {
    if (!mem_uses_host_page_mirroring())
        return 0;
    if (mem_mirror_mprotect_disabled())
        return 0;
    void *data = mem_host_page_addr(entry);
    if (data == NULL)
        return 0;
    uint8_t desired = P_READ;
    if (flags & P_WRITE)
        desired |= P_WRITE;
    if (entry->data->host_page_prot != NULL) {
        size_t idx = mem_host_page_index(entry);
        if (entry->data->host_page_prot[idx] == desired)
            return 0;
    }
    int prot = PROT_READ;
    if (flags & P_WRITE)
        prot |= PROT_WRITE;
    if (mprotect(data, real_page_size, prot) < 0)
        return errno_map();
    if (entry->data->host_page_prot != NULL) {
        size_t idx = mem_host_page_index(entry);
        entry->data->host_page_prot[idx] = desired;
    }
    return 0;
}

static int mem_ensure_host_writable(struct pt_entry *entry) {
    return mem_mirror_host_page_protection(entry, P_READ | P_WRITE);
}

// Lowest root index >= `from` whose pgdir_root entry has a chunk, read from the
// set-only bitmap so empty roots are skipped 64 at a time (one word, branch on
// zero) rather than probed one 8-byte pointer at a time across 32 KiB. Returns
// MEM_PGDIR_ROOT_SIZE when there is none.
static page_t mem_next_chunk_root(struct mem *mem, page_t from) {
    if (from >= MEM_PGDIR_ROOT_SIZE)
        return MEM_PGDIR_ROOT_SIZE;
    page_t w = from / 64;
    uint64_t bits = atomic_load_explicit(&mem->pgdir_root_bitmap[w], memory_order_acquire)
            & ~(((uint64_t) 1 << (from % 64)) - 1); // ignore roots below `from`
    while (bits == 0) {
        if (++w >= MEM_PGDIR_ROOT_SIZE / 64)
            return MEM_PGDIR_ROOT_SIZE;
        bits = atomic_load_explicit(&mem->pgdir_root_bitmap[w], memory_order_acquire);
    }
    return w * 64 + (page_t) __builtin_ctzll(bits);
}

// First mapped page >= `page`, or BAD_PAGE. Chunks come from the root bitmap,
// leaves with anything mapped in them from leaf_used, and the page from the
// leaf's own bitmap: empty space costs a word per 64 leaves, and an empty leaf
// -- leaves are immortal, so a process holds one for every 4 MiB it has ever
// mapped -- nothing at all.
static page_t mem_next_mapped_page(struct mem *mem, page_t page) {
    if (page >= mem->page_limit)
        return BAD_PAGE;
    page_t want_root = PGDIR_ROOT_INDEX(page);
    for (page_t root = mem_next_chunk_root(mem, want_root); root < MEM_PGDIR_ROOT_SIZE;
            root = mem_next_chunk_root(mem, root + 1)) {
        // Nothing at or beyond page_limit is mapped (a 32-bit address space only
        // populates root 0), so stop rather than walk the high directory.
        if (PGDIR_LEAF_BASE(root, 0) >= mem->page_limit)
            return BAD_PAGE;
        struct pt_directory_chunk *chunk =
            atomic_load_explicit(&mem->pgdir_root[root], memory_order_acquire);
        if (chunk == NULL)
            continue; // defensive: mem_pgdir_chunk_new publishes the chunk before setting the bit
        page_t mid = root == want_root ? PGDIR_MID_INDEX(page) : 0;
        for (mid = bitmap_next(chunk->leaf_used, MEM_PGDIR_MID_SIZE, mid, true);
                mid < MEM_PGDIR_MID_SIZE;
                mid = bitmap_next(chunk->leaf_used, MEM_PGDIR_MID_SIZE, mid + 1, true)) {
            page_t base = PGDIR_LEAF_BASE(root, mid);
            if (base >= mem->page_limit)
                return BAD_PAGE;
            struct pt_entry *entries =
                atomic_load_explicit(&chunk->leaves[mid], memory_order_acquire);
            if (entries == NULL)
                continue;
            // Only the page's own leaf starts part-way in; base > page elsewhere.
            page_t i = bitmap_next(pt_leaf_of(entries)->mapped, MEM_PTDIR_SIZE,
                    page > base ? page - base : 0, true);
            if (i < MEM_PTDIR_SIZE)
                return base + i < mem->page_limit ? base + i : BAD_PAGE;
        }
    }
    return BAD_PAGE;
}

// First page >= `page` with no entry, or page_limit if every page up to the
// limit is mapped. A run of full leaves is skipped on leaf_full, 64 leaves (256
// MiB) a word, so the end of a large mapping is found without looking at it.
static page_t mem_next_unmapped_page(struct mem *mem, page_t page) {
    while (page < mem->page_limit) {
        struct pt_directory_chunk *chunk = mem_pgdir_chunk_get(mem, page);
        if (chunk == NULL)
            return page;
        page_t root = PGDIR_ROOT_INDEX(page);
        page_t mid = bitmap_next(chunk->leaf_full, MEM_PGDIR_MID_SIZE,
                PGDIR_MID_INDEX(page), false);
        if (mid == MEM_PGDIR_MID_SIZE) {
            // Full to the end of the chunk; the next root starts where it ends.
            page = PGDIR_LEAF_BASE(root + 1, 0);
            continue;
        }
        page_t base = PGDIR_LEAF_BASE(root, mid);
        if (base > page)
            page = base;            // skipped a run of full leaves
        struct pt_entry *entries =
            atomic_load_explicit(&chunk->leaves[mid], memory_order_acquire);
        if (entries == NULL)
            break;                  // no leaf, nothing mapped: `page` is free
        page_t i = bitmap_next(pt_leaf_of(entries)->mapped, MEM_PTDIR_SIZE,
                page - base, false);
        if (i < MEM_PTDIR_SIZE) {
            page = base + i;
            break;
        }
        page = base + MEM_PTDIR_SIZE;   // the rest of this leaf is mapped
    }
    return page < mem->page_limit ? page : mem->page_limit;
}

// mmap_min_addr: Linux refuses to map anything under this (and advertises the
// same 65536 in /proc/sys/vm/mmap_min_addr, which fs/proc/sys.c already
// reports), specifically so that a NULL dereference always faults.
#define MEM_MIN_MAP_PAGE ((page_t) (65536 >> PAGE_BITS))
// How far below a MAP_GROWSDOWN region a single fault may extend it. Linux
// bounds this by RLIMIT_STACK measured from the stack top (8 MiB by default --
// see kernel/init.c's init_rlimits); this is a deliberately looser constant so
// that a guest that raises its stack limit and touches deep into a big frame
// still behaves, while a wild pointer far below the stack does not.
#define MEM_GROWSDOWN_MAX_PAGES ((page_t) ((32 * 1024 * 1024) >> PAGE_BITS))

// Linux keeps a gap between the stack and whatever is mapped below it --
// stack_guard_gap, 256 pages, enforced by expand_downwards():
//
//     if (address - prev->vm_end < stack_guard_gap) return -ENOMEM;
//
// The bound above is on the DISTANCE TO THE NEIGHBOUR ABOVE, and a runaway
// recursion never trips it: each fault lands one page below the page the last
// fault mapped, so the gap is always one page and growth is always allowed.
// Nothing then stops the stack descending until it reaches whatever is mapped
// beneath it -- and at that point it does not fault at all. Those pages are
// present and writable, so the frames simply land IN the neighbouring mapping
// and quietly destroy it.
//
// On a 64-bit guest that costs nothing: exec leaves at least 128 MiB of
// nothing below the stack (guest_vm_layout_64). On i386 the address space is 4 GiB and
// crowded: the stack starts just under 0xffffe000 and musl's thread block sits
// around 0xf7ffc000, ~134 MiB below. gnulib's "checking for working
// sigaltstack" probe recurses without bound to provoke a stack overflow, and
// AOK walked the stack straight through that thread block. The SIGSEGV, when
// it finally came, was delivered correctly onto the alternate stack -- and the
// handler died on its first libc call, because the thread pointer it needed
// had been overwritten by the recursion. Measured: %gs:0 read 0xf7ffcc64
// before the fault and 0x00400080 inside the handler.
//
// That is what took AOK-Workstation down during a Buildroot build (issue #521): the
// probe is the first thing in a gnulib configure that overflows a stack on
// purpose, and every package configured after it inherited the crash.
#define MEM_STACK_GUARD_GAP_PAGES ((page_t) ((1024 * 1024) >> PAGE_BITS))

static page_t next_mapped_page_with_reservation(struct mem *mem, page_t page);

// May this unmapped page be materialized by extending a MAP_GROWSDOWN region
// (i.e. the stack) down onto it?
//
// Linux only extends a growsdown VMA for a fault *close below* it:
// expand_downwards() refuses anything under mmap_min_addr, and anything more
// than RLIMIT_STACK below the stack. iSH had no bound at all -- any unmapped
// page whose next mapped neighbour *anywhere* above it happened to be
// growsdown was mapped on demand. That was catastrophic in the 64-bit guest
// layouts, where the stack was then (at ~4 GiB) the LOWEST mapping in the
// address space, with the executable and every library far above it: every
// address below the stack -- the whole NULL page included -- silently
// allocated zero-filled memory instead of faulting. A guest NULL dereference
// read zeros and a guest NULL store SUCCEEDED, so instead of an immediate,
// obvious SIGSEGV at the offending instruction the guest wandered on with
// corrupted state and crashed somewhere else entirely.
//
// Found from a foot(1) render-worker crash on device: foot passed a NULL
// pixman_image_t to pixman_image_fill_rectangles(), and rather than faulting
// on the first field read, _pixman_image_validate() read a stale
// non-NULL "transform" out of the auto-mapped NULL page (written earlier by
// some other NULL store) and faulted three loads later on a garbage pointer,
// with nothing in the report pointing back at the actual NULL.
static bool mem_growsdown_allowed(struct mem *mem, page_t page) {
    if (page < MEM_MIN_MAP_PAGE)
        return false;
    page_t p = mem_next_mapped_page(mem, page + 1);
    if (p == BAD_PAGE || p >= mem->page_limit)
        return false;
    if (p - page > MEM_GROWSDOWN_MAX_PAGES)
        return false;
    struct pt_entry *next = mem_pt(mem, p);
    if (next == NULL || !(next->flags & P_GROWSDOWN))
        return false;

    // ...the stack may not grow past RLIMIT_STACK, which is Linux's other
    // half of this test:
    //
    //     if (size > rlimit(RLIMIT_STACK)) return -ENOMEM;   // size = vm_end - address
    //
    // Without it the guard gap alone bounds the stack by WHERE ITS NEIGHBOUR
    // HAPPENS TO BE, which on a 64-bit guest is nowhere near. Measured on an
    // otherwise idle arm64 guest: a runaway recursion drove the emulator to
    // 1.42 GB of resident memory before the descent reached anything, and on
    // an iPad that is not a fault, it is the app being killed by jetsam.
    // Linux would have stopped the same program at the default 8 MB. So this
    // is not only conformance -- it is what stops any guest program with an
    // unbounded recursion from taking the whole app down with it.
    //
    // The limit is each mapping's own. The main stack's top is recorded. One
    // mmap(MAP_GROWSDOWN) made is measured, which its pages being without holes
    // (mem_map_growsdown_group fills them) makes a walk up from the lowest, no
    // further than the limit.
    page_t stack_limit = atomic_load(&mem->stack_limit_pages);
    if (next->flags & P_GROWSMAPPED) {
        // Memory only reserved is a mapping too, and the next one above.
        if (next_mapped_page_with_reservation(mem, page + 1) != p)
            return false;
        if (stack_limit != 0) {
            page_t top = p + 1;
            struct pt_entry *entry;
            while (top - page <= stack_limit && top < mem->page_limit &&
                    (entry = mem_pt(mem, top)) != NULL && (entry->flags & P_GROWSMAPPED))
                top++;
            if (top - page > stack_limit)
                return false;
        }
    } else if (stack_limit != 0 && mem->stack_top != 0 && page < mem->stack_top &&
            mem->stack_top - page > stack_limit)
        return false;

    // ...and a LOCKED stack may not grow past RLIMIT_MEMLOCK, the third test
    // Linux makes (acct_stack_growth's mlock_future_ok, which CAP_IPC_LOCK
    // skips): the growth is the pages from here up to the stack, all of them
    // locked once it is made. MEASURED on 6.12: after mlockall(MCL_CURRENT)
    // under a limit just above VmSize, a deep recursion is killed by SIGSEGV.
    // Only a stack mlock reached pays for the question.
    if (next->locked) {
        page_t memlock = atomic_load(&mem->memlock_limit_pages);
        if (memlock != MEM_MEMLOCK_UNLIMITED && !current_capable(CAP_IPC_LOCK_) &&
                mem_locked_page_count(mem) + (size_t) (p - page) > (size_t) memlock)
            return false;
    }

    // ...and nothing may occupy the guard gap below the page being claimed.
    // A neighbour inside the gap means this fault is the stack arriving at its
    // floor, and refusing it is what turns a silent descent into another
    // mapping into the SIGSEGV the guest is entitled to.
    //
    // The stack's OWN pages do not count as that neighbour, which is the
    // clause Linux spells out as !(prev->vm_flags & VM_GROWSDOWN). They turn
    // up here whenever a frame with a large local skips over a page on its way
    // down: the jumped-over page faults later with already-grown stack sitting
    // just below it, and refusing to fill that hole would kill a program doing
    // nothing wrong. Measured, before this clause existed: a plain `gcc
    // hello.c` died at page 0xffffb with the stack's own 0xffffa one page
    // under it.
    //
    // Hence a walk rather than a single lookup -- but one that costs a single
    // lookup in the ordinary case. The gap below a growing stack is empty, so
    // the first probe returns either BAD_PAGE or a page above `page` and the
    // loop breaks immediately; only hole-filling iterates, and only past the
    // few stack pages actually below the hole. The scan skips whole
    // unallocated page-table leaves, so an empty gap is not walked page by
    // page, and the loop is bounded by the gap regardless.
    //
    // ...with_reservation, not the bare page-table scan: a lazy anonymous
    // reservation and the brk headroom hold address space with no page-table
    // entries behind them. Growing the stack into either would map pages that
    // are already spoken for -- and a page both mapped and reserved is exactly
    // the state the lazy-mapping invariant forbids.
    page_t gap_bottom = page > MEM_STACK_GUARD_GAP_PAGES + MEM_MIN_MAP_PAGE
        ? page - MEM_STACK_GUARD_GAP_PAGES
        : MEM_MIN_MAP_PAGE;
    page_t scan = gap_bottom;
    while (scan < page) {
        page_t occupied = next_mapped_page_with_reservation(mem, scan);
        if (occupied == BAD_PAGE || occupied >= page)
            break;                      // open space the rest of the way down
        struct pt_entry *entry = mem_pt(mem, occupied);
        // A reservation has no page-table entry behind it and is never the
        // stack, so a NULL here is a blocker rather than something to skip.
        if (entry == NULL || !(entry->flags & P_GROWSDOWN))
            return false;
        scan = occupied + 1;
    }
    return true;
}

void mem_init(struct mem *mem) {
    mem->pgdir_root = calloc(MEM_PGDIR_ROOT_SIZE, sizeof(*mem->pgdir_root));
    if (mem->pgdir_root == NULL)
        die("calloc pgdir_root failed");
    mem->pgdir_root_bitmap = calloc(MEM_PGDIR_ROOT_SIZE / 64, sizeof(*mem->pgdir_root_bitmap));
    if (mem->pgdir_root_bitmap == NULL)
        die("calloc pgdir_root_bitmap failed");
    // (Cleared for the reason mem->lazy is, below: these are the parent's.)
    mem->leaf_slabs = NULL;
    mem->leaves_left = 0;
    mem->page_limit = MEM_DEFAULT_PAGE_LIMIT;
    mem->mmap_floor = MEM_DEFAULT_MMAP_FLOOR;
    mem->mmap_ceiling = MEM_DEFAULT_MMAP_CEILING;
    // MUST be cleared here. mm_copy does `*new_mm = *mm` -- a whole-struct
    // copy -- and then calls this on the child, so without it the child starts
    // with the parent's reservations. pt_copy_on_write gives it the ones it is
    // to have (mem_lazy_fork) and real entries for the shared ones, and a
    // range that is both mapped AND reserved is re-materialised over the
    // copied pages by a later fault. That broke every fork-heavy workload --
    // the e2e suite's gcc step first.
    memset(mem->lazy, 0, sizeof(mem->lazy));
    mem->lazy_count = 0;
    // mm_copy copies these for itself (mem_copy_seals).
    mem->sealed = NULL;
    mem->sealed_count = 0;
    // Same mm_copy reason as mem->lazy: a child would otherwise start its first
    // eviction sweep wherever the parent's had got to. Harmless, unlike the
    // reservations above, but this struct's rule is that nothing is inherited
    // by accident.
    mem->swap_hand = 0;
    // And the usage counters: a fork's copy counts the entries it gives the
    // child, and the child's peaks start from there, as Linux's do.
    atomic_init(&mem->vm_entries, 0);
    atomic_init(&mem->rss_pages, 0);
    atomic_init(&mem->vm_hwm, 0);
    atomic_init(&mem->rss_hwm, 0);
    atomic_init(&mem->anon_pages, 0);
    atomic_init(&mem->anon_hwm, 0);
    // ...and a fork's child holds no locks at all: Linux clears VM_LOCKED on
    // every VMA it copies (MEASURED: the child's VmLck is 0 and its copy of a
    // locked mapping has no "lo"). pt_copy_on_write gives the child unlocked
    // entries, so the count starts, and stays, at what it gives: 0.
    atomic_init(&mem->locked_pages, 0);
    for (unsigned c = 0; c < MEM_PAGE_CLASSES; c++)
        atomic_init(&mem->class_entries[c], 0);
    atomic_init(&mem->pt_bytes, 0);
    // Same reason as mem->lazy above: mm_copy copies the whole struct and then
    // calls this on the child, so an inherited pointer here would be a double
    // free of the parent's array and a double close of its descriptors.
    mem->deferred_fds = NULL;
    mem->deferred_count = mem->deferred_cap = 0;
    pthread_mutex_init(&mem->deferred_lock, NULL);
    // Cleared for the same mm_copy reason as the two above, and restored by
    // mm_copy immediately after this returns -- see mem_set_stack_bounds.
    mem->stack_top = 0;
    atomic_init(&mem->stack_limit_pages, 0);
    atomic_init(&mem->memlock_limit_pages, MEM_MEMLOCK_UNLIMITED);
    atomic_init(&mem->quiesce_requested, 0);
    pthread_mutex_init(&mem->quiesce_park_lock, NULL);
    pthread_cond_init(&mem->quiesce_park_cond, NULL);
    mem->mmu.ops = &mem_mmu_ops;
    mem->mmu.requires_write_revalidate = mem_uses_host_page_mirroring() ||
        arm64_watch_enabled() ||
        // Debug bisect knob: force the JIT write slow path even with
        // mirroring off, to separate its effect from the mprotect mirroring.
        (getenv("ISH_FORCE_WRITE_REVALIDATE") != NULL);
#if ENGINE_JIT
    mem->mmu.jit = jit_new(&mem->mmu);
#endif
    // Seed each new address space with a unique change id so a per-thread TLB
    // flushes even if malloc reuses the same mmu address after exec/exit. The
    // id goes in the high 32 bits: the count then climbs from there by one per
    // change, so two address spaces' counts meet only after 2^32 changes. With
    // consecutive ids as the seed they met all the time -- A seeded 100 with 50
    // changes and B seeded 105 with 45 both read 150 -- and a B at A's old
    // address kept A's TLB entries (tlb_refresh compares only mmu and count).
    atomic_store_explicit(&mem->mmu.changes,
            atomic_fetch_add_explicit(&next_mem_change_id, 1, memory_order_relaxed) << 32,
            memory_order_relaxed);
    wrlock_init(&mem->lock);
    pthread_mutex_init(&mem->pt_alloc_lock, NULL);
    strlcpy(mem->lock.lname, "mem", sizeof(mem->lock.lname));
    atomic_store_explicit(&mem->reference.count, 0, memory_order_relaxed);
    mem->reference.ready_to_be_freed = false;
}

void mem_destroy(struct mem *mem) {
#if ENGINE_JIT
    // First: a forked child copying one of this jit's blocks reads these page
    // tables under its own lock, which this waits for (jit_fork).
    jit_lineage_detach(mem->mmu.jit);
#endif
    write_lock(&mem->lock);
#if ENGINE_JIT
    // Hold this across both the invalidation sweep below and jit_free --
    // dropping it in between would reopen the exact race it exists to close.
    // See jit_teardown_lock's comment for why full-teardown invalidation
    // needs this and ordinary partial munmap doesn't.
    //
    // Deliberately NEVER unlocked: jit_free frees the jit struct (the lock
    // lives inside it), so an unlock after jit_free is a use-after-free --
    // observed as an abort in jit_teardown_unlock on device, faulting at
    // jit + jetsam_lock's offset inside recycled memory. The pre-teardown-
    // lock code had the same "die locked" shape (jit_free acquired the
    // write lock and freed while holding it); by mem_destroy time the mm
    // refcount is zero, so no thread can legitimately be waiting on it.
    (void) jit_teardown_lock(mem->mmu.jit);
#endif
    pt_unmap_always(mem, 0, mem->page_limit);
    // The parked closes have to run somewhere, and this is the last chance:
    // nothing else will ever unlock this mem (the write lock above and the
    // JIT teardown lock are both deliberately never released -- see their
    // comments), so the usual drain in mem_write_unlock_with_pokes cannot
    // happen. Holding those locks across the closes is harmless here for the
    // reason they are held at all: this runs when the mm's refcount has hit
    // zero, so no thread can still be using this address space.
    //
    // What is NOT harmless is waiting forever. A ->close reached from here
    // may be a FUSE flush, and whatever would have answered it -- if it was a
    // thread of this process -- is already gone. mm_teardown makes that wait
    // bounded; `exiting` alone would not, because execve reaches here with
    // the task very much alive.
    bool saved_teardown = current != NULL && current->mm_teardown;
    if (current != NULL)
        current->mm_teardown = true;
    mem_close_deferred_fds(mem);
    if (current != NULL)
        current->mm_teardown = saved_teardown;
    pthread_mutex_destroy(&mem->deferred_lock);

#if ENGINE_JIT
    jit_free(mem->mmu.jit);
#endif
    for (page_t root = mem_next_chunk_root(mem, 0); root < MEM_PGDIR_ROOT_SIZE;
            root = mem_next_chunk_root(mem, root + 1)) {
        struct pt_directory_chunk *chunk =
            atomic_load_explicit(&mem->pgdir_root[root], memory_order_acquire);
        if (chunk == NULL)
            continue;
        free(chunk);
    }
    for (struct pt_leaf_slab *slab = mem->leaf_slabs, *next; slab != NULL; slab = next) {
        next = slab->next;
        munmap(slab, sizeof(*slab));
    }
    mem->leaf_slabs = NULL;
    free(mem->pgdir_root);
    mem->pgdir_root = NULL;
    free(mem->pgdir_root_bitmap);
    mem->pgdir_root_bitmap = NULL;
    free(mem->sealed);
    mem->sealed = NULL;

    write_unlock_and_destroy(&mem->lock);
    pthread_mutex_destroy(&mem->pt_alloc_lock);
    pthread_mutex_destroy(&mem->quiesce_park_lock);
    pthread_cond_destroy(&mem->quiesce_park_cond);
}

void mem_set_page_limit(struct mem *mem, page_t limit) {
    if (limit > MEM_MAX_PAGE_LIMIT)
        limit = MEM_MAX_PAGE_LIMIT;
    mem->page_limit = limit;
}

void mem_set_mmap_window(struct mem *mem, page_t floor, page_t ceiling) {
    mem->mmap_floor = floor;
    mem->mmap_ceiling = ceiling;
}

// Records the main stack's extent, for the RLIMIT_STACK half of
// mem_growsdown_allowed. `limit_bytes` is RLIMIT_STACK's soft limit, with
// RLIM_INFINITY passed as 0 by the caller to mean "no rlimit bound" -- the
// guard gap still applies in that case. A `top` of 0 leaves the recorded top
// alone, so setrlimit can update the limit without knowing the layout.
void mem_set_stack_bounds(struct mem *mem, page_t top, uint64_t limit_bytes) {
    if (top != 0)
        mem->stack_top = top;
    atomic_store(&mem->stack_limit_pages, (page_t) (limit_bytes >> PAGE_BITS));
}

void mem_set_memlock_limit(struct mem *mem, uint64_t limit_bytes, bool unlimited) {
    atomic_store(&mem->memlock_limit_pages,
                 unlimited ? MEM_MEMLOCK_UNLIMITED : (page_t) (limit_bytes >> PAGE_BITS));
}

static struct pt_entry *mem_pt_new(struct mem *mem, page_t page) {
    if (page >= mem->page_limit)
        return NULL;
    struct pt_entry *entries = mem_pt_leaf_new(mem, page);
    if (entries == NULL)
        return NULL;
    return &entries[PGDIR_LEAF_INDEX(page)];
}

struct pt_entry *mem_pt(struct mem *mem, page_t page) {
    struct pt_entry *entry = mem_pt_raw(mem, page);
    if (entry == NULL || entry->data == NULL)
        return NULL;
    return entry;
}

// Reverse-map a host address that faulted during JIT execution back to the
// guest address it backs. Walks the address space's page table looking for the
// mapped guest page whose host backing range [data->data+offset, +PAGE_SIZE)
// contains host_addr; on success stores the guest address in *guest_out.
//
// Safe to call from a host signal / Mach-exception handler: it takes no locks
// and only performs the same atomic page-table loads the lockless proc/maps
// walkers already use. The fault this exists to translate -- a store to a
// past-EOF page of a file-backed mapping whose backing file was truncated --
// never mutates iSH's page table (only the host file shrinks), so the faulting
// entry is stable while we search for it.
bool mem_host_addr_to_guest(struct mem *mem, void *host_addr, guest_addr_t *guest_out) {
    if (mem == NULL || host_addr == NULL)
        return false;
    uintptr_t target = (uintptr_t) host_addr;
    for (page_t page = 0; page < mem->page_limit; mem_next_page(mem, &page)) {
        struct pt_entry *entry = mem_pt(mem, page);
        if (entry == NULL || entry->data == NULL || entry->data->data == NULL)
            continue;
        uintptr_t base = (uintptr_t) entry->data->data + pt_offset(entry);
        if (target >= base && target < base + PAGE_SIZE) {
            *guest_out = ((guest_addr_t) page << PAGE_BITS) + (target - base);
            return true;
        }
    }
    return false;
}

#include "emu/memory/accounting.inc"

#include "emu/memory/mlock.inc"

#include "emu/memory/lazy.inc"

#include "emu/memory/seal.inc"

#include "emu/memory/ownership.inc"

int pt_map(struct mem *mem, page_t start, pages_t pages, void *memory, size_t offset, unsigned flags) {
    if (!mem_page_range_valid(mem, start, pages))
        return _ENOMEM;
    if (memory == MAP_FAILED)
        return errno_map();

    // Anything mapped here stops being a lazy reservation, or the range ends
    // up BOTH mapped and reserved -- and a later fault elsewhere in that
    // reservation would re-materialise over these pages with the
    // reservation's original flags.
    //
    // That is exactly how the JVM died: it reserves its heap PROT_NONE and
    // commits sub-ranges with MAP_FIXED PROT_READ|WRITE, and a subsequent
    // fault reset those committed pages to PROT_NONE. The crash log said
    // SEGV_ACCERR -- mapped, wrong permission -- which is what pointed here.
    //
    // The materialise branch re-enters pt_map exactly once: it clears the
    // reservation before mapping, so the inner call finds nothing to drop.
    if (mem->lazy_count != 0 && !mem_lazy_drop(mem, start, start + pages))
        mem_lazy_materialize_range(mem, start, start + pages);

    // If this fails, the munmap in pt_unmap would probably fail.
    assert(memory == NULL || (uintptr_t) memory % real_page_size == 0);

    struct data *data = malloc(sizeof(struct data));
    if (data == NULL)
        return _ENOMEM;
    *data = (struct data) {
        .data = memory,
        .size = pages * PAGE_SIZE + offset,
        .shared_key = 0,
        .cache_entry = NULL,
        // Where the first page is, for data_file_offset: the caller that makes
        // this a file mapping sets file_offset to that page's file offset.
        .map_offset = offset,

#if LEAK_DEBUG
        .pid = current ? current->pid : 0,
        .dest = start << PAGE_BITS,
#endif
    };
    if (mem_uses_host_page_mirroring() && memory != NULL) {
        size_t host_pages = (data->size + real_page_size - 1) / real_page_size;
        data->host_page_prot = malloc(host_pages);
        if (data->host_page_prot == NULL) {
            free(data);
            return _ENOMEM;
        }
        // 0 = unknown: the memory arriving here does NOT have a uniform host
        // protection -- anonymous maps are PROT_READ|PROT_WRITE but
        // host_fd_mmap file maps carry the guest's (often read-only)
        // protection. This array only exists to skip redundant mprotects, so
        // seed it with a value that can never match a real request and let
        // the first mem_mirror_host_page_protection call set the truth.
        // (Seeding P_READ|P_WRITE made mem_ensure_host_writable skip the
        // mprotect that would have actually granted write on a read-only
        // file mapping, leaving the guest to fault forever on a page its
        // own page tables call writable.)
        memset(data->host_page_prot, 0, host_pages);
    }
    // One byte per host frame, counting the entries that point into it -- see
    // struct data::frame_refs. Allocated for anything that has host memory to
    // release; NULL for an unbacked PROT_NONE reservation, which never can, and
    // where "unknown" is also the right answer.
    //
    // A failure here is NOT an mmap failure. host_page_prot above is different:
    // its absence would silently mis-mirror protections. frame_refs' absence
    // only makes the mapping unevictable, so failing the guest's mmap over it
    // would trade a small feature for a large one.
    if (memory != NULL) {
        size_t frames = mem_frame_count(data->size);
        data->frame_refs = calloc(frames, 1);
        // The frame's own record of where its bytes are. All-zero IS the
        // correct initial state, because SWAP_SLOT_NONE is 0 and the allocator
        // never hands out slot 0 -- so calloc alone says "every frame of this
        // mapping is in host memory", with no loop over the frames on a path
        // that runs whether or not swap is ever enabled.
        data->frame_slot = calloc(frames, sizeof(*data->frame_slot));
        data->frame_wait = calloc(frames, sizeof(*data->frame_wait));
        // They are used together and are meaningless apart: frame_refs says a
        // frame may be released, frame_slot says where its bytes went, and
        // frame_wait when it may go. Some of them is worse than none, so a
        // partial allocation drops all and the mapping is simply never evicted.
        if (data->frame_refs == NULL || data->frame_slot == NULL || data->frame_wait == NULL) {
            free(data->frame_refs);
            free(data->frame_slot);
            free(data->frame_wait);
            data->frame_refs = NULL;
            data->frame_slot = NULL;
            data->frame_wait = NULL;
        }
    }

    if (PGOFFSET(offset) != 0 || (offset >> PAGE_BITS) + pages > UINT32_MAX)
        die("pt_map: %llu pages at %#zx of their data", (unsigned long long) pages, offset);

    // Allocate every page-table leaf the range needs BEFORE publishing a single
    // entry. This is what makes the loop below infallible, and it is the last
    // thing in this function that can fail.
    //
    // Publication has to be infallible rather than reversible, because a
    // rollback that unpublished entries would break the safety argument the
    // pure-growth mmap fast path rests on. mem_growth_lock (kernel/mmap.c)
    // holds only pt_alloc_lock and the mem READ lock, so the sibling threads
    // keep running and keep resolving guest addresses through this page table
    // while pt_map runs; what makes that safe is stated there, and it is that
    // growth only ever publishes new chunks and entries and frees nothing.
    // Removing an entry already published would violate exactly that: a sibling
    // can have resolved it into a host pointer a microsecond earlier, and
    // pt_map_nothing munmaps the host range on the error return. The sibling
    // would not even be told to re-resolve, because emu/tlb.h only flushes a
    // cached translation when mmu.changes moves. (The pre-change code was safe
    // here only because it leaked: it left the entries published and munmapped
    // nothing.)
    //
    // Allocating leaves is the one page-table mutation that path already
    // permits. Leaves and chunks are immortal -- mem_destroy is the only place
    // in this file that frees one -- and mem_pt_leaf_new hands back an existing
    // leaf instead of replacing it, so this pre-pass is idempotent and the
    // mem_pt_new below is just a re-fetch. An empty leaf left behind when this
    // fails is harmless: the bitmaps are set-only and every walker already
    // tolerates an all-NULL leaf.
    //
    // One call per LEAF, not per page: mem_pt_new allocates the whole
    // 1024-entry leaf at once, so touching every page here would add a third
    // page-table descent per page to a loop that already does two, for no
    // effect after the first page of each leaf. A 1 GiB anonymous mmap is
    // 262144 pages and 256 leaves.
    for (page_t page = start; page < start + pages;
            page = (page | (MEM_PTDIR_SIZE - 1)) + 1) {
        if (mem_pt_new(mem, page) == NULL) {
            // Nothing was published, so this is the complete teardown: fd, name
            // and cache_entry are filled in by the caller only AFTER a
            // successful return, and `memory` stays the caller's (see the
            // ownership contract in emu/memory.h). host_page_prot in particular
            // was leaked by the old rollback, which called free(data) alone.
            free(data->host_page_prot);
            free(data->frame_refs);
            free(data->frame_slot);
            free(data->frame_wait);
            free(data);
            return _ENOMEM;
        }
    }

    // Ownership site 1 of 6. Before the publication loop, not inside it: `data`
    // is still a local nothing else can reach, so this needs no lock (see
    // data_owner_init), and the loop below cannot fail -- every allocation this
    // function can fail on is already done.
    data_owner_init(data, mem, offset, pages);

    // The pages published so far, [pending, page), are counted and given their
    // occupancy bits in bulk: after the loop, and before a nested unmap, which
    // reads the bitmaps and must find them exact.
    page_t pending = start;
    for (page_t page = start; page < start + pages; page++) {
        if (mem_pt(mem, page) != NULL) {
            mem_entries_published(mem, flags, page - pending);
            mem_pt_occupy_range(mem, pending, page - pending);
            pending = page;
            pt_unmap(mem, page, 1);
        }
        data->refcount++;
        // Cannot be NULL: both of mem_pt_new's failure conditions are already
        // excluded. The page is below page_limit, because mem_page_range_valid
        // checked the whole range at the top and page_limit is set once when
        // the mm is created (kernel/mmap.c, mm_new/mm_copy) and never moves.
        // And its leaf exists, because the pre-pass allocated one per leaf and
        // nothing frees a leaf while the mem is alive -- the pt_unmap just
        // above releases entries, never the leaf that holds them.
        struct pt_entry *pt = mem_pt_new(mem, page);
        // Not an assert: assert compiles out under NDEBUG, and the comment
        // above is a list of invariants a future change could break. A release
        // build that broke one would get a NULL dereference on the next line
        // instead of a diagnosable stop naming the page.
        if (pt == NULL)
            die("pt_map: leaf vanished at page %llx after the pre-pass allocated it",
                (unsigned long long) page);
        // The state is reset EXPLICITLY, which docs/simulated_swap_plan.md
        // section 3.3 requires and which the gate prototype did not do. A leaf
        // is made once and never freed (nothing below mem_destroy frees
        // one), so a pt_entry is a slot that gets REUSED: unmap a page that had
        // been evicted, map something new at the same guest address, and the
        // fresh page would inherit PT_SWAPPED and read as absent to every
        // engine at once. mem_pt_del clears it too; both, because this one is
        // the invariant the entry is published with and that one is the
        // invariant an unmapped entry rests at.
        // A fresh page starts hot: it was just mapped because something wants
        // it, and a leaf is reused, so an inherited age would let the very next
        // sweep evict a page the guest has not touched once.
        // Hot for the clock, but not in the resident set: mapped is not used.
        __atomic_store_n(&pt->state, PT_ACCESSED, __ATOMIC_RELAXED);
        // NOT pt->locked: the entry is empty here, and an empty entry's lock is
        // always 0 (mem_pt_del takes it off with the page; a new leaf is
        // calloc'd), which is the unlocked a new mapping starts with. Storing
        // the 0 anyway would race: on the growth fast path a sibling's
        // mlockall walks entries under the read lock, and could lock this one
        // -- counting it in mem->locked_pages -- between seeing `data` and the
        // store landing, which would then wipe the lock and leave the count one
        // too high for good. A caller that makes a mapping locked (MCL_FUTURE,
        // a copy of a locked page) says so afterwards, via mem_pt_set_lock.
        pt->data = data;
        pt_set_offset(pt, ((page - start) << PAGE_BITS) + offset);
        pt->flags = flags;
    }
    // Every entry in the range was empty: the loop unmapped any that was not.
    // So every one of them is newly mapped, for the counters and the bitmaps.
    mem_entries_published(mem, flags, start + pages - pending);
    mem_pt_occupy_range(mem, pending, start + pages - pending);
    mem_note_vm_peak(mem);
    mem_changed(mem);
    mem_pt_occupancy_verify(mem);
    return 0;
}

int pt_unmap(struct mem *mem, page_t start, pages_t pages) {
    if (!mem_page_range_valid(mem, start, pages))
        return -1;
    if (!mem_range_is_mapped(mem, start, pages))
        return -1;
    return pt_unmap_always(mem, start, pages);
}

// ISH_MEM_QUARANTINE=1: when guest page data is released, mprotect it
// PROT_NONE and keep the address range, instead of munmapping it.
//
// This exists because of how the failure looks WITHOUT it. Task threads take
// their 4 MB stacks from the same host arena this memory goes back to
// (kernel/task.c, pthread_attr_setstacksize), so a page AOK unmaps can come
// straight back as the next thread's `_pthread` struct. A write through a
// mem_ptr() result that outlived its mapping therefore does not fault -- it
// quietly overwrites a live thread's bookkeeping, and the bill arrives later,
// on a different thread, inside pthread_exit. See the pread_stack_thread_race
// entry in docs/TODO.md for the crash report that led here.
//
// With the knob on, that write faults at the instruction that makes it, while
// the guilty frames are still on the stack. It leaks address space by design,
// so it is for a debugging run and nothing else.
static bool mem_quarantine_freed_pages(void) {
    static int enabled = -1;
    if (enabled < 0) {
        const char *v = getenv("ISH_MEM_QUARANTINE");
        enabled = (v != NULL && *v != '\0' && *v != '0') ? 1 : 0;
    }
    return enabled == 1;
}

// Core of pt_unmap_always, without the jetsam_lock exclusion -- callers that
// already know no sibling thread can be executing JIT code in `mem` (e.g.
// mm_copy building a brand-new, not-yet-started child mm; see
// pt_copy_on_write) can use this directly to avoid a lock acquire/release
// per page. Callers for a live, potentially-multithreaded mem must go
// through pt_unmap_always instead.
// Park a descriptor for mem_close_deferred_fds. See struct mem's deferred_fds.
//
// The drain happens at the next mem_write_unlock_with_pokes, or at
// mem_destroy, whichever comes first -- so a descriptor parked by a path that
// releases the write lock some other way (the COW break in mem_ptr upgrades
// and downgrades in place, and cannot drain while still holding the read
// lock) waits for the process's next address-space change. That is a delayed
// close, never a lost one: teardown always drains.
static void mem_defer_fd_close(struct mem *mem, struct fd *fd) {
    pthread_mutex_lock(&mem->deferred_lock);
    if (mem->deferred_count == mem->deferred_cap) {
        unsigned cap = mem->deferred_cap == 0 ? 4 : mem->deferred_cap * 2;
        struct fd **grown = realloc(mem->deferred_fds, cap * sizeof(*grown));
        if (grown == NULL) {
            // Out of memory for a four-pointer array means the process is
            // finished anyway. Close it here rather than leak the descriptor;
            // the hang this defers is the lesser risk at that point.
            pthread_mutex_unlock(&mem->deferred_lock);
            fd_close(fd);
            return;
        }
        mem->deferred_fds = grown;
        mem->deferred_cap = cap;
    }
    mem->deferred_fds[mem->deferred_count++] = fd;
    pthread_mutex_unlock(&mem->deferred_lock);
}

void mem_close_deferred_fds(struct mem *mem) {
    // Take the whole list before closing anything: a ->close can itself unmap
    // (a filesystem freeing a mapping of its own), and would otherwise be
    // appending to the array being walked.
    pthread_mutex_lock(&mem->deferred_lock);
    struct fd **fds = mem->deferred_fds;
    unsigned count = mem->deferred_count;
    mem->deferred_fds = NULL;
    mem->deferred_count = mem->deferred_cap = 0;
    pthread_mutex_unlock(&mem->deferred_lock);
    for (unsigned i = 0; i < count; i++)
        fd_close(fds[i]);
    free(fds);
}

// The last page-table entry of a mapping has gone: give the host memory back
// and free the struct.
static void data_destroy(struct mem *mem, struct data *data) {
    // First, while the host range is still this mapping's: an ftruncate in
    // another process maps the secret memory into every range it has listed.
    if (data->secret != NULL)
        memfd_secret_unmapped(data->secret);
    if (data->data != NULL) {
        if (mem_quarantine_freed_pages()) {
            // Debug mode: keep the range reserved and make it fault rather
            // than handing it back. See the helper above.
            if (mprotect(data->data, data->size, PROT_NONE) != 0)
                die("quarantine mprotect(%p, %lu) failed: %s",
                    data->data, data->size, strerror(errno));
        } else {
            int err = munmap(data->data, data->size);
            if (err != 0)
                die("munmap(%p, %lu) failed: %s", data->data, data->size, strerror(errno));
        }
    }
    if (data->fd != NULL) {
        // The last reference to this mapping is going away; if it was holding
        // a memfd's write seal off, stop holding it.
        if (data->packet_ring)
            packet_unmapped(data->fd);
        if (data->memfd_shared_mapped)
            memfd_mapping_released(data->fd);
        // NOT fd_close: this runs under the address-space write lock with the
        // other threads quiesced, and a ->close may block on one of them. See
        // struct mem's deferred_fds.
        mem_defer_fd_close(mem, data->fd);
    }
    mmap_cache_unregister(data->cache_entry);
    // Every frame of this mapping that was still out has just lost its last
    // page-table entry, so nothing can ever fault it back. Its slot would
    // otherwise be leaked for the life of the process -- and the slot pool is a
    // fixed size the user chose, so leaking there is a pager that quietly stops
    // being able to evict.
    if (data->frame_slot != NULL) {
        size_t frames = mem_frame_count(data->size);
        for (size_t f = 0; f < frames; f++) {
            uint32_t slot = atomic_load_explicit(&data->frame_slot[f],
                    memory_order_relaxed);
            if (slot != SWAP_SLOT_NONE)
                swap_slot_free(slot);
        }
    }
    free(data->host_page_prot);
    free(data->frame_refs);
    free(data->frame_slot);
    free(data->frame_wait);
    free(data);
}

// Settle one run of unmapped entries: release their ownership record, then drop
// their refcount references, and tear the mapping down if that was the last of
// them.
//
// THE ORDER IS THE WHOLE POINT, and getting it wrong is a use-after-free that
// only a shared mapping can reach. `refcount` is what keeps `data` alive, and a
// run holds `pages` of those references until this runs -- so the record must
// be settled BEFORE they are given up. Dropping them first leaves a window in
// which ANOTHER address space's unmap of the same struct data takes the count
// to zero and frees it, and this thread then reads a freed struct.
//
// MEASURED: with the release deferred past the decrement, the arm64 regression
// suite died 6 times in 20 in mem_break_cow_group -> pt_map -> pt_unmap with a
// corrupted malloc freelist; under guard malloc the same run faults directly in
// data_owner_release on the freed struct. HEAD and the uncoalesced version are
// 0 in 20.
static void data_unmap_run_settle(struct data_owner_run *run, struct mem *mem) {
    if (run->pages == 0)
        return;
    struct data *data = run->data;
    size_t offset = run->offset;
    pages_t pages = run->pages;
    data_owner_run_flush(run, mem, -1);

    // Reclaim the slots of any frame this run just emptied -- BEFORE the
    // refcount references are given up, and that ordering is the whole point.
    //
    // The mapping may well survive: a frame whose last page-table entry just
    // went can never be faulted back, because there is no entry left to fault,
    // so its slot would sit allocated until the whole struct data is freed,
    // which for a long-lived mapping is never. The slot pool is a fixed size
    // the user chose, so leaking into it is a pager that quietly stops being
    // able to evict, and a partial munmap, an mremap that shrinks and
    // MADV_DONTNEED over part of a mapping all reach it -- as glibc's
    // malloc_trim, jemalloc's purge and Go's runtime all do routinely.
    //
    // Doing it AFTER the refcount drop, which is where this started, is a
    // use-after-free: once our references are gone another address space
    // unmapping the same struct data can take the count to zero and free it,
    // and the frame walk then reads a freed struct. Same trap as the one
    // data_unmap_run_settle exists to avoid, one line further down. It cost a
    // SIGSEGV in the arm64 regression suite.
    //
    // The frame counts are already correct here, because data_owner_run_flush
    // above is what decremented them. A count of zero says no address space has
    // an entry in this frame, so no fault can be racing us for it, and the
    // exchange makes the free happen once even if two address spaces empty
    // different frames of the same mapping at the same moment.
    if (data->frame_slot != NULL) {
        size_t frame = mem_frame_size();
        size_t last = offset + (size_t) (pages - 1) * PAGE_SIZE;
        for (size_t f = offset / frame; f <= last / frame; f++) {
            if (data_frame_ref_count(data, f * frame) != 0)
                continue;
            uint32_t slot = atomic_exchange_explicit(&data->frame_slot[f],
                    SWAP_SLOT_NONE, memory_order_acq_rel);
            if (slot != SWAP_SLOT_NONE)
                swap_slot_free(slot);
        }
    }

    if (atomic_fetch_sub(&data->refcount, (unsigned) pages) == (unsigned) pages)
        data_destroy(mem, data);
}

static int pt_unmap_always_unlocked(struct mem *mem, page_t start, pages_t pages) {
    if (!mem_page_range_valid(mem, start, pages))
        return -1;
    page_t end = start + pages;
    // Ownership site 2 of 6, coalesced -- see struct data_owner_run. The
    // refcount decrements are coalesced with it, and must be: see
    // data_unmap_run_settle.
    struct data_owner_run run = {};
    for (page_t page = mem_next_mapped_page(mem, start);
         page != BAD_PAGE && page < end;
         page = mem_next_mapped_page(mem, page + 1)) {
        struct pt_entry *pt = mem_pt(mem, page);
        if (pt == NULL)
            continue;
#if ENGINE_JIT
        jit_invalidate_page(mem->mmu.jit, page);
#endif
        struct data *data = pt->data;
        // Read the offset before mem_pt_del: it is the frame this entry was
        // counted against, and mem_pt_del is entitled to clear anything it
        // likes out of the entry.
        size_t owner_offset = pt_offset(pt);
        mem_pt_del(mem, page);
        // A discontinuity ends the run, and ending it settles it -- the run
        // owns those refcount references until then.
        if (run.pages != 0 &&
                (run.data != data ||
                 owner_offset != run.offset + (size_t) run.pages * PAGE_SIZE))
            data_unmap_run_settle(&run, mem);
        if (run.pages == 0) {
            run.data = data;
            run.offset = owner_offset;
        }
        run.pages++;
    }
    data_unmap_run_settle(&run, mem);
    mem_changed(mem);
    return 0;
}

int pt_unmap_always(struct mem *mem, page_t start, pages_t pages) {
    // A range that runs off the address space unmaps nothing: the check came
    // after the reservations below had been dropped, so a munmap that failed
    // with EINVAL had already taken away whatever it covered of one.
    if (!mem_page_range_valid(mem, start, pages))
        return -1;
    // Reservations are handled HERE, outside the JIT invalidate lock taken
    // below, because materialising maps and pt_map_nothing takes that same
    // lock. A hole punched through the middle of a reservation splits it; only
    // when that split is refused (MEM_LAZY_SPLIT_LIMIT) are the hole and the
    // smaller side materialised, for the ordinary path below to tear down.
    if (!mem_lazy_drop(mem, start, start + pages))
        mem_lazy_materialize_range(mem, start, start + pages);
#if ENGINE_JIT
    // Exclude CLONE_VM sibling threads still executing chained JIT code
    // before disconnecting blocks below -- see jit_invalidate_lock's
    // comment for the SIGBUS-during-munmap this closes.
    bool jit_locked = jit_invalidate_lock(mem->mmu.jit);
    jit_texts_changed(mem->mmu.jit, start, start + pages);
#endif
    int ret = pt_unmap_always_unlocked(mem, start, pages);
#if ENGINE_JIT
    if (jit_locked)
        jit_invalidate_unlock(mem->mmu.jit);
#endif
    mem_pt_occupancy_verify(mem);
    return ret;
}

int pt_map_back_later(struct mem *mem, page_t start, pages_t pages, unsigned flags) {
    if (pages == 0) return 0;
    assert(!(flags & P_SHARED));
    return pt_map(mem, start, pages, NULL, 0, flags | P_ANONYMOUS);
}

int pt_map_nothing(struct mem *mem, page_t start, pages_t pages, unsigned flags) {
    if (pages == 0) return 0;
    if (pages > SIZE_MAX / PAGE_SIZE)
        return _ENOMEM;
    if ((flags & P_RWX) == 0)
        return pt_map(mem, start, pages, NULL, 0, flags | P_ANONYMOUS);
    int mmap_flags = MAP_PRIVATE | MAP_ANONYMOUS;
#ifdef MAP_NORESERVE
    // Guest anonymous mappings are often just virtual reservations
    // (for example PROT_NONE arenas). Do not force the host to reserve
    // backing store up front for the entire range.
    mmap_flags |= MAP_NORESERVE;
#endif
    void *memory = mmap(NULL, pages * PAGE_SIZE,
            PROT_READ | PROT_WRITE, mmap_flags, 0, 0);
    int err = pt_map(mem, start, pages, memory, 0, flags | P_ANONYMOUS);
    // pt_map only takes ownership of `memory` when it succeeds (emu/memory.h),
    // so give the host mapping back here or it is leaked for the life of the
    // process. MAP_FAILED is the one case with nothing to release: pt_map
    // turned it into an errno without ever looking at it.
    //
    // Safe to munmap even on the growth fast path, where sibling threads are
    // running concurrently under the read lock, precisely because pt_map fails
    // only before it publishes anything (see the leaf pre-pass there): no
    // page-table entry ever named this range, so no sibling can be holding a
    // pointer into it.
    if (err < 0 && memory != MAP_FAILED)
        munmap(memory, pages * PAGE_SIZE);
    return err;
}

static int pt_alias(struct mem *mem, page_t old_start, page_t new_start, pages_t pages);

// Alias a range at a second address: same backing, same offsets, both live.
// This is pt_move without the unmap of the source -- which is exactly what
// mremap's old_len == 0 form asks for, and Linux allows only for a shared
// mapping, because aliasing a private one would silently break its privacy.
//
// The caller is responsible for that check; this routine will alias anything
// it is handed.
int pt_dup(struct mem *mem, page_t old_start, page_t new_start, pages_t pages) {
    if (!mem_page_range_valid(mem, old_start, pages) ||
            !mem_page_range_valid(mem, new_start, pages))
        return _ENOMEM;
    if (!pt_is_unmapped(mem, new_start, pages))
        return _ENOMEM;
    for (page_t page = old_start; page < old_start + pages; page++)
        if (mem_pt(mem, page) == NULL)
            return _EFAULT;
    return pt_alias(mem, old_start, new_start, pages);
}

// pt_dup once the range is known to be free. A copy-on-write break uses it to
// put a page back where one just was (mem_copy_beside_neighbour), which can be
// inside the brk reservation, where a new mapping may not go.
static int pt_alias(struct mem *mem, page_t old_start, page_t new_start, pages_t pages) {
    pages_t mapped = 0;
    struct data_owner_run run = {};
    for (; mapped < pages; mapped++) {
        struct pt_entry *src = mem_pt(mem, old_start + mapped);
        struct pt_entry *dst = mem_pt_new(mem, new_start + mapped);
        if (dst == NULL) {
            // Settle the run BEFORE the unmap: pt_unmap_always releases what
            // this loop acquired, and it cannot release a record that has not
            // been written yet.
            data_owner_run_flush(&run, mem, +1);
            pt_unmap_always(mem, new_start, mapped);
            return _ENOMEM;
        }
        src->data->refcount++;
        // Ownership site 3 of 6. Same mem, so this only ever bumps the existing
        // slot -- but it is a real second entry against the same frame, which is
        // exactly the aliasing frame_refs exists to see. Without it, a data
        // aliased twice inside ONE address space still reads as exclusive, and
        // the evictor would release a frame with a live second entry pointing
        // at it. (Today pt_dup is reached only for P_SHARED mappings, which are
        // never evicted -- that is a coincidence of the caller in kernel/mmap.c,
        // not a property of this function, which "will alias anything it is
        // handed".) Coalesced -- see struct data_owner_run.
        data_owner_run_add(&run, mem, src->data, pt_offset(src), +1);
        dst->data = src->data;
        dst->page = src->page;
        dst->flags = src->flags & ~P_WATCH_MARKS;
        // The alias must carry the swap state, or one of the two entries would
        // claim a PROT_NONE frame is resident and a read through it would take
        // a HOST fault in emulator C code, where nothing turns it into a guest
        // signal. The SLOT is not carried, because the slot is not the entry's
        // to carry -- it belongs to the frame both entries now describe (struct
        // data::frame_slot).
        pt_set_swapped(dst, pt_swapped(src));
        // A new mapping of the pages, which on Linux has none of them present
        // until it is used: not in the resident set yet (dst's state
        // is whatever mem_pt_del left, which is 0).
        mem_entries_published(mem, dst->flags, 1);
        mem_pt_occupy(mem, new_start + mapped);
        // ...but a locked one if the pages were: mremap's alias is a copy of
        // the VMA, VM_LOCKED and all, and VmLck counts it a second time
        // (MEASURED on 6.12: +8 kB for a 2-page alias of a locked mapping, and
        // an alias of an on-fault one is "lo lf" too).
        if (src->locked)
            mem_pt_set_lock(mem, dst, src->locked);
    }
    data_owner_run_flush(&run, mem, +1);
    mem_note_vm_peak(mem);
    mem_changed(mem);
    mem_pt_occupancy_verify(mem);
    return 0;
}

int pt_move(struct mem *mem, page_t old_start, page_t new_start, pages_t pages) {
    if (!mem_page_range_valid(mem, old_start, pages) ||
            !mem_page_range_valid(mem, new_start, pages))
        return _ENOMEM;
    if (!pt_is_unmapped(mem, new_start, pages))
        return _ENOMEM;
    if (!mem_range_is_mapped(mem, old_start, pages))
        return _EFAULT;

    // Reserved pages move as reservations, not as entries. This used to demand
    // an entry for every page, so mremap failed EFAULT on any reserved page: in
    // a large mapping not yet touched all the way through, and, once splits
    // stopped materialising, in the remainders a split leaves. Materialising the
    // range first would fix the EFAULT at the cost of page tables for every
    // untouched page, on exactly the path realloc takes to grow a large block.
    // So the pieces are recorded here and re-added at the destination once the
    // source is gone. If they cannot have the slots, mem_lazy_take_pieces has
    // materialised the range instead, and the loop below moves entries as it
    // always did.
    struct mem_lazy_map moving[MEM_LAZY_MAX];
    unsigned n_moving = 0;
    if (mem_lazy_overlaps(mem, old_start, old_start + pages)) {
        n_moving = mem_lazy_take_pieces(mem, old_start, old_start + pages, moving);
        // A materialisation that failed to map leaves a page neither.
        if (n_moving == 0 && !mem_range_is_mapped(mem, old_start, pages))
            return _ENOMEM;
    }

    pages_t mapped = 0;
    struct data_owner_run run = {};
    while (mapped < pages) {
        struct pt_entry *src = mem_pt(mem, old_start + mapped);
        if (src == NULL) {
            // Reserved (checked above): one of the pieces, re-added below.
            struct mem_lazy_map *l = mem_lazy_find(mem, old_start + mapped);
            mapped = l->end - old_start < pages ? l->end - old_start : pages;
            continue;
        }
        struct pt_entry *dst = mem_pt_new(mem, new_start + mapped);
        if (dst == NULL) {
            // Settle the run BEFORE the unmap, which releases what this loop
            // acquired and cannot release a record not yet written.
            data_owner_run_flush(&run, mem, +1);
            pt_unmap_always(mem, new_start, mapped);
            return _ENOMEM;
        }
        src->data->refcount++;
        // Ownership site 4 of 6. The matching release comes from the pt_unmap
        // of the source below, or from the pt_unmap_always on the failure path.
        // Coalesced -- see struct data_owner_run.
        data_owner_run_add(&run, mem, src->data, pt_offset(src), +1);
        dst->data = src->data;
        dst->page = src->page;
        dst->flags = src->flags & ~P_WATCH_MARKS;
        // Carried for the same reason as in pt_dup: a moved entry describes the
        // same host frame -- pt_move copies `data` and `offset` verbatim, so
        // only the GUEST address changed -- and it must agree with the source
        // about whether that frame is currently released.
        //
        // This is the case that made the slot move to the frame. When the
        // entry carried its own copy of the slot, a page mremap'd out of an
        // evicted frame kept that copy, its three siblings were published
        // resident by an ordinary fault, the guest wrote them, and then the
        // moved page's own fault re-read the whole frame from the slot and
        // reverted those writes. Now the frame's first fault clears
        // frame_slot, and this entry's later fault finds it already resident
        // and does nothing but publish.
        pt_set_swapped(dst, pt_swapped(src));
        // The page moves and stays what it was: counted in once here, and out
        // once when pt_unmap below clears the source. Its lock too -- a moved
        // VMA keeps VM_LOCKED (MEASURED: VmLck unchanged across mremap to a
        // new address, and the destination "lo").
        mem_entries_published(mem, dst->flags, 1);
        mem_pt_occupy(mem, new_start + mapped);
        if (mem_page_is_touched(src)) {
            __atomic_fetch_or(&dst->state, PT_TOUCHED, __ATOMIC_RELAXED);
            atomic_fetch_add_explicit(&mem->rss_pages, 1, memory_order_relaxed);
            if (mem_pt_is_anon(dst))
                atomic_fetch_add_explicit(&mem->anon_pages, 1, memory_order_relaxed);
        }
        if (src->locked)
            mem_pt_set_lock(mem, dst, src->locked);
        mapped++;
    }
    data_owner_run_flush(&run, mem, +1);

    // Drops the source's reservation coverage too, splitting a reservation
    // that strictly contains it; mem_lazy_take_pieces made sure that split,
    // and the slots the pieces take below, are allowed.
    int err = pt_unmap(mem, old_start, pages);
    if (err < 0) {
        pt_unmap_always(mem, new_start, pages);
        return err;
    }
    for (unsigned i = 0; i < n_moving; i++) {
        page_t s = new_start + (moving[i].start - old_start);
        pages_t n = moving[i].end - moving[i].start;
        LAZY_TRACE("move [%llx,%llx) -> [%llx,%llx) flags=%#x\n",
                   (unsigned long long) moving[i].start, (unsigned long long) moving[i].end,
                   (unsigned long long) s, (unsigned long long) (s + n), moving[i].flags);
        // Cannot fail as counted; if it ever did, the pages must still exist.
        const unsigned flags = moving[i].flags & ~P_WATCH_MARKS;
        if (!mem_lazy_reserve_any_size(mem, s, n, flags))
            mem_lazy_map_pages(mem, s, n, flags);
    }
    mem_note_vm_peak(mem);
    mem_changed(mem);
    mem_pt_occupancy_verify(mem);
    return 0;
}

// Give a shared, still-unbacked struct data its host memory -- once, for every
// mapper at the same time.
//
// A MAP_SHARED PROT_NONE anonymous region is reserved with data == NULL and one
// struct data that every mapper's page-table entry points at. The first side to
// make it accessible used to allocate a page for ITSELF, ending the sharing at
// the exact moment the mapping first became usable: two processes that
// mprotected such a region after fork each got a private page and never saw
// each other's writes again. Doing it here, in the shared struct, keeps every
// mapper resolving to the same memory.
//
// Its own lock, because the struct is reachable from more than one process's
// page tables while each of those processes holds only its OWN memory lock.
static int mem_materialize_shared_data(struct data *data) {
    static lock_t shared_materialize_lock = LOCK_INITIALIZER;
    lock(&shared_materialize_lock, 0);
    int err = 0;
    if (data->data == NULL) {
        void *memory = mmap(NULL, data->size, PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (memory == MAP_FAILED) {
            err = errno_map();
        } else {
            // Every guest process is a thread of one host process, so host
            // MAP_PRIVATE memory is already common to all of them -- what makes
            // this shared is that they reach it through the same struct data.
            if (mem_uses_host_page_mirroring()) {
                size_t host_pages = (data->size + real_page_size - 1) / real_page_size;
                data->host_page_prot = calloc(host_pages, 1);
                // A NULL host_page_prot only costs the protection cache, which
                // mem_mirror_host_page_protection already tolerates.
            }
            data->data = memory;
        }
    }
    unlock(&shared_materialize_lock);
    return err;
}

// A special mapping with no memory behind it -- the i386 [vvar] -- is out of
// a debugger's reach altogether: Linux maps [vvar] VM_IO|VM_PFNMAP, and a
// forced read or write of it is EIO. MEASURED on 6.12, x86_64 and i386.
static bool mem_entry_is_special_io(const struct pt_entry *entry) {
    return entry->data->data == NULL && entry->data->name != NULL;
}

// Private anonymous memory nothing has touched yet, and so no host memory:
// MEM_BACK_LATER_MIN_PAGES in emu/memory.h.
static bool mem_entry_is_unbacked(const struct pt_entry *entry) {
    return entry->data->data == NULL && entry->data->name == NULL &&
            (entry->flags & (P_ANONYMOUS | P_SHARED)) == P_ANONYMOUS;
}

#include "emu/memory/packing.inc"

// Linux's mprotect populates a locked private mapping it makes writable:
// mprotect_fixup's (oldflags & (VM_WRITE | VM_SHARED | VM_LOCKED)) ==
// VM_LOCKED with VM_WRITE in newflags. MEASURED on 6.12: a locked PROT_NONE
// mapping made readable is not resident; made writable after that, it is --
// unless the lock is an on-fault one, which populate_vma_page_range leaves
// alone (made writable, it stays out of Rss). `lock` is the page's.
static bool mem_mprotect_populates(uint8_t lock, unsigned old_flags, unsigned new_flags) {
    return lock == PT_LOCKED && !(old_flags & (P_WRITE | P_SHARED)) && (new_flags & P_WRITE);
}

int pt_set_flags(struct mem *mem, page_t start, pages_t pages, int flags) {
    if (!mem_page_range_valid(mem, start, pages))
        return _ENOMEM;
    if (!mem_range_is_mapped(mem, start, pages))
        return _ENOMEM;
    // Reserved pages take the new protection as a reservation (see
    // mem_lazy_change); the loop below only sees the pages with entries.
    bool lazy_exec_changed = mem_lazy_change(mem, start, start + pages, P_RWX, (unsigned) flags);
    bool exec_changed = false;
    for (page_t page = start; page < start + pages; page++) {
        struct pt_entry *entry = mem_pt(mem, page);
        if (entry == NULL) {
            // Reserved: step over the whole reservation at once.
            struct mem_lazy_map *l = mem_lazy_find(mem, page);
            if (l != NULL && l->end > page + 1)
                page = (l->end < start + pages ? l->end : start + pages) - 1;
            continue;
        }
        int old_flags = entry->flags;
        int keep_flags = old_flags & ~(P_READ | P_WRITE | P_EXEC);
        int new_flags = keep_flags | flags;
        if ((old_flags ^ new_flags) & P_EXEC)
            exec_changed = true;

        // Reserve guest PROT_NONE anonymous mappings without host backing.
        // If they later become accessible, allocate a real host page here --
        // except for a SHARED one, whose backing belongs to every mapper and
        // so has to be filled in on the struct they share. See above.
        //
        // A thread's stack made usable all at once waits for its first touch
        // (MEM_BACK_LATER_MIN_PAGES), and goes on waiting whatever is done to
        // its protection: only the flags change, below.
        bool later = mem_entry_is_unbacked(entry) &&
                (pages >= MEM_BACK_LATER_MIN_PAGES || (old_flags & P_RWX) != 0);
        if (entry->data->data == NULL && (new_flags & P_RWX) != 0 && !later) {
            if (entry->flags & P_SHARED) {
                int err = mem_materialize_shared_data(entry->data);
                if (err < 0)
                    return err;
                // ...then fall through to the ordinary flag update below.
            } else {
                // Commit the whole host page's worth of pages that this same
                // mprotect is about to give identical flags, rather than one
                // guest page per host page -- see the host-page packing comment
                // above. Upwards only: every page below this one in the range
                // has already been through the loop.
                //
                // These pages are always P_ANONYMOUS, which is what keeps the
                // group out of /proc/maps: a NULL data->data can only come from
                // pt_map_nothing's PROT_NONE branch, and that is the one call
                // in the tree that passes pt_map a NULL `memory`, always with
                // P_ANONYMOUS forced on.
                page_t last = page;
                if (mem_page_packing_enabled()) {
                    pages_t group = mem_host_page_group();
                    page_t group_end = mem_host_page_group_start(page, group) + group;
                    if (group_end > start + pages)
                        group_end = start + pages;
                    while (last + 1 < group_end) {
                        struct pt_entry *next = mem_pt(mem, last + 1);
                        // Equal old flags means equal new flags (new_flags is a
                        // pure function of them and of `flags`), and it also
                        // means not P_SHARED, since this branch only runs for a
                        // page that is not.
                        if (next == NULL || next->flags != (unsigned) old_flags ||
                                next->data->data != NULL)
                            break;
                        last++;
                    }
                }
                pages_t group_pages = (pages_t) (last - page + 1);
                size_t bytes = (size_t) group_pages * PAGE_SIZE;
                // Which of them are locked, and which of those on fault, read
                // before pt_map replaces them: the lock is the mapping's, and
                // the entries pt_map makes are unlocked -- a locked PROT_NONE
                // mapping would lose its lock the moment it was made usable.
                // (A group is one host page of guest pages, so a 64-bit mask
                // holds it.)
                uint64_t locked = 0, onfault = 0;
                for (page_t p = page; p <= last && p - page < 64; p++) {
                    uint8_t lock = mem_pt(mem, p)->locked;
                    if (lock)
                        locked |= (uint64_t) 1 << (p - page);
                    if (lock & PT_LOCKONFAULT)
                        onfault |= (uint64_t) 1 << (p - page);
                }
                void *memory = mmap(NULL, bytes, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, 0, 0);
                int err = pt_map(mem, page, group_pages, memory, 0, new_flags);
                if (err < 0) {
                    // Ownership only transfers on success -- see pt_map_nothing.
                    if (memory != MAP_FAILED)
                        munmap(memory, bytes);
                    return err;
                }
                for (page_t p = page; p <= last && p - page < 64; p++) {
                    if (!(locked & ((uint64_t) 1 << (p - page))))
                        continue;
                    struct pt_entry *pt = mem_pt(mem, p);
                    uint8_t lock = PT_LOCKED |
                            ((onfault & ((uint64_t) 1 << (p - page))) ? PT_LOCKONFAULT : 0);
                    mem_pt_set_lock(mem, pt, lock);
                    if (mem_mprotect_populates(lock, (unsigned) old_flags, (unsigned) new_flags))
                        mem_pt_populated(mem, pt);
                }
                // pt_map already wrote new_flags for every page of the group, so
                // resume past it rather than reprocessing them.
                page = last;
                continue;
            }
        }

        entry->flags = new_flags;
        if (((new_flags ^ old_flags) & (P_READ | P_WRITE))) {
            int err = mem_mirror_host_page_protection(entry, new_flags);
            if (err < 0)
                return err;
        }
        if (mem_mprotect_populates(entry->locked, (unsigned) old_flags, (unsigned) new_flags))
            mem_pt_populated(mem, entry);
    }
    // The top of a stack is used at once, by whoever starts the thread, and the
    // lock that takes is held now. No harm if it fails: the touch asks again.
    if (pages >= MEM_BACK_LATER_MIN_PAGES && (flags & P_WRITE)) {
        struct pt_entry *top = mem_pt(mem, start + pages - 1);
        if (top != NULL && mem_entry_is_unbacked(top))
            mem_back_page(mem, start + pages - 1);
    }
    mem_changed(mem);
#if ENGINE_JIT
    // Translated code must follow the page's exec permission both ways: code
    // translated while a page was executable may not run once it is not, and
    // a block that ends in a fetch fault for a page that was not executable
    // must be translated again once it is. Such a block starts at most a page
    // before the page it faults on (a block spans at most two), and on arm64
    // and riscv64 it is registered on its first page only -- so the page below
    // the range goes too. Here, after the loop: the pt_map above may take the
    // same lock, and it is not recursive.
    //
    // A reserved page has never been touched, so holds no block; of the pages a
    // change to reserved ones concerns, only the one below the range can (a
    // block ending in a fetch fault on the range's first page). Walking a
    // 64 GiB reservation page by page for nothing would be most of the call.
    if (exec_changed || lazy_exec_changed) {
        page_t inval_start = start > 0 ? start - 1 : 0;
        page_t inval_end = exec_changed ? start + pages : start;
        bool jit_locked = jit_invalidate_lock(mem->mmu.jit);
        jit_invalidate_range(mem->mmu.jit, inval_start, inval_end);
        if (exec_changed)
            jit_texts_changed(mem->mmu.jit, start, start + pages);
        if (jit_locked)
            jit_invalidate_unlock(mem->mmu.jit);
    }
#endif
    return 0;
}

int pt_share(struct mem *src, page_t src_start, struct mem *dst, page_t dst_start,
        pages_t pages, unsigned flags) {
    if (!mem_page_range_valid(src, src_start, pages) ||
            !mem_page_range_valid(dst, dst_start, pages))
        return _ENOMEM;
    for (pages_t i = 0; i < pages; i++)
        if (mem_pt(src, src_start + i) == NULL)
            return _EFAULT;
    if (pt_unmap_always(dst, dst_start, pages) < 0)
        return _ENOMEM;
    struct data_owner_run run = {};
    for (pages_t i = 0; i < pages; i++) {
        struct pt_entry *from = mem_pt(src, src_start + i);
        struct pt_entry *to = mem_pt_new(dst, dst_start + i);
        if (to == NULL) {
            // As in pt_alias: settled first, so that the unmap can release it.
            data_owner_run_flush(&run, dst, +1);
            pt_unmap_always(dst, dst_start, i);
            return _ENOMEM;
        }
        from->data->refcount++;
        // Ownership site 6 of 6, and like the fork's it can add a second address
        // space.
        data_owner_run_add(&run, dst, from->data, pt_offset(from), +1);
        to->data = from->data;
        to->page = from->page;
        to->flags = flags;
        pt_set_swapped(to, pt_swapped(from));
        mem_entries_published(dst, flags, 1);
        mem_pt_occupy(dst, dst_start + i);
    }
    data_owner_run_flush(&run, dst, +1);
    mem_note_vm_peak(dst);
    mem_changed(dst);
    mem_pt_occupancy_verify(dst);
    return 0;
}

int pt_copy_on_write(struct mem *src, struct mem *dst, page_t start, page_t pages) {
    if (!mem_page_range_valid(src, start, pages) || !mem_page_range_valid(dst, start, pages))
        return -1;
    if (!mem_lazy_fork(src, dst, start, start + pages))
        return -1;
    page_t end = start + pages;
    // dst is the freshly mem_init'd child of a not-yet-started fork(): its
    // jit was just allocated and no thread has ever executed in it, so the
    // per-page unmaps below need no jetsam_lock exclusion (nothing could be
    // racing them). Calling the locked pt_unmap_always here instead made
    // every single fork() take/release the jetsam write lock once per
    // mapped page of the PARENT's entire address space -- for a typical
    // dynamically-linked process, thousands of uncontended lock cycles per
    // fork, on a path (systemd forking constantly during boot) hot enough
    // to shift boot timing and plausibly help surface unrelated races.
    int ret = 0;
    struct data_owner_run run = {};
    for (page_t page = mem_next_mapped_page(src, start);
         page != BAD_PAGE && page < end;
         page = mem_next_mapped_page(src, page + 1)) {
        struct pt_entry *entry = mem_pt(src, page);
        if (entry == NULL)
            continue;
        if (entry->flags & P_DONTFORK) {
            data_owner_run_flush(&run, dst, +1);
            continue;
        }
        // Nothing is there in a new child. Asking for it to be unmapped all
        // the same searched the child's directories for every page of the
        // parent's: a third of what a fork cost.
        if (mem_pt(dst, page) != NULL && pt_unmap_always_unlocked(dst, page, 1) < 0) {
            data_owner_run_flush(&run, dst, +1);
            ret = -1;
            break;
        }
        // MADV_WIPEONFORK: the child gets fresh zero pages rather than the
        // parent's data. The point is a page holding something the parent
        // must not leak across a fork -- a PRNG state, a key -- so silently
        // inheriting it, which is what happened before, is the failure the
        // caller asked to be protected from.
        if (entry->flags & P_WIPEONFORK) {
            // The ATTRIBUTE is inherited -- Linux copies vm_flags, so a
            // grandchild is wiped too. Measured.
            //
            // This page is NOT shared with the parent, so it ends any run:
            // the child gets its own fresh mapping here and the next shared
            // page is not offset-contiguous with the last one.
            data_owner_run_flush(&run, dst, +1);
            if (pt_map_nothing(dst, page, 1, entry->flags & ~(P_COW | P_WATCH_MARKS)) < 0) {
                ret = -1;
                break;
            }
            continue;
        }
        if (!(entry->flags & P_SHARED))
            entry->flags |= P_COW;
        entry->data->refcount++;
        // Ownership site 5 of 6, and with pt_share the only one that adds a SECOND
        // address space to a struct data -- section 2.5 re-derived that this was
        // the sole cross-mem entry point before that one. Everything the pager refuses to evict
        // because it is shared becomes shared here.
        //
        // Coalesced -- see struct data_owner_run, which also says why
        // deferring an ACQUIRE is safe here specifically.
        data_owner_run_add(&run, dst, entry->data, pt_offset(entry), +1);
        struct pt_entry *dst_entry = mem_pt_new(dst, page);
        if (dst_entry == NULL) {
            entry->data->refcount--;
            // This page never made it, so take it back off the run rather
            // than acquiring and releasing separately -- nothing has been
            // recorded for it yet.
            run.pages--;
            data_owner_run_flush(&run, dst, +1);
            ret = -1;
            break;
        }
        dst_entry->data = entry->data;
        dst_entry->page = entry->page;
        dst_entry->flags = entry->flags & ~P_WATCH_MARKS;
        // Not its lock, which stays the 0 of an empty entry: a child of fork
        // holds no locks (see locked_pages in mem_init).
        //
        // The child starts with the parent's present pages in its resident set,
        // as a Linux fork copies the present entries.
        mem_entries_published(dst, dst_entry->flags, 1);
        mem_pt_occupy(dst, page);
        if (mem_page_is_touched(entry)) {
            __atomic_fetch_or(&dst_entry->state, PT_TOUCHED, __ATOMIC_RELAXED);
            atomic_fetch_add_explicit(&dst->rss_pages, 1, memory_order_relaxed);
            if (mem_pt_is_anon(dst_entry))
                atomic_fetch_add_explicit(&dst->anon_pages, 1, memory_order_relaxed);
        }
        // The child inherits the swap state, because it inherits the frame. If
        // it did not, the child would read a PROT_NONE frame as resident and
        // take a host fault.
        //
        // Both address spaces now hold entries into one released frame, and
        // either may fault it back. That is safe because neither holds a slot
        // of its own to fault it back FROM: the slot is the frame's, the frame
        // lock serialises the two faults, and whichever loses the race finds
        // frame_slot already SWAP_SLOT_NONE and simply publishes its entry.
        pt_set_swapped(dst_entry, pt_swapped(entry));
    }
    data_owner_run_flush(&run, dst, +1);
    // The child's peaks start at what it was given, not at the parent's.
    mem_note_vm_peak(dst);
    mem_hwm_raise(&dst->rss_hwm, mem_rss_pages_now(dst));
    mem_hwm_raise(&dst->anon_hwm, mem_anon_pages_now(dst));
    mem_changed(src);
    mem_changed(dst);
    mem_pt_occupancy_verify(src);
    mem_pt_occupancy_verify(dst);
    return ret;
}

static void mem_changed(struct mem *mem) {
    atomic_fetch_add_explicit(&mem->mmu.changes, 1, memory_order_relaxed);
}

// mem_write_prepare_rect's promise, for this thread only: pages in [lo, hi)
// of `mem` have had their translations dropped, as of page-table generation
// `changes`. Any structural change since (an mmap, a munmap, a lazy page
// materialised by the walk itself) voids it, and mem_ptr goes back to
// invalidating page by page -- so a page remapped under the walk can never
// keep a translation of its new contents. The pages between the rectangle's
// rows are inside [lo, hi) without having been invalidated; nothing writes
// them while the promise stands, because only the rectangle's own walk
// resolves MEM_WRITE on this thread until mem_write_prepared_end().
static __thread struct {
    struct mem *mem;
    page_t lo, hi;
    uint64_t changes;
} write_prepared;

void mem_write_prepare_rect(struct mem *mem, guest_addr_t start, uint64_t stride,
        uint64_t row_bytes, uint32_t rows) {
    write_prepared.mem = NULL;
#if ENGINE_JIT
    if (rows == 0 || row_bytes == 0 || mem->mmu.jit == NULL)
        return;
    uint64_t changes = atomic_load_explicit(&mem->mmu.changes, memory_order_relaxed);
    jit_invalidate_rect(mem->mmu.jit, start, stride, row_bytes, rows);
    write_prepared.lo = PAGE(start);
    write_prepared.hi = PAGE(start + (uint64_t) (rows - 1) * stride + row_bytes - 1) + 1;
    write_prepared.changes = changes;
    write_prepared.mem = mem;
#else
    (void) mem; (void) start; (void) stride; (void) row_bytes; (void) rows;
#endif
}

void mem_write_prepared_end(void) {
    write_prepared.mem = NULL;
}

static bool write_prepared_covers(struct mem *mem, page_t page) {
    return write_prepared.mem == mem &&
            page >= write_prepared.lo && page < write_prepared.hi &&
            atomic_load_explicit(&mem->mmu.changes, memory_order_relaxed) == write_prepared.changes;
}

// What a write of `type` has to do before it can store to `entry`'s page.
//
// MEM_WRITE_PTRACE is a debugger's write -- PTRACE_POKETEXT, /proc/<pid>/mem --
// and is Linux's FOLL_FORCE: the protection check is bypassed for that one
// access and nothing is granted. A private page the process may not write is
// copied, and the byte goes in the copy, which keeps the page's protection:
// the tracee's own store to it still faults, and /proc/<pid>/maps shows the
// line it showed before. (This used to add P_WRITE|P_COW to the entry, and the
// copy-on-write break then mapped the copy writable, so one gdb breakpoint
// made the tracee's code writable to the tracee with no mprotect.) A
// read-only SHARED page is refused -- Linux's check_vma_flags lets a forced
// write through only where it can copy -- because the byte would reach the
// file and every other process mapping it. A writable page is written as any
// write would write it: in place, or copied if it is copy-on-write. MEASURED
// on Linux 6.12 by tests/manual/ptrace_poke_text.c.
enum mem_write_way {
    MEM_WRITE_REFUSED,      // NULL to the caller
    MEM_WRITE_IN_PLACE,     // the page is the process's to write, as it is
    MEM_WRITE_COPY,         // copy-on-write: copy it, and write the copy
    MEM_WRITE_FORCED,       // copy it WITHOUT granting write (mem_break_cow_group)
    MEM_WRITE_FORCED_IN_PLACE, // write it where it is WITHOUT granting write
};

static enum mem_write_way mem_write_way(const struct pt_entry *entry, int type) {
    if (type == MEM_WRITE_PTRACE && mem_entry_is_secret(entry))
        return MEM_WRITE_REFUSED;
    if (entry->flags & P_WRITE)
        return (entry->flags & P_COW) ? MEM_WRITE_COPY : MEM_WRITE_IN_PLACE;
    if (type != MEM_WRITE_PTRACE || (entry->flags & P_SHARED) ||
            mem_entry_is_special_io(entry))
        return MEM_WRITE_REFUSED;
    // Memory AOK made for this process alone -- anonymous, or the copy an
    // earlier break made -- is written where it is, as Linux writes an
    // exclusive anonymous page: gdb takes its breakpoints out and puts them
    // back at every stop, and copying the page each time cost a copy, a TLB
    // flush in every thread and a parked descriptor per poke (Linux: 0 minor
    // faults for 50 pokes after the first). A file's page, and a page a fork
    // still shares, is copied first.
    if (!(entry->flags & P_COW) && entry->data->data != NULL &&
            ((entry->flags & P_ANONYMOUS) || entry->data->copied))
        return MEM_WRITE_FORCED_IN_PLACE;
    return MEM_WRITE_FORCED;
}

// The first write to a watched page since its watcher last asked (P_UNWRITTEN): it
// has been written now. After the copy-on-write break, whose group are the pages
// with flags like this one's. An AND, since this can be under the read lock.
static inline void mem_note_written(struct pt_entry *entry, int type) {
    if (entry == NULL || (type != MEM_WRITE && type != MEM_WRITE_PTRACE) ||
            !(__atomic_load_n(&entry->flags, __ATOMIC_RELAXED) & P_UNWRITTEN))
        return;
    __atomic_fetch_and(&entry->flags, (uint16_t) ~P_UNWRITTEN, __ATOMIC_RELAXED);
    task_count_minflt();
}

// What a forced read of a PROT_NONE page nothing has written sees: it has no
// memory behind it yet (pt_map_nothing), and reads as zeroes.
static const char mem_zero_page[PAGE_SIZE];

// Can C code touching this page's host memory take a host fault? Anonymous
// memory cannot: a P_ANONYMOUS page, or the private copy a copy-on-write break
// made (data->copied). Any other page is a host mapping of a file, which is
// only as long as the file, and a host page of it past the end raises SIGBUS
// (emu/host_fault.h).
static inline bool mem_entry_may_fault(const struct pt_entry *entry) {
    return !(entry->flags & P_ANONYMOUS) && !entry->data->copied;
}

// This version will return NULL instead of making necessary pagetable changes.
// Used by the emulator to avoid deadlocks. `may_fault`, when not NULL, is set
// on success to mem_entry_may_fault of the page.
static void *mem_ptr_nofault(struct mem *mem, guest_addr_t addr, int type, bool *may_fault) {
    struct pt_entry *entry = mem_pt(mem, PAGE(addr));
    if (entry == NULL)
        return NULL;
    // An evicted page reads as ABSENT to everything, and this one test is what
    // makes that true for every engine at once: the JIT and interpreters reach
    // here through tlb_handle_miss -> mmu_translate, the syscall side through
    // mem_ptr, and the fault handler through mem_ptr_fault. There is no second
    // place to teach.
    //
    // Deliberately BEFORE the protection tests below. An evicted frame is
    // mprotect(PROT_NONE) on the host, so a read that got past this would take
    // a host fault in kernel C code, where the JIT's crash recovery is not
    // armed and nothing turns it into a guest signal.
    if (pt_swapped(entry))
        return NULL;
    // The aging clock's only signal. Tested before it is set, so a hot page
    // costs one load and no store: an unconditional store here would dirty a
    // page-table cache line on every TLB fill of every engine and bounce it
    // between cores to say something already true. The sweep is what clears it.
    // An OR, not a store: the byte also holds PT_TOUCHED, which a store would
    // erase.
    if (!(__atomic_load_n(&entry->state, __ATOMIC_RELAXED) & PT_ACCESSED))
        __atomic_fetch_or(&entry->state, PT_ACCESSED, __ATOMIC_RELAXED);
    // PROT_NONE (no access bits set) must fault on EVERY access, including
    // reads, even when the page still has live host backing -- e.g. an RW page
    // later mprotect'd to PROT_NONE keeps its data pointer but must no longer be
    // readable. Without this, guard pages (stack guards, sanitizer/JIT/runtime
    // PROT_NONE regions) silently allowed reads where real Linux faults.
    // A debugger's forced access (MEM_WRITE_PTRACE, MEM_READ_PTRACE) bypasses
    // guest protections, for that one access -- as Linux's FOLL_FORCE does.
    bool forced = type == MEM_WRITE_PTRACE || type == MEM_READ_PTRACE;
    if (!forced && (entry->flags & P_RWX) == 0)
        return NULL;
    // Secret memory is not a debugger's to read either.
    if (forced && mem_entry_is_secret(entry))
        return NULL;
    if (type == MEM_WRITE && !P_WRITABLE(entry->flags))
        return NULL;
    // A forced write only ever lands in memory this process may have written
    // in place: mem_ptr copies anything else first (mem_write_way), and
    // refuses a read-only shared page.
    if (type == MEM_WRITE_PTRACE) {
        enum mem_write_way way = mem_write_way(entry, type);
        if ((way != MEM_WRITE_IN_PLACE && way != MEM_WRITE_FORCED_IN_PLACE) || (entry->flags & P_UNWRITTEN))
            return NULL;
    }
    if (entry->data->data == NULL) {
        if (type == MEM_READ_PTRACE && !mem_entry_is_special_io(entry)) {
            if (may_fault != NULL)
                *may_fault = false; // mem_zero_page is ours
            return (void *) (mem_zero_page + PGOFFSET(addr));
        }
        return NULL;
    }
    // Only a successful access puts the page in the resident set: one refused
    // above -- PROT_NONE, a write to a read-only or COW page -- used nothing,
    // and the COW break that follows it maps a fresh entry that comes back
    // through here.
    mem_pt_touch(mem, entry);
    if (may_fault != NULL)
        *may_fault = mem_entry_may_fault(entry);
    return entry->data->data + pt_offset(entry) + PGOFFSET(addr);
}

void *mem_ptr_may_fault(struct mem *mem, guest_addr_t addr, int type, bool *may_fault) {
    // Bring an evicted frame back before anything else looks at the entry.
    // Ahead of the old_ptr snapshot below deliberately: that snapshot feeds an
    // assert at the end of this function, and taking it while the page is still
    // evicted would compare a NULL from before the fault against a real pointer
    // from after it.
    {
        struct pt_entry *swapped = mem_pt(mem, PAGE(addr));
        if (swapped != NULL &&
            pt_swapped(swapped))
            swap_fault_page(mem, PAGE(addr));   // NULL on failure is handled below
    }
    void *old_ptr = mem_ptr_nofault(mem, addr, type, NULL); // just for an assert

    page_t page = PAGE(addr);
    struct pt_entry *entry = mem_pt(mem, page);

    if (entry == NULL && mem_lazy_find(mem, page) != NULL) {
        // Lazy reservation: materialise on first touch. Same lock dance as
        // growsdown below -- the upgrade drops the read lock, so re-check
        // under the write lock before mapping.
        read_to_write_lock(&mem->lock);
        if (mem_pt(mem, page) == NULL) {
            mem_lazy_fault(mem, page);
            // A reservation becoming a real page is exactly a minor fault:
            // resolved from memory, nothing read from storage.
            task_count_minflt();
        }
        write_to_read_lock(&mem->lock);
        entry = mem_pt(mem, page);
    }

    if (entry == NULL) {
        // page does not exist
        // look to see if the next VM region is willing to grow down onto it
        if (!mem_growsdown_allowed(mem, page))
            return NULL;

        // Changing memory maps must be done with the write lock. But this is
        // called with the read lock.
        // This locking stuff is copy/pasted for all the code in this function
        // which changes memory maps.
        read_to_write_lock(&mem->lock);
        // The upgrade drops the read lock before taking the write lock, so
        // another thread faulting the same growsdown page can map it first.
        // Mapping again would discard anything that thread already wrote.
        if (mem_pt(mem, page) == NULL) {
            mem_map_growsdown_group(mem, page);
            task_count_minflt();
        }
        write_to_read_lock(&mem->lock);

        entry = mem_pt(mem, page);
    }

    if (entry != NULL && mem_entry_is_unbacked(entry) && (entry->flags & P_RWX) != 0 &&
            type != MEM_READ_PTRACE) {
        // The first touch of a stack's page. Before the write path: a fork has
        // marked it copy-on-write, and there is nothing to copy. (A debugger's
        // read gets mem_zero_page.)
        read_to_write_lock(&mem->lock);
        entry = mem_pt(mem, page);
        if (entry != NULL && mem_entry_is_unbacked(entry) && (entry->flags & P_RWX) != 0) {
            mem_back_page(mem, page);
            task_count_minflt();
        }
        write_to_read_lock(&mem->lock);
        entry = mem_pt(mem, page);
    }

    if (entry != NULL && (type == MEM_WRITE || type == MEM_WRITE_PTRACE)) {
        // if page is unwritable, well tough luck -- unless a debugger is
        // writing it, and then it is copied (mem_write_way)
        enum mem_write_way way = mem_write_way(entry, type);
        if (way == MEM_WRITE_REFUSED)
            return NULL;
#if ENGINE_JIT
        // get rid of any compiled blocks in this page -- unless
        // mem_write_prepare_rect already did, under one lock for the whole
        // rectangle this write belongs to -- and in every other mapping of it
        if (!write_prepared_covers(mem, page))
            jit_invalidate_page(mem->mmu.jit, page);
        if (entry->flags & P_SHARED)
            jit_note_shared_write(mem->mmu.jit, entry);
#endif

        // if page is cow, ~~milk~~ copy it

        if (way == MEM_WRITE_COPY || way == MEM_WRITE_FORCED) {
            // Breaking a copy-on-write page is a minor fault, and after a fork
            // it is most of the process's fault count.
            task_count_minflt();
            // current->general_lock was taken round this, against an exec that
            // could not happen: only `current` replaces its own mm, and it is
            // here. It cost a lock on every page a fork left to be copied, and
            // it was a deadlock with whoever has that lock and wants one held
            // here -- a signal frame is written under sighand->lock, and a
            // debugger reads this memory under its target's general_lock.
            read_to_write_lock(&mem->lock);
            entry = mem_pt(mem, page);
            if (entry == NULL) {
                write_to_read_lock(&mem->lock);
                return NULL;
            }
            // Asked again: the upgrade let other writers in first -- an
            // mprotect, a fork, a sibling's break of this very page.
            way = mem_write_way(entry, type);
            if (way == MEM_WRITE_REFUSED) {
                write_to_read_lock(&mem->lock);
                return NULL;
            }
            if (way == MEM_WRITE_IN_PLACE || way == MEM_WRITE_FORCED_IN_PLACE) {
                write_to_read_lock(&mem->lock);
                goto done_write_fault;
            }
            // Residency is re-checked HERE, after the upgrade, and not only in
            // the prologue at the top of this function. read_to_write_lock
            // releases the reader before it waits, and the evictor takes that
            // write lock -- so a page this function swapped in under the read
            // lock can be gone again by the time control reaches this line.
            // mem_break_cow_group then memcpy()s out of `data->data + offset`
            // with no page-table consultation, which on a released frame is a
            // HOST fault inside emulator C code, where the JIT's crash recovery
            // is not armed and nothing turns it into a guest signal.
            //
            // A copy-on-write page that only this address space still has is
            // the evictor's to take (swap_frame_eligible).
            if (pt_swapped(entry) &&
                    swap_fault_page_locked(mem, page) < 0) {
                write_to_read_lock(&mem->lock);
                return NULL;
            }
            entry = mem_pt(mem, page);
            if (entry == NULL) {
                write_to_read_lock(&mem->lock);
                return NULL;
            }
            // Copies this page and, on a 16 KiB-page host, the rest of its host
            // page: see the host-page packing comment above mem_break_cow_group.
            if (mem_break_cow_group(mem, page, way == MEM_WRITE_FORCED) < 0) {
                // The COW break did not happen, so there is no private page to
                // hand back, and returning the still-shared one would let the
                // guest's write land in the parent's (or a sibling's) memory.
                write_to_read_lock(&mem->lock);
                return NULL;
            }
            write_to_read_lock(&mem->lock);
            
        }
        
    }

done_write_fault:
    mem_note_written(entry, type);
    // The host page must take the store: a writable page's, whoever writes
    // it -- P_WRITE is the process's own now, never a debugger's -- and one a
    // forced write goes into in place. (Harmless for the second: the guest
    // page tables, not the host protection, decide what the guest may do.)
    if (entry != NULL && ((entry->flags & P_WRITE) || (type == MEM_WRITE_PTRACE &&
            mem_write_way(entry, type) == MEM_WRITE_FORCED_IN_PLACE))) {
        int host_err = mem_ensure_host_writable(entry);
        if (host_err < 0)
            return NULL;
    }
    void *ptr = mem_ptr_nofault(mem, addr, type, may_fault);
    assert(old_ptr == NULL || old_ptr == ptr || type == MEM_WRITE_PTRACE);
    return ptr;
}

void *mem_ptr(struct mem *mem, guest_addr_t addr, int type) {
    return mem_ptr_may_fault(mem, addr, type, NULL);
}

void *mem_ptr_locked(struct mem *mem, guest_addr_t addr, int type) {
    return mem_ptr_nofault(mem, addr, type, NULL);
}

void *mem_ptr_fault(struct mem *mem, guest_addr_t addr, int type) {
    page_t page = PAGE(addr);
    write_lock(&mem->lock);

    struct pt_entry *entry = mem_pt(mem, page);
    if (entry == NULL && mem_lazy_find(mem, page) != NULL) {
        mem_lazy_fault(mem, page);      // write lock already held
        entry = mem_pt(mem, page);
    }
    if (entry == NULL) {
        if (!mem_growsdown_allowed(mem, page)) {
            write_unlock(&mem->lock);
            return NULL;
        }
        mem_map_growsdown_group(mem, page);
        entry = mem_pt(mem, page);
    }

    // An evicted page must be faulted back here too, not only in mem_ptr: this
    // is the path handle_page_fault_interrupt takes, which is how a JIT or
    // interpreter access arrives.
    //
    // UNDER THE WRITE LOCK THIS FUNCTION ALREADY HOLDS, and that placement is
    // the whole point. The first version did it in a read-locked prologue and
    // then dropped the read lock to take the write lock -- and the evictor
    // takes the write lock, so it fits exactly in that gap. The page arrived
    // resident and was evicted again before this function looked at it, so
    // mem_ptr_nofault at the bottom returned NULL and the guest took a SIGSEGV
    // on a page that is perfectly well mapped.
    //
    // MEASURED. With the prototype's eviction scan slow enough that only one
    // sweep ever landed, the window never opened. Making the scan skip
    // unallocated directories (see swap_evict_mem) let a second sweep run while
    // the guest was faulting pages back in, and the arm64 verifier died with
    // SIGSEGV after 2064 evictions and 1656 faults. Every run since this moved
    // has passed -- five guest roots by three test shapes, plus repeated arm64
    // and amd64 batches. The mechanism above is an argument from the lock
    // protocol rather than an isolated repro; the observation is that the
    // failure appeared with the window open and has not been seen with it
    // closed.
    //
    // It must also come BEFORE the copy-on-write break below: mem_break_cow_group
    // memcpy()s straight out of `data->data + offset`, with no page-table
    // consultation, so a released frame there is a HOST fault inside emulator C
    // code, which nothing turns into a guest signal.
    //
    // The cost is that the pread runs with the address space exclusively
    // locked, which is 82 us at p50 on device and 683 us at p99.9 -- every
    // thread of the process stalls for it. Section 3.5 of the plan is explicit
    // that the shipping version has to drop, run, re-take and RE-WALK instead,
    // re-fetching mem_pt after every resume point. That is pager-core work; the
    // prototype takes the stall and stays correct.
    if (entry != NULL &&
            pt_swapped(entry)) {
        if (swap_fault_page_locked(mem, page) < 0) {
            // The slot could not be read: the bytes of a page the guest mapped
            // correctly are gone. Noted so handle_page_fault_interrupt delivers
            // SIGBUS/BUS_ADRERR rather than SIGSEGV -- Linux's answer for a
            // fault whose address is valid but whose contents could not be
            // fetched, and a different branch entirely for a program with a
            // SIGBUS handler. This comment used to claim the caller already did
            // that; it did not, and every swap read error came out as a
            // segmentation fault.
            task_note_swap_io_fault();
            write_unlock(&mem->lock);
            return NULL;
        }
        entry = mem_pt(mem, page);
        if (entry == NULL) {
            write_unlock(&mem->lock);
            return NULL;
        }
    }

    if (entry != NULL && mem_entry_is_unbacked(entry) && (entry->flags & P_RWX) != 0) {
        mem_back_page(mem, page);       // as in mem_ptr_may_fault
        task_count_minflt();
        entry = mem_pt(mem, page);
    }

    if (entry != NULL && (type == MEM_WRITE || type == MEM_WRITE_PTRACE)) {
        // The same decision as mem_ptr's write path, and under the write lock
        // all the way to the break, so it cannot go stale on the way.
        enum mem_write_way way = mem_write_way(entry, type);
        if (way == MEM_WRITE_REFUSED) {
            write_unlock(&mem->lock);
            return NULL;
        }
#if ENGINE_JIT
        jit_invalidate_page(mem->mmu.jit, page);
        if (entry->flags & P_SHARED)
            jit_note_shared_write(mem->mmu.jit, entry);
#endif
        if (way == MEM_WRITE_COPY || way == MEM_WRITE_FORCED) {
            // Breaking a copy-on-write page is a minor fault, and after a fork
            // it is most of the process's fault count.
            task_count_minflt();
            // Same group break as mem_ptr's path above.
            int break_err = mem_break_cow_group(mem, page, way == MEM_WRITE_FORCED);
            if (break_err < 0) {
                // No private page means no writable pointer. A page that could
                // not be read to copy it -- a file page past the end of its
                // file -- is SIGBUS on Linux, not SIGSEGV: the address is
                // valid, its contents could not be had.
                if (break_err == _EIO)
                    task_note_swap_io_fault();
                write_unlock(&mem->lock);
                return NULL;
            }
            entry = mem_pt(mem, page);
        }
        mem_note_written(entry, type);
    }

    if (entry != NULL && ((entry->flags & P_WRITE) || (type == MEM_WRITE_PTRACE &&
            mem_write_way(entry, type) == MEM_WRITE_FORCED_IN_PLACE))) {
        int host_err = mem_ensure_host_writable(entry);
        if (host_err < 0) {
            write_unlock(&mem->lock);
            return NULL;
        }
    }

    void *ptr = mem_ptr_nofault(mem, addr, type, NULL);
    write_unlock(&mem->lock);
    return ptr;
}

static void *mem_mmu_translate(struct mmu *mmu, guest_addr_t addr, int type) {
    struct mem *mem = container_of(mmu, struct mem, mmu);
    void *ptr = mem_ptr_nofault(mem, addr, type, NULL);
    if (ptr == NULL && type == MEM_READ && current != NULL &&
            current->abi == GUEST_ABI_AMD64 && amd64_jit_debug_enabled()) {
        enum { AMD64_JIT_TRANSLATE_TRACE_BUDGET = 64 };
        static unsigned amd64_jit_translate_trace_count;
        if (amd64_jit_translate_trace_count < AMD64_JIT_TRANSLATE_TRACE_BUDGET) {
            amd64_jit_translate_trace_count++;
            struct pt_entry *entry = mem_pt(mem, PAGE(addr));
            if (entry == NULL) {
                fprintf(stderr,
                        "[amd64-jit] mmu miss addr=%#llx page=%#llx page_limit=%#llx mmap=[%#llx,%#llx) mem=%p current_mem=%p no-entry\n",
                        (unsigned long long) addr,
                        (unsigned long long) PAGE(addr),
                        (unsigned long long) mem->page_limit,
                        (unsigned long long) mem->mmap_floor,
                        (unsigned long long) mem->mmap_ceiling,
                        (void *) mem,
                        current != NULL ? (void *) current->mem : NULL);
            } else {
                fprintf(stderr,
                        "[amd64-jit] mmu miss addr=%#llx page=%#llx flags=%#x data=%p off=%zu type=%d mem=%p current_mem=%p\n",
                        (unsigned long long) addr,
                        (unsigned long long) PAGE(addr),
                        entry->flags,
                        entry->data != NULL ? entry->data->data : NULL,
                        pt_offset(entry),
                        type,
                        (void *) mem,
                        current != NULL ? (void *) current->mem : NULL);
            }
        }
    }
    if (ptr == NULL || type != MEM_WRITE)
        return ptr;

    struct pt_entry *entry = mem_pt(mem, PAGE(addr));
    if (entry == NULL)
        return NULL;
    if (mem_ensure_host_writable(entry) < 0)
        return NULL;
    return ptr;
}

static struct mmu_ops mem_mmu_ops = {
    .translate = mem_mmu_translate,
};

int mem_segv_reason(struct mem *mem, guest_addr_t addr) {
    struct pt_entry *pt = mem_pt(mem, PAGE(addr));
    if (pt == NULL)
        return SEGV_MAPERR_;
    return SEGV_ACCERR_;
}

size_t real_page_size;
__attribute__((constructor)) static void get_real_page_size(void) {
    real_page_size = sysconf(_SC_PAGESIZE);
}

void mem_coredump(struct mem *mem, const char *file) {
    int fd = open(file, O_CREAT | O_RDWR | O_TRUNC, 0666);
    if (fd < 0) {
        perror("open");
        return;
    }
    if (ftruncate(fd, 0xffffffff) < 0) {
        perror("ftruncate");
        close(fd);
        return;
    }

    // The walk reads entry->data and then dereferences it, and a sibling's
    // munmap frees that struct data (pt_unmap_always_unlocked) under the write
    // lock, so this needs the read lock for exactly the reason the /proc
    // walkers take it. Quiesce-aware, or a writer already inside the
    // mem-quiesce barrier is left waiting on a reader it cannot evict.
    //
    // Two things a reviver has to know, because the lock is then held across an
    // unbounded run of lseek()/write() calls -- the shape this codebase has
    // been bitten by before (mem_defer_fd_close exists because pt_unmap held
    // this lock across a guest fd's ->close). First, why it is tolerable here:
    // `fd` is a HOST descriptor, opened at the top of this function, so the
    // writes go straight to the host filesystem and can never block waiting on
    // a guest process the way a guest ->close can. Second, the precondition:
    // the caller must not already hold mem->lock in write mode, or this
    // deadlocks outright. A crash handler is the likeliest reviver, and a crash
    // handler is exactly the code that might already be inside the write lock.
    mem_read_lock_quiesce_aware(mem);
    int pages = 0;
    for (page_t page = mem_next_mapped_page(mem, 0);
         page != BAD_PAGE && page < mem->page_limit;
         page = mem_next_mapped_page(mem, page + 1)) {
        struct pt_entry *entry = mem_pt(mem, page);
        if (entry == NULL)
            continue;
        pages++;
        if (entry->data->data == NULL)
            continue;
        if (lseek(fd, page << PAGE_BITS, SEEK_SET) < 0) {
            perror("lseek");
            break;
        }
        // pt_offset(entry) is this page's byte offset INTO the mapping's host
        // memory, set per page by pt_map. Writing data->data without it dumped
        // the mapping's FIRST page for every page of the mapping: a 1 MiB
        // mapping wrote page 0 into 256 different file offsets. mem_ptr and the
        // COW break (both in this file) get this right; this one did not, and
        // it has no caller, so nothing was going to notice until somebody
        // revived it.
        if (write(fd, (char *) entry->data->data + pt_offset(entry), PAGE_SIZE) < 0) {
            perror("write");
            break;
        }
    }
    mem_read_unlock_quiesce_aware(mem);
    printk("WARNING: dumped %d pages\n", pages);
    close(fd);
}

void mem_ref_cnt_mod(struct mem *mem, int value) { // value should only be -1 or 1.
    // Keep track of how many threads are referencing this mem. Maintained
    // unconditionally (see task_ref_cnt_mod): mm_release gates teardown on
    // this count, and the old doEnableExtraLocking preference could be
    // toggled mid-run, leaving the count permanently imbalanced.
    if(mem == NULL) {
            return;
    }

    if (value != 1 && value != -1) {
        printk("ERROR: invalid mem refcount delta %d\n", value);
        return;
    }

    int old_count = atomic_load_explicit(&mem->reference.count, memory_order_relaxed);
    do {
        if((old_count + value) < 0) { // Prevent the count from going negative.
            void *caller = __builtin_return_address(0);
            Dl_info caller_info = {};
            const char *caller_name = "?";
            ptrdiff_t caller_offset = 0;
            if (caller != NULL && dladdr(caller, &caller_info) != 0 && caller_info.dli_sname != NULL) {
                caller_name = caller_info.dli_sname;
                caller_offset = (char *) caller - (char *) caller_info.dli_saddr;
            }
            printk("ERROR: Attempt to decrement mem reference count to be negative, ignoring(%d:%d) caller=%s+%td addr=%p mem=%p\n",
                   old_count, value, caller_name, caller_offset, caller, mem);
            return;
        }
    } while (!atomic_compare_exchange_weak_explicit(&mem->reference.count, &old_count, old_count + value,
                                                    memory_order_acq_rel, memory_order_relaxed));
}

int mem_ref_cnt_get(struct mem *mem) {
    if (mem == NULL) return 0;
    int cnt = atomic_load_explicit(&mem->reference.count, memory_order_acquire);
    if((cnt < 0) || ( cnt > 1000)) // Stupid kluge while I fix this brain damage
        cnt = 0;
    return cnt;
}

#include "emu/memory/swap.inc"
