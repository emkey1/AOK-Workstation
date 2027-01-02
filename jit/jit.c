#define DEFAULT_CHANNEL instr
#include "debug.h"
#include "jit/jit.h"
#include "kernel/guestprof.h"
#include "kernel/jit_idle.h"
#include "jit/gen.h"
#include "jit/frame.h"
#include "emu/cpu.h"
#include "emu/memory.h"
#include "emu/interrupt.h"
#include "emu/fpenv.h"
#include "kernel/task.h"
#include "fs/fd.h"
#include "fs/overlay.h"
#include "kernel/personality.h"
#include "util/list.h"
#include "util/sync.h"
#include <limits.h>
#include <stdatomic.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#if __APPLE__
#include <dlfcn.h>
#include <sys/ucontext.h>
// Leaf header: kern_return_t's value names and nothing else. Deliberately not
// <mach/mach.h>, which drags in the headers that turn PAGE_SIZE into a runtime
// variable (see kernel/checkpoint.c's note about what that does to a later
// static array).
#include <mach/kern_return.h>
#endif
#include "emu/host_fault.h"
#include "util/thread-buffer.h"

extern int current_pid(struct task *task);

// Translations that programs share, below (jit/jit/text.inc).
static struct jit *jit_new_text(struct jit_text *text);
static bool jit_texts_leave(struct jit *jit, page_t start, page_t end);
static void jit_texts_settle(struct jit *jit);
static void jit_text_note_retired(struct jit_text *text);

#include "jit/jit/debug.inc"

#include "jit/jit/faults.inc"

#define JIT_HASH_HEAD 2
static inline size_t *jit_hash_size_of(struct jit_block **hash) {
    return (size_t *) &hash[-2];
}

// Nobody looks through them any more: the caller holds the jetsam lock for writing, or
// every user of a shared table has (jit_texts_free_retired).
static void jit_free_old_hashes(struct jit *jit) {
    struct jit_block **hash;
    while ((hash = jit->hash_old) != NULL) {
        __atomic_store_n(&jit->hash_old, (struct jit_block **) hash[-1], __ATOMIC_RELAXED);
        free(hash - JIT_HASH_HEAD);
    }
}

#define JIT_TEXT_HASH_SIZE 64
static struct jit *jit_new_sized(struct mmu *mmu, size_t size, size_t hash_size) {
    struct jit *jit = calloc(1, size);
    if (!jit) {
        // Handle allocation failure
        printk("ERROR: Failed to allocate memory for JIT\n");
        return NULL;
    }
    for (int i = 0; i < JIT_LOOKUP_STRIPES; i++)
        pthread_mutex_init(&jit->lookup_lock[i], NULL);
    lock_init(&jit->lock, "jit_new\0");
    lock(&jit->lock, 0);
    jit->mmu = mmu;
    jit_resize_hash(jit, hash_size);
    wrlock_init(&jit->jetsam_lock);
    unlock(&jit->lock);
    return jit;
}

// Without what an address space's has, and with room for few blocks: there are many.
static struct jit *jit_new_text(struct jit_text *text) {
    struct jit *jit = jit_new_sized(NULL, offsetof(struct jit, page_blocks), JIT_TEXT_HASH_SIZE);
    if (jit != NULL)
        jit->text = text;
    return jit;
}

struct jit *jit_new(struct mmu *mmu) {
    struct jit *jit = jit_new_sized(mmu, sizeof(struct jit), JIT_INITIAL_HASH_SIZE);
    if (jit != NULL) {
        jit->page_hash = calloc(JIT_INITIAL_PAGE_HASH_SIZE, sizeof(*jit->page_hash));
        jit->page_hash_size = JIT_INITIAL_PAGE_HASH_SIZE;
    }
    return jit;
}

// Exclude any CLONE_VM sibling thread still executing chained JIT code in
// this jit before a full-address-space teardown (mem_destroy) invalidates
// and frees every block. do_exit_group() SIGKILLs sibling threads
// asynchronously and does not wait for them to actually stop, so without
// this a live sibling can still be mid-jit_enter, reading/patching block-
// chain jump_ip backlinks concurrently with the teardown -- corrupting a
// jumps_from[] list so jit_block_disconnect later dereferences a freed/
// garbage prev_block, taking a wild host write that aborts the whole
// process (jit_crash_bus_fn's "untranslatable bad access" path, since this
// runs outside guest-execution's sigsetjmp region and can't be translated
// into a guest signal). Every OTHER block-freeing path already excludes
// readers this way (write_wanted + jetsam_write_lock_timed) before touching
// a block; mem_destroy's pt_unmap_always/jit_free sweep didn't, which is
// exactly the gap this closes. Returns false on timeout (a permanently
// stuck reader, e.g. one that crashed under a debugger before releasing its
// lock) -- the caller must still proceed with teardown regardless. The
// lock is intentionally never released: jit_free frees the struct it lives
// inside, so "free while holding" is the only safe shape (see jit.h).
bool jit_teardown_lock(struct jit *jit) {
    if (jit == NULL)
        return false;
    atomic_fetch_add_explicit(&jit->write_wanted, 1, memory_order_seq_cst);
    bool got_lock = jetsam_write_lock_timed(jit);
    atomic_fetch_sub_explicit(&jit->write_wanted, 1, memory_order_seq_cst);
    if (!got_lock) {
        printk("JIT: teardown_lock timed out waiting for a stuck jit_enter reader; "
               "proceeding with process-exit teardown unprotected\n");
        return false;
    }
    // mem_destroy calls pt_unmap_always right after this; without the flag,
    // jit_invalidate_lock there would retry the same non-recursive write
    // lock on this same thread and always time out (5s on every process
    // exit -- seen on device as the whole boot crawling).
    jit->teardown_locked = true;
    return true;
}

// Same CLONE_VM-sibling exclusion as jit_teardown_lock, but for a LIVE
// invalidation sweep that doesn't end in freeing the jit struct -- the lock
// must be released afterward so execution can continue. Closes the same gap
// jit_teardown_lock closed for mem_destroy, but for the ordinary munmap/
// mremap/brk-shrink path (memory.c's pt_unmap_always), which invalidates
// blocks just as often and previously took no jetsam_lock at all: a sibling
// thread could be mid-jit_enter, chained into a block this thread is about
// to disconnect, when jit_block_unlink_predecessors patches a predecessor's
// jump_ip -- if that predecessor is concurrently freed by the sibling's own
// (properly write-locked) eviction, the patch writes through a dangling
// pointer and jit_crash_bus_fn aborts the whole app (seen on device: a
// systemd munmap() SIGBUS'd inside jit_block_disconnect while a sibling
// thread was still executing).
//
// NOT used by the gadget-invoked invalidation paths (arm64_ic_ivau,
// riscv64_fence_i) or the write-fault paths (mem_ptr_fault/mem_ptr_nofault):
// those run from inside guest execution, already holding jetsam_lock for
// read on the calling thread, and re-acquiring it for write here would
// self-deadlock.
bool jit_invalidate_lock(struct jit *jit) {
    if (jit == NULL)
        return false;
    // mem_destroy already holds this write lock (via jit_teardown_lock,
    // never released) before its own pt_unmap_always call reaches here.
    // Re-attempting a non-recursive write lock on the same
    // thread can't succeed and would just burn the full timeout on every
    // process exit; treat it as "already excluded" and skip re-acquiring.
    if (jit->teardown_locked)
        return false;
    atomic_fetch_add_explicit(&jit->write_wanted, 1, memory_order_seq_cst);
    bool got_lock = jetsam_write_lock_timed(jit);
    atomic_fetch_sub_explicit(&jit->write_wanted, 1, memory_order_seq_cst);
    if (!got_lock)
        printk("JIT: invalidate_lock timed out waiting for a stuck jit_enter reader; "
               "proceeding with live invalidation unprotected\n");
    return got_lock;
}

void jit_invalidate_unlock(struct jit *jit) {
    if (jit != NULL)
        wrlock_write_drop(&jit->jetsam_lock);
}

// Callers must precede this (and any preceding jit_invalidate_range sweep
// of the same jit, e.g. mem_destroy's pt_unmap_always) with
// jit_teardown_lock -- see jit_teardown_lock for why. The teardown lock is
// never released; the struct is freed while it is held.
void jit_free(struct jit *jit) {
    if (!jit) return;
    jit_lineage_detach(jit);
    lock(&jit->lock, 0);
    for (size_t i = 0; i < jit->hash_size; i++)
        while (jit->hash[i] != NULL)
            jit_block_free(jit, jit->hash[i]);
    jit_texts_leave(jit, 0, BAD_PAGE);
    jit_free_jetsam(jit);
    free(jit->page_hash);
    jit_free_old_hashes(jit);
    if (jit->hash != NULL)
        free(jit->hash - JIT_HASH_HEAD);
    free(jit->code_writes);
    jit_shared_free(jit);
    unlock(&jit->lock);
    for (int i = 0; i < JIT_LOOKUP_STRIPES; i++)
        pthread_mutex_destroy(&jit->lookup_lock[i]);
    free(jit);
}

static inline uintptr_t *blocks_list(struct jit *jit, page_t page) {
    // Page numbers are dense small integers, so plain modulo distributes fine here.
    return &jit->page_hash[page & (jit->page_hash_size - 1)];
}

// Block addresses are clustered (aligned entry points, dense code pages), and
// hash sizes are powers of two, so a plain modulo uses only the low address
// bits and piles blocks into a fraction of the buckets. Mix with the 64-bit
// golden ratio and take high bits before reducing.
static inline size_t jit_hash_bucket(guest_addr_t addr, size_t size) {
    return (size_t) ((addr * 0x9E3779B97F4A7C15ull) >> 32) % size;
}

// Drop this page's translations. Caller holds jit->lock; returns whether
// any block was dropped, which obliges the caller to bump cleanup_seq.
static bool jit_invalidate_page_locked(struct jit *jit, page_t page) {
    bool invalidated = false;
    // Most pages have none (jit_invalidate_range).
    bool any = atomic_load_explicit(&jit->page_blocks[page % JIT_PAGE_COUNTS], memory_order_relaxed) != 0;
    // Those that start in it, and those that start in the one before and end in it.
    for (page_t from = page > 0 ? page - 1 : page; any && from <= page; from++) {
        // A single page bucket can hold at most every block on this jit, so
        // more iterations than num_blocks means the page linkage has a
        // cycle -- observed as an unkillable 100%-CPU hang here (a store
        // fault's SMC invalidation walking a corrupted list) after heavy
        // guest JIT churn (node/V8 under npm). Cap the walk at that exact
        // bound: on overrun, log loudly and stop rather than spin forever.
        // The remaining blocks stay compiled (a bounded SMC-staleness risk,
        // vs. an infinite hang) and the surrounding fault path proceeds.
        size_t guard = jit->num_blocks + 1;
        for (uintptr_t word = *blocks_list(jit, from), next; word != 0; word = next) {
            struct jit_block *block = container_of(jit_link_of(word), struct jit_block, page);
            next = block->page.next;
            if (guard-- == 0) {
                printk("BUG: jit_invalidate_range cyclic page list "
                       "jit=%p page=%u num_blocks=%zu; breaking\n",
                       (void *) jit, page, jit->num_blocks);
                break;
            }
            // The bucket is shared by every page congruent to this one
            // mod page_hash_size, so it holds other pages' blocks too.
            // Only this page's are stale. Dropping the others
            // made a write to any data page throw away every block whose
            // code page shares its bucket -- and a write spanning 1024
            // pages, the whole process's translations, with every thread
            // then stalling in the jetsam cleanup. Keeping them is what
            // makes the table's size matter: see jit_resize_page_hash.
            if (PAGE(block->addr) != page && PAGE(jit_block_end(block)) != page)
                continue;
            jit_block_retire(jit, block);
            invalidated = true;
        }
    }
    // No block touches the page now; a store to shared memory need not find it.
    jit_shared_forget_page(jit, page);
    return invalidated;
}

static void jit_invalidated(struct jit *jit) {
    // Invalidated blocks stay allocated (jetsam) until a write-locked
    // cleanup, so per-thread dispatch caches, frame->last_block, and the
    // assembly ret_cache still hold pointers to their now-STALE
    // translations. Bump cleanup_seq so every frontend purges those at its
    // next block boundary — without this, a thread kept executing the old
    // translation of a recycled code address indefinitely. Real case: V8's
    // concurrent Sparkplug thread garbage-collects baseline code and
    // reuses the address for a different function's code (invalidating
    // correctly via IC IVAU -> here); the main thread's cached stale
    // translation then ran the OLD function's code against the NEW
    // function's frames -> npm/node crashed ~50% of runs (LoadIC probing
    // a feedback slot of the wrong IC kind, V8 CHECK failures, SIGSEGV).
    atomic_fetch_add_explicit(&jit->cleanup_seq, 1, memory_order_relaxed);
}

static inline void jit_count_pages(struct jit *jit, struct jit_block *block, unsigned by) {
    if (block->in_text)
        return;
    atomic_fetch_add_explicit(&jit->page_blocks[PAGE(block->addr) % JIT_PAGE_COUNTS], by, memory_order_relaxed);
    if (PAGE(block->addr) != PAGE(jit_block_end(block)))
        atomic_fetch_add_explicit(&jit->page_blocks[PAGE(jit_block_end(block)) % JIT_PAGE_COUNTS], by, memory_order_relaxed);
}

void jit_invalidate_range(struct jit *jit, page_t start, page_t end) {
    // A block inserted while this looks is one that would have been inserted
    // just after the lock was let go: it is the compile's to notice the write.
    while (start < end && atomic_load_explicit(&jit->page_blocks[start % JIT_PAGE_COUNTS],
            memory_order_relaxed) == 0)
        start++;
    if (start == end)
        return;
    lock(&jit->lock, 0);
    bool invalidated = false;
    for (page_t page = start; page < end; page++)
        invalidated |= jit_invalidate_page_locked(jit, page);
    if (invalidated)
        jit_invalidated(jit);
    unlock(&jit->lock);
}

// Every page a rectangle of `rows` rows of `row_bytes` bytes, `stride` apart
// from `start`, covers, under ONE jit->lock -- see mem_write_prepare_rect,
// the reason this exists. Rows advance, so a page shared by consecutive
// rows (stride under a page) is visited once.
void jit_invalidate_rect(struct jit *jit, guest_addr_t start, uint64_t stride,
        uint64_t row_bytes, uint32_t rows) {
    if (rows == 0 || row_bytes == 0)
        return;
    lock(&jit->lock, 0);
    bool invalidated = false;
    page_t next = PAGE(start);
    for (uint32_t r = 0; r < rows; r++) {
        guest_addr_t row = (guest_addr_t) (start + (uint64_t) r * stride);
        page_t first = PAGE(row), last = PAGE(row + row_bytes - 1);
        for (page_t page = first > next ? first : next; page <= last; page++)
            invalidated |= jit_invalidate_page_locked(jit, page);
        if (last + 1 > next)
            next = last + 1;
    }
    if (invalidated)
        jit_invalidated(jit);
    unlock(&jit->lock);
}

void jit_invalidate_page(struct jit *jit, page_t page) {
    jit_invalidate_range(jit, page, page + 1);
}

#include "jit/jit/code_writes.inc"

static inline pthread_mutex_t *jit_lookup_stripe(struct jit *jit, guest_addr_t addr) {
    return &jit->lookup_lock[jit_hash_bucket(addr, JIT_LOOKUP_STRIPES)];
}

static void jit_resize_hash(struct jit *jit, size_t new_size) {
    TRACE_(verbose, "%d resizing hash to %lu, using %lu bytes for gadgets\n", current_pid(current), new_size, jit->mem_used);
    _Static_assert(JIT_INITIAL_HASH_SIZE % JIT_LOOKUP_STRIPES == 0, "a bucket's stripe must survive a resize");
    // Ahead of the buckets, JIT_HASH_HEAD words: how many there are, and when it is out of
    // use, the next such one.
    struct jit_block **new_hash = calloc(new_size + JIT_HASH_HEAD, sizeof(*new_hash));
    if (new_hash == NULL)
        return; // keep the one there is
    new_hash += JIT_HASH_HEAD;
    *jit_hash_size_of(new_hash) = new_size;
    for (int i = 0; i < JIT_LOOKUP_STRIPES; i++)
        pthread_mutex_lock(&jit->lookup_lock[i]);
    for (size_t i = 0; i < jit->hash_size; i++) {
        for (struct jit_block *block = jit->hash[i], *next; block != NULL; block = next) {
            next = block->next;
            struct jit_block **bucket = &new_hash[jit_hash_bucket(block->addr, new_size)];
            block->next = *bucket;
            *bucket = block;
        }
    }
    // Somebody may be looking through the old one without a lock (jit_lookup_shared).
    struct jit_block **old = jit->hash;
    __atomic_store_n(&jit->hash, new_hash, __ATOMIC_RELEASE);
    if (old != NULL) {
        old[-1] = (void *) jit->hash_old;
        __atomic_store_n(&jit->hash_old, old, __ATOMIC_RELAXED);
        // Not before the new one is there: who counts from here looks in that.
        if (jit->text != NULL)
            jit_text_note_retired(jit->text);
    }
    jit->hash_size = new_size;
    for (int i = JIT_LOOKUP_STRIPES - 1; i >= 0; i--)
        pthread_mutex_unlock(&jit->lookup_lock[i]);
}

// Every write to guest memory from the kernel (mem_ptr with MEM_WRITE) and
// every munmap walks the page_hash bucket of each page it touches, and a
// bucket keeps the blocks of every page congruent to that one. At a fixed
// 1024 buckets a process with tens of thousands of blocks has all of them
// occupied, dozens deep, so a syscall writing a 1280x720 frame (~1800 page
// visits) spent ~4 ms walking lists that never held a block of the pages it
// wrote -- 13x the copy itself. Growing the table with num_blocks keeps most
// buckets empty, so a data page's walk is usually a single empty-list check.
// Caller holds jit->lock, which every blocks_list() user does.
static void jit_resize_page_hash(struct jit *jit, size_t new_size) {
    uintptr_t *new_hash = calloc(new_size, sizeof(*new_hash));
    if (new_hash == NULL)
        return; // keep the smaller table: slower, never wrong
    uintptr_t *old_hash = jit->page_hash;
    jit->page_hash = new_hash;
    jit->page_hash_size = new_size;
    // Every block linked into a page list is also in the address hash, so
    // walking the address hash finds them all; relink each as jit_insert did.
    for (size_t i = 0; i < jit->hash_size; i++) {
        for (struct jit_block *block = jit->hash[i]; block != NULL; block = block->next) {
            jit_link_remove(&block->page);
            jit_link_add(blocks_list(jit, PAGE(block->addr)), &block->page, 0);
        }
    }
    free(old_hash);
}

static atomic_ulong jit_blocks_live;
static atomic_ullong jit_blocks_live_bytes;
static atomic_ullong jit_blocks_made_bytes;
static atomic_ullong jit_blocks_wake_bytes = ULLONG_MAX;

void jit_blocks_get(unsigned long *blocks, unsigned long long *bytes) {
    *blocks = atomic_load_explicit(&jit_blocks_live, memory_order_relaxed);
    *bytes = atomic_load_explicit(&jit_blocks_live_bytes, memory_order_relaxed);
}

unsigned long long jit_blocks_made(void) {
    return atomic_load_explicit(&jit_blocks_made_bytes, memory_order_relaxed);
}

void jit_blocks_wake_above(unsigned long long bytes) {
    atomic_store_explicit(&jit_blocks_wake_bytes, bytes, memory_order_relaxed);
}

static void jit_insert(struct jit *jit, struct jit_block *block) {
    jit->mem_used += block->used;
    jit->num_blocks++;
    atomic_fetch_add_explicit(&jit_blocks_live, 1, memory_order_relaxed);
    size_t size = jit_block_size(block);
    atomic_fetch_add_explicit(&jit_blocks_made_bytes, size, memory_order_relaxed);
    unsigned long long live = size +
        atomic_fetch_add_explicit(&jit_blocks_live_bytes, size, memory_order_relaxed);
    if (unlikely(live > atomic_load_explicit(&jit_blocks_wake_bytes, memory_order_relaxed)) &&
            atomic_exchange_explicit(&jit_blocks_wake_bytes, ULLONG_MAX, memory_order_relaxed) != ULLONG_MAX)
        jit_idle_wake();
    jit_count_pages(jit, block, 1);
    // target an average hash chain length of 1-2
    if (jit->num_blocks >= jit->hash_size * 2)
        jit_resize_hash(jit, jit->hash_size * 2);
    // One page bucket per two blocks: a process's code pages then occupy
    // a small fraction of the buckets (a code page holds many blocks), and
    // a write to a data page usually finds its bucket empty.
    if (jit->num_blocks >= jit->page_hash_size * 2 && jit->text == NULL)
        jit_resize_page_hash(jit, jit->page_hash_size * 2);

    pthread_mutex_lock(jit_lookup_stripe(jit, block->addr));
    struct jit_block **bucket = &jit->hash[jit_hash_bucket(block->addr, jit->hash_size)];
    block->next = *bucket;
    __atomic_store_n(bucket, block, __ATOMIC_RELEASE);
    pthread_mutex_unlock(jit_lookup_stripe(jit, block->addr));
    if (!block->in_text)
        jit_link_add(blocks_list(jit, PAGE(block->addr)), &block->page, 0);
}

// The table a block that `jit`'s threads run is in.
static inline struct jit *jit_block_owner(struct jit *jit, const struct jit_block *block) {
    return block->in_text ? (struct jit *) block->page.next : jit;
}

static inline struct jit_block *jit_block_found(struct jit_block *block) {
    if (unlikely(__atomic_load_n(&block->age, __ATOMIC_RELAXED) != 0)) {
        __atomic_store_n(&block->age, 0, __ATOMIC_RELAXED);
        unsigned char uses = __atomic_load_n(&block->uses, __ATOMIC_RELAXED);
        if (uses < JIT_USES_MOST)
            __atomic_store_n(&block->uses, uses + 1, __ATOMIC_RELAXED);
    }
    return block;
}

static struct jit_block *jit_lookup(struct jit *jit, guest_addr_t addr) {
    struct jit_block *block = jit->hash[jit_hash_bucket(addr, jit->hash_size)];
    for (; block != NULL; block = block->next)
        if (block->addr == addr)
            return jit_block_found(block);
    return NULL;
}

// The same for a thread that holds only the jetsam read lock, which is what
// keeps the block it finds from being freed: see jit.lookup_lock. Most find it,
// and those take no lock: programs that share a table stood in line there, three
// times as long as the rest of it took with four of them. Nothing they can come to
// is freed while they look, neither a block nor a table that was outgrown, so the
// worst a change beside them does is to lead them elsewhere, and then the chain's
// own lock has the answer.
static struct jit_block *jit_lookup_shared(struct jit *jit, guest_addr_t addr) {
    struct jit_block **hash = __atomic_load_n(&jit->hash, __ATOMIC_ACQUIRE);
    struct jit_block *block = __atomic_load_n(
            &hash[jit_hash_bucket(addr, *jit_hash_size_of(hash))], __ATOMIC_ACQUIRE);
    for (int i = 0; i < 16 && block != NULL; i++) {
        if (block->addr == addr && !__atomic_load_n(&block->is_jetsam, __ATOMIC_RELAXED))
            return jit_block_found(block);
        block = __atomic_load_n(&block->next, __ATOMIC_ACQUIRE);
    }
    pthread_mutex_t *stripe = jit_lookup_stripe(jit, addr);
    pthread_mutex_lock(stripe);
    block = jit_lookup(jit, addr);
    pthread_mutex_unlock(stripe);
    return block;
}

// i386_cpu: for an i386 block, the state it is about to run on (the JIT's own
// copy: current->cpu is as old as the last interrupt). A hint, no more.
static struct jit_block *jit_block_compile_common(guest_addr_t ip, struct tlb *tlb,
        bool amd64, bool arm64, bool riscv64, bool ppc64, bool *fallback_to_interp,
        const struct cpu_state *i386_cpu) {
    struct gen_state state;
    TRACE("%d %08llx --- compiling:\n", current_pid(current), (unsigned long long) ip);
    if (amd64)
        amd64_jit_debug("compile ip=%llx comm=%s abi=%d", (unsigned long long) ip,
                current != NULL ? current->comm : "(null)",
                current != NULL ? current->abi : -1);
    if (amd64)
        amd64_jit_note_compile_attempt();

    if (fallback_to_interp != NULL)
        *fallback_to_interp = false;

    bool started = arm64 ? gen_start_arm64(ip, &state)
                 : riscv64 ? gen_start_riscv64(ip, &state)
                 : ppc64 ? gen_start_ppc64(ip, &state)
                 : amd64 ? gen_start_amd64(ip, &state)
                 : (gen_start(ip, &state) && (gen_start_x86_profile(ip, &state), true));
    if (!started)
        return NULL;
    state.fp_traps = atomic_load_explicit(&tlb->mmu->jit->fp_traps, memory_order_relaxed);
    // the vtype in force now is the best guess for the block's vector
    // instructions (gen.c, gen_riscv64_vector)
    if (riscv64 && current != NULL && !(current->cpu.riscv64_vtype >> 63))
        state.riscv64_vtype = current->cpu.riscv64_vtype;
    // and the x87 stack as it is now the best guess for where it will be the
    // next time (gen/x87_known.inc): only where registers are held as doubles
    if (i386_cpu != NULL && (i386_cpu->x87_mode & 6) != 0) {
        state.x87_known = true;
        state.x87_ktop = i386_cpu->x87_top & 7;
        state.x87_kvalid = i386_cpu->x87_valid;
    }
    if (riscv64 && current != NULL && !riscv64_v_enabled(current))
        state.riscv64_v_off = true;
    state.oom_active = true;
    // _setjmp, not setjmp: on Darwin (BSD semantics, unlike glibc) plain
    // setjmp/longjmp save and restore the signal mask, which is a real
    // sigprocmask SYSCALL -- and this runs once per block compilation, so a
    // translation-heavy guest pays it constantly. It showed up as
    // cpu_step_to_interrupt -> setjmp -> sigprocmask in a gcc-compile profile.
    // Nothing between here and gen()'s longjmp touches the signal mask (this
    // region is pure decode plus realloc), so there is no mask to preserve.
    // Same reasoning as the crash-unwind sigsetjmp's savemask=0 below.
    if (_setjmp(state.oom_recovery) != 0) {
        // OOM hit during compilation; free the partial block and signal failure
        free(state.block);
        return NULL;
    }
    // HLE (jit/hle.c): if this block starts at a fingerprinted libc function
    // and the feature is enabled, the whole block is one hle_call gadget --
    // skip per-instruction translation entirely.
    tlb->fetch_failed = false;
    bool hle_block = (arm64 || riscv64 || ppc64) && hle_try_emit(&state, tlb, ip,
            arm64 ? GUEST_ABI_ARM64 : riscv64 ? GUEST_ABI_RISCV64 : GUEST_ABI_PPC64);
    while (!hle_block) {
        if (!gen_step(&state, tlb))
            break;
        // no block should span more than 2 pages
        // guarantee this by limiting total block size to 1 page
        // guarantee that by stopping as soon as there's less space left than
        // the maximum length of an x86 instruction
        // TODO refuse to decode instructions longer than 15 bytes
        guest_addr_t consumed = arm64 ? state.arm64_ip - ip
                              : riscv64 ? state.riscv64_ip - ip
                              : ppc64 ? state.ppc64_ip - ip
                              : amd64 ? state.amd64_ip - ip
                              : state.ip - ip;
        if (consumed >= PAGE_SIZE - 15) {
            gen_exit(&state);
            break;
        }
    }

    if (amd64 && (state.amd64_abort_block_to_interp || state.amd64_fallback_to_interp)) {
        amd64_jit_debug("compile fallback ip=%llx fallback_ip=%llx",
                (unsigned long long) ip,
                (unsigned long long) state.amd64_fallback_ip);
        amd64_jit_note_compile_fallback(&state, ip);
        free(state.block);
        if (fallback_to_interp != NULL)
            *fallback_to_interp = true;
        return NULL;
    }

    gen_end(&state);
    if (amd64) {
        amd64_jit_note_compile_success();
        amd64_jit_debug("compile block ip=%llx end=%llx size=%zu",
                (unsigned long long) ip,
                (unsigned long long) jit_block_end(state.block),
                state.size);
    }
    if (arm64)
        assert(state.arm64_ip - ip <= PAGE_SIZE);
    else if (riscv64)
        assert(state.riscv64_ip - ip <= PAGE_SIZE);
    else if (ppc64)
        assert(state.ppc64_ip - ip <= PAGE_SIZE);
    else if (amd64)
        assert(state.amd64_ip - ip <= PAGE_SIZE);
    else
        assert(state.ip - ip <= PAGE_SIZE);
    state.block->no_share = hle_block || state.jitprof != NULL;
    state.block->fetch_failed = tlb->fetch_failed;
    return state.block;
}

#include "jit/jit/fork_xcache.inc"

// The per-arch compile wrappers below: the parent's block if there is one,
// else a translation.
static struct jit_block *jit_block_inherit_or_compile(guest_addr_t ip, struct tlb *tlb,
        unsigned arch_idx, bool amd64, bool arm64, bool riscv64, bool ppc64, bool *fallback_to_interp,
        const struct cpu_state *i386_cpu) {
    bool timing = jit_timing_enabled();
    unsigned long long start = timing ? jit_timing_now_ns() : 0;
    struct jit_block *block = jit_inherit(tlb->mmu->jit, ip);
    if (block != NULL) {
        if (fallback_to_interp != NULL)
            *fallback_to_interp = false;
        if (timing)
            atomic_fetch_add_explicit(&jit_timing_inherited_by_arch[arch_idx], 1, memory_order_relaxed);
    } else if (arm64 && jit_xcache_enabled() && (block = jit_xcache_lookup(ip, tlb)) != NULL) {
        if (timing)
            atomic_fetch_add_explicit(&jit_timing_inherited_by_arch[arch_idx], 1, memory_order_relaxed);
        jit_donate(tlb->mmu->jit, block);
    } else {
        block = jit_block_compile_common(ip, tlb, amd64, arm64, riscv64, ppc64, fallback_to_interp,
                i386_cpu);
        if (block != NULL && (arm64 || riscv64 || ppc64))
            jit_donate(tlb->mmu->jit, block);
        if (block != NULL && arm64 && jit_xcache_enabled())
            jit_xcache_store(block, tlb);
    }
    if (timing)
        jit_timing_note(arch_idx, jit_timing_now_ns() - start,
                block != NULL ? block->used * sizeof(unsigned long) : 0);
    return block;
}

// Each wrapper below is jit_block_compile_common's ONE call site for its arch
// (jit_block_compile_common itself has multiple early-return paths -- OOM
// recovery, amd64 interp-fallback -- so timing wraps here instead, at the
// single call+return per wrapper, rather than instrumenting every internal
// return). ISH_JIT_TIMING is checked once per call (not per return path);
// the enabled-check itself is cheap (a static int already resolved by the
// lazy getenv on the first call) so this couldn't itself skew the measurement
// it's trying to take.
static struct jit_block *jit_block_compile(addr_t ip, struct tlb *tlb, const struct cpu_state *cpu) {
    return jit_block_inherit_or_compile(ip, tlb, 0, false, false, false, false, NULL, cpu);
}

static struct jit_block *jit_block_compile_amd64(guest_addr_t ip, struct tlb *tlb,
        bool *fallback_to_interp) {
    return jit_block_inherit_or_compile(ip, tlb, 1, true, false, false, false, fallback_to_interp, NULL);
}

static struct jit_block *jit_block_compile_arm64(guest_addr_t ip, struct tlb *tlb) {
    return jit_block_inherit_or_compile(ip, tlb, 2, false, true, false, false, NULL, NULL);
}

static struct jit_block *jit_block_compile_riscv64(guest_addr_t ip, struct tlb *tlb) {
    return jit_block_inherit_or_compile(ip, tlb, 3, false, false, true, false, NULL, NULL);
}

static struct jit_block *jit_block_compile_ppc64(guest_addr_t ip, struct tlb *tlb) {
    return jit_block_inherit_or_compile(ip, tlb, 4, false, false, false, true, NULL, NULL);
}

static FILE *ppc64_trace_file(void) {
    static FILE *f;
    static int init;
    if (!init) {
        init = 1;
        const char *path = getenv("ISH_PPC64_TRACE");
        if (path != NULL)
            f = fopen(path, "w");
    }
    return f;
}

// The pc of the two guests whose run loop and single step are shared below:
// riscv64's and ppc64's frontends differ in nothing else.
static inline guest_addr_t *jit_gadget64_pc(struct cpu_state *cpu, bool ppc64) {
    return ppc64 ? &cpu->ppc64_pc : &cpu->riscv64_pc;
}

// Unpatch and unlink every predecessor still on block's jumps_from[i]
// lists (the blocks whose trailing jump was chained directly into this
// one). Split out of jit_block_disconnect so jit_free_jetsam can re-run it
// as a last-chance scrub without repeating disconnect's mem_used/
// num_blocks accounting (which must only ever happen once per block).
//
// The walk is bounded the same way as jit_invalidate_range's page[i] walk
// (see the comment there): this exact dereference has crashed the app
// repeatedly over the years (June 12 2022, 19 Nov 2022, and twice in July
// 2026 via mem_destroy and live-munmap invalidation) when execution-vs-
// invalidation races corrupt the list, and a bounded stop with a loud log
// beats a wild write through a garbage prev_block->jump_ip.
static void jit_block_unlink_predecessors(struct jit *jit, struct jit_block *block) {
    size_t guard = (jit != NULL ? jit->num_blocks : 0) * 2 + 2;
    while (block->jumps_from != 0) {
        int i = block->jumps_from & 1;
        struct jit_block *prev_block = container_of(jit_link_of(block->jumps_from),
                struct jit_block, jump_links[i]);
        if (guard-- == 0) {
            printk("BUG: jit_block_unlink_predecessors cyclic jumps_from "
                   "jit=%p block=%p i=%d; breaking\n",
                   (void *) jit, (void *) block, i);
            break;
        }
        // Atomic release to match the chaining patch's own
        // __atomic_store_n: a sibling gadget may be concurrently
        // loading this word to follow the chain.
        __atomic_store_n(jit_block_jump_ip(prev_block, i), jit_jump_word(block), __ATOMIC_RELEASE);
        jit_link_remove(&prev_block->jump_links[i]);
    }
}

// Remove all pointers to the block. It can't be freed yet because another
// thread may be executing it.
static void jit_block_disconnect(struct jit *jit, struct jit_block *block) {
    if (jit != NULL) {
        jit->mem_used -= block->used;
        jit->num_blocks--;
        atomic_fetch_sub_explicit(&jit_blocks_live, 1, memory_order_relaxed);
        atomic_fetch_sub_explicit(&jit_blocks_live_bytes, jit_block_size(block), memory_order_relaxed);
        jit_count_pages(jit, block, -1);
        // In a hash only if it has a jit; see jit.lookup_lock.
        pthread_mutex_lock(jit_lookup_stripe(jit, block->addr));
        struct jit_block **at = &jit->hash[jit_hash_bucket(block->addr, jit->hash_size)];
        while (*at != NULL && *at != block)
            at = &(*at)->next;
        if (*at != NULL)
            *at = block->next;
        block->next = NULL;
        pthread_mutex_unlock(jit_lookup_stripe(jit, block->addr));
    }
    // (A shared one's has its table, for whoever found the block before this.)
    if (!block->in_text)
        jit_link_remove(&block->page);
    for (int i = 0; i <= 1; i++)
        jit_link_remove(&block->jump_links[i]);
    jit_block_unlink_predecessors(jit, block);
}

// Take a block out of use and leave it to be freed once nobody can be in it.
// Caller holds jit->lock.
static void jit_block_retire(struct jit *jit, struct jit_block *block) {
    jit_block_disconnect(jit, block);
    block->is_jetsam = true;
    block->next = jit->jetsam;
    jit->jetsam = block;
    // Read without the lock by jit_cleanup_jetsam_if_needed.
    __atomic_store_n(&jit->jetsam_bytes, jit->jetsam_bytes + jit_block_size(block), __ATOMIC_RELAXED);
    if (jit->text != NULL)
        jit_text_note_retired(jit->text);
}

// Bumped on every path that frees a block. Read by jit_entry_scratch_get()
// (below) to decide whether a thread's cached block pointers may name freed
// memory; see the long comment there for why this replaced a ~40 KB per-syscall
// memset. Relaxed: it is a clear-more-often-than-needed hint, not a lock.
static atomic_ulong jit_block_free_generation;

static inline void jit_note_block_freed(void) {
    atomic_fetch_add_explicit(&jit_block_free_generation, 1, memory_order_relaxed);
}

static void jit_block_free(struct jit *jit, struct jit_block *block) {
    jit_block_disconnect(jit, block);
    jit_note_block_freed();
    free(block);
}

// Take out of its table a block no thread of the address space is in, or, where others
// may be, leave it to jit_texts_free_retired.
static void jit_block_let_go(struct jit *jit, struct jit_block *block) {
    if (jit->text != NULL)
        jit_block_retire(jit, block);
    else
        jit_block_free(jit, block);
}

static void jit_free_jetsam(struct jit *jit) {
    struct jit_block *block;
    while ((block = jit->jetsam) != NULL) {
        jit->jetsam = block->next;
        // Last-chance scrub before the memory is recycled: the block was
        // disconnected when it was jetsam'd, but if any backlink survived
        // (or was corrupted back into existence by the execution-vs-
        // invalidation races this file keeps colliding with), freeing
        // without clearing it leaves a predecessor's jumps_from node
        // pointing into freed memory -- the exact dangling prev_block a
        // later jit_block_disconnect walk then writes through, aborting
        // the whole app. Every caller holds the jetsam WRITE lock here,
        // so touching predecessor code streams is safe. For a clean block
        // both loops see empty lists and this is a few loads.
        jit_block_unlink_predecessors(jit, block);
        for (int i = 0; i <= 1; i++)
            jit_link_remove(&block->jump_links[i]);
        jit_note_block_freed();
        free(block);
    }
    __atomic_store_n(&jit->jetsam_bytes, 0, __ATOMIC_RELAXED);
    jit_free_old_hashes(jit);
    if (jit->text == NULL)
        jit_texts_settle(jit);
}

void jit_idle_age(struct jit *jit) {
    if (atomic_exchange_explicit(&jit->ran, false, memory_order_relaxed))
        jit->idle_ticks = 0;
    else if (jit->idle_ticks < UINT_MAX)
        jit->idle_ticks++;
}

size_t jit_bytes(const struct jit *jit) {
    return __atomic_load_n(&jit->num_blocks, __ATOMIC_RELAXED) * sizeof(struct jit_block) +
        __atomic_load_n(&jit->mem_used, __ATOMIC_RELAXED) * sizeof(unsigned long);
}

// Every thread out of translated code, and both locks. Threads leave it at the next
// block, as for every other writer. This one can come back later, so it does not wait
// long: false if it got neither.
static bool jit_idle_lock(struct jit *jit) {
    bool locked = false;
    atomic_fetch_add_explicit(&jit->write_wanted, 1, memory_order_seq_cst);
    for (int i = 0; i < 50 && !(locked = wrlock_write_try(&jit->jetsam_lock)); i++)
        nanosleep(&(struct timespec) {.tv_nsec = 1000000}, NULL);
    atomic_fetch_sub_explicit(&jit->write_wanted, 1, memory_order_seq_cst);
    if (locked)
        lock(&jit->lock, 0);
    return locked;
}

static void jit_idle_unlock(struct jit *jit) {
    // Under the write lock, like every free: a thread on its way back in clears
    // the pointers it kept when it finds this changed.
    atomic_fetch_add_explicit(&jit->cleanup_seq, 1, memory_order_relaxed);
    unlock(&jit->lock);
    wrlock_write_drop(&jit->jetsam_lock);
}

// Buckets in one part, of some two blocks each. A program's threads wait for a part,
// a millisecond or two.
#define JIT_AGE_BUCKETS 4096

// How stale a block is that has gone without running for block->age passes. One that was
// run again after such a pass, as most never are, is likely to be run once more. A copy
// of one the program's parent has costs little to get back, and the parent's, where
// every child of it finds them, much: of a browser's blocks more than half are copies.
// Replayed over what LibreWolf ran in a minute and a half, with room for a quarter of
// it, blocks were translated again 2.2 million times with this, and 5.5 by age alone.
static unsigned jit_block_stale(const struct jit_block *block) {
    unsigned stale = (unsigned) block->age << (block->copied ? 3 : 0) >>
        (block->uses + (block->lent ? 2 : 0));
    return stale < JIT_AGES ? stale : JIT_AGES - 1;
}

size_t jit_age_blocks(struct jit *jit, unsigned keep, unsigned oldest,
        unsigned long long by_age[JIT_AGES]) {
    size_t freed = 0, size = 0;
    for (size_t at = 0; at == 0 || at < size; at += JIT_AGE_BUCKETS) {
        if (__atomic_load_n(&jit->num_blocks, __ATOMIC_RELAXED) == 0 || !jit_idle_lock(jit))
            break;
        if (at == 0)
            size = jit->hash_size;
        for (size_t i = at; i < at + JIT_AGE_BUCKETS && i < size; i++) {
            // It doubles as it grows, and a bucket's blocks are then in this one and
            // in those a multiple of the old size further on.
            for (size_t j = i; j < jit->hash_size; j += size) {
                for (struct jit_block *block = jit->hash[j], *next; block != NULL; block = next) {
                    next = block->next;
                    if (jit_block_stale(block) > keep || block->age > oldest) {
                        freed += jit_block_size(block);
                        jit_block_let_go(jit, block);
                        continue;
                    }
                    if (block->age == 0)
                        jit_block_unlink_predecessors(jit, block);
                    if (block->age < JIT_AGES - 1)
                        block->age++;
                    by_age[jit_block_stale(block)] += jit_block_size(block);
                }
            }
        }
        if (jit->text == NULL)
            jit_free_jetsam(jit);
        // And what a thread keeps between two entries (jit_entry_scratch_get): it
        // would go on running a block from there and not look it up.
        jit_note_block_freed();
        // The tables grew with the blocks.
        if (at + JIT_AGE_BUCKETS >= size && jit->num_blocks < jit->hash_size / 4) {
            size_t fit = jit->hash_size / 2;
            while (fit > JIT_INITIAL_HASH_SIZE && jit->num_blocks < fit / 2)
                fit /= 2;
            if (fit >= JIT_INITIAL_HASH_SIZE)
                jit_resize_hash(jit, fit);
            if (jit->text == NULL)
                jit_free_old_hashes(jit);
            if (jit->page_hash_size > fit && fit >= JIT_INITIAL_PAGE_HASH_SIZE)
                jit_resize_page_hash(jit, fit);
            size = 0; // done
        }
        jit_idle_unlock(jit);
    }
    return freed;
}

size_t jit_drop_blocks(struct jit *jit) {
    // Free of any lock: a guess, for the many that have nothing to give.
    if (__atomic_load_n(&jit->num_blocks, __ATOMIC_RELAXED) == 0 || !jit_idle_lock(jit))
        return 0;
    size_t freed = 0;
    for (size_t i = 0; i < jit->hash_size; i++) {
        struct jit_block *block;
        while ((block = jit->hash[i]) != NULL) {
            freed += jit_block_size(block);
            jit_block_let_go(jit, block);
        }
    }
    if (jit->text == NULL)
        jit_free_jetsam(jit);
    // No page has blocks now, so none from shared memory either.
    jit_shared_free(jit);
    // The tables grew with the blocks.
    if (jit->hash_size > JIT_INITIAL_HASH_SIZE) {
        freed += (jit->hash_size - JIT_INITIAL_HASH_SIZE) * sizeof(*jit->hash);
        jit_resize_hash(jit, JIT_INITIAL_HASH_SIZE);
        if (jit->text == NULL)
            jit_free_old_hashes(jit);
    }
    if (jit->page_hash_size > JIT_INITIAL_PAGE_HASH_SIZE) {
        freed += (jit->page_hash_size - JIT_INITIAL_PAGE_HASH_SIZE) * sizeof(*jit->page_hash);
        jit_resize_page_hash(jit, JIT_INITIAL_PAGE_HASH_SIZE);
    }
    jit_idle_unlock(jit);
    return freed;
}

#include "jit/jit/text.inc"

// ---- Per-entry scratch: frame + block-lookup cache ------------------------
//
// Every frontend below used to declare these as zero-initialized STACK objects:
//
//     struct jit_block *cache[JIT_CACHE_SIZE] = {};   // 1024 ptrs  =  8 KB
//     struct jit_frame frame_storage = {};            // ret_cache  = 32 KB
//
// which is ~40 KB of memset on every entry -- and an entry happens once per
// INTERRUPT, i.e. once per guest syscall. Measured on `dd bs=1` (600k read+write
// syscalls, i386 guest, -O2, logging off): __bzero 8.8% + memmove 8.1% +
// memset 3.0% of self samples, with 2345 of ~2350 of those samples attributing to
// cpu_step_to_interrupt as their immediate caller. 600k syscalls x 40.5 KB is
// 23.2 GB of zeroing. This file already carries one scar of the same shape: the
// sigsetjmp comment below records savesigs=1 costing ~35% of host time for a
// syscall-heavy guest.
//
// The zeroing was not gratuitous -- it is what made staleness impossible. Both
// arrays hold pointers INTO blocks (the lookup memo holds jit_block *, the return
// cache holds pointers to call-gadget argument words), so an entry that inherited
// them from a previous entry could dereference a block freed in between.
//
// So keep the guarantee and drop the cost: make the scratch per-thread and
// persistent, and clear it only when a block has actually been freed since this
// thread last cleared. jit_note_block_freed() bumps a global counter on every
// free path; an entry compares and memsets only on a mismatch. Frees are rare
// next to syscalls, so this converts per-syscall zeroing into per-free zeroing.
//
// The staleness guarantee is exactly the one the old code provided, no weaker:
// "an entry begins with no pointers to blocks freed before it began". A free
// racing an already-running entry was equally possible before -- the old code
// zeroed at entry and then held pointers across the whole entry too -- and is
// handled where it always was, by the poke flag and the teardown/invalidate
// locks. Relaxed ordering is therefore sufficient: this is a
// clear-more-often-than-strictly-needed hint, not a lock.
//
// The free counter is not sufficient on its own, because it only answers "could
// these pointers name freed memory". The other way a cached pointer goes wrong
// is that it stays perfectly valid but stops describing THIS address space:
// execve replaces the task's mm (and thus its jit) while the host thread -- and
// so this scratch -- lives on. The cache is keyed by guest address alone, and
// iSH places images deterministically (no ASLR), so the new image reuses the
// very addresses the old one had translated: a leftover entry is then a HIT,
// and the frontend runs the previous program's code. Whether the old jit was
// freed at the exec (which would have bumped the counter and saved us) depends
// on whether anyone else still holds it -- and after a vfork the parent does.
// So the owning jit is tracked here too, and a switch clears just like a free.
// Reused-address ambiguity is covered by the pair: a freed jit whose malloc
// address a new one recycles bumps the counter, and a live jit's address is
// unique. See jit_invalidate_range's cleanup_seq for the within-one-jit case.
struct jit_entry_scratch {
    struct jit_frame frame;
    struct jit_block *cache[JIT_CACHE_SIZE];
    unsigned long generation;
    const struct jit *owner_jit;
    bool seeded;
};

// One per host thread, so one per guest task. Same total footprint as the stack
// objects it replaces (~40 KB), just allocated once instead of re-zeroed per entry.
//
// Held in a pthread key rather than a plain __thread pointer SO THAT IT IS FREED
// when the thread exits. A guest task is a host thread and a fork/exec-heavy guest
// churns through thousands of them, so leaking 40 KB per exited task would have
// been a worse bug than the memset this removes.
static pthread_key_t jit_entry_scratch_key;
static pthread_once_t jit_entry_scratch_once = PTHREAD_ONCE_INIT;

static void jit_entry_scratch_destroy(void *p) {
    free(p);
}

static void jit_entry_scratch_key_init(void) {
    if (pthread_key_create(&jit_entry_scratch_key, jit_entry_scratch_destroy) != 0)
        jit_entry_scratch_key = (pthread_key_t) -1;
}

static struct jit_entry_scratch *jit_entry_scratch_get(const struct jit *jit) {
    pthread_once(&jit_entry_scratch_once, jit_entry_scratch_key_init);
    if (jit_entry_scratch_key == (pthread_key_t) -1)
        return NULL; // key creation failed; callers use the stack fallback
    struct jit_entry_scratch *scratch = pthread_getspecific(jit_entry_scratch_key);
    unsigned long generation =
        atomic_load_explicit(&jit_block_free_generation, memory_order_relaxed);
    if (scratch == NULL) {
        // calloc, not malloc: the first use needs the same all-zero state the
        // old stack initializer gave.
        scratch = calloc(1, sizeof(*scratch));
        if (scratch == NULL)
            return NULL; // caller falls back to a stack frame
        if (pthread_setspecific(jit_entry_scratch_key, scratch) != 0) {
            free(scratch);
            return NULL;
        }
        scratch->seeded = true;
        scratch->generation = generation;
        scratch->owner_jit = jit;
        return scratch;
    }
    if (scratch->generation != generation || scratch->owner_jit != jit) {
        // Either a block was freed since this thread last looked, or this
        // thread has moved to a different address space (execve). Both make
        // every cached pointer meaningless -- dangling in the first case,
        // describing the wrong program in the second -- so drop them all.
        // Only these two members hold block pointers; the rest of jit_frame is
        // scratch the frontends set explicitly per entry.
        memset(scratch->cache, 0, sizeof(scratch->cache));
        memset(scratch->frame.ret_cache, 0, sizeof(scratch->frame.ret_cache));
        scratch->generation = generation;
        scratch->owner_jit = jit;
    }
    return scratch;
}

// Re-run that purge once frees are actually excluded.
//
// jit_entry_scratch_get reads jit_block_free_generation, but its caller does not
// hold jetsam_lock yet at that point. A jit_free_jetsam pass can run between
// that read and the read lock being taken -- and then NEITHER guard sees it: the
// generation was sampled too early, and cleanup_seq, which the frontend loop
// compares against for the rest of the entry, is seeded too late and already
// includes the bump. The thread carries on with a ret_cache full of pointers
// into blocks freed inside that window.
//
// Not theoretical. It is why an i386 guest died in cpu_step_to_interrupt
// dereferencing frame->last_block: a ret gadget hit a dangling ret_cache entry,
// read the word at the offset where a call gadget keeps its block pointer, and
// got whatever the REUSED block has there -- a `ret` gadget's pop count, 4 or 8
// -- which it duly stored into frame->last_block for the C loop to dereference.
//
// Call with the read lock held: no free can then be in flight, so the value read
// here holds for the whole entry. Costs one relaxed load when nothing was freed.
static void jit_entry_scratch_refresh(struct jit_entry_scratch *scratch,
                                      const struct jit *jit) {
    if (scratch == NULL)
        return; // stack fallback, zeroed outright by the caller
    unsigned long generation =
        atomic_load_explicit(&jit_block_free_generation, memory_order_relaxed);
    if (scratch->generation == generation && scratch->owner_jit == jit)
        return;
    memset(scratch->cache, 0, sizeof(scratch->cache));
    memset(scratch->frame.ret_cache, 0, sizeof(scratch->frame.ret_cache));
    scratch->frame.last_block = NULL;
    scratch->generation = generation;
    scratch->owner_jit = jit;
}

int jit_enter(struct jit_block *block, struct jit_frame *frame, struct tlb *tlb);
// The amd64 blocks' entry (gadgets-aarch64/entry.S): also loads the x20-x27
// register cache, which every amd64 block assumes is loaded on entry. An
// x86_64 host has no amd64 gadgets (its amd64 blocks are bridges), so there
// it is plain jit_enter.
#if defined(__aarch64__)
int jit_enter_amd64(struct jit_block *block, struct jit_frame *frame, struct tlb *tlb);
#else
#define jit_enter_amd64 jit_enter
#endif

// i386_indir_chain (gadgets-aarch64/control.S) computes this too, as
// mul + ubfx #32, #10: keep the constant and the 1024 in step with it.
_Static_assert(JIT_CACHE_SIZE == 1024, "i386_indir_chain hashes into 1024 slots");
static inline size_t jit_cache_hash(guest_addr_t ip) {
    // Same mixing rationale as jit_hash_bucket: ip ^ (ip >> 12) preserved the
    // low-bit clustering of block addresses, causing conflict evictions in
    // this direct-mapped cache.
    return (size_t) ((ip * 0x9E3779B97F4A7C15ull) >> 32) % JIT_CACHE_SIZE;
}

// Whose program a run of the JIT is running; the run loop below is one body for
// all five.
enum jit_loop_guest {
    JIT_LOOP_I386,
    JIT_LOOP_ARM64,
    JIT_LOOP_RISCV64,
    JIT_LOOP_PPC64,
    JIT_LOOP_AMD64,
};

#define JIT_LOOP_INLINE static inline __attribute__((always_inline))

// The parts of a cpu_state a guest's blocks can touch. It has every guest's
// registers in it, seven kilobytes, and each entry copies them to the frame and
// each exit back: done whole, that was 58% of a getppid() (2027-01-01, M5 Max).
// What is left out is another guest's: the frame then holds whatever was there,
// and the task's own copy, which the kernel, ptrace, fork and a checkpoint read,
// is never touched. A new field has to fall inside one of these for the guests
// whose code uses it; ISH_JIT_FRAME_CHECK, below, finds one that does not.
#define JIT_CPU_PART(from, to) visit(offsetof(struct cpu_state, from), offsetof(struct cpu_state, to), arg)
JIT_LOOP_INLINE void jit_cpu_parts(enum jit_loop_guest g,
        void (*visit)(size_t from, size_t to, void *arg), void *arg) {
    if (g == JIT_LOOP_I386 || g == JIT_LOOP_AMD64) {
        visit(0, offsetof(struct cpu_state, arm64_regs), arg);
        visit(offsetof(struct cpu_state, eflags),
                offsetof(struct cpu_state, x87_rec) + sizeof(((struct cpu_state *) 0)->x87_rec), arg);
        return;
    }
    JIT_CPU_PART(mmu, amd64_regs);
    if (g == JIT_LOOP_ARM64)
        JIT_CPU_PART(arm64_regs, riscv64_regs);
    else if (g == JIT_LOOP_RISCV64)
        JIT_CPU_PART(riscv64_regs, eflags);
    // All but the x86 registers, which are large: the fault address, the poke
    // flag and their like are everyone's.
    JIT_CPU_PART(eflags, xmm);
    JIT_CPU_PART(fsw, xmm_ext);
    JIT_CPU_PART(amd64_sreg, ppc64_gpr);
    if (g == JIT_LOOP_PPC64)
        visit(offsetof(struct cpu_state, ppc64_gpr), sizeof(struct cpu_state), arg);
}
#undef JIT_CPU_PART
_Static_assert(offsetof(struct cpu_state, mmu) == 0 &&
        offsetof(struct cpu_state, amd64_regs) < offsetof(struct cpu_state, arm64_regs) &&
        offsetof(struct cpu_state, arm64_regs) < offsetof(struct cpu_state, riscv64_regs) &&
        offsetof(struct cpu_state, riscv64_regs) < offsetof(struct cpu_state, eflags) &&
        offsetof(struct cpu_state, eflags) < offsetof(struct cpu_state, xmm) &&
        offsetof(struct cpu_state, xmm) < offsetof(struct cpu_state, fsw) &&
        offsetof(struct cpu_state, fsw) < offsetof(struct cpu_state, xmm_ext) &&
        offsetof(struct cpu_state, xmm_ext) < offsetof(struct cpu_state, amd64_sreg) &&
        offsetof(struct cpu_state, amd64_sreg) < offsetof(struct cpu_state, ppc64_gpr),
        "jit_cpu_parts names its parts in the order cpu_state has them");

struct jit_cpu_copy { char *to; const char *from; };
JIT_LOOP_INLINE void jit_cpu_copy_part(size_t from, size_t to, void *arg) {
    struct jit_cpu_copy *copy = arg;
    memcpy(copy->to + from, copy->from + from, to - from);
}

#ifdef ISH_JIT_FRAME_CHECK
// Built with -DISH_JIT_FRAME_CHECK, what is left out is filled with a pattern on
// the way in, so that code reading it goes wrong at once, and must still hold it
// on the way out, so that nothing was written there and lost.
#define JIT_FRAME_POISON 0xa5
struct jit_cpu_gap { const unsigned char *cpu; size_t at; enum jit_loop_guest g; };
static void jit_cpu_gap_check(struct jit_cpu_gap *gap, size_t to) {
    for (; gap->at < to; gap->at++)
        if (gap->cpu[gap->at] != JIT_FRAME_POISON)
            die("JIT frame: guest %d wrote cpu_state byte %zu, which is not copied back", gap->g, gap->at);
}
JIT_LOOP_INLINE void jit_cpu_gap_part(size_t from, size_t to, void *arg) {
    struct jit_cpu_gap *gap = arg;
    jit_cpu_gap_check(gap, from);
    gap->at = to;
}
#endif

// The task's state into the frame the blocks work on.
JIT_LOOP_INLINE void jit_frame_load(struct jit_frame *frame, const struct cpu_state *cpu,
        enum jit_loop_guest g) {
#ifdef ISH_JIT_FRAME_CHECK
    memset(&frame->cpu, JIT_FRAME_POISON, sizeof(frame->cpu));
#endif
    struct jit_cpu_copy copy = {(char *) &frame->cpu, (const char *) cpu};
    jit_cpu_parts(g, jit_cpu_copy_part, &copy);
}

// And back out, preserving the live poke flag. cpu->poked_ptr points at
// cpu->_poked, and the frame holds a SNAPSHOT of it taken at entry -- so a plain
// copy writes the snapshot's stale _poked over the real flag.
// That silently destroys a poke that arrived while the JIT was running (the
// pre-existing behavior, harmless-looking because the copy ran every block),
// and if the snapshot happens to hold a stale TRUE it re-arms the flag forever:
// every re-entry then yields at the first poke check with zero guest progress.
JIT_LOOP_INLINE void jit_frame_sync_out(struct cpu_state *cpu, struct jit_frame *frame,
        enum jit_loop_guest g) {
#ifdef ISH_JIT_FRAME_CHECK
    struct jit_cpu_gap gap = {(const unsigned char *) &frame->cpu, 0, g};
    jit_cpu_parts(g, jit_cpu_gap_part, &gap);
    jit_cpu_gap_check(&gap, sizeof(struct cpu_state));
#endif
    bool poked = __atomic_load_n(cpu->poked_ptr, __ATOMIC_SEQ_CST);
    struct jit_cpu_copy copy = {(char *) cpu, (const char *) &frame->cpu};
    jit_cpu_parts(g, jit_cpu_copy_part, &copy);
    __atomic_store_n(cpu->poked_ptr, poked, __ATOMIC_SEQ_CST);
}

// The frame now holds *cpu, for an x86 guest: the x87 fields only the JIT uses.
static inline void jit_frame_x87_enter(struct jit_frame *frame, struct jit *jit) {
#if defined(__aarch64__)
    cpu_x87_enter(&frame->cpu, !(i386_jit_fuse_mask() & JIT_FUSE_X87DBL));
    frame->cpu.x87_sse_fp |= atomic_load_explicit(&jit->x86_sse_fp, memory_order_relaxed);
#else
    (void) frame; (void) jit;
#endif
}
// A host fault left a gadget half way: jit_exit's x87_settle, which it missed.
static inline void jit_frame_x87_settle(struct jit_frame *frame) {
#if defined(__aarch64__)
    extern void jit_x87_settle(struct cpu_state *cpu);
    jit_x87_settle(&frame->cpu);
#else
    (void) frame;
#endif
}

static inline bool cpu_take_poke(struct cpu_state *cpu) {
    return __atomic_exchange_n(cpu->poked_ptr, false, __ATOMIC_SEQ_CST);
}

static inline bool jit_should_yield(struct jit *jit, struct cpu_state *cpu) {
    if (atomic_load_explicit(&jit->write_wanted, memory_order_seq_cst) != 0)
        return true;
    return cpu_take_poke(cpu);
}

// The run loop: one body for the five guests the JIT runs (i386, arm64,
// riscv64, ppc64, amd64). Until 2026-12 it was four copies, i386's first and
// the others cloned from it, each since fixed on its own; every difference
// between them that changes what runs is kept here, as a test of `g`, and
// docs/code_cleanup_plan.md (Phase 6) lists them all with the reason each
// stays.
//
// `g` is a constant at every call (one small function per guest, below), and
// the body is always inlined into it, so each guest gets its own copy with the
// other guests' branches folded away: the same machine code shape the separate
// copies had, not a per-block test of the guest. The crash-recovery
// sigsetjmp stays in jit_run_to_interrupt, because a function that calls
// sigsetjmp cannot be inlined.
JIT_LOOP_INLINE guest_addr_t jit_loop_pc(const struct cpu_state *cpu, enum jit_loop_guest g) {
    switch (g) {
    case JIT_LOOP_I386:    return cpu->eip;
    case JIT_LOOP_ARM64:   return cpu->arm64_pc;
    case JIT_LOOP_RISCV64: return cpu->riscv64_pc;
    case JIT_LOOP_PPC64:   return cpu->ppc64_pc;
    case JIT_LOOP_AMD64:   return cpu->amd64_rip;
    }
    __builtin_unreachable();
}

// lock(), with its lockstats site named for the guest's loop as it was named
// before the merge, so the statistics attribute the loop's locking as they
// did (sites are keyed by lock group and name; riscv64 and ppc64 shared one
// function).
JIT_LOOP_INLINE void jit_loop_plain_lock(lock_t *l, enum jit_loop_guest g) {
    static const char *const names[] = {
        [JIT_LOOP_I386] = "cpu_step_to_interrupt",
        [JIT_LOOP_ARM64] = "cpu_step_to_interrupt_arm64",
        [JIT_LOOP_RISCV64] = "cpu_step_to_interrupt_gadget64",
        [JIT_LOOP_PPC64] = "cpu_step_to_interrupt_gadget64",
        [JIT_LOOP_AMD64] = "cpu_step_to_interrupt_amd64_frontend",
    };
    static struct lock_site *sites[JIT_LOOP_AMD64 + 1];
    if (lockstats_on && sites[g] == NULL)
        sites[g] = lockstats_site(lock_group_name(l), names[g]);
    mylock_at(l, 0, lockstats_on ? sites[g] : NULL);
}

// The amd64 engine takes jit->lock through the crash-tracked pair, so a fault
// while it holds the lock releases it (jit_crash_fn); the others take it
// plainly.
JIT_LOOP_INLINE void jit_loop_lock(struct jit *jit, enum jit_loop_guest g) {
    if (g == JIT_LOOP_AMD64)
        jit_crash_track_mutex_lock(&jit->lock);
    else
        jit_loop_plain_lock(&jit->lock, g);
}

JIT_LOOP_INLINE void jit_loop_unlock(struct jit *jit, enum jit_loop_guest g) {
    if (g == JIT_LOOP_AMD64)
        jit_crash_track_mutex_unlock(&jit->lock);
    else
        unlock(&jit->lock);
}

// The x86 guests check translated code against later writes to it
// (code_writes.inc); the gadget-only guests do not.
JIT_LOOP_INLINE bool jit_loop_checks_code_writes(enum jit_loop_guest g) {
    return g == JIT_LOOP_I386 || g == JIT_LOOP_AMD64;
}

JIT_LOOP_INLINE struct jit_block *jit_loop_compile(guest_addr_t ip, struct tlb *tlb,
        bool check_code, bool *fallback_to_interp, enum jit_loop_guest g, const struct cpu_state *cpu) {
    switch (g) {
    case JIT_LOOP_I386:    return jit_compile_consistent(ip, tlb, check_code, cpu);
    case JIT_LOOP_ARM64:   return jit_block_compile_arm64(ip, tlb);
    case JIT_LOOP_RISCV64: return jit_block_compile_riscv64(ip, tlb);
    case JIT_LOOP_PPC64:   return jit_block_compile_ppc64(ip, tlb);
    case JIT_LOOP_AMD64:   return jit_compile_consistent_amd64(ip, tlb, check_code, fallback_to_interp);
    }
    __builtin_unreachable();
}

// Read once per entry, not per dispatch. The gadget half of each of these
// levers is chosen at translation time (gen_step_arm64's BR/BLR/RET case,
// riscv64's jalr, amd64_sret), so a mid-run flip only takes effect for newly
// compiled blocks regardless -- publishing per-entry keeps the OFF arm free of
// the store instead of making it pay for a cache nothing reads. ppc64 has no
// such lever, and i386 no return cache keyed this way.
JIT_LOOP_INLINE bool jit_loop_publishes_ret_cache(enum jit_loop_guest g) {
    switch (g) {
    case JIT_LOOP_I386:    return false;
    case JIT_LOOP_ARM64:   return (arm64_jit_fuse_mask() & JIT_FUSE_A64_RETCACHE) != 0;
    case JIT_LOOP_RISCV64: return (riscv64_jit_fuse_mask() & JIT_FUSE_RV_RETCACHE) != 0;
    case JIT_LOOP_PPC64:   return true;
    case JIT_LOOP_AMD64:   return (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_RETCACHE) != 0;
    }
    __builtin_unreachable();
}
_Static_assert(JIT_RETURN_CACHE_SIZE == 4096,
        "LINKREG_RET_CACHE_HASH and jalr_cached's ubfx width must agree");

// Only i386 has a switch for chaining as a whole outside the patch loop
// (ISH_I386_NOCHAIN); amd64's (ISH_AMD64_NOCHAIN) is tested per slot, in
// jit_loop_chain_matches.
JIT_LOOP_INLINE bool jit_loop_chaining_enabled(enum jit_loop_guest g) {
    return g == JIT_LOOP_I386 ? i386_jit_chaining_enabled() : true;
}

// Whether the previous block's branch word `slot` still names `addr` and can
// be patched to jump straight to it. An unchained target carries bit 63 (the
// tagged-word scheme of the gadgets) over the address, 32 bits of it on i386
// and 48 elsewhere; a patched word is a host code pointer with bit 63 clear.
//
// So the tag has to be asked for. Without it a patched word passes for an
// unpatched one when the low half of the host's pointer is the address being
// entered, and that is no remote chance on i386: a host heap at 0xb56500000
// shares its low half with 0x56555000, where 32-bit programs are loaded. The
// source was then linked to a second target while still on the first one's list,
// went on to the wrong code in the guest, and left the first list pointing at a
// node that had been taken off the second: AOK crashed on it as the process
// exited, about once in a hundred short scripts.
JIT_LOOP_INLINE bool jit_loop_chain_matches(unsigned long *slot, guest_addr_t addr,
        enum jit_loop_guest g) {
    if (g == JIT_LOOP_AMD64 && !amd64_jit_chaining_enabled())
        return false;
    if (slot == NULL)
        return false;
    unsigned long word = __atomic_load_n(slot, __ATOMIC_RELAXED);
    if (g == JIT_LOOP_I386)
        return (word >> 63) != 0 && (word & 0xffffffff) == addr;
    return (word >> 63) != 0 && (word & 0xffffffffffffULL) == addr;
}

// The OOM ladder's flush: take the jetsam write lock and free every block
// already invalidated, after invalidating every block first when `all`.
// Raise write_wanted before write_lock so threads executing in jit_enter see
// it at the next block boundary and exit promptly, releasing their read locks
// without waiting for the cycle counter.
JIT_LOOP_INLINE void jit_loop_oom_flush(struct jit *jit, struct jit_block **cache,
        struct jit_frame *frame, bool all, enum jit_loop_guest g) {
    atomic_fetch_add_explicit(&jit->write_wanted, 1, memory_order_seq_cst);
    if (jetsam_write_lock_timed(jit)) {
        if (all)
            jit_invalidate_all(jit); // takes and releases jit->lock itself
        jit_loop_plain_lock(&jit->lock, g);
        jit_free_jetsam(jit);
        unlock(&jit->lock);
        atomic_fetch_add_explicit(&jit->cleanup_seq, 1, memory_order_relaxed);
        wrlock_write_drop(&jit->jetsam_lock);
        memset(cache, 0, JIT_CACHE_SIZE * sizeof(*cache));
        memset(frame->ret_cache, 0, sizeof(frame->ret_cache));
        frame->last_block = NULL;
    }
    atomic_fetch_sub_explicit(&jit->write_wanted, 1, memory_order_seq_cst);
}

// How jit_loop left, for jit_run_to_interrupt to finish.
enum {
    // Still holding jetsam_lock for read: release it.
    JIT_LOOP_HELD = 1 << 0,
    // Run amd64's interpreter once every lock and the crash state are let go,
    // and return what it returns.
    JIT_LOOP_INTERP = 1 << 1,
};

JIT_LOOP_INLINE void jit_loop_retire(struct jit *owner, struct jit_block *block, enum jit_loop_guest g) {
    jit_loop_lock(owner, g);
    if (!block->is_jetsam)
        jit_block_retire(owner, block);
    jit_loop_unlock(owner, g);
}

// Blocks were freed or went out of date since this was last asked: forget every one.
JIT_LOOP_INLINE void jit_loop_purge(struct jit *jit, struct jit_block **cache,
        struct jit_frame *frame, unsigned *seen) {
    if (atomic_load_explicit(&jit->cleanup_seq, memory_order_relaxed) == *seen)
        return;
    frame->last_block = NULL;
    memset(cache, 0, JIT_CACHE_SIZE * sizeof(*cache));
    // Also clear the assembly-level return cache: it holds raw pointers
    // into jit_block code arrays. If jetsam freed those blocks, a ret
    // gadget reading a stale entry reads scribbled memory and stores
    // it into frame->last_block, causing a crash on the next iteration.
    memset(frame->ret_cache, 0, sizeof(frame->ret_cache));
    *seen = atomic_load_explicit(&jit->cleanup_seq, memory_order_relaxed);
}

// Called with jetsam_lock held for read and the crash unwind armed. Returns
// the interrupt with the frame synced out to *cpu, and says in *out how it
// left.
JIT_LOOP_INLINE int jit_loop(struct cpu_state *cpu, struct tlb *tlb, struct jit *jit,
        struct jit_block **cache, struct jit_frame *frame,
        const enum jit_loop_guest g, unsigned *out) {
    enum { AMD64_FRONTEND_TIMER_BLOCK_QUANTUM = 1024 };
    const bool publish_ret_cache = jit_loop_publishes_ret_cache(g);

    // Track cleanup_seq locally (NOT in frame, which would corrupt assembly
    // gadget offsets for ret_cache — see frame.h "keep in sync with asm").
    // The loop drops jetsam_lock around block compilation (below). While it is
    // dropped, another thread can take the write lock and run jit_free_jetsam(),
    // freeing blocks still referenced by the cache[] and the assembly
    // ret_cache; cleanup_seq is bumped under the write lock after each free,
    // so a change means purge those dangling pointers before dereferencing
    // them. (The amd64 engine was once missing this guard, which let a stale
    // cache[] entry reach jit_block_disconnect() on freed memory and fault.)
    unsigned last_block_cleanup_seq = atomic_load_explicit(&jit->cleanup_seq, memory_order_relaxed);
    // i386's INT_GPF retry (below).
    guest_addr_t last_retry_ip = 0;
    guest_addr_t last_retry_addr = 0;
    bool last_retry_write = false;
    unsigned last_retry_count = 0;
    // amd64's timer: blocks entered this call. The other guests count
    // cpu.cycle instead, which carries over from one call to the next.
    unsigned blocks_executed = 0;

    *out = JIT_LOOP_HELD;
    int interrupt = INT_NONE;
    while (interrupt == INT_NONE) {
        // Another task thread can change this address space while we are still
        // running translated blocks. Revalidate the software TLB at block
        // boundaries so stale cached host pointers do not survive mmap/munmap/COW.
        // Compare the mmu pointer too: after execve swaps in a fresh mm, the new
        // change counter can numerically collide with the old snapshot (change
        // ids are seeded uniquely per mm but increment locally), and a
        // counter-only check would leave the TLB pointing at the freed mm. The
        // gadget-only guests have no refresh on entry, so for them this is also
        // the first one after execve.
        if (tlb->mmu != cpu->mmu || tlb->mem_changes != cpu->mmu->changes)
            tlb_refresh(tlb, cpu->mmu);

        // Check write_wanted before any potentially slow operation (block lookup,
        // compilation). This ensures we release the read lock promptly even if we
        // haven't reached jit_enter yet — e.g. while waiting for jit->lock or
        // inside jit_block_compile under debug malloc.
        //
        // The amd64 engine used to check only the poke flag here, so a thread
        // burning CPU in guest code held jetsam_lock for read across up to
        // AMD64_FRONTEND_TIMER_BLOCK_QUANTUM (1024) entries of up to
        // chain_budget (8192) chained blocks each -- millions of blocks -- with
        // write_wanted raised the whole time. The writer polls trywrlock every
        // 5ms for five seconds and never once found the lock free, so
        // jit_cleanup_jetsam_if_needed burned its entire timeout having freed
        // nothing. That was jit_writer_starvation's 18-second pthread_create on
        // a glibc amd64 root: glibc's pthread_create maps and unmaps enough per
        // thread to keep the jetsam list non-empty, so every sibling returning
        // from the JIT lined up behind the same spinner (20000 bare
        // create/joins took 19.2s on Devuan amd64 against 1.7s on Alpine).
        if (jit_should_yield(jit, cpu)) {
            interrupt = INT_TIMER;
            jit_frame_sync_out(cpu, frame, g);
            break;
        }
        guest_addr_t ip = jit_loop_pc(&frame->cpu, g);
        if (unlikely(guestprof_on))
            guestprof_pc(ip, 0);
        if (g == JIT_LOOP_AMD64 && unlikely(amd64_frontend_debug_active()) &&
                amd64_cc1_force_interp_block(ip)) {
            frame->last_block = NULL;
            memset(frame->ret_cache, 0, sizeof(frame->ret_cache));
            jit_frame_sync_out(cpu, frame, g);
            // If an explicit RIP range is set (ISH_AMD64_FORCE_INTERP_LO/_HI), run
            // the interpreter ONLY while rip stays in the range, then hand back to
            // the JIT. A tight range isolates a single instruction, so a bisection
            // pins the exact faulty gadget instead of the whole interp-until-syscall
            // stretch. (debug path; single-threaded use.) Otherwise (cc1 ranges /
            // "all") keep the original interp-until-interrupt behavior.
            if (getenv("ISH_AMD64_FORCE_INTERP_HI") != NULL) {
                bool saved_tf = cpu->tf;
                int rc = INT_DEBUG;
                while (amd64_cc1_force_interp_block(cpu->amd64_rip)) {
                    cpu->tf = 1;
                    rc = cpu_run_to_interrupt_amd64(cpu, tlb);
                    if (rc != INT_DEBUG)
                        break;
                }
                cpu->tf = saved_tf;
                jit_frame_load(frame, cpu, g);
                jit_frame_x87_enter(frame, jit);
                frame->cpu.eip = (dword_t) frame->cpu.amd64_rip;
                if (rc == INT_DEBUG)
                    continue; // rip left the range; resume the JIT
                // a real interrupt fired mid-range; return it
                jit_frame_sync_out(cpu, frame, g);
                return rc;
            }
            jit_frame_sync_out(cpu, frame, g);
            *out = JIT_LOOP_HELD | JIT_LOOP_INTERP;
            return INT_NONE;
        }
        size_t cache_index = jit_cache_hash(ip);
        struct jit_block *block = cache[cache_index];
        if (g == JIT_LOOP_AMD64)
            amd64_jit_debug("frontend enter ip=%llx comm=%s abi=%d",
                    (unsigned long long) ip,
                    current != NULL ? current->comm : "(null)",
                    current != NULL ? current->abi : -1);
        if (block == NULL || block->addr != ip || block->is_jetsam) {
            // Another thread may have it: look in the shared table under the
            // bucket's own lock first (jit.lookup_lock), and take the jit's
            // lock only to translate.
            struct jit_text_use *text = jit_text_use_at(jit, ip);
            if (text != NULL) // (and if not there, its own are looked through below)
                block = jit_lookup_shared(text->text->jit, ip);
            else
                block = jit_lookup_shared(jit, ip);
            if (block != NULL) {
                cache[cache_index] = block;
            } else {
            jit_loop_lock(jit, g);
            block = jit_lookup(jit, ip);
            if (block == NULL) {
                uint64_t code_write_seq = 0;
                bool check_code = false;
                if (jit_loop_checks_code_writes(g)) {
                    code_write_seq = jit_code_write_prepare(jit, ip, tlb);
                    check_code = jit_code_written(jit, ip);
                }
                // Compile outside jetsam_lock: jit_block_compile allocates memory,
                // and under debug malloc (guard pages + scribbling) this is very slow.
                // Holding jetsam_lock during compilation starves jetsam write-lock
                // waiters, and can chain-deadlock when malloc zone locks are contested
                // between goroutines that do and don't yet hold jetsam_lock.
                jit_loop_unlock(jit, g);
                jit_crash_lock = NULL;  // Lock released; disable crash recovery until re-acquired
                wrlock_read_drop(&jit->jetsam_lock);

                if (g != JIT_LOOP_AMD64 && jit_should_yield(jit, cpu)) {
                    jit_frame_sync_out(cpu, frame, g);
                    *out = 0;
                    return INT_TIMER;
                }

                if (jit_text_join(jit, ip)) {
                    // Other programs run this code too, and may have translated it.
                    jetsam_read_lock_polled(jit);
                    jit_crash_lock = &jit->jetsam_lock;
                    jit_loop_purge(jit, cache, frame, &last_block_cleanup_seq);
                    continue;
                }

                bool fallback_to_interp = false;
                block = jit_loop_compile(ip, tlb, check_code, &fallback_to_interp, g, &frame->cpu);

                if (block == NULL && g == JIT_LOOP_AMD64) {
                    // No OOM ladder: the amd64 engine hands the block to its
                    // interpreter when it cannot translate it, and fails the
                    // task otherwise.
                    amd64_jit_debug("frontend no-block ip=%llx fallback=%d",
                            (unsigned long long) ip, fallback_to_interp);
                    jit_frame_sync_out(cpu, frame, g);
                    *out = fallback_to_interp ? JIT_LOOP_INTERP : 0;
                    return INT_GPF;
                }
                if (block == NULL && g == JIT_LOOP_I386) {
                    // OOM attempt 1 (i386 only): free the blocks already
                    // invalidated and retry.
                    jit_loop_oom_flush(jit, cache, frame, false, g);
                    if (jit_should_yield(jit, cpu)) {
                        jit_frame_sync_out(cpu, frame, g);
                        *out = 0;
                        return INT_TIMER;
                    }
                    block = jit_loop_compile(ip, tlb, check_code, &fallback_to_interp, g, &frame->cpu);
                    if (block == NULL)
                        printk("JIT OOM at %#llx pid %d: flushed entire cache\n",
                               (unsigned long long) ip, current ? current->pid : -1);
                }
                if (block == NULL) {
                    // OOM, last attempt: flush the entire JIT cache for this task.
                    jit_loop_oom_flush(jit, cache, frame, true, g);
                    if (jit_should_yield(jit, cpu)) {
                        jit_frame_sync_out(cpu, frame, g);
                        *out = 0;
                        return INT_TIMER;
                    }
                    block = jit_loop_compile(ip, tlb, check_code, &fallback_to_interp, g, &frame->cpu);
                    if (block == NULL) {
                        // Still OOM even after full flush: kill this guest task,
                        // handing the caller the state it died at (with the
                        // per-block sync gone, *cpu is otherwise stale here).
                        jit_frame_sync_out(cpu, frame, g);
                        printk("JIT OOM at %#llx pid %d: even after full flush, killing task\n",
                               (unsigned long long) ip, current ? current->pid : -1);
                        *out = 0;
                        return INT_GPF;
                    }
                }

                // Re-acquire jetsam_lock now that compilation is done. If a jetsam
                // cleanup is already pending, discard the block and yield — it will
                // be recompiled (or found in the hash) on the next call.
                jetsam_read_lock_polled(jit);
                jit_crash_lock = &jit->jetsam_lock;  // Re-enable crash recovery
                if (g != JIT_LOOP_AMD64 && jit_should_yield(jit, cpu)) {
                    jit_block_free(NULL, block);
                    interrupt = INT_TIMER;
                    jit_frame_sync_out(cpu, frame, g);
                    break;
                }

                // Insert into hash. Another thread may have compiled the same block
                // while we were outside the locks; if so, use theirs and discard ours.
                jit_loop_lock(jit, g);
                struct jit_block *existing = jit_lookup(jit, ip);
                struct jit *text = existing == NULL ? jit_text_for(jit, block) : NULL;
                if (text != NULL) {
                    block = jit_text_insert(text, block);
                } else if (existing != NULL) {
                    jit_block_free(NULL, block);
                    block = existing;
                } else if (unlikely(block->fp_traps != atomic_load_explicit(&jit->fp_traps, memory_order_relaxed))) {
                    // jit_fp_traps_on ran since it was translated: again.
                    jit_block_free(NULL, block);
                    jit_loop_unlock(jit, g);
                    interrupt = INT_TIMER;
                    jit_frame_sync_out(cpu, frame, g);
                    break;
                } else if (jit_loop_checks_code_writes(g)) {
                    jit_insert_checked(jit, block, code_write_seq);
                } else {
                    jit_insert(jit, block);
                }
            } else if (g != JIT_LOOP_AMD64) {
                TRACE("%d %08llx --- missed cache\n", current_pid(current), (unsigned long long) ip);
            }
            cache[cache_index] = block;
            jit_loop_unlock(jit, g);
            }
        }
        // If cleanup_seq changed since last_block was set, jetsam blocks were
        // freed (by cpu_run_to_interrupt or an OOM path). last_block may be a
        // dangling pointer, AND the cache may contain stale pointers to freed
        // blocks whose memory has been reused — clear both. The local `block`
        // stays valid: jit_lookup never returns jetsam blocks, a freshly
        // compiled block is not jetsam, and jetsam_lock is held from here
        // through jit_enter().
        jit_loop_purge(jit, cache, frame, &last_block_cleanup_seq);
        // A block with a null code[0] would crash the thread via gret's `br x0`
        // (PC=0x0) and, because the dying thread holds jetsam_lock read, leave
        // write-lock waiters permanently stuck. The amd64 engine checks before
        // chaining, and hands the block to its interpreter; the others check
        // after (below), and recompile.
        if (g == JIT_LOOP_AMD64 &&
                (block->used == 0 || __atomic_load_n(&block->code[0], __ATOMIC_RELAXED) == 0)) {
            printk("[amd64-jit] frontend null-code comm=%s pid=%d block=%#llx end=%#llx used=%u\n",
                   current != NULL ? current->comm : "?",
                   current != NULL ? current->pid : -1,
                   (unsigned long long) block->addr,
                   (unsigned long long) jit_block_end(block),
                   block->used);
            jit_loop_retire(jit_block_owner(jit, block), block, g);
            cache[cache_index] = NULL;
            frame->last_block = NULL;
            memset(frame->ret_cache, 0, sizeof(frame->ret_cache));
            jit_frame_sync_out(cpu, frame, g);
            interrupt = cpu_run_to_interrupt_amd64(cpu, tlb);
            break;
        }
        struct jit_block *last_block = frame->last_block;
        // Look before taking the lock, which every thread of the guest shares:
        // most entries from here follow a jump whose target the thread's cache
        // did not hold, or a spent chain budget, and have nothing to patch
        // (tests/manual/threads_indirect_calls.c).
        struct jit *owner = jit_block_owner(jit, block);
        if (last_block != NULL && jit_loop_chaining_enabled(g) &&
                jit_block_owner(jit, last_block) == owner &&
                (jit_loop_chain_matches(jit_block_jump_ip(last_block, 0), block->addr, g) ||
                 jit_loop_chain_matches(jit_block_jump_ip(last_block, 1), block->addr, g))) {
            jit_loop_lock(owner, g);
            // can't mint new pointers to a block that has been marked jetsam
            // and is thus assumed to have no pointers left
            if (!last_block->is_jetsam && !block->is_jetsam) {
                for (int i = 0; i <= 1; i++) {
                    if (jit_loop_chain_matches(jit_block_jump_ip(last_block, i), block->addr, g)) {
                        // Backward edges (target addr <= source block addr)
                        // ARE linked, on every guest. The old objection -- a
                        // chained loop never returns to C, so the cycle counter
                        // never fires and jetsam_lock write waiters starve --
                        // is answered by the per-entry chain budget
                        // (jit_frame.chain_budget, reset below before every
                        // jit_enter and decremented by the chaining gadgets,
                        // which exit to C on expiry).
                        //
                        // On i386 this matters more than a forward-edge win:
                        // an UNLINKED backward edge did not merely round-trip
                        // to C, it re-took jit->lock here on every single loop
                        // iteration only to rediscover the edge and refuse it.
                        // The == case is the self-loop (`1: dec; jnz 1b`), the
                        // hottest pattern of all, so it is linked too. Only
                        // i386 can still turn them off (ISH_I386_NOBACKCHAIN).
                        if (g == JIT_LOOP_I386 && block->addr <= last_block->addr &&
                                (!i386_jit_back_chaining_enabled() ||
                                 !i386_back_chain_budget_remaining()))
                            continue;
                        // Use store-release so that block->code[] writes from
                        // compilation are visible to any thread that reads this
                        // linked pointer. The reader side (gret in entry.S) has
                        // a matching dmb ishld load barrier; together they form
                        // a proper acquire-release pair on AArch64. Without
                        // this, a goroutine can see the new code pointer but
                        // still read 0 from code[0], causing br x0 → PC=0x0.
                        __atomic_store_n(jit_block_jump_ip(last_block, i), (unsigned long) block->code, __ATOMIC_RELEASE);
                        jit_link_add(&block->jumps_from, &last_block->jump_links[i], (unsigned) i);
                    }
                }
            }
            jit_loop_unlock(owner, g);
        }

        frame->last_block = block;
        // Deliberately NOT re-reading cleanup_seq here: a concurrent
        // jit_invalidate_range can bump it between the check above and this
        // point, and refreshing the snapshot would swallow that bump — the
        // next iteration would skip the purge and dispatch through a stale
        // cache/ret_cache entry. Leaving the snapshot alone means at worst
        // one spurious purge next iteration.
        //
        // block may be jetsam, but that's ok, because it can't be freed until
        // every thread on this jit is not executing anything.
        //
        // On amd64, frame->last_block stays set after the block runs: C set it
        // to the entered block and amd64_chain updates LOCAL_last_block as it
        // links through blocks, so the patch loop above sees the true
        // predecessor next iteration.

        if (g != JIT_LOOP_AMD64 && __atomic_load_n(&block->code[0], __ATOMIC_RELAXED) == 0) {
            printk("WARNING: JIT block %08llx pid %d has null code[0]; invalidating\n",
                   (unsigned long long) block->addr, current ? current->pid : -1);
            jit_loop_retire(owner, block, g);
            cache[cache_index] = NULL;
            frame->last_block = NULL;
            continue;
        }

        if (g != JIT_LOOP_AMD64)
            TRACE("%d %08llx --- cycle %ld\n", current_pid(current), (unsigned long long) ip, frame->cpu.cycle);
        // Publish this dispatch to the assembly return cache, keyed by guest
        // address, so a later return or indirect branch computing this address
        // as its target can enter the block directly instead of coming back
        // here (arm64's ret_cache_dispatch in jit/guest-arm64/control.S,
        // gadget_riscv64_jalr_cached, amd64_sret in math.S; the entry
        // self-validates there by block->addr and is_jetsam). Placed after the
        // null-code[0] checks, so an entry never names a block this loop just
        // rejected.
        //
        // A plain store: the only reader is this same thread's gadgets, so
        // there is no cross-thread publication to order. Everything that can
        // make the pointer meaningless already clears the whole array -- the
        // cleanup_seq purge above, and jit_entry_scratch_get on a block free or
        // an address-space switch.
        if (publish_ret_cache)
            frame->ret_cache[LINKREG_RET_CACHE_HASH(block->addr)] = (long) block->code;
        bool force_block_boundary_break = g != JIT_LOOP_AMD64 &&
                current != NULL && current->force_no_jit_cache;
        if (force_block_boundary_break)
            __atomic_store_n(cpu->poked_ptr, true, __ATOMIC_SEQ_CST);
        // before_block_cpu is consumed only by the cc1 amd64 JIT trace, which is
        // off unless the guest is amd64 'cc1'. Copying the whole cpu_state every
        // block otherwise is pure overhead on the hottest loop in the emulator,
        // so take the snapshot only when the trace is actually enabled; gate it
        // on the debug master switch first, because amd64_cc1_jit_trace_enabled
        // is an out-of-line call and showed up at ~2% in a gzip profile.
        bool cc1_trace = (g == JIT_LOOP_I386 || g == JIT_LOOP_AMD64) &&
                amd64_frontend_debug_active() && amd64_cc1_jit_trace_enabled();
        struct cpu_state before_block_cpu;
        if (cc1_trace)
            before_block_cpu = frame->cpu;
        frame->chain_budget = 8192; // see jit_frame.chain_budget
        if (g == JIT_LOOP_PPC64 && unlikely(ppc64_trace_file() != NULL)) {
            fwrite(&block->addr, sizeof(block->addr), 1, ppc64_trace_file());
            frame->chain_budget = 1;
        }
        if (g == JIT_LOOP_AMD64) {
            amd64_jit_debug("frontend exec block ip=%llx end=%llx",
                    (unsigned long long) ip,
                    (unsigned long long) jit_block_end(block));
            amd64_jit_debug("frontend block slots 0=%lx 1=%lx 2=%lx 3=%lx",
                    block->used > 0 ? block->code[0] : 0,
                    block->used > 1 ? block->code[1] : 0,
                    block->used > 2 ? block->code[2] : 0,
                    block->used > 3 ? block->code[3] : 0);
        }
        // (this block's translation, or a sibling's, may have been the first
        // with SSE arithmetic in it)
        frame->cpu.x87_sse_fp |= atomic_load_explicit(&jit->x86_sse_fp, memory_order_relaxed);
        interrupt = g == JIT_LOOP_AMD64 ? jit_enter_amd64(block, frame, tlb)
                                        : jit_enter(block, frame, tlb);

        if (g == JIT_LOOP_AMD64) {
            if (cc1_trace)
                amd64_cc1_jit_trace_record(block->addr, tlb, &before_block_cpu, &frame->cpu, interrupt);
            if (ip != 0 && frame->cpu.amd64_rip == 0) {
                printk("[amd64-jit] frontend zero-rip comm=%s pid=%d block=%#llx end=%#llx rsp=%#llx int=%d slots=%lx %lx %lx %lx\n",
                       current != NULL ? current->comm : "?",
                       current != NULL ? current->pid : -1,
                       (unsigned long long) block->addr,
                       (unsigned long long) jit_block_end(block),
                       (unsigned long long) frame->cpu.amd64_regs[amd64_rsp],
                       interrupt,
                       block->used > 0 ? block->code[0] : 0,
                       block->used > 1 ? block->code[1] : 0,
                       block->used > 2 ? block->code[2] : 0,
                       block->used > 3 ? block->code[3] : 0);
            }
            amd64_jit_debug("frontend post block rip=%llx rsp=%llx trap=%x int=%d",
                    (unsigned long long) frame->cpu.amd64_rip,
                    (unsigned long long) frame->cpu.amd64_regs[amd64_rsp],
                    frame->cpu.trapno,
                    interrupt);
            frame->cpu.eip = (dword_t) frame->cpu.amd64_rip;
            // write_wanted as well as the poke flag, for the reason at the top
            // of this loop: the block quantum below is far too coarse to be
            // the only thing that lets a jetsam writer in.
            if (interrupt == INT_NONE && jit_should_yield(jit, cpu))
                interrupt = INT_TIMER;
            if (interrupt == INT_NONE && ++blocks_executed >= AMD64_FRONTEND_TIMER_BLOCK_QUANTUM)
                interrupt = INT_TIMER;
            if (interrupt != INT_NONE)
                jit_frame_sync_out(cpu, frame, g);
            continue;
        }

        // Use load (not exchange) so we don't clear write_wanted — only the
        // write-lock holder should clear it after jetsam cleanup completes.
        if (interrupt == INT_NONE && jit_should_yield(jit, cpu))
            interrupt = INT_TIMER;
        if (interrupt == INT_NONE && ++frame->cpu.cycle % (1 << 10) == 0)
            interrupt = INT_TIMER;
        if (cc1_trace)
            amd64_cc1_jit_trace_record(block->addr, tlb, &before_block_cpu, &frame->cpu, interrupt);
        // The frame is the authoritative cpu state while the JIT runs; syncing
        // it back out per block cost ~28% of host time on CPU-bound guest code
        // (a full cpu_state memcpy per block, and CPython-shaped code returns
        // to C at nearly every basic block). Nothing between here and the next
        // jit_enter reads guest registers from *cpu, so sync only when we are
        // actually handing an interrupt back to the caller -- the INT_GPF
        // retry's jit_x86_gpf_looks_retryable(cpu) below does read it, and that
        // only runs when interrupt == INT_GPF, which is covered here.
        if (interrupt != INT_NONE)
            jit_frame_sync_out(cpu, frame, g);
        if (current != NULL && current->force_no_jit_cache) {
            frame->last_block = NULL;
            memset(frame->ret_cache, 0, sizeof(frame->ret_cache));
            // Already synced just above (interrupt was INT_TIMER); swallowing
            // it here only resumes the loop.
            if (force_block_boundary_break && interrupt == INT_TIMER)
                interrupt = INT_NONE;
        }
        // i386's retry of a fault that may be a stale translation: retire the
        // block, flush the TLB and run it once more before the fault stands.
        if (g == JIT_LOOP_I386 && interrupt == INT_GPF && current != NULL &&
                (current->abi == GUEST_ABI_I386 || current->abi == GUEST_ABI_AMD64) &&
                jit_x86_gpf_looks_retryable(cpu)) {
            guest_addr_t fault_ip = current->abi == GUEST_ABI_AMD64 ? cpu->amd64_rip : cpu->eip;
            bool same_retry = fault_ip == last_retry_ip &&
                    cpu->segfault_addr == last_retry_addr &&
                    cpu->segfault_was_write == last_retry_write;
            if (!same_retry) {
                last_retry_ip = fault_ip;
                last_retry_addr = cpu->segfault_addr;
                last_retry_write = cpu->segfault_was_write;
                last_retry_count = 0;
            }
            if (last_retry_count < 1) {
                last_retry_count++;
                jit_loop_retire(owner, block, g);
                cache[cache_index] = NULL;
                frame->last_block = NULL;
                memset(frame->ret_cache, 0, sizeof(frame->ret_cache));
                tlb_flush(tlb);
                interrupt = INT_NONE;
                continue;
            }
        }
    }
    return interrupt;
}

// Each guest's loop in a function of its own, not inlined into
// jit_run_to_interrupt: with all five in one function the compiler stopped
// inlining the small helpers they call (lock() among them, on the per-block
// chaining path), which cost 6 to 18% on the command-line benchmarks. A crash
// unwinds through these frames to jit_run_to_interrupt's sigsetjmp, which is
// fine: they hold nothing that outlives the jump.
#define JIT_LOOP_FN(name, guest) \
    static __attribute__((noinline)) int name(struct cpu_state *cpu, struct tlb *tlb, \
            struct jit *jit, struct jit_block **cache, struct jit_frame *frame, unsigned *out) { \
        return jit_loop(cpu, tlb, jit, cache, frame, guest, out); \
    }
JIT_LOOP_FN(jit_loop_i386, JIT_LOOP_I386)
JIT_LOOP_FN(jit_loop_arm64, JIT_LOOP_ARM64)
JIT_LOOP_FN(jit_loop_riscv64, JIT_LOOP_RISCV64)
JIT_LOOP_FN(jit_loop_ppc64, JIT_LOOP_PPC64)
JIT_LOOP_FN(jit_loop_amd64, JIT_LOOP_AMD64)
#undef JIT_LOOP_FN

// amd64's interpreter, for what the engine does not translate (and on an x86_64 host
// most of the time), with the recovery the translated code has. Without it a load past
// the end of a mapped file, which is SIGBUS to the guest, ended AOK-Workstation.
__attribute__((noinline))
static int jit_interpret_amd64(struct cpu_state *cpu, struct tlb *tlb) {
    volatile unsigned unmapped_retries = 0;
    if (sigsetjmp(jit_crash_unwind_buf, 0) != 0) {
        jit_crash_unwind_active = false;
        // The instruction it was in is run again, or reported, from its start.
        cpu->amd64_rip = cpu->amd64_current_insn_rip;
        if (!jit_crash_unmapped || unmapped_retries >= 8) {
            jit_crash_unmapped = false;
            cpu->segfault_addr = jit_crash_addr;
            cpu->segfault_was_write = false;
            cpu->segfault_reported = false;
            return jit_crash_interrupt;
        }
        // As in jit_run_to_interrupt: most likely a sibling's munmap or COW.
        jit_crash_unmapped = false;
        unmapped_retries++;
        tlb_flush(tlb);
    }
    jit_host_fault_thread_init();
    jit_crash_interrupt = INT_GPF;
    jit_crash_addr = cpu->amd64_rip;
    jit_crash_unwind_active = true;
    int interrupt = cpu_run_to_interrupt_amd64(cpu, tlb);
    jit_crash_unwind_active = false;
    return interrupt;
}

// Entry to the run loop, once per call: the scratch frame, the crash-recovery
// target, the jetsam read lock, and putting them all back on the way out.
static int jit_run_to_interrupt(struct cpu_state *cpu, struct tlb *tlb, enum jit_loop_guest g) {
    struct jit *jit = cpu->mmu->jit;
    // Looked at first, so that threads do not take the line from each other.
    if (!atomic_load_explicit(&jit->ran, memory_order_relaxed))
        atomic_store_explicit(&jit->ran, true, memory_order_relaxed);

    // Keep the hot path off malloc/free. With iOS debug malloc enabled
    // (guard pages + scribbling), even these small short-lived allocations
    // are expensive enough to dominate guest startup helpers like /bin/uname.
    // Per-thread persistent scratch instead of ~40 KB of stack zeroed on every
    // entry -- i.e. on every guest syscall. See jit_entry_scratch_get(). The
    // stack fallback keeps the old behaviour if the one-per-thread allocation
    // ever fails, so an OOM degrades to slow rather than to broken.
    struct jit_entry_scratch *scratch = jit_entry_scratch_get(jit);
    struct jit_block *stack_cache[JIT_CACHE_SIZE]; // uninitialized on purpose
    struct jit_frame stack_frame_storage;
    struct jit_block **cache;
    struct jit_frame *frame;
    if (scratch != NULL) {
        cache = scratch->cache;
        frame = &scratch->frame;
    } else {
        memset(stack_cache, 0, sizeof(stack_cache));
        memset(&stack_frame_storage, 0, sizeof(stack_frame_storage));
        cache = stack_cache;
        frame = &stack_frame_storage;
    }
    // last_block chains blocks together and is the one frame field that must not
    // survive an entry: a stale value names a block this entry never validated.
    // The old `= {}` zeroed it implicitly; now it is explicit.
    frame->last_block = NULL;
    frame->arm64_zero = 0; // (never written; the scratch frame is one thread's for good)
    if (g == JIT_LOOP_AMD64) {
        // The dispatch sets the poke flag's pointer for the other guests
        // before calling here; amd64 sets its own, and refreshes the TLB on
        // every entry.
        cpu->poked_ptr = &cpu->_poked;
        tlb_refresh(tlb, cpu->mmu);
    }
    jit_frame_load(frame, cpu, g);
    if (g == JIT_LOOP_I386 || g == JIT_LOOP_AMD64)
        jit_frame_x87_enter(frame, jit);
    if (g == JIT_LOOP_AMD64) {
        if (cpu_take_poke(cpu))
            return INT_TIMER;
    } else {
        if (g == JIT_LOOP_I386)
            frame->i386_cache = cache;
        assert(jit->mmu == cpu->mmu);
    }

    // Install EXC_BAD_ACCESS on this thread once, for JIT crash recovery.
    // Thread-level exception ports are scoped to only this pthread; no other
    // thread in the process is affected.  Cost is one Mach call per OS thread
    // lifetime (guarded by a thread-local flag), not per jit_enter call.
    jit_host_fault_thread_init();

    jit_crash_frame = frame;
    jit_crash_cpu = cpu;
    jit_crash_interrupt = INT_GPF;
    jit_crash_addr = jit_loop_pc(&frame->cpu, g);
    // savesigs=0: this sigsetjmp is the JIT crash-recovery target, reached only via
    // jit_crash_fn() from the Mach EXC_BAD_ACCESS handler. That handler redirects the
    // faulting thread (thread_set_state) without touching the host signal mask, so the
    // mask is invariant from here to any fault — there is nothing to restore. Saving it
    // (savesigs=1) cost a sigprocmask + sigaltstack syscall pair on EVERY block-dispatch
    // entry: ~35% of host time for a syscall-heavy guest. siglongjmp(...,1) honors the
    // savemask=0 flag and acts as _longjmp (no mask restore).
    //
    // volatile: lives across the sigsetjmp/siglongjmp crash unwind below; a
    // register copy rolled back by longjmp would defeat the retry cap.
    volatile unsigned unmapped_retries = 0;
    if (sigsetjmp(jit_crash_unwind_buf, 0) != 0) {
        frame = scratch != NULL ? &scratch->frame : &stack_frame_storage;
        if (jit_crash_frame != NULL)
            jit_frame_x87_settle(jit_crash_frame);
        if (jit_crash_cpu != NULL && jit_crash_frame != NULL)
            jit_frame_sync_out(jit_crash_cpu, jit_crash_frame, g);
        // A host fault mid-gadget with NO guest mapping behind it is the
        // stale-TLB signature: a sibling CPU's concurrent COW/mmap/munmap
        // replaced the page's host backing after this thread's TLB cached
        // the old pointer, and the guest page is usually still perfectly
        // valid under its NEW backing (observed on device: PID 1 faulted in
        // a function prologue while its stack pages remained readable --
        // delivering the SIGSEGV froze systemd and wedged the boot).
        // Delivering SIGSEGV here, with the meaningless si_addr 0 this path
        // produces, kills an innocent guest process, and i386's
        // jit_x86_gpf_looks_retryable can't rescue it because it insists on a
        // nonzero segfault_addr. Flush the TLB and dispatch caches and
        // re-execute from the fault pc: a transient race heals invisibly, and
        // a genuinely-unmapped guest address refaults through mmu_translate as
        // a clean guest SIGSEGV with an accurate si_addr. Capped so a
        // pathological repeat can't spin.
        if (jit_crash_unmapped && unmapped_retries < 8) {
            jit_crash_unmapped = false;
            unmapped_retries++;
            frame->last_block = NULL;
            memset(frame->ret_cache, 0, sizeof(frame->ret_cache));
            memset(cache, 0, JIT_CACHE_SIZE * sizeof(*cache));
            tlb_flush(tlb);
            goto rearm;
        }
        jit_crash_unmapped = false;
        if (g == JIT_LOOP_AMD64 && current != NULL && strcmp(current->comm, "apk") == 0) {
            printk("[amd64-jit] crash unwind apk crash_addr=%#llx frame-rip=%#llx cpu-rip=%#llx eip=%#x rsp=%#llx int=%d\n",
                   (unsigned long long) jit_crash_addr,
                   jit_crash_frame != NULL ? (unsigned long long) jit_crash_frame->cpu.amd64_rip : 0,
                   jit_crash_cpu != NULL ? (unsigned long long) jit_crash_cpu->amd64_rip : 0,
                   jit_crash_cpu != NULL ? jit_crash_cpu->eip : 0,
                   jit_crash_cpu != NULL ? (unsigned long long) jit_crash_cpu->amd64_regs[amd64_rsp] : 0,
                   jit_crash_interrupt);
        }
        cpu->segfault_addr = jit_crash_addr;
        cpu->segfault_was_write = false;
        cpu->segfault_reported = false;
        jit_crash_unwind_active = false;
        jit_crash_mutex_lock = NULL;
        jit_crash_frame = NULL;
        jit_crash_cpu = NULL;
        return jit_crash_interrupt;
    }
rearm:
    jit_crash_frame = frame;
    jit_crash_cpu = cpu;
    // i386 and amd64 set these again here; arm64, riscv64 and ppc64 keep
    // what the last fault left. Every way into the unwind now sets both on
    // the faulting thread first (jit_translate_host_fault,
    // jit_unmapped_guest_fault), so the difference no longer shows; it did
    // while app/hook.c's PC=0 path set them on the exception server's thread.
    if (g == JIT_LOOP_I386 || g == JIT_LOOP_AMD64) {
        jit_crash_interrupt = INT_GPF;
        jit_crash_addr = jit_loop_pc(&frame->cpu, g);
    }
    jit_crash_unwind_active = true;

    // Use pthread directly (not read_lock) to block in the kernel rather than
    // spinning through atomic_l_lock — eliminates mutex saturation when many
    // goroutines wait for a jetsam write-lock to clear.
    jetsam_read_lock_polled(jit);
    // Register lock for crash recovery: on any EXC_BAD_ACCESS (null gadget
    // dispatch PC=0, or non-zero bad address), hook.c's handler redirects the
    // thread to jit_crash_fn() which reads this pointer and releases the lock.
    jit_crash_lock = &jit->jetsam_lock;
    // The read lock now excludes jit_free_jetsam, so re-check whether one ran
    // between jit_entry_scratch_get's generation sample and this point -- the
    // one window neither that sample nor the loop's cleanup_seq snapshot covers.
    jit_entry_scratch_refresh(scratch, jit);
    if (unlikely(jit_null_dispatch_armed))
        jit_null_dispatch_now();

    unsigned out;
    int interrupt;
    switch (g) {
    case JIT_LOOP_I386:
        interrupt = jit_loop_i386(cpu, tlb, jit, cache, frame, &out);
        break;
    case JIT_LOOP_ARM64:
        interrupt = jit_loop_arm64(cpu, tlb, jit, cache, frame, &out);
        break;
    case JIT_LOOP_RISCV64:
        interrupt = jit_loop_riscv64(cpu, tlb, jit, cache, frame, &out);
        break;
    case JIT_LOOP_PPC64:
        interrupt = jit_loop_ppc64(cpu, tlb, jit, cache, frame, &out);
        break;
    case JIT_LOOP_AMD64:
        interrupt = jit_loop_amd64(cpu, tlb, jit, cache, frame, &out);
        break;
    default:
        __builtin_unreachable();
    }

    if (out & JIT_LOOP_HELD) {
        // Release jetsam_lock before freeing: with debug malloc scribbling, free()
        // is O(size) and would hold the lock unnecessarily long.
        jit_crash_lock = NULL;  // Disable crash recovery before unlocking (avoids
                                // double-unlock if EXC_BAD_ACCESS fires during unlock)
        jit_crash_mutex_lock = NULL;
        wrlock_read_drop(&jit->jetsam_lock);
    }
    jit_crash_unwind_active = false;
    jit_crash_frame = NULL;
    jit_crash_cpu = NULL;
    if (out & JIT_LOOP_INTERP)
        return jit_interpret_amd64(cpu, tlb);
    return interrupt;
}

static int cpu_step_to_interrupt(struct cpu_state *cpu, struct tlb *tlb) {
    return jit_run_to_interrupt(cpu, tlb, JIT_LOOP_I386);
}

static int cpu_step_to_interrupt_arm64(struct cpu_state *cpu, struct tlb *tlb) {
    return jit_run_to_interrupt(cpu, tlb, JIT_LOOP_ARM64);
}

static int cpu_step_to_interrupt_riscv64(struct cpu_state *cpu, struct tlb *tlb) {
    return jit_run_to_interrupt(cpu, tlb, JIT_LOOP_RISCV64);
}

static int cpu_step_to_interrupt_ppc64(struct cpu_state *cpu, struct tlb *tlb) {
    return jit_run_to_interrupt(cpu, tlb, JIT_LOOP_PPC64);
}

static int cpu_step_to_interrupt_amd64_frontend(struct cpu_state *cpu, struct tlb *tlb) {
    return jit_run_to_interrupt(cpu, tlb, JIT_LOOP_AMD64);
}


// arm64 has no interpreter fallback (JIT-gadget-only), unlike amd64's
// cpu_single_step_amd64_frontend, which just routes cpu->tf through to the
// plain interpreter (already correct per-instruction). Compile and execute
// exactly one guest instruction as a private, ephemeral one-off block --
// never inserted into the jit's block table (no jit_insert, no cache
// entry), so it needs none of cpu_step_to_interrupt_arm64's jetsam-lock,
// block-cache, or chaining machinery: nothing else can ever look it up,
// jetsam it, or race a free against it. Still needs the same crash-recovery
// scaffolding as any other jit_enter caller, since the single stepped
// instruction can fault like any other.
//
// gen_step() returning true means the instruction was NOT block-terminating
// (an ordinary ALU/load/store op) -- gen_exit() is called to force a proper
// "return to C at the next instruction" terminator, exactly like
// jit_block_compile_common does when its page-size cap forces an early cut.
// gen_step() returning false means the instruction already appended its own
// terminator (a branch, syscall, etc.) -- calling gen_exit() again would
// corrupt the block with a stray extra terminator.
//
// Mirrors the interpreters' cpu->tf contract (see amd64_interp.c): a clean
// single-step (no other interrupt) becomes INT_DEBUG; a real interrupt
// (fault, syscall) triggered by the single instruction is returned as-is,
// letting the normal dispatch handle it exactly as it would outside
// single-step.
//
// One function for the three gadget-only guests, arm64, riscv64 and ppc64:
// `arm64`, else `ppc64`, else riscv64 picks the pc and the compile function.
//
// riscv64 had none at first: its dispatch returned cpu_step_to_interrupt_riscv64
// unconditionally and never looked at cpu->tf, so PTRACE_SINGLESTEP ran the
// tracee to its next stop exactly like PTRACE_CONT -- and returned success
// while doing it, which is the worst shape a missing feature can take. A
// debugger on a riscv64 guest saw `stepi` run away, took `step`, `next` and
// `finish` with it, and nothing anywhere reported a failure.
//
// It was written as a clone of the arm64 function with the pc field and
// the compile function swapped, which is all it needs: gen_step_riscv64 (and
// gen_step_ppc64) has the same 1/0 "not a terminator" / "already terminated"
// contract as gen_step_arm64 (unlike amd64, where 0 is overloaded with "cannot
// translate"), gen_exit already knows how to emit their continuations, and
// poked_ptr is set by the dispatch before any frontend is entered. The
// copies are now this one function.
static int cpu_single_step_jit64(struct cpu_state *cpu, struct tlb *tlb, bool arm64, bool ppc64) {
    enum jit_loop_guest g = arm64 ? JIT_LOOP_ARM64 : ppc64 ? JIT_LOOP_PPC64 : JIT_LOOP_RISCV64;
    struct jit *jit = cpu->mmu->jit;

    jit_host_fault_thread_init();

    // Same rule as these guests' run loops: they have no entry refresh, so
    // the first call after execve can still see the TLB bound to the old,
    // freed mm. gen_step_arm64 (or _riscv64, _ppc64) needs a valid TLB now, to
    // fetch the instruction bytes it decodes -- skipping this crashed
    // single-stepping the very first instruction after starti/execve
    // (mmu_translate on a stale mmu pointer).
    if (tlb->mmu != cpu->mmu || tlb->mem_changes != cpu->mmu->changes)
        tlb_refresh(tlb, cpu->mmu);

    struct gen_state state;
    bool started = arm64 ? gen_start_arm64(cpu->arm64_pc, &state)
                 : ppc64 ? gen_start_ppc64(cpu->ppc64_pc, &state)
                 : gen_start_riscv64(cpu->riscv64_pc, &state);
    if (!started)
        return INT_GPF; // OOM allocating the block
    state.oom_active = true;
    state.fp_traps = atomic_load_explicit(&tlb->mmu->jit->fp_traps, memory_order_relaxed);
    state.single_step = true; // one instruction: no lookahead fusions
    // _setjmp, not setjmp: on Darwin (BSD semantics, unlike glibc) plain
    // setjmp/longjmp save and restore the signal mask, which is a real
    // sigprocmask SYSCALL -- and this runs once per block compilation, so a
    // translation-heavy guest pays it constantly. It showed up as
    // cpu_step_to_interrupt -> setjmp -> sigprocmask in a gcc-compile profile.
    // Nothing between here and gen()'s longjmp touches the signal mask (this
    // region is pure decode plus realloc), so there is no mask to preserve.
    // Same reasoning as the crash-unwind sigsetjmp's savemask=0 below.
    if (_setjmp(state.oom_recovery) != 0) {
        free(state.block);
        return INT_GPF;
    }
    if (gen_step(&state, tlb))
        gen_exit(&state); // ordinary instruction: force a terminator here
    gen_end(&state);

    struct jit_frame frame_storage = {};
    struct jit_frame *frame = &frame_storage;
    jit_frame_load(frame, cpu, g);
    frame->chain_budget = 8192; // see jit_frame.chain_budget; unused here (this
                                // block never chains) but jit_enter reads it
                                // unconditionally

    // jit_crash_fn (the host fault handler) only treats a fault as JIT-internal
    // and recoverable via siglongjmp when jit_crash_lock is non-NULL -- with it
    // NULL, it abort()s the whole process instead. This block isn't in any
    // shared table (no jit_insert, no cache entry), so nothing else can ever
    // look it up, jetsam it, or race a free against it -- the real lock isn't
    // needed for THIS block's safety. Taken anyway purely to satisfy that
    // contract; a plain read-lock, negligible cost for what's inherently a
    // rare, deliberate, slow-path operation (a ptrace single-step in flight).
    jetsam_read_lock_polled(jit);
    jit_crash_lock = &jit->jetsam_lock;
    jit_crash_frame = frame;
    jit_crash_cpu = cpu;
    jit_crash_interrupt = INT_GPF;
    jit_crash_addr = arm64 ? frame->cpu.arm64_pc : *jit_gadget64_pc(&frame->cpu, ppc64);
    if (sigsetjmp(jit_crash_unwind_buf, 0) != 0) {
        if (jit_crash_frame != NULL)
            jit_frame_x87_settle(jit_crash_frame);
        if (jit_crash_cpu != NULL && jit_crash_frame != NULL)
            jit_frame_sync_out(jit_crash_cpu, jit_crash_frame, g);
        cpu->segfault_addr = jit_crash_addr;
        cpu->segfault_was_write = false;
        cpu->segfault_reported = false;
        jit_crash_unwind_active = false;
        jit_crash_mutex_lock = NULL;
        jit_crash_frame = NULL;
        jit_crash_cpu = NULL;
        free(state.block);
        return jit_crash_interrupt;
    }
    jit_crash_unwind_active = true;

    int interrupt = jit_enter(state.block, frame, tlb);

    jit_crash_lock = NULL;
    wrlock_read_drop(&jit->jetsam_lock);
    jit_crash_unwind_active = false;
    jit_crash_frame = NULL;
    jit_crash_cpu = NULL;

    jit_frame_sync_out(cpu, frame, g);
    free(state.block);

    if (interrupt == INT_NONE)
        interrupt = INT_DEBUG;
    return interrupt;
}


static int cpu_single_step(struct cpu_state *cpu, struct tlb *tlb) {
    struct gen_state state;
    if (!gen_start(cpu->eip, &state))
        return INT_GPF;
    state.single_step = true;
    state.fp_traps = atomic_load_explicit(&tlb->mmu->jit->fp_traps, memory_order_relaxed);
    gen_step(&state, tlb);
    gen_exit(&state);
    gen_end(&state);

    struct jit_block *block = state.block;
    struct jit_frame frame = {.cpu = *cpu};
    jit_frame_x87_enter(&frame, cpu->mmu->jit);
    int interrupt = jit_enter(block, &frame, tlb);
    // *cpu is still the pre-block state here (committed below), so pass it
    // directly as the trace's "before" instead of snapshotting the cpu_state.
    amd64_cc1_jit_trace_record(block->addr, tlb, cpu, &frame.cpu, interrupt);
    *cpu = frame.cpu;
    jit_block_free(NULL, block);
    if (interrupt == INT_NONE)
        interrupt = INT_DEBUG;
    return interrupt;
}

static int cpu_single_step_no_debug(struct cpu_state *cpu, struct tlb *tlb) {
    struct gen_state state;
    if (!gen_start(cpu->eip, &state))
        return INT_GPF;
    state.single_step = true;
    state.fp_traps = atomic_load_explicit(&tlb->mmu->jit->fp_traps, memory_order_relaxed);
    gen_step(&state, tlb);
    gen_exit(&state);
    gen_end(&state);

    struct jit_block *block = state.block;
    struct jit_frame frame = {.cpu = *cpu};
    jit_frame_x87_enter(&frame, cpu->mmu->jit);
    int interrupt = jit_enter(block, &frame, tlb);
    // *cpu is still the pre-block state here (committed below), so pass it
    // directly as the trace's "before" instead of snapshotting the cpu_state.
    amd64_cc1_jit_trace_record(block->addr, tlb, cpu, &frame.cpu, interrupt);
    *cpu = frame.cpu;
    jit_block_free(NULL, block);
    return interrupt;
}


// amd64 single-step, on the JIT.
//
// This used to be three lines routing cpu->tf straight to the interpreter, and
// it was the last place ordinary amd64 execution reached it. Modelled on
// cpu_single_step_jit64 above, whose own comment named this function as the
// thing it improved on, and on i386's cpu_single_step: compile and execute
// exactly one guest instruction as a private, ephemeral block that is never
// inserted into the jit's table, so it needs none of the frontend's cache,
// chaining or jetsam machinery -- nothing else can look it up or race a free
// against it.
//
// Four things differ from a verbatim transcription of the arm64 version, and
// each of them is a bug if left out:
//
//  - poked_ptr must be set here. cpu_run_to_interrupt assigns it only AFTER
//    the amd64 branch has returned, and the interpreter this replaces set it
//    itself; cpu_take_poke and jit_should_yield dereference it unconditionally.
//    The arm64 path hit exactly this NULL once already.
//  - eip must be re-derived from amd64_rip after the block. The exit gadget
//    writes only eip, from a 32-bit-truncated stream word, so a rip above 4 GB
//    would be silently truncated; the frontend does the same assignment after
//    every block it runs.
//  - gen_step's `false` return is overloaded for amd64: it means both "this
//    instruction ends a block" and "this instruction could not be translated".
//    gen_step_arm64 has no such overload, so there is no precedent to copy, and
//    a verbatim transcription would enter a truncated block. With fallbacks now
//    at zero across a full regression suite this is close to unreachable, but
//    the one instruction that could reach it must still execute.
//  - the block is freed on the crash-unwind path too. Single-stepping is
//    precisely the workload that faults repeatedly.
static int cpu_single_step_amd64(struct cpu_state *cpu, struct tlb *tlb) {
    struct jit *jit = cpu->mmu->jit;

    jit_host_fault_thread_init();

    cpu->poked_ptr = &cpu->_poked;

    // Same rule as the arm64 single-step: this path has no entry refresh, so
    // the first call after execve can still see a TLB bound to the old, freed
    // mm, and gen_step needs a valid one immediately to fetch the bytes it
    // decodes.
    if (tlb->mmu != cpu->mmu || tlb->mem_changes != cpu->mmu->changes)
        tlb_refresh(tlb, cpu->mmu);

    struct gen_state state;
    if (!gen_start_amd64(cpu->amd64_rip, &state))
        return INT_GPF; // OOM allocating the block
    // One instruction: ret must not chain on (amd64_sret). The fresh frame
    // below has an empty return cache anyway; this keeps it from mattering.
    state.fp_traps = atomic_load_explicit(&tlb->mmu->jit->fp_traps, memory_order_relaxed);
    state.single_step = true;
    state.oom_active = true;
    if (_setjmp(state.oom_recovery) != 0) {
        free(state.block);
        return INT_GPF;
    }
    if (gen_step(&state, tlb))
        gen_exit(&state); // ordinary instruction: force a terminator here
    if (state.amd64_abort_block_to_interp || state.amd64_fallback_to_interp) {
        // Nothing the JIT can translate. Step this one instruction on the
        // interpreter and let the next call try again from the new rip.
        free(state.block);
        return jit_interpret_amd64(cpu, tlb);
    }
    gen_end(&state);

    struct jit_frame frame_storage = {};
    struct jit_frame *frame = &frame_storage;
    jit_frame_load(frame, cpu, JIT_LOOP_AMD64);
    jit_frame_x87_enter(frame, jit);
    frame->chain_budget = 8192; // jit_enter reads it unconditionally

    // jit_crash_fn only treats a fault as JIT-internal and recoverable when
    // jit_crash_lock is non-NULL; with it NULL it abort()s the process. This
    // block is in no shared table, so the lock is not needed for its safety --
    // taken purely to satisfy that contract, as the arm64 path does.
    jetsam_read_lock_polled(jit);
    jit_crash_lock = &jit->jetsam_lock;
    jit_crash_frame = frame;
    jit_crash_cpu = cpu;
    jit_crash_interrupt = INT_GPF;
    jit_crash_addr = frame->cpu.amd64_rip;
    if (sigsetjmp(jit_crash_unwind_buf, 0) != 0) {
        if (jit_crash_frame != NULL)
            jit_frame_x87_settle(jit_crash_frame);
        if (jit_crash_cpu != NULL && jit_crash_frame != NULL)
            jit_frame_sync_out(jit_crash_cpu, jit_crash_frame, JIT_LOOP_AMD64);
        cpu->segfault_addr = jit_crash_addr;
        cpu->segfault_was_write = false;
        cpu->segfault_reported = false;
        jit_crash_unwind_active = false;
        jit_crash_mutex_lock = NULL;
        jit_crash_frame = NULL;
        jit_crash_cpu = NULL;
        free(state.block);
        return jit_crash_interrupt;
    }
    jit_crash_unwind_active = true;

    int interrupt = jit_enter_amd64(state.block, frame, tlb);

    jit_crash_lock = NULL;
    wrlock_read_drop(&jit->jetsam_lock);
    jit_crash_unwind_active = false;
    jit_crash_frame = NULL;
    jit_crash_cpu = NULL;

    frame->cpu.eip = (dword_t) frame->cpu.amd64_rip;
    jit_frame_sync_out(cpu, frame, JIT_LOOP_AMD64);
    free(state.block);

    // The interpreters' cpu->tf contract: a clean single-step becomes
    // INT_DEBUG; a real interrupt raised by the stepped instruction is
    // returned as-is so normal dispatch handles it exactly as it would
    // outside single-step.
    if (interrupt == INT_NONE)
        interrupt = INT_DEBUG;
    return interrupt;
}

static int cpu_run_engine_to_interrupt(struct cpu_state *cpu, struct tlb *tlb) {
    // JIT gadget path (jit/guest-arm64/), per aarch64_guest_plan.md's
    // direction change — no interpreter fallback, matching i386's own
    // precedent. cpu_run_to_interrupt_arm64 (emu/arm64_interp.c) still
    // exists and still passes its tests but is no longer called here.
    if (current != NULL && current->abi == GUEST_ABI_ARM64) {
        // Real bug caught by testing: cpu_take_poke()/jit_should_yield()
        // dereference cpu->poked_ptr unconditionally. The i386/amd64 paths
        // set it just before their own dispatch (see below); this early
        // return skipped that assignment entirely, so the very first
        // jit_should_yield() call dereferenced NULL. Same fix, same reason.
        cpu->poked_ptr = &cpu->_poked;
        // ISH_ARM64_FORCE_INTERP=1: bisection escape hatch for suspected
        // gadget-JIT semantics bugs. Routes execution through
        // cpu_run_to_interrupt_arm64 (emu/arm64_interp.c) -- unmaintained
        // and not the performance path, but still passes its own tests --
        // instead of the gadget JIT below, so a JIT-only symptom can be
        // A/B'd against the interpreter to confirm the JIT (vs. shared
        // kernel/emu code) is where the bug lives. NOT a general-purpose
        // execution mode: the interpreter doesn't implement everything the
        // JIT does (observed SIGSEGV on a bare `/bin/echo` under this flag
        // during the brk-reservation investigation, unrelated to that bug)
        // -- expect it to crash on anything nontrivial, and use it only to
        // run a targeted repro far enough to compare behavior at the point
        // of interest.
        static int force_interp = -1;
        if (force_interp == -1)
            force_interp = getenv("ISH_ARM64_FORCE_INTERP") != NULL;
        if (force_interp)
            return cpu_run_to_interrupt_arm64(cpu, tlb);
        return cpu->tf ? cpu_single_step_jit64(cpu, tlb, true, false)
                       : cpu_step_to_interrupt_arm64(cpu, tlb);
    }
    if (current != NULL && current->abi == GUEST_ABI_RISCV64) {
        // Same poked_ptr rule as arm64 above.
        cpu->poked_ptr = &cpu->_poked;
        return cpu->tf ? cpu_single_step_jit64(cpu, tlb, false, false)
                       : cpu_step_to_interrupt_riscv64(cpu, tlb);
    }
    if (current != NULL && current->abi == GUEST_ABI_PPC64) {
        cpu->poked_ptr = &cpu->_poked;
        return cpu->tf ? cpu_single_step_jit64(cpu, tlb, false, true)
                       : cpu_step_to_interrupt_ppc64(cpu, tlb);
    }
    if (current != NULL && current->abi == GUEST_ABI_AMD64) {
        if (!amd64_jit_is_enabled())
            return jit_interpret_amd64(cpu, tlb);
        // The GNU `as` bypass is GONE. b71ce84d ("Contain amd64 assembler JIT
        // crashes", 2026-05-03) routed anything named "as" to the interpreter
        // to contain gas crashes that were never root-caused, and left
        // instructions to re-run gas under the JIT and either reproduce the
        // crash or show it gone. Shown gone, 2026-09-07:
        //
        //  - the full guest regression suite with the regression cache
        //    disabled, so all 200 test programs are really compiled and gas is
        //    really invoked 200 times: 200 pass, 0 fail, no assembler errors,
        //    and zero JIT block fallbacks;
        //  - a direct differential -- one nontrivial translation unit (SSE,
        //    long double, atomics, a switch table, string builtins) assembled
        //    by gas under the interpreter and under the JIT produces
        //    BYTE-IDENTICAL object files.
        //
        // Keeping it had a cost beyond tidiness: `as` never reached
        // jit_block_compile_amd64, so it never counted a compile attempt, and
        // every "zero fallbacks" measurement silently excluded the most
        // encoding-diverse phase of a compile.
        return cpu->tf ? cpu_single_step_amd64(cpu, tlb)
                       : cpu_step_to_interrupt_amd64_frontend(cpu, tlb);
    }

    // Keep normal signal/timer pokes per-CPU. The JIT checks write_wanted
    // separately as a jetsam hint; sharing the same flag lets an ordinary poke
    // leave the JIT permanently in "yield now" mode.
    cpu->poked_ptr = &cpu->_poked;

    tlb_refresh(tlb, cpu->mmu);
    int interrupt;
    if (current != NULL && current->force_single_step) {
        interrupt = INT_NONE;
        int steps = 0;
        while (interrupt == INT_NONE) {
            interrupt = cpu_single_step_no_debug(cpu, tlb);
            if (interrupt == INT_NONE && cpu_take_poke(cpu))
                interrupt = INT_TIMER;
            if (interrupt == INT_NONE && ++steps >= 1024) {
                steps = 0;
                interrupt = INT_TIMER;
            }
        }
    } else {
        interrupt = (cpu->tf ? cpu_single_step : cpu_step_to_interrupt)(cpu, tlb); // Crashed here 26 Jul 2022, 27 Aug 2022. -mke
    }
    cpu->trapno = interrupt;

    return interrupt;
}

// This thread has a floating-point exception unmasked: by LDMXCSR (whose
// block left for C to come here), sigreturn, ptrace, a restored session. The
// blocks there are do not check for one, so they go. A block being translated
// meanwhile is caught as it is inserted.
static void jit_fp_traps_on(struct jit *jit) {
#if defined(__aarch64__)
    if (jit == NULL || atomic_load_explicit(&jit->fp_traps, memory_order_acquire))
        return;
    // (Everyone out: nothing in a text's blocks tells a thread that they will not do.)
    bool locked = jit_invalidate_lock(jit);
    lock(&jit->lock, 0);
    jit_invalidate_all_locked(jit);
    jit_texts_leave(jit, 0, BAD_PAGE);
    // Last: a thread that finds it set runs no block from before.
    atomic_store_explicit(&jit->fp_traps, true, memory_order_release);
    unlock(&jit->lock);
    if (locked)
        jit_invalidate_unlock(jit);
#else
    (void) jit;
#endif
}

// The guest's rounding mode is on the host FPU for exactly as long as its code
// runs, and the flags that code raised are back in cpu_state before anything
// -- a syscall, signal delivery, fork, ptrace, a checkpoint -- looks at it.
// Every engine and every way out of one (crash unwinds included) passes here.
// See emu/fpenv.c.
int cpu_run_to_interrupt(struct cpu_state *cpu, struct tlb *tlb) {
    int abi = current != NULL ? current->abi : GUEST_ABI_I386;
    if (unlikely(fpenv_unmasked(cpu, abi)))
        jit_fp_traps_on(cpu->mmu->jit);
    if (unlikely(current != NULL && current->hle_again))
        hle_run_begins(cpu);
    fpenv_enter(cpu, abi);
    int interrupt = cpu_run_engine_to_interrupt(cpu, tlb);
    fpenv_exit(cpu, abi);
    // REG_TRAPNO, as the i386 engine records it. On amd64 only the
    // interpreter's loop did, so a page fault, #UD or #DE the JIT raised went
    // out in a frame holding whatever trap came before -- 13 after a #GP, 0
    // in a new process -- and with it no CR2 and no page-fault error code.
    if (abi == GUEST_ABI_AMD64)
        cpu->trapno = interrupt;
    return interrupt;
}

void jit_cleanup_jetsam_after_interrupt(struct cpu_state *cpu) {
    if (cpu == NULL || cpu->mmu == NULL || cpu->mmu->jit == NULL)
        return;
    jit_cleanup_jetsam_if_needed(cpu->mmu->jit);
}

void cpu_poke(struct cpu_state *cpu) {
    // A task that has never entered the emulator has no poke flag: poked_ptr
    // is set by each engine's entry, and a task whose image is a NATIVE
    // program never reaches one. Poking it dereferenced NULL and took the
    // whole app down with a SIGSEGV -- which read as "the guest exited",
    // because from outside that is exactly what it looks like.
    //
    // task_create_ now points every task's flag at its own field, so this
    // should not be reachable; it stays because the cost is a branch and the
    // failure it prevents is the app disappearing.
    bool *poked = cpu->poked_ptr;
    if (poked == NULL)
        return;   // nothing is executing guest code to interrupt
    __atomic_store_n(poked, true, __ATOMIC_SEQ_CST);
}
