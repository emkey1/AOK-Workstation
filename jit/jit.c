#define DEFAULT_CHANNEL instr
#include "debug.h"
#include "jit/jit.h"
#include "kernel/guestprof.h"
#include "jit/gen.h"
#include "jit/frame.h"
#include "emu/cpu.h"
#include "emu/memory.h"
#include "emu/interrupt.h"
#include "emu/fpenv.h"
#include "kernel/task.h"
#include "kernel/personality.h"
#include "util/list.h"
#include "util/sync.h"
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

extern int current_pid(struct task *task);

#include "jit/jit/debug.inc"

#include "jit/jit/faults.inc"

struct jit *jit_new(struct mmu *mmu) {
    struct jit *jit = calloc(1, sizeof(struct jit));
    if (!jit) {
        // Handle allocation failure
        printk("ERROR: Failed to allocate memory for JIT\n");
        return NULL;
    }
    for (int i = 0; i < JIT_LOOKUP_STRIPES; i++)
        pthread_mutex_init(&jit->lookup_lock[i], NULL);
    lock(&jit->lock, 0);
    jit->mmu = mmu;
    jit_resize_hash(jit, JIT_INITIAL_HASH_SIZE);
    jit->page_hash = calloc(JIT_INITIAL_PAGE_HASH_SIZE, sizeof(*jit->page_hash));
    jit->page_hash_size = JIT_INITIAL_PAGE_HASH_SIZE;
    list_init(&jit->jetsam);
    lock_init(&jit->lock, "jit_new\0");
    wrlock_init(&jit->jetsam_lock);
    unlock(&jit->lock);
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
    // Re-attempting a non-recursive pthread_rwlock write lock on the same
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
        pthread_rwlock_unlock(&jit->jetsam_lock.l);
}

// Callers must precede this (and any preceding jit_invalidate_range sweep
// of the same jit, e.g. mem_destroy's pt_unmap_always) with
// jit_teardown_lock -- see jit_teardown_lock for why. The teardown lock is
// never released; the struct is freed while it is held.
void jit_free(struct jit *jit) {
    if (!jit) return;
    jit_lineage_detach(jit);
    lock(&jit->lock, 0);
    for (size_t i = 0; i < jit->hash_size; i++) {
        struct jit_block *block, *tmp;
        if (list_null(&jit->hash[i]))
            continue;
        list_for_each_entry_safe(&jit->hash[i], block, tmp, chain) {
            jit_block_free(jit, block);
        }
    }
    jit_free_jetsam(jit);
    free(jit->page_hash);
    free(jit->hash);
    free(jit->code_writes);
    jit_shared_free(jit);
    unlock(&jit->lock);
    for (int i = 0; i < JIT_LOOKUP_STRIPES; i++)
        pthread_mutex_destroy(&jit->lookup_lock[i]);
    free(jit);
}

static inline struct list *blocks_list(struct jit *jit, page_t page, int i) {
    // Page numbers are dense small integers, so plain modulo distributes fine here.
    return &jit->page_hash[page & (jit->page_hash_size - 1)].blocks[i];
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
    struct jit_block *block, *tmp;
    for (int i = 0; i <= 1; i++) {
        struct list *blocks = blocks_list(jit, page, i);
        if (list_null(blocks))
            continue;
        // A single page bucket can hold at most every block on this jit, so
        // more iterations than num_blocks means the page[i] linkage has a
        // cycle -- observed as an unkillable 100%-CPU hang here (a store
        // fault's SMC invalidation walking a corrupted list) after heavy
        // guest JIT churn (node/V8 under npm). Cap the walk at that exact
        // bound: on overrun, log loudly and stop rather than spin forever.
        // The remaining blocks stay compiled (a bounded SMC-staleness risk,
        // vs. an infinite hang) and the surrounding fault path proceeds.
        size_t guard = jit->num_blocks + 1;
        list_for_each_entry_safe(blocks, block, tmp, page[i]) {
            if (guard-- == 0) {
                printk("BUG: jit_invalidate_range cyclic page list "
                       "jit=%p page=%u i=%d num_blocks=%zu; breaking\n",
                       (void *) jit, page, i, jit->num_blocks);
                break;
            }
            // The bucket is shared by every page congruent to this one
            // mod page_hash_size, so it holds other pages' blocks too.
            // Only this page's are stale: jit_insert links a block under
            // exactly PAGE(addr) and PAGE(end_addr). Dropping the others
            // made a write to any data page throw away every block whose
            // code page shares its bucket -- and a write spanning 1024
            // pages, the whole process's translations, with every thread
            // then stalling in the jetsam cleanup. Keeping them is what
            // makes the table's size matter: see jit_resize_page_hash.
            if (PAGE(i == 0 ? block->addr : block->end_addr) != page)
                continue;
            jit_block_disconnect(jit, block);
            block->is_jetsam = true;
            list_add(&jit->jetsam, &block->jetsam);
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

void jit_invalidate_range(struct jit *jit, page_t start, page_t end) {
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
    struct list *new_hash = calloc(new_size, sizeof(struct list));
    for (int i = 0; i < JIT_LOOKUP_STRIPES; i++)
        pthread_mutex_lock(&jit->lookup_lock[i]);
    for (size_t i = 0; i < jit->hash_size; i++) {
        if (list_null(&jit->hash[i]))
            continue;
        struct jit_block *block, *tmp;
        list_for_each_entry_safe(&jit->hash[i], block, tmp, chain) {
            list_remove(&block->chain);
            list_init_add(&new_hash[jit_hash_bucket(block->addr, new_size)], &block->chain);
        }
    }
    free(jit->hash);
    jit->hash = new_hash;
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
    __typeof__(jit->page_hash) new_hash = calloc(new_size, sizeof(*new_hash));
    if (new_hash == NULL)
        return; // keep the smaller table: slower, never wrong
    __typeof__(jit->page_hash) old_hash = jit->page_hash;
    jit->page_hash = new_hash;
    jit->page_hash_size = new_size;
    // Every block linked into a page list is also in the address hash, so
    // walking the address hash finds them all; relink each exactly as
    // jit_insert did.
    for (size_t i = 0; i < jit->hash_size; i++) {
        if (list_null(&jit->hash[i]))
            continue;
        struct jit_block *block;
        list_for_each_entry(&jit->hash[i], block, chain) {
            list_remove(&block->page[0]);
            list_init_add(blocks_list(jit, PAGE(block->addr), 0), &block->page[0]);
            if (PAGE(block->addr) != PAGE(block->end_addr)) {
                list_remove(&block->page[1]);
                list_init_add(blocks_list(jit, PAGE(block->end_addr), 1), &block->page[1]);
            }
        }
    }
    free(old_hash);
}

static void jit_insert(struct jit *jit, struct jit_block *block) {
    jit->mem_used += block->used;
    jit->num_blocks++;
    // target an average hash chain length of 1-2
    if (jit->num_blocks >= jit->hash_size * 2)
        jit_resize_hash(jit, jit->hash_size * 2);
    // One page bucket per two blocks: a process's code pages then occupy
    // a small fraction of the buckets (a code page holds many blocks), and
    // a write to a data page usually finds its bucket empty.
    if (jit->num_blocks >= jit->page_hash_size * 2)
        jit_resize_page_hash(jit, jit->page_hash_size * 2);

    pthread_mutex_lock(jit_lookup_stripe(jit, block->addr));
    list_init_add(&jit->hash[jit_hash_bucket(block->addr, jit->hash_size)], &block->chain);
    pthread_mutex_unlock(jit_lookup_stripe(jit, block->addr));
    list_init_add(blocks_list(jit, PAGE(block->addr), 0), &block->page[0]);
    if (PAGE(block->addr) != PAGE(block->end_addr))
        list_init_add(blocks_list(jit, PAGE(block->end_addr), 1), &block->page[1]);
}

static struct jit_block *jit_lookup(struct jit *jit, guest_addr_t addr) {
    struct list *bucket = &jit->hash[jit_hash_bucket(addr, jit->hash_size)];
    if (list_null(bucket))
        return NULL;
    struct jit_block *block;
    list_for_each_entry(bucket, block, chain) {
        if (block->addr == addr)
            return block;
    }
    return NULL;
}

// The same for a thread that holds only the jetsam read lock, which is what
// keeps the block it finds from being freed: see jit.lookup_lock.
static struct jit_block *jit_lookup_shared(struct jit *jit, guest_addr_t addr) {
    pthread_mutex_t *stripe = jit_lookup_stripe(jit, addr);
    pthread_mutex_lock(stripe);
    struct jit_block *block = jit_lookup(jit, addr);
    pthread_mutex_unlock(stripe);
    return block;
}

static struct jit_block *jit_block_compile_common(guest_addr_t ip, struct tlb *tlb,
        bool amd64, bool arm64, bool riscv64, bool ppc64, bool *fallback_to_interp) {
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
    // the vtype in force now is the best guess for the block's vector
    // instructions (gen.c, gen_riscv64_vector)
    if (riscv64 && current != NULL && !(current->cpu.riscv64_vtype >> 63))
        state.riscv64_vtype = current->cpu.riscv64_vtype;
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
    bool hle_block = (arm64 || riscv64) && hle_try_emit(&state, tlb, ip, riscv64);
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
                (unsigned long long) state.block->end_addr,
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
    state.block->used = state.capacity;
    state.block->no_share = hle_block || state.jitprof != NULL;
    return state.block;
}

#include "jit/jit/fork_xcache.inc"

// The per-arch compile wrappers below: the parent's block if there is one,
// else a translation.
static struct jit_block *jit_block_inherit_or_compile(guest_addr_t ip, struct tlb *tlb,
        unsigned arch_idx, bool amd64, bool arm64, bool riscv64, bool ppc64, bool *fallback_to_interp) {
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
        block = jit_block_compile_common(ip, tlb, amd64, arm64, riscv64, ppc64, fallback_to_interp);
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
static struct jit_block *jit_block_compile(addr_t ip, struct tlb *tlb) {
    return jit_block_inherit_or_compile(ip, tlb, 0, false, false, false, false, NULL);
}

static struct jit_block *jit_block_compile_amd64(guest_addr_t ip, struct tlb *tlb,
        bool *fallback_to_interp) {
    return jit_block_inherit_or_compile(ip, tlb, 1, true, false, false, false, fallback_to_interp);
}

static struct jit_block *jit_block_compile_arm64(guest_addr_t ip, struct tlb *tlb) {
    return jit_block_inherit_or_compile(ip, tlb, 2, false, true, false, false, NULL);
}

static struct jit_block *jit_block_compile_riscv64(guest_addr_t ip, struct tlb *tlb) {
    return jit_block_inherit_or_compile(ip, tlb, 3, false, false, true, false, NULL);
}

static struct jit_block *jit_block_compile_ppc64(guest_addr_t ip, struct tlb *tlb) {
    return jit_block_inherit_or_compile(ip, tlb, 4, false, false, false, true, NULL);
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
    for (int i = 0; i <= 1; i++) {
        struct jit_block *prev_block, *tmp;
        size_t guard = (jit != NULL ? jit->num_blocks : 0) + 1;
        list_for_each_entry_safe(&block->jumps_from[i], prev_block, tmp, jumps_from_links[i]) {
            if (guard-- == 0) {
                printk("BUG: jit_block_unlink_predecessors cyclic jumps_from "
                       "jit=%p block=%p i=%d; breaking\n",
                       (void *) jit, (void *) block, i);
                break;
            }
            if (prev_block->jump_ip[i] != NULL) {
                // Atomic release to match the chaining patch's own
                // __atomic_store_n: a sibling gadget may be concurrently
                // loading this word to follow the chain.
                __atomic_store_n(prev_block->jump_ip[i],
                        prev_block->old_jump_ip[i], __ATOMIC_RELEASE);
            }
            list_remove(&prev_block->jumps_from_links[i]);
        }
    }
}

// Remove all pointers to the block. It can't be freed yet because another
// thread may be executing it.
static void jit_block_disconnect(struct jit *jit, struct jit_block *block) {
    if (jit != NULL) {
        jit->mem_used -= block->used;
        jit->num_blocks--;
        // In a hash only if it has a jit; see jit.lookup_lock.
        pthread_mutex_lock(jit_lookup_stripe(jit, block->addr));
        list_remove(&block->chain);
        pthread_mutex_unlock(jit_lookup_stripe(jit, block->addr));
    } else {
        list_remove(&block->chain);
    }
    for (int i = 0; i <= 1; i++) {
        list_remove(&block->page[i]);
        list_remove_safe(&block->jumps_from_links[i]);
    }
    jit_block_unlink_predecessors(jit, block);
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

static void jit_free_jetsam(struct jit *jit) {
    struct jit_block *block, *tmp;
    list_for_each_entry_safe(&jit->jetsam, block, tmp, jetsam) {
        list_remove(&block->jetsam);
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
            list_remove_safe(&block->jumps_from_links[i]);
        jit_note_block_freed();
        free(block);
    }
}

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

// Sync the JIT frame's working cpu_state back out to the task's cpu_state,
// preserving the live poke flag. cpu->poked_ptr points at cpu->_poked, and the
// frame holds a whole-struct SNAPSHOT taken at entry -- so a plain
// `*cpu = frame->cpu` writes the snapshot's stale _poked over the real flag.
// That silently destroys a poke that arrived while the JIT was running (the
// pre-existing behavior, harmless-looking because the copy ran every block),
// and if the snapshot happens to hold a stale TRUE it re-arms the flag forever:
// every re-entry then yields at the first poke check with zero guest progress.
static inline void jit_frame_sync_out(struct cpu_state *cpu, struct jit_frame *frame) {
    bool poked = __atomic_load_n(cpu->poked_ptr, __ATOMIC_SEQ_CST);
    *cpu = frame->cpu;
    __atomic_store_n(cpu->poked_ptr, poked, __ATOMIC_SEQ_CST);
}

static inline bool cpu_take_poke(struct cpu_state *cpu) {
    return __atomic_exchange_n(cpu->poked_ptr, false, __ATOMIC_SEQ_CST);
}

static inline bool jit_should_yield(struct jit *jit, struct cpu_state *cpu) {
    if (atomic_load_explicit(&jit->write_wanted, memory_order_seq_cst) != 0)
        return true;
    return cpu_take_poke(cpu);
}

static int cpu_step_to_interrupt(struct cpu_state *cpu, struct tlb *tlb) {
    struct jit *jit = cpu->mmu->jit;

    // Install EXC_BAD_ACCESS on this thread once, for JIT crash recovery.
    // Thread-level exception ports are scoped to only this pthread; no other
    // thread in the process is affected.  Cost is one Mach call per OS thread
    // lifetime (guarded by a thread-local flag), not per jit_enter call.
    jit_host_fault_thread_init();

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
    frame->cpu = *cpu;
    frame->i386_cache = cache;
    assert(jit->mmu == cpu->mmu);

    jit_crash_frame = frame;
    jit_crash_cpu = cpu;
    jit_crash_interrupt = INT_GPF;
    jit_crash_addr = frame->cpu.eip;
    // savesigs=0: this sigsetjmp is the JIT crash-recovery target, reached only via
    // jit_crash_fn() from the Mach EXC_BAD_ACCESS handler. That handler redirects the
    // faulting thread (thread_set_state) without touching the host signal mask, so the
    // mask is invariant from here to any fault — there is nothing to restore. Saving it
    // (savesigs=1) cost a sigprocmask + sigaltstack syscall pair on EVERY block-dispatch
    // entry: ~35% of host time for a syscall-heavy guest. siglongjmp(...,1) at line ~418
    // honors the savemask=0 flag and acts as _longjmp (no mask restore).
    //
    // volatile: lives across the sigsetjmp/siglongjmp crash unwind below; a
    // register copy rolled back by longjmp would defeat the retry cap.
    volatile unsigned unmapped_retries = 0;
    if (sigsetjmp(jit_crash_unwind_buf, 0) != 0) {
        frame = scratch != NULL ? &scratch->frame : &stack_frame_storage;
        if (jit_crash_cpu != NULL && jit_crash_frame != NULL)
            *jit_crash_cpu = jit_crash_frame->cpu;
        // Same stale-TLB heal as cpu_step_to_interrupt_arm64: a host fault
        // mid-gadget that reverse-maps to NO guest page means this thread's
        // cached host translation went stale under a concurrent
        // COW/mmap/munmap; the guest page is usually still valid under its
        // new backing. Delivering SIGSEGV here (with the meaningless si_addr
        // 0 this path produces) kills an innocent guest process, and the
        // main loop's jit_x86_gpf_looks_retryable can't rescue it because it
        // insists on a nonzero segfault_addr. Flush and re-execute from the
        // fault ip: a transient race heals invisibly, and a genuinely-bad
        // guest address refaults through mmu_translate as a clean guest
        // SIGSEGV with an accurate si_addr. Capped so a repeat can't spin.
        if (jit_crash_unmapped && unmapped_retries < 8) {
            jit_crash_unmapped = false;
            unmapped_retries++;
            frame->last_block = NULL;
            memset(frame->ret_cache, 0, sizeof(frame->ret_cache));
            memset(cache, 0, JIT_CACHE_SIZE * sizeof(*cache));
            tlb_flush(tlb);
            goto rearm_i386;
        }
        jit_crash_unmapped = false;
        cpu->segfault_addr = jit_crash_addr;
        cpu->segfault_was_write = false;
        cpu->segfault_reported = false;
        jit_crash_unwind_active = false;
        jit_crash_mutex_lock = NULL;
        jit_crash_frame = NULL;
        jit_crash_cpu = NULL;
        return jit_crash_interrupt;
    }
rearm_i386:
    jit_crash_frame = frame;
    jit_crash_cpu = cpu;
    jit_crash_interrupt = INT_GPF;
    jit_crash_addr = frame->cpu.eip;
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
    // one window neither that sample nor last_block_cleanup_seq below covers.
    jit_entry_scratch_refresh(scratch, jit);

    // Track cleanup_seq locally (NOT in frame, which would corrupt assembly
    // gadget offsets for ret_cache — see frame.h "keep in sync with asm").
    unsigned last_block_cleanup_seq = atomic_load_explicit(&jit->cleanup_seq, memory_order_relaxed);
    guest_addr_t last_retry_ip = 0;
    guest_addr_t last_retry_addr = 0;
    bool last_retry_write = false;
    unsigned last_retry_count = 0;

    int interrupt = INT_NONE;
    while (interrupt == INT_NONE) {
        // Another task thread can change this address space while we are still
        // running translated blocks. Revalidate the software TLB at block
        // boundaries so stale cached host pointers do not survive mmap/munmap/COW.
        // Compare the mmu pointer too: after execve swaps in a fresh mm, the new
        // change counter can numerically collide with the old snapshot, and a
        // counter-only check would leave the TLB pointing at the freed mm.
        if (tlb->mmu != cpu->mmu || tlb->mem_changes != cpu->mmu->changes)
            tlb_refresh(tlb, cpu->mmu);

        // Check write_wanted before any potentially slow operation (block lookup,
        // compilation). This ensures we release the read lock promptly even if we
        // haven't reached jit_enter yet — e.g. while waiting for jit->lock or
        // inside jit_block_compile under debug malloc.
        if (jit_should_yield(jit, cpu)) {
            interrupt = INT_TIMER;
            jit_frame_sync_out(cpu, frame);
            break;
        }
        addr_t ip = frame->cpu.eip;
        if (unlikely(guestprof_on))
            guestprof_pc(ip, 0);
        size_t cache_index = jit_cache_hash(ip);
        struct jit_block *block = cache[cache_index];
        if (block == NULL || block->addr != ip || block->is_jetsam) {
            // Another thread may have it: look in the shared table under the
            // bucket's own lock first (jit.lookup_lock), and take the jit's
            // lock only to translate.
            block = jit_lookup_shared(jit, ip);
            if (block != NULL) {
                cache[cache_index] = block;
            } else {
            lock(&jit->lock, 0);
            block = jit_lookup(jit, ip);
            if (block == NULL) {
                uint64_t code_write_seq = jit_code_write_prepare(jit, ip, tlb);
                bool check_code = jit_code_written(jit, ip);
                // Compile outside jetsam_lock: jit_block_compile allocates memory,
                // and under debug malloc (guard pages + scribbling) this is very slow.
                // Holding jetsam_lock during compilation starves jetsam write-lock
                // waiters, and can chain-deadlock when malloc zone locks are contested
                // between goroutines that do and don't yet hold jetsam_lock.
                unlock(&jit->lock);
                jit_crash_lock = NULL;  // Lock released; disable crash recovery until re-acquired
                pthread_rwlock_unlock(&jit->jetsam_lock.l);

                if (jit_should_yield(jit, cpu)) {
                    interrupt = INT_TIMER;
                    jit_frame_sync_out(cpu, frame);
                    goto done_unlocked;
                }

                block = jit_compile_consistent(ip, tlb, check_code);

                if (block == NULL) {
                    // OOM attempt 1: free already-invalidated (jetsam) blocks and retry.
                    // Raise write_wanted before write_lock so goroutines executing in
                    // jit_enter see it at the next block boundary and exit promptly,
                    // releasing their read locks without waiting for the cycle counter.
                    atomic_fetch_add_explicit(&jit->write_wanted, 1, memory_order_seq_cst);
                    if (jetsam_write_lock_timed(jit)) {
                        lock(&jit->lock, 0);
                        jit_free_jetsam(jit);
                        unlock(&jit->lock);
                        atomic_fetch_add_explicit(&jit->cleanup_seq, 1, memory_order_relaxed);
                        pthread_rwlock_unlock(&jit->jetsam_lock.l);
                        memset(cache, 0, JIT_CACHE_SIZE * sizeof(*cache));
                        memset(frame->ret_cache, 0, sizeof(frame->ret_cache));
                        frame->last_block = NULL;
                    }
                    atomic_fetch_sub_explicit(&jit->write_wanted, 1, memory_order_seq_cst);

                    if (jit_should_yield(jit, cpu)) {
                        interrupt = INT_TIMER;
                        jit_frame_sync_out(cpu, frame);
                        goto done_unlocked;
                    }
                    block = jit_compile_consistent(ip, tlb, check_code);

                    if (block == NULL) {
                        // OOM attempt 2: flush the entire JIT cache for this task.
                        printk("JIT OOM at %#x pid %d: flushed entire cache\n", ip, current->pid);
                        atomic_fetch_add_explicit(&jit->write_wanted, 1, memory_order_seq_cst);
                        if (jetsam_write_lock_timed(jit)) {
                            // jit_invalidate_all acquires/releases jit->lock internally
                            jit_invalidate_all(jit);
                            lock(&jit->lock, 0);
                            jit_free_jetsam(jit);
                            unlock(&jit->lock);
                            atomic_fetch_add_explicit(&jit->cleanup_seq, 1, memory_order_relaxed);
                            pthread_rwlock_unlock(&jit->jetsam_lock.l);
                            memset(cache, 0, JIT_CACHE_SIZE * sizeof(*cache));
                            memset(frame->ret_cache, 0, sizeof(frame->ret_cache));
                            frame->last_block = NULL;
                        }
                        atomic_fetch_sub_explicit(&jit->write_wanted, 1, memory_order_seq_cst);

                        if (jit_should_yield(jit, cpu)) {
                            interrupt = INT_TIMER;
                            jit_frame_sync_out(cpu, frame);
                            goto done_unlocked;
                        }
                        block = jit_compile_consistent(ip, tlb, check_code);
                        if (block == NULL) {
                            // Still OOM even after full flush: kill this guest task
                            printk("JIT OOM at %#x pid %d: even after full flush, killing task\n",
                                   ip, current->pid);
                            jit_crash_unwind_active = false;
                            jit_crash_frame = NULL;
                            jit_crash_cpu = NULL;
                            jit_crash_lock = NULL;
                            jit_frame_sync_out(cpu, frame);
                            return INT_GPF;
                        }
                    }
                }

                // Re-acquire jetsam_lock now that compilation is done. If a jetsam
                // cleanup is already pending, discard the block and yield — it will
                // be recompiled (or found in the hash) on the next call.
                jetsam_read_lock_polled(jit);
                jit_crash_lock = &jit->jetsam_lock;  // Re-enable crash recovery
                if (jit_should_yield(jit, cpu)) {
                    jit_block_free(NULL, block);
                    interrupt = INT_TIMER;
                    jit_frame_sync_out(cpu, frame);
                    break;
                }

                // Insert into hash. Another thread may have compiled the same block
                // while we were outside the locks; if so, use theirs and discard ours.
                lock(&jit->lock, 0);
                struct jit_block *existing = jit_lookup(jit, ip);
                if (existing != NULL) {
                    jit_block_free(NULL, block);
                    block = existing;
                } else {
                    jit_insert_checked(jit, block, code_write_seq);
                }
            } else {
                TRACE("%d %08x --- missed cache\n", current_pid(current), ip);
            }
            cache[cache_index] = block;
            unlock(&jit->lock);
            }
        }
        struct jit_block *last_block = frame->last_block;
        // If cleanup_seq changed since last_block was set, jetsam blocks were
        // freed (by cpu_run_to_interrupt or an OOM path). last_block may be a
        // dangling pointer, AND the cache may contain stale pointers to freed
        // blocks whose memory has been reused — clear both.
        if (atomic_load_explicit(&jit->cleanup_seq, memory_order_relaxed) != last_block_cleanup_seq) {
            last_block = frame->last_block = NULL;
            memset(cache, 0, JIT_CACHE_SIZE * sizeof(*cache));
            // Also clear the assembly-level return cache: it holds raw pointers
            // into jit_block code arrays. If jetsam freed those blocks, a ret
            // gadget reading a stale entry reads scribbled memory and stores
            // it into frame->last_block, causing a crash on the next iteration.
            memset(frame->ret_cache, 0, sizeof(frame->ret_cache));
            last_block_cleanup_seq = atomic_load_explicit(&jit->cleanup_seq, memory_order_relaxed);
        }
        if (last_block != NULL && i386_jit_chaining_enabled() &&
                (last_block->jump_ip[0] != NULL ||
                 last_block->jump_ip[1] != NULL)) {
            lock(&jit->lock, 0);
            // can't mint new pointers to a block that has been marked jetsam
            // and is thus assumed to have no pointers left
            if (!last_block->is_jetsam && !block->is_jetsam) {
                for (int i = 0; i <= 1; i++) {
                    if (last_block->jump_ip[i] != NULL &&
                            (*last_block->jump_ip[i] & 0xffffffff) == block->addr) {
                        // Backward edges (target addr <= source block addr) ARE
                        // linked, as the arm64/riscv64/amd64 engines already do.
                        // The old objection -- a chained loop never returns to C,
                        // so the cycle counter never fires and jetsam_lock write
                        // waiters starve -- is answered by the per-entry chain
                        // budget (jit_frame.chain_budget, reset below before every
                        // jit_enter, decremented by jit_ret_chain and the ret
                        // gadget's return-cache path, exiting to C on expiry).
                        //
                        // This matters more than a forward-edge win: an UNLINKED
                        // backward edge did not merely round-trip to C, it re-took
                        // jit->lock here on every single loop iteration only to
                        // rediscover the edge and refuse it. A pure-compute guest
                        // loop showed pthread_mutex_lock/unlock and
                        // modify_locks_held_count in its profile for that reason.
                        // The == case is the self-loop (`1: dec; jnz 1b`), the
                        // hottest pattern of all, so it is linked too.
                        if (block->addr <= last_block->addr &&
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
                        __atomic_store_n(last_block->jump_ip[i], (unsigned long) block->code, __ATOMIC_RELEASE);
                        list_add(&block->jumps_from[i], &last_block->jumps_from_links[i]);
                    }
                }
            }

            unlock(&jit->lock);
        }
        
        frame->last_block = block;
        // Deliberately NOT re-reading cleanup_seq here: a concurrent
        // jit_invalidate_range can bump it between the check above and this
        // point, and refreshing the snapshot would swallow that bump — the
        // next iteration would skip the purge and dispatch through a stale
        // cache/ret_cache entry. Leaving the snapshot alone means at worst
        // one spurious purge next iteration.

        // block may be jetsam, but that's ok, because it can't be freed until
        // every thread on this jit is not executing anything

        // Defensive: a block with a null code[0] would crash the goroutine via
        // gret's `br x0` (PC=0x0) and, because the dying thread holds jetsam_lock
        // read, leave write-lock waiters permanently stuck. Detect and discard it
        // here; recompilation on the next iteration will produce a valid block.
        if (__atomic_load_n(&block->code[0], __ATOMIC_RELAXED) == 0) {
            printk("WARNING: JIT block %08x pid %d has null code[0]; invalidating\n",
                   block->addr, current ? current->pid : -1);
            lock(&jit->lock, 0);
            if (!block->is_jetsam) {
                jit_block_disconnect(jit, block);
                block->is_jetsam = true;
                list_add(&jit->jetsam, &block->jetsam);
            }
            cache[cache_index] = NULL;
            frame->last_block = NULL;
            unlock(&jit->lock);
            continue;
        }

        TRACE("%d %08x --- cycle %ld\n", current_pid(current), ip, frame->cpu.cycle);

        bool force_block_boundary_break = current != NULL && current->force_no_jit_cache;
        // before_block_cpu is consumed only by the cc1 amd64 JIT trace, which is
        // off unless the guest is amd64 'cc1'. Copying the whole cpu_state every
        // block otherwise is pure overhead on the hottest loop in the emulator,
        // so take the snapshot only when the trace is actually enabled.
        bool cc1_trace = amd64_frontend_debug_active() && amd64_cc1_jit_trace_enabled();
        struct cpu_state before_block_cpu;
        if (cc1_trace)
            before_block_cpu = frame->cpu;
        if (force_block_boundary_break)
            __atomic_store_n(cpu->poked_ptr, true, __ATOMIC_SEQ_CST);
        frame->chain_budget = 8192; // see jit_frame.chain_budget
        interrupt = jit_enter(block, frame, tlb);
        // Use load (not exchange) so we don't clear write_wanted — only the
        // write-lock holder should clear it after jetsam cleanup completes.
        if (interrupt == INT_NONE && jit_should_yield(jit, cpu))
            interrupt = INT_TIMER;
        if (interrupt == INT_NONE && ++frame->cpu.cycle % (1 << 10) == 0)
            interrupt = INT_TIMER;
        if (cc1_trace)
            amd64_cc1_jit_trace_record(block->addr, tlb, &before_block_cpu, &frame->cpu, interrupt);
        // Same reasoning as the arm64 frontend (see cpu_step_to_interrupt_arm64):
        // the frame is authoritative while the JIT runs, and syncing the whole
        // cpu_state out per block is pure overhead. Nothing below reads guest
        // registers from *cpu unless an interrupt is being returned -- the
        // INT_GPF retry path's jit_x86_gpf_looks_retryable(cpu) does, and that
        // only runs when interrupt == INT_GPF, which is covered here.
        if (interrupt != INT_NONE)
            jit_frame_sync_out(cpu, frame);
        if (current != NULL && current->force_no_jit_cache) {
            frame->last_block = NULL;
            memset(frame->ret_cache, 0, sizeof(frame->ret_cache));
            if (force_block_boundary_break && interrupt == INT_TIMER)
                interrupt = INT_NONE;
        }
        if (interrupt == INT_GPF && current != NULL &&
                (current->abi == GUEST_ABI_I386 || current->abi == GUEST_ABI_AMD64)) {
            bool retryable = jit_x86_gpf_looks_retryable(cpu);
            if (!retryable)
                goto no_jit_retry;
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
                lock(&jit->lock, 0);
                if (!block->is_jetsam) {
                    jit_block_disconnect(jit, block);
                    block->is_jetsam = true;
                    list_add(&jit->jetsam, &block->jetsam);
                }
                cache[cache_index] = NULL;
                frame->last_block = NULL;
                memset(frame->ret_cache, 0, sizeof(frame->ret_cache));
                unlock(&jit->lock);
                tlb_flush(tlb);
                interrupt = INT_NONE;
                continue;
            }
        }
no_jit_retry:
        ;
    }

    // Release jetsam_lock before freeing: with debug malloc scribbling, free()
    // is O(size) and would hold the lock unnecessarily long.
    jit_crash_lock = NULL;  // Disable crash recovery before unlocking (avoids
                            // double-unlock if EXC_BAD_ACCESS fires during unlock)
    pthread_rwlock_unlock(&jit->jetsam_lock.l);
done_unlocked:
    jit_crash_unwind_active = false;
    jit_crash_frame = NULL;
    jit_crash_cpu = NULL;
    return interrupt;

}

// AArch64 guest JIT main loop (aarch64_guest_plan.md's JIT gadget port).
// Mirrors cpu_step_to_interrupt (i386) closely -- same crash-recovery/
// jetsam-lock/block-cache/block-chaining machinery, which is guest-arch-
// agnostic reuse (block/jit structures don't know or care which guest
// architecture compiled them) -- with two deliberate simplifications for
// this first slice:
//   - ip tracking uses frame->cpu.arm64_pc, not eip.
//   - the x86 guests' INT_GPF retry-on-fault dance (jit_x86_gpf_looks_retryable)
//     is omitted; that logic exists for an x86-JIT-specific correctness
//     workaround that hasn't been shown to apply here. If real testing
//     surfaces an equivalent class of transient fault for arm64 gadgets,
//     add the analogous retry then, informed by what's actually observed
//     -- not speculatively now.
static int cpu_step_to_interrupt_arm64(struct cpu_state *cpu, struct tlb *tlb) {
    struct jit *jit = cpu->mmu->jit;

    jit_host_fault_thread_init();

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
    frame->cpu = *cpu;
    assert(jit->mmu == cpu->mmu);

    // Read once per entry, not per dispatch. The gadget half of this lever is
    // chosen at translation time (gen_step_arm64's BR/BLR/RET case), so a
    // mid-run flip of the knob only takes effect for newly compiled blocks
    // regardless -- publishing per-entry keeps the OFF arm free of the store
    // instead of making it pay for a cache nothing reads.
    const bool publish_ret_cache =
        (arm64_jit_fuse_mask() & JIT_FUSE_A64_RETCACHE) != 0;

    jit_crash_frame = frame;
    jit_crash_cpu = cpu;
    jit_crash_interrupt = INT_GPF;
    jit_crash_addr = frame->cpu.arm64_pc;
    // volatile: lives across the sigsetjmp/siglongjmp crash unwind below;
    // a register copy rolled back by longjmp would defeat the retry cap.
    volatile unsigned unmapped_retries = 0;
    if (sigsetjmp(jit_crash_unwind_buf, 0) != 0) {
        frame = scratch != NULL ? &scratch->frame : &stack_frame_storage;
        if (jit_crash_cpu != NULL && jit_crash_frame != NULL)
            *jit_crash_cpu = jit_crash_frame->cpu;
        // A host fault mid-gadget with NO guest mapping behind it is the
        // stale-TLB signature: a sibling CPU's concurrent COW/mmap/munmap
        // replaced the page's host backing after this thread's TLB cached
        // the old pointer, and the guest page is usually still perfectly
        // valid under its NEW backing (observed on device: PID 1 faulted in
        // a function prologue while its stack pages remained readable --
        // delivering the SIGSEGV froze systemd and wedged the boot). This
        // is the arm64 analog of the x86 frontends' INT_GPF retry dance
        // (jit_x86_gpf_looks_retryable), whose absence here was an explicit
        // "add it when real testing surfaces it" TODO. Flush the TLB and
        // dispatch caches and re-execute from the fault pc: a transient
        // race heals invisibly, and a genuinely-unmapped guest address
        // refaults through mmu_translate as a clean guest SIGSEGV with an
        // accurate si_addr. Capped so a pathological repeat can't spin.
        if (jit_crash_unmapped && unmapped_retries < 8) {
            jit_crash_unmapped = false;
            unmapped_retries++;
            frame->last_block = NULL;
            memset(frame->ret_cache, 0, sizeof(frame->ret_cache));
            memset(cache, 0, JIT_CACHE_SIZE * sizeof(*cache));
            tlb_flush(tlb);
            goto rearm_arm64;
        }
        jit_crash_unmapped = false;
        cpu->segfault_addr = jit_crash_addr;
        cpu->segfault_was_write = false;
        cpu->segfault_reported = false;
        jit_crash_unwind_active = false;
        jit_crash_mutex_lock = NULL;
        jit_crash_frame = NULL;
        jit_crash_cpu = NULL;
        return jit_crash_interrupt;
    }
rearm_arm64:
    jit_crash_frame = frame;
    jit_crash_cpu = cpu;
    jit_crash_unwind_active = true;

    jetsam_read_lock_polled(jit);
    jit_crash_lock = &jit->jetsam_lock;
    // The read lock now excludes jit_free_jetsam, so re-check whether one ran
    // between jit_entry_scratch_get's generation sample and this point -- the
    // one window neither that sample nor last_block_cleanup_seq below covers.
    jit_entry_scratch_refresh(scratch, jit);

    unsigned last_block_cleanup_seq = atomic_load_explicit(&jit->cleanup_seq, memory_order_relaxed);

    int interrupt = INT_NONE;
    while (interrupt == INT_NONE) {
        // This frontend has no entry refresh, so the first iteration after
        // execve still sees the TLB bound to the old, freed mm. Change ids are
        // seeded uniquely per mm but increment locally, so the old snapshot
        // frequently collides numerically with the new mm's counter -- compare
        // the mmu pointer too, or the refresh is skipped and the JIT keeps
        // translating through freed memory.
        if (tlb->mmu != cpu->mmu || tlb->mem_changes != cpu->mmu->changes)
            tlb_refresh(tlb, cpu->mmu);

        if (jit_should_yield(jit, cpu)) {
            interrupt = INT_TIMER;
            jit_frame_sync_out(cpu, frame);
            break;
        }
        guest_addr_t ip = frame->cpu.arm64_pc;
        if (unlikely(guestprof_on))
            guestprof_pc(ip, 0);
        size_t cache_index = jit_cache_hash(ip);
        struct jit_block *block = cache[cache_index];
        if (block == NULL || block->addr != ip || block->is_jetsam) {
            // Another thread may have it: look in the shared table under the
            // bucket's own lock first (jit.lookup_lock), and take the jit's
            // lock only to translate.
            block = jit_lookup_shared(jit, ip);
            if (block != NULL) {
                cache[cache_index] = block;
            } else {
            lock(&jit->lock, 0);
            block = jit_lookup(jit, ip);
            if (block == NULL) {
                unlock(&jit->lock);
                jit_crash_lock = NULL;
                pthread_rwlock_unlock(&jit->jetsam_lock.l);

                if (jit_should_yield(jit, cpu)) {
                    interrupt = INT_TIMER;
                    jit_frame_sync_out(cpu, frame);
                    goto done_unlocked_arm64;
                }

                block = jit_block_compile_arm64(ip, tlb);
                if (block == NULL) {
                    atomic_fetch_add_explicit(&jit->write_wanted, 1, memory_order_seq_cst);
                    if (jetsam_write_lock_timed(jit)) {
                        jit_invalidate_all(jit);
                        lock(&jit->lock, 0);
                        jit_free_jetsam(jit);
                        unlock(&jit->lock);
                        atomic_fetch_add_explicit(&jit->cleanup_seq, 1, memory_order_relaxed);
                        pthread_rwlock_unlock(&jit->jetsam_lock.l);
                        memset(cache, 0, JIT_CACHE_SIZE * sizeof(*cache));
                        memset(frame->ret_cache, 0, sizeof(frame->ret_cache));
                        frame->last_block = NULL;
                    }
                    atomic_fetch_sub_explicit(&jit->write_wanted, 1, memory_order_seq_cst);

                    if (jit_should_yield(jit, cpu)) {
                        interrupt = INT_TIMER;
                        jit_frame_sync_out(cpu, frame);
                        goto done_unlocked_arm64;
                    }
                    block = jit_block_compile_arm64(ip, tlb);
                    if (block == NULL) {
                        // Hand the caller the state this task died at: with the
                        // per-block sync gone, *cpu is otherwise stale here.
                        jit_frame_sync_out(cpu, frame);
                        printk("JIT OOM at %#llx pid %d: even after full flush, killing task\n",
                               (unsigned long long) ip, current ? current->pid : -1);
                        jit_crash_unwind_active = false;
                        jit_crash_frame = NULL;
                        jit_crash_cpu = NULL;
                        jit_crash_lock = NULL;
                        return INT_GPF;
                    }
                }

                jetsam_read_lock_polled(jit);
                jit_crash_lock = &jit->jetsam_lock;
                if (jit_should_yield(jit, cpu)) {
                    jit_block_free(NULL, block);
                    interrupt = INT_TIMER;
                    jit_frame_sync_out(cpu, frame);
                    break;
                }

                lock(&jit->lock, 0);
                struct jit_block *existing = jit_lookup(jit, ip);
                if (existing != NULL) {
                    jit_block_free(NULL, block);
                    block = existing;
                } else {
                    jit_insert(jit, block);
                }
            } else {
                TRACE("%d %08llx --- missed cache (arm64)\n", current_pid(current), (unsigned long long) ip);
            }
            cache[cache_index] = block;
            unlock(&jit->lock);
            }
        }
        struct jit_block *last_block = frame->last_block;
        if (atomic_load_explicit(&jit->cleanup_seq, memory_order_relaxed) != last_block_cleanup_seq) {
            last_block = frame->last_block = NULL;
            memset(cache, 0, JIT_CACHE_SIZE * sizeof(*cache));
            memset(frame->ret_cache, 0, sizeof(frame->ret_cache));
            last_block_cleanup_seq = atomic_load_explicit(&jit->cleanup_seq, memory_order_relaxed);
        }
        if (last_block != NULL &&
                (last_block->jump_ip[0] != NULL ||
                 last_block->jump_ip[1] != NULL)) {
            lock(&jit->lock, 0);
            if (!last_block->is_jetsam && !block->is_jetsam) {
                for (int i = 0; i <= 1; i++) {
                    // Unchained arm64 targets carry bit 63 (control.S's
                    // tagged-word scheme); a patched word is a host code
                    // pointer with bit 63 clear. Requiring the tag makes
                    // re-checking an already-patched slot a no-op instead
                    // of a (low-probability) false re-patch.
                    if (last_block->jump_ip[i] != NULL &&
                            (*last_block->jump_ip[i] >> 63) != 0 &&
                            (*last_block->jump_ip[i] & 0xffffffffffffULL) == block->addr) {
                        // Backward edges (loops) ARE linked here: this engine's
                        // chain gadget enforces a per-entry chain budget
                        // (jit_frame.chain_budget), so a chained loop returns
                        // to C every few thousand dispatches and cannot starve
                        // jetsam writers or the cycle counter. Every guest
                        // engine now follows this rule -- amd64 since 4c279c9c
                        // and i386 since jit_ret_chain gained the same budget.
                        __atomic_store_n(last_block->jump_ip[i], (unsigned long) block->code, __ATOMIC_RELEASE);
                        list_add(&block->jumps_from[i], &last_block->jumps_from_links[i]);
                    }
                }
            }
            unlock(&jit->lock);
        }

        frame->last_block = block;
        // Deliberately NOT re-reading cleanup_seq here: a concurrent
        // jit_invalidate_range can bump it between the check above and this
        // point, and refreshing the snapshot would swallow that bump — the
        // next iteration would skip the purge and dispatch through a stale
        // cache/ret_cache entry. Leaving the snapshot alone means at worst
        // one spurious purge next iteration.

        if (__atomic_load_n(&block->code[0], __ATOMIC_RELAXED) == 0) {
            printk("WARNING: JIT block %08llx pid %d has null code[0]; invalidating\n",
                   (unsigned long long) block->addr, current ? current->pid : -1);
            lock(&jit->lock, 0);
            if (!block->is_jetsam) {
                jit_block_disconnect(jit, block);
                block->is_jetsam = true;
                list_add(&jit->jetsam, &block->jetsam);
            }
            cache[cache_index] = NULL;
            frame->last_block = NULL;
            unlock(&jit->lock);
            continue;
        }

        TRACE("%d %08llx --- cycle %ld (arm64)\n", current_pid(current), (unsigned long long) ip, frame->cpu.cycle);
        // Publish this dispatch to the assembly return cache, so a later
        // br/blr/ret computing this address as its target can enter the block
        // directly instead of coming back here (ret_cache_dispatch in
        // jit/guest-arm64/control.S). Placed after the null-code[0] check above,
        // so an entry never names a block this loop just rejected.
        //
        // A plain store: the only reader is this same thread's gadgets, so
        // there is no cross-thread publication to order. Everything that can
        // make the pointer meaningless already clears the whole array -- the
        // cleanup_seq purge above, and jit_entry_scratch_get on a block free or
        // an address-space switch.
        if (publish_ret_cache)
            frame->ret_cache[LINKREG_RET_CACHE_HASH(block->addr)] = (long) block->code;
        bool force_block_boundary_break = current != NULL && current->force_no_jit_cache;
        if (force_block_boundary_break)
            __atomic_store_n(cpu->poked_ptr, true, __ATOMIC_SEQ_CST);
        frame->chain_budget = 8192; // see jit_frame.chain_budget
        interrupt = jit_enter(block, frame, tlb);
        if (interrupt == INT_NONE && jit_should_yield(jit, cpu))
            interrupt = INT_TIMER;
        if (interrupt == INT_NONE && ++frame->cpu.cycle % (1 << 10) == 0)
            interrupt = INT_TIMER;
        // The frame is the authoritative cpu state while the JIT runs; syncing
        // it back out per block cost ~28% of host time on CPU-bound guest code
        // (a full cpu_state memcpy per block, and CPython-shaped code returns
        // to C at nearly every basic block). Nothing between here and the next
        // jit_enter reads guest registers from *cpu, so sync only when we are
        // actually handing an interrupt back to the caller.
        if (interrupt != INT_NONE)
            jit_frame_sync_out(cpu, frame);
        if (current != NULL && current->force_no_jit_cache) {
            frame->last_block = NULL;
            memset(frame->ret_cache, 0, sizeof(frame->ret_cache));
            // Already synced just above (interrupt was INT_TIMER); swallowing
            // it here only resumes the loop.
            if (force_block_boundary_break && interrupt == INT_TIMER)
                interrupt = INT_NONE;
        }
    }

    jit_crash_lock = NULL;
    pthread_rwlock_unlock(&jit->jetsam_lock.l);
done_unlocked_arm64:
    jit_crash_unwind_active = false;
    jit_crash_frame = NULL;
    jit_crash_cpu = NULL;
    return interrupt;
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
static int cpu_single_step_arm64(struct cpu_state *cpu, struct tlb *tlb) {
    struct jit *jit = cpu->mmu->jit;

    jit_host_fault_thread_init();

    // Same rule as cpu_step_to_interrupt_arm64: this frontend has no entry
    // refresh, so the first call after execve can still see the TLB bound to
    // the old, freed mm. gen_step_arm64 needs a valid TLB immediately, to
    // fetch the instruction bytes it decodes -- skipping this crashed
    // single-stepping the very first instruction after starti/execve
    // (mmu_translate on a stale mmu pointer).
    if (tlb->mmu != cpu->mmu || tlb->mem_changes != cpu->mmu->changes)
        tlb_refresh(tlb, cpu->mmu);

    struct gen_state state;
    if (!gen_start_arm64(cpu->arm64_pc, &state))
        return INT_GPF; // OOM allocating the block
    state.oom_active = true;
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
    state.block->used = state.capacity;

    struct jit_frame frame_storage = {};
    struct jit_frame *frame = &frame_storage;
    frame->cpu = *cpu;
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
    jit_crash_addr = frame->cpu.arm64_pc;
    if (sigsetjmp(jit_crash_unwind_buf, 0) != 0) {
        if (jit_crash_cpu != NULL && jit_crash_frame != NULL)
            *jit_crash_cpu = jit_crash_frame->cpu;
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
    pthread_rwlock_unlock(&jit->jetsam_lock.l);
    jit_crash_unwind_active = false;
    jit_crash_frame = NULL;
    jit_crash_cpu = NULL;

    jit_frame_sync_out(cpu, frame);
    free(state.block);

    if (interrupt == INT_NONE)
        interrupt = INT_DEBUG;
    return interrupt;
}

// The riscv64 half of the same thing, and until now it did not exist: the
// riscv64 dispatch below returned cpu_step_to_interrupt_riscv64
// unconditionally and never looked at cpu->tf, so PTRACE_SINGLESTEP ran the
// tracee to its next stop exactly like PTRACE_CONT -- and returned success
// while doing it, which is the worst shape a missing feature can take. A
// debugger on a riscv64 guest saw `stepi` run away, took `step`, `next` and
// `finish` with it, and nothing anywhere reported a failure.
//
// A clone of cpu_single_step_arm64 above with the pc field and the compile
// function swapped, which is exactly what it can be: gen_step_riscv64 has the
// same 1/0 "not a terminator" / "already terminated" contract as
// gen_step_arm64 (unlike amd64, where 0 is overloaded with "cannot
// translate"), gen_exit already knows how to emit a riscv64 continuation, and
// poked_ptr is set by the dispatch before either frontend is entered. If a
// fourth copy of this ever appears, factor it.
static int cpu_single_step_gadget64(struct cpu_state *cpu, struct tlb *tlb, bool ppc64) {
    struct jit *jit = cpu->mmu->jit;

    jit_host_fault_thread_init();

    // Same rule as cpu_step_to_interrupt_riscv64: this frontend has no entry
    // refresh, so the first call after execve can still see the TLB bound to
    // the old, freed mm. gen_step_riscv64 needs a valid TLB immediately, to
    // fetch the instruction bytes it decodes -- skipping this crashed
    // single-stepping the very first instruction after starti/execve
    // (mmu_translate on a stale mmu pointer).
    if (tlb->mmu != cpu->mmu || tlb->mem_changes != cpu->mmu->changes)
        tlb_refresh(tlb, cpu->mmu);

    struct gen_state state;
    if (!(ppc64 ? gen_start_ppc64(cpu->ppc64_pc, &state)
               : gen_start_riscv64(cpu->riscv64_pc, &state)))
        return INT_GPF; // OOM allocating the block
    state.oom_active = true;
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
    state.block->used = state.capacity;

    struct jit_frame frame_storage = {};
    struct jit_frame *frame = &frame_storage;
    frame->cpu = *cpu;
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
    jit_crash_addr = *jit_gadget64_pc(&frame->cpu, ppc64);
    if (sigsetjmp(jit_crash_unwind_buf, 0) != 0) {
        if (jit_crash_cpu != NULL && jit_crash_frame != NULL)
            *jit_crash_cpu = jit_crash_frame->cpu;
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
    pthread_rwlock_unlock(&jit->jetsam_lock.l);
    jit_crash_unwind_active = false;
    jit_crash_frame = NULL;
    jit_crash_cpu = NULL;

    jit_frame_sync_out(cpu, frame);
    free(state.block);

    if (interrupt == INT_NONE)
        interrupt = INT_DEBUG;
    return interrupt;
}

static int cpu_single_step_riscv64(struct cpu_state *cpu, struct tlb *tlb) {
    return cpu_single_step_gadget64(cpu, tlb, false);
}

static int cpu_single_step_ppc64(struct cpu_state *cpu, struct tlb *tlb) {
    return cpu_single_step_gadget64(cpu, tlb, true);
}

// riscv64 frontend: a mechanical clone of cpu_step_to_interrupt_arm64
// above with the pc field and compile function swapped — same jetsam,
// crash-unwind, cache, and chaining behavior. Kept separate like the
// amd64 frontend rather than parameterized; if a third copy ever
// appears, factor the loop.
static int cpu_step_to_interrupt_gadget64(struct cpu_state *cpu, struct tlb *tlb, bool ppc64) {
    struct jit *jit = cpu->mmu->jit;

    jit_host_fault_thread_init();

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
    frame->cpu = *cpu;
    assert(jit->mmu == cpu->mmu);

    // Read once per entry rather than per dispatch. The gadget half of this
    // lever is chosen at translation time (gen_step_riscv64's RISCV64_OP_JALR),
    // so a mid-run flip of the knob only takes effect for newly compiled blocks
    // regardless -- publishing per-entry keeps the OFF arm free of the store
    // instead of making it pay for a cache nothing reads.
    const bool publish_ret_cache = !ppc64 &&
        (riscv64_jit_fuse_mask() & JIT_FUSE_RV_RETCACHE) != 0;

    jit_crash_frame = frame;
    jit_crash_cpu = cpu;
    jit_crash_interrupt = INT_GPF;
    jit_crash_addr = *jit_gadget64_pc(&frame->cpu, ppc64);
    // volatile: lives across the sigsetjmp/siglongjmp crash unwind below; a
    // register copy rolled back by longjmp would defeat the retry cap.
    volatile unsigned unmapped_retries = 0;
    if (sigsetjmp(jit_crash_unwind_buf, 0) != 0) {
        frame = scratch != NULL ? &scratch->frame : &stack_frame_storage;
        if (jit_crash_cpu != NULL && jit_crash_frame != NULL)
            *jit_crash_cpu = jit_crash_frame->cpu;
        // Same stale-TLB heal as cpu_step_to_interrupt_arm64: a host fault
        // mid-gadget that reverse-maps to NO guest page means this thread's
        // cached host translation went stale under a concurrent COW/mmap/
        // munmap, and the guest page is usually still valid under its new
        // backing. Flush and re-execute from the fault pc: a transient race
        // heals invisibly, and a genuinely-bad guest address refaults through
        // mmu_translate as a clean guest SIGSEGV with an accurate si_addr.
        // Capped so a pathological repeat can't spin.
        if (jit_crash_unmapped && unmapped_retries < 8) {
            jit_crash_unmapped = false;
            unmapped_retries++;
            frame->last_block = NULL;
            memset(frame->ret_cache, 0, sizeof(frame->ret_cache));
            memset(cache, 0, JIT_CACHE_SIZE * sizeof(*cache));
            tlb_flush(tlb);
            goto rearm_riscv64;
        }
        jit_crash_unmapped = false;
        cpu->segfault_addr = jit_crash_addr;
        cpu->segfault_was_write = false;
        cpu->segfault_reported = false;
        jit_crash_unwind_active = false;
        jit_crash_mutex_lock = NULL;
        jit_crash_frame = NULL;
        jit_crash_cpu = NULL;
        return jit_crash_interrupt;
    }
rearm_riscv64:
    jit_crash_frame = frame;
    jit_crash_cpu = cpu;
    jit_crash_unwind_active = true;

    jetsam_read_lock_polled(jit);
    jit_crash_lock = &jit->jetsam_lock;
    // The read lock now excludes jit_free_jetsam, so re-check whether one ran
    // between jit_entry_scratch_get's generation sample and this point -- the
    // one window neither that sample nor last_block_cleanup_seq below covers.
    jit_entry_scratch_refresh(scratch, jit);

    unsigned last_block_cleanup_seq = atomic_load_explicit(&jit->cleanup_seq, memory_order_relaxed);

    int interrupt = INT_NONE;
    while (interrupt == INT_NONE) {
        // This frontend has no entry refresh, so the first iteration after
        // execve still sees the TLB bound to the old, freed mm. Change ids are
        // seeded uniquely per mm but increment locally, so the old snapshot
        // frequently collides numerically with the new mm's counter -- compare
        // the mmu pointer too, or the refresh is skipped and the JIT keeps
        // translating through freed memory.
        if (tlb->mmu != cpu->mmu || tlb->mem_changes != cpu->mmu->changes)
            tlb_refresh(tlb, cpu->mmu);

        if (jit_should_yield(jit, cpu)) {
            interrupt = INT_TIMER;
            // per-block sync gone, *cpu is otherwise stale here.
            jit_frame_sync_out(cpu, frame);
            break;
        }
        guest_addr_t ip = *jit_gadget64_pc(&frame->cpu, ppc64);
        if (unlikely(guestprof_on))
            guestprof_pc(ip, 0);
        size_t cache_index = jit_cache_hash(ip);
        struct jit_block *block = cache[cache_index];
        if (block == NULL || block->addr != ip || block->is_jetsam) {
            // Another thread may have it: look in the shared table under the
            // bucket's own lock first (jit.lookup_lock), and take the jit's
            // lock only to translate.
            block = jit_lookup_shared(jit, ip);
            if (block != NULL) {
                cache[cache_index] = block;
            } else {
            lock(&jit->lock, 0);
            block = jit_lookup(jit, ip);
            if (block == NULL) {
                unlock(&jit->lock);
                jit_crash_lock = NULL;
                pthread_rwlock_unlock(&jit->jetsam_lock.l);

                if (jit_should_yield(jit, cpu)) {
                    interrupt = INT_TIMER;
                    jit_frame_sync_out(cpu, frame);
                    goto done_unlocked_riscv64;
                }

                block = ppc64 ? jit_block_compile_ppc64(ip, tlb) : jit_block_compile_riscv64(ip, tlb);
                if (block == NULL) {
                    atomic_fetch_add_explicit(&jit->write_wanted, 1, memory_order_seq_cst);
                    if (jetsam_write_lock_timed(jit)) {
                        jit_invalidate_all(jit);
                        lock(&jit->lock, 0);
                        jit_free_jetsam(jit);
                        unlock(&jit->lock);
                        atomic_fetch_add_explicit(&jit->cleanup_seq, 1, memory_order_relaxed);
                        pthread_rwlock_unlock(&jit->jetsam_lock.l);
                        memset(cache, 0, JIT_CACHE_SIZE * sizeof(*cache));
                        memset(frame->ret_cache, 0, sizeof(frame->ret_cache));
                        frame->last_block = NULL;
                    }
                    atomic_fetch_sub_explicit(&jit->write_wanted, 1, memory_order_seq_cst);

                    if (jit_should_yield(jit, cpu)) {
                        interrupt = INT_TIMER;
                        jit_frame_sync_out(cpu, frame);
                        goto done_unlocked_riscv64;
                    }
                    block = ppc64 ? jit_block_compile_ppc64(ip, tlb) : jit_block_compile_riscv64(ip, tlb);
                    if (block == NULL) {
                        // per-block sync gone, *cpu is otherwise stale here.
                        jit_frame_sync_out(cpu, frame);
                        printk("JIT OOM at %#llx pid %d: even after full flush, killing task\n",
                               (unsigned long long) ip, current ? current->pid : -1);
                        jit_crash_unwind_active = false;
                        jit_crash_frame = NULL;
                        jit_crash_cpu = NULL;
                        jit_crash_lock = NULL;
                        return INT_GPF;
                    }
                }

                jetsam_read_lock_polled(jit);
                jit_crash_lock = &jit->jetsam_lock;
                if (jit_should_yield(jit, cpu)) {
                    jit_block_free(NULL, block);
                    interrupt = INT_TIMER;
                    jit_frame_sync_out(cpu, frame);
                    break;
                }

                lock(&jit->lock, 0);
                struct jit_block *existing = jit_lookup(jit, ip);
                if (existing != NULL) {
                    jit_block_free(NULL, block);
                    block = existing;
                } else {
                    jit_insert(jit, block);
                }
            } else {
                TRACE("%d %08llx --- missed cache (riscv64)\n", current_pid(current), (unsigned long long) ip);
            }
            cache[cache_index] = block;
            unlock(&jit->lock);
            }
        }
        struct jit_block *last_block = frame->last_block;
        if (atomic_load_explicit(&jit->cleanup_seq, memory_order_relaxed) != last_block_cleanup_seq) {
            last_block = frame->last_block = NULL;
            memset(cache, 0, JIT_CACHE_SIZE * sizeof(*cache));
            memset(frame->ret_cache, 0, sizeof(frame->ret_cache));
            last_block_cleanup_seq = atomic_load_explicit(&jit->cleanup_seq, memory_order_relaxed);
        }
        if (last_block != NULL &&
                (last_block->jump_ip[0] != NULL ||
                 last_block->jump_ip[1] != NULL)) {
            lock(&jit->lock, 0);
            if (!last_block->is_jetsam && !block->is_jetsam) {
                for (int i = 0; i <= 1; i++) {
                    // Unchained arm64 targets carry bit 63 (control.S's
                    // tagged-word scheme); a patched word is a host code
                    // pointer with bit 63 clear. Requiring the tag makes
                    // re-checking an already-patched slot a no-op instead
                    // of a (low-probability) false re-patch.
                    if (last_block->jump_ip[i] != NULL &&
                            (*last_block->jump_ip[i] >> 63) != 0 &&
                            (*last_block->jump_ip[i] & 0xffffffffffffULL) == block->addr) {
                        // Backward edges (loops) ARE linked here: this engine's
                        // chain gadget enforces a per-entry chain budget
                        // (jit_frame.chain_budget), so a chained loop returns
                        // to C every few thousand dispatches and cannot starve
                        // jetsam writers or the cycle counter. Every guest
                        // engine now follows this rule -- amd64 since 4c279c9c
                        // and i386 since jit_ret_chain gained the same budget.
                        __atomic_store_n(last_block->jump_ip[i], (unsigned long) block->code, __ATOMIC_RELEASE);
                        list_add(&block->jumps_from[i], &last_block->jumps_from_links[i]);
                    }
                }
            }
            unlock(&jit->lock);
        }

        frame->last_block = block;
        // Deliberately NOT re-reading cleanup_seq here: a concurrent
        // jit_invalidate_range can bump it between the check above and this
        // point, and refreshing the snapshot would swallow that bump — the
        // next iteration would skip the purge and dispatch through a stale
        // cache/ret_cache entry. Leaving the snapshot alone means at worst
        // one spurious purge next iteration.

        if (__atomic_load_n(&block->code[0], __ATOMIC_RELAXED) == 0) {
            printk("WARNING: JIT block %08llx pid %d has null code[0]; invalidating\n",
                   (unsigned long long) block->addr, current ? current->pid : -1);
            lock(&jit->lock, 0);
            if (!block->is_jetsam) {
                jit_block_disconnect(jit, block);
                block->is_jetsam = true;
                list_add(&jit->jetsam, &block->jetsam);
            }
            cache[cache_index] = NULL;
            frame->last_block = NULL;
            unlock(&jit->lock);
            continue;
        }

        TRACE("%d %08llx --- cycle %ld (arm64)\n", current_pid(current), (unsigned long long) ip, frame->cpu.cycle);
        bool force_block_boundary_break = current != NULL && current->force_no_jit_cache;
        if (force_block_boundary_break)
            __atomic_store_n(cpu->poked_ptr, true, __ATOMIC_SEQ_CST);
        // Publish this dispatch to the assembly return cache, so a later jalr
        // computing this address as its target can enter the block directly
        // instead of coming back here (gadget_riscv64_jalr_cached). Placed
        // after the null-code[0] check above, so an entry never names a block
        // this loop just rejected.
        //
        // A plain store: the only reader is this same thread's gadgets, so
        // there is no cross-thread publication to order. Everything that can
        // make the pointer meaningless already clears the whole array -- the
        // cleanup_seq purge above, and jit_entry_scratch_get on a block free or
        // an address-space switch.
        if (publish_ret_cache) {
            _Static_assert(JIT_RETURN_CACHE_SIZE == 4096,
                    "LINKREG_RET_CACHE_HASH and jalr_cached's ubfx width must agree");
            frame->ret_cache[LINKREG_RET_CACHE_HASH(block->addr)] = (long) block->code;
        }
        frame->chain_budget = 8192; // see jit_frame.chain_budget
        // ISH_PPC64_TRACE=<file>: every block entered, its guest address as 8
        // bytes, for a diff against an emulator's trace; chaining is off, so
        // that every block comes through here.
        if (ppc64 && unlikely(ppc64_trace_file() != NULL)) {
            fwrite(&block->addr, sizeof(block->addr), 1, ppc64_trace_file());
            frame->chain_budget = 1;
        }
        interrupt = jit_enter(block, frame, tlb);
        if (interrupt == INT_NONE && jit_should_yield(jit, cpu))
            interrupt = INT_TIMER;
        if (interrupt == INT_NONE && ++frame->cpu.cycle % (1 << 10) == 0)
            interrupt = INT_TIMER;
        // Only when an interrupt is actually being returned. This ran
        // unconditionally, copying the whole >3KB cpu_state out of the frame on
        // EVERY block: 27.5% of this engine's host time in a profile (1596 of
        // 5811 samples in _platform_memmove, versus 13 for the arm64 guest doing
        // the same work). The arm64 and i386 frontends were fixed for exactly
        // this (9e8723b8, 68374669); riscv64 was missed.
        // The frame is authoritative while the JIT runs and nothing below reads
        // guest registers from *cpu, so the sync is only owed on the way out,
        // which is why every early exit above now syncs explicitly.
        if (interrupt != INT_NONE)
            jit_frame_sync_out(cpu, frame);
        if (current != NULL && current->force_no_jit_cache) {
            frame->last_block = NULL;
            memset(frame->ret_cache, 0, sizeof(frame->ret_cache));
            if (force_block_boundary_break && interrupt == INT_TIMER)
                interrupt = INT_NONE;
        }
    }

    jit_crash_lock = NULL;
    pthread_rwlock_unlock(&jit->jetsam_lock.l);
done_unlocked_riscv64:
    jit_crash_unwind_active = false;
    jit_crash_frame = NULL;
    jit_crash_cpu = NULL;
    return interrupt;
}

static int cpu_step_to_interrupt_riscv64(struct cpu_state *cpu, struct tlb *tlb) {
    return cpu_step_to_interrupt_gadget64(cpu, tlb, false);
}

static int cpu_step_to_interrupt_ppc64(struct cpu_state *cpu, struct tlb *tlb) {
    return cpu_step_to_interrupt_gadget64(cpu, tlb, true);
}

static int cpu_single_step(struct cpu_state *cpu, struct tlb *tlb) {
    struct gen_state state;
    if (!gen_start(cpu->eip, &state))
        return INT_GPF;
    gen_step(&state, tlb);
    gen_exit(&state);
    gen_end(&state);

    struct jit_block *block = state.block;
    struct jit_frame frame = {.cpu = *cpu};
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
    gen_step(&state, tlb);
    gen_exit(&state);
    gen_end(&state);

    struct jit_block *block = state.block;
    struct jit_frame frame = {.cpu = *cpu};
    int interrupt = jit_enter(block, &frame, tlb);
    // *cpu is still the pre-block state here (committed below), so pass it
    // directly as the trace's "before" instead of snapshotting the cpu_state.
    amd64_cc1_jit_trace_record(block->addr, tlb, cpu, &frame.cpu, interrupt);
    *cpu = frame.cpu;
    jit_block_free(NULL, block);
    return interrupt;
}

static int cpu_step_to_interrupt_amd64_frontend(struct cpu_state *cpu, struct tlb *tlb) {
    struct jit *jit = cpu->mmu->jit;
    enum { AMD64_FRONTEND_TIMER_BLOCK_QUANTUM = 1024 };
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
    int interrupt;
    bool fallback_to_interp;
    guest_addr_t ip;
    struct jit_block *block;
    unsigned blocks_executed = 0;
    int ret;

    cpu->poked_ptr = &cpu->_poked;
    tlb_refresh(tlb, cpu->mmu);
    frame->cpu = *cpu;

    if (cpu_take_poke(cpu))
        return INT_TIMER;

    jit_host_fault_thread_init();

    // Read once per entry, as the arm64 frontend does: the gadget half
    // (amd64_sret) is chosen at translation time.
    const bool publish_ret_cache =
        (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_RETCACHE) != 0;

    jit_crash_frame = frame;
    jit_crash_cpu = cpu;
    jit_crash_interrupt = INT_GPF;
    jit_crash_addr = frame->cpu.amd64_rip;
    // savesigs=0: see the i386 cpu_step_to_interrupt site — crash recovery arrives from
    // the Mach exception handler, which leaves the host signal mask untouched, so there
    // is no mask to save or restore here.
    //
    // volatile: lives across the sigsetjmp/siglongjmp crash unwind below; a
    // register copy rolled back by longjmp would defeat the retry cap.
    volatile unsigned unmapped_retries = 0;
    if (sigsetjmp(jit_crash_unwind_buf, 0) != 0) {
        frame = scratch != NULL ? &scratch->frame : &stack_frame_storage;
        if (jit_crash_cpu != NULL && jit_crash_frame != NULL)
            *jit_crash_cpu = jit_crash_frame->cpu;
        // Same stale-TLB heal as cpu_step_to_interrupt (i386): a host fault
        // mid-gadget that reverse-maps to NO guest page means this thread's
        // cached host translation went stale under a concurrent COW/mmap/
        // munmap, and the guest page is usually still valid under its new
        // backing. Flush and re-execute from the fault rip: a transient race
        // heals invisibly, and a genuinely-bad guest address refaults through
        // mmu_translate as a clean guest SIGSEGV with an accurate si_addr.
        // Capped so a pathological repeat can't spin.
        if (jit_crash_unmapped && unmapped_retries < 8) {
            jit_crash_unmapped = false;
            unmapped_retries++;
            frame->last_block = NULL;
            memset(frame->ret_cache, 0, sizeof(frame->ret_cache));
            memset(cache, 0, JIT_CACHE_SIZE * sizeof(*cache));
            tlb_flush(tlb);
            goto rearm_amd64;
        }
        jit_crash_unmapped = false;
        if (current != NULL && strcmp(current->comm, "apk") == 0) {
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
        jit_crash_frame = NULL;
        jit_crash_cpu = NULL;
        return jit_crash_interrupt;
    }
rearm_amd64:
    jit_crash_frame = frame;
    jit_crash_cpu = cpu;
    jit_crash_interrupt = INT_GPF;
    jit_crash_addr = frame->cpu.amd64_rip;
    jit_crash_unwind_active = true;

    jetsam_read_lock_polled(jit);
    jit_crash_lock = &jit->jetsam_lock;
    // The read lock now excludes jit_free_jetsam, so re-check whether one ran
    // between jit_entry_scratch_get's generation sample and this point -- the
    // one window neither that sample nor last_block_cleanup_seq below covers.
    jit_entry_scratch_refresh(scratch, jit);
    // This frontend drops jetsam_lock around block compilation (below). While it
    // is dropped, another thread can take the write lock and run jit_free_jetsam(),
    // freeing blocks still referenced by our per-call cache[] and the assembly
    // ret_cache. Track cleanup_seq (bumped under the write lock after each free)
    // so we can purge those dangling pointers before dereferencing them. The i386
    // cpu_step_to_interrupt has the identical guard; the amd64 frontend was missing
    // it, which let a stale cache[] entry reach jit_block_disconnect() on freed
    // memory and fault (EXC_BAD_ACCESS in jit_block_disconnect under SMP load).
    unsigned last_block_cleanup_seq =
        atomic_load_explicit(&jit->cleanup_seq, memory_order_relaxed);
    while (true) {
        if (tlb->mmu != cpu->mmu || tlb->mem_changes != cpu->mmu->changes)
            tlb_refresh(tlb, cpu->mmu);

        // Stand aside for a jetsam writer before starting another block, the
        // same guard the i386, arm64 and riscv64 frontends have at this exact
        // point. This engine used to check only the poke flag, so a thread
        // burning CPU in guest code held jetsam_lock for read across up to
        // AMD64_FRONTEND_TIMER_BLOCK_QUANTUM (1024) entries of up to
        // chain_budget (8192) chained blocks each -- millions of blocks -- with
        // write_wanted raised the whole time. The writer polls trywrlock every
        // 5ms for five seconds and never once found the lock free, so
        // jit_cleanup_jetsam_if_needed burned its entire timeout having freed
        // nothing. A host sample of the stalled run shows it exactly: the
        // spinner in jit_enter for 3965 of 3977 samples, five siblings burning
        // the full timeout in jit_cleanup_jetsam_if_needed, and no writer ever
        // getting in.
        //
        // That is jit_writer_starvation's 18-second pthread_create on a glibc
        // amd64 root. Why glibc: its pthread_create maps and unmaps enough per
        // thread to keep the jetsam list non-empty, so every sibling returning
        // from the JIT lines up behind the same spinner. Measured with a bare
        // create/join loop and no spinner at all, 20000 of them take 19.2s on
        // build/devuan-amd64-test against 1.7s on build/alpine-amd64-test, and
        // the glibc run's profile is all pt_unmap_always / jit_invalidate_range
        // / jit_free_jetsam. musl asks for a fraction of that, which is why the
        // same build passed on every Alpine root while failing 8/8 here.
        if (jit_should_yield(jit, cpu)) {
            jit_frame_sync_out(cpu, frame);
            ret = INT_TIMER;
            break;
        }

        fallback_to_interp = false;
        ip = frame->cpu.amd64_rip;
        if (unlikely(guestprof_on))
            guestprof_pc(ip, 0);
        if (unlikely(amd64_frontend_debug_active()) && amd64_cc1_force_interp_block(ip)) {
            frame->last_block = NULL;
            memset(frame->ret_cache, 0, sizeof(frame->ret_cache));
            jit_frame_sync_out(cpu, frame);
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
                frame->cpu = *cpu;
                frame->cpu.eip = (dword_t) frame->cpu.amd64_rip;
                if (rc == INT_DEBUG)
                    continue; // rip left the range; resume the JIT
                // a real interrupt fired mid-range; return it
                jit_crash_lock = NULL;
                jit_crash_mutex_lock = NULL;
                pthread_rwlock_unlock(&jit->jetsam_lock.l);
                jit_crash_unwind_active = false;
                jit_crash_frame = NULL;
                jit_crash_cpu = NULL;
                jit_frame_sync_out(cpu, frame);
                return rc;
            }
            jit_crash_lock = NULL;
            jit_crash_mutex_lock = NULL;
            pthread_rwlock_unlock(&jit->jetsam_lock.l);
            jit_crash_unwind_active = false;
            jit_crash_frame = NULL;
            jit_crash_cpu = NULL;
            jit_frame_sync_out(cpu, frame);
            return cpu_run_to_interrupt_amd64(cpu, tlb);
        }
        size_t cache_index = jit_cache_hash(ip);
        block = cache[cache_index];
        amd64_jit_debug("frontend enter ip=%llx comm=%s abi=%d",
                (unsigned long long) ip,
                current != NULL ? current->comm : "(null)",
                current != NULL ? current->abi : -1);
        if (block == NULL || block->addr != ip || block->is_jetsam) {
            jit_crash_track_mutex_lock(&jit->lock);
            block = jit_lookup(jit, ip);
            if (block == NULL) {
                uint64_t code_write_seq = jit_code_write_prepare(jit, ip, tlb);
                bool check_code = jit_code_written(jit, ip);
                jit_crash_track_mutex_unlock(&jit->lock);
                jit_crash_lock = NULL;
                frame->last_block = NULL;
                memset(frame->ret_cache, 0, sizeof(frame->ret_cache));
                pthread_rwlock_unlock(&jit->jetsam_lock.l);

                block = jit_compile_consistent_amd64(ip, tlb, check_code, &fallback_to_interp);
                if (block == NULL) {
                    amd64_jit_debug("frontend no-block ip=%llx fallback=%d",
                            (unsigned long long) ip, fallback_to_interp);
                    jit_frame_sync_out(cpu, frame);
                    jit_crash_unwind_active = false;
                    jit_crash_frame = NULL;
                    jit_crash_cpu = NULL;
                    if (fallback_to_interp)
                        return cpu_run_to_interrupt_amd64(cpu, tlb);
                    return INT_GPF;
                }

                jetsam_read_lock_polled(jit);
                jit_crash_lock = &jit->jetsam_lock;
                jit_crash_track_mutex_lock(&jit->lock);
                struct jit_block *existing = jit_lookup(jit, ip);
                if (existing != NULL) {
                    jit_block_free(NULL, block);
                    block = existing;
                } else {
                    jit_insert_checked(jit, block, code_write_seq);
                }
            }
            cache[cache_index] = block;
            jit_crash_track_mutex_unlock(&jit->lock);
        }
        // If a jetsam cleanup freed blocks while we had jetsam_lock dropped for
        // compilation, our cache[] and ret_cache may now hold pointers into freed
        // (and possibly reused) block memory. Purge them before they are read by
        // the null-code check below, by jit_enter()'s ret prediction, or by the
        // next iteration's cache lookup. The local `block` stays valid: jit_lookup
        // never returns jetsam blocks and a freshly compiled block is not jetsam,
        // and we hold jetsam_lock continuously from here through jit_enter().
        if (atomic_load_explicit(&jit->cleanup_seq, memory_order_relaxed) !=
                last_block_cleanup_seq) {
            memset(cache, 0, JIT_CACHE_SIZE * sizeof(*cache));
            memset(frame->ret_cache, 0, sizeof(frame->ret_cache));
            frame->last_block = NULL;
            last_block_cleanup_seq =
                atomic_load_explicit(&jit->cleanup_seq, memory_order_relaxed);
        }
        if (block->used == 0 || __atomic_load_n(&block->code[0], __ATOMIC_RELAXED) == 0) {
            printk("[amd64-jit] frontend null-code comm=%s pid=%d block=%#llx end=%#llx used=%zu\n",
                   current != NULL ? current->comm : "?",
                   current != NULL ? current->pid : -1,
                   (unsigned long long) block->addr,
                   (unsigned long long) block->end_addr,
                   block->used);
            jit_crash_track_mutex_lock(&jit->lock);
            if (!block->is_jetsam) {
                jit_block_disconnect(jit, block);
                block->is_jetsam = true;
                list_add(&jit->jetsam, &block->jetsam);
            }
            cache[cache_index] = NULL;
            jit_crash_track_mutex_unlock(&jit->lock);
            frame->last_block = NULL;
            memset(frame->ret_cache, 0, sizeof(frame->ret_cache));
            jit_frame_sync_out(cpu, frame);
            ret = cpu_run_to_interrupt_amd64(cpu, tlb);
            break;
        }
        // Block chaining, the riscv64/arm64 frontend design: patch the
        // previous block's tagged branch words (bit 63 set, low 48 bits =
        // target rip) to this block's code so the branch gadget continues
        // through amd64_branch_dispatch without returning here. Both
        // forward AND backward edges: amd64_chain enforces the per-entry
        // chain budget, so chained loops still surface for jetsam/pokes.
        // (The earlier forward-only experiment measured no win on a -O0
        // build; at -O2 this round trip dominated the gzip profile.)
        {
            struct jit_block *last_block = frame->last_block;
            if (last_block != NULL &&
                    (last_block->jump_ip[0] != NULL ||
                     last_block->jump_ip[1] != NULL)) {
                jit_crash_track_mutex_lock(&jit->lock);
                if (!last_block->is_jetsam && !block->is_jetsam) {
                    for (int i = 0; i <= 1; i++) {
                        if (amd64_jit_chaining_enabled() &&
                                last_block->jump_ip[i] != NULL &&
                                (*last_block->jump_ip[i] >> 63) != 0 &&
                                (*last_block->jump_ip[i] & 0xffffffffffffULL) == block->addr) {
                            __atomic_store_n(last_block->jump_ip[i],
                                    (unsigned long) block->code, __ATOMIC_RELEASE);
                            list_add(&block->jumps_from[i], &last_block->jumps_from_links[i]);
                        }
                    }
                }
                jit_crash_track_mutex_unlock(&jit->lock);
            }
        }
        frame->last_block = block;
        frame->chain_budget = 8192; // see jit_frame.chain_budget
        // Publish this dispatch to the return cache, keyed by guest address
        // as the arm64 frontend keys it: a later ret to this address enters
        // the block directly (math.S amd64_sret), and the entry self-validates
        // there (block->addr, is_jetsam). The cleanup_seq purge above and
        // jit_entry_scratch_get clear the array whenever it could go stale.
        if (publish_ret_cache)
            frame->ret_cache[LINKREG_RET_CACHE_HASH(block->addr)] = (long) block->code;

        amd64_jit_debug("frontend exec block ip=%llx end=%llx",
                (unsigned long long) ip,
                (unsigned long long) block->end_addr);
        amd64_jit_debug("frontend block slots 0=%lx 1=%lx 2=%lx 3=%lx",
                block->used > 0 ? block->code[0] : 0,
                block->used > 1 ? block->code[1] : 0,
                block->used > 2 ? block->code[2] : 0,
                block->used > 3 ? block->code[3] : 0);
        {
            // Gate on the debug master switch like the i386 frontend
            // (3558ee46): amd64_cc1_jit_trace_enabled is an out-of-line
            // call in the per-block hot loop and showed up at ~2% in a
            // gzip profile.
            bool cc1_trace = amd64_frontend_debug_active() && amd64_cc1_jit_trace_enabled();
            struct cpu_state before_block_cpu;
            if (cc1_trace)
                before_block_cpu = frame->cpu;
        interrupt = jit_enter_amd64(block, frame, tlb);
            if (cc1_trace)
                amd64_cc1_jit_trace_record(block->addr, tlb, &before_block_cpu, &frame->cpu, interrupt);
        }
        if (ip != 0 && frame->cpu.amd64_rip == 0) {
            printk("[amd64-jit] frontend zero-rip comm=%s pid=%d block=%#llx end=%#llx rsp=%#llx int=%d slots=%lx %lx %lx %lx\n",
                   current != NULL ? current->comm : "?",
                   current != NULL ? current->pid : -1,
                   (unsigned long long) block->addr,
                   (unsigned long long) block->end_addr,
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
        // frame->last_block stays set: C set it to the entered block and
        // amd64_chain updates LOCAL_last_block as it links through blocks,
        // so the patch loop above sees the true predecessor next iteration.
        if (interrupt != INT_NONE) {
            jit_frame_sync_out(cpu, frame);
            ret = interrupt;
            break;
        }
        // write_wanted as well as the poke flag, for the reason at the top of
        // this loop: the block quantum below is far too coarse to be the only
        // thing that lets a jetsam writer in.
        if (jit_should_yield(jit, cpu)) {
            jit_frame_sync_out(cpu, frame);
            ret = INT_TIMER;
            break;
        }
        if (++blocks_executed >= AMD64_FRONTEND_TIMER_BLOCK_QUANTUM) {
            jit_frame_sync_out(cpu, frame);
            ret = INT_TIMER;
            break;
        }
    }
    jit_crash_lock = NULL;
    jit_crash_mutex_lock = NULL;
    pthread_rwlock_unlock(&jit->jetsam_lock.l);
    jit_crash_unwind_active = false;
    jit_crash_frame = NULL;
    jit_crash_cpu = NULL;
    return ret;
}

// amd64 single-step, on the JIT.
//
// This used to be three lines routing cpu->tf straight to the interpreter, and
// it was the last place ordinary amd64 execution reached it. Modelled on
// cpu_single_step_arm64 above, whose own comment named this function as the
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
        return cpu_run_to_interrupt_amd64(cpu, tlb);
    }
    gen_end(&state);
    state.block->used = state.capacity;

    struct jit_frame frame_storage = {};
    struct jit_frame *frame = &frame_storage;
    frame->cpu = *cpu;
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
        if (jit_crash_cpu != NULL && jit_crash_frame != NULL)
            *jit_crash_cpu = jit_crash_frame->cpu;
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
    pthread_rwlock_unlock(&jit->jetsam_lock.l);
    jit_crash_unwind_active = false;
    jit_crash_frame = NULL;
    jit_crash_cpu = NULL;

    frame->cpu.eip = (dword_t) frame->cpu.amd64_rip;
    jit_frame_sync_out(cpu, frame);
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
        return cpu->tf ? cpu_single_step_arm64(cpu, tlb)
                       : cpu_step_to_interrupt_arm64(cpu, tlb);
    }
    if (current != NULL && current->abi == GUEST_ABI_RISCV64) {
        // Same poked_ptr rule as arm64 above.
        cpu->poked_ptr = &cpu->_poked;
        return cpu->tf ? cpu_single_step_riscv64(cpu, tlb)
                       : cpu_step_to_interrupt_riscv64(cpu, tlb);
    }
    if (current != NULL && current->abi == GUEST_ABI_PPC64) {
        cpu->poked_ptr = &cpu->_poked;
        return cpu->tf ? cpu_single_step_ppc64(cpu, tlb)
                       : cpu_step_to_interrupt_ppc64(cpu, tlb);
    }
    if (current != NULL && current->abi == GUEST_ABI_AMD64) {
        if (!amd64_jit_is_enabled())
            return cpu_run_to_interrupt_amd64(cpu, tlb);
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

// The guest's rounding mode is on the host FPU for exactly as long as its code
// runs, and the flags that code raised are back in cpu_state before anything
// -- a syscall, signal delivery, fork, ptrace, a checkpoint -- looks at it.
// Every engine and every way out of one (crash unwinds included) passes here.
// See emu/fpenv.c.
int cpu_run_to_interrupt(struct cpu_state *cpu, struct tlb *tlb) {
    int abi = current != NULL ? current->abi : GUEST_ABI_I386;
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
