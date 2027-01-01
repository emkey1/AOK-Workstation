#include <stdatomic.h>
#include "kernel/pid_ns.h"
#include "util/wait_spin.h"
#include "kernel/calls.h"
#include "kernel/checkpoint.h"
#include <pthread.h>
#include "futex.h"
#include "kernel/time.h"
#include "util/timer.h"
#include "util/sync.h"
#include "emu/host_fault.h"
// Apple doesn't implement futex, so we have to fake it
#define FUTEX_WAIT_ 0
#define FUTEX_WAKE_ 1
#define FUTEX_FD_        2 // Deprecated in Linux
#define FUTEX_REQUEUE_ 3
#define FUTEX_CMP_REQUEUE_    4
#define FUTEX_WAKE_OP_        5
#define FUTEX_LOCK_PI_        6
#define FUTEX_UNLOCK_PI_        7
#define FUTEX_TRYLOCK_PI_    8
#define FUTEX_WAIT_BITSET_    9
#define FUTEX_WAKE_BITSET_    10
#define FUTEX_WAIT_REQUEUE_PI_    11
#define FUTEX_CMP_REQUEUE_PI_    12
#define FUTEX_PRIVATE_FLAG_ 128
#define FUTEX_CLOCK_REALTIME_    256

#define FUTEX_LOCK_PI2_        13
#define FUTEX_CMD_MASK_        ~(FUTEX_PRIVATE_FLAG_ | FUTEX_CLOCK_REALTIME_)

// Bits userspace keeps in a robust or PI mutex's lock word (linux/futex.h).
#define FUTEX_WAITERS_    0x80000000
#define FUTEX_OWNER_DIED_ 0x40000000
#define FUTEX_TID_MASK_   0x3fffffff

// FUTEX_WAKE_OP's encoded op word (linux/futex.h): bits 28-31 are the
// arithmetic op, 24-27 the comparison, 12-23 the (signed) operand, 0-11 the
// (signed) comparison argument.
#define FUTEX_OP_SET_ 0
#define FUTEX_OP_ADD_ 1
#define FUTEX_OP_OR_ 2
#define FUTEX_OP_ANDN_ 3
#define FUTEX_OP_XOR_ 4
#define FUTEX_OP_OPARG_SHIFT_ 8
#define FUTEX_OP_CMP_EQ_ 0
#define FUTEX_OP_CMP_NE_ 1
#define FUTEX_OP_CMP_LT_ 2
#define FUTEX_OP_CMP_LE_ 3
#define FUTEX_OP_CMP_GT_ 4
#define FUTEX_OP_CMP_GE_ 5

#define FUTEX_WAIT_PRIVATE_    (FUTEX_WAIT_ | FUTEX_PRIVATE_FLAG_)
#define FUTEX_WAKE_PRIVATE_    (FUTEX_WAKE_ | FUTEX_PRIVATE_FLAG_)
#define FUTEX_REQUEUE_PRIVATE_    (FUTEX_REQUEUE_ | FUTEX_PRIVATE_FLAG_)
#define FUTEX_CMP_REQUEUE_PRIVATE_ (FUTEX_CMP_REQUEUE_ | FUTEX_PRIVATE_FLAG_)
#define FUTEX_WAKE_OP_PRIVATE_    (FUTEX_WAKE_OP_ | FUTEX_PRIVATE_FLAG_)
#define FUTEX_LOCK_PI_PRIVATE_    (FUTEX_LOCK_PI_ | FUTEX_PRIVATE_FLAG_)
#define FUTEX_UNLOCK_PI_PRIVATE_    (FUTEX_UNLOCK_PI_ | FUTEX_PRIVATE_FLAG_)
#define FUTEX_TRYLOCK_PI_PRIVATE_ (FUTEX_TRYLOCK_PI_ | FUTEX_PRIVATE_FLAG_)
#define FUTEX_WAIT_BITSET_PRIVATE_    (FUTEX_WAIT_BITSET_ | FUTEX_PRIVATE_FLAG_)
#define FUTEX_WAKE_BITSET_PRIVATE_    (FUTEX_WAKE_BITSET_ | FUTEX_PRIVATE_FLAG_)
#define FUTEX_WAIT_REQUEUE_PI_PRIVATE_    (FUTEX_WAIT_REQUEUE_PI_ | \
                     FUTEX_PRIVATE_FLAG_)
#define FUTEX_CMP_REQUEUE_PI_PRIVATE_    (FUTEX_CMP_REQUEUE_PI_ | \
                     FUTEX_PRIVATE_FLAG_)
//#define FUTEX_CMD_MASK_ ~(FUTEX_PRIVATE_FLAG_)

// What a futex IS: a wait and a wake meet exactly when their keys are equal.
// A private futex is an address in one address space. A shared one is a word
// of the memory itself, however each process reaches it: the kind and object
// of the page's mem_shared_page_id (emu/memory.c) -- a file's host device and
// inode, a SysV segment, or anonymous shared memory's struct data -- and the
// word's byte offset in that object.
#define FUTEX_KEY_PRIVATE 0 // below every MEM_SHARED_* kind
struct futex_key {
    uint64_t kind;
    uint64_t object[2]; // private: the struct mem
    uint64_t offset;    // private: the address
};

struct futex {
    atomic_uint refcount;
    lock_t *lock; // of the key's hash list (futex_lock_of): this futex's too
    struct futex_key key;
    struct list queue;
    struct list chain;
    // FUTEX_LOCK_PI waiters, kept apart from `queue` so that a FUTEX_WAKE on
    // the same word neither wakes nor counts them, and the TID that held the
    // lock when they queued: an owner that exits holding it hands it on
    // (futex_exit_pi).
    struct list pi_queue;
    dword_t pi_owner;
    // Monotonic wake counter, bumped by every FUTEX_WAKE-like op on this futex
    // (under its lock). Used by the SA_RESTART lost-wake fix: a waiter that
    // dequeues for a signal restart snapshots this and, on restart re-entry,
    // treats an advance as "a wake arrived while I was off-queue". Only
    // meaningful while the object is pinned across the restart window.
    uint64_t wake_seq;
};

// A queued futex_wait is a STACK LOCAL of futex_wait_masked whose address is
// published on a shared queue, so every wake path below calls
// pthread_cond_broadcast on another task thread's host stack. That is only
// sound while the waiter is still in that frame. This magic is the check:
// set when the object is built, cleared the instant it leaves the queue and
// its frame is about to die. A waker that finds a queued entry without it is
// looking at a corpse -- see docs/TODO.md's pread_stack_thread_race entry,
// where a stray 8 bytes landing at that exact stack depth is what kills the
// thread later, inside pthread_exit.
#define FUTEX_WAIT_MAGIC 0x0FEEDFACEF00D01ULL

struct futex_wait {
    uint64_t magic;
    cond_t cond;
    cond_t *wake;        // what a waker signals: `cond`, or for one of
                         // futex_waitv's entries the first entry's
    lock_t *sleep_lock;  // futex_waitv only: what its thread sleeps with
    struct futex *futex; // The futex on which the thread is waiting
    lock_t *_Atomic lock; // That futex's lock. A requeue changes both, holding
                         // the old lock and the new (futex_wait_lock).
    pthread_t thread;    // The thread that is waiting
    dword_t bitset;      // Match mask for FUTEX_WAIT_BITSET / WAKE_BITSET
    bool interrupted;
    struct list queue;   // For linking in the futex's queue
    // FUTEX_LOCK_PI only: who waits, and set (under the lock, as the waiter
    // leaves pi_queue) once FUTEX_UNLOCK_PI has made it the owner.
    dword_t tid;
    bool pi_owned;
    // FUTEX_WAIT_REQUEUE_PI only: waiting to be moved to the lock whose key is
    // `key`, and set (under both futexes' locks) once it has been.
    bool requeue_pi, requeued;
    struct futex_key key; // futex_waitv and FUTEX_WAIT_REQUEUE_PI
};

// 0 = off, 1 = put the waiter on the heap, 2 = DECOY: do the same allocation
// and then use the stack object anyway. Mode 2 is the control that keeps mode 1
// honest: it has identical allocator traffic and identical timing perturbation
// but identical aliasing too, so if the crash also goes away under 2 then 1
// proved nothing except that this test is sensitive to being disturbed.
static int futex_heap_wait_mode(void) {
    static _Atomic int mode = -1;
    int m = atomic_load_explicit(&mode, memory_order_relaxed);
    if (m < 0) {
        const char *v = getenv("ISH_FUTEX_HEAP_WAIT");
        m = (v == NULL || *v == '\0' || *v == '0') ? 0 : (*v == '2' ? 2 : 1);
        atomic_store_explicit(&mode, m, memory_order_relaxed);
    }
    return m;
}

#define FUTEX_HASH_BITS 12
#define FUTEX_HASH_SIZE (1 << FUTEX_HASH_BITS)
static struct list futex_hash[FUTEX_HASH_SIZE];
// How many futexes each of those lists holds, for a wake to look at before it
// takes the list's lock: most wakes find nobody waiting. Changed under it.
static atomic_uint futex_hash_count[FUTEX_HASH_SIZE];

// Each lock is for every FUTEX_LOCKS'th of the lists, and for the futexes on
// them. There was one for the whole machine, so threads with nothing to do
// with each other took turns, and once they had to sleep for it, slept: four
// pairs of threads each handing a word back and forth did a twentieth of what
// one pair did (tests/manual/futex_apart.c).
//
// An operation on two futexes holds both locks (futex_get_pair), the lower
// first. They are never freed: a signal's sender may be about to lock the one
// a waiter slept with after the waiter has gone (wake_waiting_task).
#define FUTEX_LOCKS 256 // a power of two
static struct {
    _Alignas(128) lock_t lock;
} futex_locks[FUTEX_LOCKS];

// futex_waitv waits on many futexes, under as many locks, and can sleep with
// only one. It is one of these, which a waker takes after the futex's own
// (futex_wait_wake).
#define FUTEX_SLEEP_LOCKS 16
static lock_t futex_sleep_locks[FUTEX_SLEEP_LOCKS];

static void __attribute__((constructor)) init_futex_hash(void) {
    for (int i = 0; i < FUTEX_HASH_SIZE; i++)
        list_init(&futex_hash[i]);
    for (int i = 0; i < FUTEX_LOCKS; i++)
        lock_init(&futex_locks[i].lock, "futex\0\0\0\0\0\0\0\0\0\0");
    for (int i = 0; i < FUTEX_SLEEP_LOCKS; i++)
        lock_init(&futex_sleep_locks[i], "futex_waitv\0\0\0\0");
}

// The key of a word in a MAP_SHARED page, or false for any other page: a
// shared futex op on private memory is keyed by the address space, as Linux
// keys one on an anonymous page. The id says what the memory is, not how this
// process reached it, so a wait and a wake meet through two mappings, two
// descriptors or two processes.
//
// A page's shared futex was keyed by its SysV segment, else the struct fd its
// mapping came through, else its struct data, with the word's offset in the
// HOST mapping. Two open()s of one file are two struct fds, and a mapping from
// part way into a file puts the word at another offset of its host mapping
// than one from 0 (off by map_offset; see data_file_offset). So a
// process-shared mutex, condvar or semaphore in a file that two processes had
// each opened and mapped -- POSIX shm and sem_open's semaphores among them --
// was two futexes, and the waiter slept to its deadline. The same keying made
// two MAP_SHARED mappings of /dev/zero through one descriptor, two different
// memories, one futex. tests/manual/futex_shared_mapping.c.
//
// Before that, anonymous shared memory was keyed by the address space, with
// the offset in the struct data. A process waiting in a MAP_SHARED|
// MAP_ANONYMOUS page never saw its forked child's wake. And offsets repeat
// across struct datas: a large mapping materialises in 2 MiB chunks, one
// struct data each, so two words 2 MiB apart were one futex, and a wake for
// one could go to a waiter on the other and leave its own waiter asleep.
//
// 1 with the key, 0 for memory that is the process's own, and EFAULT where there
// is none or none that may be looked at: Linux goes by the page, and has to find
// one. (A private futex is only an address, and is one anywhere.)
static int futex_shared_key(guest_addr_t addr, struct futex_key *key) {
    struct mem *mem = current->mem;
    mem_read_lock_quiesce_aware(mem);
    struct pt_entry *entry = mem_pt(mem, PAGE(addr));
    // A reserved page (emu/memory.h, struct mem_lazy_map) has no struct data
    // yet. The wait's own load is about to materialise it, and a wake after
    // that would find one, so materialise it here the same way (mem_ptr's
    // fault, under this read lock as futex_load does) or a wait before the
    // first touch and a wake after it name different futexes. Since splits
    // leave the rest of a reservation reserved, that includes the untouched
    // part of a shared mapping someone has unmapped a hole in.
    unsigned prot = entry != NULL ? entry->flags : 0;
    if (entry == NULL) {
        struct mem_lazy_map *lazy = mem_lazy_find(mem, PAGE(addr));
        if (lazy != NULL)
            prot = lazy->flags;
        if (lazy != NULL && (lazy->flags & P_SHARED)) {
            (void) mem_ptr(mem, addr, MEM_READ);
            entry = mem_pt(mem, PAGE(addr));
        }
    }
    struct mem_shared_id id;
    bool shared = mem_shared_page_id(entry, &id);
    mem_read_unlock_quiesce_aware(mem);
    if (!(prot & P_RWX))
        return _EFAULT;
    if (shared) {
        // A MAP_SHARED page is at a page offset of its object: a file mapping
        // starts at a page-aligned file offset, and its host mapping at a
        // host page, which is a whole number of guest pages.
        *key = (struct futex_key) {
            id.kind, {id.object[0], id.object[1]},
            (id.index << PAGE_BITS) | PGOFFSET(addr),
        };
    }
    return shared;
}

// The key of the futex word at addr for op, which says private or shared.
// Taken before the futex's lock, as Linux takes the key before the hash bucket: it
// can wait on this address space's lock, and nothing about the word has to
// hold still between the two.
//
// EFAULT for a shared futex in secret memory (memfd_secret): naming it takes
// hold of the page. A private one is an address, and works there.
//
// Nor is a page of a file mapping past the end of its file one that can be had:
// a wake there was 0 woken where Linux says EFAULT.
static int futex_load(guest_addr_t addr, dword_t *out);
static int futex_key_of(guest_addr_t addr, dword_t op, struct futex_key *key) {
    if (!(op & FUTEX_PRIVATE_FLAG_)) {
        if (mem_range_is_secret(current->mem, addr, sizeof(dword_t)))
            return _EFAULT;
        int shared = futex_shared_key(addr, key);
        dword_t word;
        if (shared > 0 && key->kind == MEM_SHARED_FILE && futex_load(addr, &word))
            return _EFAULT;
        if (shared != 0)
            return shared < 0 ? shared : 0;
    }
    *key = (struct futex_key) {FUTEX_KEY_PRIVATE, {(uintptr_t) current->mem, 0}, addr};
    return 0;
}

static bool futex_key_equal(const struct futex_key *a, const struct futex_key *b) {
    return a->kind == b->kind && a->object[0] == b->object[0] &&
            a->object[1] == b->object[1] && a->offset == b->offset;
}

static unsigned futex_key_hash(const struct futex_key *key) {
    const uint64_t mix = 0x9e3779b97f4a7c15ull;
    uint64_t h = (key->offset ^ key->kind) * mix;
    h = (h ^ key->object[0]) * mix;
    h = (h ^ key->object[1]) * mix;
    return (unsigned) (h >> (64 - FUTEX_HASH_BITS));
}

static lock_t *futex_lock_of(const struct futex_key *key) {
    return &futex_locks[futex_key_hash(key) % FUTEX_LOCKS].lock;
}

// The futex for key, with a reference; NULL if one could not be made. Call
// with futex_lock_of(key) held, which this leaves held either way.
static struct futex *futex_get_unlocked(const struct futex_key *key) {
    unsigned hash = futex_key_hash(key);
    struct list *bucket = &futex_hash[hash];
    struct futex *futex;
    list_for_each_entry(bucket, futex, chain) {
        if (futex_key_equal(&futex->key, key)) {
            futex->refcount++;
            return futex;
        }
    }

    futex = malloc(sizeof(struct futex));
    if (futex == NULL)
        return NULL;
    futex->refcount = 1;
    futex->lock = futex_lock_of(key);
    futex->key = *key;
    futex->wake_seq = 0;
    list_init(&futex->queue);
    list_init(&futex->pi_queue);
    futex->pi_owner = 0;
    list_add(bucket, &futex->chain);
    atomic_fetch_add_explicit(&futex_hash_count[hash], 1, memory_order_relaxed);
    // A waiter reads the word after this, and a waker has written the word
    // before it looks at the count (futex_nobody_waits): one sees the other.
    atomic_thread_fence(memory_order_seq_cst);
    return futex;
}

// Whether nobody can be waiting on key, as Linux's futex_hb_waiters_pending: a
// waiter, one about to look at the word, and one dequeued for a signal that
// will come back all hold a futex.
static bool futex_nobody_waits(const struct futex_key *key) {
    atomic_thread_fence(memory_order_seq_cst);
    return atomic_load_explicit(&futex_hash_count[futex_key_hash(key)], memory_order_relaxed) == 0;
}

// Takes its lock and returns the futex for key, with the lock still held; or
// NULL, with it released.
static struct futex *futex_get(const struct futex_key *key) {
    lock_t *held = futex_lock_of(key);
    lock(held, 0);
    struct futex *futex = futex_get_unlocked(key);
    if (futex == NULL)
        unlock(held);
    return futex;
}

static void futex_put_unlocked(struct futex *futex) {
    if (--futex->refcount == 0) {
        assert(list_empty(&futex->queue));
        assert(list_empty(&futex->pi_queue));
        list_remove(&futex->chain);
        atomic_fetch_sub_explicit(&futex_hash_count[futex_key_hash(&futex->key)], 1, memory_order_relaxed);
        free(futex);
    }
}

// Must be called on the result of futex_get when you're done with it
// Also has an unlocked version, which leaves the lock held
static void futex_put(struct futex *futex) {
    lock_t *held = futex->lock;
    futex_put_unlocked(futex);
    unlock(held);
}

// Two futexes' locks, which may be one. In address order, so that two
// operations on the same two futexes the other way round cannot each hold what
// the other wants.
static void futex_lock_pair(lock_t *a, lock_t *b) {
    lock_t *first = a < b ? a : b, *second = a < b ? b : a;
    lock(first, 0);
    if (second != first)
        lock(second, 0);
}

static void futex_unlock_pair(lock_t *a, lock_t *b) {
    if (a != b)
        unlock(b);
    unlock(a);
}

// futex_get for two, which may be one. False, with nothing held, if either
// could not be made.
static bool futex_get_pair(const struct futex_key *key1, const struct futex_key *key2,
        struct futex **futex1, struct futex **futex2) {
    lock_t *lock1 = futex_lock_of(key1), *lock2 = futex_lock_of(key2);
    futex_lock_pair(lock1, lock2);
    *futex1 = futex_get_unlocked(key1);
    *futex2 = *futex1 != NULL ? futex_get_unlocked(key2) : NULL;
    if (*futex2 != NULL)
        return true;
    if (*futex1 != NULL)
        futex_put_unlocked(*futex1);
    futex_unlock_pair(lock1, lock2);
    return false;
}

static void futex_put_pair(struct futex *futex1, struct futex *futex2) {
    lock_t *lock1 = futex1->lock, *lock2 = futex2->lock;
    futex_put_unlocked(futex2);
    futex_put_unlocked(futex1);
    futex_unlock_pair(lock1, lock2);
}

static void futex_wait_queue(struct futex_wait *wait, struct futex *futex) {
    wait->futex = futex;
    atomic_store_explicit(&wait->lock, futex->lock, memory_order_relaxed);
    list_add_tail(&futex->queue, &wait->queue);
}

// Lock the futex a wait is on, or was on when it was woken. A requeue may move
// it between the look and the lock; it cannot once the lock is held.
static lock_t *futex_wait_lock(struct futex_wait *wait) {
    for (;;) {
        lock_t *held = atomic_load_explicit(&wait->lock, memory_order_relaxed);
        lock(held, 0);
        if (held == atomic_load_explicit(&wait->lock, memory_order_relaxed))
            return held;
        unlock(held);
    }
}

// The same for a wait that slept with `held` and has it again: a requeue took
// that lock to move it, so it was asleep or not yet back, and everything about
// it is under the new futex's lock since. It never sleeps with the wrong one:
// it decides to under the right one, and a requeue needs that one too.
static lock_t *futex_wait_relock(struct futex_wait *wait, lock_t *held) {
    if (held == atomic_load_explicit(&wait->lock, memory_order_relaxed))
        return held;
    unlock(held);
    return futex_wait_lock(wait);
}

// Take a wait off its queue and wake its thread, under its futex's lock. A
// futex_waitv looks at its entries, and sleeps, under a lock of its own.
static void futex_wait_wake(struct futex_wait *wait) {
    if (wait->sleep_lock != NULL)
        lock(wait->sleep_lock, 0);
    notify(wait->wake);
    list_remove(&wait->queue);
    if (wait->sleep_lock != NULL)
        unlock(wait->sleep_lock);
}

// The futex word, loaded under a guard: the word can be in a file mapping, and
// a page of one past the end of its file faults on the host (emu/host_fault.h).
struct futex_word_load {
    const dword_t *word;
    dword_t value;
};

static void futex_load_word(void *arg) {
    struct futex_word_load *load = arg;
    load->value = __atomic_load_n(load->word, __ATOMIC_RELAXED);
}

static int futex_load(guest_addr_t addr, dword_t *out) {
    // Quiesce-aware, NOT the raw read_lock: this runs while HOLDING the
    // futex's lock (futex_wait's atomicity protocol). The raw lock
    // queued this thread inside __psynch_rw_rdlock behind a fork/mmap
    // barrier's registered writer -- stalling every futex op behind that lock
    // (exiting children block in the clear_tid wake) for
    // the barrier's whole duration, and parking this thread exactly where
    // the barrier's periodic SIGUSR1 re-pokes keep interrupting the psynch
    // wait (the Darwin rwlock lost-wakeup wedge: cargo's threaded forks +
    // sibling futex waits reproduced writers asleep on a FREE lock).
    // Parking here instead is deadlock-free: the barrier writer never takes
    // a futex's lock, so it completes and its release broadcast wakes us.
    //
    // That comment is about WHICH lock to take. Separately, the load below has
    // to happen INSIDE it, and has to stay there. It used to sit after the
    // unlock, which made this a use-after-free: the pointer mem_ptr returns is
    // minted from the page table and is only alive while the read lock is
    // held. A sibling munmap takes the address-space barrier the instant we
    // let go and munmaps the backing (pt_unmap_always_unlocked, emu/memory.c),
    // and the stale load then goes one of two ways, decided only by what the
    // host has already done with the freed range.
    //
    // Range re-taken, the common case: the load does not fault. Task threads
    // take their 4 MB stacks from the same host arena those pages go back to
    // -- the reuse the ISH_MEM_QUARANTINE comment in emu/memory.c describes,
    // there for a write scribbling on a live thread's bookkeeping, here for a
    // read, so we collect the garbage instead of causing it. Whatever now
    // occupies the address goes straight into FUTEX_WAIT's "does the word
    // still say val?" check, so the damage is a wrong answer to that one
    // question: a waiter that should have blocked gets EAGAIN, or one whose
    // word had already changed blocks with nobody left to wake it. That half
    // is a hang with no crash report to point at.
    //
    // Range still unmapped: the same load is a host bad access, taken in
    // kernel context, where the JIT's crash recovery is disarmed --
    // jit_crash_unwind_active and jit_crash_lock are set only inside the JIT
    // loop (jit/jit.c) -- so nothing converts it into a guest signal: on
    // device jit_crash_bus_fn reaches its abort(), and the CLI installs no
    // SIGSEGV handler at all. That half is loud, but the report names this
    // load rather than the sibling unmap that made it stale.
    //
    // And a word in a FILE mapping may be past the end of its file, which is
    // a host fault too, and loud in the same way: that load is guarded, and
    // is EFAULT, as it is on Linux. An anonymous word is the hot case and
    // stays a plain load.
    mem_read_lock_quiesce_aware(current->mem);
    bool may_fault;
    dword_t *ptr = mem_ptr_may_fault(current->mem, addr, MEM_READ, &may_fault);
    bool fault = ptr == NULL;
    if (!fault) {
        if (!may_fault) {
            *out = *ptr;
        } else {
            struct futex_word_load load = {ptr, 0};
            fault = !host_call_guarded(futex_load_word, &load, ptr, sizeof(*ptr), NULL, 0, NULL, 0);
            *out = load.value;
        }
    }
    mem_read_unlock_quiesce_aware(current->mem);
    return fault;
}

static bool futex_wait_has_pending_signal(void) {
    if (current == NULL)
        return false;
    // A CHECKPOINT FREEZE too: not a signal, and this function exists to
    // ignore bare pokes, so it has to be asked about on its own. See the same
    // addition in fs/poll.c and kernel/exit.c. And a PTRACE_EVENT_STOP the
    // task owes its tracer, for the same reason.
    if (checkpoint_freeze_pending() || task_trap_stop_pending(current))
        return true;
    // Consume any interrupt marker left by a host-side SIGUSR1 poke (mem
    // quiesce while a sibling thread mmaps a stack, for example). A poke is
    // not a guest signal — Linux never returns EINTR from futex without a
    // deliverable signal — so only report one when a signal is actually
    // pending and unblocked. Real deliveries also set wait.interrupted via
    // wake_waiting_task, which the wait loop checks separately.
    (void) __atomic_exchange_n(&current->wait_interrupted, false, __ATOMIC_ACQ_REL);
    // Not waited for, with a futex's lock held (is_signal_pending, util/sync.c).
    bool held = trylock(&current->sighand->lock) == 0;
    bool pending = !!((__atomic_load_n(&current->pending, __ATOMIC_ACQUIRE) | task_group_pending(current)) &
            ~task_wake_blocked(current));
    if (held)
        unlock(&current->sighand->lock);
    return pending;
}

// ---------------------------------------------------------------------------
// SA_RESTART lost-wake diagnostic ring (enable with ISH_TRACE_FUTEX=1).
//
// The futex_core "signal restart" failure is load-dependent and does NOT
// reproduce on the macOS CLI, so it must be observed on-device -- but a
// per-op printk perturbs the timing and hides the race (observer effect).
// This ring records events into a fixed array behind an atomic index (no I/O
// on the hot path) and only printk-dumps when a long-timeout FUTEX_WAIT (the
// restart's fresh >=1s deadline) hits ETIMEDOUT -- i.e. after the race is
// already lost, so there is zero observer effect on the race itself.
// ---------------------------------------------------------------------------
enum futex_ev_kind { FUTEX_EV_ENTER, FUTEX_EV_EXIT, FUTEX_EV_WAKE, FUTEX_EV_PARK, FUTEX_EV_RESUME };
struct futex_ev {
    uint32_t ms;
    int32_t tid;
    uint64_t uaddr;
    int32_t arg;
    uint8_t kind;
};
#define FUTEX_EV_RING 64
static struct futex_ev futex_ev_ring[FUTEX_EV_RING];
static unsigned futex_ev_idx; // plain; accessed only via __atomic_* builtins

static bool futex_tracing(void) {
    static int enabled = -1;
    int v = __atomic_load_n(&enabled, __ATOMIC_RELAXED);
    if (v < 0) {
        v = getenv("ISH_TRACE_FUTEX") != NULL;
        __atomic_store_n(&enabled, v, __ATOMIC_RELAXED);
    }
    return v != 0;
}

static void futex_trace(enum futex_ev_kind kind, guest_addr_t uaddr, int arg) {
    if (!futex_tracing())
        return;
    struct timespec ts = timespec_now(CLOCK_MONOTONIC);
    unsigned i = __atomic_fetch_add(&futex_ev_idx, 1, __ATOMIC_RELAXED) % FUTEX_EV_RING;
    futex_ev_ring[i] = (struct futex_ev){
        .ms = (uint32_t) (ts.tv_sec * 1000 + ts.tv_nsec / 1000000),
        .tid = current != NULL ? current->pid : -1,
        .uaddr = uaddr,
        .arg = arg,
        .kind = (uint8_t) kind,
    };
}

static void futex_trace_dump(guest_addr_t uaddr) {
    if (!futex_tracing())
        return;
    static const char *const names[] = {"ENTER", "EXIT ", "WAKE ", "PARK ", "RESUM"};
    unsigned end = __atomic_load_n(&futex_ev_idx, __ATOMIC_RELAXED);
    printk("[futex-trace] tid=%d long-wait ETIMEDOUT uaddr=%#llx -- last %d events (oldest first):\n",
           current != NULL ? current->pid : -1, (unsigned long long) uaddr, FUTEX_EV_RING);
    for (unsigned k = 0; k < FUTEX_EV_RING; k++) {
        struct futex_ev *e = &futex_ev_ring[(end + k) % FUTEX_EV_RING];
        if (e->ms == 0 && e->tid == 0)
            continue;
        printk("  %ums tid=%d %s uaddr=%#llx arg=%d\n",
               e->ms, e->tid, names[e->kind < 5 ? e->kind : 0],
               (unsigned long long) e->uaddr, e->arg);
    }
}

// Drop the pinned ref from a parked restart wait, if any (see the
// futex_restart_* fields in struct task). With no futex's lock held. A missed
// cleanup only leaks one pinned futex object (bounded -- wake_seq keeps
// counting harmlessly) and is never a correctness problem: the pinned wait is
// NOT on any queue, so it can neither be woken nor steal a wake.
void futex_release_restart_park(void) {
    if (current == NULL || current->futex_restart_futex == NULL)
        return;
    struct futex *futex = current->futex_restart_futex;
    lock(futex->lock, 0);
    futex_put(futex);
    current->futex_restart_futex = NULL;
    current->futex_restart_timed = false;
}

// `relative`: the timeout is the guest's own, not what is left of an instant it named.
static int futex_wait_masked(guest_addr_t uaddr, dword_t op, dword_t val, struct timespec *timeout, bool relative,
        dword_t bitset) {
    struct futex_key key;
    if (futex_key_of(uaddr, op, &key) < 0)
        return _EFAULT;
    // A park for a different futex -- a nested futex called from a signal
    // handler, or a prior EINTR that did not restart to this address -- is
    // done with. Before this futex's lock, as it may need another.
    if (current->futex_restart_futex != NULL &&
            !futex_key_equal(&current->futex_restart_futex->key, &key))
        futex_release_restart_park();
    struct futex *futex = futex_get(&key);
    if (futex == NULL)
        return _ENOMEM; // futex_get already released the lock on alloc failure
    int err = 0;
    futex_trace(FUTEX_EV_ENTER, uaddr, (int) val);

    // SA_RESTART resume: a prior interrupted wait on this same futex parked it
    // (see the park block at the end of this function) -- the object stayed
    // pinned via a held ref, so its wake_seq survived while we ran the signal
    // handler and re-executed the syscall off-queue. futex_get above found
    // that same object and took a *second* ref; drop the redundant one. If
    // wake_seq advanced meanwhile, a FUTEX_WAKE fired for us during the window
    // and would otherwise have been lost -- honor it now. (FUTEX_WAIT is
    // permitted to wake spuriously, so this can never fabricate a stolen wake
    // for another waiter: the wake still dequeued only truly-queued waiters.)
    // A timed wait parks its deadline too, for the restart to keep (below).
    bool resumed_timed = false;
    struct timespec resumed_deadline = {}, resumed_timeout = {};
    if (current->futex_restart_futex != NULL) {
        assert(current->futex_restart_futex == futex); // pinned, so found again
        futex_put_unlocked(futex); // drop the redundant get ref; the pinned ref remains
        uint64_t parked_seq = current->futex_restart_wake_seq;
        resumed_timed = current->futex_restart_timed;
        resumed_deadline = current->futex_restart_deadline;
        resumed_timeout = current->futex_restart_timeout;
        current->futex_restart_timed = false;
        current->futex_restart_futex = NULL; // consume the park; `futex` is now our ref
        if (futex->wake_seq != parked_seq) {
            futex_trace(FUTEX_EV_RESUME, uaddr, 1);
            futex_put(futex); // release the pinned ref + unlock
            return 0; // woken by a FUTEX_WAKE during the restart window
        }
        futex_trace(FUTEX_EV_RESUME, uaddr, 0);
        // No wake arrived while parked: re-validate the word and re-block
        // below, reusing the pinned ref (still held, as its lock is).
    }

    dword_t tmp;
    if (futex_load(uaddr, &tmp))
        err = _EFAULT;
    else if (tmp != val)
        err = _EAGAIN;
    else {
        const struct timespec wait_slice = {
            .tv_sec = 0,
            .tv_nsec = 50000000,
        };
        struct timespec deadline = {};
        // The restart of a timed wait keeps the deadline it had, as Linux's
        // futex_wait_restart does, rather than starting its relative timeout
        // over: musl's timed waits (pthread_cond_timedwait, sem_timedwait) are
        // FUTEX_WAIT with a relative timeout, and a 2 s one restarted 1 s in
        // timed out at 3 s (tests/manual/signal_ignored_restart.c). Only for
        // the call that was parked, with the same timeout. An absolute
        // FUTEX_WAIT_BITSET deadline arrives here already converted, so its
        // restart gets a different timeout and needs none of this.
        if (timeout != NULL) {
            if (resumed_timed && resumed_timeout.tv_sec == timeout->tv_sec &&
                    resumed_timeout.tv_nsec == timeout->tv_nsec)
                deadline = resumed_deadline;
            else if (relative)
                deadline = timed_wait_deadline(*timeout);
            else
                deadline = timespec_add(timespec_now(CLOCK_MONOTONIC), *timeout);
        }
        // ISH_FUTEX_HEAP_WAIT=1: take this object off the stack. It is
        // published on a shared queue and every wake path runs
        // pthread_cond_broadcast over it, so on the stack it aliases the very
        // bytes libpthread uses for that thread's pthread_cond_wait cleanup
        // record -- measured, see docs/TODO.md. The heap copy is deliberately
        // never freed: the point is to give it a lifetime that outlives the
        // frame, so a stale wake lands somewhere harmless. That makes this an
        // A/B for whether the stack lifetime is what kills the thread later,
        // not a fix, and it leaks a few tens of MB over an 8-second stress run.
        struct futex_wait wait_storage;
        struct futex_wait *w = &wait_storage;
        int heap_mode = futex_heap_wait_mode();
        if (heap_mode != 0) {
            struct futex_wait *heap = calloc(1, sizeof(*heap));
            if (heap != NULL && heap_mode == 1)
                w = heap;
        }
        *w = (struct futex_wait) {
            .magic = FUTEX_WAIT_MAGIC,
            .cond = COND_INITIALIZER,
        };
        w->wake = &w->cond;
        w->thread = pthread_self();
        w->bitset = bitset;
        futex_wait_queue(w, futex);
        lock_t *held = futex->lock;
        // Queued. Watch for the wake for a little while before sleeping
        // (util/wait_spin.h): whoever is about to wake us -- the thread
        // holding the mutex, the one signalling the condition -- is usually
        // microseconds from it. A waker takes this wait off the queue, and
        // that is all that is watched: no lock, and nothing of the guest's
        // memory (looking at the futex word instead takes the address
        // space's lock each time, and two threads doing that to each other
        // made a condition variable's round trip 23us where it had been 9).
        struct wait_spin spin;
        if (wait_spin_begin(&spin)) {
            unlock(held);
            while (__atomic_load_n(&w->queue.next, __ATOMIC_ACQUIRE) != NULL &&
                    wait_spin_more(&spin))
                continue;
            held = futex_wait_lock(w);
            wait_spin_end(list_null(&w->queue));
        }
        for (;;) {
            if (list_null(&w->queue)) {
                err = 0; // woken while it watched, or between sleeps
                break;
            }
            struct timespec remaining = wait_slice;
            // Whether this slice ends at the guest's deadline, or is only one
            // of these 50ms caps -- which is what every untimed FUTEX_WAIT,
            // a parked thread pool's for instance, is made of. A cap may end
            // late; a precise wake twenty times a second for every idle
            // thread would cost the device its timer coalescing for nothing.
            bool capped = true;
            if (timeout != NULL) {
                remaining = timespec_subtract(deadline, timespec_now(CLOCK_MONOTONIC));
                if (!timespec_positive(remaining)) {
                    err = futex_wait_has_pending_signal() ? _EINTR : _ETIMEDOUT;
                    // A long-timeout wait (the SA_RESTART restart re-blocks for
                    // the guest's full timeout, typically >=1s) that reaches its
                    // deadline is the lost-wake symptom -- dump the ring here,
                    // after the race is already decided (zero observer effect).
                    if (err == _ETIMEDOUT && timeout->tv_sec >= 1)
                        futex_trace_dump(uaddr);
                    break;
                }
                // A cap may run late by up to 10ms, so it has to leave more
                // than another slice before the deadline; the last 100ms are
                // waited precisely (as kernel/time.c's sleep does).
                capped = remaining.tv_sec > 0 || remaining.tv_nsec > 2 * wait_slice.tv_nsec;
                if (remaining.tv_sec > wait_slice.tv_sec ||
                        (remaining.tv_sec == wait_slice.tv_sec &&
                         remaining.tv_nsec > wait_slice.tv_nsec))
                    remaining = wait_slice;
            }
            TASK_MAY_BLOCK {
                lock(&current->waiting_cond_lock, 0);
                current->waiting_interrupt_flag = &w->interrupted;
                unlock(&current->waiting_cond_lock);
                should_mark_wait_interrupted = true;
                err = capped ? wait_for_capped(&w->cond, held, &remaining)
                    : wait_for(&w->cond, held, &remaining);
                should_mark_wait_interrupted = false;
            }
            held = futex_wait_relock(w, held);
            // A wake that came with a signal is still a wake, as on Linux: its
            // waker was told it had woken somebody, and would not wake another.
            // It was EINTR, and the wake was lost (tests/manual/futex_apart.c).
            // Nor is it a timeout, if it came between two slices and the last
            // timed out: glibc's futex_wait_simple() aborts on ETIMEDOUT.
            if (list_null(&w->queue)) {
                err = 0;
                break;
            }
            if (__atomic_load_n(&w->interrupted, __ATOMIC_ACQUIRE) || futex_wait_has_pending_signal()) {
                err = _EINTR;
                break;
            }
            // wait_for reported an interrupt but no guest signal is pending
            // and no delivery marked this wait: a host-side poke woke us.
            // Keep waiting instead of leaking a spurious EINTR to the guest.
            if (err == _EINTR)
                continue;
            // Still queued, so nobody has woken it: every wake takes the
            // waiter off its queue before it signals. A slice that timed out
            // goes round again, and so does one that came back for no reason
            // of the futex's (0): a wake of the host thread meant for
            // something else -- a sibling's munmap or mprotect pokes every
            // thread of the process -- or one that arrived before the sleep
            // began and ended it at once. That used to leave the loop, and
            // the guest was told it had been woken: a 200ms wait nobody woke
            // returned 0, at once or part way through
            // (tests/manual/futex_timeout_duration.c). The top of the loop
            // is what decides the deadline has passed.
            if (err != _ETIMEDOUT && err != 0)
                break;
        }
        futex = w->futex;
        list_remove_safe(&w->queue);
        // Off the queue: from here the frame may die at any point, so no waker
        // may touch this object again.
        w->magic = 0;

        if (err == _EINTR) {
            if (timeout != NULL && relative)
                timed_wait_interrupted(deadline);
            // The wait was interrupted by a signal that may restart the syscall
            // (SA_RESTART). Park across the restart: keep this futex PINNED (do
            // NOT drop the ref) so its wake_seq survives while we are off-queue
            // running the handler + re-executing the syscall, and snapshot
            // wake_seq now. We still hold its lock and have already dequeued,
            // so no FUTEX_WAKE can slip in between the dequeue and this
            // snapshot. On the restart, the resume block above compares the
            // snapshot: an advance means a wake fired for us during the window
            // (recovered instead of lost). If the syscall does NOT restart,
            // sys_futex_common drops the park via futex_release_restart_park().
            current->futex_restart_futex = futex;
            current->futex_restart_uaddr = uaddr;
            current->futex_restart_wake_seq = futex->wake_seq;
            current->futex_restart_timed = timeout != NULL;
            if (timeout != NULL) {
                current->futex_restart_deadline = deadline;
                current->futex_restart_timeout = *timeout;
            }
            futex_trace(FUTEX_EV_PARK, uaddr, 0);
            unlock(held); // release the lock but KEEP the pinned ref
            STRACE("%d park futex(FUTEX_WAIT) for restart", current->pid);
            return _EINTR;
        }
    }
    futex_put(futex);
    futex_trace(FUTEX_EV_EXIT, uaddr, err);
    STRACE("%d end futex(FUTEX_WAIT)", current->pid);
    return err;
}

static int futex_read_timeout(guest_addr_t timeout_addr, bool time64, struct timespec *timeout) {
    if (!time64) {
        struct timespec_ timeout_guest;
        if (user_get(timeout_addr, timeout_guest))
            return _EFAULT;
        timeout->tv_sec = timeout_guest.sec;
        timeout->tv_nsec = timeout_guest.nsec;
    } else {
        struct timespec64_ timeout_guest;
        if (user_get(timeout_addr, timeout_guest))
            return _EFAULT;
        timeout->tv_sec = timeout_guest.sec;
        timeout->tv_nsec = timespec64_nsec_from_guest(timeout_guest.nsec);
    }
    if (timeout->tv_sec < 0 || timeout->tv_nsec < 0 || timeout->tv_nsec >= 1000000000)
        return _EINVAL;
    return 0;
}

// Returns true if `wait` still looks like a live queued waiter. A false here
// means a wake was about to run pthread_cond_broadcast over stack that its
// owner has already left, which is a use-after-free of another thread's frame.
// task->waiting_interrupt_flag is only ever set to &wait.interrupted, so the
// container is recoverable and its magic says whether that object is still a
// live queued waiter. wake_waiting_task (kernel/signal.c) uses this to count
// stores it is about to make into a frame that has already returned. Reading
// through a stale pointer here is safe -- it is mapped stack either way, and a
// wrong magic is exactly the answer being asked for.
bool futex_wait_flag_is_live(const bool *flag) {
    if (flag == NULL)
        return true;
    const struct futex_wait *wait = (const struct futex_wait *)
        ((const char *) flag - offsetof(struct futex_wait, interrupted));
    return wait->magic == FUTEX_WAIT_MAGIC;
}

static bool futex_wait_is_live(struct futex_wait *wait, const char *where) {
    if (wait != NULL && wait->magic == FUTEX_WAIT_MAGIC)
        return true;
    static _Atomic int reported;
    // stderr, NOT printk: printk goes to fd 555, which an ordinary CLI run
    // never opens, so this would have been discarded in silence.
    if (atomic_fetch_add_explicit(&reported, 1, memory_order_relaxed) < 8)
        fprintf(stderr, "URGENT: futex %s found a STALE waiter at %p (magic=%#llx, thread=%p): "
                "its frame is gone and notifying it would write into that thread's stack\n",
                where, (void *) wait,
                wait != NULL ? (unsigned long long) wait->magic : 0ULL,
                wait != NULL ? (void *) wait->thread : NULL);
    return false;
}

// How many FUTEX_WAIT_REQUEUE_PI waits are queued. Each is counted under the
// lock of the futex it is on, so whoever holds that lock sees it counted.
static atomic_uint futex_requeue_pi_waiting;

// Whether any of futex's waiters is one of those, which only FUTEX_CMP_REQUEUE_PI
// may wake: every other wake is EINVAL. Call with futex's lock held.
static bool futex_waits_for_pi(struct futex *futex) {
    struct futex_wait *wait;
    if (futex_requeue_pi_waiting != 0) {
        list_for_each_entry(&futex->queue, wait, queue) {
            if (wait->magic == FUTEX_WAIT_MAGIC && wait->requeue_pi)
                return true;
        }
    }
    return false;
}

// Move up to `max` of futex's waiters, from the front of its queue, onto
// target's; returns how many. Call with both futexes' locks held.
//
// A queued waiter holds a reference on the futex it is queued on, and puts
// that futex when it leaves the wait (futex_wait_masked), so the reference
// moves with the waiter. FUTEX_CMP_REQUEUE moved the waiter and not the
// reference, so a target the call had made itself was freed with the waiter
// still on its queue, and the assert in futex_put_unlocked -- which every
// build keeps (xcode-meson.sh) -- aborted the app the first time a
// CMP_REQUEUE moved anyone: a pthread_cond_broadcast with two waiters, in a
// glibc from before 2.25. musl requeues with FUTEX_REQUEUE, which did move
// the reference, and a current glibc does not requeue a condvar at all.
//
// A futex requeued onto itself -- two words that are one futex, as the same
// file word through two mappings now is -- moves nothing, and counts the
// waiters it would have moved, as Linux does. Moving each to the back of its
// own queue went round that queue until `max`: for an INT_MAX, over 90 s
// holding the lock. tests/manual/futex_robust_requeue.c.
static unsigned futex_requeue_waiters(struct futex *futex, struct futex *target, dword_t max) {
    struct futex_wait *wait, *tmp;
    unsigned requeued = 0;
    list_for_each_entry_safe(&futex->queue, wait, tmp, queue) {
        if (requeued >= max)
            break;
        if (!futex_wait_is_live(wait, "requeue")) {
            list_remove(&wait->queue);
            continue;
        }
        if (target != futex) {
            // Off one queue and on the other as one step to a futex_waitv,
            // for which a wait on no queue has been woken.
            if (wait->sleep_lock != NULL)
                lock(wait->sleep_lock, 0);
            list_remove(&wait->queue);
            futex_wait_queue(wait, target);
            if (wait->sleep_lock != NULL)
                unlock(wait->sleep_lock);
            assert(futex->refcount > 1); // the caller's own reference stays
            futex->refcount--;
            target->refcount++;
        }
        requeued++;
    }
    return requeued;
}

static int futex_wakelike(int op, guest_addr_t uaddr, dword_t wake_max, dword_t requeue_max,
        guest_addr_t requeue_addr, dword_t wake_mask) {
    bool requeue = (op & FUTEX_CMD_MASK_) == FUTEX_REQUEUE_;
    struct futex_key key, key2;
    if (futex_key_of(uaddr, op, &key) < 0)
        return _EFAULT;
    if (requeue)
        if (futex_key_of(requeue_addr, op, &key2) < 0)
            return _EFAULT;
    if (futex_nobody_waits(&key)) {
        futex_trace(FUTEX_EV_WAKE, uaddr, 0);
        return 0;
    }
    // The requeue target is got before anything is woken, so that failing to
    // make it changes nothing.
    struct futex *futex, *futex2 = NULL;
    if (requeue) {
        if (!futex_get_pair(&key, &key2, &futex, &futex2))
            return _ENOMEM;
    } else if ((futex = futex_get(&key)) == NULL) {
        return 0; // alloc failure: no futex exists, so nothing is queued to wake
    }
    if (futex_waits_for_pi(futex)) {
        if (futex2 != NULL)
            futex_put_pair(futex, futex2);
        else
            futex_put(futex);
        return _EINVAL;
    }

    // Advance the wake counter (under the lock) BEFORE walking the queue, so
    // a waiter that dequeued for an SA_RESTART restart and is momentarily
    // off-queue can detect on resume that a wake fired for this futex during
    // its restart window (see futex_wait_masked). Only meaningful while such a
    // waiter keeps the object pinned; otherwise it is a harmless counter bump.
    futex->wake_seq++;

    struct futex_wait *wait, *tmp;
    unsigned woken = 0;
    list_for_each_entry_safe(&futex->queue, wait, tmp, queue) {
        if (woken >= wake_max)
            break;
        if ((wait->bitset & wake_mask) == 0)
            continue;
        if (!futex_wait_is_live(wait, "wake")) {
            list_remove(&wait->queue);
            continue;
        }
        futex_wait_wake(wait);
        woken++;
    }

    if (requeue)
        woken += futex_requeue_waiters(futex, futex2, requeue_max);

    futex_trace(FUTEX_EV_WAKE, uaddr, (int) woken);
    if (futex2 != NULL)
        futex_put_pair(futex, futex2);
    else
        futex_put(futex);
    return woken;
}

int futex_wake(guest_addr_t uaddr, dword_t wake_max) {
    return futex_wakelike(FUTEX_WAKE_, uaddr, wake_max, 0, 0, ~0u);
}

static int32_t futex_op_sign_extend12(uint32_t v) {
    v &= 0xfff;
    if (v & 0x800)
        v |= 0xfffff000;
    return (int32_t) v;
}

// FUTEX_WAKE_OP's read-modify-write of *uaddr2, leaving the value the word
// held in oldval.
//
// It has to be ATOMIC against the guest's own atomic instructions -- Linux
// does it with an arch cmpxchg loop (futex_atomic_op_inuser), and the whole
// point of WAKE_OP is to combine that update with a wake without a window in
// between. A plain load, compute, store lost updates to any guest thread
// touching the same word: measured 594 lost out of 40000 with one thread
// doing atomic adds and another doing WAKE_OP adds, where Linux loses none.
//
// A host compare-exchange interlocks with the guest only where the
// emulator implements guest atomics with host atomics on the same word.
// Until 553 the amd64 path did not -- it serialised locked instructions
// on the global atomic_l_lock -- so this function had to take that lock
// too, agreeing with the weaker mechanism rather than relying on the
// stronger one (1107 of 40000 updates lost without it). Every aligned
// locked instruction on both x86 guests is now a real host atomic
// (x86_atomic_rmw, emu/tlb.c), so the CAS below is sufficient on its own
// and the global lock is gone.
//
// What that rests on: a futex word is rejected unless it is 4-byte
// aligned (sys_futex_common), and an aligned access is exactly the case
// the emulator does with a host atomic. The residual is a guest doing a
// MISALIGNED locked access that happens to overlap a futex word -- that
// one still falls back to atomic_l_lock and would not interlock. No real
// program does it, and Linux on real hardware is atomic there because the
// CPU is, so it is a gap in the emulation rather than in this function.
struct futex_word_op {
    _Atomic int32_t *word;
    unsigned op;
    int32_t oparg;
    int32_t oldval;
};

static void futex_apply_word_op(void *arg) {
    struct futex_word_op *c = arg;
    _Atomic int32_t *aptr = c->word;
    int32_t oldval = atomic_load_explicit(aptr, memory_order_relaxed);
    int32_t newval;
    if (c->op == FUTEX_OP_SET_) {
        oldval = atomic_exchange_explicit(aptr, c->oparg, memory_order_acq_rel);
    } else {
        do {
            switch (c->op) {
                case FUTEX_OP_ADD_:  newval = oldval + c->oparg; break;
                case FUTEX_OP_OR_:   newval = oldval | c->oparg; break;
                case FUTEX_OP_ANDN_: newval = oldval & ~c->oparg; break;
                default: /* FUTEX_OP_XOR_, the only value left after the check above */
                                     newval = oldval ^ c->oparg; break;
            }
        } while (!atomic_compare_exchange_weak_explicit(aptr, &oldval, newval,
                                                        memory_order_acq_rel,
                                                        memory_order_relaxed));
    }
    c->oldval = oldval;
}

// FUTEX_WAKE_OP: atomically apply an op to *uaddr2 (remembering the value it
// held before), wake up to wake_max waiters on uaddr, then -- only if the old
// value at uaddr2 satisfies the encoded comparison -- also wake up to
// wake_max2 waiters on uaddr2. Returns the total woken, or a negative errno.
// Both futexes' locks are held throughout (futex_get_pair), so the
// read-modify-write below is serialized against every other futex op on either
// word, matching how futex_load provides atomicity for plain FUTEX_WAIT.
//
// Both words are keyed by the caller's op, FUTEX_PRIVATE_FLAG and all, as
// Linux keys them. They were keyed as shared whatever the op said, so a
// FUTEX_WAKE_OP_PRIVATE on a MAP_SHARED page -- a process-private condvar in
// shared memory, signalled by a glibc from before 2.25 -- missed the
// FUTEX_WAIT_PRIVATE waiter it was for.
static int futex_wake_op(guest_addr_t uaddr, dword_t op_flags, dword_t wake_max, dword_t wake_max2,
        guest_addr_t uaddr2, dword_t encoded_op) {
    unsigned raw_op = (encoded_op >> 28) & 0xf;
    unsigned cmp = (encoded_op >> 24) & 0xf;
    int32_t oparg = futex_op_sign_extend12(encoded_op >> 12);
    int32_t cmparg = futex_op_sign_extend12(encoded_op);
    bool shift = raw_op & FUTEX_OP_OPARG_SHIFT_;
    unsigned op = raw_op & ~FUTEX_OP_OPARG_SHIFT_;
    // An op or comparison this kernel does not know is ENOSYS, not EINVAL:
    // the encoding names an operation, and "I do not implement that one" is
    // what Linux says. EINVAL means the caller passed a bad VALUE, which is a
    // different thing to go looking for.
    if (op > FUTEX_OP_XOR_ || cmp > FUTEX_OP_CMP_GE_)
        return _ENOSYS;
    if (shift) {
        // FUTEX_OP_OPARG_SHIFT means "the argument is a shift count", and
        // Linux masks it to the register width rather than refusing: oparg 40
        // becomes 8. Rejecting it turned a legal encoding into an error.
        oparg = 1 << (oparg & 31);
    }

    struct futex_key key1, key2;
    if (futex_key_of(uaddr, op_flags, &key1) < 0)
        return _EFAULT;
    if (futex_key_of(uaddr2, op_flags, &key2) < 0)
        return _EFAULT;
    struct futex *futex1, *futex2;
    if (!futex_get_pair(&key1, &key2, &futex1, &futex2))
        return _ENOMEM;
    if (futex_waits_for_pi(futex1) || futex_waits_for_pi(futex2)) {
        futex_put_pair(futex1, futex2);
        return _EINVAL;
    }

    mem_read_lock_quiesce_aware(current->mem);
    bool may_fault;
    dword_t *ptr = mem_ptr_may_fault(current->mem, uaddr2, MEM_WRITE, &may_fault);
    if (ptr == NULL) {
        mem_read_unlock_quiesce_aware(current->mem);
        futex_put_pair(futex1, futex2);
        return _EFAULT;
    }
    // A word in a file mapping is operated on under a guard, as futex_load
    // loads one: past the end of its file, the operation is EFAULT.
    struct futex_word_op word_op = {(_Atomic int32_t *) ptr, op, oparg, 0};
    bool fault = false;
    if (!may_fault)
        futex_apply_word_op(&word_op);
    else
        fault = !host_call_guarded(futex_apply_word_op, &word_op, ptr, sizeof(*ptr), NULL, 0, NULL, 0);
    mem_read_unlock_quiesce_aware(current->mem);
    if (fault) {
        futex_put_pair(futex1, futex2);
        return _EFAULT;
    }
    int32_t oldval = word_op.oldval;

    unsigned woken = 0;
    struct futex_wait *wait, *tmp;
    list_for_each_entry_safe(&futex1->queue, wait, tmp, queue) {
        if (woken >= wake_max)
            break;
        if (!futex_wait_is_live(wait, "wake_op")) {
            list_remove(&wait->queue);
            continue;
        }
        futex_wait_wake(wait);
        woken++;
    }

    bool cmp_result;
    switch (cmp) {
        case FUTEX_OP_CMP_EQ_: cmp_result = oldval == cmparg; break;
        case FUTEX_OP_CMP_NE_: cmp_result = oldval != cmparg; break;
        case FUTEX_OP_CMP_LT_: cmp_result = oldval < cmparg; break;
        case FUTEX_OP_CMP_LE_: cmp_result = oldval <= cmparg; break;
        case FUTEX_OP_CMP_GT_: cmp_result = oldval > cmparg; break;
        default: /* FUTEX_OP_CMP_GE_, the only value left after the range check above */
                              cmp_result = oldval >= cmparg; break;
    }
    if (cmp_result) {
        unsigned woken2 = 0;
        list_for_each_entry_safe(&futex2->queue, wait, tmp, queue) {
            if (woken2 >= wake_max2)
                break;
            if (!futex_wait_is_live(wait, "wake_op2")) {
                list_remove(&wait->queue);
                continue;
            }
            futex_wait_wake(wait);
            woken2++;
        }
        woken += woken2;
    }

    futex_put_pair(futex1, futex2);
    return (int) woken;
}

// FUTEX_CMP_REQUEUE: check *uaddr1 against val3, wake up to val waiters, and
// move up to val2 of the rest onto uaddr2.
//
// All three parts were wrong. The comparison used `val` -- the number to wake
// -- instead of val3, so the guard fired on entirely unrelated values: a
// caller doing the ordinary thing (word == val3) got a spurious EAGAIN, and a
// caller whose word happened to equal the wake count sailed past a check that
// should have stopped it. Nothing was woken at all, only requeued, so a
// broadcast lost every wakeup it was supposed to deliver. And the return value
// counted only the requeued waiters, where Linux returns woken + requeued.
//
// This is what a pre-2.25 glibc condvar broadcast and Bionic-style runtimes
// use. Current musl is unaffected -- it uses plain FUTEX_REQUEUE, which goes
// through futex_wakelike -- which is why it took a probe to find.
static int futex_cmp_requeue(guest_addr_t uaddr1, dword_t op, dword_t val, guest_addr_t uaddr2, dword_t val2,
        dword_t val3) {
    struct futex_key key1, key2;
    if (futex_key_of(uaddr1, op, &key1) < 0)
        return _EFAULT;
    if (futex_key_of(uaddr2, op, &key2) < 0)
        return _EFAULT;
    struct futex *futex1, *futex2;
    if (!futex_get_pair(&key1, &key2, &futex1, &futex2))
        return _ENOMEM;
    int err = 0;
    dword_t tmp;

    if (futex_load(uaddr1, &tmp)) {
        err = _EFAULT;
    } else if (tmp != val3) {
        err = _EAGAIN;
    } else if (futex_waits_for_pi(futex1)) {
        err = _EINVAL;
    } else {
        struct futex_wait *wait, *tmp_wait;
        dword_t woken = 0;
        list_for_each_entry_safe(&futex1->queue, wait, tmp_wait, queue) {
            if (woken >= val)
                break;
            if (!futex_wait_is_live(wait, "cmp_requeue")) {
                list_remove(&wait->queue);
                continue;
            }
            futex_wait_wake(wait);
            woken++;
        }
        err = (int) (woken + futex_requeue_waiters(futex1, futex2, val2));
    }

    futex_put_pair(futex1, futex2);
    return err;
}

// ---------------------------------------------------------------------------
// PI futexes: FUTEX_LOCK_PI, LOCK_PI2, TRYLOCK_PI, UNLOCK_PI.
//
// The lock word is the owner's TID, with FUTEX_WAITERS when the kernel has to
// be told of the unlock and FUTEX_OWNER_DIED when a robust owner died holding
// it. Userspace takes a free lock (0 -> TID) and drops an uncontended one
// (TID -> 0) itself; everything else comes here. These were ENOSYS, and glibc
// assumes a kernel has them: its PRIO_INHERIT mutexes -- PulseAudio's, so
// wf-panel's -- were refused at init, and a lock_pi that did fail would have
// been taken as success.
//
// What is NOT here is the inheritance: iSH has no scheduler priority to
// donate (realtime classes are refused, kernel/resource.c), so this is the
// mutual exclusion and the ownership protocol, which is what programs depend
// on. FUTEX_WAIT_REQUEUE_PI and FUTEX_CMP_REQUEUE_PI are a condition
// variable's half of it: a waiter goes from the condition's word straight to the
// lock's queue, or is given the lock (glibc's condvars stopped using them in
// 2.25, musl never did; realtime libraries have their own).
// ---------------------------------------------------------------------------

struct futex_word_cas {
    _Atomic uint32_t *word;
    uint32_t seen, desired;
    bool swapped;
};

static void futex_cas_word(void *arg) {
    struct futex_word_cas *c = arg;
    c->swapped = atomic_compare_exchange_strong_explicit(c->word, &c->seen, c->desired,
            memory_order_acq_rel, memory_order_acquire);
}

// Compare-and-swap the futex word, atomically against the guest's own atomics:
// 0 if it held `expected` and now holds `desired`, _EAGAIN if it held
// something else (in *seen), _EFAULT if it cannot be written. Call with
// the futex's lock held, as futex_load is.
static int futex_cas(guest_addr_t uaddr, dword_t expected, dword_t desired, dword_t *seen) {
    mem_read_lock_quiesce_aware(current->mem);
    bool may_fault;
    dword_t *ptr = mem_ptr_may_fault(current->mem, uaddr, MEM_WRITE, &may_fault);
    if (ptr == NULL) {
        mem_read_unlock_quiesce_aware(current->mem);
        return _EFAULT;
    }
    struct futex_word_cas c = {(_Atomic uint32_t *) ptr, expected, desired, false};
    bool fault = false;
    if (!may_fault)
        futex_cas_word(&c);
    else
        fault = !host_call_guarded(futex_cas_word, &c, ptr, sizeof(*ptr), NULL, 0, NULL, 0);
    mem_read_unlock_quiesce_aware(current->mem);
    if (fault)
        return _EFAULT;
    if (seen != NULL)
        *seen = c.seen;
    return c.swapped ? 0 : _EAGAIN;
}

// How many FUTEX_LOCK_PI waits are queued: an exit with none (nearly every
// exit) skips futex_exit_pi's walk.
static atomic_uint futex_pi_waiting;

// Whether the TID that owns a lock word is a thread still running. Takes
// pids_lock, so never under a futex's lock.
static bool futex_pi_owner_alive(dword_t tid) {
    struct task *task = pid_get_task_ref(tid);
    if (task == NULL)
        return false;
    bool alive = !task->exiting && !task->zombie;
    task_ref_cnt_mod(task, -1);
    return alive;
}

// The first PI waiter still in its wait, other than `self`; stale entries are
// dropped on the way. Call with futex's lock held.
static struct futex_wait *futex_pi_first_waiter(struct futex *futex, struct futex_wait *self) {
    struct futex_wait *wait, *tmp;
    list_for_each_entry_safe(&futex->pi_queue, wait, tmp, queue) {
        if (!futex_wait_is_live(wait, "pi")) {
            list_remove(&wait->queue);
            continue;
        }
        if (wait != self)
            return wait;
    }
    return NULL;
}

// The loop of every way to take a PI lock: `w` is on its futex, whose reference it
// owns, and on its pi_queue already if `queued`. Call with that futex's lock held; it
// and the reference are gone on return. (Nothing requeues a wait on a pi_queue, so it
// is one lock throughout.)
static int futex_pi_take(guest_addr_t uaddr, struct futex_wait *w, bool queued, const struct timespec *deadline,
        bool trylock) {
    struct futex *futex = w->futex;
    dword_t tid = w->tid;
    int err;
    for (;;) {
        if (w->pi_owned) {
            err = 0;
            break;
        }
        dword_t val;
        if (futex_load(uaddr, &val)) {
            err = _EFAULT;
            break;
        }
        dword_t owner = val & FUTEX_TID_MASK_;
        if (owner == 0) {
            // Free -- or released by a robust owner's death, FUTEX_OWNER_DIED
            // kept so the caller learns of it. A waiter that was queued keeps
            // FUTEX_WAITERS, as Linux's hand-over does.
            dword_t want = tid | (val & FUTEX_OWNER_DIED_);
            if (queued || futex_pi_first_waiter(futex, w) != NULL)
                want |= FUTEX_WAITERS_;
            err = futex_cas(uaddr, val, want, NULL);
            if (err == _EAGAIN)
                continue;
            break;
        }
        if (owner == tid) {
            err = _EDEADLK;
            break;
        }
        if (!(val & FUTEX_WAITERS_)) {
            err = futex_cas(uaddr, val, val | FUTEX_WAITERS_, NULL);
            if (err == _EAGAIN)
                continue;
            if (err < 0)
                break;
            val |= FUTEX_WAITERS_;
        }
        if (trylock) {
            err = _EAGAIN;
            break;
        }

        unlock(futex->lock);
        bool alive = futex_pi_owner_alive(owner);
        lock(futex->lock, 0);
        if (w->pi_owned)
            continue;
        if (!alive) {
            dword_t now;
            if (futex_load(uaddr, &now)) {
                err = _EFAULT;
                break;
            }
            if (now != val)
                continue;   // it changed hands while we looked
            if (!queued && futex->pi_owner != owner) {
                err = _ESRCH;
                break;
            }
            // Linux marks the inheritor FUTEX_OWNER_DIED whether or not the
            // lock was robust (__fixup_pi_state_owner), and keeps
            // FUTEX_WAITERS (camd, 6.12).
            err = futex_cas(uaddr, val, tid | FUTEX_OWNER_DIED_ | FUTEX_WAITERS_, NULL);
            if (err == _EAGAIN)
                continue;
            break;
        }

        futex->pi_owner = owner;
        if (!queued) {
            list_add_tail(&futex->pi_queue, &w->queue);
            queued = true;
            futex_pi_waiting++;
        }
        // Sliced as futex_wait_masked's wait is: a cap re-checks the owner,
        // which also covers an exit this missed.
        struct timespec remaining = {.tv_sec = 0, .tv_nsec = 50000000};
        bool capped = true;
        if (deadline != NULL) {
            struct timespec left = timespec_subtract(*deadline, timespec_now(CLOCK_MONOTONIC));
            if (!timespec_positive(left)) {
                err = _ETIMEDOUT;
                break;
            }
            if (left.tv_sec == 0 && left.tv_nsec <= remaining.tv_nsec * 2) {
                remaining = left;
                capped = false;
            }
        }
        int werr;
        TASK_MAY_BLOCK {
            lock(&current->waiting_cond_lock, 0);
            current->waiting_interrupt_flag = &w->interrupted;
            unlock(&current->waiting_cond_lock);
            should_mark_wait_interrupted = true;
            werr = capped ? wait_for_capped(&w->cond, futex->lock, &remaining)
                : wait_for(&w->cond, futex->lock, &remaining);
            should_mark_wait_interrupted = false;
        }
        if (w->pi_owned)
            continue;
        if (__atomic_load_n(&w->interrupted, __ATOMIC_ACQUIRE) || futex_wait_has_pending_signal()) {
            err = _ERESTART_NOINTR;
            break;
        }
        (void) werr;
    }
    if (queued) {
        if (!w->pi_owned)
            list_remove_safe(&w->queue);
        futex_pi_waiting--;
    }
    w->magic = 0;
    futex_put(futex);
    return err;
}

// FUTEX_LOCK_PI and LOCK_PI2 (`timeout` relative, from the absolute one the
// caller passed; NULL waits for good), and TRYLOCK_PI. As Linux: a free word
// is taken, keeping FUTEX_OWNER_DIED so a robust caller learns of the dead
// owner; the caller's own TID is EDEADLK; otherwise FUTEX_WAITERS is set and
// the caller waits until an unlock hands it the lock (0), or, for TRYLOCK_PI,
// EAGAIN at once. An owner TID that is no thread is ESRCH -- unless that owner
// died while this lock had waiters, which take it over, as Linux's exit path
// does for a PI owner. A signal restarts the lock rather than failing it.
static int futex_lock_pi(guest_addr_t uaddr, dword_t op, const struct timespec *timeout, bool trylock) {
    struct futex_key key;
    if (futex_key_of(uaddr, op, &key) < 0)
        return _EFAULT;
    // (As the task was told it, and so as its libc writes it into the lock
    // word: 1 for the init of a pid namespace. kernel/pid_ns.h.)
    dword_t tid = (dword_t) task_pid_shown(current, current->pid);
    struct timespec deadline = {};
    if (timeout != NULL)
        deadline = timespec_add(timespec_now(CLOCK_MONOTONIC), *timeout);
    struct futex *futex = futex_get(&key);
    if (futex == NULL)
        return _ENOMEM;

    struct futex_wait w = {.magic = FUTEX_WAIT_MAGIC, .cond = COND_INITIALIZER};
    w.futex = futex;
    w.thread = pthread_self();
    w.bitset = ~0u;
    w.tid = tid;
    return futex_pi_take(uaddr, &w, false, timeout != NULL ? &deadline : NULL, trylock);
}
// FUTEX_WAIT_REQUEUE_PI: wait on `uaddr` until FUTEX_CMP_REQUEUE_PI, and come back
// with the PI lock at `uaddr2`. The deadline is for both.
static int futex_wait_requeue_pi(guest_addr_t uaddr, dword_t op, dword_t val, const struct timespec *timeout,
        guest_addr_t uaddr2) {
    struct futex_wait w = {.magic = FUTEX_WAIT_MAGIC, .cond = COND_INITIALIZER, .requeue_pi = true};
    struct futex_key key;
    if (futex_key_of(uaddr, op, &key) < 0 || futex_key_of(uaddr2, op, &w.key) < 0)
        return _EFAULT;
    if (futex_key_equal(&key, &w.key))
        return _EINVAL;
    struct timespec deadline = {};
    if (timeout != NULL)
        deadline = timespec_add(timespec_now(CLOCK_MONOTONIC), *timeout);
    struct futex *futex = futex_get(&key);
    if (futex == NULL)
        return _ENOMEM;
    w.wake = &w.cond;
    w.thread = pthread_self();
    w.bitset = ~0u;
    w.tid = (dword_t) task_pid_shown(current, current->pid);

    dword_t now;
    int err = 0;
    if (futex_load(uaddr, &now))
        err = _EFAULT;
    else if (now != val)
        err = _EAGAIN;
    if (err < 0) {
        w.magic = 0;
        futex_put(futex);
        return err;
    }
    lock_t *held = futex->lock;
    futex_wait_queue(&w, futex);
    futex_requeue_pi_waiting++;
    while (!w.requeued) {
        // Sliced as futex_pi_take's wait is.
        struct timespec remaining = {.tv_sec = 0, .tv_nsec = 50000000};
        if (timeout != NULL) {
            struct timespec left = timespec_subtract(deadline, timespec_now(CLOCK_MONOTONIC));
            if (!timespec_positive(left)) {
                err = _ETIMEDOUT;
                break;
            }
            if (left.tv_sec == 0 && left.tv_nsec < remaining.tv_nsec)
                remaining = left;
        }
        TASK_MAY_BLOCK {
            lock(&current->waiting_cond_lock, 0);
            current->waiting_interrupt_flag = &w.interrupted;
            unlock(&current->waiting_cond_lock);
            should_mark_wait_interrupted = true;
            (void) wait_for_capped(&w.cond, held, &remaining);
            should_mark_wait_interrupted = false;
        }
        if (!w.requeued &&
                (__atomic_load_n(&w.interrupted, __ATOMIC_ACQUIRE) || futex_wait_has_pending_signal())) {
            err = _ERESTART_NOINTR;
            break;
        }
    }
    futex_requeue_pi_waiting--;
    // Not requeued, it is still on the first futex, and `held` that one's lock.
    if (err < 0) {
        list_remove_safe(&w.queue);
        w.magic = 0;
        futex_put(futex);
        return err;
    }
    // On the lock's futex now, with its reference.
    futex_wait_relock(&w, held);
    w.interrupted = false;
    err = futex_pi_take(uaddr2, &w, !w.pi_owned, timeout != NULL ? &deadline : NULL, false);
    // Not to be started again: the condition's word has changed by now. Linux
    // says so in the way that call would.
    return err == _ERESTART_NOINTR ? _EAGAIN : err;
}

// FUTEX_CMP_REQUEUE_PI: if *uaddr1 is still `val3`, the first waiter there gets the
// PI lock at uaddr2 if it is free, and up to `max` more, or all if it is not, wait
// for it. Returns how many of either.
static int futex_cmp_requeue_pi(guest_addr_t uaddr1, dword_t op, guest_addr_t uaddr2, dword_t max, dword_t val3) {
    struct futex_key key1, key2;
    if (futex_key_of(uaddr1, op, &key1) < 0 || futex_key_of(uaddr2, op, &key2) < 0)
        return _EFAULT;
    if ((int) max < 0 || futex_key_equal(&key1, &key2))
        return _EINVAL;
    struct futex *futex1, *futex2;
    if (!futex_get_pair(&key1, &key2, &futex1, &futex2))
        return _ENOMEM;
    int err = 0;
    dword_t word, count = 0, alive = 0;
    if (futex_load(uaddr1, &word))
        err = _EFAULT;
    else if (word != val3)
        err = _EAGAIN;
    while (err == 0 && count <= max && !list_empty(&futex1->queue)) {
        struct futex_wait *wait = list_first_entry(&futex1->queue, struct futex_wait, queue);
        if (!futex_wait_is_live(wait, "requeue_pi")) {
            list_remove(&wait->queue);
            continue;
        }
        if (!wait->requeue_pi || !futex_key_equal(&wait->key, &key2)) {
            err = _EINVAL;
            break;
        }
        if (futex_load(uaddr2, &word)) {
            err = _EFAULT;
            break;
        }
        dword_t owner = word & FUTEX_TID_MASK_;
        if (owner == wait->tid) {
            err = _EDEADLK;
            break;
        }
        if (owner != 0 && owner != alive && futex2->pi_owner != owner) {
            // Not under a futex's lock (futex_pi_owner_alive); look at it all again after.
            futex_unlock_pair(futex1->lock, futex2->lock);
            bool there = futex_pi_owner_alive(owner);
            futex_lock_pair(futex1->lock, futex2->lock);
            if (!there)
                err = _ESRCH;
            alive = owner;
            continue;
        }
        dword_t want = word | FUTEX_WAITERS_;
        if (owner == 0) {
            want = wait->tid | (word & FUTEX_OWNER_DIED_);
            if (max > 0 || futex_pi_first_waiter(futex2, NULL) != NULL)
                want |= FUTEX_WAITERS_;
        }
        int cas = word == want ? 0 : futex_cas(uaddr2, word, want, NULL);
        if (cas == _EAGAIN)
            continue;
        if (cas < 0) {
            err = cas;
            break;
        }
        // The waiter's reference goes with it (futex_requeue_waiters).
        list_remove(&wait->queue);
        assert(futex1->refcount > 1);
        futex1->refcount--;
        futex2->refcount++;
        wait->futex = futex2;
        atomic_store_explicit(&wait->lock, futex2->lock, memory_order_relaxed);
        if (owner == 0) {
            wait->pi_owned = true;
            futex2->pi_owner = wait->tid;
        } else {
            futex2->pi_owner = owner;
            list_add_tail(&futex2->pi_queue, &wait->queue);
            futex_pi_waiting++;
        }
        wait->requeued = true;
        notify(wait->wake);
        count++;
    }
    futex_put_pair(futex1, futex2);
    return err < 0 ? err : (int) count;
}

// FUTEX_UNLOCK_PI: only the owner may (EPERM otherwise, which is also how
// glibc's probe for PI support is answered); the lock goes straight to the
// first waiter, with FUTEX_WAITERS set as Linux sets it, or the word goes
// back to 0.
static int futex_unlock_pi(guest_addr_t uaddr, dword_t op) {
    struct futex_key key;
    if (futex_key_of(uaddr, op, &key) < 0)
        return _EFAULT;
    // (As the task was told it, and so as its libc writes it into the lock
    // word: 1 for the init of a pid namespace. kernel/pid_ns.h.)
    dword_t tid = (dword_t) task_pid_shown(current, current->pid);
    struct futex *futex = futex_get(&key);
    if (futex == NULL)
        return _ENOMEM;
    int err;
    for (;;) {
        dword_t val;
        if (futex_load(uaddr, &val)) {
            err = _EFAULT;
            break;
        }
        if ((val & FUTEX_TID_MASK_) != tid) {
            err = _EPERM;
            break;
        }
        struct futex_wait *next = futex_pi_first_waiter(futex, NULL);
        err = futex_cas(uaddr, val, next != NULL ? (next->tid | FUTEX_WAITERS_) : 0, NULL);
        if (err == _EAGAIN)
            continue;
        if (err == 0 && next != NULL) {
            list_remove(&next->queue);
            next->pi_owned = true;
            futex->pi_owner = next->tid;
            notify(&next->cond);
        }
        break;
    }
    futex_put(futex);
    return err;
}

// A thread is exiting: wake one waiter on each PI lock it owned, which finds
// the owner gone and takes the lock (after the robust list has marked it
// FUTEX_OWNER_DIED, if it was robust). Linux does this in
// exit_pi_state_list. Without it the waiters would still find out, from
// their 50ms re-checks, but not at once.
void futex_exit_pi(struct task *task) {
    for (int i = 0; futex_pi_waiting != 0 && i < FUTEX_HASH_SIZE; i++) {
        if (atomic_load_explicit(&futex_hash_count[i], memory_order_relaxed) == 0)
            continue;
        lock_t *held = &futex_locks[i % FUTEX_LOCKS].lock;
        lock(held, 0);
        struct futex *futex;
        list_for_each_entry(&futex_hash[i], futex, chain) {
            if (futex->pi_owner != (dword_t) task_pid_shown(task, task->pid))
                continue;
            struct futex_wait *next = futex_pi_first_waiter(futex, NULL);
            if (next != NULL)
                notify(&next->cond);
        }
        unlock(held);
    }
}

dword_t sys_futex_common(guest_addr_t uaddr, dword_t op, dword_t val, guest_addr_t timeout_or_val2,
        guest_addr_t uaddr2, dword_t val3, bool timeout_time64) {
    if (!(op & FUTEX_PRIVATE_FLAG_)) {
        STRACE("!FUTEX_PRIVATE ");
    }
    // A futex word is a 32-bit value and every operation on it has to be
    // atomic, so it must be 4-byte aligned; get_futex_key rejects anything
    // else outright. Accepting an unaligned address meant the atomicity the
    // whole interface rests on quietly did not hold, and a caller that had
    // miscomputed its address got a lock that sometimes worked.
    if (uaddr % 4 != 0)
        return _EINVAL;
    switch (op & FUTEX_CMD_MASK_) {
        case FUTEX_REQUEUE_:
        case FUTEX_CMP_REQUEUE_:
        case FUTEX_WAKE_OP_:
        case FUTEX_WAIT_REQUEUE_PI_:
        case FUTEX_CMP_REQUEUE_PI_:
            if (uaddr2 % 4 != 0)
                return _EINVAL;
            break;
    }
    // Counts are ints, and how many to move or wake is not less than none.
    switch (op & FUTEX_CMD_MASK_) {
        case FUTEX_REQUEUE_:
        case FUTEX_CMP_REQUEUE_:
        case FUTEX_CMP_REQUEUE_PI_:
            if ((int_t) val < 0 || (int_t) (dword_t) timeout_or_val2 < 0)
                return _EINVAL;
            break;
    }
    // FUTEX_CLOCK_REALTIME means something only to the waits that take an
    // absolute deadline on a clock of their choosing; Linux refuses it on the
    // PI locks with ENOSYS. FUTEX_LOCK_PI's deadline is CLOCK_REALTIME
    // regardless, LOCK_PI2's CLOCK_MONOTONIC unless the flag says otherwise.
    switch (op & FUTEX_CMD_MASK_) {
        case FUTEX_LOCK_PI_:
        case FUTEX_UNLOCK_PI_:
        case FUTEX_TRYLOCK_PI_:
        case FUTEX_CMP_REQUEUE_PI_:
            if (op & FUTEX_CLOCK_REALTIME_)
                return _ENOSYS;
            break;
    }
    struct timespec timeout = {0};
    if (((op & FUTEX_CMD_MASK_) == FUTEX_LOCK_PI_ || (op & FUTEX_CMD_MASK_) == FUTEX_LOCK_PI2_) &&
            timeout_or_val2) {
        int err = futex_read_timeout(timeout_or_val2, timeout_time64, &timeout);
        if (err < 0)
            return err;
        bool realtime = (op & FUTEX_CMD_MASK_) == FUTEX_LOCK_PI_ || (op & FUTEX_CLOCK_REALTIME_);
        timeout = timespec_subtract(timeout, realtime
                ? guest_clock_now(CLOCK_REALTIME_, CLOCK_REALTIME)
                : guest_clock_now(CLOCK_MONOTONIC_, CLOCK_MONOTONIC));
        if (!timespec_positive(timeout))
            timeout = (struct timespec) {0};
    }
    bool absolute = (op & FUTEX_CMD_MASK_) == FUTEX_WAIT_BITSET_ || (op & FUTEX_CMD_MASK_) == FUTEX_WAIT_REQUEUE_PI_;
    if (((op & FUTEX_CMD_MASK_) == FUTEX_WAIT_ || absolute) && timeout_or_val2) {
        int err = futex_read_timeout(timeout_or_val2, timeout_time64, &timeout);
        if (err < 0)
            return err;
        if (absolute) {
            bool realtime = (op & FUTEX_CLOCK_REALTIME_) != 0;
            // The guest's own now, not the host's: this deadline came from the
            // guest's clock_gettime. glibc's pthread_cond_timedwait on
            // CLOCK_MONOTONIC arrives here, so reading the host's monotonic --
            // the host's uptime, weeks on a Mac -- made every such wait see a
            // long-expired deadline and time out immediately.
            timeout = timespec_subtract(timeout, realtime
                    ? guest_clock_now(CLOCK_REALTIME_, CLOCK_REALTIME)
                    : guest_clock_now(CLOCK_MONOTONIC_, CLOCK_MONOTONIC));
            // An already-expired deadline does NOT short-circuit to
            // ETIMEDOUT. Linux runs futex_wait_setup first, so a value that
            // does not match is EAGAIN and an unreadable address is EFAULT --
            // and only a caller whose word DID match gets ETIMEDOUT. Returning
            // ETIMEDOUT for all three told a caller its lock was contended
            // when the truth was that it had passed the wrong value or a bad
            // pointer, which is the difference between retrying forever and
            // reporting a bug.
            if (!timespec_positive(timeout))
                timeout = (struct timespec) {0};
        }
    }
    
    switch (op & FUTEX_CMD_MASK_) {
        case FUTEX_WAIT_:
            STRACE("futex(FUTEX_WAIT, %#x, %d, 0x%x {%ds %dns}) = ...\n", uaddr, val, timeout_or_val2, timeout.tv_sec, timeout.tv_nsec);
            dword_t return_val;
            return_val = futex_wait_masked(uaddr, op, val, timeout_or_val2 ? &timeout : NULL, true, ~0u);
            if ((int) return_val == _EINTR) {
                if (signal_should_restart_syscall())
                    return _ERESTART; // keep the parked wait; the restart resumes it
                futex_release_restart_park(); // EINTR to the guest, no restart: drop the park
            }
            return return_val;
        case FUTEX_WAKE_:
            STRACE("futex(FUTEX_WAKE, %#x, %d)", uaddr, val);
            return futex_wakelike(op, uaddr, val, 0, 0, ~0u);
        case FUTEX_REQUEUE_:
            STRACE("futex(FUTEX_REQUEUE, %#x, %d, %#x)", uaddr, val, uaddr2);
            return futex_wakelike(op, uaddr, val, timeout_or_val2, uaddr2, ~0u);
        case FUTEX_FD_: // Deprecated, little need to support
            STRACE("Unimplemented futex(FUTEX_FD, %#x, %d, %#x)", uaddr, val, uaddr2);
            FIXME("Unsupported futex(%#x, %d, %d, timeout=%#x, %#x, %d) (FUTEX_FD) from %s[%d]", uaddr, op, val, timeout_or_val2, uaddr2, val3, current->comm, current->pid);
            return _ENOSYS;
        case FUTEX_CMP_REQUEUE_:
            STRACE("Unimplemented futex(FUTEX_CMP_REQUEUE, %#x, %d, %#x)", uaddr, val, uaddr2);
            return futex_cmp_requeue(uaddr, op, val, uaddr2, timeout_or_val2, val3);
        case FUTEX_WAKE_OP_:
            STRACE("futex(FUTEX_WAKE_OP, %#x, %d, %d, %#x, %#x)", uaddr, val, timeout_or_val2, uaddr2, val3);
            return futex_wake_op(uaddr, op, val, timeout_or_val2, uaddr2, val3);
        case FUTEX_LOCK_PI_:
        case FUTEX_LOCK_PI2_:
            STRACE("futex(FUTEX_LOCK_PI%s, %#x, timeout=%#x)",
                    (op & FUTEX_CMD_MASK_) == FUTEX_LOCK_PI2_ ? "2" : "", uaddr, timeout_or_val2);
            return futex_lock_pi(uaddr, op, timeout_or_val2 ? &timeout : NULL, false);
        case FUTEX_UNLOCK_PI_:
            STRACE("futex(FUTEX_UNLOCK_PI, %#x)", uaddr);
            return futex_unlock_pi(uaddr, op);
        case FUTEX_TRYLOCK_PI_:
            STRACE("futex(FUTEX_TRYLOCK_PI, %#x)", uaddr);
            return futex_lock_pi(uaddr, op, NULL, true);
        case FUTEX_WAIT_BITSET_:
            STRACE("futex(FUTEX_WAIT_BITSET, %#x, %d, timeout=%#x, bitset=%#x)", uaddr, val, timeout_or_val2, val3);
            if (val3 == 0)
                return _EINVAL;
            {
                dword_t return_val = futex_wait_masked(uaddr, op, val, timeout_or_val2 ? &timeout : NULL, false, val3);
                if ((int) return_val == _EINTR) {
                    if (signal_should_restart_syscall())
                        return _ERESTART; // keep the parked wait; the restart resumes it
                    futex_release_restart_park(); // EINTR to the guest, no restart: drop the park
                }
                return return_val;
            }
        case FUTEX_WAKE_BITSET_:
            STRACE("futex(FUTEX_WAKE_BITSET, %#x, %d, bitset=%#x)", uaddr, val, val3);
            if (val3 == 0)
                return _EINVAL;
            return futex_wakelike(op, uaddr, val, 0, 0, val3);
        case FUTEX_WAIT_REQUEUE_PI_:
            STRACE("futex(FUTEX_WAIT_REQUEUE_PI, %#x, %d, timeout=%#x, %#x)", uaddr, val, timeout_or_val2, uaddr2);
            return futex_wait_requeue_pi(uaddr, op, val, timeout_or_val2 ? &timeout : NULL, uaddr2);
        case FUTEX_CMP_REQUEUE_PI_:
            STRACE("futex(FUTEX_CMP_REQUEUE_PI, %#x, %d, %d, %#x, %d)", uaddr, val, timeout_or_val2, uaddr2, val3);
            if (val != 1)   // the lock has one owner
                return _EINVAL;
            return futex_cmp_requeue_pi(uaddr, op, uaddr2, timeout_or_val2, val3);
    }
    STRACE("futex(%#x, %d, %d, timeout=%#x, %#x, %d) from %s[%d]", uaddr, op, val, timeout_or_val2, uaddr2, val3, current->comm, current->pid);
    FIXME("Unsupported futex(%#x, %d, %d, timeout=%#x, %#x, %d) from %s[%d]", uaddr, op, val, timeout_or_val2, uaddr2, val3, current->comm, current->pid);
    return _ENOSYS;
}

dword_t sys_futex(addr_t uaddr, dword_t op, dword_t val, addr_t timeout_or_val2, addr_t uaddr2, dword_t val3) {
    return sys_futex_common(uaddr, op, val, timeout_or_val2, uaddr2, val3, false);
}

dword_t sys_futex_time64(addr_t uaddr, dword_t op, dword_t val, addr_t timeout_or_val2, addr_t uaddr2, dword_t val3) {
    return sys_futex_common(uaddr, op, val, timeout_or_val2, uaddr2, val3, true);
}

#include "kernel/futex/futex2.inc"

// Linux's ROBUST_LIST_LIMIT: a corrupt or hostile list must not walk forever.
#define ROBUST_LIST_LIMIT 2048

// entry + futex_offset, wrapped at the guest's pointer width. The offset is
// negative, so on a 32-bit guest the sum must wrap around 2^32 exactly as it
// does in the guest's own arithmetic rather than borrowing into the upper half
// of the 64-bit guest_addr_t.
static guest_addr_t robust_futex_addr(uint64_t entry, int64_t offset, bool is64) {
    uint64_t sum = entry + (uint64_t) offset;
    if (!is64)
        sum &= 0xffffffffu;
    return (guest_addr_t) sum;
}

// One word of the robust list, whose width follows the ABI.
static bool robust_read(guest_addr_t addr, bool is64, uint64_t *out) {
    if (is64) {
        qword_t v;
        if (user_get(addr, v))
            return false;
        *out = v;
    } else {
        dword_t v;
        if (user_get(addr, v))
            return false;
        *out = v;
    }
    return true;
}

// A lock word this dying thread still owns: mark it, and wake somebody.
//
// Linux clears the TID, sets FUTEX_OWNER_DIED, keeps FUTEX_WAITERS, and wakes
// one waiter if there was one -- which is what turns a waiter's blocking lock
// into an immediate EOWNERDEAD instead of a hang forever. Nothing here walked
// the list at all, so a thread dying while holding a robust mutex left every
// waiter blocked for good; the whole point of a robust mutex is that it does
// not.
static void robust_handle_death(guest_addr_t futex_addr, pid_t_ tid, bool pi) {
    dword_t uval;
    if (user_get(futex_addr, uval))
        return;
    if ((uval & FUTEX_TID_MASK_) != (dword_t) tid)
        return;
    dword_t nval = (uval & FUTEX_WAITERS_) | FUTEX_OWNER_DIED_;
    if (user_put(futex_addr, nval))
        return;
    // A PI lock's waiters are not FUTEX_WAIT waiters; futex_exit_pi, after
    // this, hands it on.
    if (!pi && (nval & FUTEX_WAITERS_))
        futex_wake(futex_addr, 1);
}

// Walk the list this thread registered with set_robust_list and release every
// lock it still holds. Runs on the dying thread itself, before its address
// space goes away -- the same place Linux runs exit_robust_list.
void futex_exit_robust_list(struct task *task) {
    guest_addr_t head = task->robust_list;
    if (head == 0)
        return;
    bool is64 = guest_abi_is_64bit(task->abi);
    size_t word = is64 ? 8 : 4;

    // struct robust_list_head is { list.next, futex_offset, list_op_pending }.
    uint64_t entry, offset_raw, pending;
    if (!robust_read(head, is64, &entry))
        return;
    if (!robust_read(head + word, is64, &offset_raw))
        return;
    if (!robust_read(head + 2 * word, is64, &pending))
        return;

    // futex_offset is a SIGNED long in the guest, and in practice it is always
    // negative: it is the distance from the list link back to the lock word,
    // and the lock word comes first in every real mutex layout (musl and glibc
    // both register -12 on a 32-bit ABI). robust_read zero-extends, so on a
    // 32-bit guest -4 arrived as 0x00000000fffffffc; added to an entry address
    // it produced something past 4 GiB, user_get failed, and NOT ONE robust
    // futex was ever marked. The owner-died bit is how the next waiter learns
    // the holder died mid-critical-section, so this was silent: no error, just
    // a lock nobody recovers.
    int64_t futex_offset = is64 ? (int64_t) offset_raw
                                : (int64_t) (int32_t) (uint32_t) offset_raw;

    // Bit 0 of every link marks a PI mutex (glibc's ENQUEUE_MUTEX_PI); the
    // entry is the link with it cleared, as Linux's fetch_robust_entry reads
    // it. Taken as part of the address, a PI mutex's word was looked for one
    // byte past where it is.
    bool pi = entry & 1, pending_pi = pending & 1;
    entry &= ~(uint64_t) 1;
    pending &= ~(uint64_t) 1;

    // The list is circular through the head, so that is the terminator.
    for (unsigned limit = ROBUST_LIST_LIMIT; entry != head && limit > 0; limit--) {
        uint64_t next;
        bool have_next = robust_read((guest_addr_t) entry, is64, &next);
        // The pending entry is handled after the loop: it is mid-operation,
        // and Linux deliberately leaves it until last.
        if (entry != pending)
            robust_handle_death(robust_futex_addr(entry, futex_offset, is64), task_pid_shown(task, task->pid), pi);
        if (!have_next)
            return;
        pi = next & 1;
        entry = next & ~(uint64_t) 1;
    }
    if (pending != 0)
        robust_handle_death(robust_futex_addr(pending, futex_offset, is64), task_pid_shown(task, task->pid), pending_pi);
}

static dword_t robust_list_head_size(enum guest_abi abi) {
    return abi == GUEST_ABI_AMD64 ? 24 : 12;
}

static int_t sys_set_robust_list_common(guest_addr_t robust_list, dword_t len, enum guest_abi abi) {
    STRACE("set_robust_list(%#llx, %u)", (unsigned long long) robust_list, len);
    if (len != robust_list_head_size(abi))
        return _EINVAL;
    current->robust_list = robust_list;
    return 0;
}

static int_t sys_get_robust_list_common(pid_t_ pid, guest_addr_t robust_list_ptr, guest_addr_t len_ptr,
        enum guest_abi abi) {
    STRACE("get_robust_list(%d, %#llx, %#llx)", pid,
            (unsigned long long) robust_list_ptr, (unsigned long long) len_ptr);

    // pid 0 means the calling thread, as everywhere else in the API: musl
    // gates all robust-mutex support on that succeeding once. Any other is told
    // to whoever may trace it, in the layout of the program asking.
    guest_addr_t robust_list = current->robust_list;
    if (pid != 0) {
        struct task *task = pid_get_task_ref(pid);
        if (task == NULL)
            return _ESRCH;
        bool may = task_ptrace_may_access(task, PTRACE_MODE_READ_ | PTRACE_MODE_REALCREDS_);
        robust_list = task->robust_list;
        task_ref_cnt_mod(task, -1);
        if (!may)
            return _EPERM;
    }

    if (user_put(robust_list_ptr, robust_list))
        return _EFAULT;
    if (abi == GUEST_ABI_AMD64) {
        qword_t len = robust_list_head_size(abi);
        if (user_put(len_ptr, len))
            return _EFAULT;
    } else {
        dword_t len = robust_list_head_size(abi);
        if (user_put(len_ptr, len))
            return _EFAULT;
    }
    return 0;
}

dword_t sys_futex_guest(guest_addr_t uaddr, dword_t op, dword_t val, guest_addr_t timeout_or_val2,
        guest_addr_t uaddr2, dword_t val3) {
    return sys_futex_common(uaddr, op, val, timeout_or_val2, uaddr2, val3, false);
}

// futex(2) for a 64-bit guest. Its struct timespec is two 64-bit fields, the
// same shape futex_time64 carries on a 32-bit guest -- so the plain call has to
// be read that way too, and it was not: every 64-bit ABI went through
// sys_futex_guest, which parses the 32-bit struct. That took tv_sec from the
// low half of the real tv_sec and tv_nsec from its HIGH half, which is zero for
// any timestamp that fits in 32 bits. So the nanoseconds were dropped whole:
//
//   FUTEX_WAIT, relative {0s, 500000000ns}  ->  read as {0s, 0ns}, no wait
//   FUTEX_WAIT, relative {2s, 0ns}          ->  read as {2s, 0ns}, correct by luck
//   FUTEX_WAIT_BITSET, absolute deadline    ->  truncated to a whole second,
//                                               i.e. in the past ~always
//
// Nothing waits after that, and every caller that treats a timed wait as a
// sleep spins instead. glibc builds pthread_cond_timedwait, sem_timedwait and
// pthread_mutex_timedlock on FUTEX_WAIT_BITSET, so all three returned ETIMEDOUT
// immediately and their callers busy-looped: MariaDB's statement_timer thread
// held ~80% of a core on an idle server, at ~3400 futex calls a second.
dword_t sys_futex_amd64_guest(guest_addr_t uaddr, dword_t op, dword_t val, guest_addr_t timeout_or_val2,
        guest_addr_t uaddr2, dword_t val3) {
    return sys_futex_common(uaddr, op, val, timeout_or_val2, uaddr2, val3, true);
}

int_t sys_set_robust_list(addr_t robust_list, dword_t len) {
    return sys_set_robust_list_common(robust_list, len, GUEST_ABI_I386);
}

int_t sys_set_robust_list_amd64(addr_t robust_list, dword_t len) {
    return sys_set_robust_list_common(robust_list, len, GUEST_ABI_AMD64);
}

int_t sys_set_robust_list_amd64_guest(guest_addr_t robust_list, dword_t len) {
    return sys_set_robust_list_common(robust_list, len, GUEST_ABI_AMD64);
}

int_t sys_get_robust_list(pid_t_ pid, addr_t robust_list_ptr, addr_t len_ptr) {
    return sys_get_robust_list_common(pid, robust_list_ptr, len_ptr, GUEST_ABI_I386);
}

int_t sys_get_robust_list_amd64(addr_t pid, addr_t robust_list_ptr, addr_t len_ptr) {
    return sys_get_robust_list_common((pid_t_) pid, robust_list_ptr, len_ptr, GUEST_ABI_AMD64);
}

int_t sys_get_robust_list_amd64_guest(pid_t_ pid, guest_addr_t robust_list_ptr, guest_addr_t len_ptr) {
    return sys_get_robust_list_common(pid, robust_list_ptr, len_ptr, GUEST_ABI_AMD64);
}
