//
//  rw_locks.h
//  AOK-Workstation
//
//  Created by Michael Miller on 11/29/23.
//
#ifndef RW_LOCK_H
#define RW_LOCK_H

#include "util/lockstats.h"

#include <strings.h>
#include "misc.h"
#include "debug.h"
#include "kernel/errno.h"
#include "kernel/log.h"
#include "pthread.h"
#include <pthread.h>
#include <stdatomic.h>

extern void modify_locks_held_count(struct task *task, int value);
extern void task_ref_cnt_mod(struct task *task, int value);

#define loop_lock_read(lock) loop_lock_generic(lock, 0)
#define loop_lock_write(lock) loop_lock_generic(lock, 1)

// Readers count themselves in one of these, chosen by thread, so that threads
// taking the same lock for reading do not write to the same cache line. The
// padding keeps the counts apart wherever the lock itself was allocated (128
// bytes is a line on Apple's processors).
#define WRLOCK_SLOTS 16
struct wrlock_slot {
    atomic_int readers;
    char pad[128 - sizeof(atomic_int)];
};
extern __thread unsigned wrlock_slot_plus1; // 0 until this thread has one
unsigned wrlock_slot_choose(void);

typedef struct {
    // A reader/writer lock of our own rather than a pthread_rwlock. macOS's
    // psynch pthread_rwlock has a lost-wakeup: when a thread does
    // unlock-then-wrlock (read_to_write_lock) or a blocking wrlock races
    // concurrent rdlock, it can wedge with the lock logically unowned yet a
    // writer and several readers all asleep forever (reproduced under cargo's
    // fork+signal storm).
    //
    // Every guest thread takes its address space's lock for reading each time
    // it goes into translated code, so once per system call, and the JIT's
    // jetsam_lock beside it. Until 2026-12-27 a reader took `m` to count
    // itself, and six threads making system calls got a third of the work done
    // that one did alone.
    //
    // A reader adds itself to its slot and then looks at `writers`; a writer
    // raises `writers` and then looks at every slot. Both sides are
    // sequentially consistent, so at least one of them sees the other: either
    // the reader takes itself off again and waits, or the writer waits for it.
    // A reader that leaves with `writers` raised broadcasts under `m`, and
    // every waiter holds `m` from its look at the counts until it sleeps, so
    // no wake-up is lost.
    //
    // The thread that took a read lock is the one that must release it: its
    // slot is the thread's.
    //
    // The number of writers waiting or trying, plus WRLOCK_HELD while one has
    // the lock. Changed only under `m`; readers look at it without.
    atomic_uint writers;
    // Writers go first, so three threads that write without a pause keep every
    // reader out for good. Where that can happen the lock is made `fair`: a
    // writer that is done lets in the readers that are waiting by then, and the
    // next writer waits for those. Set before the lock is used; the counts are
    // under `m`, and `let_in`, never more than `readers_waiting`, stays 0 for
    // the others.
    bool fair;
    unsigned readers_waiting;
    unsigned let_in;
    struct wrlock_slot slot[WRLOCK_SLOTS];
    pthread_mutex_t m;
    pthread_cond_t c;
    const char *file;
    int line;
    int pid;
    char comm[16];
    char lname[16];
    void *last_read_lock_pc;
    void *last_read_unlock_pc;
    const char *last_read_lock_file;
    int last_read_lock_line;
    const char *last_read_unlock_file;
    int last_read_unlock_line;
    struct {
        pthread_mutex_t lock;
        int count; // If positive, don't delete yet, wait_to_delete
        bool ready_to_be_freed; // Should be false initially
    } reference;
} wrlock_t;

void wrlock_init(wrlock_t *lock);
static inline int trylockw(wrlock_t *lock);

extern void _lock_destroy(wrlock_t *lock);

// Read and write acquisitions of the same rwlock are separate groups: the read
// side is shared (its duty cycle can legitimately exceed 100% -- that is the
// point of a shared lock) while the write side is the barrier. Built on the
// cold interning path only.
static inline struct lock_site *rw_site(wrlock_t *lock, const char *fn, int is_write) {
    char group[24];
    snprintf(group, sizeof(group), "%s-%s",
             lock->lname[0] ? lock->lname : "rwlock", is_write ? "wr" : "rd");
    return lockstats_site(group, fn);
}


#define WRLOCK_HELD (1u << 31)

static inline atomic_int *wrlock_my_slot(wrlock_t *lock) {
    unsigned n = wrlock_slot_plus1;
    if (__builtin_expect(n == 0, 0))
        n = wrlock_slot_choose();
    return &lock->slot[n - 1].readers;
}

// How many readers there are. With `writers` raised and `m` held, a count read
// as 0 stays 0 but for readers on their way out again.
static inline int wrlock_readers(wrlock_t *lock) {
    int n = 0;
    for (int i = 0; i < WRLOCK_SLOTS; i++)
        n += atomic_load_explicit(&lock->slot[i].readers, memory_order_seq_cst);
    return n;
}

static inline void wrlock_broadcast(wrlock_t *lock) {
    pthread_mutex_lock(&lock->m);
    pthread_cond_broadcast(&lock->c);
    pthread_mutex_unlock(&lock->m);
}

// Take the lock for reading if that needs no waiting and no look under `m`.
static inline bool wrlock_read_fast(wrlock_t *lock) {
    if (atomic_load_explicit(&lock->writers, memory_order_relaxed) != 0)
        return false;
    atomic_int *mine = wrlock_my_slot(lock);
    atomic_fetch_add_explicit(mine, 1, memory_order_seq_cst);
    if (__builtin_expect(atomic_load_explicit(&lock->writers, memory_order_seq_cst) == 0, 1))
        return true;
    // A writer came at the same time and may have counted this one.
    atomic_fetch_sub_explicit(mine, 1, memory_order_seq_cst);
    wrlock_broadcast(lock);
    return false;
}

// The same without giving up because of a writer that was only trying: under
// `m` there is none in the middle of it. Fails if one holds the lock or waits.
static inline bool wrlock_read_try(wrlock_t *lock) {
    if (wrlock_read_fast(lock))
        return true;
    pthread_mutex_lock(&lock->m);
    bool ok = atomic_load_explicit(&lock->writers, memory_order_seq_cst) == 0;
    if (ok)
        atomic_fetch_add_explicit(wrlock_my_slot(lock), 1, memory_order_seq_cst);
    pthread_mutex_unlock(&lock->m);
    return ok;
}

static inline void wrlock_read_drop(wrlock_t *lock) {
    atomic_fetch_sub_explicit(wrlock_my_slot(lock), 1, memory_order_seq_cst);
    // A writer may be waiting for this one: for none at all, or, upgrading its
    // own read lock (read_to_write_lock_timed), for every other.
    if (__builtin_expect(atomic_load_explicit(&lock->writers, memory_order_seq_cst) != 0, 0))
        wrlock_broadcast(lock);
}

// Take the lock for writing if nobody has it, in either way.
static inline bool wrlock_write_try(wrlock_t *lock) {
    pthread_mutex_lock(&lock->m);
    unsigned others = atomic_fetch_add_explicit(&lock->writers, 1, memory_order_seq_cst);
    bool ok = false;
    // More than one look: a reader that saw `writers` raised is counted for a
    // moment while it takes itself off again.
    for (int i = 0; !ok && i < 32 && !(others & WRLOCK_HELD) && lock->let_in == 0; i++)
        ok = wrlock_readers(lock) == 0;
    atomic_store_explicit(&lock->writers, ok ? others | WRLOCK_HELD : others, memory_order_seq_cst);
    // Readers that waited while this one tried.
    if (!ok)
        pthread_cond_broadcast(&lock->c);
    pthread_mutex_unlock(&lock->m);
    return ok;
}

static inline void wrlock_write_drop(wrlock_t *lock) {
    pthread_mutex_lock(&lock->m);
    unsigned was = atomic_fetch_and_explicit(&lock->writers, ~WRLOCK_HELD, memory_order_seq_cst);
    if (!(was & WRLOCK_HELD))
        printk("URGENT: write_unlock(%x) not write-held (readers=%d)\n", lock, wrlock_readers(lock));
    lock->line = 0;
    lock->pid = -1;
    lock->comm[0] = 0;
    lock->file = NULL;
    if (lock->fair)
        lock->let_in = lock->readers_waiting;
    // Wake everyone: a queued writer or any number of queued readers may now
    // proceed (whose turn it is, the waiters' predicates say).
    pthread_cond_broadcast(&lock->c);
    pthread_mutex_unlock(&lock->m);
}

static inline void _read_unlock(wrlock_t *lock, const char *file, int line) {
    int old_val = atomic_load_explicit(wrlock_my_slot(lock), memory_order_relaxed);
    if (__builtin_expect(old_val <= 0, 0)) {
        // Unbalanced read_unlock: we evidently do not hold a read lock. Leave
        // the counts alone and just report it.
        printk("ERROR: read_unlock(%x) error(val: %d lock=%s holder=%s(%d) at %s:%d)\n",
               lock,
               old_val,
               lock->lname[0] ? lock->lname : "-",
               lock->comm[0] ? lock->comm : "-",
               lock->pid,
               lock->file != NULL ? lock->file : "-",
               lock->line);
        printk("ERROR: read_unlock(%x) pcs last_read_lock=%p last_read_unlock=%p current=%s:%d last_lock=%s:%d last_unlock=%s:%d\n",
               lock, lock->last_read_lock_pc, lock->last_read_unlock_pc,
               file != NULL ? file : "-", line,
               lock->last_read_lock_file != NULL ? lock->last_read_lock_file : "-",
               lock->last_read_lock_line,
               lock->last_read_unlock_file != NULL ? lock->last_read_unlock_file : "-",
               lock->last_read_unlock_line);
        return;
    }
#if LOCK_DEBUG
    lock->last_read_unlock_pc = __builtin_return_address(0);
    lock->last_read_unlock_file = file;
    lock->last_read_unlock_line = line;
#endif
    wrlock_read_drop(lock);
}

#define read_unlock(l) do {                                                  \
    uint64_t _ls_t = lockstats_on ? lockstats_now() : 0;                      \
    _read_unlock((l), __FILE__, __LINE__);                                    \
    if (lockstats_on)                                                         \
        lockstats_account_named((l), _ls_t,                                   \
                (l)->lname[0] ? (l)->lname : "rwlock");                       \
} while (0)

static inline void _write_unlock(wrlock_t *lock) {
    wrlock_write_drop(lock);
}

#define write_unlock(l) do {                                                 \
    uint64_t _ls_t = lockstats_on ? lockstats_now() : 0;                      \
    _write_unlock((l));                                                       \
    if (lockstats_on)                                                         \
        lockstats_account_named((l), _ls_t,                                   \
                (l)->lname[0] ? (l)->lname : "rwlock");                       \
} while (0)

// Wait for the lock and take it, with `m` held. Writers go first: a reader
// waits while one has the lock OR is queued, and a writer waits until nobody
// has it (what the quiesce protocol was designed around). A reader that was let
// in (`fair`) waits only for the one that has it.
static inline void wrlock_acquire_locked(wrlock_t *lock, int is_write) {
    if (is_write) {
        atomic_fetch_add_explicit(&lock->writers, 1, memory_order_seq_cst);
        while ((atomic_load_explicit(&lock->writers, memory_order_relaxed) & WRLOCK_HELD) ||
               lock->let_in != 0 || wrlock_readers(lock) != 0)
            pthread_cond_wait(&lock->c, &lock->m);
        // no longer waiting, but holding
        atomic_fetch_add_explicit(&lock->writers, WRLOCK_HELD - 1, memory_order_seq_cst);
    } else {
        unsigned writers;
        lock->readers_waiting++;
        while ((writers = atomic_load_explicit(&lock->writers, memory_order_seq_cst)) != 0 &&
               ((writers & WRLOCK_HELD) || lock->let_in == 0))
            pthread_cond_wait(&lock->c, &lock->m);
        lock->readers_waiting--;
        // The writer this keeps waiting is woken when it leaves.
        if (lock->let_in != 0)
            lock->let_in--;
        atomic_fetch_add_explicit(wrlock_my_slot(lock), 1, memory_order_seq_cst);
    }
}

static inline void _read_lock(wrlock_t *lock, const char *file, int line) {
    if (__builtin_expect(!wrlock_read_fast(lock), 0)) {
        pthread_mutex_lock(&lock->m);
        wrlock_acquire_locked(lock, 0);
        pthread_mutex_unlock(&lock->m);
    }
#if LOCK_DEBUG
    lock->last_read_lock_pc = __builtin_return_address(0);
    lock->last_read_lock_file = file;
    lock->last_read_lock_line = line;
#else
    (void) file;
    (void) line;
#endif
}

#define read_lock(l) do {                                                    \
    static struct lock_site *_ls_site;                                        \
    uint64_t _ls_t0 = lockstats_on ? lockstats_now() : 0;                     \
    _read_lock((l), __FILE__, __LINE__);                                      \
    if (lockstats_on) {                                                       \
        if (_ls_site == NULL)                                                 \
            _ls_site = rw_site((l), __func__, 0);                             \
        lockstats_held(_ls_site, (l), _ls_t0);                                \
    }                                                                         \
} while (0)


static inline void _write_lock(wrlock_t *lock) { // Write lock
    pthread_mutex_lock(&lock->m);
    wrlock_acquire_locked(lock, 1);
    pthread_mutex_unlock(&lock->m);
}

#define write_lock(l) do {                                                   \
    static struct lock_site *_ls_site;                                        \
    uint64_t _ls_t0 = lockstats_on ? lockstats_now() : 0;                     \
    _write_lock((l));                                                         \
    if (lockstats_on) {                                                       \
        if (_ls_site == NULL)                                                 \
            _ls_site = rw_site((l), __func__, 1);                             \
        lockstats_held(_ls_site, (l), _ls_t0);                                \
    }                                                                         \
} while (0)


static inline void read_to_write_lock(wrlock_t *lock) {  // Atomically swap a read lock to a write lock.
    // Drop-read-then-blocking-wrlock would be exactly the macOS lost-wakeup
    // trigger. Under `m` this is a single critical section: register write
    // intent, drop our reader, wait for the remaining readers to drain, take
    // the write.
    pthread_mutex_lock(&lock->m);
    atomic_fetch_add_explicit(&lock->writers, 1, memory_order_seq_cst);
    if (atomic_load_explicit(wrlock_my_slot(lock), memory_order_relaxed) > 0) {
        atomic_fetch_sub_explicit(wrlock_my_slot(lock), 1, memory_order_seq_cst);
        pthread_cond_broadcast(&lock->c);   // another writer may wait for it
    }
    while ((atomic_load_explicit(&lock->writers, memory_order_relaxed) & WRLOCK_HELD) ||
           wrlock_readers(lock) != 0)
        pthread_cond_wait(&lock->c, &lock->m);
    atomic_fetch_add_explicit(&lock->writers, WRLOCK_HELD - 1, memory_order_seq_cst);
    pthread_mutex_unlock(&lock->m);
}

// read_to_write_lock without ever letting go of the read side: wait until this
// thread is the only reader left, and give up after `timeout_ns` still holding
// it. Returns whether the write lock was taken.
//
// For a caller that must not drop its read lock while it waits -- one running
// guest code, which also holds the JIT's jetsam_lock for reading. Dropping mem
// read lets a structural writer (mprotect) in, which then waits for jetsam
// write, which waits for this thread: a cycle only jetsam_write_lock_timed's 5s
// timeout breaks. Holding on, no writer can get in, so no cycle forms, and a
// timeout hands the decision back instead of waiting on a thread that may be
// waiting on us.
static inline bool read_to_write_lock_timed(wrlock_t *lock, long timeout_ns) {
    struct timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_nsec += timeout_ns;
    deadline.tv_sec += deadline.tv_nsec / 1000000000;
    deadline.tv_nsec %= 1000000000;
    pthread_mutex_lock(&lock->m);
    // new readers yield while this waits
    atomic_fetch_add_explicit(&lock->writers, 1, memory_order_seq_cst);
    bool ok;
    // No writer has the lock while this thread is a reader.
    while (!(ok = wrlock_readers(lock) == 1)) {
        if (pthread_cond_timedwait(&lock->c, &lock->m, &deadline) != 0) {
            ok = wrlock_readers(lock) == 1;
            break;
        }
    }
    if (ok) {
        atomic_fetch_add_explicit(&lock->writers, WRLOCK_HELD - 1, memory_order_seq_cst);
        atomic_fetch_sub_explicit(wrlock_my_slot(lock), 1, memory_order_seq_cst);
    } else {
        atomic_fetch_sub_explicit(&lock->writers, 1, memory_order_seq_cst);
        pthread_cond_broadcast(&lock->c);   // readers held off above may proceed
    }
    pthread_mutex_unlock(&lock->m);
    return ok;
}

static inline void write_to_read_lock(wrlock_t *lock) { // Atomically swap a write lock to a read lock.
    pthread_mutex_lock(&lock->m);
    atomic_fetch_add_explicit(wrlock_my_slot(lock), 1, memory_order_seq_cst);
    atomic_fetch_and_explicit(&lock->writers, ~WRLOCK_HELD, memory_order_seq_cst);
    pthread_cond_broadcast(&lock->c);  // queued readers may proceed now
    pthread_mutex_unlock(&lock->m);
}

static inline void write_unlock_and_destroy(wrlock_t *lock) {
    // Accounts before the destroy: this is a release like any other, and
    // skipping it leaks the frame permanently (mem_destroy is the one caller,
    // so every address-space teardown used to leave one behind until the
    // thread's frame stack filled and every later sample was dropped).
    uint64_t _ls_t = lockstats_on ? lockstats_now() : 0;
    _write_unlock(lock);
    if (lockstats_on)
        lockstats_account_named(lock, _ls_t, lock->lname[0] ? lock->lname : "rwlock");
    _lock_destroy(lock);
}

// Non-blocking write acquire. Returns 0 on success, EBUSY otherwise —
// matching pthread_rwlock_trywrlock, which is what mem_write_lock_with_pokes
// loops on. Succeeds only when the lock is fully idle (no readers, no writer).
static inline int trylockw(wrlock_t *lock) {
    if (!wrlock_write_try(lock))
        return _EBUSY;
    if (lockstats_on)
        lockstats_held(rw_site(lock, "trylockw", 1), lock, lockstats_now());
    return 0;
}

static inline int _trylockr(wrlock_t *lock, const char *file, int line) {
    // Writer-preferring: fails if a writer holds OR is queued, same as the
    // blocking read path's predicate.
    if (!wrlock_read_try(lock))
        return _EBUSY;
#if LOCK_DEBUG
    lock->last_read_lock_pc = __builtin_return_address(0);
    lock->last_read_lock_file = file;
    lock->last_read_lock_line = line;
#else
    (void) file;
    (void) line;
#endif
    if (lockstats_on)
        lockstats_held(rw_site(lock, "trylockr", 0), lock, lockstats_now());
    return 0;
}

#define trylockr(lock) _trylockr(lock, __FILE__, __LINE__)

#endif // RW_LOCK_H
