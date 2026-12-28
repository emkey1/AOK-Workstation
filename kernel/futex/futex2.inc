// The futex2 calls: futex_wait(2), futex_wake(2), futex_requeue(2) and
// futex_waitv(2), which waits on up to 128 words at once -- how Wine waits for
// any of several objects.
//
// The words, their keys and the queues are futex(2)'s, so a FUTEX_WAKE wakes a
// futex_waitv and the other way round. What differs is said with each futex:
// its size, of which 32 bits is the only one there is, and whether it is
// private; and a timeout is always a deadline on a clock the caller names.
// Measured on Linux 6.18: tests/manual/futex2_calls.c.

#define FUTEX2_SIZE_MASK_ 0x03
#define FUTEX2_SIZE_U32_ 0x02
#define FUTEX2_NUMA_ 0x04
#define FUTEX2_MPOL_ 0x08
#define FUTEX2_PRIVATE_ 0x80 // FUTEX_PRIVATE_FLAG_
#define FUTEX2_VALID_ (FUTEX2_SIZE_MASK_ | FUTEX2_NUMA_ | FUTEX2_MPOL_ | FUTEX2_PRIVATE_)
#define FUTEX_WAITV_MAX_ 128
#define FUTEX_NO_NODE_ 0xffffffffu

struct futex_waitv_ {
    qword_t val;
    qword_t uaddr;
    dword_t flags;
    dword_t reserved;
};

static int futex2_check_flags(dword_t flags) {
    if (flags & ~FUTEX2_VALID_)
        return _EINVAL;
    return (flags & FUTEX2_SIZE_MASK_) == FUTEX2_SIZE_U32_ ? 0 : _EINVAL;
}

// The key of a futex2 word: aligned to its size, and for a shared one, there.
// A FUTEX2_NUMA futex is two words, the second the node its queue is on; the
// one node here is 0, which -1 asks to be told.
static int futex2_key(guest_addr_t uaddr, dword_t flags, struct futex_key *key) {
    if (uaddr % ((flags & FUTEX2_NUMA_) ? 8 : 4) != 0)
        return _EINVAL;
    dword_t word;
    if (flags & FUTEX2_NUMA_) {
        if (futex_load(uaddr + 4, &word))
            return _EFAULT;
        if (word == FUTEX_NO_NODE_) {
            word = 0;
            if (user_put(uaddr + 4, word))
                return _EFAULT;
        } else if (word != 0) {
            return _EINVAL;
        }
    }
    if (!(flags & FUTEX2_PRIVATE_) && futex_load(uaddr, &word))
        return _EFAULT;
    return futex_key_of(uaddr, flags & FUTEX2_PRIVATE_, key);
}

// The deadline a caller gave, as the time left until it: 0 for one that has
// passed, which ends the wait only after the word has been looked at.
static int futex2_time_left(guest_addr_t timeout_addr, dword_t clockid, struct timespec *left) {
    if (clockid != CLOCK_REALTIME_ && clockid != CLOCK_MONOTONIC_)
        return _EINVAL;
    int err = futex_read_timeout(timeout_addr, true, left);
    if (err < 0)
        return err;
    *left = timespec_subtract(*left, clockid == CLOCK_REALTIME_
            ? guest_clock_now(CLOCK_REALTIME_, CLOCK_REALTIME)
            : guest_clock_now(CLOCK_MONOTONIC_, CLOCK_MONOTONIC));
    if (!timespec_positive(*left))
        *left = (struct timespec) {0};
    return 0;
}

dword_t sys_futex_wait2_guest(guest_addr_t uaddr, qword_t val, qword_t mask, dword_t flags,
        guest_addr_t timeout_addr, dword_t clockid) {
    STRACE("futex_wait(%#llx, %#llx, %#llx, %#x, %#llx, %u)", (unsigned long long) uaddr,
            (unsigned long long) val, (unsigned long long) mask, flags,
            (unsigned long long) timeout_addr, clockid);
    int err = futex2_check_flags(flags);
    if (err < 0)
        return err;
    if (val > UINT32_MAX || mask > UINT32_MAX || mask == 0)
        return _EINVAL;
    struct timespec timeout;
    if (timeout_addr != 0 && (err = futex2_time_left(timeout_addr, clockid, &timeout)) < 0)
        return err;
    struct futex_key key;
    if ((err = futex2_key(uaddr, flags, &key)) < 0)
        return err;
    err = futex_wait_masked(uaddr, flags & FUTEX2_PRIVATE_, (dword_t) val,
            timeout_addr != 0 ? &timeout : NULL, false, (dword_t) mask);
    if (err == _EINTR) {
        if (signal_should_restart_syscall())
            return _ERESTART; // keep the parked wait; the restart resumes it
        futex_release_restart_park();
    }
    return err;
}

dword_t sys_futex_wake2_guest(guest_addr_t uaddr, qword_t mask, sdword_t nr, dword_t flags) {
    STRACE("futex_wake(%#llx, %#llx, %d, %#x)", (unsigned long long) uaddr,
            (unsigned long long) mask, nr, flags);
    int err = futex2_check_flags(flags);
    if (err < 0)
        return err;
    if (mask > UINT32_MAX || mask == 0)
        return _EINVAL;
    struct futex_key key;
    if ((err = futex2_key(uaddr, flags, &key)) < 0)
        return err;
    if (nr == 0)
        return 0;
    // Linux counts a waiter before it looks at the limit, so a negative one
    // wakes one.
    return futex_wakelike(flags & FUTEX2_PRIVATE_, uaddr, nr < 0 ? 1 : (dword_t) nr, 0, 0,
            (dword_t) mask);
}

// Read and check a caller's list of futexes.
static int futex2_read_waiters(guest_addr_t addr, struct futex_waitv_ *w, unsigned count) {
    for (unsigned i = 0; i < count; i++) {
        if (user_get(addr + i * sizeof(*w), w[i]))
            return _EFAULT;
        if (w[i].reserved != 0 || futex2_check_flags(w[i].flags) < 0)
            return _EINVAL;
        if (w[i].val > UINT32_MAX)
            return _EINVAL;
    }
    return 0;
}

dword_t sys_futex_requeue_guest(guest_addr_t waiters_addr, dword_t flags, sdword_t nr_wake,
        sdword_t nr_requeue) {
    STRACE("futex_requeue(%#llx, %#x, %d, %d)", (unsigned long long) waiters_addr, flags,
            nr_wake, nr_requeue);
    if (flags != 0 || waiters_addr == 0)
        return _EINVAL;
    struct futex_waitv_ w[2];
    int err = futex2_read_waiters(waiters_addr, w, 2);
    if (err < 0)
        return err;
    if (nr_wake < 0 || nr_requeue < 0)
        return _EINVAL;
    // One flag says private for both; Linux compares them for the same reason.
    if ((w[0].flags ^ w[1].flags) & (FUTEX2_PRIVATE_ | FUTEX2_SIZE_MASK_))
        return _EINVAL;
    struct futex_key key;
    if ((err = futex2_key(w[0].uaddr, w[0].flags, &key)) < 0 ||
            (err = futex2_key(w[1].uaddr, w[1].flags, &key)) < 0)
        return err;
    // Only the first word's value counts.
    return futex_cmp_requeue(w[0].uaddr, w[0].flags & FUTEX2_PRIVATE_, (dword_t) nr_wake,
            w[1].uaddr, (dword_t) nr_requeue, (dword_t) w[0].val);
}

// Take a multiple wait's entries off their queues, and drop its references.
// Returns the last one a waker had already taken off, or -1. With no futex's
// lock held: each entry's is taken in turn, and once it has been, no waker has
// the entry.
static int futex_unqueue_multiple(struct futex_wait *waits, unsigned count) {
    int woken = -1;
    for (unsigned i = 0; i < count; i++) {
        futex_wait_lock(&waits[i]);
        if (list_null(&waits[i].queue))
            woken = (int) i;
        else
            list_remove(&waits[i].queue);
        waits[i].magic = 0;
        futex_put(waits[i].futex);
    }
    return woken;
}

static bool futex_multiple_woken(struct futex_wait *waits, unsigned count) {
    for (unsigned i = 0; i < count; i++)
        if (__atomic_load_n(&waits[i].queue.next, __ATOMIC_ACQUIRE) == NULL)
            return true;
    return false;
}

// Wait until any of the futexes is woken: its index, or an error. One entry per
// futex, all on the first one's condition variable, asleep with one of
// futex_sleep_locks. Each word is looked at and its entry queued under its
// futex's lock, so no wake falls between. A word that no longer holds its value
// ends it, unless an entry before it has been woken by then: that waker was told
// it had woken somebody, so the answer is that entry, as Linux's
// futex_wait_multiple_setup has it.
static int futex_wait_multiple(const struct futex_waitv_ *w, struct futex_wait *waits,
        unsigned count, const struct timespec *timeout) {
    // The keys first, then the values, as Linux orders the errors.
    for (unsigned i = 0; i < count; i++) {
        struct futex_key key;
        int err = futex2_key(w[i].uaddr, w[i].flags, &key);
        if (err < 0)
            return err;
        waits[i].key = key;
    }

    const struct timespec wait_slice = {.tv_nsec = 50000000};
    struct timespec deadline = {};
    if (timeout != NULL)
        deadline = timespec_add(timespec_now(CLOCK_MONOTONIC), *timeout);

    lock_t *sleep_lock = &futex_sleep_locks[(unsigned) current->pid % FUTEX_SLEEP_LOCKS];
    for (unsigned i = 0; i < count; i++) {
        dword_t word;
        struct futex *futex = futex_get(&waits[i].key);
        int err = futex == NULL ? _ENOMEM : futex_load(w[i].uaddr, &word) ? _EFAULT :
                word != (dword_t) w[i].val ? _EAGAIN : 0;
        if (err < 0) {
            if (futex != NULL)
                futex_put(futex);
            int woken = futex_unqueue_multiple(waits, i);
            return woken >= 0 ? woken : err;
        }
        waits[i].magic = FUTEX_WAIT_MAGIC;
        waits[i].cond = (cond_t) COND_INITIALIZER;
        waits[i].wake = &waits[0].cond;
        waits[i].sleep_lock = sleep_lock;
        waits[i].thread = pthread_self();
        waits[i].bitset = ~0u;
        futex_wait_queue(&waits[i], futex);
        unlock(futex->lock);
    }

    // As futex_wait_masked: watch for a moment before sleeping. A requeue can
    // look like a wake from here; under sleep_lock it does not.
    struct wait_spin spin;
    bool watched = wait_spin_begin(&spin);
    while (watched && !futex_multiple_woken(waits, count) && wait_spin_more(&spin))
        continue;
    lock(sleep_lock, 0);
    if (watched)
        wait_spin_end(futex_multiple_woken(waits, count));

    int err;
    for (;;) {
        err = 0;
        if (futex_multiple_woken(waits, count))
            break;
        struct timespec remaining = wait_slice;
        bool capped = true;
        if (timeout != NULL) {
            remaining = timespec_subtract(deadline, timespec_now(CLOCK_MONOTONIC));
            if (!timespec_positive(remaining)) {
                err = futex_wait_has_pending_signal() ? _EINTR : _ETIMEDOUT;
                break;
            }
            capped = remaining.tv_sec > 0 || remaining.tv_nsec > 2 * wait_slice.tv_nsec;
            if (remaining.tv_sec > 0 || remaining.tv_nsec > wait_slice.tv_nsec)
                remaining = wait_slice;
        }
        TASK_MAY_BLOCK {
            lock(&current->waiting_cond_lock, 0);
            current->waiting_interrupt_flag = &waits[0].interrupted;
            unlock(&current->waiting_cond_lock);
            should_mark_wait_interrupted = true;
            err = capped ? wait_for_capped(&waits[0].cond, sleep_lock, &remaining)
                : wait_for(&waits[0].cond, sleep_lock, &remaining);
            should_mark_wait_interrupted = false;
        }
        if (__atomic_load_n(&waits[0].interrupted, __ATOMIC_ACQUIRE) ||
                futex_wait_has_pending_signal()) {
            err = _EINTR;
            break;
        }
        // A poke, a slice that ended, or a wake: the top of the loop tells
        // which (see futex_wait_masked).
        if (err != _EINTR && err != _ETIMEDOUT && err != 0)
            break;
    }
    unlock(sleep_lock);
    int woken = futex_unqueue_multiple(waits, count);
    // A wake that came with the signal or the deadline is still a wake: the
    // waker was told it had woken somebody.
    return woken >= 0 ? woken : err;
}

dword_t sys_futex_waitv_guest(guest_addr_t waiters_addr, dword_t count, dword_t flags,
        guest_addr_t timeout_addr, dword_t clockid) {
    STRACE("futex_waitv(%#llx, %u, %#x, %#llx, %u)", (unsigned long long) waiters_addr, count,
            flags, (unsigned long long) timeout_addr, clockid);
    if (flags != 0 || count == 0 || count > FUTEX_WAITV_MAX_ || waiters_addr == 0)
        return _EINVAL;
    int err;
    struct timespec timeout;
    if (timeout_addr != 0 && (err = futex2_time_left(timeout_addr, clockid, &timeout)) < 0)
        return err;
    // A wait an interrupted futex(2) parked was for that call.
    futex_release_restart_park();

    // Off the stack: the longest list is 20 KB. The entries are used until
    // futex_unqueue_multiple has taken them all off.
    struct futex_waitv_ *w = malloc(count * sizeof(*w));
    struct futex_wait *waits = calloc(count, sizeof(*waits));
    if (w == NULL || waits == NULL)
        err = _ENOMEM;
    else if ((err = futex2_read_waiters(waiters_addr, w, count)) == 0)
        err = futex_wait_multiple(w, waits, count, timeout_addr != 0 ? &timeout : NULL);
    free(w);
    free(waits);
    // Started over, it waits for what is left until the same deadline.
    if (err == _EINTR && signal_should_restart_syscall())
        return _ERESTART;
    return err;
}

// i386's table passes 32-bit words; the structs are the same.
dword_t sys_futex_wait2(addr_t uaddr, dword_t val, dword_t mask, dword_t flags, addr_t timeout,
        dword_t clockid) {
    return sys_futex_wait2_guest(uaddr, val, mask, flags, timeout, clockid);
}
dword_t sys_futex_wake2(addr_t uaddr, dword_t mask, sdword_t nr, dword_t flags) {
    return sys_futex_wake2_guest(uaddr, mask, nr, flags);
}
dword_t sys_futex_requeue(addr_t waiters, dword_t flags, sdword_t nr_wake, sdword_t nr_requeue) {
    return sys_futex_requeue_guest(waiters, flags, nr_wake, nr_requeue);
}
dword_t sys_futex_waitv(addr_t waiters, dword_t count, dword_t flags, addr_t timeout,
        dword_t clockid) {
    return sys_futex_waitv_guest(waiters, count, flags, timeout, clockid);
}
