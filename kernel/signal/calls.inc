// Part of kernel/signal.c, which #includes it here: the signal system calls -- sigaction, masks, altstacks, waits, kill.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

struct sighand *sighand_new(void) {
    struct sighand *sighand = malloc(sizeof(struct sighand));
    if (sighand == NULL)
        return NULL;
    memset(sighand, 0, sizeof(struct sighand));
    sighand->refcount = 1;
    lock_init(&sighand->lock, "sighand_new\0");
    lock_init(&sighand->wake_lock, "sighand_wake\0");
    list_init(&sighand->queue);
    return sighand;
}

struct sighand *sighand_copy(struct sighand *sighand) {
    struct sighand *new_sighand = sighand_new();
    if (new_sighand == NULL)
        return NULL;
    // Whole: another thread may be setting one.
    lock_brief(&sighand->lock, 0);
    memcpy(new_sighand->action, sighand->action, sizeof(new_sighand->action));
    unlock(&sighand->lock);
    return new_sighand;
}

void sighand_retain(struct sighand *sighand) {
    atomic_fetch_add_explicit(&sighand->refcount, 1, memory_order_relaxed);
}

void sighand_release(struct sighand *sighand) {
    if (atomic_fetch_sub_explicit(&sighand->refcount, 1, memory_order_acq_rel) == 1) {
        free(sighand);
    }
}

// What is ignored from now on is not kept either, wherever in the process it waits,
// blocked or not: Linux's do_sigaction flushes it. Kept, it was delivered once
// there was a handler again.
static void signal_flush_ignored(int sig) {
    struct sighand *sighand = current->sighand;
    struct tgroup *group = current->group;
    struct group_snapshot snap = {};
    // (Only a process with threads has anywhere else to look.)
    bool threads = __atomic_load_n(&group->threads.next, __ATOMIC_RELAXED) !=
        __atomic_load_n(&group->threads.prev, __ATOMIC_RELAXED);
    bool taken = threads && group_snapshot_take(group, NULL, &snap);
    lock_brief(&sighand->lock, 0);
    // Unless another thread has given it a handler since.
    if (signal_action(sighand, sig) == SIGNAL_IGNORE) {
        signal_flush_queue_locked(&sighand->queue, &sighand->pending, sig_mask(sig));
        signal_flush_queue_locked(&current->queue, &current->pending, sig_mask(sig));
        for (size_t i = 0; taken && i < snap.count; i++) {
            if (snap.members[i]->sighand == sighand)
                signal_flush_queue_locked(&snap.members[i]->queue, &snap.members[i]->pending, sig_mask(sig));
        }
    }
    unlock(&sighand->lock);
    if (taken)
        group_snapshot_release(&snap);
}

static int do_sigaction(int sig, const struct sigaction_ *action, struct sigaction_ *oldaction) {
    // (Below 1 as well: a number from the guest with its top bit set is a
    // negative one here, and would be a slot in front of the table.)
    if (sig < 1 || sig >= NUM_SIGS)
        return _EINVAL;
    // Those two cannot be changed. That they are at their default can be read.
    if (action != NULL && !signal_is_blockable(sig))
        return _EINVAL;

    struct sighand *sighand = current->sighand;
    bool ignored = false;
    lock_brief(&sighand->lock, 0);
    if (oldaction != NULL)
        *oldaction = sighand->action[sig];
    if (action != NULL) {
        sighand->action[sig] = *action;
        sighand->action[sig].flags &= SA_KNOWN_;
        // As Linux's do_sigaction does. A handler's mask is added to the
        // blocked set while it runs, and one built with sigfillset -- common --
        // held back a SIGKILL until the handler returned.
        sighand->action[sig].mask &= ~UNBLOCKABLE_MASK;
        ignored = signal_action(sighand, sig) == SIGNAL_IGNORE;
    }
    unlock(&sighand->lock);
    if (ignored)
        signal_flush_ignored(sig);
    return 0;
}

dword_t sys_rt_sigaction(dword_t signum, addr_t action_addr, addr_t oldaction_addr, dword_t sigset_size) {
    return sys_rt_sigaction_guest(signum, action_addr, oldaction_addr, sigset_size);
}

dword_t sys_rt_sigaction_guest(dword_t signum, guest_addr_t action_addr, guest_addr_t oldaction_addr, dword_t sigset_size) {
    if (sigset_size != sizeof(sigset_t_))
        return _EINVAL;
    // Signal 0 is the "does this process exist" probe for kill(2); it has no
    // disposition to set or read. Accepting it here reported success for a
    // call that did nothing, so a caller checking whether a signal number is
    // usable by round-tripping it through sigaction was told 0 was.
    if (signum == 0)
        return _EINVAL;
    struct sigaction_ action = {};
    struct sigaction_ oldaction = {};
    if (action_addr != 0) {
        int err = sigaction_from_user(current, action_addr, &action);
        if (err < 0)
            return err;
    }
    STRACE("rt_sigaction(%d, %#llx {handler=%#llx, flags=%#llx, restorer=%#llx, mask=%#llx}, %#llx, %d)", signum,
            (unsigned long long) action_addr,
            (unsigned long long) action.handler,
            (unsigned long long) action.flags,
            (unsigned long long) action.restorer,
            (unsigned long long) action.mask,
            (unsigned long long) oldaction_addr, sigset_size);

    int err = do_sigaction(signum,
            action_addr ? &action : NULL,
            oldaction_addr ? &oldaction : NULL);
    if (err < 0)
        return err;

    if (oldaction_addr != 0) {
        err = sigaction_to_user(current, oldaction_addr, &oldaction);
        if (err < 0)
            return err;
    }
    return err;
}

// i386's original sigaction(2), syscall 67, with Linux's struct old_sigaction:
// the mask is one 32-bit word, and it comes before the flags. Setting replaces
// the whole mask with that word, so the real-time signals' half is cleared;
// reading gives back only the low half. Checked against Linux 6.14's i386
// compat path. musl and glibc use rt_sigaction, but static binaries from
// older libcs call this one.
//
// The slot used to point at syscall_stub (ENOSYS), and this function, which
// nothing called, passed a sigset size of 1 to rt_sigaction, which answers
// anything but 8 with EINVAL.
struct old_sigaction_ {
    dword_t handler;
    dword_t mask;
    dword_t flags;
    dword_t restorer;
};

dword_t sys_sigaction(dword_t signum, addr_t action_addr, addr_t oldaction_addr) {
    if (signum == 0)
        return _EINVAL;
    struct sigaction_ action = {};
    struct sigaction_ oldaction = {};
    if (action_addr != 0) {
        struct old_sigaction_ user_action;
        if (user_get(action_addr, user_action))
            return _EFAULT;
        action = (struct sigaction_) {
            .handler = user_action.handler,
            .flags = user_action.flags,
            .restorer = user_action.restorer,
            .mask = user_action.mask,
        };
    }
    int err = do_sigaction(signum,
            action_addr ? &action : NULL,
            oldaction_addr ? &oldaction : NULL);
    if (err < 0)
        return err;
    if (oldaction_addr != 0) {
        struct old_sigaction_ user_old = {
            .handler = (dword_t) oldaction.handler,
            .mask = (dword_t) oldaction.mask,
            .flags = (dword_t) oldaction.flags,
            .restorer = (dword_t) oldaction.restorer,
        };
        if (user_put(oldaction_addr, user_old))
            return _EFAULT;
    }
    return 0;
}

// signal(2), 48: the handler as Unix first had it, gone after one signal and with
// nothing held back while it runs.
dword_t sys_signal(dword_t signum, addr_t handler) {
    STRACE("signal(%d, %#x)", signum, handler);
    struct sigaction_ action = {.handler = handler, .flags = SA_RESETHAND_ | SA_NODEFER_};
    struct sigaction_ old = {};
    int err = do_sigaction(signum, &action, &old);
    return err < 0 ? (dword_t) err : (dword_t) old.handler;
}

// sgetmask (68) and ssetmask (69): the blocked signals as a word. Setting them
// unblocks every signal that has no bit in it.
dword_t sys_sgetmask(void) {
    return (dword_t) current->blocked;
}

dword_t sys_ssetmask(dword_t mask) {
    STRACE("ssetmask(%#x)", mask);
    dword_t old = (dword_t) current->blocked;
    sigmask_set_blocked(mask);
    signal_group_handoff();
    return old;
}

// Call with sighand->lock held, and signal_group_handoff() once it is dropped
// -- a syscall's way out does it (handle_interrupt), and so does any caller
// about to wait with the new mask in place.
static void sigmask_set(sigset_t_ set) {
    sigset_t_ old = task_wake_blocked(current);
    current->blocked = (set & ~UNBLOCKABLE_MASK);
    group_pending_mask_changed_locked(old);
}

// The same with no lock held, and without taking one while no signal is queued
// for this thread or its process: a libc blocks and unblocks signals around
// much of what it does, and every thread of a process shares this lock.
//
// The mask is this thread's to write. A sender, which holds the lock, queues
// its signal and then reads the mask (signal_enqueue_locked has the barrier
// between them); this writes the mask and then looks at the queues. So one of
// the two sees the other: the sender goes by the new mask, or this takes the
// lock, waits for the sender to be done and puts right what it told the thread.
static void sigmask_change(sigset_t_ set) {
    sigset_t_ old = task_wake_blocked(current);
    __atomic_store_n(&current->blocked, set & ~UNBLOCKABLE_MASK, __ATOMIC_SEQ_CST);
    struct sighand *sighand = current->sighand;
    if (__atomic_load_n(&current->pending, __ATOMIC_SEQ_CST) == 0 &&
            __atomic_load_n(&sighand->pending, __ATOMIC_SEQ_CST) == 0 &&
            !__atomic_load_n(&current->group_sigpending, __ATOMIC_SEQ_CST))
        return;
    lock(&sighand->lock, 0);
    group_pending_mask_changed_locked(old);
    unlock(&sighand->lock);
}

void sigmask_set_blocked(sigset_t_ set) {
    sigmask_change(set);
    signal_group_handoff();
}

static void sigmask_set_temp_unlocked(sigset_t_ mask) {
    current->saved_mask = current->blocked;
    current->has_saved_mask = true;
    sigmask_set(mask);
}

void sigmask_set_temp(sigset_t_ mask) {
    current->saved_mask = current->blocked;
    current->has_saved_mask = true;
    sigmask_change(mask);
    // The call is about to wait with this mask, which may block a process
    // signal this thread was told to take.
    signal_group_handoff();
}

void sigmask_clear_temp(void) {
    if (current->has_saved_mask) {
        current->has_saved_mask = false;
        sigmask_change(current->saved_mask);
    }
    signal_group_handoff();
}

// Call with no lock held.
static int do_sigprocmask(dword_t how, sigset_t_ set) {
    if (how != SIG_BLOCK_ && how != SIG_UNBLOCK_ && how != SIG_SETMASK_)
        return _EINVAL;
    // A native program's threads are one task with one mask, which two of them
    // may be changing: that takes the lock.
    bool shared = __atomic_load_n(&current->native_helper_threads, __ATOMIC_ACQUIRE) != 0;
    struct sighand *sighand = current->sighand;
    if (shared)
        lock(&sighand->lock, 0);
    if (how == SIG_BLOCK_)
        set |= current->blocked;
    else if (how == SIG_UNBLOCK_)
        set = current->blocked & ~set;
    if (shared) {
        sigmask_set(set);
        unlock(&sighand->lock);
    } else {
        sigmask_change(set);
    }
    return 0;
}

dword_t sys_sigprocmask_guest(dword_t how, guest_addr_t set_addr, guest_addr_t oldset_addr) {
    dword_t set32 = 0;
    if (set_addr != 0)
        if (user_get(set_addr, set32))
            return _EFAULT;

    STRACE("sigprocmask(%s, %#llx, %#x)",
            how == SIG_BLOCK_ ? "SIG_BLOCK" :
            how == SIG_UNBLOCK_ ? "SIG_UNBLOCK" :
            how == SIG_SETMASK_ ? "SIG_SETMASK" : "??",
            set_addr != 0 ? (unsigned long long) set32 : ~0ull,
            oldset_addr);

    if (oldset_addr != 0) {
        dword_t oldset32 = (dword_t) current->blocked;
        if (user_put(oldset_addr, oldset32))
            return _EFAULT;
    }
    if (set_addr != 0) {
        int err = do_sigprocmask(how, (sigset_t_) set32);
        if (err < 0)
            return err;
    }
    return 0;
}

dword_t sys_sigprocmask(dword_t how, addr_t set_addr, addr_t oldset_addr) {
    return sys_sigprocmask_guest(how, set_addr, oldset_addr);
}

dword_t sys_rt_sigprocmask_guest(dword_t how, guest_addr_t set_addr, guest_addr_t oldset_addr, dword_t size) {
    if (size != sizeof(sigset_t_))
        return _EINVAL;

    sigset_t_ set = 0;
    if (set_addr != 0)
        if (user_get(set_addr, set))
            return _EFAULT;
    STRACE("rt_sigprocmask(%s, %#llx, %#x, %d)",
            how == SIG_BLOCK_ ? "SIG_BLOCK" :
            how == SIG_UNBLOCK_ ? "SIG_UNBLOCK" :
            how == SIG_SETMASK_ ? "SIG_SETMASK" : "??",
            set_addr != 0 ? (long long) set : -1, oldset_addr, size);

    if (oldset_addr != 0)
        if (user_put(oldset_addr, current->blocked))
            return _EFAULT;
    if (set_addr != 0) {
        int err = do_sigprocmask(how, set);
        if (err < 0)
            return err;
    }
    return 0;
}

dword_t sys_rt_sigprocmask(dword_t how, addr_t set_addr, addr_t oldset_addr, dword_t size) {
    return sys_rt_sigprocmask_guest(how, set_addr, oldset_addr, size);
}

int_t sys_rt_sigpending(addr_t set_addr) {
    return sys_rt_sigpending_guest(set_addr);
}

static sigset_t_ sigpending_now(void) {
    // as defined by the standard. Includes the shared (process-directed)
    // queue: sigpending(2) is specified as the union of the thread's own and
    // the process's pending sets.
    return (current->pending | current->sighand->pending) & current->blocked;
}

int_t sys_rt_sigpending_guest(guest_addr_t set_addr) {
    STRACE("rt_sigpending(%#llx)", (unsigned long long) set_addr);
    sigset_t_ pending = sigpending_now();
    if (user_put(set_addr, pending))
        return _EFAULT;
    return 0;
}

// i386's first sigpending(2), 73, whose set is one word.
int_t sys_sigpending(addr_t set_addr) {
    STRACE("sigpending(%#x)", set_addr);
    dword_t pending = (dword_t) sigpending_now();
    return user_put(set_addr, pending) ? _EFAULT : 0;
}

static bool is_on_altstack(guest_addr_t sp, struct task *task) {
    return sp > task->altstack && sp <= task->altstack + task->altstack_size;
}

static void restore_altstack(guest_addr_t sp, guest_addr_t stack, guest_addr_t size, dword_t flags) {
    if (is_on_altstack(sp, current))
        return;
    if (flags & SS_DISABLE_) {
        current->altstack = 0;
        current->altstack_size = 0;
        return;
    }
    if (size >= MINSIGSTKSZ_) {
        current->altstack = stack;
        current->altstack_size = size;
    }
}

static dword_t current_altstack_flags(struct task *task) {
    dword_t flags = 0;
    if (task->altstack == 0)
        flags |= SS_DISABLE_;
    if (is_on_altstack(current_user_sp(task), task))
        flags |= SS_ONSTACK_;
    return flags;
}

static void altstack_to_i386_user(struct task *task, struct stack_t_ *user_stack) {
    user_stack->stack = task->altstack;
    user_stack->flags = current_altstack_flags(task);
    user_stack->size = (dword_t) task->altstack_size;
}

static int altstack_to_user(guest_addr_t user_addr, guest_addr_t stack, guest_addr_t size, dword_t flags) {
    // arm64 stack_t == amd64 stack_t (generic 64-bit layout).
    if (guest_abi_is_64bit(current->abi)) {
        struct amd64_stack_t_marshaled user_stack = {.stack = stack, .flags = flags, .size = size};
        if (user_put(user_addr, user_stack))
            return _EFAULT;
    } else {
        struct stack_t_ user_stack = {.stack = (addr_t) stack, .flags = flags, .size = (dword_t) size};
        if (user_put(user_addr, user_stack))
            return _EFAULT;
    }
    return 0;
}

static int altstack_from_user(struct task *task, guest_addr_t user_addr, guest_addr_t *stack_out, guest_addr_t *size_out, dword_t *flags_out) {
    if (guest_abi_is_64bit(task->abi)) {
        struct amd64_stack_t_marshaled user_stack;
        if (user_get(user_addr, user_stack))
            return _EFAULT;
        *stack_out = user_stack.stack;
        *size_out = user_stack.size;
        *flags_out = user_stack.flags;
    } else {
        struct stack_t_ user_stack;
        if (user_get(user_addr, user_stack))
            return _EFAULT;
        *stack_out = user_stack.stack;
        *size_out = user_stack.size;
        *flags_out = user_stack.flags;
    }
    return 0;
}

dword_t sys_sigaltstack(guest_addr_t ss_addr, guest_addr_t old_ss_addr) {
    STRACE("sigaltstack(%#llx, %#llx)", (unsigned long long) ss_addr, (unsigned long long) old_ss_addr);
    // In Linux's order: the new one read first, the old one written last, and
    // the old one is written only if the new was taken. All of it is this
    // thread's own, so it needs no lock (sighand->lock was held over the reads
    // and writes of guest memory).
    guest_addr_t stack = 0, size = 0;
    dword_t flags = 0;
    if (ss_addr != 0) {
        int err = altstack_from_user(current, ss_addr, &stack, &size, &flags);
        if (err < 0)
            return err;
    }
    const guest_addr_t old_stack = current->altstack, old_size = current->altstack_size;
    dword_t old_flags = current_altstack_flags(current);
    if (ss_addr != 0) {
        if (is_on_altstack(current_user_sp(current), current))
            return _EPERM;
        // Only SS_DISABLE and SS_ONSTACK are defined; anything else is a
        // caller that got the struct wrong, and Linux says so rather than
        // installing a stack from a request it did not understand.
        if (flags & ~(dword_t) (SS_DISABLE_ | SS_ONSTACK_))
            return _EINVAL;
        if (flags & SS_DISABLE_) {
            current->altstack = 0;
            current->altstack_size = 0;
        } else {
            if (size < MINSIGSTKSZ_)
                return _ENOMEM;
            current->altstack = stack;
            current->altstack_size = size;
        }
    }
    return old_ss_addr != 0 ? altstack_to_user(old_ss_addr, old_stack, old_size, old_flags) : 0;
}

dword_t sys_sigaltstack_guest(guest_addr_t ss_addr, guest_addr_t old_ss_addr) {
    return sys_sigaltstack(ss_addr, old_ss_addr);
}

int_t sys_rt_sigsuspend(addr_t mask_addr, uint_t size) {
    return sys_rt_sigsuspend_guest(mask_addr, size);
}

int_t sys_rt_sigsuspend_guest(guest_addr_t mask_addr, uint_t size) {
    if (size != sizeof(sigset_t_))
        return _EINVAL;
    sigset_t_ mask;
    if (user_get(mask_addr, mask))
        return _EFAULT;
    STRACE("sigsuspend(0x%llx) = ...\n", (long long) mask);
    lock(&current->sighand->lock, 0);
    sigmask_set_temp_unlocked(mask);
    if (current->group_handoff != 0) {
        // The mask it waits with blocks a process signal this thread was told
        // to take: a sibling takes it instead (sigmask_set).
        unlock(&current->sighand->lock);
        signal_group_handoff();
        lock(&current->sighand->lock, 0);
    }
    TASK_MAY_BLOCK {
        while (wait_for_blocked(&current->pause, &current->sighand->lock, NULL) != _EINTR)
            continue;
    }
    unlock(&current->sighand->lock);
    STRACE("%d done sigsuspend", current->pid);
    // ERESTARTNOHAND, as on Linux: only a handler running ends the wait. A
    // job-control stop used to end it too -- the plain _EINTR here reached the
    // guest as soon as the process was continued, where Linux resumes the
    // wait. Measured: SIGSTOP 200ms in and SIGCONT at 400ms, sigsuspend failed
    // with EINTR at ~406ms; Linux returns at 800ms, when a handled signal
    // arrives. pause, msgrcv and msgsnd are the same.
    return signal_restart_or_eintr_nohand(_EINTR);
}

int_t sys_pause(void) {
    lock(&current->sighand->lock, 0);
    TASK_MAY_BLOCK {
        while (wait_for_blocked(&current->pause, &current->sighand->lock, NULL) != _EINTR)
            continue;
    }
    unlock(&current->sighand->lock);
    // ERESTARTNOHAND: see sys_rt_sigsuspend_guest.
    return signal_restart_or_eintr_nohand(_EINTR);
}

static int_t sys_rt_sigtimedwait_common(guest_addr_t set_addr, guest_addr_t info_addr, guest_addr_t timeout_addr, uint_t set_size,
        bool timeout_time64) {
    if (set_size != sizeof(sigset_t_))
        return _EINVAL;
    sigset_t_ set;
    if (user_get(set_addr, set))
        return _EFAULT;
    struct timespec timeout;
    if (timeout_addr != 0) {
        // The amd64 ABI's native struct timespec is 64-bit (== timespec64_).
        // Reading it as the 32-bit i386 struct timespec_ pulled tv_nsec out of
        // the high half of tv_sec — always 0 for any sub-second timeout — so
        // the EINVAL range check never fired and sub-second waits collapsed to
        // an immediate EAGAIN. amd64 must always read the 64-bit layout.
        bool read64 = timeout_time64 || guest_abi_is_64bit(current->abi);
        if (read64) {
            struct timespec64_ fake_timeout;
            if (user_get(timeout_addr, fake_timeout))
                return _EFAULT;
            timeout.tv_sec = fake_timeout.sec;
            timeout.tv_nsec = timespec64_nsec_from_guest(fake_timeout.nsec);
        } else {
            struct timespec_ fake_timeout;
            if (user_get(timeout_addr, fake_timeout))
                return _EFAULT;
            timeout.tv_sec = fake_timeout.sec;
            timeout.tv_nsec = fake_timeout.nsec;
        }
        if (timeout.tv_sec < 0 || timeout.tv_nsec < 0 || timeout.tv_nsec >= 1000000000)
            return _EINVAL;
    }
    STRACE("sigtimedwait(%#llx, %#x, %#x) = ...\n", (long long) set, info_addr, timeout_addr);

    lock(&current->sighand->lock, 0);
    struct siginfo_ info;
    if (signal_take_next_locked(current, set, &info)) {
        unlock(&current->sighand->lock);
        if (info_addr != 0)
            if (siginfo_to_user(current, info_addr, &info))
                return _EFAULT;
        STRACE("done sigtimedwait immediate = %d\n", info.sig);
        return info.sig;
    }
    assert(current->waiting == 0);
    current->waiting = set;
    int err = 0;
    bool found = false;
    struct timespec deadline = {};
    if (timeout_addr != 0)
        deadline = timed_wait_deadline(timeout);
    TASK_MAY_BLOCK {
        // The signals waited for are blocked, so one that arrives does not count
        // as an interruption: each wakeup looks for one.
        do {
            if (timeout_addr != 0) {
                timeout = timespec_subtract(deadline, timespec_now(CLOCK_MONOTONIC));
                if (!timespec_positive(timeout))
                    timeout = (struct timespec) {0};
            }
            err = wait_for_blocked(&current->pause, &current->sighand->lock, timeout_addr == 0 ? NULL : &timeout);
            found = signal_take_next_locked(current, set, &info);
        } while (err == 0 && !found);
    }
    current->waiting = 0;

    // Whatever ended the wait, what was there has been taken, as Linux's
    // do_sigtimedwait dequeues once more after its timeout. A process signal
    // this thread was told to take as the timeout came would otherwise be
    // left queued with a thread that blocks it. The waited-for signals are
    // blocked again from here (Linux puts back real_blocked), so what the
    // thread cannot take any more goes to a sibling.
    group_pending_mask_changed_locked(task_wake_blocked(current) & ~set);
    unlock(&current->sighand->lock);
    signal_group_handoff();
    if (!found && err == _ETIMEDOUT) {
        STRACE("sigtimedwait timed out\n");
        return _EAGAIN;
    }
    if (!found) {
        if (timeout_addr != 0)
            timed_wait_interrupted(deadline);
        return _EINTR;
    }
    if (info_addr != 0)
        if (siginfo_to_user(current, info_addr, &info))
            return _EFAULT;
    STRACE("done sigtimedwait = %d\n", info.sig);
    return info.sig;
}

int_t sys_rt_sigtimedwait(addr_t set_addr, addr_t info_addr, addr_t timeout_addr, uint_t set_size) {
    return sys_rt_sigtimedwait_common(set_addr, info_addr, timeout_addr, set_size, false);
}

int_t sys_rt_sigtimedwait_guest(guest_addr_t set_addr, guest_addr_t info_addr, guest_addr_t timeout_addr, uint_t set_size) {
    return sys_rt_sigtimedwait_common(set_addr, info_addr, timeout_addr, set_size, false);
}

int_t sys_rt_sigtimedwait_time64(addr_t set_addr, addr_t info_addr, addr_t timeout_addr, uint_t set_size) {
    return sys_rt_sigtimedwait_common(set_addr, info_addr, timeout_addr, set_size, true);
}

// Linux's check_kill_permission. The credential rule is the obvious part; the
// exception is not, and it was missing entirely: SIGCONT may be sent to ANY
// process in the same SESSION whatever its credentials.
//
// That exception is what job control is built on. A shell that started a
// privileged job -- `sudo something`, or any setuid program -- keeps the
// stopped process in its own session but not under its own uid, so without it
// `fg` could not resume anything privileged, and kill_group inherited the same
// refusal for the whole process group.
bool may_signal_task(struct task *task, dword_t sig) {
    if (!landlock_may_signal(task))
        return false;
    if (current_capable(CAP_KILL_))
        return true;
    // CAP_KILL held in a user namespace reaches the tasks in that namespace.
    // (Only the pointers are compared: the target's namespace is its own to
    // let go of.)
    if (current->user_ns != NULL && task->user_ns == current->user_ns &&
            ns_capable(current->user_ns, CAP_KILL_))
        return true;
    // A thread signalling its own process never needs a credential check.
    if (task->tgid == current->tgid)
        return true;
    if (current->uid == task->uid || current->uid == task->suid ||
            current->euid == task->uid || current->euid == task->suid)
        return true;
    if (sig == SIGCONT_) {
        lock(&task->group->lock, 0);
        pid_t_ target_sid = task->group->sid;
        unlock(&task->group->lock);
        // A target with no session is reachable too, as in Linux.
        if (target_sid == 0 || target_sid == current->group->sid)
            return true;
    }
    return false;
}

// A signal from userspace to `task`, after the permission check: to its
// process when `process` (kill, sigqueue, pidfd_send_signal), otherwise to the
// thread itself (tkill, tgkill, rt_tgsigqueueinfo).
//
// A process's signal waits on the process's queue, as on Linux, where any of
// its threads can see it and take it (send_signal_to_process), and one thread
// that can take it is told -- `task`, the thread the pid names, if it can. It
// used to be put on the queue of one thread chosen as it was sent: a thread
// sigwaiting for it, else one that did not block it, else `task`. No other
// thread looks at that queue. Measured on alpine-amd64-test against Linux 6.12,
// with every thread blocking the signal and kill(getpid()) sending it: a
// worker's sigtimedwait started afterwards waited out its whole timeout, and a
// worker's sigpending and signalfd did not see the signal, where Linux finds
// it at once; a worker that then unblocked it did not take it. mariadbd and
// most sysv daemons take their signals in a sigwait thread, which is between
// calls whenever it is handling the last one. And with the thread's own
// signals: kill(getpid(), SIGUSR1) and raise(SIGUSR2) ran SIGUSR2's handler
// first, where Linux, taking the thread's own queue first, runs SIGUSR1's.
//
// A first attempt at this, in August 2026, hung signal_restart,
// signal_stop_cont and process_conformance: the process's path lacked what
// send_signal does for SIGCONT and the stop signals. It has both now:
// signal_prepare_stop_cont, on every queue of the process, and
// signal_resume_group.
// A realtime signal that is not kill()'s own -- sigqueue's, tkill's and
// tgkill's, anything whose si_code is not SI_USER -- is refused with EAGAIN
// when the receiver's queue is at its RLIMIT_SIGPENDING: Linux's
// send_signal_locked, TRACE_SIGNAL_OVERFLOW_FAIL. Measured on 6.12 with a
// limit of 8 and the queue full: sigqueue, tkill and tgkill of a realtime
// signal EAGAIN and it is not pending; kill of one, and tgkill or sigqueue of
// a standard one, 0 and pending; sigqueue of an ignored one 0. Asked before
// the send rather than as part of it, so a send racing another can find room
// gone; the queue is bounded all the same (signal_enqueue_locked).
static bool signal_send_refused_full(struct task *task, int sig, const struct siginfo_ *info) {
    if (sig <= 0 || sig >= NUM_SIGS || !signal_is_realtime(sig) || info->code == SI_USER_)
        return false;
    struct sighand *sighand = task->sighand;
    if (sighand == NULL || task->zombie || task->exiting)
        return false;
    lock(&sighand->lock, 0);
    bool ignored = signal_action(sighand, sig) == SIGNAL_IGNORE &&
        !signal_traced_not_ignored(task, sig) &&
        !sigset_has(task->blocked | task->waiting, sig);
    bool full = !ignored && signal_queue_full_locked(task, sighand, signal_queue_limit(task));
    unlock(&sighand->lock);
    return full;
}

static int signal_send_checked(struct task *task, dword_t sig, struct siginfo_ info,
        bool process) {
    // FIXME: Need to check references to kernel here to be sure they are zero
    // (Whether the sender's pid namespace can see the task is not asked: a
    // lookup by number already confines that, and what is reached some other
    // way -- a member outside of a process group that spans namespaces -- is
    // signalled as the credentials allow, as group_send_sig_info does.)
    if (!may_signal_task(task, sig))
        return _EPERM;
    // The init of the sender's own pid namespace takes from inside only the
    // signals it has a handler for: nothing in a namespace can kill or stop
    // what the namespace hangs from (Linux's SIGNAL_UNKILLABLE) -- the init
    // itself included, whose `kill -9 $$` does nothing.
    if (sig != 0 && task_is_init_seen_from_inside(task)) {
        struct sighand *sighand = task->sighand;
        bool handled = false;
        if (sighand != NULL && sig != SIGKILL_ && sig != SIGSTOP_) {
            lock(&sighand->lock, 0);
            handled = signal_action(sighand, (int) sig) == SIGNAL_CALL_HANDLER;
            unlock(&sighand->lock);
        }
        if (!handled)
            return 0;
    }
    // The sender: its number in its own pid namespace (task_tgid_vnr, which
    // prepare_kill_siginfo puts there), or 0 for a receiver that cannot see
    // it -- the one change send_signal_locked makes. Not translated into the
    // receiver's numbers: from a namespace below, Linux 6.12 delivers the
    // sender's own number (tests/manual/pidns_basic.c, "a group signal").
    if (info.kill.pid == current->tgid)
        info.kill.pid = task->pid_ns == NULL || pid_ns_in(current->pid_ns, task->pid_ns) ?
            current_pid_shown(current->tgid) : 0;
    if (signal_send_refused_full(task, (int) sig, &info))
        return _EAGAIN;
    if (process) {
        send_signal_to_process(task, (int) sig, info);
    } else {
        signal_prepare_stop_cont_threads(task, (int) sig);
        send_signal(task, (int) sig, info);
    }
    return 0;
}

// What kill(2), tkill(2) and tgkill(2) send. kill reports SI_USER and the other
// two SI_TKILL; a handler that inspects si_code must see the right one -- glibc
// raise() routes through tgkill, so this is common.
//
// The sender is a PROCESS, whichever of its threads sends: Linux's
// prepare_kill_siginfo gives si_pid task_tgid_vnr(current), for tkill and
// tgkill too. This gave the sending thread's id, which is its process's only
// when the main thread sends -- so a signal from any other thread named a pid
// no process had, and a program that answers si_pid, or checks it against the
// child it forked, answered nobody.
static struct siginfo_ kill_siginfo(int si_code) {
    return (struct siginfo_) {
        .code = si_code,
        .kill.pid = current->tgid,
        .kill.uid = current->uid,
    };
}

int signal_kill_process(struct task *task, dword_t sig, int si_code) {
    return signal_send_checked(task, sig, kill_siginfo(si_code), true);
}

// A signal to the task `pid` names -- to its process when `process`, to the
// thread itself otherwise -- which must be in the process `tgid` when that is
// not 0. What kill, tkill, tgkill, rt_sigqueueinfo and rt_tgsigqueueinfo do
// once they know what to send.
static int signal_send_to_pid(pid_t_ pid, pid_t_ tgid, dword_t sig, struct siginfo_ info,
        bool process) {
    complex_lockt(&pids_lock, 0);
    struct task *task = pid_get_task_zombie(pid);
    if (task == NULL || (tgid != 0 && task->tgid != current_pid_global(tgid))) {
        unlock(&pids_lock);
        return _ESRCH;
    }
    // Only a pid that names something is asked about the signal, as on Linux:
    // an invalid signal to a pid nobody has is ESRCH.
    if (sig >= NUM_SIGS) {
        unlock(&pids_lock);
        return _EINVAL;
    }

    // An exited-but-unreaped (zombie) task still exists for kill() on
    // Linux: the signal is discarded but the call returns 0, not ESRCH.
    // stress-ng does kill(child, SIGKILL) right after the child exits,
    // before wait4() reaps it. rt_sigqueueinfo and rt_tgsigqueueinfo say 0
    // for one too; they said ESRCH.
    if (task->zombie) {
        unlock(&pids_lock);
        return 0;
    }

    // To the process the pid names, through the thread it names -- which
    // may have exited, the leader of a process whose main thread left with
    // pthread_exit, and whose signal a thread still running then takes.
    task_ref_cnt_mod(task, 1);
    unlock(&pids_lock);
    int err = signal_send_checked(task, sig, info, process);
    task_ref_cnt_mod(task, -1);
    return err;
}

struct kill_target {
    struct task *task;
};

// `pgid` is the caller's pid namespace's number for the group, or with
// `machine` the machine's: a process's own group need not have a number where
// the process is (kernel/pid_ns.h).
static int kill_group(pid_t_ pgid, bool machine, dword_t sig, int si_code) {
    struct kill_target stack_targets[32];
    struct kill_target *targets = stack_targets;
    size_t target_cap = sizeof(stack_targets) / sizeof(stack_targets[0]);
    size_t target_count = 0;
    struct pid *pid = (machine ? pid_get_global(pgid) : pid_get(pgid));
    if (pid == NULL) {
        unlock(&pids_lock);
        return _ESRCH;
    }
retry:
    target_count = 0;
    size_t needed = 0;
    struct tgroup *tgroup;
    list_for_each_entry(&pid->pgroup, tgroup, pgroup)
        needed++;
    if (needed > target_cap) {
        unlock(&pids_lock);
        if (targets != stack_targets)
            free(targets);
        targets = malloc(sizeof(*targets) * needed);
        if (targets == NULL)
            return _ENOMEM;
        target_cap = needed;

        complex_lockt(&pids_lock, 0);
        pid = (machine ? pid_get_global(pgid) : pid_get(pgid));
        if (pid == NULL) {
            unlock(&pids_lock);
            free(targets);
            return _ESRCH;
        }
        goto retry;
    }

    // Zombie/exiting members count as successfully signaled on Linux (the
    // signal is just discarded), same as do_kill's single-pid case. Without
    // this, kill(-pgid) on a group whose members all just exited returned
    // EPERM -- nix hits exactly that killing a finished builder's group,
    // and reported "killing process N: Operation not permitted" for every
    // channel unpack that won the race.
    //
    // A leader that is a corpse is not a process that is gone: its other
    // threads may run on, and the leader stays registered until the last of
    // them exits. Each process is sent the signal through its leader, as
    // Linux's kill_pgrp does, and it waits on the process's queue for a
    // thread that can take it (signal_kill_process).
    size_t skipped = 0;
    list_for_each_entry(&pid->pgroup, tgroup, pgroup) {
        if (tgroup->leader == NULL || !tgroup_live_locked(tgroup)) {
            skipped++;
            continue;
        }
        task_ref_cnt_mod(tgroup->leader, 1);
        targets[target_count++] = (struct kill_target) {.task = tgroup->leader};
    }
    unlock(&pids_lock);

    if (target_count == 0 && skipped == 0) {
        // The pid exists but no process group hangs off it: no such pgroup.
        if (targets != stack_targets)
            free(targets);
        return _ESRCH;
    }

    // Done if any member took it, as Linux's __kill_pgrp_info has it. A
    // member the caller's pid namespace has no number for is signalled all
    // the same: a process's own group can be one from outside, with its
    // leader and other members there.
    int err = skipped > 0 ? 0 : _ESRCH;
    for (size_t i = 0; i < target_count; i++) {
        int kill_err = signal_kill_process(targets[i].task, sig, si_code);
        task_ref_cnt_mod(targets[i].task, -1);
        if (kill_err == 0)
            err = 0;
        else if (err != 0 && kill_err != _ESRCH)
            err = kill_err;
    }
    if (targets != stack_targets)
        free(targets);
    return err;
}

static int kill_everything(dword_t sig, int si_code) {
    struct kill_target stack_targets[64];
    struct kill_target *targets = stack_targets;
    size_t target_cap = sizeof(stack_targets) / sizeof(stack_targets[0]);
    size_t target_count = 0;

retry:
    target_count = 0;
    if (targets == NULL)
        return _ENOMEM;

    for (int i = 2; i < MAX_PID; i++) {
        struct task *task = pid_get_task_global(i);
        if (task == NULL || task->group == current->group || !task_is_leader(task))
            continue;
        // "Every process" is every process the caller can see, and not the
        // init of its pid namespace (kernel/pid_ns.h).
        if (!task_visible(task) || task_is_init_seen_from_inside(task))
            continue;
        if (target_count == target_cap) {
            unlock(&pids_lock);
            size_t new_cap = target_cap * 2;
            struct kill_target *new_targets = targets == stack_targets
                ? malloc(sizeof(*new_targets) * new_cap)
                : realloc(targets, sizeof(*new_targets) * new_cap);
            if (new_targets == NULL) {
                if (targets != stack_targets)
                    free(targets);
                return _ENOMEM;
            }
            if (targets == stack_targets)
                memcpy(new_targets, stack_targets, sizeof(stack_targets));
            targets = new_targets;
            target_cap = new_cap;
            complex_lockt(&pids_lock, 0);
            goto retry;
        }
        task_ref_cnt_mod(task, 1);
        targets[target_count++] = (struct kill_target) {.task = task};
    }
    unlock(&pids_lock);

    // Linux never reports EPERM for the broadcast form: kill(-1) returns 0
    // whenever at least one process was CONSIDERED -- even if every send was
    // denied -- and ESRCH only when nothing matched at all. Starting from
    // EPERM meant a caller with nothing to signal was told it lacked
    // permission, and one that legitimately could not signal a privileged
    // process was told the same thing about a broadcast that had worked.
    for (size_t i = 0; i < target_count; i++) {
        (void) signal_kill_process(targets[i].task, sig, si_code);
        task_ref_cnt_mod(targets[i].task, -1);
    }
    if (targets != stack_targets)
        free(targets);
    return target_count > 0 ? 0 : _ESRCH;
}

// si_code distinguishes the sender: SI_USER for kill(2), SI_TKILL for
// tkill/tgkill(2). Linux forces this on the receiving side, so we thread it
// down from the syscall entry point rather than letting kill_task assume SI_USER.
// kill(2) is PROCESS-directed, and waits on the process's queue for a thread
// that can take it; see signal_send_checked, and tests/manual/sigwait_kill.c
// for the daemon that could not be stopped while it did not. thread_directed
// distinguishes tkill/tgkill (deliver to THIS thread's private queue, which is
// their entire purpose) from kill (deliver to the process).
static int do_kill_common(pid_t_ pid, dword_t sig, pid_t_ tgid, int si_code,
                          bool thread_directed) {
    STRACE("kill(%d, %d)", pid, sig);
    if (sig >= NUM_SIGS)
        return _EINVAL;
    int err;
    if (pid == 0) {
        // "Every process in MY process group." Encoding that as a negative pid
        // and re-dispatching collided with the pid == -1 broadcast whenever the
        // caller's pgid was 1 -- the default for the top-level shell and
        // everything started under it -- so an ordinary kill(0, sig) signalled
        // every task in the guest, across every session and process group.
        // Dispatch the group directly so the broadcast stays reachable only
        // from a literal -1.
        lock(&current->group->lock, 0);
        pid_t_ pgid = current->group->pgid;
        unlock(&current->group->lock);
        complex_lockt(&pids_lock, 0);
        err = kill_group(pgid, true, sig, si_code);
    } else if (pid == -1) {
        complex_lockt(&pids_lock, 0);
        err = kill_everything(sig, si_code);
    } else if (pid < 0) {
        complex_lockt(&pids_lock, 0);
        err = kill_group(-pid, false, sig, si_code);
    } else {
        err = signal_send_to_pid(pid, tgid, sig, kill_siginfo(si_code), !thread_directed);
    }
    return err;
}

dword_t sys_kill(pid_t_ pid, dword_t sig) {
    return do_kill_common(pid, sig, 0, SI_USER_, false);
}
dword_t sys_tgkill(pid_t_ tgid, pid_t_ tid, dword_t sig) {
    if (tid <= 0 || tgid <= 0)
        return _EINVAL;
    return do_kill_common(tid, sig, tgid, SI_TKILL_, true);
}
dword_t sys_tkill(pid_t_ tid, dword_t sig) {
    if (tid <= 0)
        return _EINVAL;
    return do_kill_common(tid, sig, 0, SI_TKILL_, true);
}

dword_t sys_rt_sigqueueinfo(pid_t_ pid, dword_t sig, addr_t uinfo_addr) {
    return sys_rt_sigqueueinfo_guest(pid, sig, uinfo_addr);
}

// rt_sigqueueinfo(2) and rt_tgsigqueueinfo(2) send the caller's own siginfo as
// the caller wrote it, but for si_signo, which is the signal. sigqueue() fills
// in si_pid itself, with getpid(). A code below zero is a user's own and is
// taken on trust, sender and all. A code of zero or more says the kernel sent
// it, and SI_TKILL says tgkill did, both of which name the sender themselves:
// only a thread signalling itself may claim those (Linux's do_rt_sigqueueinfo
// and do_rt_tgsigqueueinfo). Itself means its own THREAD id, which Linux
// compares with task_pid_vnr(current), so a thread other than the main one is
// refused even when it names its own process.
//
// These replaced si_code with SI_QUEUE and si_pid with the sending thread's
// id, so sigqueue() from any thread but the main one named a pid no process
// had, and passed kill()'s code or the kernel's on to any process at all.
static int queueinfo_claim_checked(const struct siginfo_ *info, pid_t_ target) {
    if ((info->code >= 0 || info->code == SI_TKILL_) && current_pid_global(target) != current->pid)
        return _EPERM;
    return 0;
}

int signal_send_info(struct task *task, dword_t sig, guest_addr_t info_addr) {
    struct siginfo_ info = kill_siginfo(SI_USER_);
    if (info_addr != 0) {
        int err = siginfo_from_user(current, info_addr, &info);
        if (err < 0)
            return err;
        // Unlike rt_sigqueueinfo, which puts the signal there itself.
        if (info.sig != (int_t) sig)
            return _EINVAL;
        if ((info.code >= 0 || info.code == SI_TKILL_) && task != current)
            return _EPERM;
    }
    if (sig >= NUM_SIGS)
        return _EINVAL;
    // Ended and not yet waited for: there, and past taking any.
    return task->zombie ? 0 : signal_send_checked(task, sig, info, true);
}

dword_t sys_rt_sigqueueinfo_guest(pid_t_ pid, dword_t sig, guest_addr_t uinfo_addr) {
    struct siginfo_ info;
    int err = siginfo_from_user(current, uinfo_addr, &info);
    if (err < 0)
        return err;
    info.sig = (int_t) sig;
    err = queueinfo_claim_checked(&info, pid);
    if (err < 0)
        return err;
    // One process, never a group: no pid is zero or less, and Linux says
    // ESRCH. Signal 0 asks only whether the process is there and may be
    // signalled, as it does of kill().
    if (pid <= 0)
        return _ESRCH;

    // Process-directed, exactly as kill(2) is: Linux routes rt_sigqueueinfo
    // through kill_proc_info/group_send_sig_info, so any thread of the target
    // that can take the signal is a legitimate destination. Queueing straight
    // into the resolved task's private queue meant a sibling already parked in
    // sigwait()/sigtimedwait() -- the whole reason a program uses sigqueue --
    // waited out its timeout while the signal sat undeliverable beside it.
    return signal_send_to_pid(pid, 0, sig, info, true);
}

dword_t sys_rt_tgsigqueueinfo_guest(pid_t_ tgid, pid_t_ tid, dword_t sig, guest_addr_t uinfo_addr) {
    struct siginfo_ info;
    int err = siginfo_from_user(current, uinfo_addr, &info);
    if (err < 0)
        return err;
    info.sig = (int_t) sig;
    if (tgid <= 0 || tid <= 0)
        return _EINVAL;
    err = queueinfo_claim_checked(&info, tid);
    if (err < 0)
        return err;
    return signal_send_to_pid(tid, tgid, sig, info, false);
}

dword_t sys_rt_tgsigqueueinfo(pid_t_ tgid, pid_t_ tid, dword_t sig, addr_t uinfo_addr) {
    return sys_rt_tgsigqueueinfo_guest(tgid, tid, sig, uinfo_addr);
}
