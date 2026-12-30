// Part of kernel/signal.c, which #includes it here: waking a task, and queueing a signal on one.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

// What a signal interrupting a wait says about restarting the syscall the wait
// belongs to (signal_wait_interruption), for wake_waiting_task to record:
// whether an ERESTARTSYS call restarts, and whether even an ERESTARTNOHAND one
// does, because no handler runs.
struct wait_interruption {
    bool restart;
    bool nohand;
};

static bool wake_waiting_task(struct task *task, const struct wait_interruption *interruption) {
    checkpoint_lot_poke(task);
    pthread_mutex_lock(&task->waiting_cond_lock.m);
    task->waiting_cond_lock.owner = pthread_self();

    cond_t *waiting_cond = task->waiting_cond;
    lock_t *waiting_lock = task->waiting_lock;
    bool *waiting_interrupt_flag = task->waiting_interrupt_flag;
    bool interrupted_wait = waiting_interrupt_flag != NULL ||
        (waiting_cond != NULL && waiting_lock != NULL);
    // Record the interruption before anything below wakes the task, while
    // holding waiting_cond_lock proves it is still inside the wait: it cannot
    // leave without taking this lock to unpublish the wait, and wait_for looks
    // at wait_interrupted only after that.
    //
    // It used to be recorded after the wake, once the sender had its
    // sighand->lock back, and by then the woken task could be through its
    // restart decision, its handler and into its next syscall. The late
    // wait_interrupted then cut that syscall's wait short with no signal
    // pending, and only a restart record left over from the syscall before
    // hid it, by restarting the call. Once every syscall began by clearing
    // that record (signal_restart_state_clear), the EINTR reached the guest:
    // an eventfd read under 500 SA_RESTART signals a second failed with EINTR
    // 3 to 9 times in 5 seconds, where Linux never does. A counter on both
    // halves showed each late record followed by a wait that began with
    // wait_interrupted set and no signal pending.
    //
    // And only for a wait that will look at it. wait_for_ignore_signals --
    // a vfork parent's wait, a group stop, a ptrace stop -- never consumes
    // wait_interrupted, so the mark outlived it and ended the task's NEXT
    // wait instead. Measured: SIGUSR1, handled with SA_RESTART, arriving while
    // a vfork parent waited made the parent's next eventfd read fail with
    // EINTR at once, 10 times out of 10; Linux, never. The signal itself is
    // still pending when such a wait ends, so the next wait sees it anyway.
    bool records = waiting_interrupt_flag != NULL ||
        (waiting_cond != NULL && waiting_lock != NULL && task->waiting_interruptible);
    if (records && interruption != NULL) {
        __atomic_store_n(&task->restart_interrupted_syscall, interruption->restart, __ATOMIC_RELEASE);
        __atomic_store_n(&task->restart_interrupted_syscall_nohand, interruption->nohand, __ATOMIC_RELEASE);
        __atomic_store_n(&task->wait_interrupted, true, __ATOMIC_RELEASE);
    }
    if (waiting_interrupt_flag != NULL) {
        // Counts the bug in docs/TODO.md's pread_stack_thread_race entry
        // directly, instead of waiting for its ~1% fatal outcome: a stale
        // pointer here means this store lands in a frame that has already
        // returned, and one of those eventually lands on libpthread's live
        // cleanup record. With the wait_for fix in place this is never hit;
        // with ISH_WAITFLAG_LEAK=1 it fires constantly. It only counts -- the
        // store still happens, so the A/B's two arms differ in exactly one
        // thing.
        if (!futex_wait_flag_is_live(waiting_interrupt_flag)) {
            static _Atomic long stale;
            long n = atomic_fetch_add_explicit(&stale, 1, memory_order_relaxed);
            if (n < 3 || (n % 500) == 0)
                fprintf(stderr, "URGENT: wake_waiting_task storing through a STALE "
                        "waiting_interrupt_flag=%p (occurrence %ld)\n",
                        (void *) waiting_interrupt_flag, n + 1);
        }
        __atomic_store_n(waiting_interrupt_flag, true, __ATOMIC_RELEASE);
    }
    // The notify has to come after the task is in pthread_cond_wait, which the
    // waiter's own lock tells: it is held from before the wait is published until
    // the wait has begun.
    //
    // That lock and its condition belong to what is waited on, a pipe or an
    // eventfd, which may be freed as soon as the wait is over. They are there for
    // certain only while waiting_cond_lock is held and the wait is still
    // published, since the task cannot leave without unpublishing it. So this
    // never sleeps on the waiter's lock: that needs waiting_cond_lock let go (the
    // waiter takes it with its own lock held), and by the time the lock came, the
    // pipe could be gone. A shell reading `$(...)` has the child close the pipe
    // and send SIGCHLD at the same moment: the shell read the end of file, closed
    // the pipe and freed it, and the child then took a lock in memory that was by
    // now a translated block, leaving its thread ID in the block's links.
    for (unsigned tries = 0; waiting_cond != NULL && waiting_lock != NULL; tries++) {
        if (pthread_mutex_trylock(&waiting_lock->m) == 0) {
            notify(waiting_cond);
            pthread_mutex_unlock(&waiting_lock->m);
            break;
        }
        // The sender may hold that lock itself (pids_lock, when a child's end is
        // told to a parent in wait), and then the wait has begun.
        if (pthread_equal(waiting_lock->owner, pthread_self())) {
            notify(waiting_cond);
            break;
        }
        // Whoever has it needs a moment. The task may be the one, on its way in or
        // out, and needs waiting_cond_lock to get out.
        memset(&task->waiting_cond_lock.owner, 0, sizeof(task->waiting_cond_lock.owner));
        pthread_mutex_unlock(&task->waiting_cond_lock.m);
        if (tries < 20)
            sched_yield();
        else
            nanosleep(&(struct timespec) {.tv_nsec = tries < 100 ? 20000 : 200000}, NULL);
        pthread_mutex_lock(&task->waiting_cond_lock.m);
        task->waiting_cond_lock.owner = pthread_self();
        if (task->waiting_cond != waiting_cond || task->waiting_lock != waiting_lock)
            break;
    }

    memset(&task->waiting_cond_lock.owner, 0, sizeof(task->waiting_cond_lock.owner));
    pthread_mutex_unlock(&task->waiting_cond_lock.m);
    return interrupted_wait;
}

static guest_addr_t current_user_sp(struct task *task) {
    if (task->abi == GUEST_ABI_AMD64)
        return task->cpu.amd64_regs[amd64_rsp];
    if (task->abi == GUEST_ABI_ARM64)
        return task->cpu.arm64_sp;
    if (task->abi == GUEST_ABI_RISCV64)
        return task->cpu.riscv64_regs[riscv64_sp];
    if (task->abi == GUEST_ABI_PPC64)
        return task->cpu.ppc64_gpr[1];
    return task->cpu.esp;
}

struct signalfd_state {
    sigset_t_ mask;
};

struct signalfd_siginfo_ {
    dword_t signo;
    sdword_t sig_errno;
    sdword_t code;
    dword_t pid;
    dword_t uid;
    sdword_t fd;
    dword_t tid;
    dword_t band;
    dword_t overrun;
    dword_t trapno;
    sdword_t status;
    sdword_t sig_int;
    qword_t sig_ptr;
    qword_t utime;
    qword_t stime;
    qword_t addr;
    word_t addr_lsb;
    word_t __pad2;
    sdword_t syscall;
    qword_t call_addr;
    dword_t arch;
    byte_t __pad[28];
} __attribute__((packed));

static_assert(sizeof(struct signalfd_siginfo_) == 128, "signalfd siginfo layout mismatch");

static int signal_is_blockable(int sig) {
    return sig != SIGKILL_ && sig != SIGSTOP_;
}

static bool signal_is_realtime(int sig) {
    return sig > SIGSYS_ && sig < NUM_SIGS;
}

#define UNBLOCKABLE_MASK (sig_mask(SIGKILL_) | sig_mask(SIGSTOP_))

static bool signal_is_synchronous_trap(int sig) {
    switch (sig) {
        case SIGILL_:
        case SIGTRAP_:
        case SIGBUS_:
        case SIGFPE_:
        case SIGSEGV_:
        case SIGSYS_:
            return true;
        default:
            return false;
    }
}

// SIGNAL_* and this prototype live in signal.h: sys_clone_common's vfork wait
// needs to classify a pending signal too.
int signal_action(struct sighand *sighand, int sig) {
    if (signal_is_blockable(sig)) {
        struct sigaction_ *action = &sighand->action[sig];
        if (action->handler == SIG_IGN_)
            return SIGNAL_IGNORE;
        if (action->handler != SIG_DFL_)
            return SIGNAL_CALL_HANDLER;
    }

    switch (sig) {
        // Linux defaults SIGURG to ignore; it arrives with out-of-band TCP
        // data, so defaulting it to kill terminates innocent network users.
        // Linux's default-ignore set is exactly SIGCHLD, SIGCONT, SIGURG and
        // SIGWINCH. SIGURG is here for the reason below; SIGIO is NOT --
        // Linux terminates on it, and treating it as ignored meant a process
        // that had asked for async I/O notification and then failed to handle
        // it kept running as if nothing had happened, where every Linux would
        // have killed it. Nothing in this kernel raises SIGIO on its own; it
        // only arrives when the guest set it up with F_SETOWN/FASYNC.
        case SIGCONT_: case SIGCHLD_: case SIGURG_:
        case SIGWINCH_:
            return SIGNAL_IGNORE;

        case SIGSTOP_: case SIGTSTP_: case SIGTTIN_: case SIGTTOU_:
            return SIGNAL_STOP;

        default:
            return SIGNAL_KILL;
    }
}

// The first process of a pid namespace is ended and stopped by no signal's default
// action, whoever sent it (Linux's SIGNAL_UNKILLABLE): `docker stop` of a container
// that runs a plain `sleep` waits its ten seconds, and then sends SIGKILL. That and
// SIGSTOP do reach it, from outside (signal_send_checked). So does a fault of its
// own. Call with sighand->lock held.
static bool signal_init_ignores(struct task *task, struct sighand *sighand, int sig,
        const struct siginfo_ *info) {
    struct pid_namespace *ns = task->pid_ns;
    if (ns == NULL || task->tgid != atomic_load(&ns->init_pid) || sig == SIGKILL_ || sig == SIGSTOP_)
        return false;
    const sigset_t_ faults = sig_mask(SIGILL_) | sig_mask(SIGTRAP_) | sig_mask(SIGFPE_) |
        sig_mask(SIGSEGV_) | sig_mask(SIGBUS_) | sig_mask(SIGSYS_);
    if (sigset_has(faults, sig) && info->code > 0)
        return false;
    int action = signal_action(sighand, sig);
    return action == SIGNAL_KILL || action == SIGNAL_STOP;
}

// Wake a sibling blocked in poll_wait by its bell, in addition to the SIGUSR1
// poke. SIGUSR1 is shared with the TLB/quiesce shootdown poke and does not
// queue, so under load the guest-signal SIGUSR1 can be coalesced with a poke or
// land in a window where it has no effect, leaving real_poll_wait to run to its
// timeout and return 0 instead of EINTR. A bell stays rung: it makes the host
// wait return so the poll loop re-checks pending. It is read under the target's
// sighand->lock (held by our caller); the wait clears it under the same lock
// before it can be closed, so it is never stale.
static void poll_notify_poke(int bell) {
    if (bell >= 0)
        poll_bell_ring(bell);
}

// Discard every pending instance of the signals in `mask` from one queue --
// both the bitmask bits and any queued sigqueue entries (a signal lives in
// both, see deliver_signal_unlocked_locked / signal_take_next_locked): a
// task's own queue and pending set, or the process's (sighand->queue and
// ->pending). Caller holds the sighand->lock that protects them.
static void signal_flush_queue_locked(struct list *queue, sigset_t_ *pending, sigset_t_ mask) {
    struct sigqueue *sigqueue, *tmp;
    list_for_each_entry_safe(queue, sigqueue, tmp, queue) {
        if (sigset_has(mask, sigqueue->info.sig)) {
            list_remove(&sigqueue->queue);
            free(sigqueue);
        }
    }
    *pending &= ~mask;
}

// Drop `mask` from what is pending for `task`, its own and its process's.
// For a native exec stand-in (kernel/native_libc.c), which has handed these
// on to the program it stands in for and must not act on them itself.
void signal_discard_pending(struct task *task, sigset_t_ mask) {
    lock(&task->sighand->lock, 0);
    signal_flush_queue_locked(&task->sighand->queue, &task->sighand->pending, mask);
    signal_flush_queue_locked(&task->queue, &task->pending, mask);
    unlock(&task->sighand->lock);
}

#define SIGNAL_STOP_MASK (sig_mask(SIGSTOP_) | sig_mask(SIGTSTP_) | \
        sig_mask(SIGTTIN_) | sig_mask(SIGTTOU_))

// What generating `sig` cancels, if it is a stop or continue signal.
static sigset_t_ signal_stop_cont_cancels(int sig) {
    if (sig == SIGCONT_)
        return SIGNAL_STOP_MASK;
    if (sig > 0 && sig < NUM_SIGS && sigset_has(SIGNAL_STOP_MASK, sig))
        return sig_mask(SIGCONT_);
    return 0;
}

// Linux prepare_signal() semantics: generating a continue (SIGCONT) or a stop
// (SIGSTOP/SIGTSTP/SIGTTIN/SIGTTOU) signal mutually cancels the other kind that
// is still pending, at generation time -- on the process's queue and on every
// thread's own, whichever of them it is sent to. Without this a rapid
// SIGSTOP-then-SIGCONT pair races: the SIGCONT lifts group->stopped and wakes
// the group-stop wait (kernel/calls.c), but the still-queued SIGSTOP is then
// processed, sets group->stopped again, and the task blocks forever in the
// group-stop wait_for_ignore_signals() with no further SIGCONT coming. This
// intermittently wedged stress-ng --schedmix, which hammers its children with
// interleaved SIGSTOP/SIGCONT.
//
// The process's queue and `task`'s own, and the own queues of `members`, the
// process's threads (group_snapshot_take). send_signal is called with
// pids_lock held and so has no snapshot to pass: a stop or continue signal it
// sends leaves the other kind on the queues of threads it was not sent to.
// Only the kernel sends one that way -- ptrace's SIGSTOP, a resume's signal --
// and tkill, tgkill and rt_tgsigqueueinfo reach every thread
// (signal_prepare_stop_cont_threads). This cancelled on the target's own queue
// alone, which since kill() queues on the process is rarely where the other
// kind waits. Caller holds sighand->lock.
static void signal_prepare_stop_cont(struct sighand *sighand, struct task *task, int sig,
        struct task **members, size_t count) {
    sigset_t_ cancels = signal_stop_cont_cancels(sig);
    if (cancels == 0)
        return;
    signal_flush_queue_locked(&sighand->queue, &sighand->pending, cancels);
    if (task != NULL)
        signal_flush_queue_locked(&task->queue, &task->pending, cancels);
    for (size_t i = 0; i < count; i++) {
        if (members[i] != task)
            signal_flush_queue_locked(&members[i]->queue, &members[i]->pending, cancels);
    }
}

// Poke `task` so it re-checks pending signals: send SIGUSR1, poke its poll
// bell, poke the JIT if it's spinning in guest code, and wake any
// pthread_cond it's parked in. Caller holds `sighand->lock` (either `task`'s
// own sighand, or -- for a process-directed signal -- the shared sighand of
// `task`'s whole thread group) and gets it back on return; the lock is only
// dropped around wake_waiting_task, which must not be called while holding it
// (see the AB-BA comment on signalfd_wakeup_task above).
// Drop every wake poke to tasks whose comm starts with this, simulating a lost
// poke for a test, so the recovery paths that exist for one (fs/poll.c's cap
// and unwedge, kernel/time.c's sleep slices) can be watched working.
// tests/manual/wake_poke_lost.c is the reader. The real fault this stood in
// for -- another thread's siglongjmp blocking SIGUSR1 in every thread, see
// util/sync.h -- is fixed, and tests/manual/wake_mask_isolation.c provokes it
// directly.
//
// Deliberately narrow: a comm PREFIX, never all tasks. Set it to something
// broad and the guest stops responding to signals, which is the fault, not a
// test of it.
static bool wake_poke_dropped_for(const struct task *task) {
    static const char *prefix = NULL;
    static int looked_up = 0;
    if (!looked_up) {
        prefix = getenv("ISH_TEST_LOSE_WAKE_POKES");
        looked_up = 1;
    }
    if (prefix == NULL || *prefix == '\0' || task == NULL)
        return false;
    return strncmp(task->comm, prefix, strlen(prefix)) == 0;
}

static bool signal_restart_decided_at_delivery(struct task *task, int sig);

// Whether `sig` interrupting one of `task`'s syscalls restarts it even as an
// ERESTARTNOHAND call -- poll, select, nanosleep, sigsuspend -- which only a
// handler running may end. That is, whether its delivery runs no handler.
//
// A job-control stop is not an interruption: Linux parks the task inside the
// wait and resumes it on SIGCONT. Nor is a signal the task ignores, with
// SIG_IGN or by default like SIGCHLD: get_signal() dequeues it, discards it
// and finds nothing to deliver, and the call restarts. Until it is delivered,
// the same goes for any signal a tracer sees first: see
// signal_restart_decided_at_delivery.
//
// An ignored signal used to count as an interruption, and it is not rare: a
// child's SIGCHLD is queued whenever the thread that forked it blocks it, as
// musl's fork() and pthread_exit() block every signal while they run, and the
// queued signal wakes another thread of the process to discard it (every
// other thread, until deliver_signal_to_group_locked told just one). Each
// failed its wait with EINTR where Linux carries on -- a nanosleep, a poll, a
// futex, a wait4, sigsuspend.
//
// Callers keep out a signal the native shim holds a handler for: its
// disposition here is only a placeholder. Call with sighand->lock held.
static bool signal_restarts_nohand(struct task *task, struct sighand *sighand, int sig) {
    int action = signal_action(sighand, sig);
    return action == SIGNAL_STOP || action == SIGNAL_IGNORE ||
        signal_restart_decided_at_delivery(task, sig);
}

// What `sig` interrupting one of `task`'s waits says about restarting the
// syscall the wait belongs to. Call with sighand->lock held: it reads the
// disposition.
static struct wait_interruption signal_wait_interruption(struct task *task,
        struct sighand *sighand, int sig) {
    // Only a handler actually running can turn a wait into a guest-visible
    // EINTR, which is why even the interfaces SA_RESTART cannot rescue (poll,
    // select) resume when no handler runs: see signal_restarts_nohand.
    //
    // sighand->action is not the truth for a signal the native shim is holding
    // a handler for -- what sits there is the SIG_DFL placeholder
    // nlibc_set_disposition left behind, so a native program's own SIGTSTP
    // handler would read as SIGNAL_STOP here and park a poll() that Linux
    // interrupts. For those the shim's recorded flags are the answer, and a
    // handler is always what runs, so `nohand` is false by construction.
    bool held = sigset_has(__atomic_load_n(&task->native_held, __ATOMIC_ACQUIRE), sig);
    bool nohand = !held && signal_restarts_nohand(task, sighand, sig);
    bool restart = held
        ? sigset_has(__atomic_load_n(&task->native_restart, __ATOMIC_ACQUIRE), sig)
        : (nohand || (signal_action(sighand, sig) == SIGNAL_CALL_HANDLER &&
            !!(sighand->action[sig].flags & SA_RESTART_)));
    return (struct wait_interruption) {.restart = restart, .nohand = nohand};
}

static void signal_wake_task(struct task *task, struct sighand *sighand, int sig) {
    // Worked out now, while sighand->lock is held; the wake below drops it.
    struct wait_interruption interruption = signal_wait_interruption(task, sighand, sig);
    if (task == current) {
        wake_waiting_task(task, &interruption);
        return;
    }

    if (wake_poke_dropped_for(task))
        return;   // as if every poke below had been swallowed

    // Nothing to break out of yet, and nobody to poke. Until task_start a
    // task's `thread` is its PARENT's, copied by task_create_ -- or, for pid 1
    // in the app, nothing at all until the entry point starts it -- so the
    // pokes below would land on another thread, or hand pthread_kill a thread
    // that is not there, which is undefined. A checkpoint restore makes this
    // ordinary rather than rare: it re-arms a process's timers before the app
    // has started pid 1, and one already due fires at once. The signal is
    // queued; the task's first pass through the emulator takes it, and the
    // poke of its own cpu_state makes that pass come at once.
    if (!atomic_load_explicit(&task->host_thread_started, memory_order_acquire)) {
        if (task->cpu.poked_ptr)
            cpu_poke(&task->cpu);
        return;
    }

    int wake_err = pthread_kill(task->thread, SIGUSR1);
    // Second, independent poke. The SIGUSR1 above was not reliable: on Darwin it
    // was intermittently left blocked and pending in the target thread's own
    // mask with sigusr1_handler never running, after which that thread was deaf
    // to every later SIGUSR1. (The cause was another thread's siglongjmp, which
    // on Darwin sets every thread's mask -- fixed in util/sync.h; this stays as
    // the second way in.) A target parked in a host syscall then finishes the
    // syscall on its own schedule and never reaches the checkpoint where
    // receive_signals() would act -- which is how a `sleep 30` could ignore a
    // pending SIGKILL and exit normally 30 seconds later. SIGUSR2 is delivered
    // fine at the moment SIGUSR1 is swallowed (measured), and all it has to do
    // is EINTR the host call. See sigusr2_handler in util/sync.c.
    //
    // A DEBUGGER WILL HALT ON THIS unless told not to. Anyone who had already
    // silenced SIGUSR1 suddenly finds the app stopping on every wake instead,
    // which looks like a new hang rather than a new signal. ish-gdb.gdb and
    // ish-lldb.lldbinit in the repo root silence both.
    pthread_kill(task->thread, SIGUSR2);
    // Robustly wake a sibling parked in poll/select/epoll: the SIGUSR1 above
    // can be lost in TLB-poke noise, but a ring of its bell cannot.
    poll_notify_poke(task->poll_bell);
    if ((sig == SIGKILL_ || sig == SIGABRT_) &&
            (amd64_trace_is_lineage_tgid(task->tgid) ||
             (current != NULL && amd64_trace_is_lineage_tgid(current->tgid)))) {
        printk("tracked signal wake: sender=%d sender_tgid=%d sig=%d target=%d target_tgid=%d abi=%d wake_err=%d exiting=%d io_block=%d pending=%#llx blocked=%#llx\n",
               current != NULL ? current->pid : -1,
               current != NULL ? current->tgid : -1,
               sig, task->pid, task->tgid, task->abi, wake_err,
               task->exiting, task->io_block,
               (unsigned long long) task->pending,
               (unsigned long long) task->blocked);
    }
    if (task->cpu.poked_ptr)
        cpu_poke(&task->cpu);

    // Wake pthread condition waiters without keeping sighand->lock held.
    // If the waiter is between publishing waiting_cond and entering
    // pthread_cond_wait(), retry briefly for its lock handoff so the wake
    // is not lost. This avoids global timed polling in wait_for().
    //
    // sighand->lock is genuinely, fully unlocked for the duration of this
    // release -- deliver_signal_unlocked_locked/deliver_signal_to_group_locked
    // can now call this concurrently for the same sighand (a burst of
    // simultaneous exits each raising SIGCHLD to the same parent, each
    // wanting its own wake attempt -- see the "already_pending" comments on
    // those two functions), and two such calls both reaching this exact
    // unlock/relock dance at once would race the same non-recursive
    // pthread_mutex_t: undefined behavior, and able to corrupt sighand->lock
    // for good, wedging every future signal delivery to this whole group.
    // wake_lock (acquired only while sighand->lock is NOT held, so it can
    // never nest with it and reintroduce an ABBA hazard) serializes this
    // dance so at most one thread is ever mid-wake for a given sighand.
    memset(&sighand->lock.owner, 0, sizeof(sighand->lock.owner));
    pthread_mutex_unlock(&sighand->lock.m);
    lock(&sighand->wake_lock, 0);
    wake_waiting_task(task, &interruption);
    unlock(&sighand->wake_lock);
    pthread_mutex_lock(&sighand->lock.m);
    sighand->lock.owner = pthread_self();
}

// Wake a task out of whatever it is blocked in, with no signal involved.
//
// For kernel/checkpoint.c's freezer. It is signal_wake_task's body without the
// signal: the same two pokes, for the same reason -- pthread_kill(SIGUSR1) to
// break a HOST syscall, and wake_waiting_task to break a wait parked on a
// cond_t. Neither alone is enough (see the note above about Darwin swallowing
// SIGUSR1), and a freeze that misses one task is a freeze that does not
// happen.
//
// No sighand lock: this takes none of the group's locks and delivers nothing,
// so it cannot be the ABBA hazard signal_wake_task has to dance around.
void task_wake_for_freeze(struct task *task) {
    if (task == NULL || task == current)
        return;
    // A task with no live host thread must not be poked. pthread_kill on a
    // pthread_t whose thread has exited is UNDEFINED, not a no-op -- and a
    // freezer walks a snapshot, which holds the struct task alive but says
    // nothing about the thread behind it. A `sleep` that finished between the
    // snapshot and the wake took the whole app down here, silently and
    // instantly, which read as "the wake never returned".
    //
    // host_thread_started is the flag task_start sets once the thread really
    // exists; zombie and exiting cover the other end of its life.
    if (!atomic_load_explicit(&task->host_thread_started, memory_order_acquire) ||
            task->zombie || task->exiting ||
            atomic_load_explicit(&task->exit_finished, memory_order_acquire))
        return;
    // ISH_CHECKPOINT_LOSE_WAKES=1: every wake below is lost, and the freeze is
    // announced only by ckpt_freeze_wanted. On macOS these wakes land, so a
    // blocking path that relies on them freezes on the CLI and refuses on a
    // device, where they can be lost. With this set the CLI fails the same way,
    // so such a path can be found and its fix proven where it can be run.
    static int lose_wakes = -1;
    if (lose_wakes < 0) {
        const char *v = getenv("ISH_CHECKPOINT_LOSE_WAKES");
        lose_wakes = v != NULL && v[0] != '\0' && v[0] != '0';
    }
    if (lose_wakes)
        return;
    __atomic_store_n(&task->wait_interrupted, true, __ATOMIC_RELEASE);
    pthread_kill(task->thread, SIGUSR1);
    cpu_poke(&task->cpu);
    if (task->sighand != NULL) {
        lock(&task->sighand->wake_lock, 0);
        wake_waiting_task(task, NULL);
        unlock(&task->sighand->wake_lock);
    }
}

// Wake a task that now owes its tracer a PTRACE_EVENT_STOP (ptrace.trap_stop),
// so that it reaches the checkpoint where it stops -- out of guest code, a host
// call or a cond_t wait, as a signal would get it out of them.
//
// The pokes signal_wake_task makes, and nothing that depends on a signal: no
// restart record and no wait_interrupted. The waits it breaks find
// task_trap_stop_pending where they look for a pending signal, and the restart
// predicates ask the flag directly -- a stop runs no handler, so the syscall
// restarts. Not signal_wake_task itself, whose work is decided by the signal it
// is given, and there is none.
//
// The caller holds a reference on `task` and on `sighand`, taken under
// pids_lock -- do_exit clears ->sighand under that lock and releases it after
// -- and holds no lock now, since the wake can block on the lock the task is
// waiting under.
void task_wake_for_ptrace_trap(struct task *task, struct sighand *sighand) {
    lock(&sighand->lock, 0);
    // Until task_start, task->thread is still the parent's pthread; a task
    // that has not run yet looks for the flag before its first instruction
    // (task_thread). One on its way out has nothing left to stop for, and
    // poking a thread that has exited is undefined.
    bool live = atomic_load_explicit(&task->host_thread_started, memory_order_acquire) &&
        !task->zombie && !task->exiting &&
        !atomic_load_explicit(&task->exit_finished, memory_order_acquire);
    if (live) {
        // A host call, both pokes: see signal_wake_task for why one is not
        // enough. The bell is read under sighand->lock.
        pthread_kill(task->thread, SIGUSR1);
        pthread_kill(task->thread, SIGUSR2);
        poll_notify_poke(task->poll_bell);
        // Guest code.
        if (task->cpu.poked_ptr)
            cpu_poke(&task->cpu);
    }
    unlock(&sighand->lock);
    if (live) {
        // A cond_t wait. Without sighand->lock, as signal_wake_task does it.
        lock(&sighand->wake_lock, 0);
        wake_waiting_task(task, NULL);
        unlock(&sighand->wake_lock);
    }
}

// Whether a signal that interrupted a syscall can say yet if that syscall
// restarts. Its disposition normally does -- a handler with SA_RESTART restarts
// it, one without gives EINTR, a stop restarts it -- but not for a signal a
// tracer sees first.
//
// (PTRACE_INTERRUPT was the other kind while it queued a real SIGTRAP: read by
// SIGTRAP's disposition, terminate, it meant "no restart", and a read() blocked
// on a pipe failed with EINTR once the tracer resumed it, 10 runs out of 10,
// where Linux 6.12 restarted it 10 out of 10. The interrupt is now
// ptrace.trap_stop, a flag with no disposition at all, and the restart
// predicates answer for it with task_trap_stop_pending.)
//
// A signal a tracer sees first. receive_signals turns it into a
// signal-delivery-stop, and the tracer chooses what happens next. Resumed with
// no signal, nothing is delivered and Linux restarts the call -- that is gdb's
// ^C and `continue` on a program waiting for input, and AOK failed the read.
// Injected, its handler runs, and the call restarts only if that handler allows
// it. So both say "restart" here, and receive_signal cancels the restart if a
// handler that does not allow it runs first: Linux's rule, applied where Linux
// applies it, in handle_signal. SIGKILL is never stopped for, and neither is a
// signal the tracer already chose to deliver (ptrace.deliver_sig); their
// dispositions still decide.
//
// Measured before this, on Linux 6.12 and an arm64 Devuan guest, with the call
// blocked and then stopped by PTRACE_INTERRUPT or by a SIGUSR1 or SIGINT the
// tracer resumed without: read, recv, accept, open of a FIFO, a write to a full
// pipe, eventfd, waitpid, waitid, futex, F_SETLKW, poll, select, nanosleep and
// clock_nanosleep all carried on under Linux and all failed with EINTR under
// AOK. epoll_wait and sigtimedwait fail with EINTR on both, and still do here:
// they never restart.
//
// Callers exclude a signal the native shim holds a handler for. receive_signals
// never dequeues one, so no tracer ever sees it.
static bool signal_restart_decided_at_delivery(struct task *task, int sig) {
    return signal_stops_for_tracer(task, sig);
}

bool signal_stops_for_tracer(struct task *task, int sig) {
    return task->ptrace.traced && sig != SIGKILL_ && sig != task->ptrace.deliver_sig;
}

// See kernel/signal.h.
bool signal_fatal_pending(void) {
    // Not waited for: the caller waits for something with a lock of its own
    // held (is_signal_pending, util/sync.c).
    bool held = trylock(&current->sighand->lock) == 0;
    sigset_t_ pending = (__atomic_load_n(&current->pending, __ATOMIC_ACQUIRE) | task_group_pending(current)) &
        ~current->blocked;
    bool fatal = false;
    // sigset_has() asserts 1 <= sig < NUM_SIGS (64), so this covers every
    // signal that can be represented in the mask.
    for (int sig = 1; sig <= 63 && !fatal; sig++)
        fatal = sigset_has(pending, sig) && signal_action(current->sighand, sig) == SIGNAL_KILL &&
            !signal_stops_for_tracer(current, sig);
    if (held)
        unlock(&current->sighand->lock);
    return fatal;
}

// Linux's sig_ignored: "Tracers may want to know about even ignored signal
// unless it is SIGKILL". A signal a traced task ignores -- SIG_IGN, or by
// default like SIGCHLD, SIGCONT, SIGWINCH and SIGURG -- is queued all the same,
// the tracer is shown it at a signal-delivery-stop, and it is discarded only if
// the tracer then delivers it. AOK dropped it as it was sent, so a tracer never
// heard of one: `strace -f sh -c 'ls'` printed no "--- SIGCHLD ---" line, and
// strace's own start-up, which sends the SIGCONT that lifts its tracee's stop,
// saw no SIGCONT where Linux 6.12 stops for it (status 0x127f) every time.
static bool signal_traced_not_ignored(struct task *task, int sig) {
    return task->ptrace.traced && sig != SIGKILL_;
}

// RLIMIT_SIGPENDING of the process `task` is in. Read without group->lock,
// which is not taken under sighand->lock: one word, and a limit that changes
// as a signal is sent may be either.
static rlim_t_ signal_queue_limit(struct task *task) {
    return task->group->limits[RLIMIT_SIGPENDING_].cur;
}

// Whether `task` has as many signals queued as `limit` allows, its own and
// its process's together; the walk stops there. Caller holds sighand->lock.
static bool signal_queue_full_locked(struct task *task, struct sighand *sighand, rlim_t_ limit) {
    if (limit == RLIM_INFINITY_)
        return false;
    rlim_t_ count = 0;
    struct sigqueue *sigqueue;
    list_for_each_entry(&sighand->queue, sigqueue, queue) {
        if (++count >= limit)
            return true;
    }
    list_for_each_entry(&task->queue, sigqueue, queue) {
        if (++count >= limit)
            return true;
    }
    return limit == 0;
}

// Put one signal on a queue, a POSIX timer's own or not (struct sigqueue).
// Caller holds sighand->lock.
//
// Realtime signals queue an entry a send, and `limit`, the receiver's
// RLIMIT_SIGPENDING, is what bounds that: a process that blocked one and went
// on sending it grew the queue until the app's memory was gone. Linux counts
// what is queued for a user and past the limit makes the signal pending
// without an entry (send_signal_locked, TRACE_SIGNAL_LOSE_INFO). Here the
// count is the receiving thread's queue and its process's -- `task` and
// `sighand` -- and a signal past it is dropped when one of its
// number is queued already -- it stays pending, which is all Linux keeps of
// it -- and queued when none is, so that it is pending at all: at most one
// entry a signal number over the limit. The senders Linux refuses with EAGAIN
// are refused before they get here (signal_send_refused_full). A timer's own
// entry stands for the one Linux allocated with the timer, and standard
// signals never have more than one entry each.
static void signal_enqueue_locked(struct list *queue, sigset_t_ *pending, int sig,
        struct siginfo_ info, bool from_timer, struct task *task, struct sighand *sighand) {
    if (signal_is_realtime(sig) && !from_timer && sigset_has(*pending, sig) &&
            signal_queue_full_locked(task, sighand, signal_queue_limit(task)))
        return;
    struct sigqueue *sigqueue = malloc(sizeof(struct sigqueue));
    if (sigqueue == NULL)
        return;
    sigqueue->info = info;
    sigqueue->info.sig = sig;
    sigqueue->from_timer = from_timer;
    list_add_tail(queue, &sigqueue->queue);
    sigset_add(pending, sig);
    // The caller goes on to read the target's mask, which the target changes
    // without the lock when it sees nothing queued (sigmask_change).
    atomic_thread_fence(memory_order_seq_cst);
}

// `from_timer`: a POSIX timer's expiry, queued whatever else of its number is
// pending (struct sigqueue in kernel/signal.h).
static void deliver_signal_unlocked_locked(struct task *task, struct sighand *sighand, int sig,
        struct siginfo_ info, bool from_timer) {
    if (task->exiting)
        return;

    // Standard (non-realtime) signals don't queue a second instance while one
    // is already pending -- that much matches Linux. But sigset_has(pending)
    // here and the clearing of that bit in receive_signals() are not atomic
    // with each other: a waiter can dequeue/clear the first occurrence and
    // re-enter its wait (e.g. sigsuspend()/wait4() looping to reap a burst of
    // exiting children, each raising SIGCHLD) before this second occurrence
    // arrives. Returning here unconditionally used to skip the wake too, so
    // that second occurrence was silently dropped with nobody left to notice
    // it -- a permanent hang, not just a redundant signal. Only skip the
    // requeue; always still attempt the wake below (redundant wakes of an
    // already-running thread are harmless).
    //
    // A POSIX timer's own signal is the exception, as on Linux: send_sigqueue
    // queues the timer's preallocated sigqueue with no legacy_queue check,
    // behind a SIGALRM that kill() or an itimer left pending, and a second
    // timer on the same signal queues its own too. Measured on 6.12: an
    // itimer's SIGALRM pending, then a POSIX timer's, and sigtimedwait takes
    // two, si_code SI_KERNEL then SI_TIMER. Only the timer's OWN signal still
    // queued stops it, and that is an overrun (signal_timer_count_overrun).
    bool already_pending = !signal_is_realtime(sig) && sigset_has(task->pending, sig);
    if (!already_pending || from_timer)
        signal_enqueue_locked(&task->queue, &task->pending, sig, info, from_timer,
                task, sighand);
    // signalfd_wakeup_task is a best-effort, idempotent poke (see its own
    // comment: a signalfd's readiness is re-checked on the next scan/timeout
    // regardless), so -- like signal_wake_task below -- it must run even when
    // this occurrence was already pending, for the same reason.
    signalfd_wakeup_task(task, sig);

    // Synchronous fault signals must be delivered even when the task has them
    // masked. libc abort paths rely on this by blocking signals before
    // executing a crash instruction like `hlt`.
    if (sigset_has(task_wake_blocked(task) & ~task->waiting, sig) &&
            signal_is_blockable(sig) && !signal_is_synchronous_trap(sig))
        return;

    signal_wake_task(task, sighand, sig);
}
