// Part of kernel/signal.c, which #includes it here: which thread takes a signal sent to the whole process.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

// ---- which thread takes a signal sent to the whole process ------------------
//
// Linux queues such a signal once, for the process (shared_pending), and tells
// ONE thread about it: complete_signal picks the thread it was sent to if that
// one can take it and otherwise another that can, and wakes that thread alone.
// Every other thread carries on, its syscalls uninterrupted.
//
// AOK woke every thread that did not block the signal, and every one of them
// counted it as its own. They raced for it: a SIGCHLD handler ran in whichever
// sibling got there first rather than in the thread the child's exit was sent
// to, and the losers' waits had ended anyway and failed with EINTR. Measured
// with a SIGCHLD handler without SA_RESTART, the forking thread in waitpid and
// twelve siblings parked in clock_nanosleep, nanosleep, ppoll, pselect6 and
// pipe reads: on alpine-amd64-test the handler ran in a sibling and siblings'
// calls failed with EINTR in 20 rounds of 20. Linux 6.12 ran it in the forking
// thread and touched no sibling, 40 rounds of 40.
//
// Waking one thread was not enough by itself, because the others noticed the
// signal on their own: every wait, and every syscall's way out, asked whether
// the shared queue held anything unblocked, and a host sleep asks that every
// 50ms. So a thread now looks at the shared queue only once it has been told to
// (group_sigpending, Linux's TIF_SIGPENDING; task_group_pending in
// kernel/signal.h). And nothing can be left there unseen: a thread told to take
// a signal that then blocks it or exits hands it to one that can
// (group_signal_retarget), and a thread whose mask lets a queued one through
// tells itself (group_pending_mask_changed_locked).
//
// Every signal sent to a process comes this way (send_signal_to_process): a
// child's exit, stop and continue, the interval and POSIX timers, kill() of a
// pid, a process group or everything, sigqueue, pidfd_send_signal, the
// terminal's signals and SIGWINCH, and a tracer's SIGCHLD. Only the child's
// exit and the interval timers did at first; the rest were put on one
// thread's own queue (see signal_send_checked).

// Whether `task` can take `sig` off the shared queue now: it does not block it,
// or waits for it in sigtimedwait, and it is not on its way out. Linux's
// wants_signal, less its preference for a thread with nothing else pending,
// which only spreads the work around. Call with sighand->lock held.
//
// A thread that cannot take it must never be told. Telling wakes it, and the
// wake marks its wait interrupted -- wake_waiting_task stores through
// waiting_interrupt_flag and sets wait_interrupted -- which futex(FUTEX_WAIT*)
// and rt_sigtimedwait turn straight into a guest-visible EINTR without asking
// whether anything is deliverable to that thread. foot's render workers block
// every signal and park in an unchecked sem_wait(), and one child's SIGCHLD
// EINTR'd all of them into popping an empty work queue (SIGSEGV at 0x8). Same
// test as deliver_signal_unlocked_locked's.
static bool group_signal_takes_locked(struct task *task, int sig) {
    if (task->exiting || task->zombie || task->sighand == NULL)
        return false;
    return !(sigset_has(task_wake_blocked(task) & ~task->waiting, sig) &&
            signal_is_blockable(sig) && !signal_is_synchronous_trap(sig));
}

// The thread to tell about `sig`, just queued for the process: Linux's
// complete_signal. The one it was sent to if that one can take it -- for a
// child's exit the thread that forked it, for an interval timer the leader,
// for kill() the thread the pid names -- and otherwise the first that can. A
// thread held in a ptrace stop comes last, as Linux passes it over: only its
// tracer can let it go. NULL when no thread can take it now. It stays queued,
// and whichever thread unblocks it first tells itself.
static struct task *group_signal_pick_locked(struct task *target, int sig,
        struct task **members, size_t count) {
    for (int pass = 0; pass < 2; pass++) {
        bool stopped_too = pass == 1;
        if (group_signal_takes_locked(target, sig) &&
                (stopped_too || !target->ptrace.stopped))
            return target;
        for (size_t i = 0; i < count; i++) {
            struct task *task = members[i];
            if (task != target && group_signal_takes_locked(task, sig) &&
                    (stopped_too || !task->ptrace.stopped))
                return task;
        }
    }
    return NULL;
}

// A thread already told to take the shared queue that can take `sig`. A second
// instance of a standard signal is not queued, and Linux wakes nobody for it;
// here the thread told about the first is poked again (see already_pending
// below), rather than a second thread being told about the same signal.
static struct task *group_signal_told_locked(int sig, struct task **members, size_t count) {
    for (size_t i = 0; i < count; i++) {
        struct task *task = members[i];
        if (__atomic_load_n(&task->group_sigpending, __ATOMIC_ACQUIRE) &&
                group_signal_takes_locked(task, sig))
            return task;
    }
    return NULL;
}

// Whether `task` taking `sig` ends the process. Linux's complete_signal then
// starts the group exit at once and wakes every thread, so that none runs on
// while the one it picked gets there; here every thread that can take it is
// told, and the first to do so takes the group down (do_exit_group). Not a
// thread that blocks it -- a sigtimedwait waiter, asking for it by name -- nor
// a traced one, whose tracer decides.
static bool group_signal_fatal_locked(struct sighand *sighand, struct task *task, int sig) {
    return signal_action(sighand, sig) == SIGNAL_KILL &&
        !sigset_has(task->blocked, sig) && !task->ptrace.traced;
}

// Tell `task` to take what is on the shared queue, and wake it for `sig`.
// Drops and retakes sighand->lock (signal_wake_task).
static void group_signal_tell_locked(struct task *task, struct sighand *sighand, int sig) {
    // Before the wake, which the task answers by looking.
    __atomic_store_n(&task->group_sigpending, true, __ATOMIC_RELEASE);
    signal_wake_task(task, sighand, sig);
}

// current's recalc_sigpending, for the shared queue: told to take it exactly
// when something queued there is something it can take. For a thread that has
// just dequeued, or changed its mask. Call with sighand->lock held.
static void group_pending_recalc_locked(void) {
    bool takes = (current->sighand->pending & ~task_wake_blocked(current)) != 0;
    __atomic_store_n(&current->group_sigpending, takes, __ATOMIC_RELEASE);
}

// current's mask just changed; `old` is what task_wake_blocked said before.
// Linux's __set_task_blocked. A thread whose mask now lets a queued process
// signal through is told to take it, which is how a thread that UNBLOCKS such a
// signal finds it when nobody could take it as it was sent. And what the thread
// was told to take and now blocks is set aside for signal_group_handoff to give
// to a sibling, which a caller does once it holds no lock -- that needs
// pids_lock. Call with sighand->lock held.
static void group_pending_mask_changed_locked(sigset_t_ old) {
    sigset_t_ queued = current->sighand->pending;
    if (__atomic_load_n(&current->group_sigpending, __ATOMIC_ACQUIRE))
        current->group_handoff |= queued & task_wake_blocked(current) & ~old;
    group_pending_recalc_locked();
}

// Deliver a process-directed signal into the thread group's shared queue
// (Linux's shared_pending), and tell one thread that can take it to do so.
// Contrast deliver_signal_unlocked_locked, which targets one specific task's
// own per-thread queue. `target` is the thread the signal was sent to (Linux's
// `p` in __send_signal_locked), and `members`/`count` is a pre-collected,
// ref-counted snapshot of the group's live threads (group_snapshot_take):
// walking tgroup->threads needs pids_lock, and this runs under sighand->lock,
// so the snapshot has to happen first (pids_lock -> sighand->lock, never the
// reverse). Caller holds `sighand->lock`.
static void deliver_signal_to_group_locked(struct sighand *sighand, struct task *target,
        int sig, struct siginfo_ info, bool from_timer, struct task **members, size_t count) {
    // A signal whose disposition ignores it is dropped here, as Linux's
    // sig_ignored() drops it, unless the thread it was SENT TO blocks it or
    // waits for it in sigtimedwait: a handler may be installed by the time it
    // is unblocked. SIGCHLD at SIG_DFL, sent by every child exit, is the
    // common case, and a queued one is taken, and discarded, by a thread told
    // to take it.
    //
    // Only the target's mask counts, never the rest of the group's. For a
    // child's exit the target is the thread that forked it
    // (exit_notify_process_locked). This used to queue the signal if ANY
    // thread blocked it, and musl blocks every signal in a thread for the
    // whole of fork() and pthread_exit(), glibc around pthread_create's clone
    // -- so a child dying while some sibling forked or exited had its SIGCHLD
    // queued, and the woken threads failed their waits with EINTR. Measured,
    // with one thread blocking SIGCHLD: a sibling's 2 s clock_nanosleep failed
    // at 0.3 s, when a child exited, where Linux 6.12 sleeps the 2 s.
    //
    // The raw ->blocked, not task_wake_blocked(): a native program's handler
    // is held by the shim with the signal blocked and the disposition left at
    // SIG_DFL, and that blocked bit is what keeps its SIGCHLD from being
    // dropped as ignored.
    bool ignored = (signal_action(sighand, sig) == SIGNAL_IGNORE ||
            signal_init_ignores(target, sighand, sig, &info)) &&
        !signal_traced_not_ignored(target, sig);
    if (ignored && !sigset_has(target->blocked | target->waiting, sig))
        return;

    // See the matching comment in deliver_signal_unlocked_locked: skipping the
    // requeue for an already-pending standard signal is correct (Linux
    // doesn't queue multiple instances either), but skipping the wake too --
    // as this used to do via an unconditional early return -- can strand
    // every member of the group. This is the SIGCHLD path for a burst of
    // near-simultaneous child exits (send_signal_to_process), which is exactly
    // where the race is easy to hit: one child's SIGCHLD sets the pending bit
    // and wakes the parent, the parent's sigsuspend()/wait4() loop reaps that
    // child and goes back to sleep, and a second child exits and delivers
    // SIGCHLD while the first occurrence's pending bit hasn't been cleared by
    // receive_signals() yet -- that second, distinct occurrence must still
    // wake the parent even though it doesn't get its own queue entry.
    //
    // A POSIX timer's own signal is queued regardless, as in
    // deliver_signal_unlocked_locked.
    bool already_pending = !signal_is_realtime(sig) && sigset_has(sighand->pending, sig);
    if (!already_pending || from_timer)
        signal_enqueue_locked(&sighand->queue, &sighand->pending, sig, info, from_timer,
                target, sighand);

    // Every signalfd watching for it, in whichever thread: Linux's
    // signalfd_notify wakes them all, whether or not a thread takes it.
    for (size_t i = 0; i < count; i++)
        signalfd_wakeup_task(members[i], sig);

    struct task *taker = already_pending ?
        group_signal_told_locked(sig, members, count) : NULL;
    if (taker == NULL)
        taker = group_signal_pick_locked(target, sig, members, count);
    if (taker == NULL)
        return;
    if (group_signal_fatal_locked(sighand, taker, sig)) {
        for (size_t i = 0; i < count; i++) {
            if (group_signal_takes_locked(members[i], sig))
                group_signal_tell_locked(members[i], sighand, sig);
        }
        return;
    }
    group_signal_tell_locked(taker, sighand, sig);
}

// The live threads of `group`, each with a reference, and their sighand, with
// one. Walking group->threads needs pids_lock, and what is done with the
// threads needs sighand->lock, which comes after it (pids_lock ->
// sighand->lock, never the reverse), so the list is taken first. With `target`,
// also a reference on *target, which is the group's leader if it was NULL. And
// one on the leader, which keeps `group` itself: a group goes with its leader
// (task_free_final). false, holding nothing, if the list could not be
// allocated or no thread is left. Caller holds pids_lock.
struct group_snapshot {
    struct task *stack[32];
    struct task **members;
    size_t count;
    struct sighand *sighand;
    struct task *leader;
};

static bool group_snapshot_take_locked(struct tgroup *group, struct task **target,
        struct group_snapshot *snap) {
    snap->members = snap->stack;
    snap->count = 0;
    snap->sighand = NULL;
    snap->leader = NULL;
    // A process that has ended, which only its timers still have hold of: its
    // leader may be gone.
    if (list_empty(&group->threads))
        return false;
    size_t needed = 0;
    struct task *task;
    list_for_each_entry(&group->threads, task, group_links)
        needed++;
    if (needed > sizeof(snap->stack) / sizeof(snap->stack[0])) {
        snap->members = malloc(sizeof(*snap->members) * needed);
        if (snap->members == NULL)
            return false;
    }

    list_for_each_entry(&group->threads, task, group_links) {
        if (task->zombie || task->exiting || task->sighand == NULL)
            continue;
        if (snap->sighand == NULL) {
            snap->sighand = task->sighand;
            sighand_retain(snap->sighand);
        }
        task_ref_cnt_mod(task, 1);
        snap->members[snap->count++] = task;
    }
    snap->leader = group->leader;
    if (snap->leader != NULL)
        task_ref_cnt_mod(snap->leader, 1);
    if (target != NULL) {
        // A leader that has exited stays the group's leader until the last
        // thread goes, so this is never NULL while there is a member to wake.
        if (*target == NULL)
            *target = group->leader;
        if (*target != NULL)
            task_ref_cnt_mod(*target, 1);
    }
    return true;
}

static bool group_snapshot_take(struct tgroup *group, struct task **target,
        struct group_snapshot *snap) {
    complex_lockt(&pids_lock, 0);
    bool taken = group_snapshot_take_locked(group, target, snap);
    unlock(&pids_lock);
    return taken;
}

static void group_snapshot_release(struct group_snapshot *snap) {
    if (snap->sighand != NULL)
        sighand_release(snap->sighand);
    for (size_t i = 0; i < snap->count; i++)
        task_ref_cnt_mod(snap->members[i], -1);
    if (snap->leader != NULL)
        task_ref_cnt_mod(snap->leader, -1);
    if (snap->members != snap->stack)
        free(snap->members);
}

// The snapshot of *target's process, or of `*group` when there is no target,
// which then becomes the group's leader (group_snapshot_take_locked). A target
// must still be in the pid table: that is what keeps its process's group,
// which goes with its leader, and a leader is reaped only after its last
// thread. A reference is all a sender holds, and one reaped since was reaped
// with its process. *group is set to the process's group. Caller holds
// pids_lock.
static bool process_snapshot_take_locked(struct tgroup **group, struct task **target,
        struct group_snapshot *snap) {
    if (*target != NULL) {
        if (pid_get_task_zombie_global((*target)->pid) != *target || (*target)->group == NULL)
            return false;
        *group = (*target)->group;
    }
    return group_snapshot_take_locked(*group, target, snap);
}

// A SIGCONT resumes a stopped process, and a SIGKILL ends its stop, whichever
// queue it went to and whether or not it is queued at all: a SIGCONT the
// process ignores, as it does by default, still continues it. Once the signal
// is sent, with sighand->lock dropped.
static void signal_resume_group(struct tgroup *group, int sig) {
    if (sig != SIGCONT_ && sig != SIGKILL_)
        return;
    lock(&group->lock, 0);
    // A SIGCONT that actually resumes a stopped group is a reportable
    // "continued" event for a WCONTINUED waiter (man wait). SIGKILL also
    // clears the stop but is not a continue. The parent is woken from the
    // resumed task's own context (the group-stop loop), never from here, to
    // avoid notifying across the signal-sender's locks.
    if (sig == SIGCONT_ && group->stopped) {
        group->continued = true;
        group->continue_unannounced = true;
    }
    group->stopped = false;
    notify(&group->stopped_cond);
    unlock(&group->lock);
}

// Linux's ptrace_trap_notify, for a SIGCONT: every SEIZED tracee among the
// process's threads is told, whether or not the process was stopped, and owes
// its tracer a PTRACE_EVENT_STOP for it (ptrace_trap_notify, kernel/task.h),
// taken before the SIGCONT itself is. Measured on 6.12: a seized tracee in
// nanosleep reports 0x80057f and then the SIGCONT; one at a syscall stop
// reports its next stop, then 0x80057f, then the SIGCONT; one whose group-stop
// the tracer has been shown but not yet LISTENed to reports 0x80057f as soon
// as it is.
//
// Marked BEFORE the SIGCONT is queued, as prepare_signal marks it: a tracee
// woken by the signal must find the flag already there, or it takes the
// SIGCONT's delivery-stop first. Marked after, it did, in 2 of 15 runs of
// tests/manual/ptrace_strace_startup.c. Call with no lock held.
static void signal_cont_mark_tracees(struct task **members, size_t count) {
    for (size_t i = 0; i < count; i++) {
        struct task *task = members[i];
        lock(&task->ptrace.lock, 0);
        if (task->ptrace.traced && task->ptrace.seized)
            __atomic_store_n(&task->ptrace_trap_notify, true, __ATOMIC_RELEASE);
        unlock(&task->ptrace.lock);
    }
}

// ...and woken to take it, as signal_wake_up wakes an interruptible sleeper:
// the SIGCONT wakes only the thread that takes it. Not out of a ptrace stop,
// which Linux leaves alone unless the tracee is listening; that one takes it
// once resumed, and a PTRACE_LISTEN finds it owed and re-traps at once. Nor a
// tracee that has taken it already. Call with no lock held.
static void signal_cont_wake_tracees(struct task **members, size_t count,
        struct sighand *sighand) {
    if (sighand == NULL)
        return;
    for (size_t i = 0; i < count; i++) {
        struct task *task = members[i];
        lock(&task->ptrace.lock, 0);
        bool wake = task->ptrace.traced && task->ptrace.seized && !task->ptrace.stopped &&
            __atomic_load_n(&task->ptrace_trap_notify, __ATOMIC_ACQUIRE);
        unlock(&task->ptrace.lock);
        if (wake)
            task_wake_for_ptrace_trap(task, sighand);
    }
}

// A process-directed signal to `group`, sent to `target`, or to the group's
// leader when that is NULL: what send_signal does for one thread, for the
// process's queue. Cancels a pending stop or continue on every queue of the
// process, queues the signal on the process unless it is ignored, tells one
// thread that can take it (deliver_signal_to_group_locked), and lifts a stop.
// With `pids_locked`, the caller holds pids_lock.
static void send_process_signal(struct tgroup *group, struct task *target, int sig,
        struct siginfo_ info, bool pids_locked, bool from_timer) {
    if (sig == 0)
        return;
    struct group_snapshot snap;
    if (!pids_locked)
        complex_lockt(&pids_lock, 0);
    bool taken = process_snapshot_take_locked(&group, &target, &snap);
    if (!pids_locked)
        unlock(&pids_lock);
    if (!taken)
        return;
    if (snap.sighand != NULL && target != NULL) {
        if (sig == SIGCONT_)
            signal_cont_mark_tracees(snap.members, snap.count);
        lock(&snap.sighand->lock, 0);
        // Before the signal can be dropped as ignored: a SIGCONT at SIG_DFL
        // still cancels a pending stop.
        signal_prepare_stop_cont(snap.sighand, NULL, sig, snap.members, snap.count);
        deliver_signal_to_group_locked(snap.sighand, target, sig, info, from_timer,
                snap.members, snap.count);
        unlock(&snap.sighand->lock);
        signal_resume_group(group, sig);
        if (sig == SIGCONT_)
            signal_cont_wake_tracees(snap.members, snap.count, snap.sighand);
    }
    if (target != NULL)
        task_ref_cnt_mod(target, -1);
    group_snapshot_release(&snap);
}

// Hand the queued signals in `set`, which `from` was told to take and can no
// longer -- it has blocked them, or it is exiting -- to threads that can, as
// Linux's retarget_shared_pending does. Left with `from` they would sit unseen,
// since no other thread looks at the shared queue until it is told to. A thread
// already told covers what it can take without being woken again. Call with no
// lock held.
static void group_signal_retarget(struct task *from, sigset_t_ set) {
    struct group_snapshot snap;
    if (!group_snapshot_take(from->group, NULL, &snap))
        return;
    struct sighand *sighand = snap.sighand;
    if (sighand != NULL) {
        lock(&sighand->lock, 0);
        set &= sighand->pending;
        for (size_t i = 0; i < snap.count && set != 0; i++) {
            struct task *task = snap.members[i];
            if (task == from || task->exiting || task->zombie || task->sighand == NULL)
                continue;
            sigset_t_ takes = set & ~(task_wake_blocked(task) & ~task->waiting);
            if (takes == 0)
                continue;
            set &= ~takes;
            if (!__atomic_load_n(&task->group_sigpending, __ATOMIC_ACQUIRE))
                group_signal_tell_locked(task, sighand, __builtin_ctzll(takes) + 1);
        }
        unlock(&sighand->lock);
    }
    group_snapshot_release(&snap);
}

void signal_group_handoff(void) {
    if (current == NULL || current->group_handoff == 0)
        return;
    sigset_t_ set = current->group_handoff;
    current->group_handoff = 0;
    group_signal_retarget(current, set);
}

// Linux's exit_signals. Under the lock, with task->exiting already set: a
// delivery before this told the task and is seen here, and one after it sees
// the task exiting and tells another (group_signal_takes_locked).
void signal_exit_handoff(struct task *task) {
    struct sighand *sighand = task->sighand;
    if (sighand == NULL || task->group == NULL)
        return;
    lock(&sighand->lock, 0);
    sigset_t_ set = task->group_handoff;
    task->group_handoff = 0;
    if (__atomic_exchange_n(&task->group_sigpending, false, __ATOMIC_ACQ_REL))
        set |= sighand->pending & ~task_wake_blocked(task);
    unlock(&sighand->lock);
    if (set != 0)
        group_signal_retarget(task, set);
}

void send_signal_to_process(struct task *task, int sig, struct siginfo_ info) {
    send_process_signal(NULL, task, sig, info, false, false);
}

void send_signal_to_process_pids_locked(struct task *task, int sig, struct siginfo_ info) {
    send_process_signal(NULL, task, sig, info, true, false);
}

void send_signal_to_group(struct tgroup *group, int sig, struct siginfo_ info) {
    send_process_signal(group, NULL, sig, info, false, false);
}

// tkill, tgkill and rt_tgsigqueueinfo send a stop or continue signal to one
// thread, and Linux's prepare_signal cancels the other kind on every thread of
// the process. send_signal, which kernel callers reach holding pids_lock,
// cancels it on that thread's queue and the process's; this does the rest,
// first. Call with no lock held.
static void signal_prepare_stop_cont_threads(struct task *task, int sig) {
    if (signal_stop_cont_cancels(sig) == 0)
        return;
    struct group_snapshot snap;
    struct tgroup *group = NULL;
    struct task *target = task;
    complex_lockt(&pids_lock, 0);
    bool taken = process_snapshot_take_locked(&group, &target, &snap);
    unlock(&pids_lock);
    if (!taken)
        return;
    if (snap.sighand != NULL) {
        lock(&snap.sighand->lock, 0);
        signal_prepare_stop_cont(snap.sighand, NULL, sig, snap.members, snap.count);
        unlock(&snap.sighand->lock);
        // A SIGCONT sent to one thread notifies every seized thread of its
        // process, as one sent to the process does: Linux's prepare_signal
        // walks the whole thread group either way. The caller queues it after
        // this returns.
        if (sig == SIGCONT_) {
            signal_cont_mark_tracees(snap.members, snap.count);
            signal_cont_wake_tracees(snap.members, snap.count, snap.sighand);
        }
    }
    task_ref_cnt_mod(target, -1);
    group_snapshot_release(&snap);
}

// Every notice of a stop, a continue or a ptrace stop comes here, as every one
// on Linux goes through do_notify_parent_cldstop. They were sent as the
// child's EXIT signal, from three copies of the same few lines: a child cloned
// with SIGUSR1 announced its stops and continues as SIGUSR1 -- past a parent's
// SA_NOCLDSTOP, which was asked only of SIGCHLD -- and one cloned with 0
// announced none of them, and a tracer's stop notice was that signal with an
// empty siginfo. Linux sends SIGCHLD whatever the exit signal (measured on
// 6.12: only the exit uses it), and SIG_IGN suppresses it too, even when it is
// blocked and would otherwise be queued. To the process, where any thread
// that can take it does, as a child's exit is: it was put on the one thread's
// own queue, so a sibling in sigwaitinfo never saw it.
void notify_parent_cldstop(struct task *parent, struct siginfo_ info) {
    struct sighand *sighand = parent->sighand;
    if (sighand == NULL)
        return;
    // The child, as the one told knows it (kernel/pid_ns.h).
    info.child.pid = task_pid_shown(parent, info.child.pid);
    lock(&sighand->lock, 0);
    struct sigaction_ *action = &sighand->action[SIGCHLD_];
    bool wanted = action->handler != SIG_IGN_ && !(action->flags & SA_NOCLDSTOP_);
    unlock(&sighand->lock);
    if (wanted)
        send_signal_to_process(parent, SIGCHLD_, info);
}

// `task`'s tracer, or NULL. Caller holds pids_lock.
static struct task *cldstop_tracer_locked(struct task *task) {
    if (!task->ptrace.traced)
        return NULL;
    return task->ptrace.tracer != NULL ? task->ptrace.tracer : task->parent;
}

// The tracer of a process's leader, when it is not in the parent's process:
// Linux tells it of a continue as well as the parent (get_signal's
// ptrace_reparented(group_leader) case). One in the parent's own process would
// be told the same thing twice. Caller holds pids_lock.
static struct task *cldstop_leader_tracer_locked(struct task *leader, struct task *parent) {
    struct task *tracer = cldstop_tracer_locked(leader);
    if (tracer == NULL || tracer->group == leader->group)
        return NULL;
    if (parent != NULL && tracer->group == parent->group)
        return NULL;
    return tracer;
}

void deliver_signal_with_sighand(struct task *task, struct sighand *sighand, int sig, struct siginfo_ info) {
    lock(&sighand->lock, 0);
    // deliver_signal is the forced path (faults, not kill()). Match Linux
    // force_sig_info_to_task semantics for synchronous traps: if the signal
    // is ignored, or blocked -- with ANY disposition, including a custom
    // handler ("we do not want to have a signal handler that was blocked be
    // invoked when user space had explicitly blocked it", kernel/signal.c)
    // -- reset to SIG_DFL and unblock it so the task dies. Without this the
    // faulting instruction re-executes forever: handle_interrupt only calls
    // receive_signals for unblocked pending signals, and receive_signals
    // skips blocked ones anyway. The blocked+custom-handler case was the
    // observable wedge: a guest that blocks SIGSEGV around a region that
    // then faults (e.g. node/V8 crash paths under npm) spun at 100% CPU,
    // unkillable from inside the guest, instead of dying like on Linux.
    // User-sent signals go through send_signal and are not affected.
    if (signal_is_synchronous_trap(sig) && signal_is_blockable(sig)) {
        struct sigaction_ *action = &sighand->action[sig];
        if (action->handler == SIG_IGN_ || sigset_has(task->blocked, sig)) {
            *action = (struct sigaction_) {.handler = SIG_DFL_};
            sigset_del(&task->blocked, sig);
        }
    }
    deliver_signal_unlocked_locked(task, sighand, sig, info, false);
    unlock(&sighand->lock);
}

void deliver_signal(struct task *task, int sig, struct siginfo_ info) {
    struct sighand *sighand = task->sighand;
    if (sighand == NULL)
        return;
    deliver_signal_with_sighand(task, sighand, sig, info);
}

void signal_queue_before_start(struct task *task, int sig, struct siginfo_ info) {
    struct sighand *sighand = task->sighand;
    if (sighand == NULL)
        return;
    lock(&sighand->lock, 0);
    if (signal_is_realtime(sig) || !sigset_has(task->pending, sig)) {
        struct sigqueue *sigqueue = malloc(sizeof(struct sigqueue));
        if (sigqueue != NULL) {
            sigset_add(&task->pending, sig);
            sigqueue->info = info;
            sigqueue->info.sig = sig;
            sigqueue->from_timer = false;
            list_add_tail(&task->queue, &sigqueue->queue);
        }
    }
    unlock(&sighand->lock);
}

static bool signal_list_still_has_locked(struct list *queue, int sig) {
    struct sigqueue *sigqueue;
    list_for_each_entry(queue, sigqueue, queue) {
        if (sigqueue->info.sig == sig)
            return true;
    }
    return false;
}

static bool signal_still_pending_locked(struct task *task, int sig) {
    return signal_list_still_has_locked(&task->queue, sig);
}
