// Part of kernel/signal.c, which #includes it here: sending, timer overruns, and whether an interrupted call restarts.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

// An overrun count plus `expirations`, saturating at INT_MAX (DELAYTIMER_MAX).
static int_t timer_overrun_add(int_t overrun, uint64_t expirations) {
    uint64_t sum = (uint64_t) (overrun > 0 ? overrun : 0) + expirations;
    return sum > INT_MAX ? INT_MAX : (int_t) sum;
}

// A POSIX timer never has more than one signal outstanding. When it expires
// again while its last signal is still queued, Linux does not queue a second
// one -- it counts the missed expiration on the queued siginfo's si_overrun,
// which is the whole reason that field exists: a periodic timer whose signal
// is blocked, or whose handler is slow, tells the program how many periods it
// missed rather than burying it in a signal storm.
//
// AOK queued one signal per expiration. A 5ms timer left blocked for a second
// queued two hundred, and si_overrun was hardcoded 0, so a program could
// neither find out how far behind it was nor survive catching up.
//
// `expirations` is how many to count: more than one when the timer's thread
// fell behind and delivers every period it missed at once (util/timer.c).
// The count saturates at INT_MAX, as Linux's does (DELAYTIMER_MAX).
//
// Returns the new overrun count if an entry for this timer was found and
// counted, or -1 if there was none and the caller should queue a signal.
static int signal_timer_count_overrun(struct task *task, struct sighand *sighand, int sig, int timer_id,
        uint64_t expirations) {
    int overrun = -1;
    lock(&sighand->lock, 0);
    struct sigqueue *sigqueue;
    // Thread-directed (send_signal) first, then the shared process queue:
    // a timer's signal goes to one or the other depending on how it was set
    // up, and either way there is at most one.
    list_for_each_entry(&task->queue, sigqueue, queue) {
        if (sigqueue->from_timer && sigqueue->info.sig == sig &&
                sigqueue->info.timer.timer == timer_id) {
            overrun = sigqueue->info.timer.overrun =
                timer_overrun_add(sigqueue->info.timer.overrun, expirations);
            goto out;
        }
    }
    list_for_each_entry(&sighand->queue, sigqueue, queue) {
        if (sigqueue->from_timer && sigqueue->info.sig == sig &&
                sigqueue->info.timer.timer == timer_id) {
            overrun = sigqueue->info.timer.overrun =
                timer_overrun_add(sigqueue->info.timer.overrun, expirations);
            goto out;
        }
    }
out:
    unlock(&sighand->lock);
    return overrun;
}

// A deleted POSIX timer's signal, still queued, is from now on an ordinary
// queued signal: taken like any other, but no timer's to count an overrun
// onto (signal_timer_count_overrun) or to latch a count from
// (signal_timer_taken). The next timer made in its slot has the same id and
// is not the same timer -- Linux gives each timer a sigqueue of its own.
// Call with no lock held.
void signal_timer_disown(struct tgroup *group, int timer_id) {
    struct group_snapshot snap;
    if (group == NULL || !group_snapshot_take(group, NULL, &snap))
        return;
    struct sighand *sighand = snap.sighand;
    if (sighand != NULL) {
        lock(&sighand->lock, 0);
        struct sigqueue *sigqueue;
        list_for_each_entry(&sighand->queue, sigqueue, queue) {
            if (sigqueue->from_timer && sigqueue->info.timer.timer == timer_id)
                sigqueue->from_timer = false;
        }
        for (size_t i = 0; i < snap.count; i++) {
            list_for_each_entry(&snap.members[i]->queue, sigqueue, queue) {
                if (sigqueue->from_timer && sigqueue->info.timer.timer == timer_id)
                    sigqueue->from_timer = false;
            }
        }
        unlock(&sighand->lock);
    }
    group_snapshot_release(&snap);
}

void send_signal(struct task *task, int sig, struct siginfo_ info) {
    struct sighand *sighand = task->sighand;
    if (sighand == NULL)
        return;
    send_signal_with_sighand(task, sighand, sig, info, false);
}

void send_timer_expiry(struct tgroup *group, pid_t_ thread_pid, int sig, struct siginfo_ info,
        uint64_t expirations) {
    struct group_snapshot snap;
    if (!group_snapshot_take(group, NULL, &snap))
        return;
    // SIGEV_THREAD_ID's own thread, if that has not gone: the timer then has
    // nobody to tell. Any other stands for the process.
    struct task *task = NULL;
    for (size_t i = 0; i < snap.count && task == NULL; i++) {
        if (thread_pid == 0 || snap.members[i]->pid == thread_pid)
            task = snap.members[i];
    }
    // If the last signal from this timer is still queued, these expirations are
    // overruns on it, not a second signal. What timer_getoverrun reports is left
    // alone: it changes when a signal is taken (signal_timer_taken).
    if (task != NULL && signal_timer_count_overrun(task, snap.sighand, sig, info.timer.timer, expirations) < 0) {
        // To its thread, or to the process, where any thread that can take it
        // does (Linux's send_sigqueue with PIDTYPE_TGID). As the timer's own
        // signal, which is queued even behind a pending one of its number that
        // something else sent (see deliver_signal_unlocked_locked).
        if (thread_pid != 0)
            send_signal_with_sighand(task, snap.sighand, sig, info, true);
        else
            send_process_signal(group, NULL, sig, info, false, true);
    }
    group_snapshot_release(&snap);
}

static void send_signal_with_sighand(struct task *task, struct sighand *sighand, int sig, struct siginfo_ info,
        bool from_timer) {
    // signal zero is for testing whether a process exists
    if (sig == 0)
        return;
    if (task->zombie || task->exiting)
        return;
    lock(&sighand->lock, 0);
    // Mutually cancel a pending stop/continue before queueing this one, matching
    // Linux prepare_signal(). Done unconditionally (before the ignored check) so
    // it still runs for a default-disposition SIGCONT, which skips the deliver
    // path below but must still flush any queued stop signal.
    signal_prepare_stop_cont(sighand, task, sig, NULL, 0);
    // A traced task ignores nothing but SIGKILL: its tracer is shown the
    // signal at delivery and decides (signal_traced_not_ignored).
    bool ignored = (signal_action(sighand, sig) == SIGNAL_IGNORE ||
            signal_init_ignores(task, sighand, sig, &info)) &&
        !signal_traced_not_ignored(task, sig);
    bool synchronously_consumed = sigset_has(task->blocked | task->waiting, sig);
    if (should_trace_signal_task(task)) {
        printk("tracked signal send: target=%d tgid=%d comm=%s sig=%d ignored=%d sync=%d blocked=%#x waiting=%#x pending=%#x sender=%d/%s\n",
               task->pid, task->tgid, task->comm, sig, ignored, synchronously_consumed,
               task->blocked, task->waiting, task->pending,
               current != NULL ? current->pid : 0, current != NULL ? current->comm : "?");
    }
    if ((!ignored || synchronously_consumed) && (task->pid <= MAX_PID)) {
        deliver_signal_unlocked_locked(task, sighand, sig, info, from_timer);
    }
    unlock(&sighand->lock);
    signal_resume_group(task->group, sig);
}

// Both predicates consume both flags: a syscall asks exactly one of them, and
// leaving the other set would leak this interruption's answer into the next
// syscall's decision.
static bool restart_flags_take(bool nohand_only) {
    bool restart = __atomic_exchange_n(&current->restart_interrupted_syscall, false, __ATOMIC_ACQ_REL);
    bool nohand = __atomic_exchange_n(&current->restart_interrupted_syscall_nohand, false, __ATOMIC_ACQ_REL);
    return nohand_only ? nohand : restart;
}

// What an interruption leaves behind for a restart belongs to one syscall, and
// both dispatchers clear it as the next syscall starts. Two things:
//
// The restart record. Consuming it at the decision was never enough, because
// plenty of syscalls never make one. sigsuspend, pause, rt_sigtimedwait,
// msgrcv, msgsnd and semop handed their EINTR straight back, and a wait that
// COMPLETES -- a sigtimedwait that takes the signal it was waiting for, a wait4
// that reaps the child whose SIGCHLD interrupted it -- asks nothing at all.
// Each left its answer set, and the next syscall to be cut short by a signal
// without parking on a cond_t (a pipe read, which blocks in the host) read it
// before looking at the signal: a handler with no SA_RESTART restarted the
// read, and the guest got data that arrived 400ms later instead of EINTR.
// Measured with an SA_RESTART SIGALRM ending each of those calls and a plain
// SIGUSR1 at a pipe read after.
//
// restart_nohand_pending and restart_sys_pending, which say the PC was just
// rewound over a syscall, so a handler that runs before it re-executes may
// cancel the restart. On amd64 nothing cleared them when the re-executed call
// ended some other way: that dispatcher's restart backstop only ever sets them.
// The next handler then "cancelled" a restart that was no longer there,
// stepping the PC forward two bytes into the middle of whatever followed, and
// the guest died. Measured on x86_64 Alpine: SIGSTOP and SIGCONT inside a
// nanosleep, then a handled SIGUSR1 to end it, killed the process with SIGILL or
// SIGSEGV where Linux returns EINTR.
//
// A syscall's entry is late enough for all of it: a handler that cancels a
// restart runs before the rewound syscall re-executes, and the re-execution is
// the next syscall to start. poll_restart_valid and sleep_restart_valid are
// left alone; they carry a deadline INTO the re-executed call, which reads them.
void signal_restart_state_clear(void) {
    if (current == NULL)
        return;
    __atomic_store_n(&current->restart_interrupted_syscall, false, __ATOMIC_RELEASE);
    __atomic_store_n(&current->restart_interrupted_syscall_nohand, false, __ATOMIC_RELEASE);
    current->restart_nohand_pending = false;
    current->restart_sys_pending = false;
    current->syscall_serial++;
}

// Is SIG one the shim is holding a native handler for? Its entry in
// sighand->action is then the SIG_DFL placeholder nlibc_set_disposition left,
// so nothing about the program's real disposition can be read from there --
// ask struct task's native_restart instead.
static bool signal_native_held(int sig) {
    return sigset_has(__atomic_load_n(&current->native_held, __ATOMIC_ACQUIRE), sig);
}

static bool signal_native_restarts(int sig) {
    return sigset_has(__atomic_load_n(&current->native_restart, __ATOMIC_ACQUIRE), sig);
}

// A deliverable signal that does nothing when it is delivered: one the task
// ignores, with SIG_IGN or by default like SIGCHLD. Never a signal the shim
// holds a handler for, which always runs one whatever the placeholder
// disposition says, nor one a tracer sees first, which stops for the tracer.
// Call with sighand->lock held.
static bool signal_passed_over(struct sighand *sighand, int sig) {
    return !signal_native_held(sig) && !signal_stops_for_tracer(current, sig) &&
        signal_action(sighand, sig) == SIGNAL_IGNORE;
}

// Whether something waiting for `current` ends it though its cgroup is frozen:
// SIGKILL, or a signal whose default action is to terminate, which Linux turns
// into a SIGKILL as it is sent (complete_signal) -- but not for a traced task,
// whose tracer sees it first, nor one that dumps core, which waits for the thaw.
bool signal_ends_frozen(void) {
    const sigset_t_ dumps_core = sig_mask(SIGQUIT_) | sig_mask(SIGILL_) | sig_mask(SIGTRAP_) |
        sig_mask(SIGABRT_) | sig_mask(SIGFPE_) | sig_mask(SIGSEGV_) | sig_mask(SIGBUS_) |
        sig_mask(SIGSYS_) | sig_mask(SIGXCPU_) | sig_mask(SIGXFSZ_);
    struct sighand *sighand = current->sighand;
    bool ends = false;
    lock(&sighand->lock, 0);
    sigset_t_ pending = (current->pending | task_group_pending(current)) & ~current->blocked;
    for (int sig = 1; sig < NUM_SIGS && !ends; sig++)
        ends = sigset_has(pending, sig) && (sig == SIGKILL_ ||
                (!sigset_has(dumps_core, sig) && !current->ptrace.traced &&
                 signal_action(sighand, sig) == SIGNAL_KILL));
    unlock(&sighand->lock);
    return ends;
}

// The signal whose delivery decides whether an interrupted syscall restarts,
// or NULL: the one receive_signals will take first, in the order Linux takes
// them (signal_next_deliverable_locked). Call with sighand->lock held.
//
// Except that a signal_passed_over is passed over, as Linux's get_signal()
// dequeues such a signal, discards it and goes on to the next: it runs no
// handler, so it cannot be what decides. *ignored_seen says whether one was --
// with nothing else deliverable, that is what cut the syscall short, and the
// syscall restarts. Taking the lowest signal whatever it was let an ignored
// SIGCHLD decide "no restart" for every thread it woke. And a handled signal
// numbered above an ignored one must still decide for a native program, which
// has no handler-time cancel (receive_signal) to take back a restart promised
// on the ignored signal's word.
//
// "Deliverable" is task_wake_blocked() rather than plain ->blocked, which is
// the same question every other pending-signal predicate in the kernel asks
// (fs/real.c, fs/poll.c, fs/sock/wait.c, kernel/futex.c). Using the raw blocked set
// here made the two halves disagree for a native program: the shim blocks
// every signal it has a handler for and runs the handler at a checkpoint
// instead, so the wait side counted it as pending and cut the syscall short
// while this side counted it as blocked, found nothing, and refused to
// restart. Native SA_RESTART was dead on arrival, and the interruption
// surfaced as a guest-visible EINTR -- "echo: write error: Interrupted system
// call" out of a native bash. For a translated guest native_held is 0 and this
// is the blocked set exactly as before.
//
// The process's shared queue only for a thread told to take it
// (task_group_pending): nothing there can have cut another thread's syscall
// short, and that thread's way out does not go looking there. *shared says the
// signal found is on that queue.
static struct sigqueue *signal_deciding_locked(struct sighand *sighand, bool *ignored_seen,
        bool *shared) {
    bool told = __atomic_load_n(&current->group_sigpending, __ATOMIC_ACQUIRE);
    *ignored_seen = false;
    return signal_next_deliverable_locked(sighand, ~task_wake_blocked(current), told,
            ignored_seen, shared);
}

// Whether the deciding signal is one this thread may never deliver: it is on
// the process's queue, where any sibling that can take it may take it first --
// between this decision and this thread's own delivery, since the lock is
// dropped in between. Linux decides at delivery (handle_signal turns
// ERESTARTNOHAND or ERESTARTSYS into EINTR only when a handler is set up), and
// so must this: promise the restart, and receive_signal cancels it if the
// handler really runs here. Deciding "the handler will run, so EINTR" now was
// wrong whenever the sibling won: the call failed with EINTR and no handler
// ran in its thread. Measured on an M4 iPad with
// tests/manual/signal_process_wake_one.c -- "handed on" and "lost the race",
// a sigsuspend or a pipe read waking at the child's exit with EINTR, in 8 of
// 12 runs from a fresh boot, where Linux carries on waiting.
//
// Not for a signal the native shim holds a handler for: a native program has
// no handler-time cancel to take the promise back, so it keeps the prediction.
static bool signal_decided_at_delivery_shared(struct sigqueue *best, bool shared) {
    return shared && !signal_native_held(best->info.sig);
}

// ERESTARTNOHAND: restart only if the interrupting signal ran no handler. This
// is what poll/select/epoll_wait get -- SA_RESTART never rescues them, but a
// job-control stop still must not surface as EINTR.
bool signal_should_restart_syscall_nohand(void) {
    if (current == NULL)
        return false;

    if (restart_flags_take(true))
        return true;

    struct sighand *sighand = current->sighand;
    lock(&sighand->lock, 0);
    bool ignored_seen, shared;
    struct sigqueue *best = signal_deciding_locked(sighand, &ignored_seen, &shared);
    // A shim-held signal always runs a handler, whatever the kernel's
    // placeholder disposition claims -- and ERESTARTNOHAND is cancelled by a
    // handler running. Without this the placeholder for, say, a native
    // program's own SIGTSTP handler would read as SIGNAL_STOP and restart a
    // poll() that Linux would have interrupted.
    //
    // A signal whose delivery decides (signal_restart_decided_at_delivery)
    // restarts too, like a stop; if a handler does run before the call
    // re-executes, receive_signal cancels the restart. With nothing to deliver
    // but ignored signals, no handler runs (signal_restarts_nohand). The same
    // with nothing to deliver at all, which is what a task told to take the
    // process's shared queue finds once another thread has taken what was
    // there -- Linux's get_signal finds nothing and the call restarts -- and
    // what a PTRACE_EVENT_STOP the task owes its tracer ends a wait with.
    // Neither runs a handler. Measured without the first: a sigsuspend whose
    // SIGCHLD a sibling calling sigprocmask took first returned EINTR with no
    // handler run in its thread, where Linux goes on waiting
    // (tests/manual/signal_process_wake_one.c, "lost the race").
    //
    // And a signal on the process's queue restarts, to be cancelled if its
    // handler runs here: a sibling may take it first
    // (signal_decided_at_delivery_shared).
    bool restart = best != NULL ?
        !signal_native_held(best->info.sig) &&
            (signal_decided_at_delivery_shared(best, shared) ||
             signal_restarts_nohand(current, sighand, best->info.sig)) :
        ignored_seen || __atomic_load_n(&current->group_sigpending, __ATOMIC_ACQUIRE) ||
            task_trap_stop_pending(current);
    unlock(&sighand->lock);
    return restart;
}

bool signal_should_restart_syscall(void) {
    if (current == NULL)
        return false;

    if (restart_flags_take(false))
        return true;

    struct sighand *sighand = current->sighand;
    lock(&sighand->lock, 0);
    // The signal that actually interrupted the syscall (and is about to be
    // delivered) can be sitting on either queue -- current->queue for a
    // thread-targeted signal (deliver_signal_unlocked_locked, e.g. SIGWINCH
    // via send_signal) or sighand->queue for a process/group-targeted one
    // (deliver_signal_to_group_locked, e.g. SIGCHLD via send_signal_to_process).
    // This used to only scan current->queue, so any group-directed signal
    // fell through to the "no restart" default even when its handler had
    // SA_RESTART_ set -- turning what should be a transparent kernel-level
    // restart into a real EINTR surfacing all the way into the guest.
    bool ignored_seen, shared;
    struct sigqueue *best = signal_deciding_locked(sighand, &ignored_seen, &shared);
    if (best == NULL) {
        bool told = __atomic_load_n(&current->group_sigpending, __ATOMIC_ACQUIRE);
        unlock(&sighand->lock);
        // Nothing to deliver but ignored signals, which run no handler and so
        // restart the call (signal_restarts_nohand). Or nothing at all, and
        // the task was told to take the process's shared queue: another thread
        // took what was there first -- a handled SIGCHLD, taken by a sibling on
        // its own way out -- so nothing runs here, and the call restarts as it
        // does on Linux, whose get_signal finds nothing. The record that
        // signal left (restart_flags_take) is what ITS handler allows, and
        // that handler does not run in this thread. Or no signal at all: a
        // PTRACE_EVENT_STOP the task owes its tracer ends a wait without one,
        // and restarts the call like a stop does. Linux's read() interrupted
        // by PTRACE_INTERRUPT returns the data that arrives after PTRACE_CONT;
        // this returned EINTR.
        return ignored_seen || told || task_trap_stop_pending(current);
    }
    int sig = best->info.sig;
    // A native program's handler, which the kernel is only holding a
    // placeholder for. The shim recorded the real sa_flags.
    if (signal_native_held(sig)) {
        unlock(&sighand->lock);
        return signal_native_restarts(sig);
    }
    // A stop, which resumes the syscall transparently, or a signal a tracer
    // will see before anything is delivered: restart, and let receive_signal
    // cancel it if a handler without SA_RESTART runs first. See
    // signal_restart_decided_at_delivery. The same for a signal on the
    // process's queue, which a sibling may take before this thread does
    // (signal_decided_at_delivery_shared).
    if (signal_restarts_nohand(current, sighand, sig) ||
            signal_decided_at_delivery_shared(best, shared)) {
        unlock(&sighand->lock);
        return true;
    }
    if (signal_action(sighand, sig) != SIGNAL_CALL_HANDLER) {
        // No handler, and not a stop or ignored: it kills the task.
        unlock(&sighand->lock);
        return false;
    }
    bool restart = !!(sighand->action[sig].flags & SA_RESTART_);
    unlock(&sighand->lock);
    return restart;
}

int_t signal_eintr_no_restart(int_t res) {
    if (res == _EINTR && current != NULL)
        (void) restart_flags_take(false);
    return res;
}

// Whether a signal would go nowhere if sent to us right now. The terminal
// job-control checks need to know this WITHOUT sending anything: Linux treats
// an ignored or blocked SIGTTOU as permission to proceed, and only turns an
// ignored SIGTTIN into EIO.
//
// This replaced a try_self_signal() that decided and delivered in one step,
// and delivered only to the calling task. Linux signals the whole process
// group (kill_pgrp), so a background job stops entirely rather than losing one
// thread -- the caller now does that, once it is holding no locks.
bool signal_is_ignored_or_blocked(int sig) {
    struct sighand *sighand = current->sighand;
    lock(&sighand->lock, 0);
    bool ignored = signal_action(sighand, sig) == SIGNAL_IGNORE ||
        sigset_has(current->blocked, sig);
    unlock(&sighand->lock);
    return ignored;
}

// Whether any thread of `tgroup` can still take a signal: one not on its way
// out. Caller holds pids_lock.
static bool tgroup_live_locked(struct tgroup *tgroup) {
    struct task *task;
    list_for_each_entry(&tgroup->threads, task, group_links) {
        if (!task->exiting && !task->zombie && task->sighand != NULL)
            return true;
    }
    return false;
}

// Signal every process in process group PGID, as Linux's kill_pgrp does, for
// the kernel's own senders: the terminal's ^C, ^\ and ^Z and its background
// SIGTTIN and SIGTTOU, a hangup, the orphaned group's SIGHUP and SIGCONT, and
// the SIGKILL for a timed-out app command's group.
int send_group_signal(dword_t pgid, int sig, struct siginfo_ info) {
    struct task *stack_targets[32];
    struct task **targets = stack_targets;
    size_t target_cap = sizeof(stack_targets) / sizeof(stack_targets[0]);
    size_t target_count = 0;

    struct pid *pid;
    struct tgroup *tgroup;
    complex_lockt(&pids_lock, 0);
retry:
    pid = pid_get_global(pgid);
    if (pid == NULL) {
        unlock(&pids_lock);
        if (targets != stack_targets)
            free(targets);
        return _ESRCH;
    }

    // Counted again after every unlock: the group can gain members while the
    // array is allocated, and filling a count taken before that overran it.
    size_t needed = 0;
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
        goto retry;
    }

    list_for_each_entry(&pid->pgroup, tgroup, pgroup) {
        // To each process, as kill(-pgid) does: the signal waits on the
        // process's queue and a thread that can take it is told, the leader
        // being only where the search starts. This gave it to the leader: a
        // process whose main thread had left with pthread_exit was passed
        // over entirely -- ^C, a hangup and the orphaned group's SIGHUP never
        // reached it -- and one whose main thread blocked the signal kept it
        // there while another thread would have taken it.
        if (tgroup->leader == NULL || !tgroup_live_locked(tgroup))
            continue;
        task_ref_cnt_mod(tgroup->leader, 1);
        targets[target_count++] = tgroup->leader;
    }
    unlock(&pids_lock);

    for (size_t i = 0; i < target_count; i++) {
        send_signal_to_process(targets[i], sig, info);
        task_ref_cnt_mod(targets[i], -1);
    }
    if (targets != stack_targets)
        free(targets);
    return 0;
}

int send_tgid_signal(dword_t tgid, int sig, struct siginfo_ info) {
    complex_lockt(&pids_lock, 0);
    struct task *task = pid_get_task_global(tgid);
    if (task == NULL || task->group == NULL || task->group->leader != task ||
            !tgroup_live_locked(task->group)) {
        unlock(&pids_lock);
        return _ESRCH;
    }
    task_ref_cnt_mod(task, 1);
    unlock(&pids_lock);
    send_signal_to_process(task, sig, info);
    task_ref_cnt_mod(task, -1);
    return 0;
}
