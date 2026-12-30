// Part of kernel/signal.c, which #includes it here: which queued signal is taken next, siginfo conversion, signalfd.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

// ---- which queued signal is taken next --------------------------------------
//
// Linux takes a thread's queued signals in a fixed order, and so does every
// dequeuer here: receive_signals, which runs handlers; signal_take_next_locked,
// for sigtimedwait and signalfd; and signal_deciding_locked, which answers for
// an interrupted syscall with the signal whose handler will be set up first.
//
//   1. For delivery only, a SIGKILL, which ends the process before anything
//      else is taken (signal_next_deliverable_locked); then a signal an
//      instruction raised, oldest first: a synchronous signal
//      (signal_is_synchronous_trap) on the thread's own queue with a positive
//      si_code, which nothing but the kernel -- or a thread queueing to itself
//      -- can send. get_signal's dequeue_synchronous_signal, so that the frame
//      holding the faulting PC is the first one built, before another signal's
//      handler becomes the PC.
//   2. The thread's own queue, then the process's shared one: dequeue_signal
//      takes from tsk->pending and only then from signal->shared_pending.
//   3. Within a queue, a synchronous signal before any other, then the
//      lowest-numbered, and of one signal its oldest entry: next_signal, then
//      collect_signal.
//
// It shows because frames stack. The first signal taken gets the first frame,
// and its handler runs LAST, once every handler stacked on it has returned; and
// the first handler set up decides whether the syscall it cut short restarts.
// AOK took the lowest-numbered signal across both queues. With both blocked, an
// interval timer's SIGALRM, which is the process's, and raise(SIGTERM), which
// is the thread's, then one sigprocmask unblocking both: Linux 6.12 (x86_64,
// and i386 under -m32) runs SIGALRM's handler and then SIGTERM's, since
// SIGTERM was taken first, and AOK ran them the other way round. A raised
// SIGINT and SIGSEGV the same: Linux takes SIGSEGV first and runs SIGINT's
// handler first, and sigwaitinfo returns SIGSEGV first.

// Linux's next_signal as a rank, the lowest taken first: a synchronous signal
// before any other, then the lower number.
static int signal_take_rank(int sig) {
    return signal_is_synchronous_trap(sig) ? sig : NUM_SIGS + sig;
}

static bool signal_passed_over(struct sighand *sighand, int sig);

// Whether a scan that asks for `passed_over` leaves `sig` where it is: a
// signal_passed_over, which delivery takes and discards, is not the one that
// decides a restart. Notes that there was one.
static bool signal_skip_passed_over(struct sighand *sighand, int sig, bool *passed_over) {
    if (passed_over == NULL || !signal_passed_over(sighand, sig))
        return false;
    *passed_over = true;
    return true;
}

// Step 1 above: the oldest entry on current's own queue that an instruction
// raised, of the signals in `set`.
static struct sigqueue *signal_next_fault_locked(struct sighand *sighand, sigset_t_ set,
        bool *passed_over) {
    struct sigqueue *sigqueue;
    list_for_each_entry(&current->queue, sigqueue, queue) {
        int sig = sigqueue->info.sig;
        if (!sigset_has(set, sig) || !signal_is_synchronous_trap(sig) ||
                sigqueue->info.code <= SI_USER_)
            continue;
        if (!signal_skip_passed_over(sighand, sig, passed_over))
            return sigqueue;
    }
    return NULL;
}

// Step 3 above, on one queue: the entry to take of those whose signal is in
// `set`. Each queue is in the order it was sent, so a strict < keeps the oldest
// entry of a signal. With `passed_over`, see signal_skip_passed_over.
static struct sigqueue *signal_next_in_locked(struct list *queue, struct sighand *sighand,
        sigset_t_ set, bool *passed_over) {
    struct sigqueue *sigqueue;
    struct sigqueue *next = NULL;
    list_for_each_entry(queue, sigqueue, queue) {
        int sig = sigqueue->info.sig;
        if (!sigset_has(set, sig) || signal_skip_passed_over(sighand, sig, passed_over))
            continue;
        if (next == NULL || signal_take_rank(sig) < signal_take_rank(next->info.sig))
            next = sigqueue;
    }
    return next;
}

// The signal current's delivery takes next of those `deliverable` lets
// through, all three steps above, and whether it is on the process's queue,
// which is looked at only `with_shared`. For receive_signals and, with
// `passed_over`, signal_deciding_locked, which must agree on it.
//
// A SIGKILL before any of them, from either queue. Linux's complete_signal
// starts the group exit as it is sent, and get_signal takes the thread down
// before it dequeues anything else, so no handler is set up for, and no
// tracer shown, a signal that happens to be ahead of it. Here it is queued
// like any other, and kill(pid, SIGKILL) queues it on the process's queue,
// behind every signal on the thread's own.
static struct sigqueue *signal_next_deliverable_locked(struct sighand *sighand,
        sigset_t_ deliverable, bool with_shared, bool *passed_over, bool *shared) {
    *shared = false;
    sigset_t_ sigkill = deliverable & sig_mask(SIGKILL_);
    struct sigqueue *next = signal_next_in_locked(&current->queue, sighand, sigkill, NULL);
    if (next == NULL && with_shared) {
        next = signal_next_in_locked(&sighand->queue, sighand, sigkill, NULL);
        *shared = next != NULL;
    }
    if (next != NULL)
        return next;
    next = signal_next_fault_locked(sighand, deliverable, passed_over);
    if (next == NULL)
        next = signal_next_in_locked(&current->queue, sighand, deliverable, passed_over);
    if (next == NULL && with_shared) {
        next = signal_next_in_locked(&sighand->queue, sighand, deliverable, passed_over);
        *shared = next != NULL;
    }
    return next;
}

// A POSIX timer's signal has been taken -- run as a handler, accepted by
// sigtimedwait, read from a signalfd. That is when Linux latches the count
// timer_getoverrun reports (posixtimer_rearm, from dequeue_signal), and it
// reports that count until the next one is taken or the timer is set again,
// not the one building on the signal queued behind it. Measured on 6.12: a
// signal taken with si_overrun 19, the next expiry queued, and
// timer_getoverrun still said 19 -- where here it had become 0 and then
// counted up, so a handler that outlived a period, asking how many it had
// missed, was told about the next signal instead of its own.
//
// Caller holds the sighand->lock the signal came off. The slot is read without
// group->lock; nothing is followed through it. Only the timer's own signal
// counts (struct sigqueue's from_timer), and a deleted timer's is disowned
// (signal_timer_disown), so a timer made in its slot since is not given its
// count. What this cannot tell apart, and Linux can (it checks which arming a
// signal came from), is a signal queued before the timer was set again:
// taking one latches its old count, where Linux leaves 0.
static void signal_timer_taken(struct task *task, const struct sigqueue *taken) {
    const struct siginfo_ *info = &taken->info;
    // rt_sigqueueinfo can claim SI_TIMER and any id; only the timer's own
    // signal latches a count, as only Linux's preallocated one does.
    if (!taken->from_timer || task->group == NULL)
        return;
    int_t id = info->timer.timer;
    if (id < 0 || id >= TIMERS_MAX)
        return;
    struct posix_timer *pt = &task->group->posix_timers[id];
    if (pt->timer == NULL || pt->signal != info->sig)
        return;
    __atomic_store_n(&pt->last_overrun, info->timer.overrun, __ATOMIC_RELAXED);
}

// Take the next of the signals in `mask` off `task`'s queues, as sigtimedwait
// and signalfd do: steps 2 and 3 above, which is Linux's dequeue_signal. Step
// 1 is get_signal's alone. Both queues: a signalfd or sigwaitinfo caller must
// see a signal sent to the process (e.g. SIGCHLD to a possibly-multithreaded
// parent, see send_signal_to_process) whichever thread it was told to.
static bool signal_take_next_locked(struct task *task, sigset_t_ mask, struct siginfo_ *info_out) {
    struct sighand *sighand = task->sighand;
    struct sigqueue *best = signal_next_in_locked(&task->queue, sighand, mask, NULL);
    bool best_is_group = false;
    if (best == NULL && sighand != NULL) {
        best = signal_next_in_locked(&sighand->queue, sighand, mask, NULL);
        best_is_group = best != NULL;
    }
    if (best == NULL)
        return false;
    *info_out = best->info;
    signal_timer_taken(task, best);
    int sig = best->info.sig;
    list_remove(&best->queue);
    if (best_is_group) {
        if (!signal_list_still_has_locked(&sighand->queue, sig))
            sigset_del(&sighand->pending, sig);
        // Taken by name, or by a signalfd: whatever this thread was told to
        // take may be gone now.
        if (task == current)
            group_pending_recalc_locked();
    } else if (!signal_still_pending_locked(task, sig)) {
        sigset_del(&task->pending, sig);
    }
    free(best);
    return true;
}

// Linux's siginfo_layout for a negative si_code: the sender's pid, uid and
// queued value (SIL_RT), for every one of them -- SI_QUEUE, SI_MESGQ,
// SI_ASYNCIO, SI_TKILL and the rest -- but SI_TIMER and SI_SIGIO, which have
// layouts of their own, and whatever the signal is: a sigqueue'd SIGSEGV or
// SIGCHLD carries its value too. Only SI_QUEUE's value used to be copied out,
// so an mq_notify signal (SI_MESGQ) arrived with si_value 0.
static bool siginfo_code_is_rt(int_t code) {
    return code < 0 && code != SI_TIMER_ && code != SI_SIGIO_;
}

static void siginfo_to_i386_user(struct i386_siginfo_ *out, const struct siginfo_ *info) {
    memset(out, 0, sizeof(*out));
    out->sig = info->sig;
    out->sig_errno = info->sig_errno;
    out->code = info->code;
    if (info->of_poll) {
        out->poll.band = (int_t) info->poll.band;
        out->poll.fd = info->poll.fd;
        return;
    }
    if (siginfo_code_is_rt(info->code)) {
        out->rt.pid = info->rt.pid;
        out->rt.uid = current_uid_shown(info->rt.uid);
        memcpy(&out->rt.value, &info->rt.value, sizeof(out->rt.value));
        return;
    }
    switch (info->sig) {
        case SIGCHLD_:
            out->child.pid = info->child.pid;
            out->child.uid = current_uid_shown(info->child.uid);
            out->child.status = info->child.status;
            out->child.utime = info->child.utime;
            out->child.stime = info->child.stime;
            break;
        case SIGILL_:
        case SIGBUS_:
        case SIGFPE_:
        case SIGSEGV_:
            out->fault.addr = (addr_t) info->fault.addr;
            break;
        case SIGTRAP_:
            if (info->code == SIGTRAP_ || info->code == (SIGTRAP_ | 0x80)) {
                // Ptrace syscall-stop: Linux reports only si_signo/si_code.
            } else if ((info->code >> 8) != 0) {
                // Ptrace event-stop: Linux populates si_pid/si_uid, not si_addr.
                out->kill.pid = info->kill.pid;
                out->kill.uid = current_uid_shown(info->kill.uid);
            } else if (info->code <= 0 || info->code == SI_KERNEL_) {
                out->kill.pid = info->kill.pid;
                out->kill.uid = current_uid_shown(info->kill.uid);
            } else {
                out->fault.addr = (addr_t) info->fault.addr;
            }
            break;
        case SIGSYS_:
            out->sigsys.addr = (addr_t) info->sigsys.addr;
            out->sigsys.syscall = info->sigsys.syscall;
            out->sigsys.arch = info->sigsys.arch;
            break;
        default:
            if (info->code == SI_TIMER_) {
                out->timer.timer = info->timer.timer;
                out->timer.overrun = info->timer.overrun;
                memcpy(&out->timer.value, &info->timer.value, sizeof(out->timer.value));
                out->timer._private = info->timer._private;
            } else {
                out->kill.pid = info->kill.pid;
                out->kill.uid = current_uid_shown(info->kill.uid);
            }
            break;
    }
}

static void siginfo_to_amd64_user(struct amd64_siginfo_ *out, const struct siginfo_ *info) {
    memset(out, 0, sizeof(*out));
    out->sig = info->sig;
    out->sig_errno = info->sig_errno;
    out->code = info->code;
    if (info->of_poll) {
        out->poll.band = info->poll.band;
        out->poll.fd = info->poll.fd;
        return;
    }
    if (siginfo_code_is_rt(info->code)) {
        out->rt.pid = info->rt.pid;
        out->rt.uid = current_uid_shown(info->rt.uid);
        out->rt.value = info->rt.value;
        return;
    }
    switch (info->sig) {
        case SIGCHLD_:
            out->child.pid = info->child.pid;
            out->child.uid = current_uid_shown(info->child.uid);
            out->child.status = info->child.status;
            out->child.utime = info->child.utime;
            out->child.stime = info->child.stime;
            break;
        case SIGILL_:
        case SIGBUS_:
        case SIGFPE_:
        case SIGSEGV_:
            out->fault.addr = info->fault.addr;
            break;
        case SIGTRAP_:
            if (info->code == SIGTRAP_ || info->code == (SIGTRAP_ | 0x80)) {
                // Ptrace syscall-stop: Linux reports only si_signo/si_code.
            } else if ((info->code >> 8) != 0) {
                out->kill.pid = info->kill.pid;
                out->kill.uid = current_uid_shown(info->kill.uid);
            } else if (info->code <= 0 || info->code == SI_KERNEL_) {
                out->kill.pid = info->kill.pid;
                out->kill.uid = current_uid_shown(info->kill.uid);
            } else {
                out->fault.addr = info->fault.addr;
            }
            break;
        case SIGSYS_:
            out->sigsys.call_addr = info->sigsys.addr;
            out->sigsys.syscall = info->sigsys.syscall;
            out->sigsys.arch = info->sigsys.arch;
            break;
        default:
            if (info->code == SI_TIMER_) {
                out->timer.timer = info->timer.timer;
                out->timer.overrun = info->timer.overrun;
                out->timer.value = info->timer.value;
                out->timer._private = info->timer._private;
            } else if (info->code >= CLD_EXITED_ && info->code <= CLD_CONTINUED_) {
                // A CLD_* code under some other signal: a child announcing
                // itself with the exit signal it was cloned with. Every sender
                // of one fills the child arm, and a 64-bit Linux copies the
                // whole siginfo out, so a SIGUSR1 handler reads si_status 9
                // for a child that exited 9. This handed it si_pid and si_uid
                // alone. (The i386 layout is left alone: Linux's -m32 view on
                // x86_64 reads si_status 0 as well.)
                out->child.pid = info->child.pid;
                out->child.uid = current_uid_shown(info->child.uid);
                out->child.status = info->child.status;
                out->child.utime = info->child.utime;
                out->child.stime = info->child.stime;
            } else {
                out->kill.pid = info->kill.pid;
                out->kill.uid = current_uid_shown(info->kill.uid);
            }
            break;
    }
}

static int siginfo_from_user(struct task *task, guest_addr_t user_addr, struct siginfo_ *info) {
    memset(info, 0, sizeof(*info));
    // Both 64-bit ABIs share the generic siginfo layout (arm64 was
    // falling into the i386 branch and reading garbage fields).
    if (guest_abi_is_64bit(task->abi)) {
        struct amd64_siginfo_ user_info;
        if (user_get(user_addr, user_info))
            return _EFAULT;
        info->sig = user_info.sig;
        info->sig_errno = user_info.sig_errno;
        info->code = user_info.code;
        if (info->code == SI_TIMER_) {
            info->timer.timer = user_info.timer.timer;
            info->timer.overrun = user_info.timer.overrun;
            info->timer.value = user_info.timer.value;
            info->timer._private = user_info.timer._private;
        } else if (siginfo_code_is_rt(info->code)) {
            info->rt.pid = user_info.rt.pid;
            info->rt.uid = user_info.rt.uid;
            info->rt.value = user_info.rt.value;
        } else {
            info->kill.pid = user_info.kill.pid;
            info->kill.uid = user_info.kill.uid;
        }
    } else {
        struct i386_siginfo_ user_info;
        if (user_get(user_addr, user_info))
            return _EFAULT;
        info->sig = user_info.sig;
        info->sig_errno = user_info.sig_errno;
        info->code = user_info.code;
        if (info->code == SI_TIMER_) {
            info->timer.timer = user_info.timer.timer;
            info->timer.overrun = user_info.timer.overrun;
            memcpy(&info->timer.value, &user_info.timer.value, sizeof(info->timer.value));
            info->timer._private = user_info.timer._private;
        } else if (siginfo_code_is_rt(info->code)) {
            info->rt.pid = user_info.rt.pid;
            info->rt.uid = user_info.rt.uid;
            memcpy(&info->rt.value, &user_info.rt.value, sizeof(info->rt.value));
        } else {
            info->kill.pid = user_info.kill.pid;
            info->kill.uid = user_info.kill.uid;
        }
    }
    return 0;
}

int siginfo_to_user(struct task *task, guest_addr_t user_addr, const struct siginfo_ *info) {
    if (guest_abi_is_64bit(task->abi)) {
        struct amd64_siginfo_ user_info;
        siginfo_to_amd64_user(&user_info, info);
        if (user_put(user_addr, user_info))
            return _EFAULT;
    } else {
        struct i386_siginfo_ user_info;
        siginfo_to_i386_user(&user_info, info);
        if (user_put(user_addr, user_info))
            return _EFAULT;
    }
    return 0;
}

// siginfo is a UNION: only the arm matching the signal's layout holds anything
// real, and reading the others back out hands the caller whatever bytes that
// arm happened to store. Every member was copied for every signal, so a
// sigqueue'd SIGUSR1 arrived with ssi_status, ssi_addr and ssi_tid carrying
// pieces of its own sigval, and ssi_fd was the constant -1 -- a value Linux
// only ever produces for a real SIGPOLL fd, and never a negative one.
//
// Linux's signalfd_copyinfo switches on siginfo_layout(sig, si_code) and
// leaves everything else at the memset zero. Same here.
static void signalfd_info_from_siginfo(struct signalfd_siginfo_ *out, struct siginfo_ *info) {
    memset(out, 0, sizeof(*out));
    out->signo = info->sig;
    out->sig_errno = info->sig_errno;
    out->code = info->code;
    if (info->of_poll) {
        out->band = (dword_t) info->poll.band;
        out->fd = info->poll.fd;
        return;
    }

    // Every negative code but SI_TIMER and SI_SIGIO: see siginfo_code_is_rt.
    // (This asked for SI_QUEUE and the codes below SI_TKILL, which missed
    // SI_MESGQ and SI_ASYNCIO -- both lie between the two.)
    bool rt_layout = siginfo_code_is_rt(info->code);

    if (info->code == SI_TIMER_) {
        out->tid = info->timer.timer;
        out->overrun = info->timer.overrun;
        out->sig_int = info->timer.value.sv_int;
        out->sig_ptr = info->timer.value.sv_ptr;
    } else if (info->sig == SIGCHLD_ && info->code > 0) {
        out->pid = info->child.pid;
        out->uid = current_uid_shown(info->child.uid);
        out->status = info->child.status;
        out->utime = info->child.utime;
        out->stime = info->child.stime;
    } else if (info->sig == SIGSYS_ && info->code > 0) {
        out->call_addr = info->sigsys.addr;
        out->syscall = info->sigsys.syscall;
        out->arch = info->sigsys.arch;
    } else if (info->code > 0 &&
               (info->sig == SIGILL_ || info->sig == SIGFPE_ ||
                info->sig == SIGSEGV_ || info->sig == SIGBUS_ ||
                info->sig == SIGTRAP_)) {
        // A fault code (SEGV_MAPERR and friends) is the only thing that makes
        // ssi_addr meaningful; a SIGSEGV someone merely kill()ed you with has
        // no address.
        out->addr = info->fault.addr;
    } else if (rt_layout) {
        out->pid = info->rt.pid;
        out->uid = current_uid_shown(info->rt.uid);
        out->sig_int = info->rt.value.sv_int;
        out->sig_ptr = info->rt.value.sv_ptr;
    } else {
        // SI_USER, SI_KERNEL and the rest: sender identity only.
        out->pid = info->kill.pid;
        out->uid = current_uid_shown(info->kill.uid);
    }
}

// The task's general_lock is kept with it, until signalfd_task_files_release: a
// task gives up its files or changes them for others only under that lock, so the
// last reference is its own, and nothing is closed here, under the sender's locks.
static struct fdtable *signalfd_task_files_retain(struct task *task) {
    struct fdtable *files = NULL;
    // trylock, not lock: this is called from the signal-delivery path while
    // the sender holds a reference on `task` (see do_kill's pid_get_task_ref)
    // and possibly sighand->lock/pids_lock. A task mid-exit holds its own
    // general_lock for the entire do_exit() nanosleep-retry loop, which is
    // itself waiting for the sender's held reference to be dropped -- a
    // blocking lock() here deadlocks the two permanently (observed: a
    // SIGKILL-proof hang, kill()'s caller stuck here while its target spun
    // in do_exit forever). Same reasoning as the files->lock trylock below:
    // if general_lock isn't free, skip the signalfd wakeup optimization --
    // the signal is already recorded in task->pending either way.
    if (trylock(&task->general_lock) != 0)
        return NULL;
    if (!task->exiting && task->files != NULL)
        files = fdtable_retain(task->files);
    if (files == NULL)
        unlock(&task->general_lock);
    return files;
}

static void signalfd_task_files_release(struct task *task, struct fdtable *files) {
    fdtable_release(files);
    unlock(&task->general_lock);
}

static void signalfd_wakeup_task(struct task *task, int sig) {
    if (task == NULL)
        return;

    struct fdtable *files = signalfd_task_files_retain(task);
    if (files == NULL)
        return;

    // Use trylock to avoid a deadlock: this function is called while
    // sighand->lock (and often pids_lock) is held.  f_close holds
    // files->lock during fdtable_close and may transitively need sighand or
    // pids.  If the files table is currently locked, skip the wakeup — the
    // signal is already pending in task->pending, so the task will find it
    // when it next checks for signals.
    if (trylock(&files->lock) != 0) {
        signalfd_task_files_release(task, files);
        return;
    }
    for (fd_t fd_no = 0; (unsigned) fd_no < files->size; fd_no++) {
        struct fd *fd = fdtable_get(files, fd_no);
        if (fd == NULL || fd->ops != &signalfd_ops || fd->data == NULL)
            continue;
        struct signalfd_state *state = fd->data;
        if (!sigset_has(state->mask, sig))
            continue;
        notify(&fd->cond);
        // Not poll_wakeup(): signalfd_poll (this fd's fd_ops.poll) takes
        // current->sighand->lock, and poll_wait holds poll->lock across its
        // call to fd->ops->poll() (poll->lock -> sighand->lock order). We get
        // here with sighand->lock already held, so a blocking poll_wakeup()
        // (fd->poll_lock -> poll->lock) would be the reverse order -- an
        // AB-BA deadlock against a thread mid-epoll_wait on this same
        // signalfd. See the comment on poll_wakeup_trylock() in fs/poll.c.
        poll_wakeup_trylock(fd, POLL_READ);
    }
    unlock(&files->lock);
    signalfd_task_files_release(task, files);
}

// Is anything this signalfd watches already queued? Both queues: a
// process-directed signal (e.g. SIGCHLD via send_signal_to_process) lives in the
// shared one, not this thread's own, and a signalfd on any sibling thread must
// still see it. Caller must NOT hold sighand->lock.
static bool signalfd_has_pending(sigset_t_ mask) {
    bool found = false;
    struct sigqueue *sigqueue;
    // A poll asks with its own lock held, and must not wait for this one, held
    // while a handler's frame is written: that can wait for the address space,
    // and whoever has it for the poll. The sets say what the queues hold.
    if (trylock(&current->sighand->lock) != 0)
        return ((__atomic_load_n(&current->pending, __ATOMIC_ACQUIRE) | task_group_pending(current)) & mask) != 0;
    list_for_each_entry(&current->queue, sigqueue, queue) {
        if (sigset_has(mask, sigqueue->info.sig)) {
            found = true;
            goto out;
        }
    }
    list_for_each_entry(&current->sighand->queue, sigqueue, queue) {
        if (sigset_has(mask, sigqueue->info.sig)) {
            found = true;
            goto out;
        }
    }
out:
    unlock(&current->sighand->lock);
    return found;
}

static int signalfd_poll(struct fd *fd) {
    struct signalfd_state *state = fd->data;
    if (state == NULL)
        return POLL_ERR;
    return signalfd_has_pending(__atomic_load_n(&state->mask, __ATOMIC_RELAXED)) ? POLL_READ : 0;
}

static ssize_t signalfd_read(struct fd *fd, void *buf, size_t bufsize) {
    struct signalfd_state *state = fd->data;
    if (state == NULL)
        return _EINVAL;
    if (bufsize < sizeof(struct signalfd_siginfo_))
        return _EINVAL;

    size_t max_infos = bufsize / sizeof(struct signalfd_siginfo_);
    size_t count = 0;
    lock(&fd->lock, 0);
    while (count == 0) {
        lock(&current->sighand->lock, 0);
        while (count < max_infos) {
            struct siginfo_ info;
            if (!signal_take_next_locked(current, state->mask, &info))
                break;
            signalfd_info_from_siginfo(&((struct signalfd_siginfo_ *) buf)[count], &info);
            count++;
        }
        unlock(&current->sighand->lock);
        if (count != 0)
            break;
        if (fd->flags & O_NONBLOCK_) {
            unlock(&fd->lock);
            return _EAGAIN;
        }
        int err = wait_for_blocked(&fd->cond, &fd->lock, NULL);
        if (err != 0) {
            // A signal this fd watches is BLOCKED in the caller -- that is what
            // makes signalfd work at all -- so its arrival is the event being
            // waited for, not an interruption. wait_for reports ANY pending
            // signal as _EINTR without asking which, so a read that was
            // already blocking when the signal landed came back EINTR and the
            // record stayed queued: the ordinary signal-driven event loop
            // (block, signalfd, read) failed exactly when it was doing its job,
            // and only a read issued after the signal had already arrived
            // worked. Re-check before believing the interruption.
            if (!signalfd_has_pending(state->mask)) {
                unlock(&fd->lock);
                return err;
            }
        }
    }
    unlock(&fd->lock);
    return count * sizeof(struct signalfd_siginfo_);
}

static int signalfd_close(struct fd *fd) {
    free(fd->data);
    fd->data = NULL;
    return 0;
}

static void signalfd_show_fdinfo(struct fd *fd, struct proc_data *buf) {
    struct signalfd_state *state = fd->data;
    proc_printf(buf, "sigmask:\t%016llx\n", (unsigned long long) (state != NULL ? state->mask : 0));
}

static struct fd_ops signalfd_ops = {
    .name = "signalfd",
    .anon_inode_class = "[signalfd]",
    .read = signalfd_read,
    .poll = signalfd_poll,
    .poll_plain = true,
    .close = signalfd_close,
    .show_fdinfo = signalfd_show_fdinfo,
};

int_t sys_signalfd4(int_t fd_no, addr_t mask_addr, dword_t sigsetsize, int_t flags) {
    return sys_signalfd4_guest(fd_no, mask_addr, sigsetsize, flags);
}

int_t sys_signalfd4_guest(int_t fd_no, guest_addr_t mask_addr, dword_t sigsetsize, int_t flags) {
    if (sigsetsize != sizeof(sigset_t_))
        return _EINVAL;
    if (flags & ~(O_CLOEXEC_ | O_NONBLOCK_))
        return _EINVAL;

    sigset_t_ mask;
    if (user_get(mask_addr, mask))
        return _EFAULT;
    mask &= ~UNBLOCKABLE_MASK;

    if (fd_no != -1) {
        struct fd *fd = f_get(fd_no);
        if (fd == NULL)
            return _EBADF;
        if (fd->ops != &signalfd_ops || fd->data == NULL)
            return _EINVAL;
        lock(&fd->lock, 0);
        __atomic_store_n(&((struct signalfd_state *) fd->data)->mask, mask, __ATOMIC_RELAXED);
        // Whoever waits on it waits for these now, and one may be pending.
        notify(&fd->cond);
        unlock(&fd->lock);
        poll_wakeup(fd, POLL_READ);
        return fd_no;
    }

    struct fd *fd = adhoc_fd_create(&signalfd_ops);
    if (fd == NULL)
        return _ENOMEM;
    struct signalfd_state *state = malloc(sizeof(*state));
    if (state == NULL) {
        fd_close(fd);
        return _ENOMEM;
    }
    *state = (struct signalfd_state) {.mask = mask};
    fd->data = state;
    return f_install(fd, flags);
}

int_t sys_signalfd(int_t fd, addr_t mask_addr, dword_t sigsetsize) {
    return sys_signalfd4_guest(fd, mask_addr, sigsetsize, 0);
}

int_t sys_signalfd_guest(int_t fd, guest_addr_t mask_addr, dword_t sigsetsize) {
    return sys_signalfd4_guest(fd, mask_addr, sigsetsize, 0);
}
