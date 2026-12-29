// Part of kernel/checkpoint.c, which #includes it here: writing each task, and the save itself.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

// The description of one descriptor seen for the first time: what kind it
// is, and what travels with it -- which standard stream, which pty or
// terminal, a pipe's or a connected pair's queued bytes, an anonymous
// object's contents, a socket's name. 0, or the error that refuses the save.
static int ckpt_describe_fd(struct ckpt_saved_fd *s) {
    int ret;
    s->kind = ckpt_classify_fd((int) s->num, s->fd, s->path,
                               sizeof(s->path));
    if (s->kind == 0)
        return _EOPNOTSUPP;
    // A standard stream travels as WHICH one it is, 0, 1 or 2.
    s->offset = s->kind == CKPT_FD_STDIO ? (uint64_t) (s->fd->host_stdio - 1)
                                         : ckpt_fd_offset(s->fd);
    // A pty travels as its NUMBER: that is what pairs a master with
    // its slave across a restore, where both get new ones.
    if (s->kind == CKPT_FD_PTY_MASTER || s->kind == CKPT_FD_PTY_SLAVE) {
        struct tty *terminal = fd_tty(s->fd);
        s->offset = terminal != NULL ? (uint64_t) terminal->num : 0;
    }
    // And a terminal travels as WHICH terminal it is -- driver major
    // and number -- not merely as a path: a descriptor opened through
    // /dev/tty records "/dev/tty", which names no terminal at all, and
    // one held by a process not on that terminal (the tmux server
    // holds every attached client's) has to be found again by what it
    // is. See ckpt_restore_tty_record.
    if (s->kind == CKPT_FD_TTY) {
        struct tty *terminal = fd_tty(s->fd);
        s->offset = terminal != NULL
                ? ckpt_tty_identity(terminal->type, terminal->num) : 0;
    }
    if (s->kind == CKPT_FD_NTSYNC_DEV)
        s->offset = ntsync_ckpt_dev_ident(s->fd);
    if (s->kind == CKPT_FD_CHR && tun_fd_is(s->fd))
        s->offset = (uint64_t) tun_ckpt_index(s->fd);
    if (s->kind == CKPT_FD_PIPE) {
        // A read end carries the contents.
        if (!(s->fd->flags & O_WRONLY_)) {
            size_t len;
            s->pipe_bytes = fifo_file_peek(s->fd->fifo, &len);
            if (s->pipe_bytes == NULL && fifo_file_queued(s->fd->fifo) != 0)
                return _ENOMEM;
            s->pipe_len = len;
        }
        s->offset = s->pipe_len;
    }
    if ((ret = ckpt_describe_anon(s)) < 0)
        return ret;
    // Asked while everything is frozen, which is the only moment the
    // answer is stable: it reads the host socket's own name and
    // whether it has a peer.
    if (s->kind == CKPT_FD_SOCKET &&
            (ret = sock_ckpt_describe(s->fd, &s->sock)) < 0)
        return ret;
    // A connected local pair's queue travels with it, the way a pipe's
    // leftover bytes do: `offset` says how many follow the record.
    if (s->kind == CKPT_FD_SOCKET) {
        s->offset = 0;
        if (s->sock.state == SOCK_CKPT_PAIR) {
            size_t qlen = 0;
            s->pipe_bytes = sock_ckpt_queued(s->fd, &qlen);
            s->pipe_len = s->pipe_bytes != NULL ? qlen : 0;
            s->offset = s->pipe_len;
        }
    }
    return 0;
}

// What a process's standard streams were looking at, gathered across its
// descriptors by ckpt_note_terminal.
struct ckpt_tty_seen {
    uint32_t kind;
    int num;
    int session, fg_group;
    struct termios_ termios;
    struct winsize_ winsize;
    char path[64];
};

// WHICH terminal this process's standard streams were on, asked of
// every descriptor rather than only the ones being described. A shell
// and the login that forked it hold the SAME struct fd for their
// terminal, so the second is a CKPT_FD_REF -- and looking only at
// descriptions recorded every process but the first in a session as
// having no terminal, which put them all back on the console. The
// question here is not "what does this descriptor need in order to
// come back", it is "what was this process looking at".
// fd_tty, not s->fd->tty: the field is a union arm and is only a tty
// pointer on a descriptor that IS one. A daemon with its standard
// streams on /dev/null or a socket read as having a terminal and this
// locked whatever the arm held (see fs/tty.h).
static void ckpt_note_terminal(const struct ckpt_saved_fd *s, struct ckpt_header *h,
        struct ckpt_tty_seen *t) {
    struct tty *fd_terminal = fd_tty(s->fd);
    if (s->num <= 2 && fd_terminal != NULL) {
        // tty->type is the driver's major, which is what pty_open_fake
        // set; the device node's rdev is a second-hand copy of it.
        int major = fd_terminal->type;
        bool pts = major == TTY_PSEUDO_SLAVE_MAJOR;
        // A pty always wins over a console: it is the terminal a person is
        // looking at, and a process holding both is one that opened the
        // console for logging.
        if (pts ? t->kind != CKPT_TTY_PTS : t->kind == CKPT_TTY_NONE) {
            t->kind = pts ? CKPT_TTY_PTS : CKPT_TTY_CONSOLE;
            t->num = fd_terminal->num;
            lock(&fd_terminal->lock, 0);
            t->session = fd_terminal->session;
            t->fg_group = fd_terminal->fg_group;
            t->termios = fd_terminal->termios;
            t->winsize = fd_terminal->winsize;
            unlock(&fd_terminal->lock);
            char p[MAX_PATH + 1];
            if (generic_getpath_backing(s->fd, p) >= 0 && p[0] == '/')
                snprintf(t->path, sizeof(t->path), "%s", p);
            else
                t->path[0] = '\0';
            // The image's console, as a fallback for a record that names
            // no path of its own. A pty must never set it: the app has
            // BOTH -- a console supervisor and a session window -- and
            // whichever was described first used to win, which is how a
            // session on /dev/pts/1 came back on /dev/console.
            if (!pts && h->console[0] == '\0' && t->path[0] == '/') {
                snprintf(h->console, sizeof(h->console), "%s", t->path);
                h->console_major = (uint32_t) major;
                h->console_minor = dev_minor(s->fd->stat.rdev);
            }
        }
    }
}

// One task, written in full: its record, its register file, its signal
// dispositions and limits, its address space, its descriptors.
//
// `current` is REPOINTED at the task for the duration. That is an established
// move in this tree (kernel/init.c does it in three places) and it is what
// lets every helper below -- generic_getpath, mem_ptr, the filesystem's lseek
// -- be the ordinary one rather than a second copy that takes an explicit
// task. Safe because every other task is frozen; unsafe the moment that stops
// being true.
//
// Three shapes, sharing the descriptor half: an ordinary task, a NATIVE task
// (no address space to photograph, a self-description instead), and a zombie
// (a status and nothing else).
static int ckpt_save_task(struct ckpt_writer *w, struct task *task,
        struct ckpt_header *h, uint64_t *pages_out, struct ckpt_fd_ids *ids,
        const struct ckpt_shares *sh) {
    struct task *saved_current = current;
    current = task;
    int ret = 0;

    const struct native_program *prog = native_program_running(task);
    struct ckpt_saved_fd *saved = NULL;
    unsigned nfds = 0;
    // Both released at `out`, which a descriptor that cannot be described
    // reaches before either is set: declared here, where the jump cannot
    // skip them, so the unwind never reads them uninitialised.
    struct mem *mem = NULL;
    char *native_env = NULL;
    struct posix_timer_ckpt *posix = NULL;
    struct ckpt_sigqueue *own_signals = NULL, *group_signals = NULL;

    bool departed = ckpt_task_departed(task);
    bool as_killed = ckpt_task_as_killed(task);
    // Frozen, a task cannot start to exit. One that is exiting now was kept as a
    // departed leader and has since lost its last thread, without being marked a
    // zombie yet. That is what it is about to be, and its descriptors are gone.
    if (task->zombie || departed || as_killed || ckpt_task_is_leaving(task)) {
        // Nothing but the status its parent has not collected. No address
        // space, no descriptors, no register file -- a zombie has already run
        // its last instruction, and what makes it worth recording is that
        // something is still going to wait() for it. A departed leader is the
        // same, before its process has finished.
        struct ckpt_task z = {
            .pid = task->pid,
            .ppid = task->parent != NULL ? task->parent->pid : 0,
            .pgid = task->group != NULL ? task->group->pgid : 0,
            .sid = task->group != NULL ? task->group->sid : 0,
            .abi = (uint32_t) task->abi,
            .zombie = departed && !as_killed ? 0 : 1,
            .departed = departed && !as_killed ? 1 : 0,
            // Killed by SIGKILL, in wait()'s encoding (do_exit_group(sig)).
            .exit_code = as_killed ? 9 : task->exit_code,
            .exit_signal = task->exit_signal,
            .n_sigactions = NUM_SIGS,
            .tgid = (uint32_t) task->tgid,
            .start_time_ticks = task->start_time_ticks,
        };
        task_usage_ckpt_save(task, as_killed, &z.usage);
        memcpy(z.comm, task->comm, sizeof(z.comm));
        CKPT_TRACE("save pid %d (ppid %d) %s: %s, exit code %#x\n",
                   z.pid, z.ppid, z.comm, departed ? "DEPARTED LEADER" : "ZOMBIE",
                   z.exit_code);
        wr(w, &z, sizeof(z));
        current = saved_current;
        return w->err;
    }

    // ---- the descriptors, gathered for either shape ----------------------
    //
    // Gathered ONCE, with a reference held, and the table lock dropped before
    // anything is asked of them. Two reasons, and the second was found the
    // hard way:
    //
    //  - Classifying twice (a pre-flight pass and then the write) meant
    //    describing a table that could have changed in between.
    //  - Asking a descriptor where it is positioned runs the filesystem's
    //    lseek, and on /proc/ish/checkpoint that regenerates the file --
    //    which walks every task's fd table, including this one. Holding
    //    files->lock across it deadlocked the guest against itself.
    struct fdtable *files = task->files;
    lock(&files->lock, 0);
    unsigned cap = files->size;
    saved = calloc(cap != 0 ? cap : 1, sizeof(*saved));
    if (saved == NULL) {
        unlock(&files->lock);
        current = saved_current;
        return _ENOMEM;
    }
    for (unsigned i = 0; i < files->size; i++) {
        bool moved;
        struct fd *fd = ckpt_recorded_fd(task, files, i, &moved);
        if (fd == NULL)
            continue;
        saved[nfds].num = i;
        saved[nfds].fd = fd_retain(fd);
        saved[nfds].cloexec = !moved && bit_test(i, files->cloexec) ? 1 : 0;
        nfds++;
    }
    unlock(&files->lock);

    struct ckpt_tty_seen tty = {.kind = CKPT_TTY_NONE};
    for (unsigned i = 0; i < nfds; i++) {
        struct ckpt_saved_fd *s = &saved[i];
        s->id = ckpt_fd_id(ids, s->fd, &s->first);
        if (!s->first) {
            // Already described, here or in another process. What matters is
            // that it comes back as the SAME object.
            s->kind = CKPT_FD_REF;
        } else if ((ret = ckpt_describe_fd(s)) < 0) {
            goto out;
        } else if (s->kind == CKPT_FD_FILE) {
            int backing = ckpt_file_backing(w, s->fd, true);
            if (backing >= 0) {
                s->kind = CKPT_FD_DELETED;
                s->backing = (uint32_t) backing;
            }
        }

        ckpt_note_terminal(s, h, &tty);
    }

    // ---- its process's timers, then its signals --------------------------
    //
    // In that order. Reading a timer waits out an expiry its thread is
    // delivering (timer_read), so whatever a timer was found to have fired is
    // queued by the time the queues are read; one that fires after it was
    // read comes back due again as well -- one more overrun on the signal it
    // queued, or a coalesced second SIGALRM. The other order loses the expiry:
    // the signal is not yet queued when the queues are read, and the timer is
    // past it when it is.
    struct group_timers_ckpt timers = {0};
    if (sh->group_timers) {
        posix = calloc(TIMERS_MAX, sizeof(*posix));
        if (posix == NULL) {
            ret = _ENOMEM;
            goto out;
        }
        group_timers_ckpt_describe(task->group, &timers, posix);
    }
    uint32_t n_own_signals = 0, n_group_signals = 0;
    // A native program is re-launched, with what it had pending as before.
    if (prog == NULL &&
            (ret = ckpt_signals_snapshot(task, sh->sighand == 0, &own_signals,
                                         &n_own_signals, &group_signals,
                                         &n_group_signals)) < 0)
        goto out;

    // Through the binds, unlike every other path in the image: these two are
    // opened last, when the binds are back (ckpt_restore_dirs), and a chroot
    // into a bind sees what is mounted below the bind's point, not below the
    // directory it shows.
    char cwd[MAX_PATH + 1] = "/", root[MAX_PATH + 1] = "/";
    lock(&task->fs->lock, 0);
    if (task->fs->pwd != NULL)
        generic_getpath(task->fs->pwd, cwd);
    if (task->fs->root != NULL)
        generic_getpath(task->fs->root, root);
    mode_t_ umask = task->fs->umask;
    unlock(&task->fs->lock);
    // Only where the address space is recorded. A native program's counts: its
    // mm names the /AOK/native entry it was exec'd through.
    char exe[MAX_PATH + 1] = "";
    char *exe_memfd = NULL;
    size_t exe_memfd_len = 0;
    if (sh->mm == 0 && task->mm != NULL && task->mm->exefile != NULL) {
        if (memfd_fd_is(task->mm->exefile)) {
            exe_memfd = memfd_ckpt_describe(task->mm->exefile, &exe_memfd_len, CKPT_MEMFD_MAX);
            if (exe_memfd == NULL) {
                exe_memfd_len = 0;
                CKPT_TRACE("  pid %d: its executable is a memfd too large to carry; "
                           "/proc/<pid>/exe restores empty\n", task->pid);
            }
        } else if (generic_getpath_backing(task->mm->exefile, exe) < 0) {
            exe[0] = '\0';
        }
    }

    size_t landlock_len;
    void *landlock = landlock_ckpt_export(task->landlock, &landlock_len);

    struct ckpt_task rec = {
        .pid = task->pid,
        .ppid = task->parent != NULL ? task->parent->pid : 0,
        .pgid = task->group->pgid, .sid = task->group->sid,
        .n_fds = nfds,
        .abi = (uint32_t) task->abi,
        .uid = task->uid, .gid = task->gid,
        .euid = task->euid, .egid = task->egid,
        .suid = task->suid, .sgid = task->sgid,
        .fsuid = task->fsuid, .fsgid = task->fsgid,
        .umask = umask,
        .blocked = task->blocked, .pending = task->pending,
        .altstack = task->altstack, .altstack_size = task->altstack_size,
        .clear_tid = task->clear_tid,
        .exit_signal = task->exit_signal,
        .pdeath_signal = task->pdeath_signal,
        .nice = task->nice,
        .sched_policy = task->sched_policy |
                task->sched_rt_priority << CKPT_SCHED_RT_PRIORITY_SHIFT |
                (task->ioprio >> 13 << 3 | (task->ioprio & 7)) << CKPT_IOPRIO_SHIFT,
        .robust_list = task->robust_list,
        .did_exec = (task->did_exec ? 1 : 0) | (uint32_t) task->cpu_mask << 1,
        .tty_kind = tty.kind,
        .tty_num = (uint32_t) tty.num,
        .tty_session = tty.session,
        .tty_fg_group = tty.fg_group,
        .tty_termios = tty.termios,
        .tty_winsize = tty.winsize,
        .n_sigactions = NUM_SIGS,
        .cwd_len = (uint32_t) strlen(cwd),
        .root_len = (uint32_t) strlen(root),
        .exe_len = (uint32_t) strlen(exe),
        .exe_memfd_len = (uint32_t) exe_memfd_len,
        .cap_effective = {task->cap_effective[0], task->cap_effective[1]},
        .cap_permitted = {task->cap_permitted[0], task->cap_permitted[1]},
        .cap_inheritable = {task->cap_inheritable[0], task->cap_inheritable[1]},
        .cap_ambient = {task->cap_ambient[0], task->cap_ambient[1]},
        .cap_bounding = {task->cap_bounding[0], task->cap_bounding[1]},
        // Bit 0 is keep-caps, as it always was; the other securebits ride
        // above it (task->securebits).
        .keepcaps = (task->keepcaps ? 1u : 0u) | ((uint32_t) task->securebits << 8),
        .no_new_privs = task->no_new_privs ? 1 : 0,
        .seccomp_mode = (uint32_t) __atomic_load_n(&task->seccomp_mode, __ATOMIC_ACQUIRE),
        .seccomp_nprogs = seccomp_filter_count(task->seccomp_filter),
        .landlock_len = (uint32_t) landlock_len,
        .undumpable = atomic_load(&task->group->undumpable) ? 1 : 0,
        .exec_in_user_ns = atomic_load(&task->group->exec_in_user_ns) ? 1 : 0,
        .coredump_filter_diff = atomic_load(&task->group->coredump_filter_diff),
        .thp_disabled = atomic_load(&task->group->thp_disabled) ? 1 : 0,
        .mdwe = task->mm != NULL ? atomic_load(&task->mm->mdwe) : 0,
        .io_flusher = task->io_flusher,
        .timer_slack = task->timer_slack,
        .default_timer_slack = task->default_timer_slack,
        .personality = task->group->personality,
        .ngroups = task->ngroups,
        .tgid = sh->tgid,
        .mm_owner = sh->mm,
        .files_owner = sh->files,
        .fs_owner = sh->fs,
        .sighand_owner = sh->sighand,
        .start_time_ticks = task->start_time_ticks,
        .n_sigqueue = n_own_signals,
        .n_group_sigqueue = n_group_signals,
        .group_timers = sh->group_timers ? 1 : 0,
    };
    task_usage_ckpt_save(task, false, &rec.usage);
    // The call the freezer rewound it over, and what that call has left. Not
    // for a native program, whose calls are not rewound but re-issued, and
    // which is re-launched anyway.
    if (prog == NULL) {
        if (task->sleep_restart_valid) {
            rec.sleep_restart_valid = 1;
            rec.sleep_restart_clock = task->sleep_restart_clock;
            rec.sleep_restart_value_ns = timer_ckpt_carry(
                    timer_ckpt_clock_for(task->sleep_restart_clock, false),
                    ckpt_host_deadline_left_ns(task->sleep_restart_deadline));
        }
        // poll's timeout is MONOTONIC's, as Linux's is.
        if (task->poll_restart_valid) {
            rec.poll_restart_valid = 1;
            rec.poll_restart_value_ns = timer_ckpt_carry(
                    TIMER_CKPT_MONOTONIC,
                    ckpt_host_deadline_left_ns(task->poll_restart_deadline));
        }
        if (task->timed_restart_valid) {
            struct timespec at = task->timed_restart_deadline;
            rec.timed_restart_valid = (uint32_t) task->timed_restart_valid;
            if (task->timed_restart_valid != TIMED_RESTART_CPU)
                rec.timed_restart_value_ns = timer_ckpt_carry(
                        TIMER_CKPT_MONOTONIC, ckpt_host_deadline_left_ns(at));
            else
                rec.timed_restart_value_ns = at.tv_sec > INT64_MAX / 1000000000 - 1
                        ? INT64_MAX : (int64_t) at.tv_sec * 1000000000 + at.tv_nsec;
        }
        rec.restart_pending = (task->restart_nohand_pending ? 1u : 0u) |
                              (task->restart_sys_pending ? 2u : 0u);
    }
    // The owner's record carries the table; this one points at it.
    if (sh->files != 0)
        rec.n_fds = 0;
    memcpy(rec.comm, task->comm, sizeof(rec.comm));
    memcpy(rec.tty_path, tty.path, sizeof(rec.tty_path));

    struct ckpt_count_ctx counts = {0};
    const char *native_state = NULL;
    const char *native_argv = NULL;
    size_t native_env_len = 0;

    if (prog != NULL) {
        // A NATIVE task: no address space worth photographing and no register
        // file that means anything. What travels is the program's name, the
        // argv it was given, and the state it produced about itself when the
        // freeze parked it (checkpoint_native_park runs on its own thread,
        // which is the only place its state exists).
        native_state = task->ckpt_native_state != NULL ? task->ckpt_native_state : "";
        rec.native_standin_child = task->native_standin_child;
        // A stand-in is not re-launched at all, so it is not a restart.
        if (native_state[0] == '\0' && rec.native_standin_child == 0)
            ckpt_note_restarted_native(prog->name);
        native_argv = task->native_cmdline != NULL ? task->native_cmdline : "";
        rec.native = 1;
        rec.native_name_len = (uint32_t) strlen(prog->name);
        rec.native_argv_len = (uint32_t) (task->native_cmdline != NULL
                ? task->native_cmdline_len : 0);
        rec.native_state_len = (uint32_t) strlen(native_state);
        // The environment, as one NUL-separated block. A shell's exported
        // parameters come back with the state script, but the program reads
        // `environ` before it sources anything -- and a restored program with
        // no PATH at all would not find the first thing it was asked to run.
        for (char **e = task->native_env; e != NULL && *e != NULL; e++)
            native_env_len += strlen(*e) + 1;
        if (native_env_len != 0) {
            native_env = malloc(native_env_len);
            if (native_env == NULL) { ret = _ENOMEM; goto out; }
            size_t at = 0;
            for (char **e = task->native_env; *e != NULL; e++) {
                size_t n = strlen(*e) + 1;
                memcpy(native_env + at, *e, n);
                at += n;
            }
        }
        rec.native_env_len = (uint32_t) native_env_len;
        CKPT_TRACE("save pid %d (ppid %d) NATIVE %s: %u fds, %u bytes of state\n",
                   rec.pid, rec.ppid, prog->name, rec.n_fds,
                   rec.native_state_len);
        // The tail, because a state that does not finish is the failure this
        // has to distinguish from one that is simply wrong: the last line is
        // the program's own sentinel.
        CKPT_TRACE("  state ends: %s\n", rec.native_state_len > 90
                   ? native_state + rec.native_state_len - 90 : native_state);
    } else if (sh->mm != 0) {
        // The owner's record carries the address space.
        CKPT_TRACE("save pid %d (tgid %u, ppid %d) %s: shares the address space "
                   "of pid %u%s, pc %#llx\n", rec.pid, rec.tgid, rec.ppid, rec.comm,
                   sh->mm, sh->files != 0 ? " and its descriptors" : "",
                   (unsigned long long) (task->abi == GUEST_ABI_ARM64
                           ? task->cpu.arm64_pc : task->cpu.amd64_rip));
    } else {
        struct mm *mm = task->mm;
        mem = task->mem;
        read_lock(&mem->lock);
        ckpt_for_each_map(w, mem, ckpt_count_map, &counts);
        ckpt_for_each_reservation(mem, ckpt_count_reservation, &counts);
        rec.n_maps = counts.maps + mem->sealed_count;
        rec.n_shm_regions = shm_ckpt_regions(mm, NULL, 0);
        rec.brk_reserve_start = mem->brk_reserve_start;
        rec.brk_reserve_end = mem->brk_reserve_end;
        rec.brk = mm->brk; rec.start_brk = mm->start_brk;
        rec.vdso = mm->vdso; rec.stack_start = mm->stack_start;
        rec.argv_start = mm->argv_start; rec.argv_end = mm->argv_end;
        rec.env_start = mm->env_start; rec.env_end = mm->env_end;
        rec.auxv_start = mm->auxv_start; rec.auxv_end = mm->auxv_end;
        rec.page_limit = mem->page_limit;
        rec.mmap_floor = mem->mmap_floor;
        rec.mmap_ceiling = mem->mmap_ceiling;
        rec.stack_top = mem->stack_top;
        rec.stack_limit_pages = mem->stack_limit_pages;
        CKPT_TRACE("save pid %d (ppid %d pgid %d sid %d) %s: %u maps, %u fds, "
                   "%llu pages, pc %#llx, tty %s%s\n", rec.pid, rec.ppid, rec.pgid,
                   rec.sid, rec.comm, rec.n_maps, rec.n_fds,
                   (unsigned long long) counts.pages,
                   (unsigned long long) (task->abi == GUEST_ABI_ARM64
                           ? task->cpu.arm64_pc : task->cpu.amd64_rip),
                   rec.tty_kind == CKPT_TTY_PTS ? "pts" :
                   rec.tty_kind == CKPT_TTY_CONSOLE ? "console" : "none",
                   rec.tty_kind == CKPT_TTY_PTS ? rec.tty_path : "");
    }

    wr(w, &rec, sizeof(rec));
    wr(w, cwd, rec.cwd_len);
    wr(w, root, rec.root_len);
    wr(w, exe, rec.exe_len);
    if (exe_memfd != NULL)
        wr(w, exe_memfd, rec.exe_memfd_len);
    free(exe_memfd);
    if (rec.ngroups > 0)
        wr(w, task->groups, rec.ngroups * sizeof(*task->groups));
    // A mount namespace of its own is not in an image: the task's files are
    // recorded by where they are on their filesystems, and a restore would
    // put it back in the machine's own tree -- out of whatever it had been
    // confined to. Refuse rather than do that.
    // Nor a user namespace: restored outside it, a task that was root only
    // in a namespace of its own would be whatever its ids say on the machine.
    if (task->user_ns != NULL && w->err == 0) {
        ckpt_refuse("pid %d is in a user namespace of its own (a sandbox), which a "
                    "saved session does not carry", task->pid);
        w->err = _EBUSY;
    }
    // Nor a pid namespace: restored, the task would be an ordinary process
    // among all the others, seeing them and seen.
    if ((task->pid_ns != NULL || task->pid_ns_for_children != NULL) && w->err == 0) {
        ckpt_refuse("pid %d is in a pid namespace of its own (a sandbox), which a "
                    "saved session does not carry", task->pid);
        w->err = _EBUSY;
    }
    // Nor a network namespace: restored, its sockets would be the machine's.
    if (task->net_ns != NULL && w->err == 0) {
        ckpt_refuse("pid %d is in a network namespace of its own (a sandbox), which a "
                    "saved session does not carry", task->pid);
        w->err = _EBUSY;
    }
    // Nor a cgroup namespace: restored, the task would see the whole hierarchy.
    if (task->cgroup_ns != NULL && w->err == 0) {
        ckpt_refuse("pid %d is in a cgroup namespace of its own (a sandbox), which a "
                    "saved session does not carry", task->pid);
        w->err = _EBUSY;
    }
    // Nor a time namespace: restored, the task's clocks would jump by the
    // offset it had, under every deadline it holds.
    if ((task->time_ns != NULL || task->time_ns_for_children != NULL) && w->err == 0) {
        ckpt_refuse("pid %d is in a time namespace of its own (a sandbox), which a "
                    "saved session does not carry", task->pid);
        w->err = _EBUSY;
    }
    if (task->mnt_ns != NULL && w->err == 0) {
        ckpt_refuse("pid %d is in a mount namespace of its own (a sandbox, or a "
                    "service with private mounts), which a saved session does not carry", task->pid);
        w->err = _EBUSY;
    }
    if (rec.seccomp_nprogs > 0) {
        // The task is frozen, so no sibling's TSYNC can change the chain
        // between the count above and this.
        struct seccomp_ckpt_prog *progs = calloc(rec.seccomp_nprogs, sizeof(*progs));
        unsigned n = progs == NULL ? 0 :
                seccomp_ckpt_export(task->seccomp_filter, progs, rec.seccomp_nprogs);
        if (progs == NULL || n != rec.seccomp_nprogs) {
            // The record already promised them; an image without them would
            // restore the process unconfined. Refuse the whole save instead.
            ckpt_refuse("pid %d: could not record its seccomp filters", task->pid);
            w->err = _ENOMEM;
        } else {
            for (unsigned i = 0; i < n; i++) {
                struct ckpt_seccomp_prog hdr = {progs[i].log ? 1 : 0, progs[i].abi, progs[i].len};
                wr(w, &hdr, sizeof(hdr));
                wr(w, progs[i].insns, (size_t) progs[i].len * 8);
            }
        }
        free(progs);
    }
    if (task->landlock != NULL && landlock == NULL) {
        ckpt_refuse("pid %d: could not record its Landlock rules", task->pid);
        w->err = _ENOMEM;
    }
    wr(w, landlock, landlock_len);
    free(landlock);

    if (prog != NULL) {
        wr(w, prog->name, rec.native_name_len);
        wr(w, native_argv, rec.native_argv_len);
        wr(w, native_state, rec.native_state_len);
        wr(w, native_env, rec.native_env_len);
    } else {
        // The register file, as bytes. See ckpt_fingerprint for why that is
        // safe and what stops it from being unsafe.
        wr(w, &task->cpu, sizeof(struct cpu_state));

        lock(&task->sighand->lock, 0);
        wr(w, task->sighand->action, sizeof(struct sigaction_) * NUM_SIGS);
        unlock(&task->sighand->lock);

        lock(&task->group->lock, 0);
        wr(w, task->group->limits, sizeof(task->group->limits));
        unlock(&task->group->lock);

        if (mem != NULL) {
            struct ckpt_emit_ctx emit = {
                .w = w, .mem = mem, .group = malloc(CKPT_PAGE_GROUP * PAGE_SIZE),
            };
            if (emit.group == NULL)
                w->err = _ENOMEM;
            ckpt_for_each_map(w, mem, ckpt_emit_map, &emit);
            ckpt_for_each_reservation(mem, ckpt_emit_reservation, &emit);
            for (unsigned i = 0; i < mem->sealed_count; i++) {
                struct ckpt_map m = {
                    .start = (uint64_t) mem->sealed[i].start << PAGE_BITS,
                    .pages = mem->sealed[i].end - mem->sealed[i].start,
                    .kind = CKPT_MAP_SEALED,
                };
                wr(w, &m, sizeof(m));
            }
            free(emit.group);
            read_unlock(&mem->lock);
            mem = NULL;
            struct shm_ckpt_region *regions = calloc(rec.n_shm_regions + 1, sizeof(*regions));
            if (regions == NULL) {
                w->err = _ENOMEM;
            } else {
                shm_ckpt_regions(task->mm, regions, rec.n_shm_regions);
                wr(w, regions, rec.n_shm_regions * sizeof(*regions));
            }
            free(regions);
            *pages_out += counts.pages;
        }
    }

    for (unsigned i = 0; i < rec.n_fds && w->err == 0; i++) {
        struct ckpt_saved_fd *s = &saved[i];
        struct ckpt_fd cf = {
            .fd = s->num,
            .cloexec = s->cloexec,
            .flags = s->fd->flags,
            .kind = (uint32_t) s->kind,
            // For a standard stream the offset is meaningless and the host
            // descriptor it mirrors is what matters, so the field carries
            // that instead; for a pipe it is how many bytes follow.
            .offset = s->offset,
            .path_len = (uint32_t) strlen(s->path),
            .id = s->id,
            .landlock = (s->fd->landlock_no_truncate ? CKPT_LANDLOCK_NO_TRUNCATE : 0) |
                (s->fd->landlock_no_ioctl ? CKPT_LANDLOCK_NO_IOCTL : 0),
            .owner = s->fd->owner,
            .owner_uid = s->fd->async.owner_uid,
            .owner_euid = s->fd->async.owner_euid,
            .async_fd = s->fd->async.fd,
            .async_sig = (uint32_t) s->fd->async.sig,
            .async_flags = (s->fd->async.on ? CKPT_ASYNC_ON : 0) |
                (s->fd->async.owner_tid ? CKPT_ASYNC_TID : 0),
            .pipe_inode = s->kind == CKPT_FD_PIPE ? s->fd->stat.inode :
                          s->kind == CKPT_FD_DELETED ? s->backing : 0,
            .pipe_write_end = s->kind == CKPT_FD_PIPE &&
                    (s->fd->flags & O_WRONLY_) ? 1 : 0,
            .pipe_capacity = s->kind == CKPT_FD_PIPE ?
                    (uint32_t) fifo_file_capacity(s->fd->fifo) : 0,
        };
        if (s->kind == CKPT_FD_PTY_MASTER) {
            uid_t_ ouid, ogid;
            mode_t_ operms;
            if (pty_slave_owner_of(fd_tty(s->fd), &ouid, &ogid, &operms)) {
                cf.pty_uid = ouid;
                cf.pty_gid = ogid;
                cf.pty_perms = operms;
                cf.pty_owner_known = 1;
            }
        }
        CKPT_TRACE("  save fd %u %-5s id %u real_fd %d flags %#x off %llu %s\n",
                   cf.fd, ckpt_kind_name(cf.kind), cf.id, s->fd->real_fd,
                   cf.flags, (unsigned long long) cf.offset, s->path);
        wr(w, &cf, sizeof(cf));
        wr(w, s->path, cf.path_len);
        if (s->pipe_len != 0)
            wr(w, s->pipe_bytes, s->pipe_len);
        if (s->kind == CKPT_FD_SOCKET)
            wr(w, &s->sock, sizeof(s->sock));
    }

    // After the descriptors: the signals, then the timers.
    wr(w, own_signals, (size_t) n_own_signals * sizeof(*own_signals));
    wr(w, group_signals, (size_t) n_group_signals * sizeof(*group_signals));
    if (sh->group_timers) {
        wr(w, &timers, sizeof(timers));
        wr(w, posix, (size_t) timers.n_posix * sizeof(*posix));
    }
    if (n_own_signals != 0 || n_group_signals != 0 || rec.sleep_restart_valid ||
            rec.poll_restart_valid || rec.timed_restart_valid)
        CKPT_TRACE("  pid %d: %u signals queued, %u for the process%s%s\n",
                   task->pid, n_own_signals, n_group_signals,
                   rec.sleep_restart_valid ? ", a sleep's deadline" : "",
                   rec.timed_restart_valid ? ", a timed wait's deadline" : rec.poll_restart_valid ? ", a poll's deadline" : "");
    if (sh->group_timers)
        CKPT_TRACE("  pid %d: itimer %s, %u POSIX timers\n", task->pid,
                   timers.real.armed ? "armed" : "not armed", timers.n_posix);
    ret = w->err;

out:
    free(posix);
    free(own_signals);
    free(group_signals);
    free(native_env);
    if (mem != NULL)
        read_unlock(&mem->lock);
    if (saved != NULL) {
        for (unsigned i = 0; i < nfds; i++) {
            fd_close(saved[i].fd);
            free(saved[i].pipe_bytes);
        }
        free(saved);
    }
    current = saved_current;
    return ret;
}

// Order the tasks so a parent is always written before its children.
//
// Not tidiness: the restore creates each task as a CHILD of one that already
// exists, because that is the only way the parent/child lists and the wait
// machinery come out right. A child written first would have nothing to be
// created under.
static bool ckpt_task_listed(struct task **tasks, unsigned count, struct task *t) {
    for (unsigned i = 0; i < count; i++)
        if (tasks[i] == t)
            return true;
    return false;
}

// And siblings in the order their parent lists them. The restore links each
// task at the end of its parent's children list as it builds it (task.c), so
// the image's order IS the restored list's, and that list is what a wait
// walks: oldest first, so a parent's wait(-1) reaps its oldest zombie first,
// and must after a restore too. The collection comes in pid-table order,
// newest first, and the placement below used to take a ready task wherever it
// found one: four zombies forked 4 5 6 7 came back reaped 7 4 6 5
// (checkpoint_threads.sh, mode order).
//
// So first a walk of the tree: every task with no parent in the image (init,
// a self-parent, one reparented while this was collected), then breadth-first
// each one's children in its list's order, then anything the walk did not
// reach. Parents come before their children in it; the placement keeps that
// order among the tasks it moves past, so it only ever defers a thread to
// after its leader, and a process's children stay in their list's order.
static void ckpt_order_by_tree(struct task **tasks, unsigned count) {
    if (count == 0)
        return;
    struct task **order = malloc(sizeof(*order) * count);
    bool *taken = calloc(count, sizeof(*taken));
    if (order == NULL || taken == NULL) {
        // Still a valid image: parents before children, siblings in the
        // collection's order.
        free(order);
        free(taken);
        return;
    }
    unsigned n = 0;
    complex_lockt(&pids_lock, 0);
    for (unsigned i = 0; i < count; i++) {
        struct task *t = tasks[i];
        if (t->parent == NULL || t->parent == t ||
                !ckpt_task_listed(tasks, count, t->parent)) {
            order[n++] = t;
            taken[i] = true;
        }
    }
    for (unsigned q = 0; q < n; q++) {
        struct task *child;
        list_for_each_entry(&order[q]->children, child, siblings) {
            for (unsigned i = 0; i < count; i++) {
                if (tasks[i] == child && !taken[i]) {
                    order[n++] = child;
                    taken[i] = true;
                    break;
                }
            }
        }
    }
    unlock(&pids_lock);
    for (unsigned i = 0; i < count; i++)
        if (!taken[i])
            order[n++] = tasks[i];
    memcpy(tasks, order, sizeof(*tasks) * count);
    free(order);
    free(taken);
}

// And a thread after its group's leader, which the restore builds the group
// around. The leader is usually the thread's ancestor anyway, but not always:
// once a leader has exited, AOK hands its children to the first live thread
// of the group (find_new_parent), which can leave a thread its OWN parent --
// never ready by the parent rule alone, so a self-parent counts as none.
// The tail loop below used to take such a task "anyway"; it is ordered now.
static void ckpt_order_tasks(struct task **tasks, unsigned count) {
    ckpt_order_by_tree(tasks, count);
    unsigned placed = 0;
    while (placed < count) {
        unsigned progress = 0;
        for (unsigned i = placed; i < count; i++) {
            struct task *t = tasks[i];
            // No usable parent -- itself, or one not in the image -- means
            // init's child, which is what the restore makes it: ready once the
            // first task is down. Never before it: the image's first task must
            // be pid 1, the entry point's own.
            bool parent_ready = t->parent == NULL ||
                    (placed > 0 && (t->parent == t ||
                                    !ckpt_task_listed(tasks, count, t->parent)));
            for (unsigned j = 0; j < placed && !parent_ready; j++)
                if (tasks[j] == t->parent)
                    parent_ready = true;
            struct task *leader = t->group != NULL ? t->group->leader : NULL;
            bool leader_ready = leader == NULL || leader == t ||
                    !ckpt_task_listed(tasks, count, leader) ||
                    ckpt_task_listed(tasks, placed, leader);
            if (!parent_ready || !leader_ready)
                continue;
            // Moved in front of the ones it passed, which keep their order:
            // a swap sent the first of them to where this one was.
            memmove(&tasks[placed + 1], &tasks[placed], sizeof(*tasks) * (i - placed));
            tasks[placed] = t;
            placed++;
            progress++;
        }
        // A task whose parent is not in the snapshot at all -- reparented to
        // init while this was being collected. Take it anyway rather than
        // spinning; the restore reparents it to pid 1, which is where it was
        // going.
        if (progress == 0)
            break;
    }
}

// The externally-triggered form. Same body; the difference is only that there
// is no `current` to leave running, so every task is frozen.
int checkpoint_save_external(const char *host_path) {
    // The caller is NOT a guest task, and it has to say so.
    //
    // `current` is per-thread and the app's UI thread has one: kernel/init.c's
    // become_first_process leaves it pointing at init, and every session start
    // leaves it pointing at that session's own first process. ckpt_freeze_all
    // deliberately does not freeze `current` -- the task asking for a
    // checkpoint is already at a boundary -- so an external save inherited
    // that stale pointer and skipped a task that was running.
    //
    // What that produced is the worst kind of quiet: the skipped task was
    // blocked inside wait(), never woken, never rewound, and its cpu_state was
    // photographed mid-syscall with the program counter already past the
    // instruction. The restored process came back as though its wait had
    // returned, tidied up and exited -- so the session the image was taken to
    // preserve was a pair of zombies a millisecond after the resume, with
    // nothing anywhere reporting a failure. See [[current-is-not-always-your-task]].
    return checkpoint_save_external_flags(host_path, 0);
}

static int ckpt_save(const char *host_path, unsigned flags);

int checkpoint_save_external_flags(const char *host_path, unsigned flags) {
    struct task *saved = current;
    current = NULL;
    int err = ckpt_save(host_path, flags);
    current = saved;
    return err;
}

int checkpoint_save(const char *host_path) {
    return ckpt_save(host_path, 0);
}

// What the last save left out (CKPT_SAVE_LEAVE_OUT), for its status.
static unsigned long ckpt_left_out;
static char ckpt_left_out_note[192];
// The left-out processes whose parent stays: written as zombies killed by
// SIGKILL (ckpt_save_task), which is what they are to that parent -- gone at
// the moment of the save. Dropped outright, a shell's `wait` for one never
// returned: the job was still running as far as the shell knew, and its
// status never came.
static struct task **ckpt_as_killed;
static unsigned ckpt_as_killed_count;

static bool ckpt_task_as_killed(struct task *t) {
    for (unsigned i = 0; i < ckpt_as_killed_count; i++)
        if (ckpt_as_killed[i] == t)
            return true;
    return false;
}

// Whether anything a task holds would refuse the save: the GPU or the Wayland
// view's input, a memfd too large to carry, a descriptor with no restore
// rule, secret memory (memfd_secret), or a namespace of its own
// (ckpt_task_sandboxed). Asked while frozen, before anything is written. The
// descriptors are gathered with a reference and the table lock dropped before any is asked,
// as the writer does (asking one can walk every task's table). A refusal the
// classifier records while answering is put back: this is a question, not the
// save.
static bool ckpt_task_unsaveable(struct task *task) {
    if (ckpt_task_sandboxed(task) || mem_maps_secret(task->mem))
        return true;
    struct fdtable *files = task->files;
    if (files == NULL)
        return false;
    lock(&files->lock, 0);
    unsigned n = files->size;
    struct fd **fds = calloc(n != 0 ? n : 1, sizeof(*fds));
    int *nums = calloc(n != 0 ? n : 1, sizeof(*nums));
    unsigned count = 0;
    for (unsigned i = 0; i < files->size && fds != NULL && nums != NULL; i++) {
        bool moved;
        struct fd *fd = ckpt_recorded_fd(task, files, i, &moved);
        if (fd == NULL)
            continue;
        fds[count] = fd_retain(fd);
        nums[count++] = (int) i;
    }
    unlock(&files->lock);
    if (fds == NULL || nums == NULL) {
        free(fds);
        free(nums);
        return false;
    }
    char refusal[sizeof(ckpt_status.last_refusal)];
    lock(&ckpt_lock, 0);
    memcpy(refusal, ckpt_status.last_refusal, sizeof(refusal));
    unlock(&ckpt_lock);
    char *path = malloc(MAX_PATH);
    bool unsaveable = false;
    for (unsigned i = 0; i < count; i++) {
        struct fd *fd = fds[i];
        if (!unsaveable && path != NULL) {
            if (ckpt_fd_is_gpu(fd, path, MAX_PATH))
                unsaveable = true;
            else if (memfd_fd_is(fd) && memfd_ckpt_size(fd) > CKPT_MEMFD_MAX)
                unsaveable = true;
            else if (ckpt_classify_fd(nums[i], fd, path, MAX_PATH) == 0)
                unsaveable = true;
        }
        fd_close(fd);
    }
    free(path);
    free(fds);
    free(nums);
    lock(&ckpt_lock, 0);
    memcpy(ckpt_status.last_refusal, refusal, sizeof(refusal));
    unlock(&ckpt_lock);
    return unsaveable;
}

// Leave out what cannot be saved, and everything that belongs with it: its
// threads (one process) and their descendants -- the Wayland desktop is
// labwc and every window it started, and a client restored without its
// compositor is a program talking to a dead socket. What is left behind is
// handled as a task reparented mid-collection already is: a kept parent's
// wait for a left-out child finds none, and the restore hands any orphan to
// init. Called frozen, with the snapshot already filtered.
static void ckpt_leave_out(struct task_snapshot *snap) {
    ckpt_left_out = 0;
    ckpt_left_out_note[0] = '\0';
    if (snap->count == 0)
        return;
    bool *out = calloc(snap->count, sizeof(*out));
    if (out == NULL)
        return;
    for (unsigned i = 0; i < snap->count; i++) {
        struct task *t = snap->tasks[i];
        if (!t->zombie && ckpt_task_unsaveable(t)) {
            out[i] = true;
            ckpt_note_name(ckpt_left_out_note, sizeof(ckpt_left_out_note), t->comm);
        }
    }
    complex_lockt(&pids_lock, 0);
    // Then everything that goes with them, until nothing more is added:
    //
    //  - the whole PROCESS GROUP: a job is one unit. The Wayland desktop is the
    //    shell that started it, start-wayland.sh, labwc, wl-present, wayvnc,
    //    tee and the rest, all in one group. Leaving out only the GPU holders
    //    and their children kept wayvnc and the script: after the resume
    //    wayvnc sat detached waiting for a compositor that would never come,
    //    the script waited for wayvnc, and "a Wayland session is already
    //    running" refused every new desktop. Never group 1 (init's), and never
    //    init itself.
    //  - the whole thread group (one process);
    //  - every descendant: a task is out when any ancestor is.
    bool grew = true;
    while (grew) {
        grew = false;
        for (unsigned i = 0; i < snap->count; i++) {
            if (!out[i])
                continue;
            struct tgroup *g = snap->tasks[i]->group;
            pid_t_ pgid = g != NULL ? g->pgid : 0;
            for (unsigned j = 0; j < snap->count; j++) {
                struct task *u = snap->tasks[j];
                if (out[j] || u->pid == 1)
                    continue;
                if (u->group == g ||
                        (pgid > 1 && u->group != NULL && u->group->pgid == pgid)) {
                    out[j] = true;
                    grew = true;
                }
            }
        }
        for (unsigned i = 0; i < snap->count; i++) {
            if (out[i] || snap->tasks[i]->pid == 1)
                continue;
            for (struct task *a = snap->tasks[i]->parent; a != NULL && !out[i]; a = a->parent) {
                for (unsigned j = 0; j < snap->count; j++) {
                    if (out[j] && snap->tasks[j] == a) {
                        out[i] = true;
                        grew = true;
                        break;
                    }
                }
                if (a->parent == a)
                    break;
            }
        }
    }
    // Which of them a kept parent is waiting on: a process leader, out,
    // whose parent is not.
    free(ckpt_as_killed);
    ckpt_as_killed = calloc(snap->count, sizeof(*ckpt_as_killed));
    ckpt_as_killed_count = 0;
    bool *as_killed = calloc(snap->count, sizeof(*as_killed));
    for (unsigned i = 0; i < snap->count && ckpt_as_killed != NULL && as_killed != NULL; i++) {
        struct task *t = snap->tasks[i];
        if (!out[i] || t->group == NULL || t->group->leader != t || t->parent == NULL ||
                t->parent == t)
            continue;
        bool parent_out = false;
        for (unsigned j = 0; j < snap->count; j++)
            if (snap->tasks[j] == t->parent)
                parent_out = out[j];
        if (!parent_out) {
            as_killed[i] = true;
            ckpt_as_killed[ckpt_as_killed_count++] = t;
        }
    }
    unlock(&pids_lock);
    unsigned kept = 0;
    for (unsigned i = 0; i < snap->count; i++) {
        if (out[i])
            ckpt_left_out++;
        if (out[i] && !(as_killed != NULL && as_killed[i]))
            task_ref_cnt_mod(snap->tasks[i], -1);
        else
            snap->tasks[kept++] = snap->tasks[i];
    }
    snap->count = kept;
    free(as_killed);
    free(out);
}

static int ckpt_save_locked(const char *host_path, unsigned flags) {
    int err = ckpt_check_scope();
    if (err < 0)
        return err;

    // Per-image, not cumulative: this describes the save about to be written.
    ckpt_natives_restarted = 0;
    ckpt_natives_note[0] = '\0';

    // WHERE THE TIME WENT. A suspend reported as taking "a minute or more" on
    // a device could not be compared against anything, because the save said
    // only whether it worked. The same image takes a fifth of a second on a
    // Mac, so the minute is not the bytes -- and without a breakdown the only
    // way to find out which phase owns it was to guess, repeatedly.
    //
    // Four phases, each with a different cause if it is the slow one: the
    // FREEZE waits for every task to reach a syscall boundary; the WRITE
    // walks each task's memory, and faults evicted pages back in through
    // mem_ptr(MEM_READ), so a heavily swapped guest pays the pager here; the
    // FSYNC is the storage; the rename is nothing.
    struct timespec t_start = timespec_now(CLOCK_MONOTONIC);
    struct timespec t_frozen = t_start, t_written = t_start, t_synced = t_start;

    // STOP THE MACHINE. Everything below describes tasks that are not running,
    // which is the whole difference between a checkpoint and a photograph of a
    // moving object.
    char blame[192] = "";
    err = ckpt_freeze_all(CKPT_FREEZE_TIMEOUT_MS, blame, sizeof(blame));
    if (err < 0) {
        ckpt_refuse("%s", blame);
        return err;
    }
    t_frozen = timespec_now(CLOCK_MONOTONIC);
    // The guest's clocks at the instant the machine stopped: the moment the
    // image describes, and the last one any guest task saw. Everything a
    // restore counts as time spent stopped is measured from here.
    struct guest_clock_reading clocks;
    guest_clock_read(&clocks);
    struct guest_cpu_usage_saved cpu_usage;
    guest_cpu_usage_save(&cpu_usage);

    // A mount another was mounted over is not in an image either: a restore
    // makes the mounts it knows of in an order of its own, and the one
    // underneath would be gone for good when the one over it is unmounted.
    lock(&mounts_lock, 0);
    char covered_at[MAX_PATH] = "";
    struct mount *covered;
    list_for_each_entry(&mounts, covered, mounts) {
        // The initial namespace's tree only: a mount namespace's own region
        // goes with its tasks, which are refused or left out below.
        if (covered->covered_by != 0 && !covered->lazy_umount && covered->covered_point != NULL &&
                covered->point != NULL && mnt_ns_has_point(&init_mnt_ns, covered->point)) {
            snprintf(covered_at, sizeof(covered_at), "%s", covered->covered_point);
            break;
        }
    }
    unlock(&mounts_lock);
    if (covered_at[0] != '\0') {
        ckpt_thaw_all();
        ckpt_refuse("the mount at %s has another mounted over it, which a saved "
                    "session does not carry", covered_at);
        return _EBUSY;
    }

    // Zombies and departed leaders included: the ordinary collection skips
    // both, and every zombie in a session used to be lost at a save.
    struct task_snapshot snap = {0};
    if (task_snapshot_collect_all(&snap) < 0) {
        ckpt_thaw_all();
        ckpt_refuse("could not enumerate tasks");
        return _EAGAIN;
    }
    // A task inside do_exit has already run its last instruction and has no
    // state left worth carrying. Dropped here rather than in the writer, so
    // the header's task count is the number actually written. Kept: a
    // process's zombie -- not a thread's, which only a tracer waits for, and
    // tracing is not carried -- and a departed leader.
    //
    // Decided under pids_lock, which a departed leader's thread list needs;
    // the references are dropped after it, since dropping the last one can
    // free the task.
    bool *keep = calloc(snap.count != 0 ? snap.count : 1, sizeof(*keep));
    if (keep == NULL) {
        task_snapshot_release(&snap);
        ckpt_thaw_all();
        ckpt_refuse("could not enumerate tasks");
        return _ENOMEM;
    }
    complex_lockt(&pids_lock, 0);
    for (unsigned i = 0; i < snap.count; i++) {
        struct task *t = snap.tasks[i];
        keep[i] = t->zombie ? t->group != NULL && t->group->leader == t
                            : ckpt_task_departed(t) || !ckpt_task_is_leaving(t);
    }
    unlock(&pids_lock);
    unsigned live = 0;
    for (unsigned i = 0; i < snap.count; i++) {
        if (keep[i])
            snap.tasks[live++] = snap.tasks[i];
        else
            task_ref_cnt_mod(snap.tasks[i], -1);
    }
    free(keep);
    snap.count = live;
    ckpt_left_out = 0;
    ckpt_left_out_note[0] = '\0';
    ckpt_as_killed_count = 0;
    if (flags & CKPT_SAVE_LEAVE_OUT)
        ckpt_leave_out(&snap);
    // The freeze let a task blocked in the GPU renderer through unparked; one
    // the image is about to describe must not still be running.
    for (unsigned i = 0; i < snap.count; i++) {
        struct task *t = snap.tasks[i];
        if (t == current || t->zombie || ckpt_task_departed(t) ||
                atomic_load_explicit(&t->ckpt_frozen, memory_order_acquire))
            continue;
        // Not a GPU call, or no longer one: it was asked to park like everyone
        // else, and is on its way. A terminal the app opened since the freeze.
        for (int ms = 0; ms < CKPT_LATE_TIMEOUT_MS &&
                !atomic_load_explicit(&t->ckpt_in_gpu_call, memory_order_acquire) &&
                !atomic_load_explicit(&t->ckpt_frozen, memory_order_acquire); ms += 2) {
            task_wake_for_freeze(t);
            usleep(2000);
        }
        if (atomic_load_explicit(&t->ckpt_frozen, memory_order_acquire))
            continue;
        bool gpu = atomic_load_explicit(&t->ckpt_in_gpu_call, memory_order_acquire);
        pid_t_ pid = t->pid;
        char comm[sizeof(t->comm)];
        memcpy(comm, t->comm, sizeof(comm));
        task_snapshot_release(&snap);
        ckpt_thaw_all();
        if (gpu)
            ckpt_refuse("a Wayland desktop or GPU program is running (pid %d, %s, is in "
                        "a GPU call); close it, then suspend", pid, comm);
        else
            ckpt_refuse("pid %d (%s) was still starting; try again", pid, comm);
        return _EBUSY;
    }
    // Secret memory is never written out, an image included -- Linux will not
    // hibernate while there is any. A descriptor of it is refused with the
    // descriptors; this is a mapping whose descriptor may be closed.
    for (unsigned i = 0; i < snap.count; i++) {
        struct task *t = snap.tasks[i];
        if (t->zombie || ckpt_task_departed(t) || ckpt_task_as_killed(t) || !mem_maps_secret(t->mem))
            continue;
        pid_t_ pid = t->pid;
        char comm[sizeof(t->comm)];
        memcpy(comm, t->comm, sizeof(comm));
        task_snapshot_release(&snap);
        ckpt_thaw_all();
        ckpt_refuse("pid %d (%s) holds secret memory (memfd_secret), which is never "
                    "written out", pid, comm);
        return _EBUSY;
    }
    ckpt_order_tasks(snap.tasks, snap.count);

    // Written to a temporary beside the target and renamed into place only when
    // it is whole.
    //
    // The header goes first, so a file truncated by a kill mid-write still
    // passes checkpoint_peek -- and the session picker then offers it as a real
    // choice, which fails part way through restoring. Worse, opening the target
    // directly meant a save that REFUSED had already destroyed the previous
    // good session by truncating it. With one suspend.img that was bad; with
    // slots it is somebody's other session.
    char tmp_path[PATH_MAX];
    if (snprintf(tmp_path, sizeof(tmp_path), "%s.new", host_path) >= (int) sizeof(tmp_path)) {
        task_snapshot_release(&snap);
        ckpt_thaw_all();
        return _ENAMETOOLONG;
    }
    FILE *f = fopen(tmp_path, "wb");
    if (f != NULL)
        // One write(2) per PAGE otherwise. ckpt_emit_map calls wr() once per
        // 4 KB page, and stdio's default buffer is the file's st_blksize --
        // also 4 KB -- so every page went straight to the kernel as its own
        // write: about 250,000 of them for a 1 GB image. A megabyte of buffer
        // makes that one write per 256 pages.
        //
        // It costs nothing when writes are cheap (measured 610 MB/s either way
        // on a Mac) and it matters when they are not. Under Xcode every write
        // goes through libLogRedirect.dylib's interposer, which is what a
        // suspend that looked hung was doing in its thread dump -- not
        // deadlocked, just paying that toll a quarter of a million times.
        setvbuf(f, NULL, _IOFBF, 1 << 20);
    if (f == NULL) {
        err = errno_map();
        task_snapshot_release(&snap);
        ckpt_thaw_all();
        return err;
    }
    struct ckpt_writer w = { .f = f };

    struct ckpt_header h = {
        .version = CKPT_VERSION,
        // The first task's, not `current`'s: an external caller (the app's
        // backgrounding path) is not a guest task at all.
        .abi = (uint32_t) snap.tasks[0]->abi,
        .cpu_state_size = (uint32_t) sizeof(struct cpu_state),
        .page_size = PAGE_SIZE,
        .build_fingerprint = ckpt_fingerprint(),
        .n_tasks = snap.count,
        .clock_monotonic_ns = clocks.monotonic_ns,
        .clock_boottime_ns = clocks.boottime_ns,
        .clock_raw_ns = clocks.raw_ns,
        .clock_realtime_ns = clocks.realtime_ns,
        .clock_boot_time = clocks.boot_time,
        .cpu_usage = cpu_usage,
    };
    memcpy(h.magic, CKPT_MAGIC, sizeof(h.magic));
    // The UTS namespace. init's, which is the one every AOK task is in unless
    // it unshared -- and the one the resume path has to put back, because it
    // returns before the boot code that seeds it.
    lock(&init_uts_ns.lock, 0);
    snprintf(h.hostname, sizeof(h.hostname), "%s", init_uts_ns.hostname);
    snprintf(h.domainname, sizeof(h.domainname), "%s", init_uts_ns.domainname);
    unlock(&init_uts_ns.lock);
    h.root_identity = ckpt_running_root(h.root_name, sizeof(h.root_name));
    // Written now and rewritten at the end: the page count and the stdio kind
    // are only known once every task has been walked, and the header has to
    // come first in the file.
    long header_at = ftell(f);
    wr(&w, &h, sizeof(h));

    // Before the tasks, because their descriptors name these paths and the
    // reopen on the far side needs the tree to already be there.
    if (w.err == 0) {
        int merr = ckpt_mounts_save(&w, &h.n_mounts);
        if (merr < 0) {
            ckpt_refuse("could not write the list of mounts (%d)", -merr);
            err = merr;
        }
    }
    if (err == 0 && w.err == 0) {
        char *cgroups;
        size_t size;
        int cerr = cgroup2_ckpt_save(&cgroups, &size);
        if (cerr < 0) {
            ckpt_refuse("could not write the cgroups (%d)", -cerr);
            err = cerr;
        } else {
            wr(&w, cgroups, size);
            h.cgroups_size = size;
            free(cgroups);
        }
    }
    if (err == 0 && w.err == 0) {
        char *sysv;
        size_t size;
        int serr = sysv_ckpt_save(&sysv, &size);
        if (serr == 0 && size > CKPT_SYSV_MAX) {
            free(sysv);
            serr = _E2BIG;
        }
        if (serr < 0) {
            ckpt_refuse("could not write the semaphores and message queues (%d)", -serr);
            err = serr;
        } else {
            wr(&w, sysv, size);
            h.sysv_size = size;
            free(sysv);
        }
    }
    if (err == 0 && w.err == 0) {
        char *keys = NULL;
        size_t size = 0;
        int kerr = keys_ckpt_save(snap.tasks, snap.count, &keys, &size);
        if (kerr == 0 && size > CKPT_SYSV_MAX)
            kerr = _E2BIG;
        if (kerr < 0) {
            ckpt_refuse("could not write the keyrings (%d)", -kerr);
            err = kerr;
        } else {
            wr(&w, keys, size);
            h.keys_size = size;
        }
        free(keys);
    }
    if (err == 0 && w.err == 0) {
        char *settings = NULL;
        size_t size = 0;
        int serr = sysctl_ckpt_save(&settings, &size);
        if (serr < 0) {
            ckpt_refuse("could not write the /proc/sys settings (%d)", -serr);
            err = serr;
        } else {
            wr(&w, settings, size);
            h.sysctl_size = size;
        }
        free(settings);
    }
    if (err == 0 && w.err == 0) {
        char *links = NULL;
        size_t size = 0;
        int lerr = net_vif_ckpt_save(&links, &size);
        if (lerr < 0) {
            ckpt_refuse("could not write the network links (%d)", -lerr);
            err = lerr;
        } else {
            wr(&w, links, size);
            h.links_size = size;
        }
        free(links);
    }
    if (err == 0 && w.err == 0) {
        char *rules = NULL;
        size_t size = 0;
        int nerr = net_nf_ckpt_save(&rules, &size);
        if (nerr < 0) {
            ckpt_refuse("could not write the packet filter's rules (%d)", -nerr);
            err = nerr;
        } else {
            wr(&w, rules, size);
            h.rules_size = size;
        }
        free(rules);
    }
    if (err == 0 && w.err == 0) {
        int terr = ckpt_tmpfs_save(&w, snap.tasks[0], &h.n_tmpfs);
        if (terr < 0) {
            ckpt_refuse("could not write the tmpfs contents (%d)", -terr);
            err = terr;
        }
    }

    if (err == 0 && w.err == 0)
        ckpt_save_backings(&w, snap.tasks, snap.count, &h.n_backings);

    uint64_t pages = 0;
    // One id space for the whole image, so a descriptor two processes share is
    // described once and referenced from the other.
    struct ckpt_fd_ids ids = {0};
    for (unsigned i = 0; i < snap.count && err == 0; i++) {
        struct ckpt_shares sh = ckpt_shares_of(snap.tasks, i);
        err = ckpt_save_task(&w, snap.tasks[i], &h, &pages, &ids, &sh);
    }
    if (err == 0 && w.err == 0)
        err = ckpt_save_epoll_regs(&w, &ids, &h.n_epoll_regs);
    unsigned nfds_total = ids.count;
    free(ids.fds);
    task_snapshot_release(&snap);

    t_written = timespec_now(CLOCK_MONOTONIC);
    // How long the image is SUPPOSED to be, taken before the seek back to
    // rewrite the header. Checked against the file once it is closed.
    off_t expect_size = -1;
    if (err == 0 && w.err == 0) {
        expect_size = ftello(f);
        h.total_pages = pages;
        if (fseek(f, header_at, SEEK_SET) == 0)
            wr(&w, &h, sizeof(h));
        else
            w.err = errno_map();
    }
    if (err == 0)
        err = w.err;
    if (fclose(f) != 0 && err == 0)
        err = errno_map();
    ckpt_writer_close_probe(&w);
    ckpt_free_backings(&w);

    // The image is only as good as what actually reached the disk, and until
    // now nothing confirmed that it had. Every error path above reports a
    // failure honestly, but a save that comes back 0 was simply BELIEVED --
    // and a believed save that is short produces an image that cannot be
    // restored, which the next launch reports as "there was no session",
    // blaming the restore for what the suspend did.
    //
    // Cheap: one stat against a length we already know. It cannot catch a
    // corrupt image, but it catches a truncated one, which is what an
    // interrupted or short write leaves behind.
    if (err == 0 && expect_size >= 0) {
        struct stat img_st;
        if (stat(tmp_path, &img_st) != 0) {
            err = errno_map();
        } else if (img_st.st_size != expect_size) {
            ckpt_refuse("the session image is %lld bytes, not the %lld written "
                        "-- refusing to keep a truncated one",
                        (long long) img_st.st_size, (long long) expect_size);
            err = _EIO;
        }
    }

    // A SUSPEND stays frozen (CKPT_SAVE_AND_HALT): the machine has stopped and
    // the image is the only thing that continues it, so nothing may run past
    // the moment it describes. Held only while the save is still going well --
    // every failure from here down thaws, because a guest that is still
    // running beats one stopped with no image to show for it.
    const bool and_halt = (flags & CKPT_SAVE_AND_HALT) != 0;
    if (!and_halt)
        ckpt_thaw_all();

    if (err != 0) {
        if (and_halt)
            ckpt_thaw_all();
        unlink(tmp_path);   // whatever was already at host_path is untouched
        return err;
    }

    // Durable before it is visible, and both steps AFTER the thaw: the guest
    // does not have to be stopped for an fsync, and on a session-sized image
    // that is the longest part of the whole save. (A suspend is still frozen
    // here, and that is the point -- it is not going to run again.)
    int img_fd = open(tmp_path, O_RDONLY);
    if (img_fd >= 0) {
        fsync(img_fd);
        close(img_fd);
    }
    t_synced = timespec_now(CLOCK_MONOTONIC);
    if (rename(tmp_path, host_path) != 0) {
        err = errno_map();
        if (and_halt)
            ckpt_thaw_all();
        unlink(tmp_path);
        return err;
    }
    // The rename itself has to survive a power cut, which means fsyncing the
    // directory that now names the file.
    char dir_path[PATH_MAX];
    snprintf(dir_path, sizeof(dir_path), "%s", host_path);
    char *slash = strrchr(dir_path, '/');
    if (slash != NULL) {
        if (slash == dir_path)
            dir_path[1] = '\0';
        else
            *slash = '\0';
        int dir_fd = open(dir_path, O_RDONLY);
        if (dir_fd >= 0) {
            fsync(dir_fd);
            close(dir_fd);
        }
    }

    // One line saying where the time went. Always, not under a debug flag: a
    // suspend is user-visible and a slow one is a bug report, and the whole
    // reason this exists is that "it takes a minute" could not be turned into
    // a question without it.
    {
        struct timespec t_end = timespec_now(CLOCK_MONOTONIC);
        #define CKPT_MS(a, b) ((double) ((b).tv_sec - (a).tv_sec) * 1000.0 + \
                               (double) ((b).tv_nsec - (a).tv_nsec) / 1000000.0)
        printk("checkpoint: saved %u tasks, %llu pages, %lld bytes in %.0f ms "
               "(freeze %.0f, write %.0f, fsync %.0f)\n",
               h.n_tasks, (unsigned long long) pages,
               (long long) expect_size, CKPT_MS(t_start, t_end),
               CKPT_MS(t_start, t_frozen), CKPT_MS(t_frozen, t_written),
               CKPT_MS(t_written, t_synced));
        #undef CKPT_MS
    }

    lock(&ckpt_lock, 0);
    ckpt_status.saves++;
    ckpt_status.last_err = 0;
    ckpt_status.last_refusal[0] = '\0';
    snprintf(ckpt_status.last_path, sizeof(ckpt_status.last_path), "%s", host_path);
    ckpt_status.pages = (unsigned long) pages;
    ckpt_status.tasks = h.n_tasks;
    ckpt_status.natives_restarted = ckpt_natives_restarted;
    ckpt_status.left_out = ckpt_left_out;
    snprintf(ckpt_status.left_out_note, sizeof(ckpt_status.left_out_note), "%s", ckpt_left_out_note);
    snprintf(ckpt_status.natives_note, sizeof(ckpt_status.natives_note),
             "%s", ckpt_natives_note);
    ckpt_status.fds = nfds_total;
    ckpt_status.bytes = (unsigned long long) pages * PAGE_SIZE;
    unlock(&ckpt_lock);
    return 0;
}

static int ckpt_save(const char *host_path, unsigned flags) {
    if (current == NULL) {
        pthread_mutex_lock(&ckpt_save_lock);
    } else if (pthread_mutex_trylock(&ckpt_save_lock) != 0) {
        // A guest task can't wait its turn: the save holding this is waiting for
        // that task to park.
        ckpt_refuse("another save is still being written");
        return _EBUSY;
    }
    int err = ckpt_save_locked(host_path, flags);
    pthread_mutex_unlock(&ckpt_save_lock);
    return err;
}
