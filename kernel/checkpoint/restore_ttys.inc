// Part of kernel/checkpoint.c, which #includes it here: restoring terminal descriptions, credentials, signals and timers.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

// ---- terminal descriptions ------------------------------------------------
//
// A terminal record (CKPT_FD_TTY) is one DESCRIPTION of a terminal the image
// does not own -- a window's pty, or the console. Each comes back as the
// description it was: on the terminal it names, with its own flags.
//
// There used to be one descriptor per terminal, handed to every terminal
// record of every process that used it, and chosen by the HOLDER's own
// terminal rather than by the record's. Three things went wrong with that:
//
//   - flags were never put back, so a description a program had made
//     non-blocking came back blocking. tmux makes the terminal of every client
//     it serves non-blocking, and a server that blocks writing to a terminal
//     nobody is draining stops serving every pane;
//   - a program's separate open of its terminal (less, vi and ssh open
//     /dev/tty) was merged into the session's shared description, flags and
//     all;
//   - a descriptor on a terminal that is not its holder's own -- the tmux
//     server holds every attached client's -- was given the holder's own
//     standard streams: another terminal, or none at all.

// The set a pty record names, by the number the image knew it by. Two sets can
// name one terminal (a process that called setsid and stayed on its parent's
// terminal is given one of its own); the holder's own session wins the tie.
static struct ckpt_stdio_set *ckpt_set_for_pts(struct ckpt_restore_state *st,
        int num, uint32_t sid) {
    struct ckpt_stdio_set *any = NULL;
    for (uint32_t i = 0; i < st->set_count; i++) {
        struct ckpt_stdio_set *set = &st->sets[i];
        if (set->old_kind != CKPT_TTY_PTS || set->old_num != num)
            continue;
        if (set->sid == sid)
            return set;
        if (any == NULL)
            any = set;
    }
    return any;
}

// The descriptor a terminal description comes back as, on this set's terminal:
// the set's own if the description is the one it stands for -- the first one
// mapped onto it claims it, and its flags are put on it -- and otherwise a
// descriptor of its own, opened on the same terminal with its own flags.
// O_NOCTTY: which process has the terminal as its controlling one is restored
// separately (ckpt_join_terminal), and an open must not decide it. Returns a
// new reference, or NULL with nothing to give.
static struct fd *ckpt_tty_description(struct ckpt_stdio_set *set, uint32_t id,
        int flags) {
    struct fd *primary = set->stdio[0];
    if (primary != NULL && fd_tty(primary) != NULL &&
            (!set->claimed || set->primary_id == id)) {
        if (!set->claimed) {
            set->claimed = true;
            set->primary_id = id;
            fd_setflags(primary, flags);
        }
        return fd_retain(primary);
    }
    struct fd *fd = generic_open(set->path, ckpt_reopen_flags((uint32_t) flags) | O_NOCTTY_, 0);
    if (!IS_ERR(fd))
        return fd;
    // Could not open it again. Share the set's own rather than lose the
    // descriptor, which is what every terminal record used to get.
    CKPT_TRACE("  terminal %s could not be opened again (%d); sharing its "
               "session's descriptor\n", set->path, (int) PTR_ERR(fd));
    return primary != NULL ? fd_retain(primary) : NULL;
}

static int ckpt_defer_tty(struct ckpt_restore_state *st, uint32_t id, int num,
        uint32_t sid, int flags, struct task *task, uint32_t fd, bool cloexec,
        bool head) {
    if (st->pending_tty_count == st->pending_tty_cap) {
        uint32_t cap = st->pending_tty_cap ? st->pending_tty_cap * 2 : 8;
        void *n = realloc(st->pending_ttys, cap * sizeof(*st->pending_ttys));
        if (n == NULL)
            return _ENOMEM;
        st->pending_ttys = n;
        st->pending_tty_cap = cap;
    }
    st->pending_ttys[st->pending_tty_count++] = (struct ckpt_pending_tty) {
        .id = id, .num = num, .sid = sid, .flags = flags, .task = task,
        .fd = fd, .cloexec = cloexec, .head = head,
    };
    return 0;
}

// Whether `fd` in `task` will be filled once every task exists: empty now,
// but not free.
static bool ckpt_fd_pending(struct ckpt_restore_state *st, struct task *task,
        fd_t fd) {
    for (uint32_t i = 0; i < st->pending_tty_count; i++)
        if (st->pending_ttys[i].task == task &&
                st->pending_ttys[i].fd == (uint32_t) fd)
            return true;
    return false;
}

static bool ckpt_tty_pending(struct ckpt_restore_state *st, uint32_t id) {
    for (uint32_t i = 0; i < st->pending_tty_count; i++)
        if (st->pending_ttys[i].head && st->pending_ttys[i].id == id)
            return true;
    return false;
}

// One CKPT_FD_TTY record, for the task being restored (`current`), whose own
// terminal set is `own`. Installed now, or deferred until every task exists if
// the terminal it names has not been rebuilt yet.
static int ckpt_restore_tty_record(struct ckpt_restore_state *st,
        struct ckpt_stdio_set *own, const struct ckpt_task *rec,
        const struct ckpt_fd *cf, const char *path, struct fdtable *files) {
    uint32_t type = (uint32_t) (cf->offset >> 32);
    int num = (int) (uint32_t) cf->offset;
    struct fd *fd = NULL;
    if (cf->offset != 0 && type == TTY_PSEUDO_SLAVE_MAJOR) {
        struct ckpt_stdio_set *target = ckpt_set_for_pts(st, num, rec->sid);
        if (target == NULL) {
            CKPT_TRACE("  fd %u: pts %d is not back yet; after every task\n",
                       cf->fd, num);
            return ckpt_defer_tty(st, cf->id, num, rec->sid, (int) cf->flags,
                                  current, cf->fd, cf->cloexec != 0, true);
        }
        fd = ckpt_tty_description(target, cf->id, (int) cf->flags);
    } else if (cf->offset != 0 && (own == NULL || own->kind != CKPT_TTY_CONSOLE) &&
            path[0] == '/') {
        // A console that is not this process's own terminal: its device path
        // is the same in every run, so it is simply opened again.
        fd = generic_open_realroot(path, ckpt_reopen_flags(cf->flags) | O_NOCTTY_, 0);
        if (IS_ERR(fd))
            fd = NULL;
    }
    if (fd == NULL && own != NULL)
        fd = ckpt_tty_description(own, cf->id, (int) cf->flags);
    if (fd == NULL)
        return 0;
    int err = ckpt_id_put(st, cf->id, fd);
    if (err == 0)
        err = fdtable_install_at(files, (fd_t) cf->fd, fd, cf->cloexec != 0);
    else
        fd_close(fd);
    return err;
}

// The ids a pending descriptor is reopened under: root's, as every restored
// descriptor is (see ckpt_restore_task), and then its holder's own again:
// cred_override_root and cred_override_end (kernel/task.h).

// `fd` into every descriptor that waited for head's description: the head's
// own, and each CKPT_FD_REF to it. The caller's reference is given up.
static void ckpt_install_pending(struct ckpt_restore_state *st,
        const struct ckpt_pending_tty *head, struct fd *fd, const char *what) {
    ckpt_id_put(st, head->id, fd);
    for (uint32_t j = 0; j < st->pending_tty_count; j++) {
        struct ckpt_pending_tty *e = &st->pending_ttys[j];
        if (e->id != head->id)
            continue;
        // Takes the reference whether it succeeds or not.
        fdtable_install_at(e->task->files, (fd_t) e->fd, fd_retain(fd),
                           e->cloexec);
        CKPT_TRACE("  pid %d fd %u: back on %s\n", e->task->pid, e->fd, what);
    }
    fd_close(fd);
}

// A bind of a terminal (a container's /dev/console) shows it by its number.
static void ckpt_mounts_of_ttys(const struct ckpt_mounts *mounts, const struct ckpt_restore_state *st) {
    for (size_t i = 0; i < mounts->count; i++) {
        struct mount_saved *s = &mounts->saved[i];
        // (One of a devpts of its own has the number it had.)
        if (!ckpt_mount_of_tty(s) || s->ns != 0 || s->str[MOUNT_SAVED_PREFIX][0] != '/')
            continue;
        for (uint32_t n = 0; n < st->pty_count; n++) {
            char was[16], now[16];
            snprintf(was, sizeof(was), "/%d", st->ptys[n].old_num);
            if (strcmp(was, s->str[MOUNT_SAVED_PREFIX]) != 0)
                continue;
            snprintf(now, sizeof(now), "/%d", st->ptys[n].new_num);
            char *copy = strdup(now);
            if (copy != NULL) {
                free(s->str[MOUNT_SAVED_PREFIX]);
                s->str[MOUNT_SAVED_PREFIX] = copy;
            }
            break;
        }
    }
}

// A pty slave whose master was not back when its record was read. Every
// master in the image is back now, so one with no entry in the map was not in
// the image, and the slave falls back to its holder's terminal as it always
// did.
static void ckpt_restore_pending_pty_slave(struct ckpt_restore_state *st,
        const struct ckpt_pending_tty *head) {
    char path[64] = "its holder's terminal";
    struct fd *fd = NULL;
    int mapped = ckpt_pty_map_get(st, head->num);
    if (mapped >= 0) {
        char pts[32];
        snprintf(pts, sizeof(pts), "/dev/pts/%d", mapped);
        struct task *saved = current;
        current = head->task;
        struct cred_override saved_creds = cred_override_root();
        // O_NOCTTY: every session has its terminal by now (ckpt_join_terminal),
        // and a descriptor coming back must not make this one the holder's.
        const int flags = ckpt_reopen_flags((uint32_t) head->flags) | O_NOCTTY_;
        fd = head->path != NULL ? generic_open_realroot(head->path, flags, 0) : ERR_PTR(_ENOENT);
        if (!IS_ERR(fd) && (fd_tty(fd) == NULL || fd_tty(fd)->type != TTY_PSEUDO_SLAVE_MAJOR || fd_tty(fd)->num != mapped)) {
            fd_close(fd);
            fd = ERR_PTR(_ENOENT);
        }
        if (IS_ERR(fd))
            fd = pty_instance_id(mapped) != 0 ? pty_open_num(mapped, flags) : generic_open(pts, flags, 0);
        cred_override_end(&saved_creds);
        if (IS_ERR(fd)) {
            CKPT_TRACE("  pid %d fd %u: %s could not be opened again (%d)\n",
                       head->task->pid, head->fd, pts, (int) PTR_ERR(fd));
            fd = NULL;
        } else {
            fd_open_creds_stamp(fd);
            snprintf(path, sizeof(path), "%s", pts);
        }
        current = saved;
    }
    if (fd == NULL) {
        struct ckpt_stdio_set *set = head->set < st->set_count ? &st->sets[head->set] : NULL;
        fd = set != NULL ? set->stdio[head->fd <= 2 ? head->fd : 0] : NULL;
        if (fd == NULL)
            return;
        fd_retain(fd);
    }
    ckpt_install_pending(st, head, fd, path);
}

// See ckpt_restore_state's pending_ttys. Opened as every restored descriptor
// is -- with the authority it was first opened with, root's here -- and then
// stamped as its holder's own.
static void ckpt_restore_pending_ttys(struct ckpt_restore_state *st) {
    for (uint32_t i = 0; i < st->pending_tty_count; i++) {
        struct ckpt_pending_tty *head = &st->pending_ttys[i];
        if (!head->head)
            continue;
        if (head->pty_slave) {
            ckpt_restore_pending_pty_slave(st, head);
            continue;
        }
        struct ckpt_stdio_set *target = ckpt_set_for_pts(st, head->num, head->sid);
        struct task *saved = current;
        current = head->task;
        struct cred_override saved_creds = cred_override_root();
        struct fd *fd = target != NULL
                ? ckpt_tty_description(target, head->id, head->flags) : NULL;
        bool opened_here = fd != NULL && fd != target->stdio[0];
        if (fd == NULL) {
            // The terminal is not in the image -- its session did not come
            // back -- so the descriptor comes back on nothing, which is what
            // a terminal that has gone away reads as.
            struct fd *null = generic_open("/dev/null", O_RDWR_, 0);
            fd = IS_ERR(null) ? NULL : null;
            opened_here = fd != NULL;
            CKPT_TRACE("  pid %d fd %u: pts %d did not come back; /dev/null\n",
                       head->task->pid, head->fd, head->num);
        }
        cred_override_end(&saved_creds);
        if (opened_here)
            fd_open_creds_stamp(fd);
        current = saved;
        if (fd == NULL)
            continue;
        char what[32];
        snprintf(what, sizeof(what), "pts %d", head->num);
        ckpt_install_pending(st, head, fd, what);
    }
}

// Everything on a terminal joins the session that owns it. A tgroup carries
// its controlling terminal across fork (kernel/fork.c), so the shell had one
// before the suspend; only the process that re-opened the terminal gets one
// back on its own.
static void ckpt_join_terminal(struct ckpt_stdio_set *set) {
    if (set->tty == NULL)
        return;
    lock(&current->group->lock, 0);
    if (current->group->tty == NULL) {
        lock(&set->tty->lock, 0);
        set->tty->refcount++;
        unlock(&set->tty->lock);
        current->group->tty = set->tty;
    }
    unlock(&current->group->lock);
}

// Put queued signals back on a queue, oldest first, as they were, and return
// the pending set that goes with them: a signal is pending exactly when one of
// its is queued, so a bit is never set with nothing behind it.
static sigset_t_ ckpt_requeue_signals(struct list *queue, const struct ckpt_sigqueue *saved,
        uint32_t n) {
    sigset_t_ pending = 0;
    for (uint32_t i = 0; i < n; i++) {
        if (saved[i].info.sig < 1 || saved[i].info.sig >= NUM_SIGS)
            continue;
        struct sigqueue *q = malloc(sizeof(*q));
        if (q == NULL)
            break;
        q->info = saved[i].info;
        q->from_timer = saved[i].from_timer != 0;
        list_add_tail(queue, &q->queue);
        sigset_add(&pending, saved[i].info.sig);
    }
    return pending;
}

// What follows a task's descriptors (struct ckpt_task's n_sigqueue and on):
// its queued signals, its process's, and its process's timers. Read onto
// `current`, which is the task being restored.
static int ckpt_restore_signals_and_timers(FILE *f, const struct ckpt_task *rec,
        struct ckpt_restore_state *st) {
    int err = 0;
    if (rec->n_sigqueue > CKPT_SIGQUEUE_MAX || rec->n_group_sigqueue > CKPT_SIGQUEUE_MAX)
        return _EINVAL;
    struct ckpt_sigqueue *own = NULL, *group = NULL;
    if (rec->n_sigqueue != 0 &&
            (own = malloc(rec->n_sigqueue * sizeof(*own))) == NULL)
        return _ENOMEM;
    if (rec->n_group_sigqueue != 0 &&
            (group = malloc(rec->n_group_sigqueue * sizeof(*group))) == NULL) {
        free(own);
        return _ENOMEM;
    }
    if ((err = rd(f, own, rec->n_sigqueue * sizeof(*own))) < 0 ||
            (err = rd(f, group, rec->n_group_sigqueue * sizeof(*group))) < 0) {
        free(own);
        free(group);
        return err;
    }
    // A native program's set comes back as its record gives it (identity:),
    // there being no queue of its in the image.
    struct sighand *sighand = current->sighand;
    lock(&sighand->lock, 0);
    sigset_t_ pending = ckpt_requeue_signals(&current->queue, own, rec->n_sigqueue);
    if (!rec->native)
        current->pending = pending;
    // The process's belong to the handlers' owner, whose record this is; a
    // task sharing them was given them with its owner.
    if (rec->sighand_owner == 0 && !rec->native)
        sighand->pending = ckpt_requeue_signals(&sighand->queue, group,
                                                rec->n_group_sigqueue);
    unlock(&sighand->lock);
    free(own);
    free(group);

    if (rec->group_timers) {
        struct group_timers_ckpt d;
        if ((err = rd(f, &d, sizeof(d))) < 0)
            return err;
        if (d.n_posix > TIMERS_MAX)
            return _EINVAL;
        struct posix_timer_ckpt *posix = calloc(d.n_posix != 0 ? d.n_posix : 1, sizeof(*posix));
        if (posix == NULL)
            return _ENOMEM;
        if ((err = rd(f, posix, d.n_posix * sizeof(*posix))) < 0) {
            free(posix);
            return err;
        }
        if (st->timers_count == st->timers_cap) {
            uint32_t cap = st->timers_cap ? st->timers_cap * 2 : 8;
            void *n = realloc(st->timers, cap * sizeof(*st->timers));
            if (n == NULL) {
                free(posix);
                return _ENOMEM;
            }
            st->timers = n;
            st->timers_cap = cap;
        }
        st->timers[st->timers_count++] = (struct ckpt_group_timers) {
            .group = current->group,
            .pid = rec->pid,
            .d = d,
            .posix = posix,
        };
    }

    // The deadline the call it was parked in had left, back on this run's
    // host clock, and whether a handler cancels that call's restart.
    if (rec->sleep_restart_valid) {
        current->sleep_restart_deadline = ckpt_host_deadline_after(timer_ckpt_left(
                timer_ckpt_clock_for(rec->sleep_restart_clock, false),
                rec->sleep_restart_value_ns));
        current->sleep_restart_clock = rec->sleep_restart_clock;
        current->sleep_restart_valid = true;
    }
    if (rec->poll_restart_valid) {
        current->poll_restart_deadline = ckpt_host_deadline_after(timer_ckpt_left(
                TIMER_CKPT_MONOTONIC, rec->poll_restart_value_ns));
        current->poll_restart_valid = true;
    }
    if (rec->timed_restart_valid) {
        // One on a CPU clock is on a clock that goes on where it was.
        int64_t at = rec->timed_restart_value_ns;
        if (rec->timed_restart_valid == TIMED_RESTART_CPU)
            current->timed_restart_deadline = (struct timespec) {at / 1000000000, at % 1000000000};
        else
            current->timed_restart_deadline =
                    ckpt_host_deadline_after(timer_ckpt_left(TIMER_CKPT_MONOTONIC, at));
        current->timed_restart_serial = current->syscall_serial;
        current->timed_restart_valid = (enum timed_restart) rec->timed_restart_valid;
    }
    current->restart_nohand_pending = (rec->restart_pending & 1) != 0;
    current->restart_sys_pending = (rec->restart_pending & 2) != 0;
    if (rec->n_sigqueue != 0 || rec->n_group_sigqueue != 0 || rec->group_timers ||
            rec->sleep_restart_valid || rec->poll_restart_valid || rec->timed_restart_valid)
        CKPT_TRACE("  load pid %u: %u signals queued, %u for the process%s%s%s\n",
                   rec->pid, rec->n_sigqueue, rec->n_group_sigqueue,
                   rec->group_timers ? ", its process's timers" : "",
                   rec->sleep_restart_valid ? ", a sleep's deadline" : "",
                   rec->timed_restart_valid ? ", a timed wait's deadline" : rec->poll_restart_valid ? ", a poll's deadline" : "");
    return 0;
}
