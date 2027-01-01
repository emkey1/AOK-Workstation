// Part of kernel/checkpoint.c, which #includes it here: restoring each task, and the restore itself.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

// One of ckpt_restore_task_'s descriptor records: read from the image, then
// found among those already built, or rebuilt, and installed in `files` at
// its number. `named` and the failed_* notes are the caller's (see there).
// 0, or the error that refuses the restore.
static struct fd *ckpt_open_dir(const char *path);

static int ckpt_restore_fd(FILE *f, const struct ckpt_task *rec,
        struct ckpt_restore_state *st, struct fdtable *files, struct ckpt_stdio_set *set,
        bool named[3], uint32_t *failed_fd, uint32_t *failed_kind,
        char failed_path[MAX_PATH + 1]) {
    int err;
    struct ckpt_fd cf;
    if ((err = rd(f, &cf, sizeof(cf))) < 0)
        return err;
    char path[MAX_PATH + 1] = {0};
    if (cf.path_len > MAX_PATH) { err = _EINVAL; return err; }
    if ((err = rd(f, path, cf.path_len)) < 0)
        return err;

    *failed_fd = cf.fd;
    *failed_kind = cf.kind;
    snprintf(failed_path, MAX_PATH + 1, "%s", path);
    if (cf.fd < 3)
        named[cf.fd] = true;
    CKPT_TRACE("  load fd %u %-5s id %u flags %#x off %llu %s\n",
               cf.fd, ckpt_kind_name(cf.kind), cf.id, cf.flags,
               (unsigned long long) cf.offset, path);

    // The same object as one already built -- a descriptor this process
    // shares with another, or with itself at a second number.
    if (cf.kind == CKPT_FD_REF) {
        struct fd *shared = cf.id < st->id_count ? st->by_id[cf.id] : NULL;
        if (shared == NULL && ckpt_tty_pending(st, cf.id)) {
            // A terminal description that is itself waiting for its
            // terminal (ckpt_restore_pending_ttys): this one waits with it.
            if ((err = ckpt_defer_tty(st, cf.id, 0, 0, 0, current, cf.fd,
                                      cf.cloexec != 0, false)) < 0)
                return err;
            return 0;
        }
        if (shared == NULL) {
            err = _EINVAL;
            return err;
        }
        fd_retain(shared);
        if ((err = fdtable_install_at(files, (fd_t) cf.fd, shared,
                                      cf.cloexec != 0)) < 0)
            return err;
        return 0;
    }

    if ((err = ckpt_note_async(st, &cf)) < 0)
        return err;

    if (cf.kind == CKPT_FD_FIFO) {
        if (cf.offset > (1u << 20)) { err = _EINVAL; return err; }
        char *payload = NULL;
        if (cf.offset != 0) {
            payload = malloc((size_t) cf.offset);
            if (payload == NULL) { err = _ENOMEM; return err; }
            if ((err = rd(f, payload, (size_t) cf.offset)) < 0) {
                free(payload);
                return err;
            }
        }
        struct fd *ffd = ckpt_reopen_fifo(st, &cf, path, payload);
        if (IS_ERR(ffd) && PTR_ERR(ffd) != _ENOMEM) {
            // As a file that is gone, below: it is not worth the session. But /dev/null
            // is always readable, and who waits for a FIFO would never wait again.
            char why[160];
            snprintf(why, sizeof(why), "%s could not be reopened (%d); gave it a FIFO with no name",
                     path, (int) PTR_ERR(ffd));
            ckpt_note_restore(rec->pid, cf.fd, why);
            printk("WARNING: checkpoint: pid %u fd %u: %s\n", rec->pid, cf.fd, why);
            ffd = ckpt_nameless_fifo(st, &cf, path, payload);
        }
        free(payload);
        if (IS_ERR(ffd)) {
            err = (int) PTR_ERR(ffd);
            return err;
        }
        if ((err = ckpt_id_put(st, cf.id, ffd)) < 0) {
            fd_close(ffd);
            return err;
        }
        if ((err = fdtable_install_at(files, (fd_t) cf.fd, ffd,
                                      cf.cloexec != 0)) < 0)
            return err;
        return 0;
    }

    if (ckpt_kind_is_anon(cf.kind)) {
        if (cf.offset > CKPT_ANON_MAX) { err = _EINVAL; return err; }
        char *payload = NULL;
        if (cf.offset != 0) {
            payload = malloc((size_t) cf.offset);
            if (payload == NULL) { err = _ENOMEM; return err; }
            if ((err = rd(f, payload, (size_t) cf.offset)) < 0) {
                free(payload);
                return err;
            }
        }
        struct fd *afd = ckpt_rebuild_anon(st, &cf, payload);
        free(payload);
        if (IS_ERR(afd)) {
            err = (int) PTR_ERR(afd);
            return err;
        }
        afd->flags = (int) cf.flags;
        if ((err = ckpt_id_put(st, cf.id, afd)) < 0) {
            fd_close(afd);
            return err;
        }
        if ((err = fdtable_install_at(files, (fd_t) cf.fd, afd,
                                      cf.cloexec != 0)) < 0)
            return err;
        return 0;
    }

    if (cf.kind == CKPT_FD_PIPE) {
        uint32_t which;
        if ((err = ckpt_pipe_for(st, cf.pipe_inode, &which)) < 0)
            return err;
        struct fifo_file *pipe = st->pipes[which].pipe;
        int accmode = (int) cf.flags & O_ACCMODE_;
        struct fd *end = pipe_end_create(pipe, cf.pipe_inode,
                accmode == O_RDONLY_ && cf.pipe_write_end ? O_WRONLY_ : accmode);
        if (end == NULL)
            return _ENOMEM;
        // A pipe is made with both its ends: one with no writer now had one.
        fifo_file_had_writer(pipe, end);
        // The description's own flags, O_NONBLOCK above all. A fresh pipe is
        // blocking, and nothing put them back: a restored tmux server wedged
        // on the first signal it got, because libevent drains its signal pipe
        // until EAGAIN and the second read of a now-blocking pipe never
        // returned. Every pane went deaf and every tmux command after it hung.
        if ((err = fd_setflags(end, (int) cf.flags)) < 0) {
            fd_close(end);
            return err;
        }
        end->flags |= (int) cf.flags & O_DIRECT_;
        if (cf.pipe_capacity >= PAGE_SIZE)
            fifo_file_set_capacity(pipe, cf.pipe_capacity);
        // The bytes that were in flight. Each of its read ends carries them.
        if (cf.offset != 0) {
            char *buf = malloc((size_t) cf.offset);
            err = buf == NULL ? _ENOMEM : rd(f, buf, (size_t) cf.offset);
            if (err >= 0 && !st->pipes[which].primed)
                err = fifo_file_load(pipe, buf, (size_t) cf.offset);
            st->pipes[which].primed = true;
            free(buf);
            if (err < 0) {
                fd_close(end);
                return err;
            }
        }
        if ((err = ckpt_id_put(st, cf.id, end)) < 0) {
            fd_close(end);
            return err;
        }
        if ((err = fdtable_install_at(files, (fd_t) cf.fd, end,
                                      cf.cloexec != 0)) < 0)
            return err;
        return 0;
    }

    // A pty pair the image owns. The master re-opens /dev/ptmx, which
    // allocates a fresh number, and that number is recorded so the slave
    // -- restored later, because its holder is a child of the master's --
    // can be pointed at the same pair instead of being handed a window of
    // its own.
    if (cf.kind == CKPT_FD_PTY_MASTER || cf.kind == CKPT_FD_PTY_SLAVE) {
        char pty_path[64];
        if (cf.kind == CKPT_FD_PTY_MASTER) {
            snprintf(pty_path, sizeof(pty_path), "/dev/ptmx");
            pty_want((int) cf.offset, cf.pty_instance, (int) cf.pty_index);
        } else {
            int mapped = ckpt_pty_map_get(st, (int) cf.offset);
            // (Nor is the name it has in a mount namespace, or in a devpts of its own.)
            const bool named = path[0] == '/' &&
                (cf.pty_instance != 0 || mount_staging_point_len(path, strlen(path)) != 0);
            if (mapped < 0 || named || cf.pty_instance != 0) {
                // The master is not back YET, or not in the image at all,
                // and only the end of the restore can tell which
                // (ckpt_restore_pending_ttys). Deciding here gave an
                // attached tmux client's terminal, held by an inner server
                // older than the outer one whose pane it is, this task's
                // /dev/null: the server read EOF from it at once, dropped
                // the client, and the pane's shell -- sharing the
                // description -- was left on /dev/null too.
                if ((err = ckpt_defer_tty(st, cf.id, (int) cf.offset,
                                          rec->sid, (int) cf.flags, current,
                                          cf.fd, cf.cloexec != 0, true)) < 0)
                    return err;
                struct ckpt_pending_tty *p =
                        &st->pending_ttys[st->pending_tty_count - 1];
                p->pty_slave = true;
                p->set = (uint32_t) (set - st->sets);
                p->path = named ? strdup(path) : NULL;
                CKPT_TRACE("  fd %u: the master of pts %llu is not back yet; "
                           "after every task\n", cf.fd,
                           (unsigned long long) cf.offset);
                return 0;
            }
            snprintf(pty_path, sizeof(pty_path), "/dev/pts/%d", mapped);
        }
        struct fd *pty = generic_open(pty_path, ckpt_reopen_flags(cf.flags), 0);
        if (IS_ERR(pty)) {
            err = (int) PTR_ERR(pty);
            return err;
        }
        if (cf.kind == CKPT_FD_PTY_MASTER) {
            struct tty *made = fd_tty(pty);
            pty_unlock_slave_of(made);
            if (cf.pty_owner_known)
                pty_set_slave_owner_of(made, (uid_t_) cf.pty_uid,
                                       (uid_t_) cf.pty_gid,
                                       (mode_t_) cf.pty_perms);
            if (made != NULL &&
                    (err = ckpt_pty_map_put(st, (int) cf.offset, made->num)) < 0) {
                fd_close(pty);
                return err;
            }
            CKPT_TRACE("    pty master %llu came back as %d\n",
                       (unsigned long long) cf.offset,
                       made != NULL ? made->num : -1);
        }
        if ((err = ckpt_id_put(st, cf.id, pty)) < 0)
            return err;
        if ((err = fdtable_install_at(files, (fd_t) cf.fd, pty,
                                      cf.cloexec != 0)) < 0)
            return err;
        return 0;
    }

    if (cf.kind == CKPT_FD_SOCKET) {
        // What was queued comes first, then the description.
        char *queued = NULL;
        if (cf.offset > (16u << 20)) { err = _EINVAL; return err; }
        if (cf.offset != 0) {
            queued = malloc((size_t) cf.offset);
            if (queued == NULL) { err = _ENOMEM; return err; }
            if ((err = rd(f, queued, (size_t) cf.offset)) < 0) {
                free(queued);
                return err;
            }
        }
        struct sock_ckpt_desc desc;
        if ((err = rd(f, &desc, sizeof(desc))) < 0) {
            free(queued);
            return err;
        }
        int sock_err = 0;
        struct fd *sock = NULL;
        if (desc.state == SOCK_CKPT_PAIR) {
            uint32_t end = desc.pair_end & 1;
            int slot = -1;
            for (uint32_t k = 0; k < st->sockpair_count; k++)
                if (st->sockpairs[k].cookie == desc.pair_cookie)
                    slot = (int) k;
            if (slot < 0) {
                if (st->sockpair_count == st->sockpair_cap) {
                    uint32_t cap = st->sockpair_cap ? st->sockpair_cap * 2 : 8;
                    void *n = realloc(st->sockpairs, cap * sizeof(*st->sockpairs));
                    if (n == NULL) { free(queued); err = _ENOMEM; return err; }
                    st->sockpairs = n;
                    st->sockpair_cap = cap;
                }
                struct fd *e0, *e1;
                if ((err = sock_ckpt_rebuild_pair(&desc, &e0, &e1)) < 0) {
                    free(queued);
                    return err;
                }
                slot = (int) st->sockpair_count++;
                st->sockpairs[slot].cookie = desc.pair_cookie;
                st->sockpairs[slot].end[0] = e0;
                st->sockpairs[slot].end[1] = e1;
                st->sockpairs[slot].claimed[0] = false;
                st->sockpairs[slot].claimed[1] = false;
            }
            if (st->sockpairs[slot].claimed[end]) {
                free(queued);
                err = _EINVAL;
                return err;
            }
            // This process has it now; the pointer stays for the other
            // end's queue, sent from here.
            st->sockpairs[slot].claimed[end] = true;
            sock = st->sockpairs[slot].end[end];
            sock_ckpt_apply_pair_end(sock, &desc);
            if (queued != NULL) {
                int qerr = sock_ckpt_requeue(st->sockpairs[slot].end[end ^ 1],
                                             queued, (size_t) cf.offset);
                if (qerr < 0)
                    printk("WARNING: checkpoint: pid %u fd %u: %llu queued bytes "
                           "could not be put back (%d)\n", rec->pid, cf.fd,
                           (unsigned long long) cf.offset, -qerr);
            }
            if (st->sockpairs[slot].claimed[end ^ 1])
                sock_ckpt_pair_shut(sock);
        } else {
            // A name in a file system is as its own root has it.
            struct fd *own_root = current->fs->root, *root = NULL;
            if (desc.domain == AF_LOCAL_ && st->root[0] == '/' && st->root[1] != '\0' &&
                    !IS_ERR(root = ckpt_open_dir(st->root)))
                current->fs->root = root;
            sock = sock_ckpt_rebuild(&desc, path, &sock_err);
            current->fs->root = own_root;
            if (root != NULL && !IS_ERR(root))
                fd_close(root);
            const int qerr = queued == NULL || sock == NULL ? 0 :
                sock_ckpt_requeue_named(sock, queued, (size_t) cf.offset);
            if (qerr < 0)
                printk("WARNING: checkpoint: pid %u fd %u: what was sent to it could "
                       "not be put back (%d)\n", rec->pid, cf.fd, -qerr);
        }
        free(queued);
        if (sock == NULL) {
            err = sock_err != 0 ? sock_err : _EIO;
            return err;
        }
        // A listener that could not be put back comes back hung up, and
        // the session carries on -- so say so where a person can see it.
        const char *sock_why = sock_ckpt_rebuild_failure();
        if (sock_why != NULL)
            ckpt_note_restore(rec->pid, cf.fd, sock_why);
        CKPT_TRACE("    socket %s domain %u type %u proto %u backlog %u\n",
                   sock_ckpt_state_name(desc.state), desc.domain,
                   desc.type, desc.protocol, desc.backlog);
        // The guest's own flags, O_NONBLOCK above all. A socket's host
        // descriptor is non-blocking whatever the guest asked for (fs/
        // sock.c's socket_force_host_nonblock), so the guest's flag lives
        // only in fd->flags -- and nothing put it back. Invisible while
        // every connection came back hung up; once pairs came back live,
        // dbus-daemon's sockets were blocking, its first recvmsg with
        // nothing queued never returned, and every login waited on it.
        sock->flags = (int) cf.flags;
        sock_ckpt_apply_options(sock, &desc);
        if ((err = ckpt_id_put(st, cf.id, sock)) < 0)
            return err;
        if ((err = fdtable_install_at(files, (fd_t) cf.fd, sock,
                                      cf.cloexec != 0)) < 0)
            return err;
        return 0;
    }

    // Re-attached, not restored: the terminal or the host pipe this guest
    // was talking to went with the process that owned it. sockrestart is
    // the precedent -- record enough to REBUILD, because the original is
    // destroyed either way.
    if (cf.kind == CKPT_FD_TTY) {
        if ((err = ckpt_restore_tty_record(st, set, rec, &cf, path, files)) < 0)
            return err;
        return 0;
    }

    // The host's own standard streams (the CLI with output piped). There
    // is no description to rebuild: the record says WHICH stream it was,
    // and it comes back as that stream of this run, at whatever number
    // the process held it.
    //
    // By the stream, not by the number. A record at 0, 1 or 2 used to
    // keep the set's descriptor of the same NUMBER, so after `exec 1>&2`
    // a resumed shell's stdout was the host's stdout again; and a process
    // on a terminal was given its terminal's set, not the stream at all.
    if (cf.kind == CKPT_FD_STDIO) {
        struct fd *src = ckpt_host_stdio(st, cf.offset);
        if (src == NULL) {
            char why[96];
            snprintf(why, sizeof(why), "host standard stream %llu could not "
                     "be attached; left closed", (unsigned long long) cf.offset);
            ckpt_note_restore(rec->pid, cf.fd, why);
            printk("WARNING: checkpoint: pid %u fd %u: %s\n", rec->pid, cf.fd, why);
            return 0;
        }
        if ((err = ckpt_id_put(st, cf.id, src)) < 0)
            return err;
        fd_retain(src);   // the process's own
        if ((err = fdtable_install_at(files, (fd_t) cf.fd, src,
                                      cf.cloexec != 0)) < 0)
            return err;
        return 0;
    }

    struct fd *fd;
    if (cf.kind == CKPT_FD_DELETED) {
        if (cf.pipe_inode >= st->n_backings ||
                st->backings[cf.pipe_inode].kind != CKPT_BACK_DELETED)
            return _EINVAL;
        fd = ckpt_open_deleted(&st->backings[cf.pipe_inode], ckpt_reopen_flags(cf.flags));
    } else {
        // (What the path led to is what is wanted, be it a link itself.)
        fd = generic_open_realroot(path, ckpt_reopen_flags(cf.flags) | (cf.flags & O_PATH_ ? O_NOFOLLOW_ : 0), 0);
    }
    if (IS_ERR(fd)) {
        // A descriptor that cannot be reopened DEGRADES. It does not take
        // the session with it.
        //
        // The file it named may simply not be there any more, and for a
        // whole class of them it never will be: /run, /tmp and /dev/shm
        // are tmpfs, so everything a daemon put there is gone on the way
        // back. A device reported exactly this -- "pid 601 could not
        // restore fd 0 (file /run/pacct_source): -2", atopacctd's fifo --
        // and the entire session was discarded over one descriptor
        // belonging to one background daemon, which is a worse answer than
        // any guest could have given.
        //
        // /dev/null is the inert stand-in: reads give EOF and writes are
        // swallowed, which is what a process holding a vanished file
        // should see. Recorded, not silent -- the restore note reaches
        // /proc/ish/checkpoint and the app's Diagnostics -- so a guest
        // that comes back missing something says which something.
        int open_err = (int) PTR_ERR(fd);
        char why[160];
        snprintf(why, sizeof(why), "%s could not be reopened (%d); gave it /dev/null",
                 path[0] != '\0' ? path : "a file", open_err);
        ckpt_note_restore(rec->pid, cf.fd, why);
        printk("WARNING: checkpoint: pid %u fd %u: %s\n", rec->pid, cf.fd, why);
        fd = generic_open("/dev/null", ckpt_reopen_flags(cf.flags), 0);
        if (IS_ERR(fd)) {
            // /dev/null itself is missing: the root is not one we can
            // restore into at all, and that IS worth refusing.
            err = (int) PTR_ERR(fd);
            return err;
        }
    }
    if ((cf.kind == CKPT_FD_FILE || cf.kind == CKPT_FD_DELETED) && fd->ops->lseek != NULL)
        fd->ops->lseek(fd, (off_t_) cf.offset, LSEEK_SET);
    if (cf.kind == CKPT_FD_NTSYNC_DEV) {
        // Its instance, not a new one: its objects are waited for through it.
        struct ntsync_dev *dev = ckpt_ntsync_dev(st, cf.offset);
        if (dev == NULL) {
            fd_close(fd);
            return _ENOMEM;
        }
        if (ntsync_dev_fd_is(fd))
            ntsync_ckpt_dev_join(fd, dev);
    } else if (cf.kind == CKPT_FD_CHR && tun_fd_is(fd)) {
        struct net_namespace *ns;
        if (ckpt_ns_net(cf.offset >> 32, &ns))
            tun_ckpt_attach(fd, ns, (int) (uint32_t) cf.offset);
        if (ckpt_ns_net(cf.pipe_inode, &ns))
            tun_ckpt_set_net_ns(fd, ns);
    } else {
        fd->offset = cf.offset;
    }
    // What F_GETFL says of an O_TMPFILE open.
    if (S_ISREG(fd->type) && (cf.flags & O_TMPFILE_))
        fd->flags |= O_TMPFILE_ | O_DIRECTORY_;
    fd->landlock_no_truncate = (cf.landlock & CKPT_LANDLOCK_NO_TRUNCATE) != 0;
    fd->landlock_no_ioctl = (cf.landlock & CKPT_LANDLOCK_NO_IOCTL) != 0;
    if ((err = ckpt_id_put(st, cf.id, fd)) < 0)
        return err;
    // A fresh task's table holds three descriptors; the image may name
    // fd 10, because a shell parks its saved stdin up there. Grow to fit
    // rather than refuse -- the number is part of what is restored.
    if ((err = fdtable_install_at(files, (fd_t) cf.fd, fd,
                                  cf.cloexec != 0)) < 0)
        return err;
    return 0;
}

// A task's root and working directory, kept until every task is built: whatever
// else is reopened, by a task sharing them too, is by paths from the machine's
// own root.
static int ckpt_note_dirs(struct ckpt_restore_state *st, const char *root, const char *cwd) {
    struct ckpt_dirs *grown = realloc(st->dirs, (st->dirs_count + 1) * sizeof(*grown));
    if (grown == NULL)
        return _ENOMEM;
    st->dirs = grown;
    struct ckpt_dirs *d = &st->dirs[st->dirs_count];
    *d = (struct ckpt_dirs) {.task = current, .root = strdup(root), .cwd = strdup(cwd)};
    st->dirs_count++;
    return d->root == NULL || d->cwd == NULL ? _ENOMEM : 0;
}

// They were entered when the task could: it is not asked again.
static struct fd *ckpt_open_dir(const char *path) {
    struct cred_override saved = cred_override_root();
    struct fd *fd = generic_open_realroot(path, O_RDONLY_ | O_DIRECTORY_, 0);
    cred_override_end(&saved);
    return fd;
}

// Put every task back in the root it was in, then in its working directory
// (looked up from there: a mount may be visible from that root alone).
//
// One whose root is gone is not let go in this one, which it may have been
// kept out of: it is killed as it starts, and the session goes on without it.
static int ckpt_restore_dirs(struct ckpt_restore_state *st, struct task **built, unsigned nbuilt) {
    int err = 0;
    struct task *saved = current;
    for (uint32_t i = 0; i < st->dirs_count && err == 0; i++) {
        struct ckpt_dirs *d = &st->dirs[i];
        struct fs_info *fs = d->task->fs;
        current = d->task;
        if (d->root[0] == '/' && d->root[1] != '\0') {
            struct fd *root = ckpt_open_dir(d->root);
            if (IS_ERR(root)) {
                char why[160];
                snprintf(why, sizeof(why), "its root %.80s is not there any more (%d)",
                         d->root, (int) -PTR_ERR(root));
                printk("WARNING: checkpoint: pid %d: %s\n", d->task->pid, why);
                ckpt_note_restore((uint32_t) d->task->pid, 0, why);
                if (d->task == built[0]) {
                    ckpt_refuse("pid %d: %s", d->task->pid, why);
                    err = (int) PTR_ERR(root);
                }
                for (unsigned j = 1; j < nbuilt && err == 0; j++)
                    if (built[j]->fs == fs)
                        deliver_signal(built[j], SIGKILL_, SIGINFO_NIL);
                continue;
            }
            lock(&fs->lock, 0);
            struct fd *old = fs->root;
            fs->root = root;
            unlock(&fs->lock);
            fd_close(old);
        }
        struct fd *pwd = d->cwd[0] == '/' ? ckpt_open_dir(d->cwd) : ERR_PTR(_ENOENT);
        // Gone: at its root, as before, which is this one only for a task
        // that was never in another.
        fs_chdir(fs, IS_ERR(pwd) ? fd_retain(fs->root) : pwd);
    }
    current = saved;
    return err;
}

static int ckpt_restore_task_(FILE *f, const struct ckpt_header *h,
        const struct ckpt_task *rec, struct ckpt_restore_state *st, struct fd **exe_memfd) {
    int err;
    bool thread = rec->tgid != 0 && rec->tgid != rec->pid;
    struct fdtable *files;
    char cwd[MAX_PATH + 1] = {0}, root[MAX_PATH + 1] = {0}, exe[MAX_PATH + 1] = {0};
    if ((err = rd(f, cwd, rec->cwd_len)) < 0) return err;
    if ((err = rd(f, root, rec->root_len)) < 0) return err;
    strcpy(st->root, root);
    if ((err = rd(f, exe, rec->exe_len)) < 0) return err;
    // An executable that is a memfd (struct ckpt_task's exe_memfd_len), rebuilt
    // now since it is next in the file, and bound where the path would be.
    if (rec->exe_memfd_len != 0) {
        char *blob = malloc(rec->exe_memfd_len);
        if (blob == NULL)
            return _ENOMEM;
        if ((err = rd(f, blob, rec->exe_memfd_len)) < 0) {
            free(blob);
            return err;
        }
        struct fd *memfd = ckpt_memfd_restore(st, blob, rec->exe_memfd_len);
        free(blob);
        if (IS_ERR(memfd))
            CKPT_TRACE("  load pid %u: its memfd executable did not rebuild (%ld)\n",
                       rec->pid, PTR_ERR(memfd));
        else
            *exe_memfd = memfd;
    }
    // The supplementary groups, installed as soon as they are read: the task
    // owns them from here, so a restore that fails further on frees them with
    // it. Nothing below is decided by them -- the restore reopens files as
    // root, and root's access does not depend on its groups.
    if (rec->ngroups > 0) {
        uid_t_ *groups = calloc(rec->ngroups, sizeof(*groups));
        if (groups == NULL)
            return _ENOMEM;
        if ((err = rd(f, groups, rec->ngroups * sizeof(*groups))) < 0) {
            free(groups);
            return err;
        }
        free(current->groups);
        current->groups = groups;
    } else {
        free(current->groups);
        current->groups = NULL;
    }
    current->ngroups = rec->ngroups;

    // seccomp, installed as soon as it is read, as the groups are: the task
    // owns the chain from here, and a restore that fails further on frees it
    // with the task. Nothing below is filtered by it -- only a syscall's entry
    // asks, and the restore makes none as this task.
    if ((rec->seccomp_mode == SECCOMP_MODE_FILTER_) != (rec->seccomp_nprogs > 0) ||
            rec->seccomp_mode > SECCOMP_MODE_FILTER_)
        return _EINVAL;
    struct seccomp_filter *seccomp = NULL;
    if (rec->seccomp_nprogs > 0) {
        struct seccomp_ckpt_prog *progs = calloc(rec->seccomp_nprogs, sizeof(*progs));
        if (progs == NULL)
            return _ENOMEM;
        unsigned got = 0;
        err = 0;
        for (; got < rec->seccomp_nprogs; got++) {
            struct ckpt_seccomp_prog hdr;
            if ((err = rd(f, &hdr, sizeof(hdr))) < 0)
                break;
            // A classic BPF program is 1..4096 instructions; the import
            // checks the rest as an installing seccomp() would.
            if (hdr.len == 0 || hdr.len > 4096) {
                err = _EINVAL;
                break;
            }
            void *insns = malloc((size_t) hdr.len * 8);
            if (insns == NULL) {
                err = _ENOMEM;
                break;
            }
            progs[got] = (struct seccomp_ckpt_prog) {hdr.log != 0, hdr.abi, hdr.len, insns};
            if ((err = rd(f, insns, (size_t) hdr.len * 8)) < 0) {
                got++;
                break;
            }
        }
        if (err == 0) {
            seccomp = seccomp_ckpt_import(progs, rec->seccomp_nprogs);
            if (seccomp == NULL)
                err = _EINVAL;
        }
        for (unsigned i = 0; i < got && i < rec->seccomp_nprogs; i++)
            free((void *) progs[i].insns);
        free(progs);
        if (err < 0)
            return err;
    }
    struct landlock_domain *landlock = NULL;
    if (rec->landlock_len > 0) {
        void *block = rec->landlock_len <= CKPT_LANDLOCK_MAX ? malloc(rec->landlock_len) : NULL;
        err = block == NULL ? _ENOMEM : rd(f, block, rec->landlock_len);
        if (err == 0)
            err = landlock_ckpt_import(block, rec->landlock_len, &landlock);
        free(block);
        if (err < 0) {
            seccomp_filter_release(seccomp);
            return err;
        }
    }
    landlock_release(current->landlock);
    current->landlock = landlock;
    seccomp_filter_release(current->seccomp_filter);
    current->seccomp_filter = seccomp;
    __atomic_store_n(&current->seccomp_mode, (int) rec->seccomp_mode, __ATOMIC_RELEASE);
    // The whole process's, so every thread's record carries the same value.
    atomic_store(&current->group->undumpable, rec->undumpable != 0);
    atomic_store(&current->group->exec_in_user_ns, rec->exec_in_user_ns != 0);
    atomic_store(&current->group->coredump_filter_diff, rec->coredump_filter_diff);
    atomic_store(&current->group->thp_disabled, rec->thp_disabled != 0);
    current->group->child_subreaper = rec->child_subreaper != 0;
    current->group->membarrier_private_expedited = rec->membarrier_private_expedited != 0;
    current->oom_score_adj = rec->oom_score_adj;
    rseq_ckpt_restore(current, rec->rseq_area, rec->rseq_len, rec->rseq_sig, rec->rseq_cpu);
    if (current->mm != NULL)
        atomic_store(&current->mm->mdwe, rec->mdwe);
    current->io_flusher = rec->io_flusher != 0;
    current->timer_slack = rec->timer_slack;
    current->default_timer_slack = rec->default_timer_slack;
    // As with undumpable, every thread's record carries the process's value.
    lock(&current->group->lock, 0);
    current->group->personality = rec->personality;
    unlock(&current->group->lock);

    // A NATIVE task: the program's name, the argv it had, and the state it
    // produced about itself. No register file and no address space follow --
    // it is not being photographed, it is being told to come back and rebuild
    // itself, which is the only thing a C function on a host thread can do.
    char *native_name = NULL, *native_argv = NULL, *native_state = NULL;
    char *native_env = NULL;
    if (rec->native) {
        native_name = calloc(rec->native_name_len + 1, 1);
        native_argv = calloc(rec->native_argv_len + 1, 1);
        native_state = calloc(rec->native_state_len + 1, 1);
        native_env = calloc(rec->native_env_len + 1, 1);
        if (native_name == NULL || native_argv == NULL ||
                native_state == NULL || native_env == NULL)
            err = _ENOMEM;
        else if ((err = rd(f, native_name, rec->native_name_len)) >= 0 &&
                 (err = rd(f, native_argv, rec->native_argv_len)) >= 0 &&
                 (err = rd(f, native_state, rec->native_state_len)) >= 0)
            err = rd(f, native_env, rec->native_env_len);
        if (err < 0) {
            free(native_name); free(native_argv);
            free(native_state); free(native_env);
            return err;
        }
        st->native_name = native_name;
        st->native_argv = native_argv;
        st->native_argv_len = rec->native_argv_len;
        st->native_state = native_state;
        st->native_env = native_env;
        st->native_env_len = rec->native_env_len;
        st->native_standin_child = rec->native_standin_child;
        // Its session and process group, which the jump below would otherwise
        // skip along with everything that really is emulator-only. Without
        // them the re-launched program kept the brand-new session
        // ckpt_new_task gave it -- sid == its own pid -- and was on the
        // terminal as a session LEADER. When it exited, exit_hangup_session_tty
        // did what a leader's exit does and took the session off the terminal,
        // so the shell that had been waiting on it got ENOTTY from tcsetpgrp:
        // "can't set tty process group: Not a tty", no prompt after ktop, and
        // every external command after that finishing Done(2) with no output.
        tgroup_restore_ids(current, (pid_t_) rec->sid, (pid_t_) rec->pgid);
        goto descriptors;
    }

    struct cpu_state cpu;
    if ((err = rd(f, &cpu, sizeof(cpu))) < 0) return err;
    struct sigaction_ actions[NUM_SIGS];
    if ((err = rd(f, actions, sizeof(actions))) < 0) return err;
    rlim_t_ limits[sizeof(current->group->limits) / sizeof(current->group->limits[0])][2];
    if ((err = rd(f, limits, sizeof(limits))) < 0) return err;

    // A thread's group -- its limits, its session and process group -- is its
    // leader's, restored with the leader and joined by ckpt_new_task. Only a
    // group's first task puts them back; a second pass over the membership
    // would link the group into its session twice.
    if (!thread) {
        // The limits first, because RLIMIT_NOFILE gates how many descriptors
        // can be installed below and the image's value is the one that was in
        // force.
        lock(&current->group->lock, 0);
        memcpy(current->group->limits, limits, sizeof(limits));
        bool cpu_limited = current->group->limits[RLIMIT_CPU_].cur != RLIM_INFINITY_;
        unlock(&current->group->lock);
        // Enforced by a sampler, which the memcpy does not start.
        if (cpu_limited)
            cpu_limit_watch(current->group);
        // The session and the process group, as MEMBERSHIP and not just as
        // two numbers -- kernel/group.c says why the fields alone were not
        // enough.
        tgroup_restore_ids(current, (pid_t_) rec->sid, (pid_t_) rec->pgid);
    }

    // The guest architecture, and with it the address space's shape. A fresh
    // task's mm is built for the entry point's default; the image says what
    // this process actually was, and every mapping below depends on it. Set
    // before a single page is mapped.
    current->abi = (enum guest_abi) rec->abi;
    // An address space shared with an earlier task was filled by that task's
    // record, and this one has no maps.
    if (rec->mm_owner != 0)
        goto descriptors;
    struct mem *mem = current->mem;
    struct mm *mm = current->mm;
    mem_set_page_limit(mem, (page_t) rec->page_limit);
    mem_set_mmap_window(mem, (page_t) rec->mmap_floor, (page_t) rec->mmap_ceiling);
    mem_set_stack_bounds(mem, (page_t) rec->stack_top,
                         (uint64_t) rec->stack_limit_pages << PAGE_BITS);
    // Not in the image, and not needed there: the group's limits are back
    // already (above, or by the thread's leader), and this is their cache.
    rlim_t_ memlock_limit = rlimit(RLIMIT_MEMLOCK_);
    mem_set_memlock_limit(mem, (uint64_t) memlock_limit, memlock_limit == RLIM_INFINITY_);

    for (uint32_t i = 0; i < rec->n_maps; i++) {
        struct ckpt_map m;
        if ((err = rd(f, &m, sizeof(m))) < 0)
            return err;
        page_t start_page = (page_t) (m.start >> PAGE_BITS);
        if (m.kind == CKPT_MAP_RESERVED) {
            // Reserved again, not materialised: see enum ckpt_map_kind. Any
            // size, since a fault or a split can leave one below the threshold
            // a fresh mmap needs. Records never overlap, so this cannot split
            // or clear anything the image put back; failing that (a table
            // somehow full) the pages are still owed, and get entries.
            write_lock(&mem->lock);
            // pt_unmap_always also rejects a range outside the address space,
            // which a reservation would otherwise record unchecked.
            err = pt_unmap_always(mem, start_page, (pages_t) m.pages) < 0 ? _ENOMEM : 0;
            if (err == 0 && !mem_lazy_reserve_any_size(mem, start_page, (pages_t) m.pages, m.flags))
                err = pt_map_nothing(mem, start_page, (pages_t) m.pages, m.flags);
            write_unlock(&mem->lock);
            CKPT_TRACE("  load reservation %#llx +%llu pages flags %#x%s\n",
                       (unsigned long long) m.start, (unsigned long long) m.pages,
                       m.flags, err < 0 ? " (failed)" : "");
            if (err < 0)
                return err;
            continue;
        }
        if (m.kind == CKPT_MAP_BACKED || m.kind == CKPT_MAP_EMPTY) {
            write_lock(&mem->lock);
            if (m.kind == CKPT_MAP_BACKED) {
                err = ckpt_map_backing(st, mem, &m, rec->pid);
            } else {
                // Reserved when it is big enough to be worth a slot, as a
                // fresh mmap decides it, which never reserves one that grows down.
                err = pt_unmap_always(mem, start_page, (pages_t) m.pages) < 0 ? _EINVAL : 0;
                if (err == 0 && ((m.flags & P_GROWSMAPPED) ||
                                 !mem_lazy_reserve(mem, start_page, (pages_t) m.pages,
                                                   m.flags & ~(P_ANONYMOUS | P_COW))))
                    err = pt_map(mem, start_page, (pages_t) m.pages, NULL, 0,
                                 (m.flags & ~P_COW) | P_ANONYMOUS);
            }
            write_unlock(&mem->lock);
            if (err < 0)
                return err;
            continue;
        }
        if (m.kind == CKPT_MAP_SEALED) {
            write_lock(&mem->lock);
            err = pt_mapped_prefix(mem, start_page, (pages_t) m.pages) == (pages_t) m.pages
                    ? mem_seal(mem, start_page, (pages_t) m.pages) : _EINVAL;
            write_unlock(&mem->lock);
            if (err < 0)
                return err;
            continue;
        }
        if (m.kind != CKPT_MAP_PAGES)
            return _EINVAL;
        write_lock(&mem->lock);
        // A fresh mm is not empty -- mm_new maps the vdso -- and the image is
        // the complete truth about this address space, so anything already
        // sitting where a mapping goes is replaced rather than collided with.
        pt_unmap_always(mem, start_page, (pages_t) m.pages);
        // Mapped WRITABLE regardless of the saved protection, then set to the
        // saved flags once the bytes are in: a PROT_NONE guard page or a
        // read-only text segment cannot be filled through mem_ptr otherwise.
        err = pt_map_nothing(mem, start_page, (pages_t) m.pages,
                             P_READ | P_WRITE | P_ANONYMOUS);
        write_unlock(&mem->lock);
        if (err < 0)
            return err;
        uint64_t present = 0;
        for (uint64_t pg = 0; pg < m.pages; pg++) {
            if (pg % CKPT_PAGE_GROUP == 0 && (err = rd(f, &present, sizeof(present))) < 0)
                return err;
            if (!(present >> pg % CKPT_PAGE_GROUP & 1))
                continue;   // zeroes, which it already is
            guest_addr_t addr = ((guest_addr_t) (start_page + pg)) << PAGE_BITS;
            write_lock(&mem->lock);
            char *dst = mem_ptr(mem, addr, MEM_WRITE);
            write_unlock(&mem->lock);
            if (dst == NULL)
                return _EFAULT;
            if ((err = rd(f, dst, PAGE_SIZE)) < 0)
                return err;
        }
        write_lock(&mem->lock);
        err = pt_set_flags(mem, start_page, (pages_t) m.pages, (int) m.flags);
        write_unlock(&mem->lock);
        if (err < 0)
            return err;
    }

    for (uint32_t i = 0; i < rec->n_shm_regions; i++) {
        struct shm_ckpt_region r;
        if ((err = rd(f, &r, sizeof(r))) < 0 || (err = shm_ckpt_region_new(mm, &r)) < 0)
            return err;
    }

    mem->brk_reserve_start = (page_t) rec->brk_reserve_start;
    mem->brk_reserve_end = (page_t) rec->brk_reserve_end;
    mm->brk = rec->brk;
    mm->start_brk = rec->start_brk;
    mm->vdso = rec->vdso;
    mm->stack_start = rec->stack_start;
    mm->argv_start = rec->argv_start; mm->argv_end = rec->argv_end;
    mm->env_start = rec->env_start; mm->env_end = rec->env_end;
    mm->auxv_start = rec->auxv_start; mm->auxv_end = rec->auxv_end;
    // The executable, by path as the cwd is. Here, before the task's own
    // credentials go back on, so an execute-only binary still opens. One that
    // has since gone -- replaced by a package upgrade, say -- leaves the link
    // empty, which is what it was for everything before this.
    if (*exe_memfd != NULL) {
        struct fd *old = mm->exefile;
        mm->exefile = *exe_memfd;
        *exe_memfd = NULL;
        if (old != NULL)
            fd_close(old);
    } else if (exe[0] == '/') {
        struct fd *exe_fd = generic_open_realroot(exe, O_RDONLY_, 0);
        if (!IS_ERR(exe_fd)) {
            struct fd *old = mm->exefile;
            mm->exefile = exe_fd;
            fd_deny_write(exe_fd);
            if (old != NULL)
                fd_close(old);
        } else {
            CKPT_TRACE("  load pid %u: executable %s did not reopen (%ld)\n",
                       rec->pid, exe, PTR_ERR(exe_fd));
        }
    }

descriptors:
    // A table shared with an earlier task was filled by that task's record:
    // nothing to close, nothing to install, and no descriptor records follow.
    // A process sharing it without being a thread (CLONE_FILES alone) still
    // has a group of its own, which joins its terminal as any process does.
    if (rec->files_owner != 0) {
        if (!thread) {
            struct ckpt_stdio_set *shared_set =
                    ckpt_stdio_set_for(st, h, rec, current->files);
            if (shared_set == NULL)
                return _EAGAIN;
            ckpt_join_terminal(shared_set);
        }
        goto identity;
    }

    // The descriptors. Everything the fresh task opened for itself goes
    // first: the image is the complete truth about what this process had open.
    files = current->files;
    lock(&files->lock, 0);
    for (unsigned i = 0; i < files->size; i++) {
        if (files->files[i] != NULL) {
            fd_close(files->files[i]);
            files->files[i] = NULL;
        }
    }
    unlock(&files->lock);

    // The standard streams, one set per TERMINAL and shared by every process
    // on it -- not created per task.
    //
    // Per task is what a fresh boot does, and it is wrong here for the same
    // reason it would be wrong to give a forked child its own dup of the
    // terminal: create_piped_stdio wraps the HOST's descriptors 0, 1 and 2, so
    // N restored processes meant N struct fds over the same three host
    // descriptors. The first child to exit closed them, and the app's real
    // stdout and stderr went with it -- the parent then wrote into a closed
    // descriptor and the session looked hung. A fork shares the struct fd; so
    // does this.
    struct ckpt_stdio_set *set = ckpt_stdio_set_for(st, h, rec, files);
    if (set == NULL)
        return _EAGAIN;
    ckpt_join_terminal(set);
    // Nothing goes into 0, 1 or 2 except by this process's own record for it.
    //
    // The set's descriptors used to be installed there first, for every task,
    // and a record replaced them -- so a process that had CLOSED its standard
    // streams came back holding the set's. sysvinit closes all three at
    // startup: a resumed Devuan session's init held the app's host stdio,
    // which it could not describe either, so the session could never be saved
    // again. A stream the image does not name was closed, and stays closed.
    // Making a terminal's set opens it straight into 0, 1 and 2, so whatever
    // is left in an unnamed one after the loop is closed there.
    bool named[3] = {false, false, false};

    // What the loop below was working on when it gave up. A restore that
    // aborts on one descriptor used to report nothing but the errno, and the
    // app said "session NOT restored: -2 (no reason recorded)" -- true, and
    // useless: -2 is ENOENT, and which of a process's descriptors could not be
    // reopened, and from what path, is the entire question.
    uint32_t failed_fd = 0, failed_kind = 0;
    char failed_path[MAX_PATH + 1] = {0};

    // Reopened with the access the process ALREADY HAD, not asked for again.
    //
    // Until `identity:` below this task carries its PARENT's credentials --
    // ckpt_new_task copies them -- so a reopen was permission-checked as
    // whoever the parent was. A shell's forked child on a pty the restore had
    // just rebuilt owned by root was checked as the uid-1000 shell, and came
    // back EACCES: "pid 753 could not restore fd 0 (pts /dev/pts/1): -13",
    // which refused the whole session. The same check would refuse a daemon
    // that opened its log as root and then dropped privilege -- a descriptor
    // it holds and legitimately could not open again.
    //
    // The access was granted when the descriptor was first opened. A restore
    // re-establishes it; it does not re-decide it. Root for the reopens, then
    // the task's own credentials at `identity:`, where every descriptor this
    // task opened is re-stamped with them (fd_open_creds_stamp).
    // Nothing is put back from this one: `identity:` sets every field of it.
    (void) cred_override_root();

    for (uint32_t i = 0; i < rec->n_fds; i++) {
        if ((err = ckpt_restore_fd(f, rec, st, files, set, named, &failed_fd, &failed_kind,
                                   failed_path)) < 0)
            goto fds_done;
    }
    err = 0;
fds_done:
    if (err < 0) {
        ckpt_refuse("pid %u could not restore fd %u (%s%s%s): %d",
                    rec->pid, failed_fd, ckpt_kind_name(failed_kind),
                    failed_path[0] != '\0' ? " " : "", failed_path, err);
        return err;
    }
    // A standard stream no record named was closed when this process was
    // saved. Anything there now came from making its terminal's set, not
    // from the image.
    for (unsigned i = 0; i < 3; i++) {
        if (!named[i] && f_close((fd_t) i) == 0)
            CKPT_TRACE("  fd %u: closed when saved, and closed again\n", i);
    }

    // Credentials, identity and the rest of the task.
    if (rec->native)
        goto identity;
identity:
    if ((err = ckpt_restore_signals_and_timers(f, rec, st)) < 0) {
        ckpt_refuse("pid %u: its queued signals or timers could not be read back: %d",
                    rec->pid, err);
        return err;
    }
    current->uid = rec->uid; current->gid = rec->gid;
    current->euid = rec->euid; current->egid = rec->egid;
    current->suid = rec->suid; current->sgid = rec->sgid;
    current->fsuid = rec->fsuid; current->fsgid = rec->fsgid;
    memcpy(current->cap_effective, rec->cap_effective, sizeof(current->cap_effective));
    memcpy(current->cap_permitted, rec->cap_permitted, sizeof(current->cap_permitted));
    memcpy(current->cap_inheritable, rec->cap_inheritable, sizeof(current->cap_inheritable));
    memcpy(current->cap_ambient, rec->cap_ambient, sizeof(current->cap_ambient));
    memcpy(current->cap_bounding, rec->cap_bounding, sizeof(current->cap_bounding));
    current->keepcaps = (rec->keepcaps & 1) != 0;
    current->securebits = (unsigned char) (rec->keepcaps >> 8);
    current->no_new_privs = rec->no_new_privs != 0;
    // The descriptors this task's restore opened were stamped with the root
    // credentials they were reopened under. To the open-creds model they are
    // opens this process made itself, so they get its credentials now. Ones
    // another task's restore made -- shared by id -- keep that task's stamp,
    // and are told apart by tgid, which fd_create records and which is this
    // task's alone.
    // A shared table was re-stamped by its owner's restore, with the owner's
    // credentials, which are the ones those descriptors were opened with.
    if (rec->files_owner == 0) {
        lock(&current->files->lock, 0);
        for (unsigned n = 0; n < current->files->size; n++) {
            struct fd *fd = current->files->files[n];
            if (fd != NULL && fd->open_creds.known &&
                    fd->open_creds.tgid == current->tgid)
                fd_open_creds_stamp(fd);
        }
        unlock(&current->files->lock);
    }
    memcpy(current->comm, rec->comm, sizeof(current->comm));
    current->blocked = rec->blocked;
    // Which thread was told to take what the process has queued is not in the
    // image. Every thread looks once, at its first signal check, and stops
    // looking if nothing there is its to take (receive_signals).
    current->group_sigpending = true;
    // Everything else's was rebuilt from its queue, above.
    if (rec->native)
        current->pending = rec->pending;
    current->altstack = rec->altstack;
    current->altstack_size = rec->altstack_size;
    current->clear_tid = rec->clear_tid;
    current->exit_signal = rec->exit_signal;
    current->pdeath_signal = rec->pdeath_signal;
    current->nice = rec->nice;
    current->sched_policy = rec->sched_policy & ~(CKPT_SCHED_RT_PRIORITY_MASK | CKPT_IOPRIO_MASK);
    int ioprio = (rec->sched_policy & CKPT_IOPRIO_MASK) >> CKPT_IOPRIO_SHIFT;
    current->ioprio = (uint16_t) (ioprio >> 3 << 13 | (ioprio & 7));
    current->sched_rt_priority = (rec->sched_policy & CKPT_SCHED_RT_PRIORITY_MASK) >>
            CKPT_SCHED_RT_PRIORITY_SHIFT;
    current->robust_list = rec->robust_list;
    current->did_exec = rec->did_exec & 1;
    current->cpu_mask = rec->did_exec >> 1;

    // Shared handlers and a shared cwd/umask were put back by their owner.
    if (!rec->native && rec->sighand_owner == 0) {
        lock(&current->sighand->lock, 0);
        memcpy(current->sighand->action, actions, sizeof(actions));
        unlock(&current->sighand->lock);
    }
    if (rec->fs_owner == 0) {
        lock(&current->fs->lock, 0);
        current->fs->umask = rec->umask;
        unlock(&current->fs->lock);
        if ((err = ckpt_note_dirs(st, root, cwd)) < 0)
            return err;
    }

    if (rec->native)
        return 0;   // no register file: it is a function call, not an image

    // The register file last, so nothing above can have run guest code with a
    // half-restored one. The two pointers in struct cpu_state name host
    // objects that belong to THIS run: the address space's mmu, and the flag
    // the wake path sets to break out of guest execution. Everything else in
    // there is guest value state; these two are re-attached rather than
    // restored.
    struct mmu *mmu = current->cpu.mmu;
    current->cpu = cpu;
    current->cpu.mmu = mmu;
    // poked_ptr points INTO its own cpu_state (&cpu->_poked, set by every
    // engine's entry). So it can be neither restored from the image -- that is
    // a host address from a process that has exited -- nor carried over from
    // before the assignment: a task built by task_create_with_pid got its
    // parent's whole cpu_state by struct copy, parent's _poked address and
    // all. A restored child would then have its "stop executing" flag set by
    // pokes aimed at its parent and never by its own, so it ran on past every
    // wake and its parent's wait() never returned.
    current->cpu.poked_ptr = &current->cpu._poked;
    return 0;
}

// The rebuilt memfd executable goes into the address space the record owns;
// on every other way out -- a thread, a shared address space, a failure --
// it is released here.
static int ckpt_restore_task(FILE *f, const struct ckpt_header *h,
        const struct ckpt_task *rec, struct ckpt_restore_state *st) {
    struct fd *exe_memfd = NULL;
    int err = ckpt_restore_task_(f, h, rec, st, &exe_memfd);
    if (exe_memfd != NULL)
        fd_close(exe_memfd);
    return err;
}

// Hand a restored native program back its state and arrange for it to run.
//
// A native program is not photographed and not resumed mid-instruction: it is
// RE-LAUNCHED and told to rebuild itself, which is the only thing a C function
// on a host thread can do. The channel is the one its fork-by-relaunch child
// already reads a state from (struct native_program's ckpt_state_var), so
// nothing new has to be taught to the program.
//
// A PIPE, and the state is put in it before the program is dispatched, however
// long it is: nobody is there to read it yet.
static int ckpt_dispatch_native(struct task *task, struct ckpt_restore_state *st) {
    const struct native_program *prog = native_program_lookup(st->native_name);
    if (prog == NULL) {
        ckpt_refuse("this build has no native program called %s", st->native_name);
        return _ENOENT;
    }

    // argv and envp out of their NUL-separated blocks.
    unsigned argc = 0;
    for (uint32_t i = 0; i < st->native_argv_len; i++)
        if (st->native_argv[i] == '\0')
            argc++;
    unsigned envc = 0;
    for (uint32_t i = 0; i < st->native_env_len; i++)
        if (st->native_env[i] == '\0')
            envc++;

    char **argv = calloc(argc + 1, sizeof(*argv));
    char **envp = calloc(envc + 2, sizeof(*envp));
    if (argv == NULL || envp == NULL) {
        free(argv); free(envp);
        return _ENOMEM;
    }
    unsigned n = 0;
    for (uint32_t i = 0; i < st->native_argv_len && n < argc; ) {
        argv[n++] = st->native_argv + i;
        i += strlen(st->native_argv + i) + 1;
    }
    if (argc == 0)
        argv[argc = 0] = NULL;
    unsigned m = 0;
    for (uint32_t i = 0; i < st->native_env_len && m < envc; ) {
        envp[m++] = st->native_env + i;
        i += strlen(st->native_env + i) + 1;
    }

    char fdvar[64] = "";
    struct fd *state_rd = NULL, *state_wr = NULL;
    if (st->native_standin_child == 0 &&
            prog->ckpt_state_var != NULL && st->native_state[0] != '\0') {
        size_t len = strlen(st->native_state);
        // A GUEST pipe, not a host one. The program reads its state through
        // the shim, which routes every descriptor through the guest's own
        // table -- so a raw host descriptor number means nothing to it. That
        // is what made a restored zsh source an empty state and report that it
        // "did not finish": it was reading whatever the guest happened to have
        // at that number, which was nothing.
        int err = pipe_create_pair(&state_rd, &state_wr, adhoc_next_inode());
        if (err < 0) {
            free(argv); free(envp);
            return err;
        }
        err = fifo_file_prime(state_rd->fifo, st->native_state, len);
        fd_close(state_wr);
        if (err < 0) {
            fd_close(state_rd);
            free(argv); free(envp);
            return err;
        }
        // At a number nothing in the image used. The image's descriptors are
        // already installed, or waiting for their terminal (pending_ttys) at
        // a number that is empty only until the end of the restore, so the
        // first slot above them that is neither is free for good -- and the
        // program unsets the variable naming it at startup, so nothing it runs
        // inherits either.
        struct fdtable *files = task->files;
        fd_t at = 0;
        lock(&files->lock, 0);
        for (at = 3; ((unsigned) at < files->size && files->files[at] != NULL) ||
                     ckpt_fd_pending(st, task, at); at++)
            ;
        unlock(&files->lock);
        if ((err = fdtable_install_at(files, at, state_rd, false)) < 0) {
            free(argv); free(envp);
            return err;
        }
        snprintf(fdvar, sizeof(fdvar), "%s=%d", prog->ckpt_state_var, (int) at);
        envp[m++] = fdvar;
        CKPT_TRACE("  native %s: %zu bytes of state on guest fd %d\n",
                   prog->name, len, (int) at);
    }
    envp[m] = NULL;

    // Hand it a terminal in the state a fresh one is in.
    //
    // A native program is RE-LAUNCHED, not resumed -- it starts from scratch
    // and, like every full-screen program, saves the terminal mode it finds at
    // startup so it can put it back on exit. The mode it finds here is the one
    // its PREVIOUS incarnation left behind, which for anything full-screen is
    // raw: the checkpoint faithfully saved `tty->termios` mid-ktop, and the
    // restore faithfully applied it. So the re-launched program saved raw as
    // "original", set raw, and on exit restored raw -- leaving the shell on a
    // terminal with no echo and no line discipline. Reported as "the terminal
    // locked up" after exiting ktop across a suspend; it was not locked, it
    // was deaf.
    //
    // Before native_exec_set_pending, which only RECORDS the program --
    // task_run_current starts it later -- so this lands before it runs and
    // reads the mode. Emulated programs are untouched: those are resumed
    // exactly, registers and all, so their raw mode is still theirs and still
    // correct.
    //
    // Only for the process that reads the terminal NEXT, though. A task outside
    // the foreground group -- a shell whose job holds the terminal, or an exec
    // stand-in waiting on the program it started -- does not read it until
    // that job is done, and the job may be an emulated program resumed exactly,
    // raw mode and all. Resetting under it would hand a still-running editor a
    // cooked terminal.
    bool reads_terminal_next = false;
    if (st->native_standin_child == 0 && task->group != NULL) {
        lock(&task->group->lock, 0);
        struct tty *ctty = task->group->tty;
        pid_t_ own_pgid = task->group->pgid;
        unlock(&task->group->lock);
        if (ctty != NULL) {
            lock(&ctty->lock, 0);
            reads_terminal_next = ctty->fg_group == 0 || ctty->fg_group == own_pgid;
            unlock(&ctty->lock);
        }
    }
    if (reads_terminal_next)
        tty_reset_termios_to_default(task->group->tty);

    // Recorded rather than run: task_run_current calls native_exec_run_pending
    // on the way in, which is exactly how a native program starts on a fresh
    // boot. The copies it makes are its own, so the blocks above may go.
    struct task *saved = current;
    current = task;
    int err = native_exec_set_pending(prog, (int) argc, argv, envp);
    // A restore, not an exec: wait for the task's foreground job first, and
    // bring a stand-in back as its wait (native_exec_run_pending).
    if (err == 0)
        native_exec_mark_restored(st->native_standin_child);
    current = saved;
    free(argv);
    free(envp);
    return err;
}

// Build a task to restore INTO: a fresh process, at the pid the image names,
// as a child of the task that image named as its parent.
//
// The same shape as kernel/init.c's construct_task, and deliberately not a
// call to it: that one allocates the next free pid and roots everything at
// init, which is exactly the two things a restore must not do.
// The already-built tasks a record shares with: its thread group's leader and
// the owner of each object (struct ckpt_task's tgid and owners). NULL for
// whatever the task has of its own.
struct ckpt_owners {
    struct task *leader, *mm, *files, *fs, *sighand;
};

static struct task *ckpt_built(struct task **built, unsigned nbuilt, uint32_t pid) {
    if (pid == 0)
        return NULL;
    for (unsigned i = 0; i < nbuilt; i++)
        if (built[i] != NULL && (uint32_t) built[i]->pid == pid)
            return built[i];
    return NULL;
}

struct ckpt_built_tasks {
    struct task **built;
    unsigned nbuilt;
};

static struct task *ckpt_task_of(void *ctx, uint32_t pid) {
    struct ckpt_built_tasks *all = ctx;
    return ckpt_built(all->built, all->nbuilt, pid);
}

static struct tgroup *ckpt_group_of(void *ctx, uint32_t pid) {
    struct ckpt_built_tasks *all = ctx;
    struct task *task = ckpt_built(all->built, all->nbuilt, pid);
    return task == NULL ? NULL : task->group;
}

// Built the way clone() builds one: an object shared with an owner is that
// owner's, retained, exactly as copy_task retains it for CLONE_VM / FILES / FS
// / SIGHAND, and a THREAD joins its leader's group -- limits, session, process
// group, terminal and all -- as CLONE_THREAD puts it there. Everything else is
// new. The parent is the task's own, which for a thread is the thread that
// created it (AOK links threads under their creator; see
// [[threads-are-children-of-creator]]), and parents are always built first.
static struct task *ckpt_new_task(struct task *parent, pid_t_ pid,
        const struct ckpt_owners *own) {
    struct task *task = task_create_with_pid(parent, pid);
    if (task == NULL)
        return NULL;
    // task_create_ aliases the parent's namespaces; the child's references
    // are taken here, as construct_task takes them (kernel/init.c).
    if (parent != NULL) {
        uts_ns_retain(task->uts_ns);
        ipc_ns_retain(task->ipc_ns);
    }

    if (own->leader != NULL) {
        struct tgroup *group = own->leader->group;
        complex_lockt(&pids_lock, 0);
        lock(&group->lock, 0);
        task->group = group;
        task->tgid = own->leader->pid;
        list_add(&group->threads, &task->group_links);
        unlock(&group->lock);
        unlock(&pids_lock);
    } else {
        struct tgroup *group = malloc(sizeof(struct tgroup));
        if (group == NULL)
            return NULL;
        *group = (struct tgroup) {};
        atomic_init(&group->refcount, 1);
        list_init(&group->threads);
        lock_init(&group->lock, "ckpt_new_task\0");
        cond_init(&group->child_exit);
        cond_init(&group->stopped_cond);
        group->leader = task;
        group->personality = 0; // the image's, once the leader's record is read
        // The defaults, before the image's own limits land further down.
        // Without them RLIMIT_NOFILE is zero on a freshly built tgroup, and
        // the first descriptor the restore tries to install comes back EMFILE
        // -- a "too many open files" on a table holding none.
        memcpy(group->limits, init_rlimits, sizeof(init_rlimits));
        list_add(&group->threads, &task->group_links);
        task->group = group;
        task->tgid = task->pid;
        complex_lockt(&pids_lock, 0);
        tgroup_parent_note(task);
        unlock(&pids_lock);
        task_setsid(task);
    }

    if (own->mm != NULL) {
        mm_retain(own->mm->mm);
        task_set_mm(task, own->mm->mm);
    } else {
        task_set_mm(task, mm_new(task->abi));
    }
    if (own->sighand != NULL) {
        own->sighand->sighand->refcount++;
        task->sighand = own->sighand->sighand;
    } else {
        task->sighand = sighand_new();
    }
    if (own->files != NULL) {
        own->files->files->refcount++;
        task->files = own->files->files;
    } else {
        task->files = fdtable_new(3);
    }
    if (own->fs != NULL) {
        fs_info_share(own->fs->fs); // (nothing is in an exec here)
        task->fs = own->fs->fs;
        return task;
    }
    task->fs = fs_info_new();
    task->fs->umask = 0022;

    struct task *saved = current;
    current = task;
    task->fs->root = generic_open("/", O_RDONLY_, 0);
    current = saved;
    if (IS_ERR(task->fs->root))
        return NULL;
    task->fs->pwd = fd_retain(task->fs->root);
    return task;
}

// A restore that fails part-way must leave NOTHING behind.
//
// It did not. By the time it can fail it has built tasks -- frozen from birth,
// never started, but in the pid table and holding what was rebuilt for them:
// descriptors, ptys, a listening socket bound on the host -- mounted the
// image's tmpfses and filled them, and rewritten pid 1 as the image's init.
// The app then boots in the same process, and the fresh boot inherited all of
// it. On device that was a session with no working terminal and no sshd, that
// only an app restart cured: a ghost sshd held port 1022 and the old session's
// pid file said sshd was running, and the new init started with the image's
// descriptors open.
//
// Undone in the order it was done, backwards. Tasks were built after their
// parents, so going back takes every child out before the task it belongs to.
// One that never got a thread is taken apart without running a single
// instruction (task_never_ran_destroy, fork's own unwind for a child whose
// thread could not be made) -- starting it to kill it would first run a native
// program's pending launch, then guest code on half-restored state. One that
// DID start, because the failure was starting a later one, is killed the
// ordinary way.
static void ckpt_restore_unwind(struct task **built, unsigned nbuilt,
        struct task *first) {
    unsigned destroyed = 0, killed = 0;
    for (unsigned i = nbuilt; i-- > 0; ) {
        struct task *t = built[i];
        if (t == NULL || t == first)
            continue;
        if (atomic_load_explicit(&t->host_thread_started, memory_order_acquire)) {
            struct siginfo_ info = { .sig = SIGKILL_, .code = SI_KERNEL_ };
            send_signal(t, SIGKILL_, info);
            killed++;
        } else {
            native_exec_discard_pending(t);
            task_never_ran_destroy(t);
            destroyed++;
        }
    }

    // pid 1 is the entry point's own task, and the boot that follows runs init
    // in it. execve replaces its memory and resets its handlers, but keeps
    // every descriptor not marked close-on-exec and the signal mask -- so the
    // image's init's descriptors, blocked set and pending signals would all
    // have reached the new init and everything it starts.
    if (nbuilt > 0 && built[0] == first) {
        lock(&first->general_lock, 0);
        struct fdtable *dead = first->files;
        first->files = fdtable_new(3);
        unlock(&first->general_lock);
        fdtable_release(dead);
        lock(&first->sighand->lock, 0);
        struct sigqueue *q, *qtmp;
        list_for_each_entry_safe(&first->queue, q, qtmp, queue) {
            list_remove(&q->queue);
            free(q);
        }
        // And the process's, which the image's init had queued too.
        list_for_each_entry_safe(&first->sighand->queue, q, qtmp, queue) {
            list_remove(&q->queue);
            free(q);
        }
        first->sighand->pending = 0;
        first->pending = 0;
        first->blocked = 0;
        first->group_sigpending = false;
        first->group_handoff = 0;
        unlock(&first->sighand->lock);
        // The call the image's init was parked in is not the one the boot runs.
        first->sleep_restart_valid = false;
        first->poll_restart_valid = false;
        first->timed_restart_valid = TIMED_RESTART_NONE;
        first->restart_nohand_pending = false;
        first->restart_sys_pending = false;
        ckpt_ns_leave(first);
        first->ckpt_restored = false;
        first->clear_tid = 0;
        first->robust_list = 0;
    }

    // Deepest first, the reverse of how they went up. Lazily: a descriptor the
    // teardown above has not finished closing must not be able to keep the
    // image's /run in front of the boot's.
    unsigned unmounted = 0;
    for (unsigned i = ckpt_restore_mounted_n; i-- > 0; ) {
        int e = do_umount_lazy(ckpt_restore_mounted[i]);
        if (e < 0)
            printk("WARNING: checkpoint: could not unmount %s after the failed "
                   "restore (%d)\n", ckpt_restore_mounted[i], -e);
        else
            unmounted++;
        free(ckpt_restore_mounted[i]);
    }
    ckpt_restore_mounted_n = 0;
    printk("checkpoint: undid the failed restore: %u processes taken apart, "
           "%u killed, %u mounts undone\n", destroyed, killed, unmounted);
}

static int ckpt_restore_locked(const char *host_path) {
    ckpt_restore_note[0] = '\0';
    ckpt_restore_mounted_n = 0;
    FILE *f = fopen(host_path, "rb");
    if (f != NULL)
        setvbuf(f, NULL, _IOFBF, 1 << 20);   // see checkpoint_save's note
    if (f == NULL)
        return errno_map();

    int err;
    struct ckpt_header h;
    struct task **built = NULL;
    unsigned nbuilt = 0;
    uint64_t (*task_ns)[CKPT_TASK_NS] = NULL;
    // The boot this process made before trying the image, for undoing the
    // clocks if the image cannot be restored.
    extern time_t boot_time;
    time_t boot_before_restore = boot_time;
    bool clocks_resumed = false, cgroups_made = false;
    notify_pause(true);
    file_flags_pause(true);
    struct cgroup_member *members = NULL;
    char *sysv = NULL, *keys = NULL, *settings = NULL, *links = NULL;
    bool sysv_made = false;
    unsigned n_members = 0;
    // What the restore builds as it goes: the shared standard streams, the
    // descriptor identity table, and the pipes. See ckpt_restore_task.
    struct ckpt_restore_state st = {0};
    struct ckpt_mounts mounts_in = {0};
    uint32_t restoring_pid = 0;     // for a failure that gave no reason
    // Each refusal says why. They used to return -22 and nothing else, and the
    // app logged "session NOT restored: -22 (no reason recorded)" for what was
    // nearly always a rebuild between the save and the resume.
    ckpt_status_clear_refusal();
    if ((err = rd(f, &h, sizeof(h))) < 0) {
        ckpt_refuse("the image is too short to hold a header");
        goto out;
    }
    err = _EINVAL;
    if (memcmp(h.magic, CKPT_MAGIC, sizeof(h.magic)) != 0) {
        ckpt_refuse("not a session image");
        goto out;
    }
    if (h.version != CKPT_VERSION || h.page_size != PAGE_SIZE) {
        ckpt_refuse("saved in session format %u with %u-byte pages; this build "
                    "reads format %u with %u-byte pages",
                    h.version, h.page_size, CKPT_VERSION, (unsigned) PAGE_SIZE);
        goto out;
    }
    // The refusal that keeps a byte-copied struct cpu_state honest.
    if (h.build_fingerprint != ckpt_fingerprint() ||
            h.cpu_state_size != sizeof(struct cpu_state)) {
        ckpt_refuse("saved by a different build of AOK-Workstation; a session can be "
                    "resumed only by the build that saved it");
        goto out;
    }
    if (h.n_tasks == 0 || h.n_tasks > 4096) {
        ckpt_refuse("the image names %u processes", h.n_tasks);
        goto out;
    }
    // The root, before anything is changed: the image is intact and belongs to
    // another root, so this refuses rather than fails, with a code of its own
    // so that whoever offered the image keeps it for that root. Only when both
    // sides have an identity; 0 is "unknown", not "any".
    h.root_name[sizeof(h.root_name) - 1] = '\0';
    char here_name[sizeof(h.root_name)];
    uint64_t here = ckpt_running_root(here_name, sizeof(here_name));
    if (h.root_identity != 0 && here != 0 && h.root_identity != here) {
        ckpt_refuse("this session was saved on the root \"%s\", not on this one (\"%s\")",
                    h.root_name, here_name);
        err = _EXDEV;
        goto out;
    }

    // The UTS namespace, before any task runs. Only when the image has one:
    // an empty hostname means the checkpointed guest had none set either, and
    // clearing what this launch already established would be inventing a
    // change the image does not describe.
    h.hostname[sizeof(h.hostname) - 1] = '\0';
    h.domainname[sizeof(h.domainname) - 1] = '\0';
    boot_id_ckpt_restore(h.boot_id);
    if (h.hostname[0] != '\0')
        uts_set_boot_hostname(h.hostname);
    if (h.domainname[0] != '\0') {
        lock(&init_uts_ns.lock, 0);
        snprintf(init_uts_ns.domainname, sizeof(init_uts_ns.domainname),
                 "%s", h.domainname);
        unlock(&init_uts_ns.lock);
    }

    // The guest's clocks, before anything is built: every restored task comes
    // back holding deadlines on them, and a task that was frozen inside
    // clock_nanosleep(TIMER_ABSTIME) re-executes it against whatever these
    // say. Put back as they were, not restarted at zero -- see
    // guest_clock_resume. Undone at `out` if the restore fails, because the
    // fresh boot that follows a failed restore is a boot.
    struct guest_clock_reading clocks = {
        .monotonic_ns = h.clock_monotonic_ns,
        .boottime_ns = h.clock_boottime_ns,
        .raw_ns = h.clock_raw_ns,
        .realtime_ns = h.clock_realtime_ns,
        .boot_time = h.clock_boot_time,
    };
    int64_t stopped_ns = guest_clock_resume(&clocks);
    guest_cpu_usage_resume(&h.cpu_usage);
    clocks_resumed = true;
    printk("checkpoint: clocks resumed: monotonic %lld.%03lld s, uptime %lld.%03lld s "
           "(%lld.%03lld s stopped)\n",
           (long long) (h.clock_monotonic_ns / 1000000000),
           (long long) (h.clock_monotonic_ns / 1000000 % 1000),
           (long long) ((h.clock_boottime_ns + stopped_ns) / 1000000000),
           (long long) ((h.clock_boottime_ns + stopped_ns) / 1000000 % 1000),
           (long long) (stopped_ns / 1000000000),
           (long long) (stopped_ns / 1000000 % 1000));

    // The namespaces, which all that follows is in.
    if ((err = ckpt_ns_restore(f, h.ns_size)) < 0)
        goto out;

    // The tmpfs trees, before anything reads a task record: a restored
    // descriptor on /run/... is reopened by path, and a socket rebuilt by
    // sock_ckpt_rebuild binds a name whose directory has to exist.
    // The other mounts around them (ckpt_mounts_put_back says why twice).
    if ((err = ckpt_mounts_read(f, h.n_mounts, &mounts_in)) < 0)
        goto out;
    ckpt_mounts_await(&mounts_in);
    mounts_adopt(mounts_in.saved, mounts_in.count);
    ckpt_mounts_put_back(&mounts_in, false, true);
    // The cgroups, which a descriptor or a working directory can be on.
    if (h.cgroups_size > CKPT_CGROUPS_MAX) {
        err = _EINVAL;
        goto out;
    }
    if (h.cgroups_size != 0) {
        char *cgroups = malloc((size_t) h.cgroups_size);
        err = cgroups == NULL ? _ENOMEM : rd(f, cgroups, (size_t) h.cgroups_size);
        cgroups_made = true;
        if (err == 0)
            err = cgroup2_ckpt_restore(cgroups, (size_t) h.cgroups_size, &members, &n_members);
        free(cgroups);
        if (err < 0)
            goto out;
    }
    if ((err = ckpt_ns_make_cgroups()) < 0)
        goto out;
    // The semaphores and message queues, which wait for the processes that have
    // something to undo.
    if (h.sysv_size > CKPT_SYSV_MAX) {
        err = _EINVAL;
        goto out;
    }
    sysv = malloc((size_t) h.sysv_size + 1);
    err = sysv == NULL ? _ENOMEM : rd(f, sysv, (size_t) h.sysv_size);
    if (err < 0)
        goto out;
    // And the keyrings, which wait for the tasks that have them.
    if (h.keys_size > CKPT_SYSV_MAX) {
        err = _EINVAL;
        goto out;
    }
    keys = malloc((size_t) h.keys_size + 1);
    err = keys == NULL ? _ENOMEM : rd(f, keys, (size_t) h.keys_size);
    if (err < 0)
        goto out;
    if (h.sysctl_size > CKPT_SYSV_MAX) {
        err = _EINVAL;
        goto out;
    }
    settings = malloc((size_t) h.sysctl_size + 1);
    err = settings == NULL ? _ENOMEM : rd(f, settings, (size_t) h.sysctl_size);
    if (err < 0)
        goto out;
    // The machine's links, which descriptors are attached to and sockets bound to.
    if (h.links_size > CKPT_SYSV_MAX) {
        err = _EINVAL;
        goto out;
    }
    links = malloc((size_t) h.links_size + 1);
    err = links == NULL ? _ENOMEM : rd(f, links, (size_t) h.links_size);
    if (err == 0)
        err = net_vif_ckpt_restore(links, (size_t) h.links_size);
    if (err < 0)
        goto out;
    // And the rules on what goes by them.
    if (h.rules_size > CKPT_SYSV_MAX) {
        err = _EINVAL;
        goto out;
    }
    free(links);
    links = malloc((size_t) h.rules_size + 1);
    err = links == NULL ? _ENOMEM : rd(f, links, (size_t) h.rules_size);
    if (err == 0)
        err = net_nf_ckpt_restore(links, (size_t) h.rules_size);
    if (err < 0)
        goto out;
    if ((err = ckpt_tmpfs_restore(f, h.n_tmpfs, &mounts_in)) < 0)
        goto out;
    ckpt_mounts_put_back(&mounts_in, true, true);
    mounts_put_back_ids();
    // Then what the tasks share: some of it is files in those trees.
    if ((err = ckpt_restore_backings(f, h.n_backings, &st)) < 0)
        goto out;

    built = calloc(h.n_tasks, sizeof(*built));
    task_ns = calloc(h.n_tasks, sizeof(*task_ns));
    if (built == NULL || task_ns == NULL) { err = _ENOMEM; goto out; }

    struct task *first = current;
    for (uint32_t i = 0; i < h.n_tasks; i++) {
        struct ckpt_task rec;
        if ((err = rd(f, &rec, sizeof(rec))) < 0)
            goto out;
        err = _EINVAL;
        if (rec.cwd_len > MAX_PATH || rec.root_len > MAX_PATH || rec.exe_len > MAX_PATH ||
                rec.exe_memfd_len > CKPT_ANON_MAX ||
                rec.ngroups > MAX_GROUPS ||
                rec.seccomp_nprogs > CKPT_MAX_SECCOMP_PROGS ||
                rec.n_sigactions != NUM_SIGS) {
            ckpt_refuse("the record of pid %u is malformed", rec.pid);
            goto out;
        }
        restoring_pid = rec.pid;

        struct task *task;
        if (i == 0 && rec.pid == (uint32_t) first->pid) {
            // The image's first task IS this one: the entry point has already
            // made a pid 1 and it is the process the image calls pid 1.
            task = first;
        } else {
            struct task *parent = NULL;
            for (unsigned j = 0; j < nbuilt; j++)
                if (built[j]->pid == (pid_t_) rec.ppid)
                    parent = built[j];
            // A task whose parent is not in the image was reparented to init
            // between the freeze and the walk. init is where it was going.
            if (parent == NULL)
                parent = first;
            // What it shares, all built already: an owner is always earlier
            // in the image than the tasks that point at it. One that is not
            // there is an image that does not describe itself.
            struct ckpt_owners own = {0};
            bool thread = rec.tgid != 0 && rec.tgid != rec.pid;
            own.leader = thread ? ckpt_built(built, nbuilt, rec.tgid) : NULL;
            // A leader the image does not have costs the grouping, not the
            // session: the thread comes back as a process of its own, which is
            // what every thread was before groups were recorded at all.
            if (thread && own.leader == NULL) {
                printk("WARNING: checkpoint: pid %u's thread group %u is not in "
                       "the image; it comes back as a process of its own\n",
                       rec.pid, rec.tgid);
                rec.tgid = rec.pid;
                thread = false;
            }
            own.mm = ckpt_built(built, nbuilt, rec.mm_owner);
            own.files = ckpt_built(built, nbuilt, rec.files_owner);
            own.fs = ckpt_built(built, nbuilt, rec.fs_owner);
            own.sighand = ckpt_built(built, nbuilt, rec.sighand_owner);
            if ((rec.mm_owner != 0 && own.mm == NULL) ||
                    (rec.files_owner != 0 && own.files == NULL) ||
                    (rec.fs_owner != 0 && own.fs == NULL) ||
                    (rec.sighand_owner != 0 && own.sighand == NULL)) {
                ckpt_refuse("pid %u shares with a task the image does not have "
                            "(tgid %u, owners %u/%u/%u/%u)", rec.pid, rec.tgid,
                            rec.mm_owner, rec.files_owner, rec.fs_owner,
                            rec.sighand_owner);
                err = _EINVAL;
                goto out;
            }
            task = ckpt_new_task(parent, (pid_t_) rec.pid, &own);
            if (task == NULL) {
                ckpt_refuse("could not recreate pid %u", rec.pid);
                err = _EAGAIN;
                goto out;
            }
            // Frozen from birth, so nothing runs until every task is built.
            atomic_store_explicit(&task->ckpt_freeze_wanted, true,
                                  memory_order_release);
        }
        task->ckpt_restored = true;
        task->ckpt_syscalls_traced = 0;
        task->start_time_ticks = rec.start_time_ticks;
        task_usage_ckpt_load(task, rec.departed || rec.zombie, &rec.usage);
        memcpy(task_ns[nbuilt], rec.ns, sizeof(rec.ns));
        built[nbuilt++] = task;

        if (rec.departed) {
            // As do_exit left it: exited, off its group's thread list, holding
            // no address space, descriptors, fs or handlers, and still the
            // task its group's exit will be reported as. Its threads, later in
            // the image, join its group.
            CKPT_TRACE("load pid %u (ppid %u) %s: DEPARTED LEADER, exit code %#x\n",
                       rec.pid, rec.ppid, rec.comm, rec.exit_code);
            memcpy(task->comm, rec.comm, sizeof(task->comm));
            task->exit_code = rec.exit_code;
            task->exit_signal = rec.exit_signal;
            complex_lockt(&pids_lock, 0);
            lock(&task->group->lock, 0);
            list_remove(&task->group_links);
            unlock(&task->group->lock);
            unlock(&pids_lock);
            lock(&task->general_lock, 0);
            struct mm *dead_mm = task->mm;
            struct fdtable *dead_files = task->files;
            struct fs_info *dead_fs = task->fs;
            fs_info_leave(dead_fs);
            struct sighand *dead_sighand = task->sighand;
            task->mm = NULL;
            task->mem = NULL;
            task->cpu.mmu = NULL;
            task->files = NULL;
            task->fs = NULL;
            task->sighand = NULL;
            unlock(&task->general_lock);
            mm_release(dead_mm);
            fdtable_release(dead_files);
            fs_info_release(dead_fs);
            sighand_release(dead_sighand);
            task->exiting = true;
            atomic_store_explicit(&task->exit_finished, true, memory_order_release);
            atomic_store_explicit(&task->ckpt_freeze_wanted, false,
                                  memory_order_release);
            continue;   // no register file, no maps, no descriptors follow
        }

        if (rec.zombie) {
            CKPT_TRACE("load pid %u (ppid %u) %s: ZOMBIE, exit code %#x\n",
                       rec.pid, rec.ppid, rec.comm, rec.exit_code);
            memcpy(task->comm, rec.comm, sizeof(task->comm));
            task->exit_code = rec.exit_code;
            task->exit_signal = rec.exit_signal;
            // Off its group's thread list, where exit_tgroup left the real
            // one: wait() will not reap a process that still has threads
            // (process_has_threads_locked), so a zombie rebuilt on the list
            // made its parent's wait block for ever. Never seen until zombies
            // were saved at all -- the collection had been skipping them.
            complex_lockt(&pids_lock, 0);
            lock(&task->group->lock, 0);
            list_remove(&task->group_links);
            unlock(&task->group->lock);
            unlock(&pids_lock);
            task->zombie = true;
            // No thread will ever run do_exit for it, so nothing else says it
            // is finished -- and a zombie that is not is never freed once
            // reaped (task_destroy_unlinked).
            atomic_store_explicit(&task->exit_finished, true, memory_order_release);
            atomic_store_explicit(&task->ckpt_freeze_wanted, false,
                                  memory_order_release);
            continue;   // no register file, no maps, no descriptors follow
        }

        CKPT_TRACE("load pid %u (tgid %u ppid %u pgid %u sid %u) %s: %u maps, %u fds, "
                   "shares %u/%u/%u/%u, tty %s\n",
                   rec.pid, rec.tgid, rec.ppid, rec.pgid, rec.sid, rec.comm,
                   rec.n_maps, rec.n_fds, rec.mm_owner, rec.files_owner,
                   rec.fs_owner, rec.sighand_owner,
                   rec.tty_kind == CKPT_TTY_PTS ? "pts" :
                   rec.tty_kind == CKPT_TTY_CONSOLE ? "console" : "none");
        st.native_name = st.native_argv = st.native_state = st.native_env = NULL;
        st.native_standin_child = 0;
        // ISH_CHECKPOINT_TEST_FAIL_PID=<pid>: fail the restore at that task,
        // after every task before it is built -- the shape of the device's
        // EACCES, which made a restore fail with a partly built machine behind
        // it. Only a test knob: nothing but tests/manual sets it.
        {
            const char *fp = getenv("ISH_CHECKPOINT_TEST_FAIL_PID");
            if (fp != NULL && fp[0] != '\0' && (uint32_t) atoi(fp) == rec.pid) {
                ckpt_refuse("test: failing the restore at pid %u", rec.pid);
                err = _EIO;
                goto out;
            }
        }
        struct task *saved = current;
        current = task;
        err = ckpt_restore_task(f, &h, &rec, &st);
        current = saved;
        if (err == 0 && rec.native)
            err = ckpt_dispatch_native(task, &st);
        free(st.native_name); free(st.native_argv);
        free(st.native_state); free(st.native_env);
        st.native_name = st.native_argv = st.native_state = st.native_env = NULL;
        if (err < 0)
            goto out;
    }

    // Every descriptor in the image exists now, so the things that point at
    // descriptors elsewhere can be put back: epoll registrations, and pidfds.
    ckpt_restore_fifos(&st);
    // Before the epoll registrations: an event loop may be watching the very
    // descriptor that was waiting for its terminal (tmux's is).
    // (Which may be known by a name in a mount namespace.)
    ckpt_mounts_of_ttys(&mounts_in, &st);
    ckpt_mounts_put_back(&mounts_in, true, false);
    mounts_put_back_ids();
    ckpt_restore_pending_ttys(&st);
    sock_ckpt_dgrams_meet(true);
    if ((err = ckpt_restore_epoll_regs(f, &h, &st)) < 0)
        goto out;
    ckpt_restore_pidfds(&st);
    userfaultfd_ckpt_bind();
    ckpt_restore_async(&st);
    // Last, with nothing left to open by a path from the machine's root.
    if ((err = ckpt_restore_dirs(&st, built, nbuilt)) < 0)
        goto out;
    // And from here on each may do what it may do in its namespaces.
    for (unsigned i = 0; i < nbuilt; i++)
        if ((err = ckpt_ns_enter(built[i], task_ns[i])) < 0)
            goto out;
    ckpt_ns_number_tasks();
    // Everyone back in their cgroups, before any of them runs: one of a frozen
    // cgroup stops where it would have been stopped.
    for (unsigned i = 0; i < n_members; i++) {
        struct task *task = ckpt_built(built, nbuilt, (uint32_t) members[i].pid);
        if (task != NULL && task->group != NULL)
            cgroup_restore_member(task, members[i].cgroup);
    }
    struct ckpt_built_tasks all = {built, nbuilt};
    sysv_made = true;
    if ((err = sysv_ckpt_restore(sysv, (size_t) h.sysv_size, ckpt_group_of, &all)) < 0)
        goto out;
    if ((err = keys_ckpt_restore(keys, (size_t) h.keys_size, ckpt_task_of, &all)) < 0)
        goto out;
    if ((err = sysctl_ckpt_restore(settings, (size_t) h.sysctl_size)) < 0)
        goto out;

    landlock_ckpt_done();
    notify_pause(false);
    file_flags_pause(false);
    // Every task exists and is complete; now let them go. The freezer's own
    // parking lot does the releasing, so a restored task and a checkpointed
    // one wait in exactly the same place.
    atomic_fetch_add_explicit(&ckpt_restoring, 1, memory_order_acq_rel);
    atomic_fetch_add_explicit(&ckpt_freeze_active, 1, memory_order_acq_rel);
    for (unsigned i = 1; i < nbuilt; i++) {
        if (built[i]->zombie || built[i]->exiting)
            continue;   // nothing to run; it is a status waiting to be read
        CKPT_TRACE("starting restored pid %d\n", built[i]->pid);
        if (task_start(built[i]) < 0) {
            ckpt_refuse("could not start restored pid %d", built[i]->pid);
            err = _EAGAIN;
            ckpt_thaw_all();
    atomic_fetch_sub_explicit(&ckpt_restoring, 1, memory_order_acq_rel);
            goto out;
        }
    }
    // How each mount was set, the boot's own among them, which is why it waits
    // until nothing can fail; and a read-only one would have refused the
    // descriptors that were open for writing.
    mounts_put_back_state(mounts_in.saved, mounts_in.count);
    // The timers, now that nothing can fail and every task they signal has
    // its thread -- all but the first, which a signal before its start only
    // queues (signal_wake_task). Before the thaw, so no guest code runs with a
    // timer of its missing.
    for (uint32_t i = 0; i < st.timers_count; i++) {
        struct ckpt_group_timers *t = &st.timers[i];
        unsigned failed = group_timers_ckpt_arm(t->group, &t->d, t->posix);
        CKPT_TRACE("armed pid %u's timers: itimer %s, %u POSIX timers, %u failed\n",
                   t->pid, t->d.real.armed ? "armed" : "not armed", t->d.n_posix, failed);
        if (failed != 0) {
            char why[96];
            snprintf(why, sizeof(why), "%u of its timers could not be armed again", failed);
            ckpt_note_restore(t->pid, 0, why);
            printk("WARNING: checkpoint: pid %u: %s\n", t->pid, why);
        }
    }
    ckpt_thaw_all();
    atomic_fetch_sub_explicit(&ckpt_restoring, 1, memory_order_acq_rel);

    // NO redraw nudge here. It was tried and it crashed the app.
    //
    // A SIGWINCH to each restored terminal was meant to make a resumed shell
    // reprint its prompt. But a re-launched zsh loads the zle module during
    // its own startup, and zle's getbyte calls zrefresh whenever `resetneeded`
    // is set -- which is exactly what a WINCH sets. The signal landed inside
    // query_terminal, so zrefresh ran before zle had built a prompt, and
    // countprompt(lpromptbuf) dereferenced NULL (deps/zsh Src/Zle/
    // zle_refresh.c:770). Device crash 2026-09-12, a pty attach in the
    // breadcrumbs in the same second.
    //
    // It is also no longer needed: the workspace now carries each terminal's
    // screen and scrollback across the suspend, and that history already ENDS
    // with the prompt the shell had printed. Restoring what was on the screen
    // is a better answer than asking the shell to draw it again.
    lock(&ckpt_lock, 0);
    // Hand the restored sessions to the UI. Published only on success: a
    // restore that failed half way leaves tasks that are about to be torn
    // down, and a window adopting one of those would show a corpse.
    ckpt_session_count = ckpt_session_taken = 0;
    if (st.set_count > ckpt_session_cap) {
        struct checkpoint_restored_session *grown =
            realloc(ckpt_sessions, st.set_count * sizeof(*grown));
        if (grown != NULL) {
            ckpt_sessions = grown;
            ckpt_session_cap = st.set_count;
        }
    }
    for (uint32_t i = 0; i < st.set_count && ckpt_session_count < ckpt_session_cap; i++) {
        if (st.sets[i].kind != CKPT_TTY_PTS || st.sets[i].terminal == NULL)
            continue;
        ckpt_sessions[ckpt_session_count++] = (struct checkpoint_restored_session) {
            .leader_pid = st.sets[i].leader_pid,
            .tty_num = st.sets[i].tty_num,
            .terminal = st.sets[i].terminal,
        };
    }
    ckpt_status.restored = true;
    ckpt_status.generation++;
    snprintf(ckpt_status.last_path, sizeof(ckpt_status.last_path), "%s", host_path);
    ckpt_status.pages = (unsigned long) h.total_pages;
    ckpt_status.bytes = (unsigned long long) h.total_pages * PAGE_SIZE;
    ckpt_status.tasks = h.n_tasks;
    unlock(&ckpt_lock);
    err = 0;

out:
    // Whatever failed further down without a word of its own is still named
    // by the process it was rebuilding.
    if (err < 0) {
        lock(&ckpt_lock, 0);
        bool said = ckpt_status.last_refusal[0] != '\0';
        unlock(&ckpt_lock);
        if (!said && restoring_pid != 0)
            ckpt_refuse("pid %u could not be restored (%d)", restoring_pid, err);
        else if (!said)
            ckpt_refuse("the image could not be read (%d)", err);
    }
    // The seccomp filters the restore shared between tasks, which each task
    // now holds for itself.
    seccomp_ckpt_import_done();
    landlock_ckpt_done();
    notify_pause(false);
    file_flags_pause(false);
    // The restore's own references; each task holds its own.
    for (uint32_t i = 0; i < st.set_count; i++)
        for (unsigned j = 0; j < 3; j++)
            if (st.sets[i].stdio[j] != NULL)
                fd_close(st.sets[i].stdio[j]);
    for (unsigned j = 0; j < 3; j++)
        if (st.host_stdio[j] != NULL)
            fd_close(st.host_stdio[j]);
    for (uint32_t i = 0; i < st.id_count; i++)
        if (st.by_id[i] != NULL)
            fd_close(st.by_id[i]);
    for (uint32_t i = 0; i < st.pipe_count; i++)
        fifo_file_free(st.pipes[i].pipe);
    ckpt_backings_done(&st, err < 0);
    for (uint32_t i = 0; i < st.memfd_count; i++)
        fd_close(st.memfds[i].fd);
    free(st.memfds);
    free(links);
    if (err < 0) {
        net_vif_ckpt_undo();
        (void) net_nf_ckpt_restore(NULL, 0);
    }
    for (uint32_t i = 0; i < st.ntsync_count; i++)
        ntsync_ckpt_dev_release(st.ntsyncs[i].dev);
    free(st.ntsyncs);
    free(st.by_id);
    free(st.pipes);
    free(st.sets);
    free(st.pidfds);
    free(st.fifos_primed);
    free(st.fifo_writers);
    for (uint32_t i = 0; i < st.sockpair_count; i++)
        for (int e = 0; e < 2; e++)
            if (!st.sockpairs[i].claimed[e] && st.sockpairs[i].end[e] != NULL)
                fd_close(st.sockpairs[i].end[e]);
    free(st.sockpairs);
    sock_ckpt_dgrams_meet(false);
    for (uint32_t i = 0; i < st.pending_tty_count; i++)
        free(st.pending_ttys[i].path);
    free(st.pending_ttys);
    for (uint32_t i = 0; i < st.timers_count; i++)
        free(st.timers[i].posix);
    free(st.timers);
    for (uint32_t i = 0; i < st.dirs_count; i++) {
        free(st.dirs[i].root);
        free(st.dirs[i].cwd);
    }
    free(st.dirs);
    free(st.asyncs);
    mounts_saved_free(mounts_in.saved, mounts_in.count);
    for (unsigned i = 0; i < n_members; i++)
        cgroup_release(members[i].cgroup);
    free(members);
    free(sysv);
    free(keys);
    free(settings);
    if (err < 0 && sysv_made)
        sysv_ckpt_discard();
    if (err < 0 && (nbuilt > 0 || ckpt_restore_mounted_n > 0))
        ckpt_restore_unwind(built, nbuilt, current);
    else
        for (unsigned i = 0; i < ckpt_restore_mounted_n; i++)
            free(ckpt_restore_mounted[i]);
    ckpt_restore_mounted_n = 0;
    // A restore that failed must not leave the image's clocks behind for the
    // fresh boot that follows it, which would start with the image's uptime.
    if (err < 0 && cgroups_made) {
        cgroup_restore_member(current, cgroup_root);
        cgroup2_ckpt_forget();
    }
    if (err < 0 && clocks_resumed) {
        guest_clock_restart(boot_before_restore);
        guest_cpu_usage_resume(&(struct guest_cpu_usage_saved) {0});
        if (nbuilt > 0 && built[0] == current)
            current->start_time_ticks = 0;   // init, again: born at boot
    }
    free(built);
    free(task_ns);
    mq_ckpt_restore_done(err < 0);
    mounts_put_back_done();
    devpts_restored();
    ckpt_ns_done();
    fclose(f);
    return err;
}

int checkpoint_restore(const char *host_path) {
    pthread_mutex_lock(&ckpt_save_lock);
    int err = ckpt_restore_locked(host_path);
    pthread_mutex_unlock(&ckpt_save_lock);
    return err;
}
