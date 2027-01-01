// Part of kernel/checkpoint.c, which #includes it here: reading an image -- the restore's state, restored sessions, pipes, memfds, FIFOs.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

// ------------------------------------------------------------------ reading

// Everything about one task, read back onto `task`, which must already exist
// and be current.
// What the restore has built so far, shared by every task in the image.
struct ckpt_restore_state {
    // Descriptions with someone to signal (ckpt_restore_async).
    struct ckpt_fd *asyncs;
    uint32_t asyncs_count;
    // Each task's root and working directory (ckpt_restore_dirs).
    struct ckpt_dirs { struct task *task; char *root, *cwd; } *dirs;
    uint32_t dirs_count;
    char root[MAX_PATH + 1];    // the root of the task being restored right now
    // The native program the task being restored right now is, if it is one.
    // Read by the caller once ckpt_restore_task returns, so it can dispatch
    // the program rather than start a guest thread.
    char *native_name, *native_argv, *native_state, *native_env;
    uint32_t native_argv_len, native_env_len;
    uint32_t native_standin_child;
    // The console the checkpointed guest was on, and the device it expects to
    // find there. create_stdio verifies the major/minor and falls back to an
    // adhoc node if they do not match, so both halves travel.

    // id -> the struct fd built for it. A CKPT_FD_REF installs this one again
    // rather than making a second object, which is what keeps a forked child's
    // file offset the same object as its parent's.
    struct fd **by_id;
    uint32_t id_count, id_cap;
    // pipe inode -> the pipe made for it, which every end of it is an end of,
    // whichever process holds that; and whether what was in it is back.
    struct { uint64_t inode; struct fifo_file *pipe; bool primed; } *pipes;
    uint32_t pipe_count, pipe_cap;
    // The host's own standard streams as THIS run was handed them, one
    // descriptor per stream for the whole image (ckpt_host_stdio).
    struct fd *host_stdio[3];
    // One standard-stream set per TERMINAL, made on first sight.
    //
    // Not one per image, which is what this was: six gettys on six virtual
    // consoles all came back reading /dev/console, taking turns at each
    // other's keystrokes. A terminal is identified by what it is -- a console
    // by its path, a pseudo-terminal by the SESSION it belongs to, because the
    // pty itself is new and its old number means nothing.
    struct ckpt_stdio_set {
        uint32_t kind;      // enum ckpt_tty_kind
        uint32_t sid;       // CKPT_TTY_PTS: whose session this terminal is
        char path[64];      // CKPT_TTY_CONSOLE: which device
        struct fd *stdio[3];
        struct tty *tty;    // CKPT_TTY_PTS: the terminal itself
        int tty_num;
        void *terminal;     // the tty's driver data, for the UI to adopt
        int leader_pid;
        // The terminal as the IMAGE knew it -- the kind and number its first
        // process recorded -- which is how a record naming it by identity
        // finds it again (kind is the recorded one, before the CLI's
        // no-window downgrade to the console).
        uint32_t old_kind;
        int old_num;
        // stdio[] is one description, and the first terminal record mapped
        // onto it decides which one of the image's it stands for: its id, and
        // its flags. Every other description on this terminal gets a
        // descriptor of its own (ckpt_tty_description).
        bool claimed;
        uint32_t primary_id;
    } *sets;
    uint32_t set_count, set_cap;
    // old pty number -> the number its master got when it was re-opened.
    //
    // A pty pair internal to the image (tmux and its pane) comes back as a
    // NEW pair, so the slave has to be told where its master went. Populated
    // when a CKPT_FD_PTY_MASTER is restored and read by every slave after it.
    // A pane's own processes come after it, because tasks arrive parents-first
    // and the master holder is the pane's parent. A slave held by anyone else
    // may come first -- another tmux server, handed a client's terminal -- and
    // waits in pending_ttys until every task exists. One that still finds no
    // entry then falls back to the terminal its holder was given -- the old
    // behaviour, and the honest answer when the master was not in the image.
    struct { int old_num, new_num; } *ptys;
    uint32_t pty_count, pty_cap;
    // pidfds made unbound, to be bound to their process once every task is
    // built (ckpt_restore_pidfds).
    struct { struct fd *fd; int32_t pid; } *pidfds;
    uint32_t pidfd_count, pidfd_cap;
    // memfd identity -> the first description restored of it, referenced, so
    // every later description of the same memfd is made one of it rather than
    // a copy (memfd_ckpt_new).
    struct { uint64_t ident; struct fd *fd; } *memfds;
    uint32_t memfd_count, memfd_cap;
    // What shared mappings are mappings of (restore_backing.inc). Memory with
    // no file is held in an address space of its own, nobody's, until every
    // mapping of it has been made.
    struct ckpt_restored_backing *backings;
    uint32_t n_backings;
    struct mem *holder;
    page_t holder_next, holder_limit;
    bool shm_restored;
    // /dev/ntsync instances by the image's name for them, one reference each
    // (ckpt_ntsync_dev).
    struct { uint64_t ident; struct ntsync_dev *dev; } *ntsyncs;
    uint32_t ntsync_count, ntsync_cap;
    // Named FIFOs: the buffers already put back (one FIFO can be open through
    // several descriptors, each of which carried its bytes), and write-only
    // ends opened read-write until every task exists (ckpt_restore_fifos).
    struct fifo_file **fifos_primed;
    uint32_t fifos_primed_count, fifos_primed_cap;
    struct { struct fd *fd; uint32_t flags; } *fifo_writers;
    uint32_t fifo_writer_count, fifo_writer_cap;
    // Connected AF_LOCAL pairs, made when the first end's record is read and
    // handed out end by end (SOCK_CKPT_PAIR). An end still here at the end of
    // the restore had no process holding it, and is closed -- its partner then
    // sees the peer gone, which is what it would have seen.
    struct { uint64_t cookie; struct fd *end[2]; bool claimed[2]; } *sockpairs;
    uint32_t sockpair_count, sockpair_cap;
    // Terminal descriptors whose terminal had not been rebuilt yet when their
    // record was read: a daemon earlier in the image than the session whose
    // terminal it holds (the tmux server, older than a window a client later
    // attached from). Resolved once every task exists; a CKPT_FD_REF to one of
    // them waits with it. `head` marks the entry that carries the description.
    //
    // A pty SLAVE whose master had not been rebuilt yet waits here too
    // (`pty_slave`), for the same reason: the tmux server holds the slave of a
    // pane in ANOTHER tmux server when a client attached from that pane, and
    // the server holding it is often the older of the two.
    struct ckpt_pending_tty {
        uint32_t id;
        int num;            // the pty number the image knew
        uint32_t sid;       // the holder's session, to break a tie
        int flags;
        struct task *task;
        uint32_t fd;
        bool cloexec;
        bool head;
        bool pty_slave;     // a CKPT_FD_PTY_SLAVE, not a terminal record
        uint32_t set;       // pty_slave: the holder's stdio set, the fallback
        char *path;         // pty_slave: its name in a mount namespace, or NULL
    } *pending_ttys;
    uint32_t pending_tty_count, pending_tty_cap;
    // Each process's timers, read with its first task and armed only once
    // every task has started (checkpoint_restore). Armed any earlier, one that is
    // due at once would signal a task with no thread of its own yet, and a
    // restore failing after that would leave them firing into a process that
    // task_never_ran_destroy had taken apart -- it does not free a group's
    // timers, which only exit does.
    struct ckpt_group_timers {
        struct tgroup *group;
        uint32_t pid;
        struct group_timers_ckpt d;
        struct posix_timer_ckpt *posix;
    } *timers;
    uint32_t timers_count, timers_cap;
};

// Remember where a restored pty master ended up, and look it up again.
static int ckpt_pty_map_put(struct ckpt_restore_state *st, int old_num, int new_num) {
    if (st->pty_count == st->pty_cap) {
        uint32_t cap = st->pty_cap ? st->pty_cap * 2 : 8;
        void *n = realloc(st->ptys, cap * sizeof(*st->ptys));
        if (n == NULL)
            return _ENOMEM;
        st->ptys = n;
        st->pty_cap = cap;
    }
    st->ptys[st->pty_count].old_num = old_num;
    st->ptys[st->pty_count].new_num = new_num;
    st->pty_count++;
    return 0;
}

static int ckpt_pty_map_get(struct ckpt_restore_state *st, int old_num) {
    for (uint32_t i = 0; i < st->pty_count; i++)
        if (st->ptys[i].old_num == old_num)
            return st->ptys[i].new_num;
    return -1;
}


// Record `fd` under `id`, taking a reference of the table's own.
//
// The table holding a reference is what makes the ownership rule one sentence:
// EVERY pointer this structure keeps -- stdio, by_id, both ends of each pipe --
// is one reference, released once at the end of the restore. Installing a
// descriptor in a process's table is a separate retain. Getting this wrong the
// other way round closed the standard streams an extra time each, which shut
// the app's real stdout and made a restored guest look silently hung.
static int ckpt_note_async(struct ckpt_restore_state *st, const struct ckpt_fd *cf) {
    if (cf->kind == CKPT_FD_REF || (cf->owner == 0 && cf->async_sig == 0 && cf->async_flags == 0))
        return 0;
    struct ckpt_fd *grown = realloc(st->asyncs, (st->asyncs_count + 1) * sizeof(*grown));
    if (grown == NULL)
        return _ENOMEM;
    st->asyncs = grown;
    st->asyncs[st->asyncs_count++] = *cf;
    return 0;
}

// Once every descriptor is what it was: what it has to say already is not told.
static void ckpt_restore_async(struct ckpt_restore_state *st) {
    for (uint32_t i = 0; i < st->asyncs_count; i++) {
        const struct ckpt_fd *cf = &st->asyncs[i];
        struct fd *fd = cf->id < st->id_count ? st->by_id[cf->id] : NULL;
        if (fd == NULL)
            continue;
        fd->owner = cf->owner;
        fd->async.owner_uid = cf->owner_uid;
        fd->async.owner_euid = cf->owner_euid;
        fd->async.owner_tid = (cf->async_flags & CKPT_ASYNC_TID) != 0;
        fd->async.sig = cf->async_sig < NUM_SIGS ? (int) cf->async_sig : 0;
        fasync_owner_changed(fd);
        if ((cf->async_flags & CKPT_ASYNC_ON) && fasync_supported(fd))
            fasync_set(fd, (fd_t) cf->async_fd, true);
        // (A terminal with no owner is given one as its signals are asked for.)
        fd->owner = cf->owner;
    }
}

static int ckpt_id_put(struct ckpt_restore_state *st, uint32_t id, struct fd *fd) {
    if (id == UINT32_MAX)
        return 0;   // the save could not allocate an id; nothing refers to it
    if (id >= st->id_cap) {
        uint32_t cap = st->id_cap ? st->id_cap * 2 : 32;
        while (id >= cap)
            cap *= 2;
        struct fd **n = realloc(st->by_id, cap * sizeof(*n));
        if (n == NULL)
            return _ENOMEM;
        memset(n + st->id_cap, 0, (cap - st->id_cap) * sizeof(*n));
        st->by_id = n;
        st->id_cap = cap;
    }
    if (id >= st->id_count)
        st->id_count = id + 1;
    st->by_id[id] = fd_retain(fd);
    return 0;
}

// The host's standard stream `n` (0, 1 or 2) for a CKPT_FD_STDIO record: made
// on first mention and then shared, the way a fork shares it, by every
// descriptor in the image that names that stream -- whichever process holds
// it and whatever terminal that process was on. NULL if it could not be made.
static struct fd *ckpt_host_stdio(struct ckpt_restore_state *st, uint64_t n) {
    if (n > 2)
        return NULL;
    if (st->host_stdio[n] == NULL)
        st->host_stdio[n] = open_host_stdio_copy((int) n);
    return st->host_stdio[n];
}

// ---- restored sessions ---------------------------------------------------

struct tty *(*checkpoint_open_session_tty)(void);

// Sessions that came back on a fresh pseudo-terminal, waiting for the UI to
// show them. Not part of ckpt_restore_state: the restore is over long before
// the first terminal view controller asks, and there may be several launches
// worth of view controllers.
//
// As many as the image has. This was a fixed eight, and the ninth pseudo-
// terminal on was never published: its shell ran on with nothing showing it,
// and the window that had shown it -- asking by pid and finding no match --
// took a fresh session and painted the old scrollback over it. Seven Terminal
// windows and tabs came back live and the rest silently did not.
static struct checkpoint_restored_session *ckpt_sessions;
static unsigned ckpt_session_count, ckpt_session_taken, ckpt_session_cap;

// Every process exit, when ISH_CHECKPOINT_DEBUG is on. A restored guest that
// comes back and then quietly falls over is the failure mode this feature has
// most of: the image loads, every task starts, and a second later the ones
// that mattered are zombies with nothing anywhere saying why. The exit code is
// the first fact worth having.
void checkpoint_trace_exit(int pid, const char *comm, int status) {
    CKPT_TRACE("pid %d (%s) exited, status %#x\n", pid, comm, status);
}

// The first syscalls each RESTORED task makes, when ISH_CHECKPOINT_DEBUG is on.
// Bounded, because the point is the handful of calls between "the image was
// loaded" and "the process that mattered is a zombie" -- after that it is a
// running guest and this is just noise.
#define CKPT_SYSCALL_TRACE_LIMIT 20
void checkpoint_trace_syscall(unsigned long nr) {
    // The task test first and the environment second: this is on the syscall
    // path, and for everything that did not come back from an image the whole
    // cost is one load of a bool that is false.
    if (current == NULL || !current->ckpt_restored ||
            current->ckpt_syscalls_traced >= CKPT_SYSCALL_TRACE_LIMIT)
        return;
    if (!ckpt_debug())
        return;
    current->ckpt_syscalls_traced++;
    fprintf(stderr, "checkpoint: pid %d (%s) syscall %lu\n",
            current->pid, current->comm, nr);
}

int checkpoint_take_restored_session_for_pid(int leader_pid,
                                            struct checkpoint_restored_session *out) {
    int got = 0;
    lock(&ckpt_lock, 0);
    // Exact match first: the window that was showing this shell gets this
    // shell back, not whichever session happens to be next in the queue. Two
    // terminals coming back swapped is a small wrong that reads as a big one,
    // because one of them may be the Session Shell (the admin surface) while
    // the other is an ordinary login.
    for (unsigned i = ckpt_session_taken; i < ckpt_session_count; i++) {
        if (leader_pid > 0 && ckpt_sessions[i].leader_pid != leader_pid)
            continue;
        *out = ckpt_sessions[i];
        // Keep the queue contiguous: swap the one just taken to the front of
        // the untaken range, so the plain take() below stays correct.
        ckpt_sessions[i] = ckpt_sessions[ckpt_session_taken];
        ckpt_session_taken++;
        got = 1;
        break;
    }
    unsigned count = ckpt_session_count, taken = ckpt_session_taken;
    unlock(&ckpt_lock);
    CKPT_TRACE("UI asked for restored session pid %d: %s (%u of %u taken)\n",
               leader_pid, got ? "handed it over" : "no match", taken, count);
    if (got)
        return 1;
    // No session with that leader -- it may not have been saved, or this is a
    // window that had no session at all. Fall back to the queue order rather
    // than leaving the window empty.
    return checkpoint_take_restored_session(out);
}

int checkpoint_restored_session_pending(int leader_pid) {
    int pending = 0;
    lock(&ckpt_lock, 0);
    for (unsigned i = ckpt_session_taken; i < ckpt_session_count; i++) {
        if (leader_pid > 0 && ckpt_sessions[i].leader_pid == leader_pid) {
            pending = 1;
            break;
        }
    }
    unlock(&ckpt_lock);
    return pending;
}

int checkpoint_take_restored_session(struct checkpoint_restored_session *out) {
    int got = 0;
    lock(&ckpt_lock, 0);
    if (ckpt_session_taken < ckpt_session_count) {
        *out = ckpt_sessions[ckpt_session_taken++];
        got = 1;
    }
    unsigned count = ckpt_session_count, taken = ckpt_session_taken;
    unlock(&ckpt_lock);
    CKPT_TRACE("UI asked for a restored session: %s (%u of %u taken)\n",
               got ? "handed one over" : "none left", taken, count);
    return got;
}

// Whose terminal this is, which group is in the FOREGROUND of it, its line
// discipline and its size -- as the image's first process on it recorded them.
//
// Opening it made the first restored process to arrive its owner -- the login,
// never the shell it forked -- and a shell outside the foreground group reads
// EIO and exits, which is what every restored session did before this: back as
// a zombie within a millisecond. The line discipline is guarded on a plausible
// record rather than applied blindly: an image from before this travelled
// carries zeroes, and a terminal with no ECHO, no ICANON and no ISIG is one
// nothing can be typed into.
static void ckpt_restore_terminal(struct tty *tty, const struct ckpt_task *rec) {
    lock(&tty->lock, 0);
    if (rec->tty_session != 0)
        tty->session = rec->tty_session;
    if (rec->tty_fg_group != 0)
        tty->fg_group = rec->tty_fg_group;
    if (rec->tty_termios.lflags != 0 || rec->tty_termios.iflags != 0)
        tty->termios = rec->tty_termios;
    if (rec->tty_winsize.col != 0 && rec->tty_winsize.row != 0)
        tty->winsize = rec->tty_winsize;
    unlock(&tty->lock);
}

// The standard streams for one restored task, made on first sight of the
// terminal it was on and shared by everything else on that same terminal.
//
// A pty that cannot be made falls back to the console rather than to nothing:
// a restored process with no terminal at all reads EOF and exits, which is
// worse than one on a terminal nobody is watching. The CLI has no factory at
// all and takes that path deliberately -- its terminal IS the console.
static struct ckpt_stdio_set *ckpt_stdio_set_for(struct ckpt_restore_state *st,
        const struct ckpt_header *h, const struct ckpt_task *rec,
        struct fdtable *files) {
    uint32_t kind = rec->tty_kind;
    const char *path = rec->tty_path[0] == '/' ? rec->tty_path :
                       h->console[0] != '\0' ? h->console : "/dev/tty1";
    if (kind == CKPT_TTY_PTS && checkpoint_open_session_tty == NULL &&
            ckpt_pty_map_get(st, (int) rec->tty_num) < 0)
        kind = CKPT_TTY_CONSOLE, path = h->console[0] != '\0' ? h->console
                                                              : "/dev/tty1";

    for (uint32_t i = 0; i < st->set_count; i++) {
        struct ckpt_stdio_set *set = &st->sets[i];
        if (set->kind != kind)
            continue;
        if (kind == CKPT_TTY_PTS ? set->sid == rec->sid
                                 : strcmp(set->path, path) == 0)
            return set;
    }

    if (st->set_count == st->set_cap) {
        uint32_t cap = st->set_cap ? st->set_cap * 2 : 8;
        void *n = realloc(st->sets, cap * sizeof(*st->sets));
        if (n == NULL)
            return NULL;
        st->sets = n;
        st->set_cap = cap;
    }
    struct ckpt_stdio_set *set = &st->sets[st->set_count];
    memset(set, 0, sizeof(*set));
    set->kind = kind;
    set->sid = rec->sid;
    set->old_kind = rec->tty_kind;
    set->old_num = (int) rec->tty_num;
    snprintf(set->path, sizeof(set->path), "%s", path);

    // A pty the IMAGE owns -- tmux's pane, not the UI's window. Its master was
    // restored with an earlier task, so the pair already exists and the only
    // thing to do is point this process's standard streams at the slave. It
    // must NOT go through checkpoint_open_session_tty: that makes a window and
    // hands it to the UI, which is how a tmux pane came back as a terminal of
    // its own while tmux's master pointed at nothing.
    if (kind == CKPT_TTY_PTS) {
        int mapped = ckpt_pty_map_get(st, (int) rec->tty_num);
        if (mapped >= 0) {
            snprintf(set->path, sizeof(set->path), "/dev/pts/%d", mapped);
            set->tty_num = mapped;
            int err = create_stdio(set->path, TTY_PSEUDO_SLAVE_MAJOR, mapped);
            if (err < 0) {
                ckpt_refuse("could not attach restored pid %u to %s: %d",
                            rec->pid, set->path, err);
                return NULL;
            }
            // The terminal's state, exactly as for a window below: whose it
            // is, which group is in its FOREGROUND, its line discipline and
            // its size. None of it used to be put back here, and a tmux pane
            // came back with the shell's group in front instead of the job's,
            // in cooked mode under a program that had put it in raw mode, so
            // `q` never reached ktop and watch lost its pane to a prompt.
            // set->tty is what makes every other process of the session take
            // this terminal as its controlling one (ckpt_join_terminal); here,
            // too, only the process that opened it used to have one.
            struct tty *tty = fd_tty(current->files->files[0]);
            if (tty != NULL) {
                ckpt_restore_terminal(tty, rec);
                set->tty = tty;
            }
            // No set->terminal and no leader_pid: there is no window here for
            // the UI to adopt, and nothing whose exit ends one.
            CKPT_TRACE("pid %u came back on %s (pty the image owns, fg group %d)\n",
                       rec->pid, set->path, rec->tty_fg_group);
            st->set_count++;
            return set;
        }
    }
    if (kind == CKPT_TTY_PTS) {
        struct tty *tty = checkpoint_open_session_tty();
        if (tty == NULL || IS_ERR(tty)) {
            ckpt_refuse("could not make a terminal for restored session %u",
                        rec->sid);
            return NULL;
        }
        set->tty_num = tty->num;
        set->terminal = tty->data;
        set->tty = tty;
        snprintf(set->path, sizeof(set->path), "/dev/pts/%d", tty->num);
        int err = create_stdio(set->path, TTY_PSEUDO_SLAVE_MAJOR, tty->num);
        // create_stdio opened the node itself, so the reference pty_open_fake
        // handed over is ours to drop -- exactly what starting a session does.
        tty_release(tty);
        if (err < 0) {
            ckpt_refuse("could not attach restored session %u to %s: %d",
                        rec->sid, set->path, err);
            return NULL;
        }
        ckpt_restore_terminal(tty, rec);
        // The session LEADER is what the UI watches: when it exits the window
        // is finished, whatever else is still in the session. The image's
        // tasks arrive parents-first, so the first one on this terminal is it
        // -- and if the leader itself was not saved, the first survivor is the
        // honest answer to "whose exit ends this".
        set->leader_pid = (int) rec->pid;
        CKPT_TRACE("session %u came back on %s (leader pid %u, fg group %d)\n",
                   rec->sid, set->path, rec->pid, rec->tty_fg_group);
    } else if (kind == CKPT_TTY_CONSOLE) {
        create_stdio(set->path,
                     h->console[0] != '\0' && strcmp(set->path, h->console) == 0
                             ? (int) h->console_major : TTY_CONSOLE_MAJOR,
                     h->console[0] != '\0' && strcmp(set->path, h->console) == 0
                             ? (int) h->console_minor : rec->tty_num);
        CKPT_TRACE("pid %u came back on %s\n", rec->pid, set->path);
    } else {
        // No terminal: the host's own standard streams, the same descriptors
        // every CKPT_FD_STDIO record is given. Copies above 2
        // (open_host_stdio_copy says why), and put into no table here: the
        // table is filled record by record in ckpt_restore_task, and before
        // this used create_piped_stdio, which wrote into it -- the source of
        // three descriptors a process that had closed its standard streams
        // never had.
        for (unsigned i = 0; i < 3; i++) {
            set->stdio[i] = ckpt_host_stdio(st, i);
            if (set->stdio[i] != NULL)
                fd_retain(set->stdio[i]);   // the restore's own reference
        }
        CKPT_TRACE("pid %u came back with no terminal\n", rec->pid);
        st->set_count++;
        return set;
    }

    lock(&files->lock, 0);
    for (unsigned i = 0; i < 3; i++) {
        set->stdio[i] = i < files->size ? files->files[i] : NULL;
        if (set->stdio[i] != NULL)
            fd_retain(set->stdio[i]);   // the restore's own reference
    }
    unlock(&files->lock);
    st->set_count++;
    return set;
}

// The pipe with this inode, created on first sight.
static int ckpt_pipe_for(struct ckpt_restore_state *st, uint64_t inode, uint32_t *which) {
    for (uint32_t i = 0; i < st->pipe_count; i++) {
        if (st->pipes[i].inode == inode) {
            *which = i;
            return 0;
        }
    }
    if (st->pipe_count == st->pipe_cap) {
        uint32_t cap = st->pipe_cap ? st->pipe_cap * 2 : 8;
        void *n = realloc(st->pipes, cap * sizeof(*st->pipes));
        if (n == NULL)
            return _ENOMEM;
        st->pipes = n;
        st->pipe_cap = cap;
    }
    struct fifo_file *pipe = fifo_file_new();
    if (pipe == NULL)
        return _ENOMEM;
    *which = st->pipe_count;
    st->pipes[st->pipe_count].inode = inode;
    st->pipes[st->pipe_count].primed = false;
    st->pipes[st->pipe_count].pipe = pipe;
    st->pipe_count++;
    return 0;
}


// Build a descriptor with no file behind it from its description (see
// ckpt_describe_anon). A pidfd is made unbound and bound once every task
// exists: it usually names a child, and a child is restored after its parent.
// A description of a memfd in the image: the first with its identity builds
// the memfd, and every later one -- a descriptor or an executable -- is a
// description of that one's (memfd_ckpt_new's `same`).
static struct fd *ckpt_memfd_restore(struct ckpt_restore_state *st, const char *payload, size_t len) {
    uint64_t ident;
    if (!memfd_ckpt_ident(payload, len, &ident))
        return ERR_PTR(_EINVAL);
    for (uint32_t i = 0; i < st->memfd_count; i++)
        if (st->memfds[i].ident == ident)
            return memfd_ckpt_new(payload, len, st->memfds[i].fd);
    struct fd *memfd = memfd_ckpt_new(payload, len, NULL);
    if (IS_ERR(memfd))
        return memfd;
    if (st->memfd_count == st->memfd_cap) {
        uint32_t cap = st->memfd_cap ? st->memfd_cap * 2 : 8;
        void *n = realloc(st->memfds, cap * sizeof(*st->memfds));
        if (n == NULL) {
            fd_close(memfd);
            return ERR_PTR(_ENOMEM);
        }
        st->memfds = n;
        st->memfd_cap = cap;
    }
    st->memfds[st->memfd_count].ident = ident;
    st->memfds[st->memfd_count].fd = fd_retain(memfd);
    st->memfd_count++;
    return memfd;
}

// The /dev/ntsync instance the image called `ident`, made when its device or
// the first of its objects is met. The caller borrows it.
static struct ntsync_dev *ckpt_ntsync_dev(struct ckpt_restore_state *st, uint64_t ident) {
    for (uint32_t i = 0; i < st->ntsync_count; i++)
        if (st->ntsyncs[i].ident == ident)
            return st->ntsyncs[i].dev;
    if (st->ntsync_count == st->ntsync_cap) {
        uint32_t cap = st->ntsync_cap ? st->ntsync_cap * 2 : 4;
        void *n = realloc(st->ntsyncs, cap * sizeof(*st->ntsyncs));
        if (n == NULL)
            return NULL;
        st->ntsyncs = n;
        st->ntsync_cap = cap;
    }
    struct ntsync_dev *dev = ntsync_ckpt_dev_new();
    if (dev == NULL)
        return NULL;
    st->ntsyncs[st->ntsync_count].ident = ident;
    st->ntsyncs[st->ntsync_count].dev = dev;
    st->ntsync_count++;
    return dev;
}

static struct fd *ckpt_rebuild_anon(struct ckpt_restore_state *st,
        const struct ckpt_fd *cf, const char *payload) {
    size_t len = (size_t) cf->offset;
    switch (cf->kind) {
    case CKPT_FD_EPOLL:
        return epoll_ckpt_new();
    case CKPT_FD_EVENTFD: {
        struct ckpt_eventfd_desc d;
        if (len != sizeof(d))
            return ERR_PTR(_EINVAL);
        memcpy(&d, payload, sizeof(d));
        return eventfd_ckpt_new(d.val, d.semaphore != 0);
    }
    case CKPT_FD_NTSYNC: {
        struct ntsync_ckpt d;
        if (len != sizeof(d))
            return ERR_PTR(_EINVAL);
        memcpy(&d, payload, sizeof(d));
        struct ntsync_dev *dev = ckpt_ntsync_dev(st, d.dev);
        return dev == NULL ? ERR_PTR(_ENOMEM) : ntsync_ckpt_new(dev, &d);
    }
    case CKPT_FD_USERFAULTFD:
        return userfaultfd_ckpt_new(payload, len);
    case CKPT_FD_SIGNALFD: {
        uint64_t mask;
        if (len != sizeof(mask))
            return ERR_PTR(_EINVAL);
        memcpy(&mask, payload, sizeof(mask));
        return signalfd_ckpt_new(mask);
    }
    case CKPT_FD_TIMERFD: {
        struct timerfd_ckpt d;
        if (len != sizeof(d))
            return ERR_PTR(_EINVAL);
        memcpy(&d, payload, sizeof(d));
        return timerfd_ckpt_new(&d);
    }
    case CKPT_FD_LANDLOCK: {
        struct fd *fd = landlock_ruleset_ckpt_new(payload, len);
        return fd == NULL ? ERR_PTR(_EINVAL) : fd;
    }
    case CKPT_FD_BPF_PROG:
        return bpf_prog_ckpt_new(payload, len);
    case CKPT_FD_INOTIFY:
        return inotify_ckpt_new(payload, len);
    case CKPT_FD_FANOTIFY:
        return fanotify_ckpt_new(payload, len);
    case CKPT_FD_MEMFD:
        return ckpt_memfd_restore(st, payload, len);
    case CKPT_FD_PIDFD: {
        int32_t pid;
        if (len != sizeof(pid))
            return ERR_PTR(_EINVAL);
        memcpy(&pid, payload, sizeof(pid));
        struct fd *pidfd = pidfd_ckpt_new_unbound();
        if (IS_ERR(pidfd) || pid <= 0)
            return pidfd;   // pid 0: the process was already gone, and stays so
        if (st->pidfd_count == st->pidfd_cap) {
            uint32_t cap = st->pidfd_cap ? st->pidfd_cap * 2 : 8;
            void *n = realloc(st->pidfds, cap * sizeof(*st->pidfds));
            if (n == NULL) {
                fd_close(pidfd);
                return ERR_PTR(_ENOMEM);
            }
            st->pidfds = n;
            st->pidfd_cap = cap;
        }
        st->pidfds[st->pidfd_count].fd = pidfd;
        st->pidfds[st->pidfd_count].pid = pid;
        st->pidfd_count++;
        return pidfd;
    }
    case CKPT_FD_NSFS: {
        uint64_t which[2];
        void *ns;
        if (len != sizeof(which))
            return ERR_PTR(_EINVAL);
        memcpy(which, payload, sizeof(which));
        const unsigned nstype = (unsigned) which[0];
        if (!ckpt_ns_find(nstype, which[1], &ns))
            return ERR_PTR(_EINVAL);
        return ns == NULL ? proc_ns_fd_initial(nstype) :
            proc_ns_ckpt_fd(nstype, which[1], ckpt_ns_retain(nstype, ns));
    }
    case CKPT_FD_MQUEUE: {
        struct mq_fd_ckpt d;
        if (len != sizeof(d))
            return ERR_PTR(_EINVAL);
        memcpy(&d, payload, sizeof(d));
        return mq_fd_ckpt_rebuild(&d);
    }
    default:
        return ERR_PTR(_EINVAL);
    }
}

static bool ckpt_kind_is_anon(uint32_t kind) {
    return (kind >= CKPT_FD_EPOLL && kind <= CKPT_FD_MEMFD) || kind == CKPT_FD_NSFS ||
            kind == CKPT_FD_NTSYNC || kind == CKPT_FD_LANDLOCK || kind == CKPT_FD_BPF_PROG ||
            kind == CKPT_FD_FANOTIFY || kind == CKPT_FD_MQUEUE ||
            kind == CKPT_FD_USERFAULTFD;
}

// The epoll registrations, once every descriptor in the image exists. One
// that cannot be put back is said, and stepped over: the set still works for
// everything else it was watching.
static int ckpt_restore_epoll_regs(FILE *f, const struct ckpt_header *h,
                                   struct ckpt_restore_state *st) {
    unsigned added = 0, failed = 0;
    for (uint32_t i = 0; i < h->n_epoll_regs; i++) {
        struct ckpt_epoll_reg r;
        int err = rd(f, &r, sizeof(r));
        if (err < 0)
            return err;
        struct fd *ep = r.epoll_id < st->id_count ? st->by_id[r.epoll_id] : NULL;
        struct fd *target = r.target_id < st->id_count ? st->by_id[r.target_id] : NULL;
        if (ep == NULL || target == NULL || !epoll_fd_is(ep)) {
            failed++;
            continue;
        }
        err = epoll_ckpt_add(ep, target, r.guest_fd, (int) r.types, r.data);
        if (err < 0) {
            printk("WARNING: checkpoint: epoll registration of fd %d could not "
                   "be put back (%d)\n", r.guest_fd, -err);
            failed++;
        } else {
            added++;
        }
    }
    CKPT_TRACE("epoll: %u registrations put back, %u not\n", added, failed);
    return 0;
}

// Every pidfd bound to the process it names, now that the process exists.
// One whose process did not come back stays unbound, which is the answer
// Linux gives for a process that is gone -- readable, ESRCH to signal -- and
// the same thing its holder would have seen had the process died on its own.
// A zombie counts as there: a pidfd on one is how its parent may reap it.
static void ckpt_restore_pidfds(struct ckpt_restore_state *st) {
    for (uint32_t i = 0; i < st->pidfd_count; i++) {
        struct task *task = pid_get_task_zombie_global_ref((dword_t) st->pidfds[i].pid);
        if (task == NULL) {
            printk("checkpoint: a pidfd named pid %d, which did not come back; "
                   "it reads as a process that has gone\n", st->pidfds[i].pid);
            continue;
        }
        pidfd_ckpt_bind(st->pidfds[i].fd, task);
        task_ref_cnt_mod(task, -1);
    }
}


// What stands in for a FIFO whose name is gone, with what was in it.
static struct fd *ckpt_nameless_fifo(struct ckpt_restore_state *st,
        const struct ckpt_fd *cf, const char *path, const char *payload) {
    // One for all who had it open: a pipe, by a number no pipe has.
    uint64_t name = 5381;
    for (const char *c = path; *c != '\0'; c++)
        name = name * 33 + (unsigned char) *c;
    uint32_t which;
    int err = ckpt_pipe_for(st, name | 1ull << 63, &which);
    if (err < 0)
        return ERR_PTR(err);
    struct fifo_file *fifo = st->pipes[which].pipe;
    struct fd *fd = pipe_end_create(fifo, name & 0xffffffff, (int) cf->flags & O_ACCMODE_);
    if (fd == NULL)
        return ERR_PTR(_ENOMEM);
    if (!cf->fifo_awaits_writer)
        fifo_file_had_writer(fifo, fd);
    err = fd_setflags(fd, (int) cf->flags);
    if (err >= 0 && cf->offset != 0 && !st->pipes[which].primed) {
        st->pipes[which].primed = true;
        err = fifo_file_load(fifo, payload, (size_t) cf->offset);
    }
    fd->flags |= (int) cf->flags & O_DIRECT_;
    if (err < 0) {
        fd_close(fd);
        return ERR_PTR(err);
    }
    return fd;
}

// A named FIFO, reopened by path. Never blocking to do it: a FIFO open waits
// for the other end, which may be restored later or not at all, so it is
// opened O_NONBLOCK and given its own flags back afterwards. A write-only end
// cannot be opened that way without a reader (ENXIO), so it is attached
// read-write for now and re-attached as it was once every task exists -- the
// reader and writer counts, which decide EOF and EPIPE, end up exactly right.
static struct fd *ckpt_reopen_fifo(struct ckpt_restore_state *st,
        const struct ckpt_fd *cf, const char *path, const char *payload) {
    int access = (int) cf->flags & (O_WRONLY_ | O_RDWR_);
    int flags = (ckpt_reopen_flags(cf->flags) & ~O_DIRECT_) | O_NONBLOCK_;
    bool deferred = false;
    struct fd *fd = generic_open_realroot(path, flags, 0);
    if (IS_ERR(fd) && PTR_ERR(fd) == _ENXIO && access == O_WRONLY_) {
        fd = generic_open_realroot(path, (flags & ~O_WRONLY_) | O_RDWR_, 0);
        deferred = true;
    }
    if (IS_ERR(fd))
        return fd;
    struct fifo_file *fifo = named_fifo_of(fd);
    if (fifo != NULL && !cf->fifo_awaits_writer)
        fifo_file_had_writer(fifo, fd);
    if (fifo != NULL && cf->offset != 0) {
        bool primed = false;
        for (uint32_t i = 0; i < st->fifos_primed_count; i++)
            primed |= st->fifos_primed[i] == fifo;
        if (!primed) {
            if (st->fifos_primed_count == st->fifos_primed_cap) {
                uint32_t cap = st->fifos_primed_cap ? st->fifos_primed_cap * 2 : 8;
                void *n = realloc(st->fifos_primed, cap * sizeof(*st->fifos_primed));
                if (n == NULL) {
                    fd_close(fd);
                    return ERR_PTR(_ENOMEM);
                }
                st->fifos_primed = n;
                st->fifos_primed_cap = cap;
            }
            st->fifos_primed[st->fifos_primed_count++] = fifo;
            int err = fifo_file_load(fifo, payload, (size_t) cf->offset);
            if (err < 0)
                printk("WARNING: checkpoint: %s had %llu bytes in it that could "
                       "not be put back (%d)\n", path,
                       (unsigned long long) cf->offset, -err);
        }
    }
    if (deferred) {
        if (st->fifo_writer_count == st->fifo_writer_cap) {
            uint32_t cap = st->fifo_writer_cap ? st->fifo_writer_cap * 2 : 8;
            void *n = realloc(st->fifo_writers, cap * sizeof(*st->fifo_writers));
            if (n == NULL) {
                fd_close(fd);
                return ERR_PTR(_ENOMEM);
            }
            st->fifo_writers = n;
            st->fifo_writer_cap = cap;
        }
        st->fifo_writers[st->fifo_writer_count].fd = fd;
        st->fifo_writers[st->fifo_writer_count].flags = cf->flags;
        st->fifo_writer_count++;
    } else {
        fd->flags = (int) cf->flags;
    }
    return fd;
}

// The write-only FIFO ends, re-attached as write-only now that their readers
// exist. One whose FIFO has no reader in the image at all stays read-write --
// a writer whose reader had already gone -- and is said: the one thing it
// will not do is fail its next write with EPIPE, as it would have.
static void ckpt_restore_fifos(struct ckpt_restore_state *st) {
    for (uint32_t i = 0; i < st->fifo_writer_count; i++) {
        struct fd *fd = st->fifo_writers[i].fd;
        struct fifo_file *fifo = named_fifo_of(fd);
        if (fifo == NULL)
            continue;
        int rdwr = fd->flags;
        fifo_file_close(fifo, fd);
        fd->flags = ((int) st->fifo_writers[i].flags & ~O_ACCMODE_) | O_WRONLY_ | O_NONBLOCK_;
        if (fifo_file_open(fifo, fd) < 0) {
            fd->flags = rdwr;
            fifo_file_open(fifo, fd);
            printk("WARNING: checkpoint: a FIFO writer came back with no reader; "
                   "it is attached read-write\n");
            continue;
        }
        fd->flags = (int) st->fifo_writers[i].flags;
    }
}
