// Part of kernel/checkpoint.c, which #includes it here: writing an image -- the writer, the scope checks, descriptor classification, memory maps.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

// ------------------------------------------------------------------ writing

struct ckpt_writer {
    FILE *f;
    int err;
    // A pipe for asking the kernel whether the host can read a page at all
    // (ckpt_host_page_readable): made at the first page that needs asking,
    // closed with the image. A flag rather than -1 descriptors, so a writer
    // initialised with zeroes is one with no pipe, not one on fds 0 and 1.
    bool probe_open;
    int probe[2];
    // kernel/checkpoint/backing.inc: what is behind shared mappings, the host
    // files something in the image can write, and the last struct data asked
    // about. `gathering` while the backings may still be added to.
    struct ckpt_backing *backings;
    uint32_t n_backings, backing_cap;
    struct { uint64_t dev, ino; } *live;
    uint32_t n_live, live_cap;
    bool gathering;
    const struct data *last_data;
    bool last_shared;
    int last_backing;
};

// How one page travels: its map's kind, and for CKPT_MAP_BACKED where it is.
struct ckpt_page_src {
    uint32_t kind;
    uint32_t backing;
    uint64_t offset;
};
static struct ckpt_page_src ckpt_page_src_of(struct ckpt_writer *w, const struct pt_entry *e);

static void wr(struct ckpt_writer *w, const void *p, size_t n) {
    if (w->err != 0 || n == 0)
        return;
    if (fwrite(p, 1, n, w->f) != n)
        w->err = errno_map();
}

// Can the host read the page at `p`, which belongs to a mapping that is not
// anonymous memory?
//
// Not always, and finding out by reading it kills the app. A host mapping of
// a file is only as long as the file: a host page wholly past its end cannot
// be paged in, and a load from it raises SIGBUS. When the GUEST touches one,
// the JIT turns that into a guest SIGBUS (handle_bus_interrupt), which is
// what Linux delivers too. This walk is C code on a host thread, though, and
// it took EXC_BAD_ACCESS / KERN_MEMORY_ERROR in _platform_memmove.
//
// Guests map such pages as a matter of course. musl's dynamic linker maps a
// library's whole span from its file, then maps the later segments over it,
// so the gap between text and data -- up to 64 KiB on arm64, where segments
// are 64 KiB aligned -- stays a mapping of file offsets the file does not
// have. Nothing reads the gap, so nothing faults, until a save reads every
// page. Python 3.14's math module on the arm64 Alpine root is 69,672 bytes
// mapped 132 KiB long, and saving any Python that had imported it was a
// crash, every time. A file truncated under a live mapping leaves the same
// kind of page.
//
// So the kernel is asked instead: write() one byte of the page into a pipe.
// The kernel's copy fails with EFAULT where a load would fault, on Darwin and
// Linux alike, and no signal is sent. A host page with any byte of the file
// in it reads (the rest of it as zeroes); only one wholly past the end does
// not. One question per host page, a few microseconds each (3-12 us on a
// loaded M-series Mac). vm_read_overwrite answers the same question for no
// less (4-22 us per 4 KiB page, same machine, same load), but only on Darwin;
// the pipe is one mechanism for both hosts.
//
// 1 readable, 0 not, or an error, which has to fail the save rather than
// guess: a page of library text written out as zeroes is a restored process
// that crashes.
static int ckpt_host_page_readable(struct ckpt_writer *w, const void *p) {
    if (!w->probe_open) {
        if (pipe(w->probe) != 0)
            return errno_map();
        // Non-blocking, so that a probe can fail but never wait: the whole
        // machine is stopped while this runs.
        for (int i = 0; i < 2; i++) {
            fcntl(w->probe[i], F_SETFD, FD_CLOEXEC);
            fcntl(w->probe[i], F_SETFL, O_NONBLOCK);
        }
        w->probe_open = true;
    }
    ssize_t n;
    do
        n = write(w->probe[1], p, 1);
    while (n < 0 && errno == EINTR);
    if (n < 0)
        return errno == EFAULT ? 0 : errno_map();
    char byte;
    do
        n = read(w->probe[0], &byte, 1);
    while (n < 0 && errno == EINTR);
    return n == 1 ? 1 : _EIO;
}

static bool ckpt_all_zero(const char *p, size_t n) {
    return n == 0 || (p[0] == 0 && memcmp(p, p + 1, n - 1) == 0);
}

static void ckpt_writer_close_probe(struct ckpt_writer *w) {
    if (!w->probe_open)
        return;
    close(w->probe[0]);
    close(w->probe[1]);
    w->probe_open = false;
}

static int rd(FILE *f, void *p, size_t n) {
    if (n == 0)
        return 0;
    if (fread(p, 1, n, f) != n)
        return feof(f) ? _EINVAL : errno_map();
    return 0;
}

// Can this guest be checkpointed at all? Answered before anything is written,
// so a refusal costs nothing and names its reason.
static int ckpt_check_scope(void) {
    struct task_snapshot snap = {0};
    if (task_snapshot_collect(&snap, false) < 0) {
        ckpt_refuse("could not enumerate tasks");
        return _EAGAIN;
    }
    int err = 0;
    if (snap.count == 0) {
        task_snapshot_release(&snap);
        ckpt_refuse("there is no guest running");
        return _ESRCH;
    }
    // A native program used to refuse the whole checkpoint here, because its
    // C stack on a host thread cannot be serialised and only zsh knows how to
    // describe itself. That was the wrong trade, and it is worth being plain
    // about why: the alternative to a degraded restore is NOT a perfect one,
    // it is no restore at all. iOS kills the app either way. Refusing bought
    // "nothing came back looking wrong" at the price of nothing coming back.
    //
    // Nothing technical required it. The freezer already parks a native
    // program whether or not it has a ckpt_dump (checkpoint_native_park), the
    // image already carries its name, argv, environment and descriptors, and
    // ckpt_dispatch_native already starts a program with no state -- it only
    // attaches the state pipe when there IS one. So the pieces for saving
    // these were all present; the refusal was policy sitting on top of them.
    //
    // What is genuinely lost is the program's own place: a re-launched
    // program starts from its command line again, not from where it was. For
    // a shell at a prompt that is exactly right. For one part way through a
    // script it means the script runs again from the top, which is why this
    // is REPORTED (ckpt_status.natives_note) rather than done quietly.
    task_snapshot_release(&snap);
    return err;
}

// Native programs in the save being written that had no state to give, so the
// restore will start them again from their command line. Accumulated as the
// task records are written and published into ckpt_status when the image
// lands. Guarded by ckpt_lock like the rest of the status.
static unsigned long ckpt_natives_restarted;
static char ckpt_natives_note[192];

// What the restore under way could not put back as it was, read through
// checkpoint_get_restore_note once it succeeds. The guest runs on regardless, and
// on a device this is the only place such a degradation can be read -- the
// printks that used to be the whole report go to fd 555.
static char ckpt_restore_note[256];

static void ckpt_note_restore(uint32_t pid, uint32_t fd, const char *why) {
    size_t len = strlen(ckpt_restore_note);
    if (len + 1 >= sizeof(ckpt_restore_note))
        return;
    snprintf(ckpt_restore_note + len, sizeof(ckpt_restore_note) - len,
             "%spid %u fd %u: %s", len != 0 ? "; " : "", pid, fd, why);
}

void checkpoint_get_restore_note(char *out, size_t size) {
    if (out == NULL || size == 0)
        return;
    lock(&ckpt_lock, 0);
    snprintf(out, size, "%s", ckpt_status.restored ? ckpt_restore_note : "");
    unlock(&ckpt_lock);
}

static void ckpt_note_restarted_native(const char *name) {
    ckpt_natives_restarted++;
    // Names, deduplicated: four shells all called bash should read "bash",
    // not "bash, bash, bash, bash".
    size_t len = strlen(ckpt_natives_note);
    if (len != 0) {
        if (strstr(ckpt_natives_note, name) != NULL)
            return;
        if (len + 2 < sizeof(ckpt_natives_note))
            len += (size_t) snprintf(ckpt_natives_note + len,
                                     sizeof(ckpt_natives_note) - len, ", ");
    }
    snprintf(ckpt_natives_note + len, sizeof(ckpt_natives_note) - len, "%s", name);
}

// What is still in a pipe, taken out and PUT BACK.
//
// A checkpoint is a copy: the guest carries on afterwards and must not notice,
// so bytes read out here are written straight back in. Safe only because the
// machine is frozen -- nobody else is at either end -- and bounded by the pipe
// buffer, so the write can never block on a pipe we have just emptied.
//
// FIONREAD first rather than reading until EAGAIN: it says exactly how much is
// there, so there is no need to make the descriptor non-blocking and no window
// in which it is.
static int ckpt_pipe_drain(struct fd *fd, char **out, uint64_t *len) {
    *out = NULL;
    *len = 0;
    int avail = 0;
    if (ioctl(fd->real_fd, FIONREAD, &avail) < 0 || avail <= 0)
        return 0;
    char *buf = malloc((size_t) avail);
    if (buf == NULL)
        return _ENOMEM;
    ssize_t got = read(fd->real_fd, buf, (size_t) avail);
    if (got <= 0) {
        free(buf);
        return 0;
    }
    ssize_t put = write(fd->real_fd, buf, (size_t) got);
    if (put != got) {
        // Cannot happen on a pipe we have just emptied, and if it somehow does
        // the guest has lost data -- say so rather than carry on quietly.
        printk("checkpoint: pipe %llu lost %zd bytes putting them back\n",
               (unsigned long long) fd->stat.inode, got - (put < 0 ? 0 : put));
    }
    *out = buf;
    *len = (uint64_t) got;
    return 0;
}

// One descriptor, gathered under files->lock and described afterwards.
struct ckpt_saved_fd {
    struct fd *fd;
    unsigned num;
    unsigned cloexec;
    int kind;
    uint64_t offset;
    uint32_t id;
    bool first;              // this record describes the object, not a ref to it
    uint32_t backing;        // CKPT_FD_DELETED: which one it is a descriptor of
    char *pipe_bytes;        // CKPT_FD_PIPE read end: what was still in it
    uint64_t pipe_len;
    struct sock_ckpt_desc sock;   // CKPT_FD_SOCKET: how to build it again
    char path[MAX_PATH + 1];
};

// Every distinct struct fd in the image, in the order first seen. The index is
// the id a record carries; a second sighting of the same pointer -- in this
// process or another -- becomes a CKPT_FD_REF to it.
struct ckpt_fd_ids {
    struct fd **fds;
    uint32_t count, cap;
};

// Returns the id, and sets *first to whether this is the first sighting.
static uint32_t ckpt_fd_id(struct ckpt_fd_ids *ids, struct fd *fd, bool *first) {
    for (uint32_t i = 0; i < ids->count; i++) {
        if (ids->fds[i] == fd) {
            *first = false;
            return i;
        }
    }
    if (ids->count == ids->cap) {
        uint32_t cap = ids->cap ? ids->cap * 2 : 32;
        struct fd **f = realloc(ids->fds, cap * sizeof(*f));
        if (f == NULL) {
            *first = true;
            return UINT32_MAX;   // caller treats it as "describe it again"
        }
        ids->fds = f;
        ids->cap = cap;
    }
    ids->fds[ids->count] = fd;
    *first = true;
    return ids->count++;
}

// Where a descriptor is positioned, asked rather than read off struct fd.
//
// fd->offset is not the answer for a realfs or fakefs file: the position lives
// in the HOST descriptor, and fd->offset is only maintained by the filesystems
// that have nowhere else to keep it. Reading it gave every restored file an
// offset of 0, so a shell that had read one line of /etc/services came back
// about to read that same line again -- which is exactly the thing this
// feature exists to get right.
static uint64_t ckpt_fd_offset(struct fd *fd) {
    if (fd->ops != NULL && fd->ops->lseek != NULL) {
        off_t_ pos = fd->ops->lseek(fd, 0, LSEEK_CUR);
        if (pos >= 0)
            return (uint64_t) pos;
    }
    return fd->offset;
}

// A terminal record's identity: its driver major and its number, as one value
// in the record's offset field. 0 is "not known" -- a descriptor with no tty
// behind it.
static uint64_t ckpt_tty_identity(int type, int num) {
    return ((uint64_t) (uint32_t) type << 32) | (uint32_t) num;
}

// One descriptor, classified. Returns the kind, or 0 with a refusal recorded.
//
// Every descriptor's path here, and the executable's, is
// generic_getpath_backing's, not generic_getpath's: the restore reopens it from
// the machine's own root, where a bind made for one root's tasks alone (struct
// mount's scope) shows something else, and a bind may not have come back. So a
// descriptor opened through /tmp/bp-dst is recorded as the /tmp/bp-src that
// holds it, which the restore can reach.
// The GPU's render node, or the Wayland view's input queue: descriptors whose
// other side lives in the app (Vulkan contexts, blobs, the presenter) and so
// cannot go into an image. `path` gets the node's path when there is one.
static bool ckpt_fd_is_gpu(struct fd *fd, char *path, size_t path_size) {
    (void) path_size;
    path[0] = '\0';
    if (fd->ops != NULL && fd->ops->name != NULL && strcmp(fd->ops->name, "aok-input") == 0)
        return true;
    if (S_ISCHR(fd->type) && generic_getpath_backing(fd, path) >= 0 &&
            strncmp(path, "/dev/dri/", 9) == 0)
        return true;
    path[0] = '\0';
    return false;
}

static bool ckpt_task_holds_gpu(struct task *task) {
    struct fdtable *files = task->files;
    if (files == NULL)
        return false;
    char path[MAX_PATH];
    bool holds = false;
    lock(&files->lock, 0);
    for (unsigned i = 0; i < files->size && !holds; i++) {
        struct fd *fd = files->files[i];
        if (fd != NULL && ckpt_fd_is_gpu(fd, path, sizeof(path)))
            holds = true;
    }
    unlock(&files->lock);
    return holds;
}

// Appends a process name to a ", "-separated list, once.
static void ckpt_note_name(char *note, size_t size, const char *name) {
    size_t len = strlen(name);
    for (const char *at = note; (at = strstr(at, name)) != NULL; at += len) {
        bool starts = at == note || (at >= note + 2 && at[-2] == ',' && at[-1] == ' ');
        if (starts && (at[len] == '\0' || at[len] == ','))
            return;
    }
    size_t used = strlen(note);
    snprintf(note + used, size - used, "%s%s", used != 0 ? ", " : "", name);
}

unsigned checkpoint_gpu_holders(char *names, size_t size) {
    if (names != NULL && size != 0)
        names[0] = '\0';
    struct task_snapshot snap = {0};
    if (task_snapshot_collect(&snap, true) < 0)
        return 0;
    unsigned count = 0;
    for (unsigned i = 0; i < snap.count; i++) {
        struct task *t = snap.tasks[i];
        if (t->zombie || !ckpt_task_holds_gpu(t))
            continue;
        count++;
        if (names != NULL && size != 0)
            ckpt_note_name(names, size, t->comm);
    }
    task_snapshot_release(&snap);
    return count;
}

// In a mount, user, pid or network namespace of its own: a sandbox (bwrap,
// codex), or a systemd service with PrivateTmp= and the like. None of the
// four is in an image, and the writer refuses such a task (ckpt_write_task);
// a leave-out save leaves it out instead, like a GPU program.
static bool ckpt_task_sandboxed(const struct task *t) {
    return t->mnt_ns != NULL || t->user_ns != NULL || t->pid_ns != NULL ||
            t->pid_ns_for_children != NULL || t->net_ns != NULL;
}

unsigned checkpoint_sandboxed(char *names, size_t size) {
    if (names != NULL && size != 0)
        names[0] = '\0';
    struct task_snapshot snap = {0};
    if (task_snapshot_collect(&snap, true) < 0)
        return 0;
    unsigned count = 0;
    for (unsigned i = 0; i < snap.count; i++) {
        struct task *t = snap.tasks[i];
        if (t->zombie || !ckpt_task_sandboxed(t))
            continue;
        count++;
        if (names != NULL && size != 0)
            ckpt_note_name(names, size, t->comm);
    }
    task_snapshot_release(&snap);
    return count;
}

static int ckpt_classify_fd(int num, struct fd *fd, char *path, size_t path_size) {
    // Descriptors with no file behind them, identified by what they ARE rather
    // than by what they look like. Before this they reached the standard-
    // stream rule below: struct fd is zero-initialised, so every one of them
    // had real_fd 0. A restored dbus-daemon got /dev/null where its epoll set
    // had been, epoll_pwait failed at once for ever, and the daemon spun at a
    // full core without serving the bus -- and every login waits on the bus.
    if (epoll_fd_is(fd))
        return CKPT_FD_EPOLL;
    if (eventfd_fd_is(fd))
        return CKPT_FD_EVENTFD;
    if (signalfd_fd_is(fd))
        return CKPT_FD_SIGNALFD;
    if (timerfd_fd_is(fd))
        return CKPT_FD_TIMERFD;
    if (inotify_fd_is(fd))
        return CKPT_FD_INOTIFY;
    if (fanotify_fd_is(fd))
        return CKPT_FD_FANOTIFY;
    if (pidfd_fd_is(fd))
        return CKPT_FD_PIDFD;
    if (memfd_fd_is(fd))
        return CKPT_FD_MEMFD;
    if (memfd_secret_fd_is(fd)) {
        ckpt_refuse("fd %d is secret memory (memfd_secret), which is never written out", num);
        return 0;
    }
    if (landlock_ruleset_fd_is(fd))
        return CKPT_FD_LANDLOCK;
    if (ntsync_obj_fd_is(fd))
        return CKPT_FD_NTSYNC;
    // A namespace fd. atop's logging daemon keeps one open (fd 5, from
    // /proc/1/ns/...), and with no rule every suspend on a root running it
    // was refused: "fd 5 is a special file on unknown with no restore rule".
    unsigned nstype;
    void *nsref;
    if (proc_ns_fd_info(fd, &nstype, &nsref)) {
        if (!proc_ns_fd_is_initial(fd)) {
            ckpt_refuse("fd %d holds a private UTS or IPC namespace, which a "
                        "restore cannot recreate", num);
            return 0;
        }
        return CKPT_FD_NSFS;
    }

    const char *family = fd->ops != NULL && fd->ops->name != NULL
            ? fd->ops->name : "unknown";

    path[0] = '\0';
    // A terminal comes back by being RE-OPENED rather than restored --
    // sockrestart's model, and the only honest one for a terminal belonging to
    // a process that no longer exists. Its PATH travels so it is re-opened as
    // the same one: the CLI's console is /dev/tty1 and the app's is
    // /dev/console, and a session that came back on the wrong one would be
    // talking to a terminal nobody is looking at.
    if ((fd->ops != NULL && fd->ops->name != NULL &&
                strcmp(fd->ops->name, "devpts") == 0) || fd_tty(fd) != NULL) {
        if (generic_getpath_backing(fd, path) < 0 || path[0] != '/')
            path[0] = '\0';
        // A pty whose MASTER a guest process holds is the image's own, not the
        // terminal this run is looking at. tty->type is the driver's major.
        struct tty *terminal = fd_tty(fd);
        if (terminal != NULL) {
            if (terminal->type == TTY_PSEUDO_MASTER_MAJOR)
                return CKPT_FD_PTY_MASTER;
            if (terminal->type == TTY_PSEUDO_SLAVE_MAJOR &&
                    pty_master_is_open(terminal->num))
                return CKPT_FD_PTY_SLAVE;
        }
        return CKPT_FD_TTY;
    }
    // The standard streams as the entry point handed them over. On the CLI
    // with output piped these are host descriptors wrapped in a struct fd
    // (kernel/init.c's create_piped_stdio) -- a pipe or a socket whose other
    // end is a process on the Mac. There is nothing to serialise and nothing
    // that would mean anything on the way back, so they are re-attached like
    // the tty: to whatever the next run is handed.
    //
    // Identified by what the descriptor IS, not by the guest number it sits
    // at, and that is not pedantry: a shell moves its saved stdin to fd 10 for
    // the duration of a redirection (dash's to_upper_fd), so the very first
    // checkpoint taken from inside `while read; done < file` refused on "fd 10
    // is a special file". It is the same stream, wherever the guest is holding
    // it.
    //
    // Nor by the HOST number it wraps, which was the test until a restored
    // session had to be saved again: the restore wraps a copy of the new run's
    // stream, above 2 (open_host_stdio_copy), so the resumed shell's stdin was
    // "a special file on realfs with no restore rule" and every save after a
    // resume refused. A number in 0..2 was never proof either: once the guest
    // has closed its last reference to one of the host's streams, the next
    // host open gets that number, and a guest pipe could pass. fd->host_stdio
    // is set where the descriptor is made, and says which stream it is.
    if (fd->ops == &realfs_fdops && fd->host_stdio != 0)
        return CKPT_FD_STDIO;
    // The GPU, and the Wayland view's input queue. What stands behind them
    // lives in the app -- Vulkan contexts, blobs and fences, the presenter --
    // and cannot be written into an image. Reopened, the render node would be
    // a blank device under a compositor that believes it has a GPU, so the
    // suspend is refused, in words that say what to do.
    // A save asked to leave such processes out (CKPT_SAVE_LEAVE_OUT) has
    // already dropped them, so reaching this means no one was asked.
    if (ckpt_fd_is_gpu(fd, path, path_size)) {
        ckpt_refuse("a Wayland desktop or GPU program is running (fd %d is %s); "
                    "close it, then suspend", num,
                    path[0] == '/' ? path : "the Wayland view's input");
        return 0;
    }
    // An ordinary character device -- /dev/null, /dev/zero, /dev/urandom.
    // These have a stable path and no state, so they come back by being
    // opened again, and they are NOT the terminal case above: treating
    // /dev/null as a console gave a backgrounded `sleep &` a tty for stdin,
    // which is the opposite of what putting it on /dev/null was for.
    if (S_ISCHR(fd->type) && generic_getpath_backing(fd, path) >= 0 && path[0] == '/')
        return ntsync_dev_fd_is(fd) ? CKPT_FD_NTSYNC_DEV : CKPT_FD_CHR;
    // A pipe. AOK's pipes are HOST pipes with a struct fd over each end
    // (fs/pipe.c), so what has to travel is the pairing, the direction and
    // whatever bytes are still in flight -- not the object, which cannot
    // outlive the process that owns it.
    // A NAMED pipe -- a FIFO node on a filesystem, whose buffer lives with the
    // node -- as opposed to a pipe(2) pair, which is a host pipe. This one had
    // no rule and, with real_fd 0, reached the standard-stream rule instead:
    // sysvinit's /run/initctl came back as /dev/null, so every telinit and
    // shutdown request after a restore went nowhere.
    if (S_ISFIFO(fd->type) && fd->ops != &realfs_fdops &&
            generic_getpath_backing(fd, path) >= 0 && path[0] == '/')
        return CKPT_FD_FIFO;
    if (S_ISFIFO(fd->type) && fd->ops == &realfs_fdops && fd->real_fd >= 0 &&
            fd->stat.inode != 0)
        return CKPT_FD_PIPE;
    // A socket. The host object belongs to this process and cannot outlive it
    // -- on iOS it does not even outlive a suspension -- so what travels is a
    // description complete enough to BUILD one again. That is sockrestart's
    // model, and the only one available. fs/sock_ckpt.h carries the rules,
    // including what becomes of a connection that cannot be resumed.
    if (S_ISSOCK(fd->type) && fd->ops != NULL && fd->ops->name != NULL &&
            strcmp(fd->ops->name, "socket") == 0)
        return CKPT_FD_SOCKET;
    if (!S_ISREG(fd->type) && !S_ISDIR(fd->type)) {
        ckpt_refuse("fd %d is a %s on %s with no restore rule",
                    num, S_ISFIFO(fd->type) ? "named pipe" :
                         S_ISSOCK(fd->type) ? "socket" : "special file",
                    family);
        return 0;
    }
    int err = generic_getpath_backing(fd, path);
    if (err < 0 || path[0] != '/') {
        ckpt_refuse("fd %d on %s has no path to re-open", num, family);
        return 0;
    }
    // In a mount umount -l has detached: its path is a staging point
    // (kernel/fs.h), which a fresh boot does not have.
    if (mount_staging_point_len(path, strlen(path)) != 0) {
        ckpt_refuse("fd %d on %s is in a detached mount", num, family);
        return 0;
    }
    (void) path_size;
    return S_ISDIR(fd->type) ? CKPT_FD_DIR : CKPT_FD_FILE;
}

// Walk the address space and hand each contiguous run of like-flagged mapped
// pages to `emit`. Contiguity is by FLAGS as well as by address: restoring a
// run means one pt_map_nothing, and pt_map_nothing takes one flag word.
// So is contiguity in what the pages are pages of: a run is one struct ckpt_map.
static int ckpt_for_each_map(struct ckpt_writer *w, struct mem *mem,
        int (*emit)(void *ctx, page_t start, pages_t pages, unsigned flags,
                    const struct ckpt_page_src *src),
        void *ctx) {
    // mem_next_page, not page++, and that distinction is the difference
    // between finishing and not. An arm64 guest's page_limit is the top of a
    // 64-bit address space -- billions of pages, almost all of them holes --
    // and a linear scan of it does not return. mem_next_page is the SPARSE
    // walk /proc/<pid>/maps uses for the same reason: from the last page of a
    // page-table leaf it jumps to the next leaf that exists.
    page_t page = 0;
    while (page < mem->page_limit) {
        while (page < mem->page_limit && mem_pt(mem, page) == NULL)
            mem_next_page(mem, &page);
        if (page >= mem->page_limit)
            break;
        page_t start = page;
        unsigned flags = mem_pt(mem, page)->flags;
        struct ckpt_page_src src = ckpt_page_src_of(w, mem_pt(mem, page));
        while (page < mem->page_limit) {
            struct pt_entry *e = mem_pt(mem, page);
            if (e == NULL || e->flags != flags)
                break;
            struct ckpt_page_src here = ckpt_page_src_of(w, e);
            if (here.kind != src.kind || here.backing != src.backing ||
                    (src.kind == CKPT_MAP_BACKED &&
                     here.offset != src.offset + ((uint64_t) (page - start) << PAGE_BITS)))
                break;
            page++;
            // A run has to stop at the end of a leaf as well: past it the
            // next page may be billions away, and the pages between are not
            // part of this mapping.
            if (page < mem->page_limit && mem_pt(mem, page) == NULL)
                break;
        }
        int err = emit(ctx, start, page - start, flags, &src);
        if (err < 0)
            return err;
    }
    return 0;
}

// And each reservation, which has no entries for the walk above to find.
// Caller holds the mem lock.
static int ckpt_for_each_reservation(struct mem *mem,
        int (*emit)(void *ctx, page_t start, pages_t pages, unsigned flags),
        void *ctx) {
    for (unsigned i = 0; i < mem->lazy_count; i++) {
        struct mem_lazy_map l = mem->lazy[i];
        if (l.start >= l.end)
            continue;
        // Without the lock marks: the image does not carry an entry's lock
        // either, so a restored process holds no locks at all rather than
        // locks on only the pages that were still reserved.
        int err = emit(ctx, l.start, l.end - l.start, l.flags & ~MEM_LAZY_LOCK_MARKS);
        if (err < 0)
            return err;
    }
    return 0;
}

struct ckpt_count_ctx { uint32_t maps; uint64_t pages; };
static int ckpt_count_map(void *vctx, page_t UNUSED(start), pages_t pages,
        unsigned UNUSED(flags), const struct ckpt_page_src *src) {
    struct ckpt_count_ctx *c = vctx;
    c->maps++;
    if (src->kind == CKPT_MAP_PAGES)
        c->pages += pages;
    return 0;
}

static int ckpt_count_reservation(void *vctx, page_t UNUSED(start), pages_t UNUSED(pages),
        unsigned UNUSED(flags)) {
    struct ckpt_count_ctx *c = vctx;
    c->maps++;      // a record, but no pages in the image
    return 0;
}

struct ckpt_emit_ctx {
    struct ckpt_writer *w;
    struct mem *mem;
    // The host page last asked about, and the answer, for the guest pages
    // that share it (ckpt_host_page_readable). 0 before the first question.
    uintptr_t probed_page;
    bool probed_readable;
    // The group being gathered: CKPT_PAGE_GROUP pages.
    char *group;
};

static int ckpt_emit_reservation(void *vctx, page_t start, pages_t pages, unsigned flags) {
    struct ckpt_emit_ctx *c = vctx;
    struct ckpt_map m = {
        .start = (uint64_t) start << PAGE_BITS,
        .pages = pages,
        .flags = flags,
        .kind = CKPT_MAP_RESERVED,
    };
    CKPT_TRACE("  save reservation %#llx +%llu pages flags %#x\n",
               (unsigned long long) m.start, (unsigned long long) pages, flags);
    wr(c->w, &m, sizeof(m));
    return c->w->err;
}

static int ckpt_emit_map(void *vctx, page_t start, pages_t pages, unsigned flags,
        const struct ckpt_page_src *src) {
    struct ckpt_emit_ctx *c = vctx;
    struct ckpt_map m = {
        .start = (uint64_t) start << PAGE_BITS,
        .pages = pages,
        .flags = flags,
        .kind = src->kind,
        .backing = src->backing,
        .offset = src->offset,
    };
    if (src->kind == CKPT_MAP_BACKED) {
        const struct fd *fd = mem_pt(c->mem, start)->data->fd;
        m.access = fd != NULL && (fd->flags & O_ACCMODE_) == O_RDWR_
                ? CKPT_BACK_WRITE : CKPT_BACK_READ;
        CKPT_TRACE("  save map %#llx +%llu pages flags %#x: backing %u from %#llx\n",
                   (unsigned long long) m.start, (unsigned long long) pages, flags,
                   m.backing, (unsigned long long) m.offset);
    }
    wr(c->w, &m, sizeof(m));
    if (src->kind != CKPT_MAP_PAGES)
        return c->w->err;
    pages_t past_eof = 0;
    unsigned in_group = 0, kept = 0;
    uint64_t present = 0;
    for (pages_t i = 0; i < pages && c->w->err == 0; i++) {
        guest_addr_t addr = ((guest_addr_t) (start + i)) << PAGE_BITS;
        // MEM_READ, so a page the pager has evicted is faulted back in rather
        // than written out as a hole. That is the whole point of taking the
        // checkpoint through the ordinary read path: swap is not a second
        // place the image has to look.
        const char *p = mem_ptr(c->mem, addr, MEM_READ);
        // And a page of a FILE mapping may have no file behind it at all,
        // which only the kernel can say without faulting. Anonymous memory
        // always has host memory behind it, so it is not asked about -- which
        // keeps the question off the heap and the stacks, the bulk of any
        // image.
        if (p != NULL && !(flags & P_ANONYMOUS)) {
            uintptr_t host_page = (uintptr_t) p & ~(uintptr_t) (mem_frame_size() - 1);
            if (host_page != c->probed_page) {
                int readable = ckpt_host_page_readable(c->w, p);
                if (readable < 0) {
                    ckpt_refuse("pid %d: could not tell whether the page at %#llx "
                                "can be read (%d)", current->pid,
                                (unsigned long long) addr, readable);
                    c->w->err = readable;
                    break;
                }
                c->probed_page = host_page;
                c->probed_readable = readable;
            }
            if (!c->probed_readable) {
                p = NULL;
                past_eof++;
            }
        }
        // A PROT_NONE guard page is mapped and unreadable, and that is
        // normal rather than an error -- a stack guard, or the gap
        // pthreads leaves. It comes back as zeroes; the flags travel
        // separately and put the protection back.
        //
        // So is a file page with no file behind it. The guest cannot read
        // it either (it would take SIGBUS), and a restored mapping is
        // anonymous memory, so it comes back as zeroes -- which is what
        // Linux writes for such a page in a core dump.
        if (p != NULL && !ckpt_all_zero(p, PAGE_SIZE)) {
            memcpy(c->group + (size_t) kept++ * PAGE_SIZE, p, PAGE_SIZE);
            present |= (uint64_t) 1 << in_group;
        }
        if (++in_group == CKPT_PAGE_GROUP || i + 1 == pages) {
            wr(c->w, &present, sizeof(present));
            wr(c->w, c->group, (size_t) kept * PAGE_SIZE);
            in_group = kept = 0;
            present = 0;
        }
    }
    if (past_eof != 0)
        CKPT_TRACE("  map %#llx +%llu pages flags %#x: %llu past the end of "
                   "its file, saved as zeroes\n", (unsigned long long) m.start,
                   (unsigned long long) pages, flags,
                   (unsigned long long) past_eof);
    return c->w->err;
}
