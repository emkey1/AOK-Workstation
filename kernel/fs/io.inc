// Part of kernel/fs.c, which #includes it here: read and write, their vectored and positioned forms, lseek, ioctl and powerpc's tty ioctls.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

// SA_RESTART for the read/write family: an _EINTR from the fd op becomes a
// restart when the handler that caused it asked for one.
//
// Unless the op decided that already (fd_ops.decides_restart), because the
// decision is not always the handler's to make. signal(7) never restarts a
// socket wait with SO_RCVTIMEO/SO_SNDTIMEO armed, whatever SA_RESTART says, and
// only fs/sock/wait.c knows whether the wait that was interrupted had one. It
// answers _ERESTART or _EINTR itself; converting its _EINTR here too restarted
// exactly the calls Linux never does. A read with a 600ms SO_RCVTIMEO and an
// SA_RESTART signal at 150ms came back EAGAIN after ~756ms, having waited the
// timeout out a second time, where Linux gives EINTR after 150ms. recv,
// recvfrom and recvmsg never had this: nothing converts their result again.
//
// A checkpoint freeze's _EINTR goes through either way unconverted -- no
// handler asks for a restart -- and syscall_result_should_restart makes it one.
static int_t io_restart_or_eintr(int_t res, bool fd_decides_restart) {
    return fd_decides_restart ? res : signal_restart_or_eintr(res);
}

// The answer for a file with no read or no write: EBADF for a descriptor not
// opened for it (`other` is the mode that is only for the other one), EINVAL
// for one that was, an epoll or a pidfd.
static int fd_cannot(struct fd *fd, int other) {
    return (fd_getflags(fd) & O_ACCMODE_) == other ? _EBADF : _EINVAL;
}

// Whether a file was opened for the other thing only: Linux's FMODE_READ and
// FMODE_WRITE, which it asks before any read or write. A host file's descriptor
// refuses by itself, but nothing did for a device or a file of /proc, /sys or the
// cgroups: opened for reading, which anyone may, it could be written, and a user
// gave root's processes names and OOM scores. (What is made without a path sees to
// itself: a pipe in fs/fifo.c, and the rest are open for both.)
static bool fd_only_for(struct fd *fd, int other) {
    return (fd->flags & O_ACCMODE_) == other && !is_adhoc_fd(fd);
}

// *decides_restart reports the fd's fd_ops.decides_restart, for the dispatcher,
// which never sees the struct fd.
static ssize_t sys_read_buf(fd_t fd_no, void *buf, size_t size, bool *decides_restart) {
    struct fd *fd = f_get_io(fd_no);
    if (fd == NULL)
        return _EBADF;
    *decides_restart = fd->ops->decides_restart;
    if (fd_only_for(fd, O_WRONLY_))
        return _EBADF;
    if (S_ISDIR(fd->type))
        return _EISDIR;

    ssize_t res = fanotify_ask(fd, FAN_ACCESS_PERM_);
    if (res < 0)
        return res;
    if (fd->ops->read == NULL && fd->ops->pread == NULL)
        return fd_cannot(fd, O_WRONLY_);
    uint64_t delay_start = io_delay_start(fd);
    bool pos_locked = fd_pos_lock(fd);
    res = generic_read(fd, buf, size);
    fd_pos_unlock(fd, pos_locked);
    io_delay_end(delay_start);

    if (res >= 0) {
        // The path is only needed by the trace mode below, and computing it
        // is anything but free: on fakefs, generic_getpath is a SQLite
        // lookup, and paying that on EVERY read made bulk I/O (e.g. nix
        // unpacking a channel tarball) run at syscall-trace speed while
        // looking like a hang at 100% CPU.
        if (amd64_as_source_trace_enabled()) {
            char path[MAX_PATH];
            if (generic_getpath(fd, path) == 0)
                amd64_as_source_trace_read(fd_no, path, buf, (size_t) res);
        }
        if (res > 0)
            notify_fd(fd, FAN_ACCESS_);
        STRACE(" -> %zd bytes", res);
    }
    io_account_read(fd, res);
    return res;
}

// ---- a buffer that is not all there
//
// Linux moves what it can before it says EFAULT, and says so only if that was
// nothing (tests/manual/copy_short.c). A file and a device stop at the very byte,
// a pipe at a whole page of its own, and a socket takes all of a message or none.
// What was not taken out of a pipe or a stream is still in it, so a read has to
// know before it asks.

static size_t iovec_reach(const struct guest_iovec_ *iovec, unsigned count, size_t size, bool write) {
    size_t reach = 0;
    for (unsigned i = 0; i < count && reach < size; i++) {
        size_t len = iovec[i].len < size - reach ? iovec[i].len : size - reach;
        size_t got = user_reach(iovec[i].base, len, write);
        reach += got;
        if (got < len)
            break;
    }
    return reach;
}

// How much to ask `fd_no` for, or EFAULT.
static ssize_t read_room(fd_t fd_no, const struct guest_iovec_ *iovec, unsigned count, size_t size) {
    struct fd *fd = f_get_io(fd_no);
    if (fd == NULL || size == 0)
        return size;
    bool queue = S_ISFIFO(fd->type) || (S_ISSOCK(fd->type) && fd->socket.type == SOCK_STREAM_);
    if (!queue && !S_ISREG(fd->type) && !S_ISBLK(fd->type) && !S_ISCHR(fd->type))
        return size;
    size_t reach = iovec_reach(iovec, count, size, true);
    // (A socket waits first, and may be at its end: sys_recvfrom_common.)
    if (reach == 0 && S_ISSOCK(fd->type) && queue) {
        while (iovec->len == 0)
            iovec++;
        return sys_recvfrom_guest(fd_no, iovec->base, 1, 0, 0, 0);
    }
    if (reach == 0)
        return queue ? _EFAULT : (ssize_t) size;  // at the end of a file it is still 0
    return reach;
}

// The copy to the guest failed after all: the file is still where it was.
static ssize_t read_not_taken(fd_t fd_no, ssize_t res) {
    struct fd *fd = f_get_io(fd_no);
    if (fd != NULL && S_ISREG(fd->type) && fd->ops->lseek != NULL)
        fd->ops->lseek(fd, -res, LSEEK_CUR);
    return _EFAULT;
}

// The copy from the guest failed: how much to write all the same, 0 for EFAULT.
// /dev/null and /dev/zero take anything without looking.
static size_t write_reach(fd_t fd_no, const struct guest_iovec_ *iovec, unsigned count, size_t size) {
    struct fd *fd = f_get_io(fd_no);
    if (fd == NULL)
        return 0;
    if (mem_dev_looks_at_nothing(fd))
        return size;
    if (S_ISFIFO(fd->type))
        return iovec_reach(iovec, count, size, false) & ~(size_t) (PAGE_SIZE - 1);
    if (S_ISREG(fd->type) || S_ISBLK(fd->type) || S_ISCHR(fd->type))
        return iovec_reach(iovec, count, size, false);
    return 0;
}

static dword_t sys_read_common(fd_t fd_no, guest_addr_t buf_addr, dword_t size) {
    STRACE("read(%d, %#llx, %d)", fd_no, (unsigned long long) buf_addr, size);
    if (size > MAX_RW_COUNT)
        size = MAX_RW_COUNT;
    ssize_t room = read_room(fd_no, &(struct guest_iovec_) {buf_addr, size}, 1, size);
    if (room < 0)
        return (dword_t) room;
    size = (dword_t) room;

    char stack_buf[256] __attribute__((aligned(16)));
    char *buf = stack_buf;
    if (size > sizeof(stack_buf)) {
        buf = (char *) malloc(size);
        if (buf == NULL)
            return _ENOMEM;
    }
    
    int_t res = 0;
    bool decides_restart = false;
    
    TASK_MAY_BLOCK {
        res = (int_t)sys_read_buf(fd_no, buf, size, &decides_restart);
    }
    res = io_restart_or_eintr(res, decides_restart);
    amd64_tty_stdio_trace("read", fd_no, buf_addr, size, res, buf, res > 0 ? (size_t) res : 0);
    if (res >= 0) {
        if (user_write(buf_addr, buf, res))
            res = (int_t) read_not_taken(fd_no, res);
    }
    if (buf != stack_buf) free(buf);
    
    return res;
}

dword_t sys_read(fd_t fd_no, addr_t buf_addr, dword_t size) {
    return sys_read_common(fd_no, buf_addr, size);
}

dword_t sys_read_guest(fd_t fd_no, guest_addr_t buf_addr, dword_t size) {
    return sys_read_common(fd_no, buf_addr, size);
}

// RLIMIT_FSIZE, which was stored, reported through getrlimit and /proc, and
// then never consulted -- so `ulimit -f` was decorative and a runaway process
// filled the disk exactly as if no limit had been set.
//
// Linux applies it in generic_write_check_limits, and the shape is easy to get
// wrong: a write that would CROSS the limit is not refused, it is truncated to
// what fits and reports that shorter count (measured on Linux 6.12: a 4096-byte
// write against a 64-byte limit returns 64 with no error and no signal). Only
// a write starting at or past the limit fails, with EFBIG and a SIGXFSZ.
//
// Regular files only. A pipe, socket or device has no size for a size limit to
// mean anything about, and Linux does not check them.
static int generic_fsetattr(struct fd *fd, struct attr attr);

// Linux's file_remove_privs: writing to a file drops its setuid bit, because a
// setuid program whose contents just changed is a setuid program somebody else
// wrote. Nothing did this, so a user with write access to a setuid-root binary
// could replace its contents and keep the bit -- which is the whole attack the
// rule exists to stop.
//
// The exact shape, measured on Linux 6.12 as an unprivileged user:
//   4755 -> 0755   suid always goes
//   4644 -> 0644   ...even with no execute bit at all
//   2755 -> 0755   sgid goes when the group-execute bit is set
//   2644 -> 2644   ...but NOT without it: that combination is a mandatory
//                  locking marker, not a privilege, and Linux leaves it
//   6755 -> 0755
// and root keeps all of them, because CAP_FSETID skips the whole thing.
// ftruncate counts as a write for this.
//
// Done once per descriptor rather than once per write: the fstat is not free
// on a fakefs (a metadata lookup), and the case that matters opens a file that
// is ALREADY setuid, so the first write through the fd is where it must land.
// A file that gains the bits after this fd's first write keeps them, which
// needs chmod on the file -- and anyone holding that does not need the write.
//
// Every call that changes contents comes through here -- write, pwrite,
// pwritev, sendfile, copy_file_range, splice, ftruncate, fallocate -- and
// only for a descriptor that could change them: it ran ahead of the access
// check, so a write or ftruncate that FAILED on a descriptor open for
// reading still took the bits (and the file capabilities) off a file the
// caller could not write, /bin/su for one. tests/manual/write_strips_setid.c.
static void file_remove_privs_now(struct fd *fd);
static void file_remove_privs(struct fd *fd) {
    if ((fd_getflags(fd) & O_ACCMODE_) == O_RDONLY_ || (fd->flags & O_PATH_))
        return;
    file_remove_privs_now(fd);
}
// ...and open(O_TRUNC), which truncates whatever the access mode.
static void file_remove_privs_now(struct fd *fd) {
    if (fd->privs_checked)
        return;
    fd->privs_checked = true;
    if (!S_ISREG(fd->type))
        return;
    if (fd->mount == NULL || fd->mount->fs == NULL || fd->mount->fs->fstat == NULL)
        return;
    // The file's capabilities go whoever writes, root included: Linux's
    // killpriv asks for no capability at all (measured on 6.12). So this is
    // ahead of the CAP_FSETID exemption, which is for the set-id bits only.
    xattr_kill_caps_fd(fd);
    // CAP_FSETID is the whole exemption: root writing a setuid file keeps it.
    if (current_capable(CAP_FSETID_))
        return;
    struct statbuf stat;
    if (fd->mount->fs->fstat(fd, &stat) < 0)
        return;
    mode_t_ strip = 0;
    if (stat.mode & S_ISUID)
        strip |= S_ISUID;
    if ((stat.mode & S_ISGID) && (stat.mode & S_IXGRP))
        strip |= S_ISGID;
    if (strip == 0 || fd->mount->fs->fsetattr == NULL)
        return;
    // Straight to the filesystem, not through generic_fsetattr: that is a
    // chmod, and asks whether the caller owns the file. Anyone who may write
    // a file makes it lose its set-id bits -- that is the point -- so a
    // write to someone else's world-writable setuid file has to strip it too.
    fd->mount->fs->fsetattr(fd, make_attr(mode, stat.mode & ~strip & ~S_IFMT));
}

// file_remove_privs for truncate(2), which names a path and holds no
// descriptor. Linux strips inside the setattr that changes the size, so the
// file this looks at is the one just truncated.
static void path_remove_privs(struct fd *at, const char *path) {
    struct statbuf stat;
    if (generic_statat(at, path, &stat, 0) < 0 || !S_ISREG(stat.mode))
        return;
    xattr_kill_caps_at(at, path, true);
    if (current_capable(CAP_FSETID_))
        return;
    mode_t_ strip = 0;
    if (stat.mode & S_ISUID)
        strip |= S_ISUID;
    if ((stat.mode & S_ISGID) && (stat.mode & S_IXGRP))
        strip |= S_ISGID;
    if (strip != 0)
        generic_setattrat_force(at, path, make_attr(mode, stat.mode & ~strip & ~S_IFMT), true);
}

static int fsize_limit_check(struct fd *fd, size_t *size) {
    // The default is unlimited, so nothing below is on the ordinary write
    // path: only a process that actually set `ulimit -f` pays for the seek.
    rlim_t_ limit = rlimit(RLIMIT_FSIZE_);
    if (limit == RLIM_INFINITY_)
        return 0;
    if (!S_ISREG(fd->type))
        return 0;
    // fd->offset is not where a regular file's position lives -- the fd ops
    // keep it on the host descriptor and sys_write_buf never writes it back
    // for the ->write branch. Reading the stale copy meant every write
    // believed it was starting at 0, so a limited file could be extended 64
    // bytes at a time forever instead of refusing once it was full.
    if (fd->ops->lseek == NULL)
        return 0;
    off_t_ pos = fd->ops->lseek(fd, 0, LSEEK_CUR);
    if (pos < 0)
        return 0;
    off_t offset = (off_t) pos;
    if ((uint64_t) offset >= limit) {
        send_signal(current, SIGXFSZ_, SIGINFO_NIL);
        return _EFBIG;
    }
    uint64_t room = limit - (uint64_t) offset;
    if (*size > room)
        *size = (size_t) room;
    return 0;
}

// See sys_read_buf for *decides_restart, which may be NULL here.
static ssize_t sys_write_buf(fd_t fd_no, void *buf, size_t size, bool *decides_restart) {
    struct fd *fd = f_get_io(fd_no);
    if (fd == NULL)
        return _EBADF;
    if (decides_restart != NULL)
        *decides_restart = fd->ops->decides_restart;
    if (fd_only_for(fd, O_RDONLY_))
        return _EBADF;

    if (fd->ops->write == NULL && fd->ops->pwrite == NULL)
        return fd_cannot(fd, O_RDONLY_);
    // The limit is asked of where the write goes, so with the position held.
    bool pos_locked = fd_pos_lock(fd);
    ssize_t res = fsize_limit_check(fd, &size);
    if (res < 0) {
        fd_pos_unlock(fd, pos_locked);
        return res;
    }
    file_remove_privs(fd);
    uint64_t delay_start = io_delay_start(fd);
    res = generic_write(fd, buf, size);
    fd_pos_unlock(fd, pos_locked);
    io_delay_end(delay_start);
    io_account_write(fd, res);
    if (res > 0)
        notify_fd(fd, FAN_MODIFY_);
    return fd->async.on ? fasync_wrote(fd_no, (int_t) res, size) : res;
}

static dword_t sys_write_common(fd_t fd_no, guest_addr_t buf_addr, dword_t size) {
    // Capped below to prevent an unbounded allocation from a guest-supplied
    // size (see 61961b67, which added this cap and the matching ones on
    // read/pread/pwrite/readv/writev specifically to close that DoS).
    if (size > MAX_RW_COUNT)
        size = MAX_RW_COUNT;

    char stack_buf[256] __attribute__((aligned(16)));
    char *buf = stack_buf;
    if (size > sizeof(stack_buf)) {
        buf = malloc(size);
        if (buf == NULL)
            return _ENOMEM;
    }

    dword_t res = _EFAULT;
    if (user_read(buf_addr, buf, size) &&
            ((size = (dword_t) write_reach(fd_no, &(struct guest_iovec_) {buf_addr, size}, 1, size)) == 0 ||
             (user_read(buf_addr, buf, size) && !mem_dev_looks_at_nothing(f_get_io(fd_no)))))
        goto out;

    STRACE("write(%d, %#llx, %d)", fd_no, (unsigned long long) buf_addr, size);

    bool decides_restart = false;
    TASK_MAY_BLOCK {
        res = sys_write_buf(fd_no, buf, size, &decides_restart);
    }
    res = (dword_t) io_restart_or_eintr((int_t) res, decides_restart);
    amd64_tty_stdio_trace("write", fd_no, buf_addr, size, res, buf, res > 0 ? (size_t) res : size);
out:
    if (buf != stack_buf) free(buf);
    return res;
}

dword_t sys_write(fd_t fd_no, addr_t buf_addr, dword_t size) {
    return sys_write_common(fd_no, buf_addr, size);
}

ssize_t fd_write_host_buf(fd_t fd_no, const void *buf, size_t size) {
    ssize_t res;
    TASK_MAY_BLOCK {
        res = sys_write_buf(fd_no, (void *) buf, size, NULL);
    }
    return res;
}

ssize_t generic_read(struct fd *fd, void *buf, size_t size) {
    if (fd->ops->read)
        return fd->ops->read(fd, buf, size);
    if (fd->ops->pread == NULL)
        return _EBADF;
    ssize_t res = fd->ops->pread(fd, buf, size, fd->offset);
    if (res > 0)
        fd->ops->lseek(fd, res, LSEEK_CUR);
    return res;
}

ssize_t generic_write(struct fd *fd, const void *buf, size_t size) {
    if (fd->ops->write)
        return fd->ops->write(fd, buf, size);
    if (fd->ops->pwrite == NULL)
        return _EBADF;
    ssize_t res = fd->ops->pwrite(fd, buf, size, fd->offset);
    if (res > 0)
        fd->ops->lseek(fd, res, LSEEK_CUR);
    return res;
}

dword_t sys_write_guest(fd_t fd_no, guest_addr_t buf_addr, dword_t size) {
    return sys_write_common(fd_no, buf_addr, size);
}

// The vector operations work by flattening the vector into a malloc buffer.
// This at least isn't much worse than what it was before, which copied each
// element of the vector into a malloc buffer. The perfect solution would be to
// construct a vector with an entry for each page of the buffer. I haven't done
// that yet because it's more work and the efficiency gain from that is dwarfed
// by the inefficiency of the emulator.

// A vector is read from memory once it is known that the descriptor can be used.
static bool iovec_fd_open(fd_t fd_no, dword_t only_for) {
    struct fd *fd = f_get_io(fd_no);
    return fd != NULL && !fd_only_for(fd, only_for);
}

static ssize_t iovec_size(struct guest_iovec_ *iovec, unsigned iovec_count) {
    // (Each may be all but the whole of an ssize_t, so the sum stops at the most
    // that one call moves.)
    size_t size = 0;
    for (unsigned i = 0; i < iovec_count; i++)
        size += iovec[i].len < MAX_RW_COUNT - size ? iovec[i].len : MAX_RW_COUNT - size;
    return size;
}

static dword_t sys_readv_common(fd_t fd_no, guest_addr_t iovec_addr, dword_t iovec_count, enum guest_abi abi) {
    STRACE("readv(%d, %#llx, %d)", fd_no, (unsigned long long) iovec_addr, iovec_count);
    if (!iovec_fd_open(fd_no, O_WRONLY_))
        return _EBADF;
    struct guest_iovec_ *iovec = user_read_iovecs_abi(current, abi, iovec_addr, iovec_count);
    
    if (IS_ERR(iovec))
        return PTR_ERR(iovec);
    size_t io_size = iovec_size(iovec, iovec_count);
    ssize_t room = read_room(fd_no, iovec, iovec_count, io_size);
    if (room < 0) {
        free(iovec);
        return (dword_t) room;
    }
    io_size = (size_t) room;
    char stack_buf[256] __attribute__((aligned(16)));
    char *buf = stack_buf;
    if (io_size > sizeof(stack_buf)) {
        buf = malloc(io_size);
        if (buf == NULL) {
            free(iovec);
            return _ENOMEM;
        }
    }
    ssize_t res = 0;
    bool decides_restart = false;
    TASK_MAY_BLOCK {
        res = sys_read_buf(fd_no, buf, io_size, &decides_restart);
    }
    res = io_restart_or_eintr((int_t) res, decides_restart);
    if (res < 0)
        goto error;

    size_t offset = 0;
    for (unsigned i = 0; i < iovec_count; i++) {
        size_t len = iovec[i].len;
        size_t total = (size_t) res;
        if (offset >= total)
            break;
        if (offset + len > total)
            len = total - offset;

        STRACE(" {base=%#llx, len=%zu}", (unsigned long long) iovec[i].base, iovec[i].len);

        if (user_write(iovec[i].base, buf + offset, len)) {
            res = read_not_taken(fd_no, res);
            goto error;
        }
        offset += len;
    }

error:
    if (buf != stack_buf) free(buf);
    free(iovec);
    return res;
}

dword_t sys_readv(fd_t fd_no, addr_t iovec_addr, dword_t iovec_count) {
    return sys_readv_common(fd_no, iovec_addr, iovec_count, GUEST_ABI_I386);
}

dword_t sys_readv_guest(fd_t fd_no, guest_addr_t iovec_addr, dword_t iovec_count) {
    return sys_readv_common(fd_no, iovec_addr, iovec_count, GUEST_ABI_I386);
}

dword_t sys_readv_amd64(fd_t fd_no, addr_t iovec_addr, dword_t iovec_count) {
    return sys_readv_common(fd_no, iovec_addr, iovec_count, GUEST_ABI_AMD64);
}

dword_t sys_readv_amd64_guest(fd_t fd_no, guest_addr_t iovec_addr, dword_t iovec_count) {
    return sys_readv_common(fd_no, iovec_addr, iovec_count, GUEST_ABI_AMD64);
}

static dword_t sys_writev_common(fd_t fd_no, guest_addr_t iovec_addr, dword_t iovec_count, enum guest_abi abi) {
    STRACE("writev(%d, %#llx, %d)", fd_no, (unsigned long long) iovec_addr, iovec_count);
    if (!iovec_fd_open(fd_no, O_RDONLY_))
        return _EBADF;
    struct guest_iovec_ *iovec = user_read_iovecs_abi(current, abi, iovec_addr, iovec_count);
    if (IS_ERR(iovec))
        return PTR_ERR(iovec);
    size_t io_size = iovec_size(iovec, iovec_count);
    char stack_buf[256] __attribute__((aligned(16)));
    char *buf = stack_buf;
    if (io_size > sizeof(stack_buf)) {
        buf = malloc(io_size);
        if (buf == NULL) {
            free(iovec);
            return _ENOMEM;
        }
    }

    ssize_t res = 0;
    size_t offset = 0;
    for (unsigned i = 0; i < iovec_count; i++) {
        if (offset >= io_size)
            break;
        size_t copy_len = iovec[i].len;
        if (offset + copy_len > io_size)
            copy_len = io_size - offset;

        if (user_read(iovec[i].base, buf + offset, copy_len)) {
            size_t reach = write_reach(fd_no, iovec, iovec_count, io_size);
            if (reach == 0 || (reach > offset && user_read(iovec[i].base, buf + offset, reach - offset) &&
                               !mem_dev_looks_at_nothing(f_get_io(fd_no)))) {
                res = _EFAULT;
                goto error;
            }
            offset = reach;
            break;
        }

        STRACE(" {base=%#llx, len=%zu}", (unsigned long long) iovec[i].base, iovec[i].len);
        offset += copy_len;
    }
    bool decides_restart = false;
    TASK_MAY_BLOCK {
        res = sys_write_buf(fd_no, buf, offset, &decides_restart);
    }
    res = io_restart_or_eintr((int_t) res, decides_restart);
    amd64_tty_stdio_trace("writev", fd_no, iovec_addr, (dword_t) offset, res, buf,
            res > 0 ? (size_t) res : offset);
error:
    if (buf != stack_buf) free(buf);
    free(iovec);
    return res;
}

dword_t sys_writev(fd_t fd_no, addr_t iovec_addr, dword_t iovec_count) {
    return sys_writev_common(fd_no, iovec_addr, iovec_count, GUEST_ABI_I386);
}

dword_t sys_writev_amd64(fd_t fd_no, addr_t iovec_addr, dword_t iovec_count) {
    return sys_writev_common(fd_no, iovec_addr, iovec_count, GUEST_ABI_AMD64);
}

dword_t sys_writev_amd64_guest(fd_t fd_no, guest_addr_t iovec_addr, dword_t iovec_count) {
    return sys_writev_common(fd_no, iovec_addr, iovec_count, GUEST_ABI_AMD64);
}

// preadv/pwritev: positioned scatter-gather, built from the same pieces
// as readv/writev above (single bounce buffer) with the positioned I/O
// core of sys_pread/sys_pwrite. Every 64-bit ABI's libc still splits the
// offset into (lo, hi) words per the kernel ABI; the caller recombines.
static dword_t sys_preadv_common(fd_t fd_no, guest_addr_t iovec_addr, dword_t iovec_count,
        off_t_ off, enum guest_abi abi) {
    STRACE("preadv(%d, %#llx, %d, %lld)", fd_no, (unsigned long long) iovec_addr,
           iovec_count, (long long) off);
    if (off < 0)
        return _EINVAL;
    if (!iovec_fd_open(fd_no, O_WRONLY_))
        return _EBADF;
    struct guest_iovec_ *iovec = user_read_iovecs_abi(current, abi, iovec_addr, iovec_count);
    if (IS_ERR(iovec))
        return PTR_ERR(iovec);
    size_t io_size = iovec_size(iovec, iovec_count);
    char stack_buf[256] __attribute__((aligned(16)));
    char *buf = stack_buf;
    if (io_size + 1 > sizeof(stack_buf)) {
        buf = malloc(io_size + 1);
        if (buf == NULL) {
            free(iovec);
            return _ENOMEM;
        }
    }
    struct fd *fd = f_get_io(fd_no);
    ssize_t res;
    if (fd == NULL || fd_only_for(fd, O_WRONLY_)) {
        res = _EBADF;
        goto out;
    }
    if ((res = read_room(fd_no, iovec, iovec_count, io_size)) < 0)
        goto out;
    io_size = (size_t) res;
    if ((res = fanotify_ask(fd, FAN_ACCESS_PERM_)) < 0)
        goto out;
    task_may_block_start();
    lock(&fd->lock, 0);
    uint64_t delay_start = io_delay_start(fd);
    if (fd->ops->pread) {
        res = fd->ops->pread(fd, buf, io_size, off);
    } else if (fd->ops->lseek && fd->ops->read) {
        off_t_ saved_off = fd->ops->lseek(fd, 0, LSEEK_CUR);
        if ((res = fd->ops->lseek(fd, off, LSEEK_SET)) >= 0) {
            res = fd->ops->read(fd, buf, io_size);
            fd->ops->lseek(fd, saved_off, LSEEK_SET);
        }
    } else {
        res = _ESPIPE;
    }
    io_delay_end(delay_start);
    unlock(&fd->lock);
    task_may_block_end();
    io_account_read(fd, res);
    if (res > 0) {
        notify_fd(fd, FAN_ACCESS_);
        size_t remaining = (size_t) res;
        size_t offset = 0;
        for (unsigned i = 0; i < iovec_count && remaining > 0; i++) {
            size_t copy_len = iovec[i].len;
            if (copy_len > remaining)
                copy_len = remaining;
            if (user_write(iovec[i].base, buf + offset, copy_len)) {
                res = _EFAULT;
                goto out;
            }
            offset += copy_len;
            remaining -= copy_len;
        }
    }
out:
    if (buf != stack_buf)
        free(buf);
    free(iovec);
    return res;
}

dword_t sys_preadv_guest(fd_t fd_no, guest_addr_t iovec_addr, dword_t iovec_count, off_t_ off) {
    return sys_preadv_common(fd_no, iovec_addr, iovec_count, off, GUEST_ABI_AMD64);
}

// i386's struct iovec is {u32 base, u32 len}, half the width of every 64-bit
// ABI's, so the plain _guest entry points above cannot serve it -- reading an
// i386 vector with the amd64 layout splits each 8-byte element in half. Same
// split as sys_readv_guest vs sys_readv_amd64_guest.
dword_t sys_preadv_i386_guest(fd_t fd_no, guest_addr_t iovec_addr, dword_t iovec_count, off_t_ off) {
    return sys_preadv_common(fd_no, iovec_addr, iovec_count, off, GUEST_ABI_I386);
}

static dword_t sys_pwritev_common(fd_t fd_no, guest_addr_t iovec_addr, dword_t iovec_count,
        off_t_ off, enum fd_pwrite_append append, enum guest_abi abi) {
    STRACE("pwritev(%d, %#llx, %d, %lld)", fd_no, (unsigned long long) iovec_addr,
           iovec_count, (long long) off);
    if (off < 0)
        return _EINVAL;
    if (!iovec_fd_open(fd_no, O_RDONLY_))
        return _EBADF;
    struct guest_iovec_ *iovec = user_read_iovecs_abi(current, abi, iovec_addr, iovec_count);
    if (IS_ERR(iovec))
        return PTR_ERR(iovec);
    size_t io_size = iovec_size(iovec, iovec_count);
    char stack_buf[256] __attribute__((aligned(16)));
    char *buf = stack_buf;
    if (io_size + 1 > sizeof(stack_buf)) {
        buf = malloc(io_size + 1);
        if (buf == NULL) {
            free(iovec);
            return _ENOMEM;
        }
    }
    ssize_t res = 0;
    size_t offset = 0;
    for (unsigned i = 0; i < iovec_count; i++) {
        if (offset >= io_size)
            break;
        size_t copy_len = iovec[i].len;
        if (offset + copy_len > io_size)
            copy_len = io_size - offset;
        if (user_read(iovec[i].base, buf + offset, copy_len)) {
            size_t reach = write_reach(fd_no, iovec, iovec_count, io_size);
            if (reach == 0 || (reach > offset && user_read(iovec[i].base, buf + offset, reach - offset) &&
                               !mem_dev_looks_at_nothing(f_get_io(fd_no)))) {
                res = _EFAULT;
                goto out;
            }
            offset = reach;
            break;
        }
        offset += copy_len;
    }
    struct fd *fd = f_get_io(fd_no);
    if (fd == NULL || fd_only_for(fd, O_RDONLY_)) {
        res = _EBADF;
        goto out;
    }
    file_remove_privs(fd);
    task_may_block_start();
    lock(&fd->lock, 0);
    fd->pwrite_append = append;
    uint64_t delay_start = io_delay_start(fd);
    if (fd->ops->pwrite) {
        res = fd->ops->pwrite(fd, buf, offset, off);
    } else if (fd->ops->lseek && fd->ops->write) {
        off_t_ saved_off = fd->ops->lseek(fd, 0, LSEEK_CUR);
        if ((res = fd->ops->lseek(fd, off, LSEEK_SET)) >= 0) {
            res = fd->ops->write(fd, buf, offset);
            fd->ops->lseek(fd, saved_off, LSEEK_SET);
        }
    } else {
        res = _ESPIPE;
    }
    fd->pwrite_append = FD_PWRITE_APPEND_DEFAULT;
    io_delay_end(delay_start);
    unlock(&fd->lock);
    task_may_block_end();
    io_account_write(fd, res);
    if (res > 0)
        notify_fd(fd, FAN_MODIFY_);
out:
    if (buf != stack_buf)
        free(buf);
    free(iovec);
    return res;
}

dword_t sys_pwritev_guest(fd_t fd_no, guest_addr_t iovec_addr, dword_t iovec_count, off_t_ off) {
    return sys_pwritev_common(fd_no, iovec_addr, iovec_count, off, FD_PWRITE_APPEND_DEFAULT,
                              GUEST_ABI_AMD64);
}

dword_t sys_pwritev_i386_guest(fd_t fd_no, guest_addr_t iovec_addr, dword_t iovec_count, off_t_ off) {
    return sys_pwritev_common(fd_no, iovec_addr, iovec_count, off, FD_PWRITE_APPEND_DEFAULT,
                              GUEST_ABI_I386);
}

// preadv2/pwritev2: same as preadv/pwritev, but an offset of -1 means "use
// and advance the current file position" (like plain readv/writev) rather
// than a positioned access, and there's a trailing RWF_* flags word.
#define RWF_HIPRI_    0x01
#define RWF_DSYNC_    0x02
#define RWF_SYNC_     0x04
#define RWF_NOWAIT_   0x08
#define RWF_APPEND_   0x10
#define RWF_NOAPPEND_ 0x20
#define RWF_ATOMIC_   0x40

// Reads: every flag Linux 6.12 defines is a hint here (no polled I/O, no
// non-blocking page cache); anything else is EOPNOTSUPP, as on Linux.
static dword_t sys_preadv2_common(fd_t fd_no, guest_addr_t iovec_addr, dword_t iovec_count,
        off_t_ off, uint_t flags, enum guest_abi abi) {
    if (flags & ~(RWF_HIPRI_ | RWF_DSYNC_ | RWF_SYNC_ | RWF_NOWAIT_ | RWF_APPEND_ |
                  RWF_NOAPPEND_ | RWF_ATOMIC_))
        return _EOPNOTSUPP;
    if (off == (off_t_) -1)
        return sys_readv_common(fd_no, iovec_addr, iovec_count, abi);
    return sys_preadv_common(fd_no, iovec_addr, iovec_count, off, abi);
}

// Writes honour the flags that change where or how durably data lands:
// RWF_APPEND writes at end of file and RWF_NOAPPEND at the offset even on an
// O_APPEND description (both through fd->pwrite_append; with both, append
// wins, as Linux's kiocb_set_rw_flags has it), and RWF_DSYNC / RWF_SYNC sync
// after the write. RWF_HIPRI is a polling hint and is ignored. RWF_NOWAIT
// (AOK cannot promise not to block), RWF_ATOMIC and unknown bits are
// EOPNOTSUPP, which libcs fall back on. These used to be accepted and
// ignored, and musl 1.2.6 (Alpine 3.24) sends every pwrite() as
// pwritev2(..., RWF_NOAPPEND): on an O_APPEND file the data went to the end
// instead of its offset (tests/manual/pwritev2_flags.c).
static dword_t sys_pwritev2_common(fd_t fd_no, guest_addr_t iovec_addr, dword_t iovec_count,
        off_t_ off, uint_t flags, enum guest_abi abi) {
    if (flags & ~(RWF_HIPRI_ | RWF_DSYNC_ | RWF_SYNC_ | RWF_APPEND_ | RWF_NOAPPEND_))
        return _EOPNOTSUPP;
    enum fd_pwrite_append append = FD_PWRITE_APPEND_DEFAULT;
    if (flags & RWF_APPEND_)
        append = FD_PWRITE_APPEND_FORCE;
    else if (flags & RWF_NOAPPEND_)
        append = FD_PWRITE_APPEND_NEVER;

    dword_t res;
    struct fd *fd = f_get_io(fd_no);
    if (fd == NULL)
        return _EBADF;
    if (off != (off_t_) -1) {
        res = sys_pwritev_common(fd_no, iovec_addr, iovec_count, off, append, abi);
    } else if (append == FD_PWRITE_APPEND_DEFAULT || fd->ops->lseek == NULL) {
        res = sys_writev_common(fd_no, iovec_addr, iovec_count, abi);
    } else {
        // The file position, with this call's append rule: write there (or at
        // the end), then leave the position after what was written.
        lock(&fd->lock, 0);
        off_t_ pos = fd->ops->lseek(fd, 0, LSEEK_CUR);
        unlock(&fd->lock);
        if (pos < 0)
            return pos;
        res = sys_pwritev_common(fd_no, iovec_addr, iovec_count, pos, append, abi);
        if ((int) res > 0) {
            lock(&fd->lock, 0);
            if (append == FD_PWRITE_APPEND_FORCE)
                fd->ops->lseek(fd, 0, LSEEK_END);
            else
                fd->ops->lseek(fd, pos + (int) res, LSEEK_SET);
            unlock(&fd->lock);
        }
    }
    if ((int) res > 0 && (flags & (RWF_DSYNC_ | RWF_SYNC_)) && fd->ops->fsync != NULL) {
        int err = fd->ops->fsync(fd);
        if (err < 0)
            return err;
    }
    return res;
}

dword_t sys_preadv2_guest(fd_t fd_no, guest_addr_t iovec_addr, dword_t iovec_count,
        off_t_ off, uint_t flags) {
    return sys_preadv2_common(fd_no, iovec_addr, iovec_count, off, flags, GUEST_ABI_AMD64);
}

dword_t sys_pwritev2_guest(fd_t fd_no, guest_addr_t iovec_addr, dword_t iovec_count,
        off_t_ off, uint_t flags) {
    return sys_pwritev2_common(fd_no, iovec_addr, iovec_count, off, flags, GUEST_ABI_AMD64);
}

dword_t sys_preadv2_i386_guest(fd_t fd_no, guest_addr_t iovec_addr, dword_t iovec_count,
        off_t_ off, uint_t flags) {
    return sys_preadv2_common(fd_no, iovec_addr, iovec_count, off, flags, GUEST_ABI_I386);
}

dword_t sys_pwritev2_i386_guest(fd_t fd_no, guest_addr_t iovec_addr, dword_t iovec_count,
        off_t_ off, uint_t flags) {
    return sys_pwritev2_common(fd_no, iovec_addr, iovec_count, off, flags, GUEST_ABI_I386);
}

dword_t sys__llseek(fd_t f, dword_t off_high, dword_t off_low, addr_t res_addr, dword_t whence) {
    struct fd *fd = f_get_io(f);
    if (fd == NULL)
        return _EBADF;
    if (!fd->ops->lseek)
        return _ESPIPE;
    bool pos_locked = fd_pos_lock(fd);
    lock(&fd->lock, 0);
    off_t_ off = ((qword_t) off_high << 32) | off_low;
    STRACE("llseek(%d, %lu, %#x, %d)", f, off, res_addr, whence);
    off_t_ res = fd->ops->lseek(fd, off, whence);
    STRACE(" -> %lu", res);
    unlock(&fd->lock);
    fd_pos_unlock(fd, pos_locked);
    if (res < 0)
        return res;
    if (user_put(res_addr, res))
        return _EFAULT;
    return 0;
}

dword_t sys_lseek(fd_t f, dword_t off, dword_t whence) {
    off_t_ res = sys_lseek_guest(f, off, whence);
    if ((dword_t) res != res)
        return _EOVERFLOW;
    return (dword_t) res;
}

dword_t sys_lseek_amd64(fd_t f, dword_t off, dword_t whence) {
    off_t_ res = sys_lseek_amd64_guest(f, off, whence);
    if ((dword_t) res != res)
        return _EOVERFLOW;
    return (dword_t) res;
}

off_t_ sys_lseek_guest(fd_t f, off_t_ off, dword_t whence) {
    struct fd *fd = f_get_io(f);
    if (fd == NULL)
        return _EBADF;
    if (!fd->ops->lseek)
        return _ESPIPE;
    bool pos_locked = fd_pos_lock(fd);
    lock(&fd->lock, 0);
    off_t_ res = fd->ops->lseek(fd, off, whence);
    unlock(&fd->lock);
    fd_pos_unlock(fd, pos_locked);
    return res;
}

off_t_ sys_lseek_amd64_guest(fd_t f, off_t_ off, dword_t whence) {
    return sys_lseek_guest(f, off, whence);
}

dword_t sys_pread_guest(fd_t f, guest_addr_t buf_addr, dword_t size, off_t_ off) {
    STRACE("pread(%d, %#llx, %d, %lld)", f, (unsigned long long) buf_addr, size,
           (long long) off);
    if (size > MAX_RW_COUNT)
        size = MAX_RW_COUNT;
    struct fd *fd = f_get_io(f);
    if (fd == NULL || fd_only_for(fd, O_WRONLY_))
        return _EBADF;
    ssize_t room = read_room(f, &(struct guest_iovec_) {buf_addr, size}, 1, size);
    if (room < 0)
        return (dword_t) room;
    size = (dword_t) room;

    char stack_buf[256] __attribute__((aligned(16)));
    char *buf = stack_buf;
    if (size >= sizeof(stack_buf)) {
        buf = malloc(size+1);
        if (buf == NULL)
            return _ENOMEM;
    }

    ssize_t res = fanotify_ask(fd, FAN_ACCESS_PERM_);
    if (res < 0) {
        if (buf != stack_buf) free(buf);
        return (dword_t) res;
    }
    task_may_block_start();
    lock(&fd->lock, 0);
    uint64_t delay_start = io_delay_start(fd);
    if (fd->ops->pread) {
        res = fd->ops->pread(fd, buf, size, off);
    } else if (fd->ops->lseek == NULL || fd->ops->read == NULL) {
        // An eventfd, an inotify instance: there are no positions in one.
        res = _ESPIPE;
    } else {
        off_t_ saved_off = fd->ops->lseek(fd, 0, LSEEK_CUR);
        if ((res = fd->ops->lseek(fd, off, LSEEK_SET)) < 0) {
            io_delay_end(delay_start);
            goto out;
        }
        res = fd->ops->read(fd, buf, size);
        // This really shouldn't fail. The lseek man page lists these reasons:
        // EBADF, ESPIPE: can't happen because the last lseek wouldn't have succeeded.
        // EOVERFLOW: can't happen for LSEEK_SET.
        // EINVAL: can't happen other than typoing LSEEK_SET, because we know saved_off is not negative.
        off_t_ lseek_res = fd->ops->lseek(fd, saved_off, LSEEK_SET);
        assert(lseek_res >= 0);
    }
    io_delay_end(delay_start);
    io_account_read(fd, res);
    if (res >= 0) {
        buf[res] = '\0';
        STRACE(" \"%.99s\"", buf);
    }
out:
    unlock(&fd->lock);
    task_may_block_end();
    if (res > 0)
        notify_fd(fd, FAN_ACCESS_);
    // The copy-out happens AFTER fd->lock is dropped, and that is not tidiness.
    //
    // user_write takes the memory read lock, which is quiesce-aware: if a
    // sibling thread is mid-munmap it has raised quiesce_requested, and this
    // thread parks on a condvar until that finishes. Parking there while
    // holding fd->lock deadlocks the whole emulator:
    //
    //   this thread   holds fd->lock, parked waiting for the quiesce
    //   pread threads blocked on fd->lock, so they never reach a checkpoint
    //   the munmap    waiting for every reader to drain, which they cannot
    //
    // Sampled exactly that on a hung pread_stack_thread_race: three threads in
    // sys_pread_guest blocked on this mutex, one inside it parked in
    // mem_quiesce_park, three more parked in task_wait_for_mem_quiesce, and
    // sys_munmap_guest waiting on the structural lock. Nothing was running.
    //
    // sys_pwrite_guest had the ordering right all along -- it does its
    // user_read before taking fd->lock -- so this was the one outlier. The
    // data is already in a local buffer by now, so the lock buys nothing here
    // anyway.
    if (res >= 0 && user_write(buf_addr, buf, res))
        res = _EFAULT;
    if (buf != stack_buf) free(buf);
    return res;
}

dword_t sys_pread(fd_t f, addr_t buf_addr, dword_t size, off_t_ off) {
    return sys_pread_guest(f, buf_addr, size, off);
}

dword_t sys_pwrite_guest(fd_t f, guest_addr_t buf_addr, dword_t size, off_t_ off) {
    STRACE("pwrite(%d, %#llx, %d, %lld)", f, (unsigned long long) buf_addr, size,
           (long long) off);
    if (size > MAX_RW_COUNT)
        size = MAX_RW_COUNT;
    struct fd *fd = f_get_io(f);
    if (fd == NULL || fd_only_for(fd, O_RDONLY_))
        return _EBADF;

    char stack_buf[256] __attribute__((aligned(16)));
    char *buf = stack_buf;
    if (size >= sizeof(stack_buf)) {
        buf = malloc(size+1);
        if (buf == NULL)
            return _ENOMEM;
    }

    if (user_read(buf_addr, buf, size) &&
            ((size = (dword_t) write_reach(f, &(struct guest_iovec_) {buf_addr, size}, 1, size)) == 0 ||
             (user_read(buf_addr, buf, size) && !mem_dev_looks_at_nothing(fd)))) {
        if (buf != stack_buf) free(buf);
        return _EFAULT;
    }
    
    file_remove_privs(fd);
    lock(&fd->lock, 0);
    ssize_t res;
    uint64_t delay_start = io_delay_start(fd);

    TASK_MAY_BLOCK {
        if (fd->ops->pwrite) {
            res = fd->ops->pwrite(fd, buf, size, off);
        } else if (fd->ops->lseek == NULL || fd->ops->write == NULL) {
            res = _ESPIPE;
        } else {
            off_t_ saved_off = fd->ops->lseek(fd, 0, LSEEK_CUR);
            if ((res = fd->ops->lseek(fd, off, LSEEK_SET)) >= 0) {
                res = fd->ops->write(fd, buf, size);
                // This really shouldn't fail. The lseek man page lists these reasons:
                // EBADF, ESPIPE: can't happen because the last lseek wouldn't have succeeded.
                // EOVERFLOW: can't happen for LSEEK_SET.
                // EINVAL: can't happen other than typoing LSEEK_SET, because we know saved_off is not negative.
                off_t_ lseek_res = fd->ops->lseek(fd, saved_off, LSEEK_SET);
                assert(lseek_res >= 0);
            }
        }
    }
    unlock(&fd->lock);
    io_delay_end(delay_start);
    io_account_write(fd, res);
    if (res > 0)
        notify_fd(fd, FAN_MODIFY_);
    if (buf != stack_buf) free(buf);
    return res;
}

dword_t sys_pwrite(fd_t f, addr_t buf_addr, dword_t size, off_t_ off) {
    return sys_pwrite_guest(f, buf_addr, size, off);
}

static bool ioctl_user_arg_needs_read(dword_t cmd) {
    switch (cmd) {
        case TCGETS_:
        case TCGETS2_:
        case TIOCGPGRP_:
        case TIOCGWINSZ_:
        case TIOCGPTN_:
        case TIOCGPKT_:
        case TCGETA_:
        case TIOCGSOFTCAR_:
        case TIOCGETD_:
        case FIONREAD_:
        case RNDGETENTCNT_:
            return false;
        default:
            return true;
    }
}

static bool ioctl_user_arg_needs_write(dword_t cmd) {
    switch (cmd) {
        case TCSETS_:
        case TCSETSF_:
        case TCSETSW_:
        case TCSETS2_:
        case TCSETSF2_:
        case TCSETSW2_:
        case TIOCSPGRP_:
        case TIOCSPTLCK_:
        case TIOCPKT_:
        case TCSETA_:
        case TCSETAW_:
        case TCSETAF_:
        case TIOCSTI_:
        case TIOCSSOFTCAR_:
        case TIOCSETD_:
            return false;
        default:
            return true;
    }
}

static int fd_ioctl(struct fd *fd, dword_t cmd, guest_addr_t arg) {
    if (cmd == FIONREAD_) {
        struct fifo_file *fifo = fifo_of(fd);
        if (fifo != NULL)
            return user_put(arg, (dword_t) {(dword_t) fifo_file_queued(fifo)}) ? _EFAULT : 0;
    }
    ssize_t size = -1;
    if (fd->ops->ioctl_size)
        size = fd->ops->ioctl_size(cmd);
    // What is left of a regular file past its position, which Linux answers
    // for any filesystem's (a memfd's, whose fd_ops have no ioctl).
    if (size < 0 && cmd == FIONREAD_ && S_ISREG(fd->type) && fd->mount != NULL) {
        struct statbuf stat = {};
        int err = generic_fstat(fd, &stat);
        if (err < 0)
            return err;
        return user_put(arg, (dword_t) {(dword_t) (stat.size - (qword_t) fd->offset)}) ? _EFAULT : 0;
    }
    if (size < 0)
        return _ENOTTY;
    if (size == 0)
        return fd->ops->ioctl(fd, cmd, (void *) (unsigned long) arg);

    // Some ioctls are pure output and must not fault on unreadable scratch
    // buffers. Others are pure input and do not need a copy-back.
    char buf[size];
    if (ioctl_user_arg_needs_read(cmd)) {
        if (user_read(arg, buf, size))
            return _EFAULT;
    } else {
        memset(buf, 0, size);
    }
    int res = fd->ops->ioctl(fd, cmd, buf);
    if (res < 0)
        return res;
    if (ioctl_user_arg_needs_write(cmd) && user_write(arg, buf, size))
        return _EFAULT;
    return res;
}

static int set_async(struct fd *fd, fd_t f, guest_addr_t on_addr) {
    dword_t on;
    if (user_get(on_addr, on))
        return _EFAULT;
    if (!on == !fd->async.on)
        return 0;
    return fasync_supported(fd) ? fasync_set(fd, f, on) : _ENOTTY;
}

static int set_nonblock(struct fd *fd, guest_addr_t nb_addr) {
    dword_t nonblock;
    if (user_get(nb_addr, nonblock))
        return _EFAULT;
    return fd_set_nonblock(fd, nonblock != 0);
}

// ---- ppc64: powerpc's tty ioctls ----------------------------------------------
//
// powerpc numbers its tty ioctls its own way (most as _IOR/_IOW('t', ...)),
// encodes every _IOC with three direction bits and thirteen size bits where
// the generic encoding has two and fourteen, and has a struct termios of its
// own -- the speeds included, c_cc before c_line -- with its own flag values
// and c_cc indices. kernel/ppc64_termios.h has the two side by side.

struct ppc64_termios_ {
    dword_t iflag, oflag, cflag, lflag;
    byte_t cc[19];
    byte_t line;
    dword_t ispeed, ospeed;
};
static_assert(sizeof(struct ppc64_termios_) == 44, "ppc64 termios");

static dword_t ppc64_map_bits(dword_t x, const struct ppc64_pair *t, size_t n, bool to_gen) {
    dword_t out = 0;
    for (size_t i = 0; i < n; i++)
        if (x & (to_gen ? t[i].ppc : t[i].gen))
            out |= to_gen ? t[i].gen : t[i].ppc;
    return out;
}

static dword_t ppc64_map_field(dword_t x, const struct ppc64_field *f, bool to_gen) {
    dword_t v = x & (to_gen ? f->mask.ppc : f->mask.gen);
    for (unsigned i = 0; i < f->count; i++)
        if (v == (to_gen ? f->values[i].ppc : f->values[i].gen))
            return to_gen ? f->values[i].gen : f->values[i].ppc;
    return 0;
}

// A baud code: powerpc's 0-31 run on where the generic ones set CBAUDEX
// (B57600 is 16 there, CBAUDEX | 1 here).
static dword_t ppc64_baud_to_gen(dword_t code) {
    return code < 16 ? code : GEN_CBAUDEX | (code - 15);
}
static dword_t gen_baud_to_ppc64(dword_t code) {
    return code & GEN_CBAUDEX ? (code & ~GEN_CBAUDEX) + 15 : code;
}

static void ppc64_termios_to_gen(const struct ppc64_termios_ *p, struct termios2_ *g) {
    memset(g, 0, sizeof(*g));
    g->iflags = ppc64_map_bits(p->iflag, ppc64_iflags, sizeof(ppc64_iflags) / sizeof(ppc64_iflags[0]), true);
    g->oflags = ppc64_map_bits(p->oflag, ppc64_oflags, sizeof(ppc64_oflags) / sizeof(ppc64_oflags[0]), true);
    for (size_t i = 0; i < sizeof(ppc64_ofields) / sizeof(ppc64_ofields[0]); i++)
        g->oflags |= ppc64_map_field(p->oflag, &ppc64_ofields[i], true);
    g->cflags = ppc64_map_bits(p->cflag, ppc64_cflags, sizeof(ppc64_cflags) / sizeof(ppc64_cflags[0]), true) |
            ppc64_map_field(p->cflag, &ppc64_csize, true) |
            ppc64_baud_to_gen(p->cflag & PPC64_CBAUD) |
            ppc64_baud_to_gen((p->cflag & PPC64_CIBAUD) >> 16) << 16;
    g->lflags = ppc64_map_bits(p->lflag, ppc64_lflags, sizeof(ppc64_lflags) / sizeof(ppc64_lflags[0]), true);
    for (int i = 0; i < 19; i++)
        if (ppc64_cc_to_gen[i] >= 0)
            g->cc[ppc64_cc_to_gen[i]] = p->cc[i];
    g->line = p->line;
    g->ispeed = p->ispeed;
    g->ospeed = p->ospeed;
}

static void gen_termios_to_ppc64(const struct termios2_ *g, struct ppc64_termios_ *p) {
    memset(p, 0, sizeof(*p));
    p->iflag = ppc64_map_bits(g->iflags, ppc64_iflags, sizeof(ppc64_iflags) / sizeof(ppc64_iflags[0]), false);
    p->oflag = ppc64_map_bits(g->oflags, ppc64_oflags, sizeof(ppc64_oflags) / sizeof(ppc64_oflags[0]), false);
    for (size_t i = 0; i < sizeof(ppc64_ofields) / sizeof(ppc64_ofields[0]); i++)
        p->oflag |= ppc64_map_field(g->oflags, &ppc64_ofields[i], false);
    p->cflag = ppc64_map_bits(g->cflags, ppc64_cflags, sizeof(ppc64_cflags) / sizeof(ppc64_cflags[0]), false) |
            ppc64_map_field(g->cflags, &ppc64_csize, false) |
            gen_baud_to_ppc64(g->cflags & GEN_CBAUD) |
            gen_baud_to_ppc64((g->cflags & GEN_CIBAUD) >> 16) << 16;
    p->lflag = ppc64_map_bits(g->lflags, ppc64_lflags, sizeof(ppc64_lflags) / sizeof(ppc64_lflags[0]), false);
    for (int i = 0; i < 19; i++)
        if (ppc64_cc_to_gen[i] >= 0)
            p->cc[i] = g->cc[ppc64_cc_to_gen[i]];
    p->line = g->line;
    p->ispeed = g->ispeed;
    p->ospeed = g->ospeed;
}

// A powerpc request as the generic one: the tty ones from the table, any
// other _IOC re-encoded (direction NONE 1, READ 2, WRITE 4 against NONE 0,
// WRITE 1, READ 2; the size from 13 bits to 14), the rest as they are.
static dword_t ppc64_ioctl_to_gen(dword_t cmd) {
    for (size_t i = 0; i < sizeof(ppc64_tty_ioctls) / sizeof(ppc64_tty_ioctls[0]); i++)
        if (ppc64_tty_ioctls[i].ppc == cmd)
            return ppc64_tty_ioctls[i].gen;
    dword_t dir = cmd >> 29;
    if (dir != 1 && dir != 2 && dir != 4 && dir != 6)
        return cmd;
    dword_t gdir = (dir & 2 ? 2 : 0) | (dir & 4 ? 1 : 0);
    return gdir << 30 | ((cmd >> 16) & 0x1fff) << 16 | (cmd & 0xffff);
}

// TCGETS and the TCSETS family through the termios2 calls, converted.
// *handled says whether cmd was one of them.
static int ppc64_termios_ioctl(struct fd *fd, dword_t cmd, guest_addr_t arg, bool *handled) {
    dword_t gen;
    switch (cmd) {
        case PPC64_TCGETS: gen = TCGETS2_; break;
        case PPC64_TCSETS: gen = TCSETS2_; break;
        case PPC64_TCSETSW: gen = TCSETSW2_; break;
        case PPC64_TCSETSF: gen = TCSETSF2_; break;
        default:
            *handled = false;
            return 0;
    }
    *handled = true;
    if (fd->ops->ioctl_size == NULL || fd->ops->ioctl_size(gen) != sizeof(struct termios2_))
        return _ENOTTY;
    struct termios2_ t2;
    struct ppc64_termios_ pt;
    if (gen == TCGETS2_) {
        memset(&t2, 0, sizeof(t2));
        int err = fd->ops->ioctl(fd, gen, &t2);
        if (err < 0)
            return err;
        gen_termios_to_ppc64(&t2, &pt);
        if (user_put(arg, pt))
            return _EFAULT;
        return err;
    }
    if (user_get(arg, pt))
        return _EFAULT;
    ppc64_termios_to_gen(&pt, &t2);
    return fd->ops->ioctl(fd, gen, &t2);
}

#define FIGETBSZ_ 0x2
#define FIOQSIZE_ 0x5460
#define FICLONE_ 0x40049409
#define FICLONERANGE_ 0x4020940d
#define FS_IOC_FIEMAP_ 0xc020660b

// FICLONE and FICLONERANGE: no filesystem here shares a file's blocks, and
// Linux says which of the ways to refuse it is. `cp --reflink` reads it.
static int file_clone(struct fd *fd, fd_t src_f) {
    struct fd *src = f_get_retain(src_f);
    if (src == NULL)
        return _EBADF;
    int err = _EOPNOTSUPP;
    if (src->flags & O_PATH_)
        err = _EBADF;
    else if (src->mount != fd->mount)
        err = _EXDEV;
    else if (S_ISDIR(src->type) || S_ISDIR(fd->type))
        err = _EISDIR;
    else if (!S_ISREG(src->type) || !S_ISREG(fd->type))
        err = _EINVAL;
    else if ((src->flags & O_ACCMODE_) == O_WRONLY_ || (fd->flags & O_ACCMODE_) == O_RDONLY_ || (fd->flags & O_APPEND_))
        err = _EBADF;
    fd_close(src);
    return err;
}

// What Linux's do_vfs_ioctl answers for a file of any filesystem.
static bool file_ioctl(struct fd *fd, dword_t cmd, guest_addr_t arg, int *res) {
    switch (cmd) {
        case FIGETBSZ_:
        case FIOQSIZE_: {
            // (FIOQSIZE is the space it takes, for a file, directory or link.)
            if (cmd == FIOQSIZE_ && !S_ISREG(fd->type) && !S_ISDIR(fd->type) && !S_ISLNK(fd->type)) {
                *res = _ENOTTY;
                return true;
            }
            struct statbuf stat = {};
            *res = generic_fstat(fd, &stat);
            if (*res < 0)
                return true;
            dword_t block = stat.blksize != 0 ? stat.blksize : PAGE_SIZE;
            qword_t space = (qword_t) stat.blocks * 512;
            if (cmd == FIGETBSZ_ ? user_put(arg, block) : user_put(arg, space))
                *res = _EFAULT;
            return true;
        }
        case FICLONE_:
            *res = file_clone(fd, (fd_t) arg);
            return true;
        case FICLONERANGE_: {
            sqword_t src_f;
            *res = user_get(arg, src_f) ? _EFAULT : file_clone(fd, (fd_t) src_f);
            return true;
        }
        case FS_IOC_FIEMAP_:
            *res = _EOPNOTSUPP;
            return true;
    }
    return false;
}

static dword_t sys_ioctl_common(fd_t f, dword_t cmd, guest_addr_t arg) {
    STRACE("ioctl(%d, 0x%x, %#llx)", f, cmd, (unsigned long long) arg);
    struct fd *fd = f_get_io(f);
    if (fd == NULL)
        return _EBADF;
    if (current->abi == GUEST_ABI_PPC64) {
        bool handled = false;
        int err = 0;
        TASK_MAY_BLOCK {
            err = ppc64_termios_ioctl(fd, cmd, arg, &handled);
        }
        if (handled)
            return err;
        cmd = ppc64_ioctl_to_gen(cmd);
    }

    switch (cmd) {
        case FIONBIO_:
            return set_nonblock(fd, arg);
        case FIOASYNC_:
            return set_async(fd, f, arg);
        case FIOSETOWN_: case SIOCSPGRP_: case FIOGETOWN_: case SIOCGPGRP_: {
            if (!S_ISSOCK(fd->type))
                break;
            dword_t who = (dword_t) fd_getown(fd);
            if (cmd == FIOGETOWN_ || cmd == SIOCGPGRP_)
                return user_put(arg, who) ? _EFAULT : 0;
            return user_get(arg, who) ? _EFAULT : fd_setown(fd, (pid_t_) who, false);
        }
        case FIOCLEX_:
            bit_set(f, current->files->cloexec);
            return 0;
        case FIONCLEX_:
            bit_clear(f, current->files->cloexec);
            return 0;
    }
    
    int denied = landlock_check_ioctl(fd, cmd);
    if (denied < 0)
        return denied;
    int flags_res;
    if (file_flags_ioctl(fd, cmd, arg, &flags_res))
        return flags_res;

    dword_t res = 0;
    TASK_MAY_BLOCK {
        int file_res;
        res = file_ioctl(fd, cmd, arg, &file_res) ? (dword_t) file_res : fd_ioctl(fd, cmd, arg);
    }
    return res;
}

dword_t sys_ioctl(fd_t f, dword_t cmd, dword_t arg) {
    return sys_ioctl_common(f, cmd, arg);
}

dword_t sys_ioctl_guest(fd_t f, dword_t cmd, guest_addr_t arg) {
    return sys_ioctl_common(f, cmd, arg);
}
