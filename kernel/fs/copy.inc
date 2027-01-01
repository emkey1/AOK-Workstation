// Part of kernel/fs.c, which #includes it here: sendfile, splice, vmsplice, tee, copy_file_range.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

// a few stubs
// Read one chunk into a host buffer for the sendfile()/copy_file_range() engine.
// If off != NULL the read happens at *off without disturbing the fd's own file
// position and *off is advanced; otherwise the fd's current position is used and
// advanced (mirrors sys_read_buf). Returns bytes read, 0 at EOF, or -errno.
static ssize_t copy_read_chunk(struct fd *fd, void *buf, size_t size, off_t_ *off) {
    ssize_t res;
    uint64_t delay_start = io_delay_start(fd);
    bool pos_locked = off == NULL && fd_pos_lock(fd);
    lock(&fd->lock, 0);
    if (off == NULL) {
        if (fd->ops->read)
            res = fd->ops->read(fd, buf, size);
        else if (fd->ops->pread) {
            res = fd->ops->pread(fd, buf, size, fd->offset);
            if (res > 0)
                fd->ops->lseek(fd, res, LSEEK_CUR);
        } else
            res = _EINVAL;
    } else {
        if (fd->ops->pread)
            res = fd->ops->pread(fd, buf, size, *off);
        else if (fd->ops->read && fd->ops->lseek) {
            off_t_ saved = fd->ops->lseek(fd, 0, LSEEK_CUR);
            if ((res = fd->ops->lseek(fd, *off, LSEEK_SET)) >= 0) {
                res = fd->ops->read(fd, buf, size);
                fd->ops->lseek(fd, saved, LSEEK_SET);
            }
        } else
            res = _ESPIPE;
        if (res > 0)
            *off += res;
    }
    unlock(&fd->lock);
    fd_pos_unlock(fd, pos_locked);
    io_delay_end(delay_start);
    return res;
}

// A FIFO that is the host's: one on a realfs mount, or one of its own streams.
static bool pipe_is_host(struct fd *fd) {
    return S_ISFIFO(fd->type) && fd->real_fd >= 0 && fd->ops->poll == realfs_poll;
}

// Symmetric write side for the copy engine.
static ssize_t copy_write_chunk(struct fd *fd, const void *buf, size_t size, off_t_ *off, bool wait) {
    ssize_t res;
    file_remove_privs(fd);
    // What fits: write(2) into a pipe waits until everything has.
    struct fifo_file *fifo = fifo_of(fd);
    if (fifo != NULL && off == NULL)
        return fifo_file_put(fifo, fd, buf, size, wait);
    if (off == NULL && pipe_is_host(fd))
        return realfs_write_waiting(fd, buf, size, wait && !(fd->flags & O_NONBLOCK_));
    uint64_t delay_start = io_delay_start(fd);
    bool pos_locked = off == NULL && fd_pos_lock(fd);
    lock(&fd->lock, 0);
    if (off == NULL) {
        if (fd->ops->write)
            res = fd->ops->write(fd, buf, size);
        else if (fd->ops->pwrite) {
            res = fd->ops->pwrite(fd, buf, size, fd->offset);
            if (res > 0)
                fd->ops->lseek(fd, res, LSEEK_CUR);
        } else
            res = _EINVAL;
    } else {
        if (fd->ops->pwrite)
            res = fd->ops->pwrite(fd, buf, size, *off);
        else if (fd->ops->write && fd->ops->lseek) {
            off_t_ saved = fd->ops->lseek(fd, 0, LSEEK_CUR);
            if ((res = fd->ops->lseek(fd, *off, LSEEK_SET)) >= 0) {
                res = fd->ops->write(fd, buf, size);
                fd->ops->lseek(fd, saved, LSEEK_SET);
            }
        } else
            res = _ESPIPE;
        if (res > 0)
            *off += res;
    }
    unlock(&fd->lock);
    fd_pos_unlock(fd, pos_locked);
    io_delay_end(delay_start);
    return res;
}

// What was looked at in the pipe `from`, and is at `offset` there, to its output: a
// packet to another pipe as one. Once some has gone a full pipe is waited for no more.
static ssize_t put_as_it_was(struct fifo_file *from, size_t offset, struct fd *out_fd, const char *buf,
        size_t size, off_t_ *out_off, bool first_wait, bool wait) {
    struct fifo_file *out = fifo_of(out_fd);
    if (from == NULL || out == NULL)
        return copy_write_chunk(out_fd, buf, size, out_off, wait);
    bool packet;
    size_t run = fifo_file_run(from, offset, &packet);
    if (run < size)
        size = run;
    return packet ? fifo_file_put_packet(out, out_fd, buf, size, first_wait) :
        fifo_file_put(out, out_fd, buf, size, first_wait);
}

// splice(2) out of a pipe: what the output takes leaves the pipe, and the rest
// stays there. So each chunk is looked at, written, and only then taken, by as
// much as went: a pipe cannot be given back what a full socket refused, which was
// lost while this read first and wrote after. (in_fd's lock keeps another splice
// of the same pipe from taking what this one has looked at.) It goes on for as
// long as the pipe has something, and waits for that only at the start.
static dword_t pipe_copy_out(struct fd *in_fd, struct fd *out_fd, off_t_ *out_off, uint64_t count, bool wait) {
    struct fifo_file *fifo = fifo_of(in_fd);
    // A FUSE answer is one message, however long, and one that is refused is gone.
    const bool message = fuse_dev_is(out_fd);
    const size_t most = message ? 1 << 20 : 65536;
    const size_t bufsize = count < most ? (size_t) count : most;
    char *buf = malloc(bufsize);
    if (buf == NULL)
        return _ENOMEM;
    dword_t total = 0;
    int err = 0;
    TASK_MAY_BLOCK {
        while (total < count && err == 0) {
            const size_t want = count - total < bufsize ? (size_t) (count - total) : bufsize;
            const bool stay = wait && total == 0 && !(in_fd->flags & O_NONBLOCK_);
            lock(&in_fd->lock, 0);
            ssize_t there = fifo != NULL ? fifo_file_look(fifo, in_fd, buf, want, stay) :
                realfs_pipe_look(in_fd, buf, want, stay);
            size_t went = 0;
            if (there <= 0)
                err = there < 0 ? (int) there : 1;
            else if (total == 0 && (uint64_t) there == count)
                fuse_dev_spliced(out_fd, buf, (size_t) there);
            while (there > 0 && went < (size_t) there) {
                ssize_t n = put_as_it_was(fifo, went, out_fd, buf + went, (size_t) there - went, out_off,
                        wait && total == 0 && went == 0, wait);
                if (n <= 0) {
                    err = n < 0 ? (int) n : 1;
                    break;
                }
                io_account_write(out_fd, n);
                went += (size_t) n;
            }
            const size_t take = message && there > 0 ? (size_t) there : went;
            for (size_t taken = 0; taken < take;) {
                ssize_t n = fifo != NULL ? fifo_file_take(fifo, in_fd, buf, take - taken) :
                    realfs_pipe_take(in_fd, buf, take - taken);
                if (n <= 0)
                    break;
                io_account_read(in_fd, n);
                taken += (size_t) n;
            }
            unlock(&in_fd->lock);
            total += (dword_t) went;
            if (message || signal_fatal_pending() || checkpoint_freeze_pending())
                break;
        }
    }
    free(buf);
    if (total > 0) {
        notify_fd(in_fd, FAN_ACCESS_);
        notify_fd(out_fd, FAN_MODIFY_);
        return total;
    }
    return err < 0 ? (dword_t) err : 0;
}

// Shared engine for sendfile(), splice() and copy_file_range(): move up to
// count bytes from in_fd to out_fd through a host bounce buffer. in_off/out_off
// are host copies of the caller's offsets (NULL = use the fd's current
// position). Returns bytes copied -- routinely short, see may_drain below --
// or -errno if none. `wait` false: not for room in a pipe that is full.
static dword_t fd_copy_range(fd_t in_no, off_t_ *in_off, fd_t out_no, off_t_ *out_off, uint64_t count,
        bool wait) {
    struct fd *in_fd = f_get_io(in_no);
    struct fd *out_fd = f_get_io(out_no);
    if (in_fd == NULL || out_fd == NULL)
        return _EBADF;
    if (S_ISDIR(in_fd->type) || S_ISDIR(out_fd->type))
        return _EISDIR;
    if ((fd_getflags(in_fd) & O_ACCMODE_) == O_WRONLY_)
        return _EBADF;
    if ((fd_getflags(out_fd) & O_ACCMODE_) == O_RDONLY_)
        return _EBADF;
    if (count > MAX_COPY_COUNT)
        count = MAX_COPY_COUNT;
    if (count == 0)
        return 0;
    int refused = fanotify_ask(in_fd, FAN_ACCESS_PERM_);
    if (refused < 0)
        return refused;
    // Into a pipe goes what it has room for, which is waited for before any of
    // the input is taken.
    struct fifo_file *out_fifo = fifo_of(out_fd);
    if (out_fifo != NULL) {
        ssize_t room;
        TASK_MAY_BLOCK {
            room = fifo_file_room(out_fifo, out_fd, wait);
        }
        if (room < 0)
            return (dword_t) room;
        if (count > (uint64_t) room)
            count = (uint64_t) room;
    }
    if (fifo_of(in_fd) != NULL || pipe_is_host(in_fd))
        return pipe_copy_out(in_fd, out_fd, out_off, count, wait);

    size_t bufsize = count < 65536 ? (size_t) count : 65536;
    char *buf = malloc(bufsize);
    if (buf == NULL)
        return _ENOMEM;

    // Whether this copy may be driven all the way to `count`. Only a copy out of
    // a regular file can be, and not into a pipe: any other kind of endpoint
    // may have no more to give, or nobody to take it. (Into a socket it may, and
    // is on Linux: sendfile sends the whole file, or on a non-blocking socket as
    // much as goes, and not every caller loops.)
    // sendfile(2), splice(2) and copy_file_range(2) are all documented to
    // return short and every caller loops, so stopping after one chunk is a
    // legal answer -- whereas looping for bytes that are not coming is a hang.
    //
    // GNU cat is the case that found it. Its copy_cat() fast path makes a pipe
    // of its own and bounces the input through it:
    //     pipe(p); splice(0, .., p[1], .., 65536); splice(p[0], .., 1, .., 65536)
    // The second call asks for 65536 bytes from a pipe holding three, whose one
    // writer is cat itself and which will not write again until this call
    // returns. Waiting for the other 65533 waits forever: `echo hi | cat`,
    // `cat <<EOF`, `seq 1 20000 | cat` and five of bash's own regression tests
    // (alias, builtins, comsub, comsub-eof, comsub-posix) all hung right here.
    //
    // An fd whose type was never filled in reads as "not regular" and so takes
    // the safe path.
    bool may_drain = S_ISREG(in_fd->type) && !S_ISFIFO(out_fd->type) && out_fd->type != 0;
    // A short write to anything but a regular file means the far end is full,
    // and continuing means blocking until somebody drains it. Bytes already
    // taken out of the input can only be handed back if the input has a
    // position to rewind, so only then is stopping mid-chunk safe.
    // (A socket that may be waited on is: the rest of the chunk goes when there
    // is room.)
    bool out_may_block = S_ISFIFO(out_fd->type) || (!S_ISREG(out_fd->type) &&
            (!may_drain || (fd_getflags(out_fd) & O_NONBLOCK_)));
    bool in_rewindable = in_off != NULL ||
        (S_ISREG(in_fd->type) && in_fd->ops->lseek != NULL);

    dword_t total = 0;
    int err = 0;
    TASK_MAY_BLOCK {
        while (total < count) {
            size_t want = count - total < bufsize ? (size_t) (count - total) : bufsize;
            ssize_t nr = copy_read_chunk(in_fd, buf, want, in_off);
            if (nr < 0) { err = (int) nr; break; }
            if (nr == 0) break; // EOF on the input
            io_account_read(in_fd, nr);
            // Drain the whole chunk: a pipe/socket output can take it in
            // several short writes. Anything that still can't be written must
            // be "given back" to the input by rewinding its position, or those
            // bytes would be silently lost (the caller retries the copy from
            // an offset that has already skipped past them).
            ssize_t chunk_written = 0;
            while (chunk_written < nr) {
                ssize_t nw = copy_write_chunk(out_fd, buf + chunk_written,
                                              (size_t) (nr - chunk_written), out_off, wait);
                if (nw <= 0) { err = (int) nw; break; }
                io_account_write(out_fd, nw);
                chunk_written += nw;
                // Full output, rewindable input: hand the rest back and return
                // short. This is splice's own canonical idiom -- file into a
                // pipe, pipe out to a socket, one thread doing both -- where
                // the only reader of that pipe is the caller, waiting for this
                // call to come back.
                if (chunk_written < nr && out_may_block && in_rewindable)
                    break;
            }
            total += (dword_t) chunk_written;
            if (chunk_written < nr) {
                off_t_ leftover = (off_t_) (nr - chunk_written);
                if (in_off != NULL)
                    *in_off -= leftover;
                else if (in_fd->ops->lseek) {
                    lock(&in_fd->lock, 0);
                    in_fd->ops->lseek(in_fd, -leftover, LSEEK_CUR);
                    unlock(&in_fd->lock);
                }
                break;
            }
            // A long one ends early for a kill, and for a session being saved,
            // which waits for it: every caller has to expect a short count.
            if (!may_drain || signal_fatal_pending() || checkpoint_freeze_pending())
                break;
        }
    }

    free(buf);
    if (total > 0) {
        notify_fd(in_fd, FAN_ACCESS_);
        notify_fd(out_fd, FAN_MODIFY_);
        return total;
    }
    return err < 0 ? (dword_t) err : 0;
}

// sendfile(out_fd, in_fd, offset, count): the offset, if present, applies to
// in_fd (read side); out_fd always uses its current position. off64 selects the
// width of the guest *offset (i386 sendfile is 32-bit, sendfile64/amd64 64-bit).
static dword_t do_sendfile(fd_t out_fd, fd_t in_fd, guest_addr_t offset_addr, uint64_t count, bool off64) {
    // sendfile's input must be something mmap-like -- a regular file or a
    // character device -- because Linux needs to seek it. A pipe, FIFO or
    // socket is EINVAL, immediately. AOK checked nothing and went straight to
    // a blocking read, so `sendfile(out, pipe_fd, ...)` sat there until
    // somebody wrote enough bytes to the pipe, which for a caller expecting an
    // immediate error is never. (The output end is unrestricted -- targeting a
    // socket is sendfile's whole purpose.)
    struct fd *in_f = f_get_io(in_fd);
    if (in_f == NULL)
        return _EBADF;
    if (!S_ISREG(in_f->type) && !S_ISCHR(in_f->type))
        return _EINVAL;

    off_t_ off = 0;
    off_t_ *off_ptr = NULL;
    if (offset_addr != 0) {
        if (off64) {
            if (user_get(offset_addr, off))
                return _EFAULT;
        } else {
            dword_t off32;
            if (user_get(offset_addr, off32))
                return _EFAULT;
            off = (off_t_) (sdword_t) off32;
        }
        off_ptr = &off;
    }
    dword_t res = fd_copy_range(in_fd, off_ptr, out_fd, NULL, count, true);
    if ((sdword_t) res >= 0 && off_ptr != NULL) {
        if (off64) {
            if (user_put(offset_addr, off))
                return _EFAULT;
        } else {
            dword_t off32 = (dword_t) off;
            if (user_put(offset_addr, off32))
                return _EFAULT;
        }
    }
    return res;
}

dword_t sys_sendfile(fd_t out_fd, fd_t in_fd, addr_t offset_addr, dword_t count) {
    STRACE("sendfile(%d, %d, 0x%x, %d)", out_fd, in_fd, offset_addr, count);
    return do_sendfile(out_fd, in_fd, offset_addr, count, false);
}
dword_t sys_sendfile64(fd_t out_fd, fd_t in_fd, addr_t offset_addr, dword_t count) {
    STRACE("sendfile64(%d, %d, 0x%x, %d)", out_fd, in_fd, offset_addr, count);
    return do_sendfile(out_fd, in_fd, offset_addr, count, true);
}
dword_t sys_sendfile_guest(fd_t out_fd, fd_t in_fd, guest_addr_t offset_addr, uint64_t count) {
    STRACE("sendfile(%d, %d, 0x%llx, %llu)", out_fd, in_fd, (unsigned long long) offset_addr,
           (unsigned long long) count);
    return do_sendfile(out_fd, in_fd, offset_addr, count, true); // amd64 off_t is 64-bit
}
static bool same_pipe(struct fd *a, struct fd *b) {
    struct statbuf sa = {}, sb = {};
    return a == b || (a->mount != NULL && b->mount != NULL &&
            a->mount->fs->fstat(a, &sa) == 0 && b->mount->fs->fstat(b, &sb) == 0 &&
            a->mount == b->mount && sa.inode == sb.inode);
}

// An event descriptor (eventfd, epoll, inotify, timerfd and their like) has no
// bytes a pipe could hold. Asked for before anything waits: a splice from an
// empty pipe to one waited for a writer, to be refused after it.
static bool splice_refuses(struct fd *fd) {
    return is_adhoc_fd(fd) && !S_ISREG(fd->type) && !S_ISFIFO(fd->type) && !S_ISSOCK(fd->type) &&
            !S_ISCHR(fd->type) && !S_ISBLK(fd->type);
}

#define SPLICE_F_MOVE_     0x01
#define SPLICE_F_NONBLOCK_ 0x02
#define SPLICE_F_MORE_     0x04
#define SPLICE_F_GIFT_     0x08

// splice(2) was an unconditional EINVAL, so every caller of it -- and of the
// `cat < file > pipe`-shaped fast paths libraries build on it -- fell back or
// failed.
//
// What splice guarantees to the caller is which bytes move where, not that
// they move without being copied: the zero-copy is why it exists on Linux, but
// it is not observable through the syscall. So this moves them through the
// same buffered engine sendfile and copy_file_range use, which already handles
// the short-write case that would otherwise lose data taken out of a pipe.
static dword_t do_splice(fd_t in_no, guest_addr_t in_off_addr, fd_t out_no,
        guest_addr_t out_off_addr, uint64_t count, dword_t flags) {
    if (flags & ~(SPLICE_F_MOVE_ | SPLICE_F_NONBLOCK_ | SPLICE_F_MORE_ | SPLICE_F_GIFT_))
        return _EINVAL;

    struct fd *in_fd = f_get_io(in_no);
    struct fd *out_fd = f_get_io(out_no);
    if (in_fd == NULL || out_fd == NULL)
        return _EBADF;
    if ((fd_getflags(in_fd) & O_ACCMODE_) == O_WRONLY_ || (fd_getflags(out_fd) & O_ACCMODE_) == O_RDONLY_)
        return _EBADF;

    // At least one end must be a pipe: splice moves data *through* a pipe, and
    // with neither end one there is nothing it does that read+write does not.
    bool in_is_pipe = S_ISFIFO(in_fd->type);
    bool out_is_pipe = S_ISFIFO(out_fd->type);
    if (!in_is_pipe && !out_is_pipe)
        return _EINVAL;
    // A pipe has no seekable position, so naming an offset for one is a
    // contradiction rather than an out-of-range value.
    if (in_is_pipe && in_off_addr != 0)
        return _ESPIPE;
    if (out_is_pipe && out_off_addr != 0)
        return _ESPIPE;
    // A pipe into itself would wait for its own reader; a directory has no
    // bytes; and what is appended cannot go where the splice would put it.
    if ((in_is_pipe && out_is_pipe && same_pipe(in_fd, out_fd)) ||
            S_ISDIR(in_fd->type) || splice_refuses(in_fd) || splice_refuses(out_fd) || (!out_is_pipe && (out_fd->flags & O_APPEND_)))
        return _EINVAL;

    if (count == 0)
        return 0;

    off_t_ in_off = 0, out_off = 0;
    off_t_ *in_ptr = NULL, *out_ptr = NULL;
    if (in_off_addr != 0) {
        if (user_get(in_off_addr, in_off))
            return _EFAULT;
        in_ptr = &in_off;
    }
    if (out_off_addr != 0) {
        if (user_get(out_off_addr, out_off))
            return _EFAULT;
        out_ptr = &out_off;
    }
    if ((in_ptr != NULL && in_off < 0) || (out_ptr != NULL && out_off < 0))
        return _EINVAL;

    // SPLICE_F_NONBLOCK is about the pipe end, not about the file: with
    // nothing to read the answer is EAGAIN rather than a blocking wait. The
    // buffered engine below would block, so ask first.
    if ((flags & SPLICE_F_NONBLOCK_) && in_is_pipe && in_fd->ops->poll != NULL) {
        if (!(in_fd->ops->poll(in_fd) & (POLL_READ | POLL_HUP | POLL_ERR)))
            return _EAGAIN;
    }

    dword_t res = fd_copy_range(in_no, in_ptr, out_no, out_ptr, count, !(flags & SPLICE_F_NONBLOCK_));
    if ((sdword_t) res >= 0) {
        if (in_ptr != NULL && user_put(in_off_addr, in_off))
            return _EFAULT;
        if (out_ptr != NULL && user_put(out_off_addr, out_off))
            return _EFAULT;
    }
    return res;
}

dword_t sys_splice(fd_t in_fd, addr_t in_off_addr, fd_t out_fd, addr_t out_off_addr, dword_t count, dword_t flags) {
    STRACE("splice(%d, %#x, %d, %#x, %u, %#x)", in_fd, in_off_addr, out_fd, out_off_addr, count, flags);
    return do_splice(in_fd, in_off_addr, out_fd, out_off_addr, count, flags);
}

dword_t sys_splice_guest(fd_t in_fd, guest_addr_t in_off_addr, fd_t out_fd, guest_addr_t out_off_addr, uint64_t count, dword_t flags) {
    STRACE("splice(%d, %#llx, %d, %#llx, %llu, %#x)", in_fd,
           (unsigned long long) in_off_addr, out_fd,
           (unsigned long long) out_off_addr, (unsigned long long) count, flags);
    return do_splice(in_fd, in_off_addr, out_fd, out_off_addr, count, flags);
}

// vmsplice(2): move an iovec into a pipe, or out of one. Linux does it by
// mapping the caller's pages into the pipe buffer, which is what makes it
// worth having; the observable result is that the bytes are in the pipe (or in
// the iovec), and that is what this does. A caller that changes those pages
// before the pipe is read sees the difference; the one known to, libfuse, is
// dealt with where its replies arrive (fuse_dev_spliced). SPLICE_F_GIFT is the caller offering
// its pages, which is meaningless without the mapping and is ignored -- Linux
// ignores it too unless the pages are page-aligned.
static dword_t do_vmsplice(fd_t f, guest_addr_t iov_addr, uint64_t iov_count, dword_t flags,
        enum guest_abi abi) {
    if (flags & ~(SPLICE_F_MOVE_ | SPLICE_F_NONBLOCK_ | SPLICE_F_MORE_ | SPLICE_F_GIFT_))
        return _EINVAL;
    struct fd *fd = f_get_io(f);
    if (fd == NULL)
        return _EBADF;
    // Not a pipe is EBADF here, not EINVAL: Linux decides this by looking at
    // whether the file has pipe operations at all.
    if (!S_ISFIFO(fd->type))
        return _EBADF;
    // Linux's UIO_MAXIOV.
    if (iov_count > 1024)
        return _EINVAL;
    if (iov_count == 0)
        return 0;

    struct guest_iovec_ *iovec = user_read_iovecs_abi(current, abi, iov_addr, (dword_t) iov_count);
    if (IS_ERR(iovec))
        return (dword_t) PTR_ERR(iovec);

    // Which direction depends on which end of the pipe this is: the write end
    // takes data in, the read end hands it out.
    bool writing = (fd_getflags(fd) & O_ACCMODE_) != O_RDONLY_;
    size_t total_size = iovec_size(iovec, (unsigned) iov_count);
    if (total_size == 0) {
        free(iovec);
        return 0;
    }

    char *buf = malloc(total_size);
    if (buf == NULL) {
        free(iovec);
        return _ENOMEM;
    }

    dword_t res;
    if (writing) {
        size_t off = 0;
        for (uint64_t i = 0; i < iov_count && off < total_size; i++) {
            size_t n = iovec[i].len;
            if (n > total_size - off)
                n = total_size - off;
            // (Linux holds on to the pages, which secret memory does not allow.)
            if (mem_range_is_secret(current->mem, iovec[i].base, n) ||
                    user_read(iovec[i].base, buf + off, n)) {
                free(buf);
                free(iovec);
                return _EFAULT;
            }
            off += n;
        }
        ssize_t wrote;
        file_remove_privs(fd);
        TASK_MAY_BLOCK {
            wrote = fifo_of(fd) == NULL ? fd->ops->write(fd, buf, total_size) :
                fifo_file_put(fifo_of(fd), fd, buf, total_size, !(flags & SPLICE_F_NONBLOCK_));
        }
        res = (dword_t) wrote;
    } else {
        ssize_t got;
        TASK_MAY_BLOCK {
            got = fd->ops->read(fd, buf, total_size);
        }
        if (got > 0) {
            size_t off = 0;
            for (uint64_t i = 0; i < iov_count && off < (size_t) got; i++) {
                size_t n = iovec[i].len;
                if (n > (size_t) got - off)
                    n = (size_t) got - off;
                if (user_write(iovec[i].base, buf + off, n)) {
                    free(buf);
                    free(iovec);
                    return _EFAULT;
                }
                off += n;
            }
        }
        res = (dword_t) got;
    }
    free(buf);
    free(iovec);
    return res;
}

dword_t sys_vmsplice(fd_t f, addr_t iov_addr, dword_t iov_count, dword_t flags) {
    STRACE("vmsplice(%d, %#x, %u, %#x)", f, iov_addr, iov_count, flags);
    return do_vmsplice(f, iov_addr, iov_count, flags, GUEST_ABI_I386);
}

dword_t sys_vmsplice_guest(fd_t f, guest_addr_t iov_addr, uint64_t iov_count, dword_t flags) {
    STRACE("vmsplice(%d, %#llx, %llu, %#x)", f, (unsigned long long) iov_addr,
           (unsigned long long) iov_count, flags);
    return do_vmsplice(f, iov_addr, iov_count, flags, current->abi);
}

// tee(2): what is in one pipe, written to another and left where it was. Linux
// takes another reference to the pages; what the caller can see is the bytes,
// and these are copied. One of the host's pipes has no way to be read and keep
// them, which fs/pipe.h is about.
//
// This was ENOSYS, on the ground that a caller must be ready for that. One is
// not: the `tee` of Rust's coreutils, Ubuntu's since 25.10, takes any error for
// a full pipe and stops the program ("2nd pipe should have enough spare").

static dword_t do_tee(fd_t in_no, fd_t out_no, uint64_t count, dword_t flags) {
    if (flags & ~(SPLICE_F_MOVE_ | SPLICE_F_NONBLOCK_ | SPLICE_F_MORE_ | SPLICE_F_GIFT_))
        return _EINVAL;
    if (count == 0)
        return 0;
    struct fd *in_fd = f_get_io(in_no);
    struct fd *out_fd = f_get_io(out_no);
    if (in_fd == NULL || out_fd == NULL)
        return _EBADF;
    if ((fd_getflags(in_fd) & O_ACCMODE_) == O_WRONLY_ || (fd_getflags(out_fd) & O_ACCMODE_) == O_RDONLY_)
        return _EBADF;
    if (!S_ISFIFO(in_fd->type) || !S_ISFIFO(out_fd->type) || same_pipe(in_fd, out_fd))
        return _EINVAL;
    struct fifo_file *in_own = fifo_of(in_fd), *out_own = fifo_of(out_fd);
    if ((in_own == NULL && !pipe_is_host(in_fd)) || (out_own == NULL && !pipe_is_host(out_fd)))
        return _EINVAL;
    // (Linux: either end being O_NONBLOCK makes the whole call so.)
    bool wait = !((flags & SPLICE_F_NONBLOCK_) || ((in_fd->flags | out_fd->flags) & O_NONBLOCK_));

    // A pipe's default size, and Linux duplicates no more than there is.
    size_t size = count < 65536 ? (size_t) count : 65536;
    char *buf = malloc(size);
    if (buf == NULL)
        return _ENOMEM;
    ssize_t res;
    TASK_MAY_BLOCK {
        res = in_own != NULL ? fifo_file_look(in_own, in_fd, buf, size, wait) :
            realfs_pipe_look(in_fd, buf, size, wait);
        // The write takes what fits, and waits only for a pipe with no room.
        if (res > 0 && out_own == NULL) {
            res = realfs_write_waiting(out_fd, buf, (size_t) res, wait);
        } else if (res > 0) {
            ssize_t there = res, went = 0;
            while (went < there) {
                res = put_as_it_was(in_own, (size_t) went, out_fd, buf + went, (size_t) (there - went), NULL,
                        wait && went == 0, wait);
                if (res <= 0)
                    break;
                went += res;
            }
            if (went > 0)
                res = went;
        }
    }
    free(buf);
    return (dword_t) res;
}

dword_t sys_tee(fd_t in_fd, fd_t out_fd, dword_t count, dword_t flags) {
    STRACE("tee(%d, %d, %u, %#x)", in_fd, out_fd, count, flags);
    return do_tee(in_fd, out_fd, count, flags);
}

dword_t sys_tee_guest(fd_t in_fd, fd_t out_fd, uint64_t count, dword_t flags) {
    STRACE("tee(%d, %d, %llu, %#x)", in_fd, out_fd, (unsigned long long) count, flags);
    return do_tee(in_fd, out_fd, count, flags);
}

// copy_file_range(fd_in, off_in, fd_out, off_out, len, flags). off_in/off_out
// are loff_t* (64-bit on both ABIs) or NULL. flags must be 0.
static dword_t do_copy_file_range(fd_t in_fd, guest_addr_t in_off_addr, fd_t out_fd,
        guest_addr_t out_off_addr, uint64_t len, uint_t flags) {
    if (flags != 0)
        return _EINVAL;
    // Unlike sendfile (which legitimately targets a socket as out_fd, and
    // shares fd_copy_range below), Linux's copy_file_range requires both
    // ends to be regular files and rejects anything else -- including
    // sockets and pipes -- with EINVAL before touching either fd, confirmed
    // against real Linux. fd_copy_range has no such check, so falling
    // through here for a socket would reach a genuine blocking read() with
    // none of sys_recvfrom's signal-interruptible wrapping. stress-ng
    // --sockabuse calls copy_file_range on a connected socket pair
    // expecting exactly this EINVAL; getting past this check instead hung
    // that thread forever (nothing else ever writes to the socket) in a
    // read() no signal could interrupt, wedging the whole stress-ng run.
    struct fd *in_f = f_get_io(in_fd);
    struct fd *out_f = f_get_io(out_fd);
    if (in_f == NULL || out_f == NULL)
        return _EBADF;
    // Linux's order, which matters because each errno tells the caller a
    // different thing: a directory is EISDIR (it named the wrong object), an
    // O_APPEND output is EBADF (the fd cannot honour an offset, so writing at
    // the requested one would put the bytes somewhere else -- which is what
    // happened, silently), and only then is anything else EINVAL.
    if (S_ISDIR(in_f->type) || S_ISDIR(out_f->type))
        return _EISDIR;
    if (out_f->flags & O_APPEND_)
        return _EBADF;
    if (!S_ISREG(in_f->type) || !S_ISREG(out_f->type))
        return _EINVAL;
    // Its filesystem copies nothing, and it is never the other one's.
    if (memfd_secret_fd_is(in_f) != memfd_secret_fd_is(out_f))
        return _EXDEV;
    off_t_ in_off = 0, out_off = 0;
    off_t_ *in_ptr = NULL, *out_ptr = NULL;
    if (in_off_addr != 0) {
        if (user_get(in_off_addr, in_off))
            return _EFAULT;
        in_ptr = &in_off;
    }
    if (out_off_addr != 0) {
        if (user_get(out_off_addr, out_off))
            return _EFAULT;
        out_ptr = &out_off;
    }
    // A negative offset is EOVERFLOW, not EINVAL: Linux distinguishes "this
    // offset cannot be represented" from "these arguments do not go together".
    if ((in_ptr != NULL && in_off < 0) || (out_ptr != NULL && out_off < 0))
        return _EOVERFLOW;
    dword_t res = fd_copy_range(in_fd, in_ptr, out_fd, out_ptr, len, true);
    if ((sdword_t) res >= 0) {
        if (in_ptr != NULL && user_put(in_off_addr, in_off))
            return _EFAULT;
        if (out_ptr != NULL && user_put(out_off_addr, out_off))
            return _EFAULT;
    }
    return res;
}

dword_t sys_copy_file_range(fd_t in_fd, addr_t in_off, fd_t out_fd, addr_t out_off,
        dword_t len, uint_t flags) {
    STRACE("copy_file_range(%d, 0x%x, %d, 0x%x, %d, %#x)", in_fd, in_off, out_fd, out_off, len, flags);
    return do_copy_file_range(in_fd, in_off, out_fd, out_off, len, flags);
}
dword_t sys_copy_file_range_guest(fd_t in_fd, guest_addr_t in_off, fd_t out_fd, guest_addr_t out_off,
        uint64_t len, uint_t flags) {
    STRACE("copy_file_range(%d, 0x%llx, %d, 0x%llx, %llu, %#x)", in_fd,
           (unsigned long long) in_off, out_fd, (unsigned long long) out_off,
           (unsigned long long) len, flags);
    return do_copy_file_range(in_fd, in_off, out_fd, out_off, len, flags);
}
