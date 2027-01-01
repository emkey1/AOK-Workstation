#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>
#include "kernel/calls.h"
#include "kernel/sysctl.h"
#include "fs/fd.h"
#include "fs/fifo.h"
#include "fs/pipe.h"
#include "debug.h"

struct pipe_ahead_bytes {
    lock_t lock;
    char *buf;
    size_t cap;
    size_t start, size;
};

ssize_t pipe_ahead_read(struct pipe_ahead *ahead, int real_fd, void *buf, size_t size) {
    atomic_fetch_add(&ahead->reading, 1);
    struct pipe_ahead_bytes *bytes = atomic_load(&ahead->bytes);
    if (bytes == NULL) {
        ssize_t res = read(real_fd, buf, size);
        int err = errno;
        atomic_fetch_sub(&ahead->reading, 1);
        errno = err;
        return res;
    }
    atomic_fetch_sub(&ahead->reading, 1);

    lock(&bytes->lock, 0);
    size_t n = size < bytes->size ? size : bytes->size;
    if (n > 0) {
        memcpy(buf, bytes->buf + bytes->start, n);
        bytes->start += n;
        bytes->size -= n;
    }
    ssize_t res = (ssize_t) n;
    int err = 0;
    if (n < size) {
        // What was looked at need not be all of a message, and one read gets
        // all of it.
        ssize_t more = read(real_fd, (char *) buf + n, size - n);
        err = errno;
        if (n == 0)
            res = more;
        else if (more > 0)
            res += more;
    }
    unlock(&bytes->lock);
    errno = err;
    return res;
}

ssize_t pipe_ahead_peek(struct pipe_ahead *ahead, int real_fd, void *buf, size_t size, bool *moved) {
    *moved = false;
    struct pipe_ahead_bytes *bytes = atomic_load(&ahead->bytes);
    if (bytes == NULL) {
        struct pipe_ahead_bytes *new = calloc(1, sizeof(*new));
        if (new == NULL) {
            errno = ENOMEM;
            return -1;
        }
        lock_init(&new->lock, "pipe_ahead\0");
        if (atomic_compare_exchange_strong(&ahead->bytes, &bytes, new))
            bytes = new;
        else
            free(new); // another tee made one, and it is in `bytes`
    }
    while (atomic_load(&ahead->reading) != 0)
        sched_yield();

    lock(&bytes->lock, 0);
    ssize_t res = 0;
    int err = 0;
    if (bytes->size < size) {
        // Room for what is there, so that a large count costs nothing.
        int avail = 0;
        size_t want = size - bytes->size;
        if (ioctl(real_fd, FIONREAD, &avail) == 0 && avail > 0 && (size_t) avail < want)
            want = (size_t) avail;
        else if (avail <= 0)
            want = 1; // to be told: nothing yet, or the end
        if (bytes->start + bytes->size + want > bytes->cap) {
            size_t cap = bytes->size + want;
            char *bigger = malloc(cap);
            if (bigger == NULL) {
                unlock(&bytes->lock);
                errno = ENOMEM;
                return -1;
            }
            if (bytes->size > 0)
                memcpy(bigger, bytes->buf + bytes->start, bytes->size);
            free(bytes->buf);
            bytes->buf = bigger;
            bytes->cap = cap;
            bytes->start = 0;
        }
        res = read(real_fd, bytes->buf + bytes->start + bytes->size, want);
        err = errno;
        if (res > 0) {
            bytes->size += (size_t) res;
            *moved = true;
        }
    }
    if (bytes->size > 0) {
        size_t n = size < bytes->size ? size : bytes->size;
        memcpy(buf, bytes->buf + bytes->start, n);
        res = (ssize_t) n;
    }
    unlock(&bytes->lock);
    errno = err;
    return res;
}

size_t pipe_ahead_size(struct pipe_ahead *ahead) {
    struct pipe_ahead_bytes *bytes = atomic_load(&ahead->bytes);
    if (bytes == NULL)
        return 0;
    lock(&bytes->lock, 0);
    size_t size = bytes->size;
    unlock(&bytes->lock);
    return size;
}

void pipe_ahead_destroy(struct pipe_ahead *ahead) {
    struct pipe_ahead_bytes *bytes = atomic_exchange(&ahead->bytes, NULL);
    if (bytes == NULL)
        return;
    free(bytes->buf);
    free(bytes);
}

int pipe_capacity(struct fd *fd) {
    if (!S_ISFIFO(fd->type) || fd->flags & O_PATH_)
        return _EBADF;
    struct fifo_file *fifo = fifo_of(fd);
    if (fifo != NULL)
        return (int) fifo_file_capacity(fifo);
#if defined(__APPLE__)
    // Darwin makes a FIFO out of a pair of unix sockets.
    struct stat stat;
    if (fd->real_fd >= 0 && fstat(fd->real_fd, &stat) == 0 && stat.st_nlink > 0)
        return 8192;
#elif defined(F_GETPIPE_SZ)
    if (fd->real_fd >= 0) {
        int size = fcntl(fd->real_fd, F_GETPIPE_SZ);
        if (size > 0)
            return size;
    }
#endif
    return 65536;
}

int pipe_set_capacity(struct fd *fd, unsigned size) {
    int capacity = pipe_capacity(fd);
    if (capacity < 0)
        return capacity;
    if (size > (1u << 31))
        return _EINVAL;
    struct fifo_file *fifo = fifo_of(fd);
    // The host's holds what it holds: less is to be told that, more is refused.
    if (fifo == NULL)
        return size > (unsigned) capacity ? _EPERM : capacity;
    size_t rounded = 4096;
    while (rounded < size)
        rounded *= 2;
    if (rounded > INT_MAX)
        return _EINVAL;
    if (rounded > (size_t) capacity && rounded > (size_t) sysctl_get(&sysctl_pipe_max_size) &&
            !current_capable(CAP_SYS_RESOURCE_))
        return _EPERM;
    int err = fifo_file_set_capacity(fifo, rounded);
    return err < 0 ? err : (int) rounded;
}

static ssize_t pipe_read(struct fd *fd, void *buf, size_t size) {
    return fifo_file_read(fd->fifo, fd, buf, size);
}

static ssize_t pipe_write(struct fd *fd, const void *buf, size_t size) {
    return fifo_file_write(fd->fifo, fd, buf, size);
}

static int pipe_poll(struct fd *fd) {
    return fifo_file_poll(fd->fifo, fd);
}

static int pipe_close(struct fd *fd) {
    fifo_file_close(fd->fifo, fd);
    fifo_file_free(fd->fifo);
    fd->fifo = NULL;
    return 0;
}

static struct fd *pipe_reopen(struct fd *fd, int flags);

static const struct fd_ops pipe_fdops = {
    .name = "pipe",
    .read = pipe_read,
    .write = pipe_write,
    .poll = pipe_poll,
    .close = pipe_close,
    .reopen = pipe_reopen,
};

bool pipe_fd_is(struct fd *fd) {
    return fd->ops == &pipe_fdops;
}

struct fd *pipe_end_create(struct fifo_file *pipe, qword_t shared_inode, int accmode) {
    struct fd *fd = adhoc_fd_create(&pipe_fdops);
    if (fd == NULL)
        return NULL;
    fd->real_fd = -1;
    // BOTH ENDS SHARE ONE INODE, as they do on Linux -- /proc/<pid>/fd shows
    // the same pipe:[N] at each end, which is how anything reading that file
    // (lsof, a process tree viewer) works out that two descriptors are two
    // ends of the same pipe. adhoc_fd_create hands out a unique inode per fd,
    // which made every end a pipe of its own.
    //
    // kernel/checkpoint.c depends on it for the same reason: it is what says
    // that these descriptors have to come back as one pipe.
    fd->stat.inode = shared_inode;
    // And the direction, which was also left at 0 (O_RDONLY) for both ends.
    // Linux opens the read end O_RDONLY and the write end O_WRONLY, and a
    // guest asking fcntl(F_GETFL) about a pipe it writes to was told it was
    // read-only.
    fd->flags |= (unsigned) accmode & O_ACCMODE_;
    // fd->type as well as stat.mode: it is the field the rest of the kernel
    // asks "what kind of thing is this fd", and it was left 0 here, so a pipe
    // answered "not a fifo, not a directory, not a regular file" to anything
    // that checked -- fallocate on a pipe came back ENODEV instead of ESPIPE.
    fd->type = S_IFIFO;
    // get_pipe_inode: S_IFIFO | S_IRUSR | S_IWUSR, owned by the creator's
    // FILESYSTEM ids. This had 0660 and the real uid, so a setuid program's
    // pipe belonged to the user who ran it. Measured on 6.12 as root after
    // setresuid(-1, 65534, -1): mode 10600, st_uid 65534. Sockets follow the
    // same rule; see sock_fd_adopt.
    fd->stat.mode = S_IFIFO | 0600;
    fd->stat.nlink = 1;
    fd->stat.blksize = PIPE_BUF_;
    fd->stat.uid = current->fsuid;
    fd->stat.gid = current->fsgid;
    fd->stat.ctime = (dword_t)time(NULL);
    fd->fifo = fifo_file_retain(pipe);
    fifo_file_attach(pipe, fd);
    return fd;
}

// open("/proc/self/fd/N"), which /dev/stdin is, of a pipe: a description of its
// own, of whichever end was asked for. It waits for no other end (fifo_open).
static struct fd *pipe_reopen(struct fd *fd, int flags) {
    // Only F_SETFL gives it to one that is opened, as with a FIFO.
    if (flags & O_DIRECT_)
        return ERR_PTR(_EINVAL);
    struct fd *reopened = pipe_end_create(fd->fifo, fd->stat.inode, flags);
    if (reopened == NULL)
        return ERR_PTR(_ENOMEM);
    reopened->stat = fd->stat;
    // generic_reopen_pathless gives it the mount of the one it is made from.
    mount_release(reopened->mount);
    reopened->mount = NULL;
    return reopened;
}

// Both ends of a pipe WITHOUT installing them in the descriptor table, each
// owned by the caller.
int pipe_create_pair(struct fd **read_end, struct fd **write_end,
        qword_t shared_inode) {
    struct fifo_file *pipe = fifo_file_new();
    if (pipe == NULL)
        return _ENOMEM;
    *read_end = pipe_end_create(pipe, shared_inode, O_RDONLY_);
    *write_end = pipe_end_create(pipe, shared_inode, O_WRONLY_);
    fifo_file_free(pipe);
    if (*read_end != NULL && *write_end != NULL)
        return 0;
    if (*read_end != NULL)
        fd_close(*read_end);
    if (*write_end != NULL)
        fd_close(*write_end);
    return _ENOMEM;
}

int_t sys_pipe2(guest_addr_t pipe_addr, int_t flags) {
    STRACE("pipe2(%#llx, %#x)", (unsigned long long) pipe_addr, flags);
    // O_DIRECT is where each machine has it.
    if (current->abi == GUEST_ABI_ARM64)
        flags = (int_t) arm64_open_flags_to_internal((dword_t) flags);
    else if (current->abi == GUEST_ABI_PPC64)
        flags = (int_t) ppc64_open_flags_to_internal((dword_t) flags);
    if (flags & ~(O_CLOEXEC_|O_NONBLOCK_|O_DIRECT_)) {
        FIXME("unsupported pipe2 flags %#x from %s[%d]", flags & ~(O_CLOEXEC_|O_NONBLOCK_|O_DIRECT_), current->comm, current->pid);
        return _EINVAL;
    }

    struct fd *ends[2];
    int err = pipe_create_pair(&ends[0], &ends[1], adhoc_next_inode());
    if (err < 0)
        return err;
    // The end that is written to makes packets, and it alone says so.
    ends[1]->flags |= flags & O_DIRECT_;
    // (f_install closes what it cannot install.)
    int fp[2];
    fp[0] = f_install(ends[0], flags);
    if (fp[0] < 0) {
        fd_close(ends[1]);
        return fp[0];
    }
    fp[1] = f_install(ends[1], flags);
    if (fp[1] < 0) {
        f_close(fp[0]);
        return fp[1];
    }
    if (user_put(pipe_addr, fp)) {
        f_close(fp[1]);
        f_close(fp[0]);
        return _EFAULT;
    }
    STRACE(" [%d %d]", fp[0], fp[1]);
    return 0;
}

int_t sys_pipe(guest_addr_t pipe_addr) {
    return sys_pipe2(pipe_addr, 0);
}
