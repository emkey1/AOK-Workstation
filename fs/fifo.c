#include <limits.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "fs/fifo.h"
#include "fs/fd.h"
#include "fs/poll.h"
#include "kernel/errno.h"
#include "kernel/fs.h"
#include "kernel/signal.h"
#include "kernel/task.h"
#include "util/list.h"
#include "util/sync.h"
#include "util/wait_spin.h"

// Linux's default pipe capacity is 16 pages; match it. Allocated on first write
// so an idle FIFO (e.g. /run/initctl sitting open) costs almost nothing.
#define FIFO_FILE_CAPACITY (64 * 1024)

struct fifo_file {
    lock_t lock;        // protects everything down to `fds`
    cond_t readable;    // blocked readers, and the open rendezvous
    cond_t writable;    // blocked writers
    char *buf;          // ring buffer, allocated lazily on first write
    size_t cap;         // what `buf` holds, which grows up to `limit`
    size_t limit;       // what F_SETPIPE_SZ says the pipe holds
    _Atomic size_t size; // bytes currently buffered (also read unlocked, as a hint)
    size_t start;       // ring read position
    _Atomic unsigned readers; // currently-open read ends
    _Atomic unsigned writers; // currently-open write ends
    // Writers ever attached, Linux's w_counter: a read end is hung up only
    // once a writer that came after its open has gone (fd->fifo_version).
    unsigned w_counter;
    unsigned r_counter; // and readers, for a writer's open that waits for one
    unsigned waiting_readers;
    unsigned waiting_writers;
    size_t writers_need; // the least room any waiting writer can use
    atomic_uint refs;   // fifo_file_retain

    // The fd list is iterated to wake pollers, holding fds_lock, so that the
    // wake (which takes poll locks) never runs under ->lock: a poll takes
    // ->lock with its own held. Changed holding both, so that either will do to
    // look at it. fds_lock is the outer.
    lock_t fds_lock;
    struct list fds;
};

struct fifo_file *fifo_file_new(void) {
    struct fifo_file *fifo = calloc(1, sizeof(struct fifo_file));
    if (fifo == NULL)
        return NULL;
    lock_init(&fifo->lock, "fifo_file\0");
    lock_init(&fifo->fds_lock, "fifo_file_fds\0");
    cond_init(&fifo->readable);
    cond_init(&fifo->writable);
    fifo->limit = FIFO_FILE_CAPACITY;
    fifo->writers_need = SIZE_MAX;
    atomic_init(&fifo->refs, 1);
    list_init(&fifo->fds);
    return fifo;
}

struct fifo_file *fifo_file_retain(struct fifo_file *fifo) {
    atomic_fetch_add_explicit(&fifo->refs, 1, memory_order_relaxed);
    return fifo;
}

void fifo_file_free(struct fifo_file *fifo) {
    if (fifo == NULL || atomic_fetch_sub_explicit(&fifo->refs, 1, memory_order_acq_rel) != 1)
        return;
    cond_destroy(&fifo->readable);
    cond_destroy(&fifo->writable);
    free(fifo->buf);
    free(fifo);
}

static bool fifo_fd_is_reader(struct fd *fd) {
    unsigned acc = fd->flags & O_ACCMODE_;
    return acc == O_RDONLY_ || acc == O_RDWR_;
}
static bool fifo_fd_is_writer(struct fd *fd) {
    unsigned acc = fd->flags & O_ACCMODE_;
    return acc == O_WRONLY_ || acc == O_RDWR_;
}

// Whether any of the ends that `events` concerns is being polled. With ->lock
// held, by which a poll that is starting has either added itself already or
// has yet to ask fifo_file_poll, and will see what has just changed.
static bool fifo_polled_locked(struct fifo_file *fifo) {
    struct fd *fd;
    list_for_each_entry(&fifo->fds, fd, fifo_other_fds) {
        if (__atomic_load_n(&fd->poll_fds.next, __ATOMIC_RELAXED) != &fd->poll_fds)
            return true;
    }
    return false;
}

// Wake any poll/select/epoll waiting on this fifo's fds. Called without ->lock.
static void fifo_file_wake_pollers(struct fifo_file *fifo, int events) {
    struct fd *fd;
    lock(&fifo->fds_lock, 0);
    list_for_each_entry(&fifo->fds, fd, fifo_other_fds) {
        int its = (fifo_fd_is_reader(fd) ? events & (POLL_READ | POLL_HUP) : 0) |
            (fifo_fd_is_writer(fd) ? events & (POLL_WRITE | POLL_ERR) : 0);
        if (its != 0)
            poll_wakeup(fd, its);
    }
    unlock(&fifo->fds_lock);
}

// Room for more, for those who wait for it.
static void fifo_wake_writers_locked(struct fifo_file *fifo) {
    if (fifo->waiting_writers == 0 || fifo->limit - fifo->size < fifo->writers_need)
        return;
    fifo->writers_need = SIZE_MAX;
    notify(&fifo->writable);
}

// One waiting reader, who passes it on if there is more than it takes: with
// many at one pipe (a make's jobserver) all but one would be woken for nothing.
static void fifo_wake_reader_locked(struct fifo_file *fifo) {
    if (fifo->waiting_readers != 0 && fifo->size != 0)
        notify_once(&fifo->readable);
}

// Make the ring hold `want` or as near as `limit` allows. The bytes in it stay.
static int fifo_grow_locked(struct fifo_file *fifo, size_t want) {
    if (want <= fifo->cap)
        return 0;
    size_t cap = fifo->cap != 0 ? fifo->cap : FIFO_FILE_CAPACITY;
    while (cap < want)
        cap *= 2;
    if (cap > fifo->limit)
        cap = fifo->limit;
    if (cap <= fifo->cap)
        return 0;
    char *buf = malloc(cap);
    if (buf == NULL)
        return _ENOMEM;
    size_t size = fifo->size;
    if (size > 0) {
        size_t first = fifo->cap - fifo->start;
        if (first > size)
            first = size;
        memcpy(buf, fifo->buf + fifo->start, first);
        memcpy(buf + first, fifo->buf, size - first);
    }
    free(fifo->buf);
    fifo->buf = buf;
    fifo->cap = cap;
    fifo->start = 0;
    return 0;
}

static void fifo_append_locked(struct fifo_file *fifo, const char *buf, size_t n) {
    size_t end = (fifo->start + fifo->size) % fifo->cap;
    size_t first = fifo->cap - end;
    if (first > n)
        first = n;
    memcpy(fifo->buf + end, buf, first);
    memcpy(fifo->buf, buf + first, n - first);
    fifo->size += n;
}

static void fifo_copy_locked(struct fifo_file *fifo, char *buf, size_t n) {
    size_t first = fifo->cap - fifo->start;
    if (first > n)
        first = n;
    memcpy(buf, fifo->buf + fifo->start, first);
    memcpy(buf + first, fifo->buf, n - first);
}

// Count fd as a reader and/or writer (per fd->flags), waiting for nobody.
void fifo_file_attach(struct fifo_file *fifo, struct fd *fd) {
    lock(&fifo->fds_lock, 0);
    lock_brief(&fifo->lock, 0);
    // See fifo_version: pinned only when no writer is there yet.
    fd->fifo_version = fifo->writers == 0 ? fifo->w_counter : fifo->w_counter - 1;
    if (fifo_fd_is_reader(fd))
        fifo->readers++, fifo->r_counter++;
    if (fifo_fd_is_writer(fd))
        fifo->writers++, fifo->w_counter++;
    list_add(&fifo->fds, &fd->fifo_other_fds);
    notify(&fifo->readable); // a newly-arrived peer may complete a rendezvous
    bool polled = fifo_polled_locked(fifo);
    unlock(&fifo->lock);
    unlock(&fifo->fds_lock);
    if (polled)
        fifo_file_wake_pollers(fifo, POLL_READ | POLL_WRITE);
}

int fifo_file_open(struct fifo_file *fifo, struct fd *fd) {
    bool reader = fifo_fd_is_reader(fd);
    bool writer = fifo_fd_is_writer(fd);

    lock_brief(&fifo->lock, 0);
    // POSIX: O_WRONLY|O_NONBLOCK on a FIFO with no reader present fails ENXIO.
    if (writer && !reader && (fd->flags & O_NONBLOCK_) && fifo->readers == 0) {
        unlock(&fifo->lock);
        return _ENXIO;
    }
    unsigned r_version = fifo->readers == 0 ? fifo->r_counter : fifo->r_counter - 1;
    unlock(&fifo->lock);
    fifo_file_attach(fifo, fd);

    // Rendezvous: a blocking open waits for the opposite end to appear, and one
    // that has closed again meanwhile will do, as on Linux. O_RDWR is its own
    // peer and never blocks.
    int err = 0;
    if (!(fd->flags & O_NONBLOCK_) && reader != writer) {
        lock_brief(&fifo->lock, 0);
        while (reader ? fifo->w_counter == fd->fifo_version : fifo->r_counter == r_version)
            if (wait_for_blocked(&fifo->readable, &fifo->lock, NULL)) {
                // (A reader's wake may have come here instead.)
                fifo_wake_reader_locked(fifo);
                err = _EINTR;
                break;
            }
        unlock(&fifo->lock);
    }
    if (err < 0)
        fifo_file_close(fifo, fd); // undo the attach above
    return err;
}

void fifo_file_close(struct fifo_file *fifo, struct fd *fd) {
    lock(&fifo->fds_lock, 0);
    if (list_null(&fd->fifo_other_fds)) {
        unlock(&fifo->fds_lock);
        return; // never attached (e.g. a failed ENXIO open) -- nothing to undo
    }
    lock_brief(&fifo->lock, 0);
    list_remove(&fd->fifo_other_fds);
    int events = 0;
    if (fifo_fd_is_reader(fd) && --fifo->readers == 0)
        events |= POLL_WRITE | POLL_ERR;
    if (fifo_fd_is_writer(fd) && --fifo->writers == 0)
        events |= POLL_READ | POLL_HUP;
    // Wake blocked peers: readers see EOF once writers hit 0, writers get EPIPE
    // once readers hit 0.
    if (events != 0) {
        notify(&fifo->readable);
        notify(&fifo->writable);
    }
    bool polled = events != 0 && fifo_polled_locked(fifo);
    unlock(&fifo->lock);
    unlock(&fifo->fds_lock);
    if (polled)
        fifo_file_wake_pollers(fifo, events);
}

// Before sleeping, look for a little while (util/wait_spin.h): the other end is
// likely at work on it. Called and returns with ->lock held; true if there is
// reason to look again.
static bool fifo_spin(struct fifo_file *fifo, size_t need) {
    struct wait_spin spin;
    if (!wait_spin_begin(&spin))
        return false;
    unlock(&fifo->lock);
    bool got;
    do {
        got = need == 0 ? atomic_load_explicit(&fifo->size, memory_order_relaxed) != 0 ||
                atomic_load_explicit(&fifo->writers, memory_order_relaxed) == 0 :
            atomic_load_explicit(&fifo->size, memory_order_relaxed) + need <= FIFO_FILE_CAPACITY ||
                atomic_load_explicit(&fifo->readers, memory_order_relaxed) == 0;
    } while (!got && wait_spin_more(&spin));
    wait_spin_end(got);
    lock_brief(&fifo->lock, 0);
    return got;
}

static ssize_t fifo_file_get(struct fifo_file *fifo, struct fd *fd, void *buf, size_t bufsize,
        bool take, bool wait) {
    if (!fifo_fd_is_reader(fd))
        return _EBADF;
    if (bufsize == 0)
        return 0;
    ssize_t err = 0;
    bool spun = false;
    lock_brief(&fifo->lock, 0);
    while (fifo->size == 0) {
        if (fifo->writers == 0) // empty and no writers => end of file
            goto out;
        if (!wait || (fd->flags & O_NONBLOCK_)) {
            err = _EAGAIN;
            goto out;
        }
        if (!spun) {
            spun = true;
            if (fifo_spin(fifo, 0))
                continue;
            if (fifo->size != 0 || fifo->writers == 0)
                continue;
        }
        fifo->waiting_readers++;
        int res = wait_for_blocked(&fifo->readable, &fifo->lock, NULL);
        fifo->waiting_readers--;
        if (res) {
            // The wake for bytes that came just now may have been this one's.
            fifo_wake_reader_locked(fifo);
            err = _EINTR;
            goto out;
        }
    }
    size_t size = fifo->size;
    size_t n = bufsize < size ? bufsize : size;
    fifo_copy_locked(fifo, buf, n);
    bool polled = false;
    if (take) {
        size_t room = fifo->limit - size;
        fifo->start = (fifo->start + n) % fifo->cap;
        fifo->size = size - n;
        // Few pages are ever touched by a pipe that is kept nearly empty.
        if (n == size)
            fifo->start = 0;
        fifo_wake_writers_locked(fifo);
        // To a poll there is room once there is a page of it, as on Linux.
        polled = room < PIPE_BUF_ && room + n >= PIPE_BUF_ && fifo_polled_locked(fifo);
    }
    fifo_wake_reader_locked(fifo);
    unlock(&fifo->lock);
    if (polled)
        fifo_file_wake_pollers(fifo, POLL_WRITE);
    return (ssize_t) n;

out:
    unlock(&fifo->lock);
    return err;
}

ssize_t fifo_file_read(struct fifo_file *fifo, struct fd *fd, void *buf, size_t bufsize) {
    return fifo_file_get(fifo, fd, buf, bufsize, true, true);
}

ssize_t fifo_file_look(struct fifo_file *fifo, struct fd *fd, void *buf, size_t bufsize, bool wait) {
    return fifo_file_get(fifo, fd, buf, bufsize, false, wait);
}

ssize_t fifo_file_take(struct fifo_file *fifo, struct fd *fd, void *buf, size_t bufsize) {
    return fifo_file_get(fifo, fd, buf, bufsize, true, false);
}

// `buf` NULL is a write of nothing, to be told of the room for it. `all` false
// is content with part.
static ssize_t fifo_file_add(struct fifo_file *fifo, struct fd *fd, const void *buf, size_t bufsize,
        bool wait, bool all) {
    if (!fifo_fd_is_writer(fd))
        return _EBADF;
    if (bufsize == 0)
        return 0;
    size_t written = 0;
    ssize_t err = 0;
    bool spun = false;
    lock_brief(&fifo->lock, 0);
    for (;;) {
        if (fifo->readers == 0) {
            err = _EPIPE;
            break;
        }
        // POSIX and Linux guarantee a write of at most PIPE_BUF is ATOMIC:
        // with insufficient room it writes nothing at all and blocks (or
        // returns EAGAIN), rather than putting in what fits. That guarantee
        // is the entire reason several processes may share one FIFO for log
        // lines or records -- a partial write splits a record and the next
        // writer's bytes land in the middle of it. A write LARGER than
        // PIPE_BUF goes in as there is room, a page or more at a time.
        size_t left = bufsize - written;
        size_t need = left < PIPE_BUF_ ? left : PIPE_BUF_;
        size_t space = fifo->limit - fifo->size;
        if (space >= need) {
            size_t n = left <= space ? left : space & ~(size_t) (PIPE_BUF_ - 1);
            if (buf == NULL) {
                written = n;
                break;
            }
            if ((err = fifo_grow_locked(fifo, fifo->size + n)) < 0)
                break;
            fifo_append_locked(fifo, (const char *) buf + written, n);
            written += n;
            fifo_wake_reader_locked(fifo);
            // (Each write is news to an edge-triggered poll, as on Linux.)
            if (fifo_polled_locked(fifo)) {
                unlock(&fifo->lock);
                fifo_file_wake_pollers(fifo, POLL_READ);
                if (written == bufsize || !all)
                    return (ssize_t) written;
                lock_brief(&fifo->lock, 0);
            } else if (written == bufsize || !all) {
                break;
            }
            continue;
        }
        // Buffer full: block for a reader to drain it (or fail if O_NONBLOCK).
        if (!wait || (fd->flags & O_NONBLOCK_)) {
            err = _EAGAIN;
            break;
        }
        if (!spun) {
            spun = true;
            if (fifo->limit == FIFO_FILE_CAPACITY && fifo_spin(fifo, need))
                continue;
            if (fifo->limit - fifo->size >= need || fifo->readers == 0)
                continue;
        }
        if (need < fifo->writers_need)
            fifo->writers_need = need;
        fifo->waiting_writers++;
        int res = wait_for_blocked(&fifo->writable, &fifo->lock, NULL);
        fifo->waiting_writers--;
        if (res) {
            err = _EINTR;
            break;
        }
        // Having slept once it has the other end's pace.
        spun = false;
    }
    unlock(&fifo->lock);
    // (The signal also when part was written, and that is what is returned.)
    if (err == _EPIPE)
        send_signal(current, SIGPIPE_, SIGINFO_NIL);
    return written > 0 ? (ssize_t) written : err;
}

ssize_t fifo_file_write(struct fifo_file *fifo, struct fd *fd, const void *buf, size_t bufsize) {
    return fifo_file_add(fifo, fd, buf, bufsize, true, true);
}

ssize_t fifo_file_put(struct fifo_file *fifo, struct fd *fd, const void *buf, size_t bufsize, bool wait) {
    return fifo_file_add(fifo, fd, buf, bufsize, wait, false);
}

ssize_t fifo_file_room(struct fifo_file *fifo, struct fd *fd, bool wait) {
    return fifo_file_add(fifo, fd, NULL, SSIZE_MAX, wait, false);
}

int fifo_file_poll(struct fifo_file *fifo, struct fd *fd) {
    lock_brief(&fifo->lock, 0);
    int types = 0;
    if (fifo_fd_is_reader(fd)) {
        if (fifo->size > 0)
            types |= POLL_READ;
        // End of file: POLLHUP, and POLLIN only with bytes left, as Linux
        // has it -- and only once a writer this open did not precede has
        // gone, so a reader opened O_NONBLOCK before any writer is not told
        // of a hangup that never happened.
        if (fifo->writers == 0 && fd->fifo_version != fifo->w_counter)
            types |= POLL_HUP;
    }
    if (fifo_fd_is_writer(fd)) {
        if (fifo->limit - fifo->size >= PIPE_BUF_)
            types |= POLL_WRITE;
        if (fifo->readers == 0)
            types |= POLL_ERR; // a write would raise EPIPE
    }
    unlock(&fifo->lock);
    return types;
}

size_t fifo_file_capacity(struct fifo_file *fifo) {
    lock_brief(&fifo->lock, 0);
    size_t limit = fifo->limit;
    unlock(&fifo->lock);
    return limit;
}

int fifo_file_set_capacity(struct fifo_file *fifo, size_t limit) {
    int err = 0;
    lock_brief(&fifo->lock, 0);
    size_t was = fifo->limit;
    if (limit < fifo->size) {
        err = _EBUSY;
    } else if (limit < fifo->cap) {
        // The ring holds more than that: a smaller one.
        char *buf = malloc(limit);
        if (buf == NULL) {
            err = _ENOMEM;
        } else {
            fifo_copy_locked(fifo, buf, fifo->size);
            free(fifo->buf);
            fifo->buf = buf;
            fifo->cap = limit;
            fifo->start = 0;
        }
    }
    bool polled = false;
    if (err == 0) {
        fifo->limit = limit;
        fifo_wake_writers_locked(fifo);
        polled = limit > was && fifo_polled_locked(fifo);
    }
    unlock(&fifo->lock);
    if (polled)
        fifo_file_wake_pollers(fifo, POLL_WRITE);
    return err;
}

size_t fifo_file_queued(struct fifo_file *fifo) {
    lock_brief(&fifo->lock, 0);
    size_t n = fifo->size;
    unlock(&fifo->lock);
    return n;
}

char *fifo_file_peek(struct fifo_file *fifo, size_t *len) {
    *len = 0;
    lock_brief(&fifo->lock, 0);
    size_t n = fifo->size;
    char *out = NULL;
    if (n > 0 && (out = malloc(n)) != NULL) {
        fifo_copy_locked(fifo, out, n);
        *len = n;
    }
    unlock(&fifo->lock);
    return out;
}

bool fifo_file_awaits_writer(struct fifo_file *fifo, struct fd *fd) {
    lock_brief(&fifo->lock, 0);
    bool awaits = fd->fifo_version == fifo->w_counter;
    unlock(&fifo->lock);
    return awaits;
}

void fifo_file_had_writer(struct fifo_file *fifo, struct fd *fd) {
    lock_brief(&fifo->lock, 0);
    fd->fifo_version = fifo->w_counter - 1;
    unlock(&fifo->lock);
}

int fifo_file_prime(struct fifo_file *fifo, const char *buf, size_t len) {
    if (len == 0)
        return 0;
    lock_brief(&fifo->lock, 0);
    // It may hold more than a pipe does until told to: one made to by
    // F_SETPIPE_SZ, or a program's own state (ckpt_dispatch_native).
    size_t limit = fifo->limit;
    while (limit < fifo->size + len)
        limit *= 2;
    fifo->limit = limit;
    int err = fifo_grow_locked(fifo, fifo->size + len);
    if (err == 0) {
        fifo_append_locked(fifo, buf, len);
        notify(&fifo->readable);
    }
    unlock(&fifo->lock);
    if (err == 0)
        fifo_file_wake_pollers(fifo, POLL_READ);
    return err;
}

struct fifo_file *named_fifo_of(struct fd *fd) {
    if (!S_ISFIFO(fd->type))
        return NULL;
    struct fifo_file *fifo = tmpfs_fd_fifo(fd);
    if (fifo == NULL)
        fifo = fakefs_fd_fifo(fd);
    return fifo != NULL ? fifo : overlay_fd_fifo(fd);
}

struct fifo_file *fifo_of(struct fd *fd) {
    return fd->fifo != NULL ? fd->fifo : named_fifo_of(fd);
}
