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

// Bytes that belong together: a packet's, or any number that are in none.
struct fifo_run {
    uint32_t len;
    uint32_t packet;
};

struct fifo_file {
    lock_t lock;        // protects everything down to `fds`
    cond_t readable;    // blocked readers, and the open rendezvous
    cond_t writable;    // blocked writers
    char *buf;          // ring buffer, allocated lazily on first write
    size_t cap;         // what `buf` holds, which grows up to `limit`
    size_t limit;       // what F_SETPIPE_SZ says the pipe holds
    _Atomic size_t size; // bytes currently buffered (also read unlocked, as a hint)
    size_t start;       // ring read position
    // What the buffer is made of, if there are packets in it: runs[runs_at] is the
    // first of `n_runs`. With none, all of it is plain.
    struct fifo_run *runs;
    size_t runs_at, n_runs, runs_room;
    size_t padding;     // the room packets take beyond their bytes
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
    free(fifo->runs);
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

// The room that is taken, and that is left.
static size_t fifo_used(struct fifo_file *fifo) {
    return fifo->size + fifo->padding;
}
static size_t fifo_room(struct fifo_file *fifo) {
    size_t used = fifo_used(fifo);
    return used < fifo->limit ? fifo->limit - used : 0;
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
    if (fifo->waiting_writers == 0 || fifo_room(fifo) < fifo->writers_need)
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

// Room to note two more runs: what is there, and a packet after it.
static int fifo_reserve_runs_locked(struct fifo_file *fifo) {
    if (fifo->runs_at + fifo->n_runs + 2 <= fifo->runs_room)
        return 0;
    if (fifo->runs_at >= fifo->runs_room / 2 && fifo->runs_at >= 2) {
        memmove(fifo->runs, fifo->runs + fifo->runs_at, fifo->n_runs * sizeof(*fifo->runs));
        fifo->runs_at = 0;
        return 0;
    }
    size_t room = fifo->runs_room != 0 ? fifo->runs_room * 2 : 32;
    struct fifo_run *runs = realloc(fifo->runs, room * sizeof(*runs));
    if (runs == NULL)
        return _ENOMEM;
    fifo->runs = runs;
    fifo->runs_room = room;
    return 0;
}

static struct fifo_run *fifo_last_run(struct fifo_file *fifo) {
    return fifo->n_runs != 0 ? &fifo->runs[fifo->runs_at + fifo->n_runs - 1] : NULL;
}

static void fifo_add_run_locked(struct fifo_file *fifo, size_t n, bool packet) {
    fifo->runs[fifo->runs_at + fifo->n_runs++] = (struct fifo_run) {(uint32_t) n, packet};
}

// Say what the `n` bytes about to be appended are. The room for that is reserved.
static void fifo_note_locked(struct fifo_file *fifo, size_t n, bool packet) {
    struct fifo_run *last = fifo_last_run(fifo);
    if (packet) {
        if (last == NULL && fifo->size != 0)
            fifo_add_run_locked(fifo, fifo->size, false);
        fifo_add_run_locked(fifo, n, true);
        fifo->padding += PIPE_BUF_ - n;
    } else if (last != NULL && !last->packet) {
        last->len += (uint32_t) n;
    } else if (last != NULL) {
        fifo_add_run_locked(fifo, n, false);
    }
}

// The first `n` bytes are gone.
static void fifo_drop_locked(struct fifo_file *fifo, size_t n) {
    fifo->start = (fifo->start + n) % fifo->cap;
    fifo->size -= n;
    while (n > 0 && fifo->n_runs != 0) {
        struct fifo_run *run = &fifo->runs[fifo->runs_at];
        size_t of_it = n < run->len ? n : run->len;
        run->len -= (uint32_t) of_it;
        n -= of_it;
        if (run->packet)
            fifo->padding += of_it;
        if (run->len == 0) {
            if (run->packet)
                fifo->padding -= PIPE_BUF_;
            fifo->runs_at++;
            fifo->n_runs--;
        }
    }
    // Few pages are ever touched by a pipe that is kept nearly empty.
    if (fifo->size == 0)
        fifo->start = fifo->runs_at = 0;
}

// What a read of `want` bytes gets, and how many it takes: up to the end of the
// first packet, all of which goes.
static size_t fifo_read_size_locked(struct fifo_file *fifo, size_t want, size_t *takes) {
    size_t n = 0, end = 0;
    for (size_t i = 0; i < fifo->n_runs && n < want; i++) {
        struct fifo_run *run = &fifo->runs[fifo->runs_at + i];
        size_t of_it = want - n < run->len ? want - n : run->len;
        n += of_it;
        end += run->packet ? run->len : of_it;
        if (run->packet)
            break;
    }
    if (fifo->n_runs == 0)
        n = end = want < fifo->size ? want : fifo->size;
    *takes = end;
    return n;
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

// `packets` true is read(2)'s: no further than the end of one.
static ssize_t fifo_file_get(struct fifo_file *fifo, struct fd *fd, void *buf, size_t bufsize,
        bool take, bool wait, bool packets) {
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
    size_t n = bufsize < fifo->size ? bufsize : fifo->size, takes = n;
    if (packets && fifo->n_runs != 0)
        n = fifo_read_size_locked(fifo, bufsize, &takes);
    fifo_copy_locked(fifo, buf, n);
    bool polled = false;
    if (take) {
        size_t room = fifo_room(fifo);
        fifo_drop_locked(fifo, takes);
        fifo_wake_writers_locked(fifo);
        // To a poll there is room once there is a page of it, as on Linux.
        polled = room < PIPE_BUF_ && fifo_room(fifo) >= PIPE_BUF_ && fifo_polled_locked(fifo);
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
    return fifo_file_get(fifo, fd, buf, bufsize, true, true, true);
}

ssize_t fifo_file_look(struct fifo_file *fifo, struct fd *fd, void *buf, size_t bufsize, bool wait) {
    return fifo_file_get(fifo, fd, buf, bufsize, false, wait, false);
}

ssize_t fifo_file_take(struct fifo_file *fifo, struct fd *fd, void *buf, size_t bufsize) {
    return fifo_file_get(fifo, fd, buf, bufsize, true, false, false);
}

// `buf` NULL is a write of nothing, to be told of the room for it. `all` false
// is content with part. `packets` true puts it in as those.
static ssize_t fifo_file_add(struct fifo_file *fifo, struct fd *fd, const void *buf, size_t bufsize,
        bool wait, bool all, bool packets) {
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
        size_t need = left < PIPE_BUF_ && !packets ? left : PIPE_BUF_;
        size_t space = fifo_room(fifo);
        bool packet = packets;
        if (packets && all && written == 0 && fifo->size != 0) {
            // As Linux has it, what is over a whole number of pages goes into the
            // page before it if that is plain and has the room, and is plain too.
            struct fifo_run *last = fifo_last_run(fifo);
            size_t over = bufsize % PIPE_BUF_, before = last != NULL ? last->len : fifo->size;
            before = (before - 1) % PIPE_BUF_ + 1;
            if (over != 0 && over <= space && before + over <= PIPE_BUF_ && (last == NULL || !last->packet)) {
                packet = false;
                need = left = over;
            }
        }
        if (space >= need) {
            size_t n = left <= space ? left : space & ~(size_t) (PIPE_BUF_ - 1);
            if (packet && n > PIPE_BUF_)
                n = PIPE_BUF_;
            if (buf == NULL) {
                written = n;
                break;
            }
            if ((err = fifo_grow_locked(fifo, fifo->size + n)) < 0)
                break;
            if (packet || fifo->n_runs != 0) {
                if ((err = fifo_reserve_runs_locked(fifo)) < 0)
                    break;
                fifo_note_locked(fifo, n, packet);
            }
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
            if (fifo_room(fifo) >= need || fifo->readers == 0)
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
    return fifo_file_add(fifo, fd, buf, bufsize, true, true, (fd->flags & O_DIRECT_) != 0);
}

ssize_t fifo_file_put(struct fifo_file *fifo, struct fd *fd, const void *buf, size_t bufsize, bool wait) {
    return fifo_file_add(fifo, fd, buf, bufsize, wait, false, false);
}

ssize_t fifo_file_put_packet(struct fifo_file *fifo, struct fd *fd, const void *buf, size_t bufsize, bool wait) {
    return fifo_file_add(fifo, fd, buf, bufsize, wait, false, true);
}

size_t fifo_file_run(struct fifo_file *fifo, size_t offset, bool *packet) {
    *packet = false;
    size_t left = SIZE_MAX;
    lock_brief(&fifo->lock, 0);
    for (size_t i = 0; i < fifo->n_runs; i++) {
        struct fifo_run *run = &fifo->runs[fifo->runs_at + i];
        if (offset < run->len) {
            *packet = run->packet;
            left = run->len - offset;
            break;
        }
        offset -= run->len;
    }
    unlock(&fifo->lock);
    return left;
}

ssize_t fifo_file_room(struct fifo_file *fifo, struct fd *fd, bool wait) {
    return fifo_file_add(fifo, fd, NULL, SSIZE_MAX, wait, false, false);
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
        if (fifo_room(fifo) >= PIPE_BUF_)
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
    if (limit < fifo_used(fifo)) {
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

// How many runs, the runs (none: all of it plain), and the bytes.
char *fifo_file_save(struct fifo_file *fifo, size_t *len) {
    *len = 0;
    lock_brief(&fifo->lock, 0);
    char *out = NULL;
    uint32_t n_runs = (uint32_t) fifo->n_runs;
    size_t of_runs = n_runs * sizeof(struct fifo_run), all = sizeof(n_runs) + of_runs + fifo->size;
    if (fifo->size > 0 && (out = malloc(all)) != NULL) {
        memcpy(out, &n_runs, sizeof(n_runs));
        if (n_runs != 0)
            memcpy(out + sizeof(n_runs), fifo->runs + fifo->runs_at, of_runs);
        fifo_copy_locked(fifo, out + sizeof(n_runs) + of_runs, fifo->size);
        *len = all;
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

static int fifo_file_refill(struct fifo_file *fifo, const struct fifo_run *runs, uint32_t n_runs,
        const char *buf, size_t len) {
    if (len == 0)
        return 0;
    lock_brief(&fifo->lock, 0);
    size_t used = fifo_used(fifo) + len;
    for (uint32_t i = 0; i < n_runs; i++)
        used += runs[i].packet ? PIPE_BUF_ - runs[i].len : 0;
    // It may hold more than a pipe does until told to: one made to by
    // F_SETPIPE_SZ, or a program's own state (ckpt_dispatch_native).
    size_t limit = fifo->limit;
    while (limit < used)
        limit *= 2;
    fifo->limit = limit;
    int err = fifo_grow_locked(fifo, fifo->size + len);
    for (uint32_t i = 0; i < n_runs && err == 0; i++) {
        if ((err = fifo_reserve_runs_locked(fifo)) < 0)
            break;
        fifo_note_locked(fifo, runs[i].len, runs[i].packet);
        fifo_append_locked(fifo, buf, runs[i].len);
        buf += runs[i].len;
        len -= runs[i].len;
    }
    if (err == 0) {
        fifo_append_locked(fifo, buf, len);
        notify(&fifo->readable);
    }
    unlock(&fifo->lock);
    if (err == 0)
        fifo_file_wake_pollers(fifo, POLL_READ);
    return err;
}

int fifo_file_prime(struct fifo_file *fifo, const char *buf, size_t len) {
    return fifo_file_refill(fifo, NULL, 0, buf, len);
}

int fifo_file_load(struct fifo_file *fifo, const char *saved, size_t len) {
    uint32_t n_runs;
    if (len < sizeof(n_runs))
        return _EINVAL;
    memcpy(&n_runs, saved, sizeof(n_runs));
    saved += sizeof(n_runs);
    len -= sizeof(n_runs);
    if (n_runs > len / sizeof(struct fifo_run))
        return _EINVAL;
    struct fifo_run *runs = NULL;
    if (n_runs != 0) {
        size_t size = n_runs * sizeof(*runs), bytes = 0;
        if ((runs = malloc(size)) == NULL)
            return _ENOMEM;
        memcpy(runs, saved, size);
        saved += size;
        len -= size;
        for (uint32_t i = 0; i < n_runs; i++) {
            if (runs[i].len == 0 || (runs[i].packet && runs[i].len > PIPE_BUF_))
                bytes = SIZE_MAX / 2;
            bytes += runs[i].len;
        }
        if (bytes != len) {
            free(runs);
            return _EINVAL;
        }
    }
    int err = fifo_file_refill(fifo, runs, n_runs, saved, len);
    free(runs);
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
