#include <limits.h>
#include "kernel/calls.h"
#include "kernel/pid_ns.h"
#include "kernel/fs.h"
#include "fs/dev.h"
#include "fs/inode.h"
#include "fs/lease.h"
#include "fs/proc.h"
#include "kernel/signal.h"
#include <string.h>

static bool file_locks_overlap(struct file_lock *a, struct file_lock *b) {
    return a->end >= b->start && b->end >= a->start;
}

static bool file_locks_conflict(struct file_lock *a, struct file_lock *b) {
    if (a->owner == b->owner)
        return false;
    if (!file_locks_overlap(a, b))
        return false;
    // write locks are incompatible with other types of locks
    if (a->type == F_WRLCK_ || b->type == F_WRLCK_)
        return true;
    return false;
}

static bool file_locks_adjacent(struct file_lock *a, struct file_lock *b) {
    return a->end == b->start - 1 || b->end == a->start - 1;
}

static bool flock_locks_conflict(struct file_lock *a, struct file_lock *b) {
    if (a->owner == b->owner)
        return false;
    if (a->type == F_WRLCK_ || b->type == F_WRLCK_)
        return true;
    return false;
}

static struct file_lock *file_lock_test(struct inode_data *inode, struct file_lock *request) {
    struct file_lock *lock;
    list_for_each_entry(&inode->posix_locks, lock, locks) {
        if (file_locks_conflict(lock, request))
            return lock;
    }
    return NULL;
}

static struct file_lock *file_lock_copy(struct file_lock *request) {
    struct file_lock *lock = malloc(sizeof(struct file_lock));
    lock->start = request->start;
    lock->end = request->end;
    lock->type = request->type;
    lock->owner = request->owner;
    lock->file = request->file;
    lock->pid = request->pid;
    strncpy(lock->comm, request->comm, 16);
    list_init(&lock->locks);
    return lock;
}

static void file_lock_delete(struct file_lock *lock) {
    list_remove(&lock->locks);
    free(lock);
}

static int file_lock_acquire(struct inode_data *inode, struct file_lock *request) {
    struct file_lock *lock;

    if (request->type != F_UNLCK_) {
        list_for_each_entry(&inode->posix_locks, lock, locks) {
            if (file_locks_conflict(lock, request))
                return _EAGAIN;
        }
    }

    // If the loop above succeeded, the lock can be placed. Now we just need to
    // add it into our existing set of locks. This is complicated because it
    // might need to:
    // - merge with an adjacent or overlapping lock of the same type
    // - override an existing overlapping lock of a different type
    // - split an existing lock into two, if it overlaps just the middle
    // - do any or all of the above at the same time

    bool found_our_locks = false;
    struct file_lock *tmp;
    list_for_each_entry_safe(&inode->posix_locks, lock, tmp, locks) {
        // To speed up looping over all of our locks, the locks are grouped by owner.
        if (!found_our_locks) {
            if (lock->owner != request->owner)
                continue;
            found_our_locks = true;
        } else {
            if (lock->owner != request->owner)
                break;
        }
        assert(lock->owner == request->owner);

        if (request->type == lock->type) {
            if (!file_locks_overlap(lock, request) && !file_locks_adjacent(request, lock))
                continue;
            // merge request with lock
            // extend request until it covers lock, then delete lock
            if (lock->start < request->start)
                request->start = lock->start;
            if (lock->end > request->end)
                request->end = lock->end;
            file_lock_delete(lock);
        } else {
            if (!file_locks_overlap(lock, request))
                continue;
            // request must subtract from the lock
            // the main thing to worry about here is if the lock is larger than
            // the request on both ends, in which case it needs to be split
            // into two locks
            //
            // test cases to think about: request on the top, lock on the bottom
            // ..::'' ''::.. ..::.. ''::'' :::... ...::: '''::: :::''' ::::::

            // every case here has the possibility of reducing the locking on some region
            notify(&inode->posix_unlock);

            if (request->start > lock->start && request->end < lock->end) {
                // lock sticks out on both ends, split
                struct file_lock *lock2 = file_lock_copy(lock);
                // see below for why these can't overflow
                lock->end = request->start - 1;
                lock2->start = request->end + 1;
                list_add_after(&lock->locks, &lock2->locks);
            } else if (request->start <= lock->start && request->end >= lock->end) {
                // lock doesn't stick out at all, so just remove it
                file_lock_delete(lock);
            } else if (lock->start < request->start) {
                // lock sticks out on the start, so move the end down
                assert(lock->end >= request->start);
                // subtract can't overflow since the comparision above would fail if request->start is 0
                lock->end = request->start - 1;
            } else if (lock->end > request->end) {
                // lock sticks out on the end, so move the start up
                assert(lock->start <= request->end);
                // add can't overflow since the comparision above would fail if request->start is OFF_T_MAX
                lock->start = request->end + 1;
            }
        }
    }

    if (request->type != F_UNLCK_) {
        // Among its owner's in the order of the file, which is the order F_GETLK
        // looks through them in: it reports the first in the way, not the first taken.
        struct list *before = &inode->posix_locks;
        found_our_locks = false;
        list_for_each_entry(&inode->posix_locks, lock, locks) {
            if (lock->owner == request->owner)
                found_our_locks = true;
            if (found_our_locks && (lock->owner != request->owner || lock->start > request->start)) {
                before = &lock->locks;
                break;
            }
        }
        struct file_lock *new_lock = file_lock_copy(request);
        list_add_before(before, &new_lock->locks);
    }
    return 0;
}

#define OFF_T_MAX INT64_MAX


// Deadlock detection for F_SETLKW, which had none: two processes each holding
// what the other wants simply waited forever, and the wait is uninterruptible
// by anything short of a signal. Linux returns EDEADLK instead, and callers
// rely on getting it rather than hanging.
//
// The graph is "owner X is blocked on a lock held by owner Y". Before blocking
// we add ourselves and walk from the owner we would wait for: if the walk
// reaches us, the edge we are about to add closes a cycle. Owners are the same
// opaque pointers file_lock uses (a struct fdtable * for process locks, a
// struct fd * for OFD ones).
//
// An open file description is not somebody who waits: another thread with the same
// file can release its lock while one waits with it. So a caller asking for an OFD
// lock is never refused, and waiting for one is no edge, exactly as Linux has it
// (posix_locks_deadlock, __locks_insert_block). With those counted, threads taking
// turns with both kinds were told of deadlocks that were none.
//
// A separate lock from inode->lock, always taken inside it, because a cycle
// spans several inodes by definition and no single inode lock can cover it.
struct lock_waiter {
    void *owner;        // who is waiting
    void *blocked_on;   // the owner of the lock being waited for
    struct list list;
};
static lock_t lock_waiters_lock = LOCK_INITIALIZER;
static struct list lock_waiters = LIST_INITIALIZER(lock_waiters);

static bool posix_lock_would_deadlock(void *self, void *blocker) {
    if (self == NULL || blocker == NULL || self == blocker)
        return false;
    bool cycle = false;
    lock(&lock_waiters_lock, 0);
    void *cur = blocker;
    // Bounded: a corrupted or racing list must not spin here forever. The
    // depth is the length of a waiter chain, which is tiny in practice.
    for (int depth = 0; cur != NULL && depth < 1024; depth++) {
        if (cur == self) {
            cycle = true;
            break;
        }
        void *next = NULL;
        struct lock_waiter *w;
        list_for_each_entry(&lock_waiters, w, list) {
            if (w->owner == cur) {
                next = w->blocked_on;
                break;
            }
        }
        cur = next;
    }
    unlock(&lock_waiters_lock);
    return cycle;
}

static void posix_lock_waiter_add(struct lock_waiter *w, void *self, void *blocker) {
    w->owner = self;
    w->blocked_on = blocker;
    list_init(&w->list);
    lock(&lock_waiters_lock, 0);
    list_add(&lock_waiters, &w->list);
    unlock(&lock_waiters_lock);
}

static void posix_lock_waiter_remove(struct lock_waiter *w) {
    lock(&lock_waiters_lock, 0);
    list_remove_safe(&w->list);
    unlock(&lock_waiters_lock);
}

static int file_lock_from_flock(struct fd *fd, struct flock_ *flock, struct file_lock *lock, bool ofd) {
    off_t_ offset;
    switch (flock->whence) {
        case LSEEK_SET:
            offset = 0;
            break;
        case LSEEK_CUR: {
            // Snapshot the fn ptr so the NULL-check and the call observe the
            // same value across the intervening mylock() (an opaque call that
            // forces a reload). Prevents the file_lock_from_flock NULL-call
            // crash seen on lockf()/SEEK_CUR locks.
            typeof(fd->ops->lseek) lseek_fn = fd->ops->lseek;
            if (lseek_fn == NULL)
                return _ESPIPE;
            mylock(&fd->lock, 0);
            offset = lseek_fn(fd, 0, LSEEK_CUR);
            unlock(&fd->lock);
            if (offset < 0)
                return (int)offset;
            break;
        }
        case LSEEK_END: {
            struct statbuf stat;
            if (fd->mount == NULL || fd->mount->fs == NULL || fd->mount->fs->fstat == NULL)
                return _ESPIPE;
            int err = fd->mount->fs->fstat(fd, &stat);
            if (err < 0)
                return err;
            offset = stat.size;
            break;
        }
        default:
            return _EINVAL;
    }

    // Range validation, in the order and with the errnos Linux's
    // flock_to_posix_lock uses. There was none at all: a negative l_start, a
    // negative l_len reaching below zero, a SEEK_END whose offset underflows,
    // and a l_start+l_len that overflows off_t were all accepted and turned
    // into a lock over some other range entirely -- so a caller could take a
    // lock it had not asked for, and a subsequent F_GETLK would report a
    // conflict that had nothing to do with the range it was asked about.
    if (flock->start > OFF_T_MAX - offset)
        return _EOVERFLOW;
    off_t_ start = offset + flock->start;
    if (start < 0)
        return _EINVAL;
    off_t_ end = OFF_T_MAX;
    if (flock->len > 0) {
        if (flock->len - 1 > OFF_T_MAX - start)
            return _EOVERFLOW;
        end = start + flock->len - 1;
    } else if (flock->len < 0) {
        if (start + flock->len < 0)
            return _EINVAL;
        end = start - 1;
        start += flock->len;
    }
    lock->start = start;
    lock->end = end;
    lock->type = flock->type;
    lock->file = fd;
    if (ofd) {
        // Open file description lock (F_OFD_*): owned by the open file
        // description (the struct fd), not the process. dup()/fork() share the
        // same struct fd, so the lock is shared across them -- matching OFD
        // semantics -- while a separate open() gets a distinct owner and thus
        // conflicts. The owner is a struct fd* here vs a struct fdtable* for
        // process POSIX locks, so the two never alias and correctly conflict
        // with each other even within one process. OFD locks are not owned by
        // any process, so l_pid is reported as -1 (per fcntl(2)).
        lock->owner = fd;
        lock->pid = -1;
    } else {
        lock->owner = current->files;
        // The PROCESS, not the thread. fcntl(2) says l_pid is "the PID of the
        // process holding the lock", and current->pid is a tid for any
        // non-leader thread -- so a lock taken by a worker thread was reported
        // under a pid the reader could not kill, wait for, or find in ps.
        lock->pid = current->tgid;
    }
    strncpy(lock->comm, current->comm, 16);
    return 0;
}

static int flock_from_file_lock(struct file_lock *lock, struct flock_ *flock) {
    flock->type = lock->type;
    flock->whence = LSEEK_SET;
    flock->start = lock->start;
    if (lock->end != OFF_T_MAX)
        flock->len = lock->end - lock->start + 1;
    else
        flock->len = 0;
    // The holder, as the caller's pid namespace knows it: 0 for one it has
    // no number for (-1, an open file description's lock, is left alone).
    flock->pid = current_pid_shown(lock->pid);
    strncpy(flock->comm, lock->comm, sizeof(flock->comm));
    return 0;
}

int fcntl_getlk(struct fd *fd, struct flock_ *flock, bool ofd) {
    if (flock->type != F_RDLCK_ && flock->type != F_WRLCK_)
        return _EINVAL;
    struct inode_data *inode = fd->inode;
    if (inode == NULL) {
        // fds without a backing inode (e.g. the pty fds synthesized for a
        // session's initial controlling terminal, see pty_open_fake) have
        // nowhere to store lock state. Real Linux permits fcntl locks on a
        // tty, so report "unlocked" rather than crash on inode->lock.
        flock->type = F_UNLCK_;
        return 0;
    }
    lock(&inode->lock, 0);

    struct file_lock request;
    int err = file_lock_from_flock(fd, flock, &request, ofd);
    if (err < 0)
        goto out;
    struct file_lock *lock = file_lock_test(inode, &request);
    err = 0;
    if (lock != NULL)
        err = flock_from_file_lock(lock, flock);
    else
        flock->type = F_UNLCK_;
out:
    unlock(&inode->lock);
    return err;
}

int fcntl_setlk(struct fd *fd, struct flock_ *flock, bool blocking, bool ofd) {
    if (flock->type != F_RDLCK_ && flock->type != F_WRLCK_ && flock->type != F_UNLCK_)
        return _EINVAL;
    int fd_mode = fd_getflags(fd) & O_ACCMODE_;
    if (flock->type == F_RDLCK_ && fd_mode == O_WRONLY_)
        return _EBADF;
    if (flock->type == F_WRLCK_ && fd_mode == O_RDONLY_)
        return _EBADF;

    struct inode_data *inode = fd->inode;
    if (inode == NULL) {
        // See the matching comment in fcntl_getlk: no inode means no place to
        // record the lock. Grant it unconditionally instead of crashing --
        // this fd is never shared with an unrelated open of the same file,
        // so there is no lock state to actually contend over.
        return 0;
    }
    lock(&inode->lock, 0);

    struct file_lock request;
    int err = file_lock_from_flock(fd, flock, &request, ofd);
    if (err < 0)
        goto out;
    void *waited_for = NULL;
    TASK_MAY_BLOCK {
        while ((err = file_lock_acquire(inode, &request)) == _EAGAIN) {
            if (!blocking)
                break;
            // Who is in the way, and would waiting for them close a cycle?
            struct file_lock *blocker = file_lock_test(inode, &request);
            void *blocker_owner = blocker != NULL ? blocker->owner : NULL;
            // Asked once of each, as it begins: whoever waits later asks for itself.
            if (!ofd && blocker_owner != waited_for && posix_lock_would_deadlock(request.owner, blocker_owner)) {
                err = _EDEADLK;
                break;
            }
            waited_for = blocker_owner;
            struct lock_waiter waiter;
            bool blocker_ofd = blocker != NULL && blocker->pid == -1;
            posix_lock_waiter_add(&waiter, request.owner, blocker_ofd ? NULL : blocker_owner);
            struct file_lock_blocked blocked = {.request = &request};
            list_add_tail(&inode->lock_blocked, &blocked.list);
            // wait_for_blocked, although TASK_MAY_BLOCK has set io_block
            // already: the barrier can read the flag just before it was set,
            // and plain wait_for would hand that poke back as EINTR.
            err = wait_for_blocked(&inode->posix_unlock, &inode->lock, NULL);
            list_remove(&blocked.list);
            posix_lock_waiter_remove(&waiter);
            if (err < 0)
                break;
        }
    }
out:
    unlock(&inode->lock);
    // SA_RESTART: F_SETLKW is restartable (signal(7)). The non-blocking
    // commands never wait, so there is nothing here for this to convert.
    return signal_restart_or_eintr(err);
}

int flock_lock(struct fd *fd, int operation) {
    int op = operation & (LOCK_SH_ | LOCK_EX_ | LOCK_UN_);
    if (op != LOCK_SH_ && op != LOCK_EX_ && op != LOCK_UN_)
        return _EINVAL;
    if (fd->inode == NULL)
        return _EBADF;

    struct inode_data *inode = fd->inode;
    lock(&inode->lock, 0);

    struct file_lock *lock, *tmp;
    bool removed = false;
    list_for_each_entry_safe(&inode->flock_locks, lock, tmp, locks) {
        if (lock->owner != fd)
            continue;
        file_lock_delete(lock);
        removed = true;
    }
    if (removed)
        notify(&inode->flock_unlock);

    if (op == LOCK_UN_) {
        unlock(&inode->lock);
        return 0;
    }

    struct file_lock request = {
        .start = 0,
        .end = OFF_T_MAX,
        .type = op == LOCK_EX_ ? F_WRLCK_ : F_RDLCK_,
        .owner = fd,
        .file = fd,
        .pid = current->tgid,
    };
    strncpy(request.comm, current->comm, sizeof(request.comm));

    // Nothing may return from inside TASK_MAY_BLOCK. It is a for loop, and
    // leaving its body any way but the bottom skips task_may_block_end. Both
    // failures here used to return from it, so a flock that failed -- EAGAIN
    // for LOCK_NB against a held lock, or EINTR -- left the task marked
    // blocked while it went on running: /proc/<pid>/stat said S, the load
    // average did not count it, and the address-space barrier stopped poking
    // it, until its next blocking call cleared the flag.
    int err = 0;
    TASK_MAY_BLOCK {
        while (true) {
            bool conflict = false;
            list_for_each_entry(&inode->flock_locks, lock, locks) {
                if (flock_locks_conflict(lock, &request)) {
                    conflict = true;
                    break;
                }
            }
            if (!conflict)
                break;
            if (operation & LOCK_NB_) {
                err = _EAGAIN;
                break;
            }
            struct file_lock_blocked blocked = {.request = &request, .flock = true};
            list_add_tail(&inode->lock_blocked, &blocked.list);
            err = wait_for_blocked(&inode->flock_unlock, &inode->lock, NULL);
            list_remove(&blocked.list);
            if (err < 0)
                break;
        }
    }
    if (err < 0) {
        unlock(&inode->lock);
        return err;
    }

    struct file_lock *new_lock = file_lock_copy(&request);
    list_add_tail(&inode->flock_locks, &new_lock->locks);
    unlock(&inode->lock);
    return 0;
}

void file_lock_remove_owned_by(struct fd *fd, void *owner) {
    struct inode_data *inode = fd->inode;
    // Every close comes by here and hardly a file has a lock, so look before
    // taking the inode's. One being added now is seen to by who adds it
    // (fcntl_process_lock).
    atomic_thread_fence(memory_order_seq_cst);
    if (__atomic_load_n(&inode->posix_locks.next, __ATOMIC_SEQ_CST) == &inode->posix_locks)
        return;
    lock(&inode->lock, 0);
    struct file_lock *lock, *tmp;
    bool removed = false;
    list_for_each_entry_safe(&inode->posix_locks, lock, tmp, locks) {
        if (lock->owner == owner) {
            file_lock_delete(lock);
            removed = true;
        }
    }
    // Wake any F_SETLKW waiter blocked on inode->posix_unlock: releasing a
    // lock by closing the fd / exiting the process must unblock contenders,
    // just as the explicit F_UNLCK path (file_lock_acquire) does. Without
    // this, a waiter could sleep forever on a lock that is already gone.
    if (removed)
        notify(&inode->posix_unlock);
    unlock(&inode->lock);
}

void flock_remove_owned_by(struct fd *fd) {
    struct inode_data *inode = fd->inode;
    lock(&inode->lock, 0);
    struct file_lock *lock, *tmp;
    bool removed = false;
    list_for_each_entry_safe(&inode->flock_locks, lock, tmp, locks) {
        if (lock->owner != fd)
            continue;
        file_lock_delete(lock);
        removed = true;
    }
    if (removed)
        notify(&inode->flock_unlock);
    unlock(&inode->lock);
}

// ---- /proc/locks and fdinfo -----------------------------------------------

// One line of either, copied out: what a line says takes pids_lock and asks the
// filesystem for its device, neither of which is to be done under inode->lock.
struct lock_line {
    struct file_lock lock;
    bool flock;
    bool blocked;           // waits for the lock on the line before
    const char *lease;      // what a lease does, if it is one
    struct mount *mount;    // with a reference
    ino_t ino;
};
struct lock_lines {
    struct lock_line *lines;
    size_t n, room;
};

static void lock_lines_add(struct lock_lines *out, struct inode_data *inode, const struct file_lock *lock,
        bool flock, bool blocked) {
    if (out->n == out->room) {
        size_t room = out->room != 0 ? out->room * 2 : 16;
        struct lock_line *lines = realloc(out->lines, room * sizeof(*lines));
        if (lines == NULL)
            return;
        out->lines = lines;
        out->room = room;
    }
    mount_retain(inode->mount);
    out->lines[out->n++] = (struct lock_line) {.lock = *lock, .flock = flock, .blocked = blocked,
        .mount = inode->mount, .ino = inode->number};
}

// A lease among them, whose lock is of the whole file.
static void lock_lines_add_lease(void *arg, struct inode_data *inode, pid_t_ pid, int type, enum lease_state state) {
    struct lock_lines *out = arg;
    size_t n = out->n;
    lock_lines_add(out, inode, &(struct file_lock) {.end = OFF_T_MAX, .type = type, .pid = pid}, false,
            state == LEASE_BREAKER);
    if (out->n > n)
        out->lines[n].lease = state == LEASE_ACTIVE ? "ACTIVE   " : state == LEASE_BREAKING ? "BREAKING " : "BREAKER  ";
}

// `prefix` is fdinfo's, whose readers want the number and the rest as
// /proc/locks has them. A lock whose process the reader's pid namespace does
// not hold is not in /proc/locks at all.
static void lock_lines_show(struct lock_lines *out, const char *prefix, struct proc_data *buf) {
    unsigned id = 0;
    bool shown = false;
    for (size_t i = 0; i < out->n; i++) {
        struct lock_line *line = &out->lines[i];
        // An open file description lock is no process's (-1).
        pid_t_ pid = line->lock.pid <= 0 ? line->lock.pid : current_pid_shown(line->lock.pid);
        bool hidden = pid == 0 && *prefix == '\0';
        if (!line->blocked)
            shown = !hidden;
        if (!hidden && shown) {
            if (!line->blocked)
                id++;
            dev_t_ dev = mount_dev(line->mount);
            proc_printf(buf, "%s%u: %s%s %s %s %d %02x:%02x:%llu ", prefix, id, line->blocked ? "-> " : "",
                        line->lease != NULL ? "LEASE " : line->flock ? "FLOCK " : line->lock.pid < 0 ? "OFDLCK" : "POSIX ",
                        line->lease != NULL ? line->lease : "ADVISORY ",
                        line->lock.type == F_WRLCK_ ? "WRITE" : line->lock.type == F_RDLCK_ ? "READ" : "UNLCK",
                        pid, dev_major(dev), dev_minor(dev),
                        (unsigned long long) line->ino);
            if (line->lock.end == OFF_T_MAX)
                proc_printf(buf, "%lld EOF\n", (long long) line->lock.start);
            else
                proc_printf(buf, "%lld %lld\n", (long long) line->lock.start, (long long) line->lock.end);
        }
        mount_release(line->mount);
    }
    free(out->lines);
}

void fd_show_locks(struct fd *fd, struct fdtable *files, struct proc_data *buf) {
    struct inode_data *inode = fd->inode;
    if (inode == NULL)
        return;
    struct lock_lines out = {0};
    struct file_lock *lock;
    lock(&inode->lock, 0);
    list_for_each_entry(&inode->flock_locks, lock, locks)
        if (lock->owner == fd)
            lock_lines_add(&out, inode, lock, true, false);
    list_for_each_entry(&inode->posix_locks, lock, locks)
        if (lock->file == fd && (lock->owner == files || lock->owner == fd))
            lock_lines_add(&out, inode, lock, false, false);
    leases_show_locked(inode, fd, lock_lines_add_lease, &out);
    unlock(&inode->lock);
    lock_lines_show(&out, "lock:\t", buf);
}

static void file_locks_collect(struct inode_data *inode, void *arg) {
    struct file_lock *lock;
    struct file_lock_blocked *blocked;
    lock(&inode->lock, 0);
    for (int flock = 0; flock < 2; flock++) {
        struct list *held = flock ? &inode->flock_locks : &inode->posix_locks;
        list_for_each_entry(held, lock, locks) {
            lock_lines_add(arg, inode, lock, flock, false);
            // Then who waits for it: for the first in the way, where several are.
            list_for_each_entry(&inode->lock_blocked, blocked, list) {
                if (blocked->flock != flock)
                    continue;
                struct file_lock *first = NULL, *other;
                list_for_each_entry(held, other, locks) {
                    if (flock ? flock_locks_conflict(other, (struct file_lock *) blocked->request)
                              : file_locks_conflict(other, (struct file_lock *) blocked->request)) {
                        first = other;
                        break;
                    }
                }
                if (first == lock)
                    lock_lines_add(arg, inode, blocked->request, flock, true);
            }
        }
    }
    leases_show_locked(inode, NULL, lock_lines_add_lease, arg);
    unlock(&inode->lock);
}

void file_locks_show(struct proc_data *buf) {
    struct lock_lines out = {0};
    lock(&inodes_lock, 0);
    inode_for_each(file_locks_collect, &out);
    unlock(&inodes_lock);
    lock_lines_show(&out, "", buf);
}
