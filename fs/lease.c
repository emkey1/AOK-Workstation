#include <stdatomic.h>
#include <stdlib.h>
#include <time.h>
#include "kernel/calls.h"
#include "kernel/errno.h"
#include "kernel/signal.h"
#include "kernel/sysctl.h"
#include "kernel/task.h"
#include "kernel/user_ns.h"
#include "fs/fasync.h"
#include "fs/fd.h"
#include "fs/inode.h"
#include "fs/lease.h"
#include "fs/stat.h"

// File leases, fcntl's F_SETLEASE (Linux's fs/locks.c). Who holds one on a file is
// told by a signal that somebody else is about to open it in a way that conflicts,
// and has lease-break-time seconds to finish with it: that open waits for as long.
// Samba keeps its clients' caches right with them.
//
// A read lease (F_RDLCK) conflicts with an open to write and with truncate(2), a
// write lease (F_WRLCK) with any open. A lease is the open file's, so dup and fork
// share it, and it goes with the last of them.

struct file_lease {
    struct fd *file;        // whose it is, which outlives it
    fd_t f;                 // the descriptor it was taken through, for the signal
    int type;               // F_RDLCK_ or F_WRLCK_
    // What it is being broken to: nothing, or from a write lease to a read one.
    bool to_none, to_read;
    struct timespec none_by, read_by; // and when that is done for it; 0 is never
    pid_t_ pid;
    struct list list;
};

// How many there are: without one, no open has anything to ask.
_Atomic unsigned leases_held;

sysctl_t sysctl_leases_enable = 1;
sysctl_t sysctl_lease_break_time = 45;

static bool is_past(struct timespec when) {
    if (when.tv_sec == 0 && when.tv_nsec == 0)
        return false;
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return now.tv_sec > when.tv_sec || (now.tv_sec == when.tv_sec && now.tv_nsec >= when.tv_nsec);
}

static struct timespec break_deadline(void) {
    struct timespec when = {0};
    long seconds = sysctl_get(&sysctl_lease_break_time);
    if (seconds > 0) {
        clock_gettime(CLOCK_MONOTONIC, &when);
        when.tv_sec += seconds;
    }
    return when;
}

static int lease_shown(const struct file_lease *lease) {
    return lease->to_none ? F_UNLCK_ : lease->to_read ? F_RDLCK_ : lease->type;
}

// Change it, which is an answer to whoever waits for it.
static void lease_change_locked(struct inode_data *inode, struct file_lease *lease, int type) {
    if (type == F_UNLCK_) {
        list_remove(&lease->list);
        lease->file->leased = false;
        free(lease);
        atomic_fetch_sub(&leases_held, 1);
    } else {
        lease->type = type;
        if (type == F_RDLCK_)
            lease->to_read = false;
    }
    notify(&inode->lease_changed);
}

static void leases_time_out_locked(struct inode_data *inode) {
    struct file_lease *lease, *tmp;
    list_for_each_entry_safe(&inode->leases, lease, tmp, list) {
        if (lease->to_none && is_past(lease->none_by))
            lease_change_locked(inode, lease, F_UNLCK_);
        else if (lease->to_read && is_past(lease->read_by))
            lease_change_locked(inode, lease, F_RDLCK_);
    }
}

static struct file_lease *lease_of_locked(struct fd *fd) {
    struct file_lease *lease;
    list_for_each_entry(&fd->inode->leases, lease, list)
        if (lease->file == fd)
            return lease;
    return NULL;
}

int lease_get(struct fd *fd) {
    if (fd->inode == NULL || !fd->leased)
        return F_UNLCK_;
    lock(&fd->inode->lock, 0);
    leases_time_out_locked(fd->inode);
    struct file_lease *lease = lease_of_locked(fd);
    int type = lease != NULL ? lease_shown(lease) : F_UNLCK_;
    unlock(&fd->inode->lock);
    return type;
}

// Whether the file is open in a way the lease would have been broken for.
static bool lease_open_conflict(struct fd *fd, int type) {
    int writers = atomic_load(&fd->inode->writers), readers = atomic_load(&fd->inode->readers);
    if (type == F_RDLCK_)
        return writers > 0;
    // (Below zero, it is programs that run from it: their opens are to read.)
    return (writers > 0 ? writers : 0) != (fd->writes_inode ? 1 : 0) || readers != (fd->reads_inode ? 1 : 0);
}

int lease_set(struct fd *fd, fd_t f, int type) {
    if (type != F_RDLCK_ && type != F_WRLCK_ && type != F_UNLCK_)
        return _EINVAL;
    struct statbuf stat;
    int err = generic_fstat(fd, &stat);
    if (err < 0)
        return err;
    if (current->fsuid != stat.uid && !capable_wrt_inode(&stat, CAP_LEASE_))
        return _EACCES;
    if (!S_ISREG(stat.mode))
        return _EINVAL;
    struct inode_data *inode = fd->inode;
    if (inode == NULL)
        return _EAGAIN;
    if (type == F_UNLCK_) {
        lock(&inode->lock, 0);
        struct file_lease *lease = lease_of_locked(fd);
        if (lease != NULL)
            lease_change_locked(inode, lease, F_UNLCK_);
        unlock(&inode->lock);
        return lease != NULL ? 0 : _EAGAIN;
    }
    if (sysctl_get(&sysctl_leases_enable) == 0)
        return _EINVAL;

    struct file_lease *made = calloc(1, sizeof(*made));
    if (made == NULL)
        return _ENOMEM;
    // Counted before the look at who has the file open. An open counts itself and
    // then looks for leases, so one of the two sees the other.
    atomic_fetch_add(&leases_held, 1);
    lock(&inode->lock, 0);
    leases_time_out_locked(inode);
    struct file_lease *lease, *own = NULL;
    if (lease_open_conflict(fd, type))
        err = _EAGAIN;
    list_for_each_entry(&inode->leases, lease, list) {
        if (lease->file == fd)
            own = lease;
        else if (type == F_WRLCK_ || lease->to_none)
            err = _EAGAIN;
    }
    bool added = err >= 0 && own == NULL;
    if (added) {
        *made = (struct file_lease) {.file = fd, .f = f, .type = type, .pid = current->tgid};
        list_add_tail(&inode->leases, &made->list);
        fd->leased = true;
    } else if (err >= 0) {
        lease_change_locked(inode, own, type);
    }
    unlock(&inode->lock);
    if (!added) {
        atomic_fetch_sub(&leases_held, 1);
        free(made);
        return err < 0 ? err : 0;
    }
    // Who is told, if nobody has been named.
    if (fd->owner == 0)
        fd_setown_global(fd, current->tgid, false);
    return 0;
}

void lease_closed(struct fd *fd) {
    if (!fd->leased || fd->inode == NULL)
        return;
    lock(&fd->inode->lock, 0);
    struct file_lease *lease = lease_of_locked(fd);
    if (lease != NULL)
        lease_change_locked(fd->inode, lease, F_UNLCK_);
    unlock(&fd->inode->lock);
}

static bool lease_conflicts(const struct file_lease *lease, bool write) {
    return write || lease->type == F_WRLCK_;
}

int lease_break(struct inode_data *inode, bool write, bool wait) {
    if (atomic_load(&leases_held) == 0)
        return 0;
    int err = 0;
    TASK_MAY_BLOCK {
        for (;;) {
            // (Sent once the lock is gone.)
            struct fasync_event tell[8];
            unsigned count = 0;
            struct timespec until = {0};
            struct file_lease *lease, *first = NULL;
            lock(&inode->lock, 0);
            leases_time_out_locked(inode);
            list_for_each_entry(&inode->leases, lease, list) {
                if (!lease_conflicts(lease, write))
                    continue;
                if (count == sizeof(tell) / sizeof(tell[0]))
                    break;
                if (first == NULL)
                    first = lease;
                if (write ? lease->to_none : lease->to_none || lease->to_read)
                    continue;
                if (write) {
                    lease->to_none = true;
                    lease->none_by = break_deadline();
                } else {
                    lease->to_read = true;
                    lease->read_by = break_deadline();
                }
                fasync_lease_event(lease->file, lease->f, &tell[count++]);
            }
            if (first != NULL)
                until = first->to_none ? first->none_by : first->read_by;
            if (count != 0) {
                unlock(&inode->lock);
                for (unsigned i = 0; i < count; i++)
                    fasync_tell_lease(&tell[i]);
                // What it is now: the holder may have answered already, or there are more.
                if (wait || count == sizeof(tell) / sizeof(tell[0]))
                    continue;
                err = _EAGAIN;
                break;
            }
            if (first == NULL || !wait) {
                unlock(&inode->lock);
                err = first == NULL ? 0 : _EAGAIN;
                break;
            }
            struct timespec now, left = {0};
            clock_gettime(CLOCK_MONOTONIC, &now);
            bool timed = until.tv_sec != 0 || until.tv_nsec != 0;
            if (timed) {
                left.tv_sec = until.tv_sec - now.tv_sec;
                left.tv_nsec = until.tv_nsec - now.tv_nsec;
                if (left.tv_nsec < 0) {
                    left.tv_sec--;
                    left.tv_nsec += 1000000000;
                }
                if (left.tv_sec < 0)
                    left = (struct timespec) {.tv_nsec = 1};
            }
            struct lease_waiter waiter = {.pid = current->tgid, .write = write};
            list_add_tail(&inode->lease_waiters, &waiter.list);
            err = wait_for_blocked(&inode->lease_changed, &inode->lock, timed ? &left : NULL);
            list_remove(&waiter.list);
            unlock(&inode->lock);
            if (err == _EINTR)
                break;
            err = 0;
        }
    }
    return err;
}

void leases_show_locked(struct inode_data *inode, struct fd *only, lease_shower show, void *arg) {
    struct file_lease *lease;
    struct lease_waiter *waiter;
    leases_time_out_locked(inode);
    bool first = true;
    list_for_each_entry(&inode->leases, lease, list) {
        if (only != NULL && lease->file != only)
            continue;
        show(arg, inode, lease->pid, lease_shown(lease), lease->to_none || lease->to_read ? LEASE_BREAKING : LEASE_ACTIVE);
        // Who waits, under the first in the way.
        if (only == NULL && first)
            list_for_each_entry(&inode->lease_waiters, waiter, list)
                show(arg, inode, waiter->pid, waiter->write ? F_WRLCK_ : F_RDLCK_, LEASE_BREAKER);
        first = false;
    }
}
