#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/socket.h>
#include "kernel/calls.h"
#include "kernel/errno.h"
#include "kernel/anonfd_ckpt.h"
#include "kernel/signal.h"
#include "kernel/task.h"
#include "fs/dev.h"
#include "fs/fasync.h"
#include "fs/poll.h"
#include "fs/tty.h"

// Signal-driven I/O. A program asks to be signalled when a file has something
// for it (O_ASYNC, or FIOASYNC), and says who is to be told (F_SETOWN) and with
// which signal (F_SETSIG).
//
// Linux sends the signal from where the data arrives. Here most of that is the
// host's business, and the rest goes to whoever polls. So a thread watches every
// such file with a poll of its own, which says each thing that happens once
// (poll_take_events). It is no task, and holds no lock as it signals.
//
// Room to write is watched for apart, and only once a write has been put off, as
// Linux signals it only then: re-arming one watch of a file in a poll makes the
// host say again what it had said of the other. Out-of-band data, which a TCP
// socket's owner hears of without O_ASYNC (SIGURG), is watched for with the rest.

enum { WATCH_IN, WATCH_PRI, WATCH_OUT };

static lock_t fasync_lock = LOCK_INITIALIZER; // the watches, and async.on
// Arrivals, and room to write.
static struct poll *fasync_polls[2];

struct fasync_events {
    struct fasync_event list[32];
    unsigned count;
};

static union poll_fd_info watch_info(struct fd *fd, int what) {
    return (union poll_fd_info) {.num = (uint64_t) (uintptr_t) fd | (unsigned) what};
}

// Called by the poll, with its lock held: the file is there, and its watch.
static int fasync_ready(void *context, int ready, union poll_fd_info info) {
    struct fasync_events *events = context;
    struct fd *fd = (struct fd *) (uintptr_t) (info.num & ~(uint64_t) 3);
    int what = (int) (info.num & 3);
    if (events->count == sizeof(events->list) / sizeof(events->list[0]))
        return 0;
    if (what != WATCH_OUT && atomic_load(&fd->async.quiet))
        return 1;
    if (what == WATCH_PRI && !(ready & POLL_PRI && sock_urgent(fd)))
        return 1;
    events->list[events->count++] = (struct fasync_event) {
        .owner = fd->owner, .owner_tid = fd->async.owner_tid,
        .uid = fd->async.owner_uid, .euid = fd->async.owner_euid,
        .sig = fd->async.sig, .fd = fd->async.fd, .type = fd->type,
        .on = fd->async.on, .what = what, .ready = ready,
    };
    return 1;
}

// Linux's sigio_perm: whoever set the owner has to have been allowed to signal it.
static bool may_signal(const struct fasync_event *event, const struct task *task) {
    return event->euid == 0 || event->euid == task->suid || event->euid == task->uid ||
        event->uid == task->suid || event->uid == task->uid;
}

static void signal_owner(const struct fasync_event *event, int sig, struct siginfo_ info) {
    struct task *few[16], **targets = few;
    size_t count = 0, room = sizeof(few) / sizeof(few[0]);
    complex_lockt(&pids_lock, 0);
    if (event->owner > 0) {
        struct task *task = pid_get_task_global(event->owner);
        // A process is named by its first thread's number, a thread by its own.
        if (task != NULL && (event->owner_tid || task->tgid == task->pid) && may_signal(event, task)) {
            task_ref_cnt_mod(task, 1);
            targets[count++] = task;
        }
    } else if (event->owner < 0) {
        struct pid *pid = pid_get_global(-event->owner);
        struct tgroup *group;
        size_t members = 0;
        if (pid != NULL)
            list_for_each_entry(&pid->pgroup, group, pgroup)
                members++;
        if (members > room) {
            targets = malloc(members * sizeof(*targets));
            room = targets != NULL ? members : 0;
        }
        if (pid != NULL)
            list_for_each_entry(&pid->pgroup, group, pgroup) {
                if (group->leader == NULL || count == room || !may_signal(event, group->leader))
                    continue;
                task_ref_cnt_mod(group->leader, 1);
                targets[count++] = group->leader;
            }
    }
    unlock(&pids_lock);
    for (size_t i = 0; i < count; i++) {
        if (event->owner_tid)
            send_signal(targets[i], sig, info);
        else
            send_signal_to_process(targets[i], sig, info);
        task_ref_cnt_mod(targets[i], -1);
    }
    if (targets != few)
        free(targets);
}

// Linux's send_sigio: the signal asked for says which file and why, and SIGIO,
// when none was, says nothing.
static void send_sigio(const struct fasync_event *event, int code, long band) {
    struct siginfo_ info = {.code = SI_KERNEL_};
    if (event->sig != 0) {
        info.code = code;
        info.poll.band = band;
        info.poll.fd = event->fd;
        info.of_poll = true;
    }
    signal_owner(event, event->sig != 0 ? event->sig : SIGIO_, info);
}

void fasync_lease_event(struct fd *fd, fd_t f, struct fasync_event *event) {
    *event = (struct fasync_event) {
        .owner = fd->owner, .owner_tid = fd->async.owner_tid,
        .uid = fd->async.owner_uid, .euid = fd->async.owner_euid,
        .sig = fd->async.sig, .fd = f,
    };
}

void fasync_tell_lease(const struct fasync_event *event) {
    // (Linux's band for it: POLLIN | POLLRDNORM | POLLMSG.)
    send_sigio(event, POLL_CODE_MSG_, 0x441);
}

static void fasync_deliver(const struct fasync_event *event) {
    // (The bands are Linux's band_table: POLLIN | POLLRDNORM and so on.)
    if (event->what == WATCH_PRI) {
        signal_owner(event, SIGURG_, (struct siginfo_) {.code = SI_KERNEL_});
        if (event->on)
            send_sigio(event, POLL_CODE_PRI_, 0x82);
        return;
    }
    if (!event->on)
        return;
    bool over = event->ready & (POLL_HUP | POLL_ERR);
    if (event->what == WATCH_OUT) {
        // (That something is wrong, the other watch says.)
        if (!over)
            send_sigio(event, POLL_CODE_OUT_, 0x304);
    } else if (S_ISFIFO(event->type)) {
        // Linux's pipe_release tells readers there is something to read, and
        // writers they can write; which either finds out is not so.
        bool writer = event->ready & POLL_ERR;
        send_sigio(event, writer ? POLL_CODE_OUT_ : POLL_CODE_IN_, writer ? 0x304 : 0x41);
    } else if (S_ISSOCK(event->type) && over) {
        bool failed = event->ready & POLL_ERR;
        send_sigio(event, failed ? POLL_CODE_ERR_ : POLL_CODE_HUP_, failed ? 0x8 : 0x18);
    } else if (!over) {
        // (A terminal's hangup is SIGHUP's to tell.)
        send_sigio(event, POLL_CODE_IN_, 0x41);
    }
}

static void *fasync_thread(void *poll) {
#if __APPLE__
    pthread_setname_np("sigio");
#else
    pthread_setname_np(pthread_self(), "sigio");
#endif
    for (;;) {
        struct fasync_events events = {.count = 0};
        poll_take_events(poll, fasync_ready, &events);
        for (unsigned i = 0; i < events.count; i++)
            fasync_deliver(&events.list[i]);
    }
    return NULL;
}

static struct poll *fasync_poll_locked(int what, int *err) {
    struct poll **poll = &fasync_polls[what == WATCH_OUT];
    if (*poll != NULL)
        return *poll;
    struct poll *made = poll_create_events_only();
    if (IS_ERR(made)) {
        *err = (int) PTR_ERR(made);
        return NULL;
    }
    // The signals that poke a task are none of this thread's.
    sigset_t all, old;
    sigfillset(&all);
    pthread_sigmask(SIG_SETMASK, &all, &old);
    pthread_t thread;
    int failed = pthread_create(&thread, NULL, fasync_thread, made);
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    if (failed) {
        poll_destroy(made);
        *err = _EAGAIN;
        return NULL;
    }
    pthread_detach(thread);
    return *poll = made;
}

bool fasync_supported(struct fd *fd) {
    if (fd->flags & O_PATH_)
        return false;
    return S_ISSOCK(fd->type) || S_ISFIFO(fd->type) || fd->ops == &tty_dev.fd || fd->ops == &evdev_dev.fd ||
        inotify_fd_is(fd);
}

// Out-of-band data is TCP's.
static bool has_urgent(struct fd *fd) {
    return S_ISSOCK(fd->type) && fd->socket.type == SOCK_STREAM_ &&
        (fd->socket.domain == AF_INET_ || fd->socket.domain == AF_INET6_);
}

// Watched for `what`, or not.
static int watch_locked(struct fd *fd, int what, bool on) {
    unsigned bit = 1u << what;
    if (((fd->async.watched & bit) != 0) == on)
        return 0;
    int err = 0;
    struct poll *poll = fasync_poll_locked(what, &err);
    if (poll == NULL)
        return err;
    if (on) {
        int types = what == WATCH_IN ? POLL_READ : what == WATCH_PRI ? POLL_PRI : POLL_WRITE | POLL_ONESHOT;
        err = poll_add_fd(poll, fd, what, types | (int) POLL_EDGETRIGGERED, watch_info(fd, what));
    } else {
        err = poll_del_fd(poll, fd, what);
    }
    if (err >= 0)
        fd->async.watched ^= bit;
    return err;
}

// The watches the file should have. What is there already is not told of, as
// Linux signals only what comes.
static int fasync_update_locked(struct fd *fd) {
    bool in = fd->async.on, pri = has_urgent(fd) && fd->owner != 0;
    unsigned was = fd->async.watched;
    atomic_store(&fd->async.quiet, true);
    int err = watch_locked(fd, WATCH_IN, in);
    if (err >= 0)
        err = watch_locked(fd, WATCH_PRI, pri);
    if (!in)
        watch_locked(fd, WATCH_OUT, false);
    if (fd->async.watched != was && fasync_polls[0] != NULL)
        poll_forget_events(fasync_polls[0], fd, &fd->async.quiet);
    else
        atomic_store(&fd->async.quiet, false);
    return err;
}

int fasync_set(struct fd *fd, fd_t f, bool on) {
    // A terminal's owner, if it is given none, is who is in its foreground.
    if (on && fd->owner == 0 && fd->ops == &tty_dev.fd && fd->tty != NULL) {
        lock(&fd->tty->lock, 0);
        pid_t_ group = fd->tty->fg_group;
        unlock(&fd->tty->lock);
        fd_setown_global(fd, group != 0 ? -group : current->tgid, false);
    }
    lock(&fasync_lock, 0);
    bool was = fd->async.on;
    fd->async.on = on;
    if (on)
        fd->async.fd = f;
    int err = was == on ? 0 : fasync_update_locked(fd);
    if (err < 0) {
        fd->async.on = was;
        fasync_update_locked(fd);
    }
    unlock(&fasync_lock);
    return err < 0 ? err : 0;
}

void fasync_owner_changed(struct fd *fd) {
    if (!has_urgent(fd))
        return;
    lock(&fasync_lock, 0);
    fasync_update_locked(fd);
    unlock(&fasync_lock);
}

void fasync_put_off(fd_t f) {
    struct fd *fd = f_get_retain(f);
    if (fd == NULL)
        return;
    if (fd->async.on) {
        lock(&fasync_lock, 0);
        if (fd->async.on) {
            // Told once, and armed again here.
            if (fd->async.watched & (1u << WATCH_OUT))
                poll_mod_fd(fasync_polls[1], fd, WATCH_OUT,
                        POLL_WRITE | POLL_ONESHOT | (int) POLL_EDGETRIGGERED, watch_info(fd, WATCH_OUT));
            else
                watch_locked(fd, WATCH_OUT, true);
        }
        unlock(&fasync_lock);
    }
    fd_close(fd);
}
