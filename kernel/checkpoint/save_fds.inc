// Part of kernel/checkpoint.c, which #includes it here: writing descriptors with no file behind them, and what tasks share.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

// ---- descriptors with no file behind them ---------------------------------
//
// See kernel/anonfd_ckpt.h. A memfd larger than this is refused by name
// rather than carried in part.
#define CKPT_MEMFD_MAX (64ull << 20)
#define CKPT_ANON_MAX (CKPT_MEMFD_MAX + (1u << 20))

struct ckpt_eventfd_desc { uint64_t val; uint32_t semaphore, pad; };

static char *ckpt_memdup(const void *p, size_t n) {
    char *c = malloc(n);
    if (c != NULL)
        memcpy(c, p, n);
    return c;
}

// Describe s->fd into s->pipe_bytes / s->pipe_len, which the writer puts after
// the record, and set `offset` to the length -- the same arrangement a pipe's
// leftover bytes use. Nothing to do for any other kind, or for an epoll set,
// whose registrations are written after the last task.
static int ckpt_describe_anon(struct ckpt_saved_fd *s) {
    char *blob = NULL;
    size_t len = 0;
    switch (s->kind) {
    case CKPT_FD_EVENTFD: {
        struct ckpt_eventfd_desc d = {
            .val = s->fd->eventfd.val,
            .semaphore = s->fd->eventfd.semaphore ? 1 : 0,
        };
        len = sizeof(d);
        blob = ckpt_memdup(&d, len);
        break;
    }
    case CKPT_FD_NTSYNC: {
        struct ntsync_ckpt d;
        ntsync_ckpt_describe(s->fd, &d);
        len = sizeof(d);
        blob = ckpt_memdup(&d, len);
        break;
    }
    case CKPT_FD_SIGNALFD: {
        uint64_t mask = signalfd_ckpt_mask(s->fd);
        len = sizeof(mask);
        blob = ckpt_memdup(&mask, len);
        break;
    }
    case CKPT_FD_TIMERFD: {
        struct timerfd_ckpt d;
        timerfd_ckpt_describe(s->fd, &d);
        len = sizeof(d);
        blob = ckpt_memdup(&d, len);
        break;
    }
    case CKPT_FD_PIDFD: {
        int32_t pid = pidfd_ckpt_pid(s->fd);
        len = sizeof(pid);
        blob = ckpt_memdup(&pid, len);
        break;
    }
    case CKPT_FD_NSFS: {
        unsigned nstype = 0;
        void *nsref;
        proc_ns_fd_info(s->fd, &nstype, &nsref);
        const uint64_t which[2] = {nstype, ckpt_ns_number_of(nstype, nsref)};
        len = sizeof(which);
        blob = ckpt_memdup(which, len);
        break;
    }
    case CKPT_FD_USERFAULTFD:
        blob = userfaultfd_ckpt_describe(s->fd, &len);
        break;
    case CKPT_FD_MQUEUE: {
        struct mq_fd_ckpt d;
        mq_fd_ckpt_describe(s->fd, &d);
        len = sizeof(d);
        blob = ckpt_memdup(&d, len);
        break;
    }
    case CKPT_FD_LANDLOCK:
        blob = landlock_ruleset_ckpt_describe(s->fd, &len);
        break;
    case CKPT_FD_BPF_PROG:
        blob = bpf_prog_ckpt_describe(s->fd, &len);
        break;
    case CKPT_FD_INOTIFY:
        blob = inotify_ckpt_describe(s->fd, &len);
        break;
    case CKPT_FD_FANOTIFY:
        blob = fanotify_ckpt_describe(s->fd, &len);
        break;
    case CKPT_FD_FIFO: {
        struct fifo_file *fifo = named_fifo_of(s->fd);
        if (fifo == NULL)
            return 0;
        blob = fifo_file_save(fifo, &len);
        if (blob == NULL)
            return 0;   // nothing buffered
        break;
    }
    case CKPT_FD_MEMFD:
        blob = memfd_ckpt_describe(s->fd, &len, CKPT_MEMFD_MAX);
        if (blob == NULL) {
            ckpt_refuse("fd %u is a memfd that could not be carried (larger "
                        "than %llu MB, or unreadable)", s->num,
                        (unsigned long long) (CKPT_MEMFD_MAX >> 20));
            return _EFBIG;
        }
        break;
    default:
        return 0;
    }
    if (blob == NULL)
        return _ENOMEM;
    s->pipe_bytes = blob;
    s->pipe_len = len;
    s->offset = len;
    return 0;
}

// Every epoll registration, written after the last task: a registration names
// a descriptor by identity, and that descriptor may belong to any process.
struct ckpt_epoll_reg {
    uint32_t epoll_id, target_id;
    int32_t guest_fd;
    uint32_t types;
    uint64_t data;
};
struct ckpt_epoll_walk {
    struct ckpt_writer *w;
    struct ckpt_fd_ids *ids;
    uint32_t epoll_id, written, skipped;
};
static void ckpt_epoll_reg_each(void *ctx, struct fd *target, int32_t guest_fd,
                                int types, uint64_t data) {
    struct ckpt_epoll_walk *c = ctx;
    uint32_t tid = UINT32_MAX;
    for (uint32_t i = 0; i < c->ids->count; i++) {
        if (c->ids->fds[i] == target) {
            tid = i;
            break;
        }
    }
    // Registered on a descriptor no process still holds: Linux drops a
    // registration when its file closes, so there is nothing to bring back.
    if (tid == UINT32_MAX) {
        c->skipped++;
        return;
    }
    struct ckpt_epoll_reg r = {
        .epoll_id = c->epoll_id, .target_id = tid, .guest_fd = guest_fd,
        .types = (uint32_t) types, .data = data,
    };
    wr(c->w, &r, sizeof(r));
    c->written++;
}
static int ckpt_save_epoll_regs(struct ckpt_writer *w, struct ckpt_fd_ids *ids,
                                uint32_t *count) {
    struct ckpt_epoll_walk c = {.w = w, .ids = ids};
    for (uint32_t i = 0; i < ids->count; i++) {
        if (!epoll_fd_is(ids->fds[i]))
            continue;
        c.epoll_id = i;
        epoll_ckpt_each(ids->fds[i], ckpt_epoll_reg_each, &c);
    }
    CKPT_TRACE("epoll: %u registrations written, %u on nothing held\n",
               c.written, c.skipped);
    *count = c.written;
    return w->err;
}

// What a task shares, by the pid of the earlier task in the image that owns
// each object. See struct ckpt_task's tgid and owners.
struct ckpt_shares {
    uint32_t tgid;
    uint32_t mm, files, fs, sighand;
    // This record carries its process's timers (struct ckpt_task's
    // group_timers).
    bool group_timers;
};

enum ckpt_share_kind { CKPT_SHARE_MM, CKPT_SHARE_FILES, CKPT_SHARE_FS, CKPT_SHARE_SIGHAND };

static const void *ckpt_share_obj(struct task *t, enum ckpt_share_kind which) {
    switch (which) {
        case CKPT_SHARE_MM: return t->mm;
        case CKPT_SHARE_FILES: return t->files;
        case CKPT_SHARE_FS: return t->fs;
        case CKPT_SHARE_SIGHAND: return t->sighand;
    }
    return NULL;
}

// A zombie has nothing left to share, and a native task is re-launched rather
// than restored -- its objects are rebuilt by the program, never by the image
// -- so neither owns anything for another record, and neither is given an
// owner: each comes back with its own, as before.
static bool ckpt_can_share(struct task *t) {
    return !t->zombie && !t->exiting && native_program_running(t) == NULL;
}

// See struct ckpt_task's `departed`. Asked with the machine frozen.
static bool ckpt_task_departed(struct task *t) {
    return !t->zombie && t->exiting &&
        atomic_load_explicit(&t->exit_finished, memory_order_acquire) &&
        t->group != NULL && t->group->leader == t &&
        !list_empty(&t->group->threads);
}

static uint32_t ckpt_owner_of(struct task **tasks, unsigned index,
        enum ckpt_share_kind which) {
    struct task *t = tasks[index];
    const void *obj = ckpt_share_obj(t, which);
    if (obj == NULL || !ckpt_can_share(t))
        return 0;
    for (unsigned j = 0; j < index; j++)
        if (ckpt_can_share(tasks[j]) && ckpt_share_obj(tasks[j], which) == obj)
            return (uint32_t) tasks[j]->pid;
    return 0;
}

// The first task of its thread group in the image that is running. The
// group's timers go in its record, because a restore rebuilds the group with
// its first task and the timers need a group that is there -- and one that is
// still there while they are described: a running task is parked, so its group
// cannot be torn down under the save, where a departed leader's could be by
// the exit of its last thread. A native program is re-launched and arms its
// own, as it did the first time.
static bool ckpt_carries_group_timers(struct task **tasks, unsigned index) {
    struct task *t = tasks[index];
    if (!ckpt_can_share(t) || t->group == NULL)
        return false;
    for (unsigned j = 0; j < index; j++)
        if (tasks[j]->group == t->group && ckpt_can_share(tasks[j]))
            return false;
    return true;
}

static struct ckpt_shares ckpt_shares_of(struct task **tasks, unsigned index) {
    struct task *t = tasks[index];
    struct ckpt_shares sh = {
        .tgid = (uint32_t) t->tgid,
        .mm = ckpt_owner_of(tasks, index, CKPT_SHARE_MM),
        .files = ckpt_owner_of(tasks, index, CKPT_SHARE_FILES),
        .fs = ckpt_owner_of(tasks, index, CKPT_SHARE_FS),
        .sighand = ckpt_owner_of(tasks, index, CKPT_SHARE_SIGHAND),
        .group_timers = ckpt_carries_group_timers(tasks, index),
    };
    if (!ckpt_can_share(t))
        sh.tgid = (uint32_t) t->pid;
    return sh;
}

// One queued signal in the image: its siginfo, and whether a POSIX timer's
// expiry queued it as the timer's own (struct sigqueue's from_timer). That is
// not in the siginfo -- si_code SI_TIMER is what rt_sigqueueinfo can claim --
// and without it a restored timer's signal was just a signal: the timer's
// next expiry queued a second one rather than counting an overrun on it.
struct ckpt_sigqueue {
    struct siginfo_ info;
    uint32_t from_timer;
    uint32_t reserved;
};

// How many queued signals one queue may bring back: Linux's own default
// RLIMIT_SIGPENDING is in the tens of thousands, and an image claiming more
// than this is not one this build wrote.
#define CKPT_SIGQUEUE_MAX 65536

// A task's queued signals, and with `with_group` its process's, taken under the
// one sighand->lock, so that a signal arriving meanwhile -- a timer's thread
// still runs during the freeze -- is in one reading of both queues or in
// neither. malloc'd arrays, NULL when empty.
static int ckpt_signals_snapshot(struct task *task, bool with_group,
        struct ckpt_sigqueue **own, uint32_t *n_own,
        struct ckpt_sigqueue **group, uint32_t *n_group) {
    struct sighand *sighand = task->sighand;
    *own = *group = NULL;
    *n_own = *n_group = 0;
    if (sighand == NULL)
        return 0;
    lock(&sighand->lock, 0);
    unsigned long own_count = list_size(&task->queue);
    unsigned long group_count = with_group ? list_size(&sighand->queue) : 0;
    if (own_count > CKPT_SIGQUEUE_MAX || group_count > CKPT_SIGQUEUE_MAX) {
        unlock(&sighand->lock);
        ckpt_refuse("pid %d has %lu signals queued, more than an image carries",
                    task->pid, own_count > group_count ? own_count : group_count);
        return _EOPNOTSUPP;
    }
    struct ckpt_sigqueue *o = own_count != 0 ? malloc(own_count * sizeof(*o)) : NULL;
    struct ckpt_sigqueue *g = group_count != 0 ? malloc(group_count * sizeof(*g)) : NULL;
    if ((own_count != 0 && o == NULL) || (group_count != 0 && g == NULL)) {
        unlock(&sighand->lock);
        free(o);
        free(g);
        return _ENOMEM;
    }
    struct sigqueue *q;
    unsigned n = 0;
    list_for_each_entry(&task->queue, q, queue)
        o[n++] = (struct ckpt_sigqueue) {.info = q->info, .from_timer = q->from_timer};
    n = 0;
    if (with_group)
        list_for_each_entry(&sighand->queue, q, queue)
            g[n++] = (struct ckpt_sigqueue) {.info = q->info, .from_timer = q->from_timer};
    unlock(&sighand->lock);
    *own = o;
    *n_own = (uint32_t) own_count;
    *group = g;
    *n_group = (uint32_t) group_count;
    return 0;
}

// A deadline on the host's CLOCK_MONOTONIC, as the ns it has left: negative
// for one the freeze outlasted, and TIMER_CKPT_NEVER for one too far off to
// count -- a sleep asked for TIME_T_MAX, whose deadline the sleep itself only
// ever compares, never reads.
static int64_t ckpt_host_deadline_left_ns(struct timespec deadline) {
    struct timespec left = timespec_subtract(deadline, timespec_now(CLOCK_MONOTONIC));
    if (left.tv_sec >= INT64_MAX / 1000000000 - 1)
        return TIMER_CKPT_NEVER;
    return (int64_t) left.tv_sec * 1000000000 + left.tv_nsec;
}

// ...and back: the host deadline `left_ns` from now. "Never" stays never, far
// enough out that the sleep re-reading it cannot overflow either.
static struct timespec ckpt_host_deadline_after(int64_t left_ns) {
    struct timespec left = {0};
    if (left_ns == TIMER_CKPT_NEVER)
        left.tv_sec = INT64_MAX / 4;
    else if (left_ns > 0)
        left = (struct timespec) {.tv_sec = (time_t) (left_ns / 1000000000),
                                  .tv_nsec = (long) (left_ns % 1000000000)};
    return timespec_add(timespec_now(CLOCK_MONOTONIC), left);
}

static bool ckpt_task_as_killed(struct task *t);   // with CKPT_SAVE_LEAVE_OUT, below

// The descriptor the image records at number i of a task, or NULL for none:
// the table's own, unless the task is a native program that said this number
// is only borrowed for the moment (struct native_program's ckpt_fds). A shell
// parked inside `echo suspend > /proc/ish/checkpoint` holds the checkpoint
// file at 1 and its terminal at 10, and is RE-LAUNCHED at its prompt, where
// nothing will ever put them back. Recorded as they were, the restored shell's
// stdout was the checkpoint file. `moved` says the number is one of those, and
// so comes back as a dup2 would leave it -- not close-on-exec. files->lock
// held.
static struct fd *ckpt_recorded_fd(const struct task *task,
        const struct fdtable *files, unsigned i, bool *moved) {
    for (int k = 0; k < task->ckpt_native_nfds; k++) {
        if (task->ckpt_native_fds[2 * k] != (int) i)
            continue;
        int from = task->ckpt_native_fds[2 * k + 1];
        *moved = true;
        return from >= 0 && (unsigned) from < files->size ? files->files[from] : NULL;
    }
    *moved = false;
    return files->files[i];
}
