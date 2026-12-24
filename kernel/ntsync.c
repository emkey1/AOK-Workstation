// /dev/ntsync: Windows NT's semaphores, mutexes and events, for Wine.
//
// A Windows program waits on kernel objects, up to 64 at a time, for any one
// of them or for all of them at once, and taking an object is part of the
// wait. Futexes cannot express that, so Wine did it in its server process:
// two pipes and two context switches for every SetEvent and every wait.
// Linux 6.14 put the objects in the kernel instead, behind this device, and
// Wine uses it when the device is there.
//
// The rules are Linux's (Documentation/userspace-api/ntsync.rst and
// drivers/misc/ntsync.c), down to which error wins:
//   - each open of /dev/ntsync is an instance of its own, and an object may
//     only be waited for on the instance that made it;
//   - an object is a descriptor. It outlives the device's descriptor, and a
//     wait keeps it alive when another thread closes it;
//   - waiters are served in the order they began to wait;
//   - `alert` is one more event, looked at after the objects, that ends a
//     wait of either kind. Wine uses it for APCs.
//
// One lock for each instance, where Linux has one for each object and a
// second for wait-all. Nothing here holds it for longer than a walk of a few
// waiters, and it makes wait-all, which has to see and take several objects
// at one instant, need no care at all.

#include <stddef.h>
#include "kernel/calls.h"
#include "kernel/fs.h"
#include "kernel/signal.h"
#include "kernel/task.h"
#include "kernel/time.h"
#include "kernel/anonfd_ckpt.h"
#include "fs/dev.h"
#include "fs/devices.h"
#include "fs/poll.h"
#include "util/list.h"
#include "util/sync.h"
#include "util/timer.h"
#include "util/wait_spin.h"

// ---- the ABI (include/uapi/linux/ntsync.h) ---------------------------------

struct ntsync_sem_args_ { dword_t count, max; };
struct ntsync_mutex_args_ { dword_t owner, count; };
struct ntsync_event_args_ { dword_t manual, signaled; };

#define NTSYNC_WAIT_REALTIME_ 1
#define NTSYNC_MAX_WAIT_COUNT_ 64

// The same layout for every guest: the 64-bit fields come first.
struct ntsync_wait_args_ {
    qword_t timeout;    // absolute ns, UINT64_MAX for none
    qword_t objs;       // guest address of an int array
    dword_t count;
    dword_t index;      // out
    dword_t flags;
    dword_t owner;
    dword_t alert;      // a descriptor, 0 for none
    dword_t pad;
};
_Static_assert(sizeof(struct ntsync_wait_args_) == 40, "ntsync_wait_args");

// The commands, as every architecture but powerpc encodes them. powerpc has
// its own direction bits (ntsync_cmd).
#define NTSYNC_CMD(dir, nr, type) \
    ((dword_t) (dir) << 30 | (dword_t) sizeof(type) << 16 | (dword_t) 'N' << 8 | (nr))
#define NTSYNC_W 1u
#define NTSYNC_R 2u
#define NTSYNC_CREATE_SEM_   NTSYNC_CMD(NTSYNC_W, 0x80, struct ntsync_sem_args_)
#define NTSYNC_SEM_RELEASE_  NTSYNC_CMD(NTSYNC_R | NTSYNC_W, 0x81, dword_t)
#define NTSYNC_WAIT_ANY_     NTSYNC_CMD(NTSYNC_R | NTSYNC_W, 0x82, struct ntsync_wait_args_)
#define NTSYNC_WAIT_ALL_     NTSYNC_CMD(NTSYNC_R | NTSYNC_W, 0x83, struct ntsync_wait_args_)
#define NTSYNC_CREATE_MUTEX_ NTSYNC_CMD(NTSYNC_W, 0x84, struct ntsync_mutex_args_)
#define NTSYNC_MUTEX_UNLOCK_ NTSYNC_CMD(NTSYNC_R | NTSYNC_W, 0x85, struct ntsync_mutex_args_)
#define NTSYNC_MUTEX_KILL_   NTSYNC_CMD(NTSYNC_W, 0x86, dword_t)
#define NTSYNC_CREATE_EVENT_ NTSYNC_CMD(NTSYNC_W, 0x87, struct ntsync_event_args_)
#define NTSYNC_EVENT_SET_    NTSYNC_CMD(NTSYNC_R, 0x88, dword_t)
#define NTSYNC_EVENT_RESET_  NTSYNC_CMD(NTSYNC_R, 0x89, dword_t)
#define NTSYNC_EVENT_PULSE_  NTSYNC_CMD(NTSYNC_R, 0x8a, dword_t)
#define NTSYNC_SEM_READ_     NTSYNC_CMD(NTSYNC_R, 0x8b, struct ntsync_sem_args_)
#define NTSYNC_MUTEX_READ_   NTSYNC_CMD(NTSYNC_R, 0x8c, struct ntsync_mutex_args_)
#define NTSYNC_EVENT_READ_   NTSYNC_CMD(NTSYNC_R, 0x8d, struct ntsync_event_args_)

// A command as the list above spells it. powerpc's _IOC has three direction
// bits at 29 (read 2, write 4) over a 13-bit size.
static dword_t ntsync_cmd(int cmd) {
    dword_t c = (dword_t) cmd;
    if (current == NULL || current->abi != GUEST_ABI_PPC64)
        return c;
    dword_t dir = c >> 29;
    return ((dir & 2 ? NTSYNC_R : 0) | (dir & 4 ? NTSYNC_W : 0)) << 30 | (c & 0x1fffffff);
}

// ---- instances, objects and waits -----------------------------------------

struct ntsync_dev {
    // One for the device's descriptor and one for each object.
    atomic_uint refcount;
    // What a checkpoint image calls this instance.
    uint64_t ident;
    lock_t lock;
};

enum ntsync_type { NTSYNC_SEM = 1, NTSYNC_MUTEX, NTSYNC_EVENT };

struct ntsync_obj {
    // One for the descriptor and one for each wait naming it.
    atomic_uint refcount;
    struct ntsync_dev *dev;
    enum ntsync_type type;
    // The rest is dev->lock's.
    union {
        struct ntsync_sem_args_ sem;
        struct {
            dword_t owner, count;
            bool ownerdead;     // its owner died holding it; the next to take it is told
        } mutex;
        struct { bool manual, signaled; } event;
    };
    struct list any_waiters, all_waiters;   // of ntsync_entry
};

struct ntsync_entry {
    struct list node;
    struct ntsync_wait *wait;
    struct ntsync_obj *obj;
    int index;
};

// One waiting task, on its own stack.
struct ntsync_wait {
    // The index of what ended it, or -1. Written once, under dev->lock, by
    // whoever takes the object for it; also watched without the lock.
    int signaled;
    bool ownerdead;
    bool sleeping;              // `cond` exists and is worth notifying
    dword_t owner;
    unsigned count;             // objects, not counting the alert
    cond_t cond;
    struct ntsync_entry entries[NTSYNC_MAX_WAIT_COUNT_ + 1];
};

static struct ntsync_dev *ntsync_dev_new(void) {
    static _Atomic uint64_t next_ident = 1;
    struct ntsync_dev *dev = calloc(1, sizeof(*dev));
    if (dev == NULL)
        return NULL;
    dev->refcount = 1;
    dev->ident = atomic_fetch_add(&next_ident, 1);
    lock_init(&dev->lock, "ntsync\0");
    return dev;
}

static struct ntsync_dev *ntsync_dev_retain(struct ntsync_dev *dev) {
    atomic_fetch_add(&dev->refcount, 1);
    return dev;
}

static void ntsync_dev_release(struct ntsync_dev *dev) {
    if (atomic_fetch_sub(&dev->refcount, 1) == 1)
        free(dev);
}

static struct ntsync_obj *ntsync_obj_new(struct ntsync_dev *dev, enum ntsync_type type) {
    struct ntsync_obj *obj = calloc(1, sizeof(*obj));
    if (obj == NULL)
        return NULL;
    obj->refcount = 1;
    obj->dev = ntsync_dev_retain(dev);
    obj->type = type;
    list_init(&obj->any_waiters);
    list_init(&obj->all_waiters);
    return obj;
}

static void ntsync_obj_release(struct ntsync_obj *obj) {
    if (atomic_fetch_sub(&obj->refcount, 1) == 1) {
        ntsync_dev_release(obj->dev);
        free(obj);
    }
}

// Everything from here to the ioctls wants dev->lock held.

static bool ntsync_ready(const struct ntsync_obj *obj, dword_t owner) {
    switch (obj->type) {
        case NTSYNC_SEM:
            return obj->sem.count != 0;
        case NTSYNC_MUTEX:
            if (obj->mutex.owner != 0 && obj->mutex.owner != owner)
                return false;
            return obj->mutex.count < UINT32_MAX;
        case NTSYNC_EVENT:
            return obj->event.signaled;
    }
    return false;
}

static void ntsync_take(struct ntsync_obj *obj, struct ntsync_wait *wait) {
    switch (obj->type) {
        case NTSYNC_SEM:
            obj->sem.count--;
            break;
        case NTSYNC_MUTEX:
            if (obj->mutex.ownerdead)
                wait->ownerdead = true;
            obj->mutex.ownerdead = false;
            obj->mutex.count++;
            obj->mutex.owner = wait->owner;
            break;
        case NTSYNC_EVENT:
            if (!obj->event.manual)
                obj->event.signaled = false;
            break;
    }
}

static void ntsync_finish(struct ntsync_wait *wait, int index) {
    __atomic_store_n(&wait->signaled, index, __ATOMIC_RELEASE);
    if (wait->sleeping)
        notify(&wait->cond);
}

static void ntsync_try_all(struct ntsync_wait *wait) {
    if (wait->signaled != -1)
        return;
    for (unsigned i = 0; i < wait->count; i++)
        if (!ntsync_ready(wait->entries[i].obj, wait->owner))
            return;
    for (unsigned i = 0; i < wait->count; i++)
        ntsync_take(wait->entries[i].obj, wait);
    ntsync_finish(wait, 0);
}

static void ntsync_try_any(struct ntsync_entry *entry) {
    struct ntsync_wait *wait = entry->wait;
    if (wait->signaled != -1 || !ntsync_ready(entry->obj, wait->owner))
        return;
    ntsync_take(entry->obj, wait);
    ntsync_finish(wait, entry->index);
}

// `obj` has just become easier to take: give it to whoever was waiting for
// it, those waiting for several objects first, as Linux does.
static void ntsync_wake(struct ntsync_obj *obj) {
    struct ntsync_entry *entry;
    list_for_each_entry(&obj->all_waiters, entry, node)
        ntsync_try_all(entry->wait);
    list_for_each_entry(&obj->any_waiters, entry, node)
        ntsync_try_any(entry);
}

// ---- waiting ---------------------------------------------------------------

// Whether a wait has a deadline at all. UINT64_MAX says it has none, and so
// does any other with its top bit set: Linux's timers take a negative expiry
// for an overflow and push it out as far as they go (ktime_add_safe). Measured
// on 6.14, where UINT64_MAX - 1 waits for ever.
static bool ntsync_timed(const struct ntsync_wait_args_ *args) {
    return args->timeout <= INT64_MAX;
}

// The time until an absolute deadline on the guest's clock; false once it has
// passed.
static bool ntsync_time_left(const struct ntsync_wait_args_ *args, struct timespec *left) {
    struct timespec now = args->flags & NTSYNC_WAIT_REALTIME_ ?
        guest_clock_now(CLOCK_REALTIME_, CLOCK_REALTIME) :
        guest_clock_now(CLOCK_MONOTONIC_, CLOCK_MONOTONIC);
    int64_t now_ns = (int64_t) now.tv_sec * 1000000000 + now.tv_nsec;
    int64_t deadline = (int64_t) args->timeout;
    if (deadline <= now_ns)
        return false;
    int64_t ns = deadline - now_ns;
    *left = (struct timespec) {.tv_sec = ns / 1000000000, .tv_nsec = ns % 1000000000};
    return true;
}

// Sleep until something ends the wait: 0, _ETIMEDOUT or _EINTR. dev->lock is
// held on entry and on return.
static int ntsync_sleep(struct ntsync_dev *dev, struct ntsync_wait *wait,
        const struct ntsync_wait_args_ *args) {
    struct timespec left;
    bool timed = ntsync_timed(args);
    if (wait->signaled != -1)
        return 0;
    if (timed && !ntsync_time_left(args, &left))
        return task_wake_signal_pending() ? _EINTR : _ETIMEDOUT;

    // Watch for a moment first (util/wait_spin.h): the thread that will set
    // this event is usually about to.
    struct wait_spin spin;
    if (wait_spin_begin(&spin)) {
        unlock(&dev->lock);
        while (__atomic_load_n(&wait->signaled, __ATOMIC_ACQUIRE) == -1 && wait_spin_more(&spin))
            continue;
        lock(&dev->lock, 0);
        wait_spin_end(wait->signaled != -1);
        if (wait->signaled != -1)
            return 0;
    }

    cond_init(&wait->cond);
    wait->sleeping = true;
    int err;
    for (;;) {
        if (timed && !ntsync_time_left(args, &left)) {
            err = _ETIMEDOUT;
            break;
        }
        err = wait_for_blocked(&wait->cond, &dev->lock, timed ? &left : NULL);
        if (wait->signaled != -1) {
            err = 0;
            break;
        }
        // Anything but an interruption goes round again; the clock the guest
        // named, read at the top, is what says the time is up.
        if (err == _EINTR)
            break;
    }
    wait->sleeping = false;
    cond_destroy(&wait->cond);
    return err;
}

static struct fd_ops ntsync_obj_ops;

// Fill in the wait's entries from the guest's descriptors, taking a reference
// on each object. On failure none is kept.
static int ntsync_wait_setup(struct ntsync_dev *dev, struct ntsync_wait *wait,
        const struct ntsync_wait_args_ *args, bool all, unsigned *total) {
    if (args->pad != 0 || (args->flags & ~NTSYNC_WAIT_REALTIME_) != 0)
        return _EINVAL;
    if (args->owner == 0)
        return _EINVAL;
    if (args->count > NTSYNC_MAX_WAIT_COUNT_)
        return _EINVAL;
    sdword_t fds[NTSYNC_MAX_WAIT_COUNT_ + 1];
    if (args->count != 0 &&
            user_read((guest_addr_t) args->objs, fds, args->count * sizeof(fds[0])))
        return _EFAULT;
    unsigned n = args->count;
    if (args->alert != 0)
        fds[n++] = (sdword_t) args->alert;

    wait->signaled = -1;
    wait->ownerdead = false;
    wait->sleeping = false;
    wait->owner = args->owner;
    wait->count = args->count;

    // One hold of the table's lock for all of them. The table keeps each
    // descriptor, and so its object, alive while it is held.
    unsigned got;
    lock(&current->files->lock, 0);
    for (got = 0; got < n; got++) {
        struct fd *fd = fdtable_get(current->files, fds[got]);
        if (fd == NULL || fd->ops != &ntsync_obj_ops)
            break;
        struct ntsync_obj *obj = fd->data;
        if (obj->dev != dev)
            break;
        // Waiting for all of a set that names one object twice could never be
        // told apart from taking it once.
        bool twice = false;
        for (unsigned i = 0; all && i < got; i++)
            twice |= wait->entries[i].obj == obj;
        if (twice)
            break;
        atomic_fetch_add(&obj->refcount, 1);
        wait->entries[got] = (struct ntsync_entry) {.wait = wait, .obj = obj, .index = (int) got};
    }
    unlock(&current->files->lock);
    if (got < n) {
        while (got-- > 0)
            ntsync_obj_release(wait->entries[got].obj);
        return _EINVAL;
    }
    *total = n;
    return 0;
}

static int ntsync_wait_ioctl(struct ntsync_dev *dev, guest_addr_t arg, bool all) {
    struct ntsync_wait_args_ args;
    if (user_get(arg, args))
        return _EFAULT;
    struct ntsync_wait wait;
    unsigned total;
    int err = ntsync_wait_setup(dev, &wait, &args, all, &total);
    if (err < 0)
        return err;
    // The device's descriptor can be closed while this sleeps.
    ntsync_dev_retain(dev);

    lock(&dev->lock, 0);
    // The alert waits as wait-any does whichever this is.
    for (unsigned i = 0; i < total; i++) {
        struct ntsync_entry *entry = &wait.entries[i];
        list_add_tail(all && i < wait.count ? &entry->obj->all_waiters : &entry->obj->any_waiters,
                &entry->node);
    }
    // What is ready now, the alert last. This one alone, not ntsync_wake:
    // anyone already queued on an object that is ready has already been given
    // it or cannot take it.
    if (all)
        ntsync_try_all(&wait);
    for (unsigned i = all ? wait.count : 0; i < total; i++)
        ntsync_try_any(&wait.entries[i]);
    err = ntsync_sleep(dev, &wait, &args);
    for (unsigned i = 0; i < total; i++)
        list_remove(&wait.entries[i].node);
    int signaled = wait.signaled;
    unlock(&dev->lock);

    for (unsigned i = 0; i < total; i++)
        ntsync_obj_release(wait.entries[i].obj);
    ntsync_dev_release(dev);

    // The objects have been taken, so that is the answer even when a signal
    // came as well.
    if (signaled != -1) {
        dword_t index = (dword_t) signaled;
        if (user_put(arg + offsetof(struct ntsync_wait_args_, index), index))
            return _EFAULT;
        return wait.ownerdead ? _EOWNERDEAD : 0;
    }
    // ERESTARTSYS. The deadline is absolute, so a restart keeps it.
    return signal_restart_or_eintr(err);
}

// ---- the objects' ioctls ---------------------------------------------------

static int ntsync_sem_release(struct ntsync_obj *obj, guest_addr_t arg) {
    dword_t add, prev;
    if (user_get(arg, add))
        return _EFAULT;
    if (obj->type != NTSYNC_SEM)
        return _EINVAL;
    lock(&obj->dev->lock, 0);
    prev = obj->sem.count;
    // count <= max always, so this cannot wrap.
    bool fits = add <= obj->sem.max - prev;
    if (fits) {
        obj->sem.count += add;
        ntsync_wake(obj);
    }
    unlock(&obj->dev->lock);
    if (!fits)
        return _EOVERFLOW;
    return user_put(arg, prev) ? _EFAULT : 0;
}

static int ntsync_mutex_unlock(struct ntsync_obj *obj, guest_addr_t arg) {
    struct ntsync_mutex_args_ args;
    if (user_get(arg, args))
        return _EFAULT;
    if (args.owner == 0 || obj->type != NTSYNC_MUTEX)
        return _EINVAL;
    lock(&obj->dev->lock, 0);
    dword_t prev = obj->mutex.count;
    bool ours = obj->mutex.owner == args.owner;
    if (ours) {
        if (--obj->mutex.count == 0)
            obj->mutex.owner = 0;
        ntsync_wake(obj);
    }
    unlock(&obj->dev->lock);
    if (!ours)
        return _EPERM;
    return user_put(arg + offsetof(struct ntsync_mutex_args_, count), prev) ? _EFAULT : 0;
}

// Its owner has died holding it.
static int ntsync_mutex_kill(struct ntsync_obj *obj, guest_addr_t arg) {
    dword_t owner;
    if (user_get(arg, owner))
        return _EFAULT;
    if (owner == 0 || obj->type != NTSYNC_MUTEX)
        return _EINVAL;
    lock(&obj->dev->lock, 0);
    bool ours = obj->mutex.owner == owner;
    if (ours) {
        obj->mutex.ownerdead = true;
        obj->mutex.owner = 0;
        obj->mutex.count = 0;
        ntsync_wake(obj);
    }
    unlock(&obj->dev->lock);
    return ours ? 0 : _EPERM;
}

static int ntsync_event_change(struct ntsync_obj *obj, guest_addr_t arg, dword_t cmd) {
    if (obj->type != NTSYNC_EVENT)
        return _EINVAL;
    lock(&obj->dev->lock, 0);
    dword_t prev = obj->event.signaled;
    if (cmd == NTSYNC_EVENT_RESET_) {
        obj->event.signaled = false;
    } else {
        obj->event.signaled = true;
        ntsync_wake(obj);
        // A pulse reaches only those already waiting.
        if (cmd == NTSYNC_EVENT_PULSE_)
            obj->event.signaled = false;
    }
    unlock(&obj->dev->lock);
    return user_put(arg, prev) ? _EFAULT : 0;
}

static int ntsync_obj_read(struct ntsync_obj *obj, guest_addr_t arg, enum ntsync_type type) {
    if (obj->type != type)
        return _EINVAL;
    // Two words whichever it is.
    dword_t out[2] = {0};
    int res = 0;
    lock(&obj->dev->lock, 0);
    switch (type) {
        case NTSYNC_SEM:
            out[0] = obj->sem.count;
            out[1] = obj->sem.max;
            break;
        case NTSYNC_MUTEX:
            out[0] = obj->mutex.owner;
            out[1] = obj->mutex.count;
            // Said, but not cleared: only taking it does that.
            if (obj->mutex.ownerdead)
                res = _EOWNERDEAD;
            break;
        case NTSYNC_EVENT:
            out[0] = obj->event.manual;
            out[1] = obj->event.signaled;
            break;
    }
    unlock(&obj->dev->lock);
    return user_put(arg, out) ? _EFAULT : res;
}

static int ntsync_obj_ioctl(struct fd *fd, int raw_cmd, void *argp) {
    struct ntsync_obj *obj = fd->data;
    guest_addr_t arg = (guest_addr_t) (uintptr_t) argp;
    dword_t cmd = ntsync_cmd(raw_cmd);
    switch (cmd) {
        case NTSYNC_SEM_RELEASE_: return ntsync_sem_release(obj, arg);
        case NTSYNC_SEM_READ_: return ntsync_obj_read(obj, arg, NTSYNC_SEM);
        case NTSYNC_MUTEX_UNLOCK_: return ntsync_mutex_unlock(obj, arg);
        case NTSYNC_MUTEX_KILL_: return ntsync_mutex_kill(obj, arg);
        case NTSYNC_MUTEX_READ_: return ntsync_obj_read(obj, arg, NTSYNC_MUTEX);
        case NTSYNC_EVENT_SET_:
        case NTSYNC_EVENT_RESET_:
        case NTSYNC_EVENT_PULSE_: return ntsync_event_change(obj, arg, cmd);
        case NTSYNC_EVENT_READ_: return ntsync_obj_read(obj, arg, NTSYNC_EVENT);
    }
    return _ENOTTY;
}

// ---- the descriptors -------------------------------------------------------

// Each command copies its own argument: which way, and whether it is written
// back after a failure, differs from one to the next. 0 is what asks for the
// guest's address as it came.
static ssize_t ntsync_ioctl_size(int UNUSED(cmd)) {
    return 0;
}

// Linux gives neither file a read or a write, which is EINVAL there -- once
// the descriptor is known to be open for it -- and not the EBADF an fd_ops
// without one always means here.
static ssize_t ntsync_no_read(struct fd *fd, void *UNUSED(buf), size_t UNUSED(size)) {
    return (fd->flags & O_ACCMODE_) == O_WRONLY_ ? _EBADF : _EINVAL;
}
static ssize_t ntsync_no_write(struct fd *fd, const void *UNUSED(buf), size_t UNUSED(size)) {
    return (fd->flags & O_ACCMODE_) == O_RDONLY_ ? _EBADF : _EINVAL;
}

static int ntsync_obj_close(struct fd *fd) {
    ntsync_obj_release(fd->data);
    return 0;
}

static struct fd_ops ntsync_obj_ops = {
    .name = "ntsync",
    .anon_inode_class = "ntsync",
    .read = ntsync_no_read,
    .write = ntsync_no_write,
    .poll = poll_default_mask,  // Linux's DEFAULT_POLLMASK (fs/poll.h)
    .epoll_refuses = true,      // and no poll operation: epoll_ctl is EPERM
    .ioctl_size = ntsync_ioctl_size,
    .ioctl = ntsync_obj_ioctl,
    .close = ntsync_obj_close,
};

// A descriptor for `obj`, whose one reference it takes. NULL if there is no
// memory for one, and then the object is gone.
static struct fd *ntsync_obj_fd(struct ntsync_obj *obj) {
    struct fd *fd = adhoc_fd_create(&ntsync_obj_ops);
    if (fd == NULL) {
        ntsync_obj_release(obj);
        return NULL;
    }
    fd->data = obj;
    fd->flags |= O_RDWR_;
    return fd;
}

static int ntsync_create(struct ntsync_dev *dev, guest_addr_t arg, enum ntsync_type type) {
    dword_t in[2];
    if (user_get(arg, in))
        return _EFAULT;
    if (type == NTSYNC_SEM && in[0] > in[1])
        return _EINVAL;
    // A mutex is held, by someone and at least once, or it is not.
    if (type == NTSYNC_MUTEX && (in[0] == 0) != (in[1] == 0))
        return _EINVAL;
    struct ntsync_obj *obj = ntsync_obj_new(dev, type);
    if (obj == NULL)
        return _ENOMEM;
    switch (type) {
        case NTSYNC_SEM:
            obj->sem.count = in[0];
            obj->sem.max = in[1];
            break;
        case NTSYNC_MUTEX:
            obj->mutex.owner = in[0];
            obj->mutex.count = in[1];
            break;
        case NTSYNC_EVENT:
            obj->event.manual = in[0] != 0;
            obj->event.signaled = in[1] != 0;
            break;
    }
    struct fd *fd = ntsync_obj_fd(obj);
    if (fd == NULL)
        return _ENOMEM;
    return f_install(fd, O_CLOEXEC_);
}

static int ntsync_dev_ioctl(struct fd *fd, int cmd, void *argp) {
    struct ntsync_dev *dev = fd->data;
    guest_addr_t arg = (guest_addr_t) (uintptr_t) argp;
    switch (ntsync_cmd(cmd)) {
        case NTSYNC_CREATE_SEM_: return ntsync_create(dev, arg, NTSYNC_SEM);
        case NTSYNC_CREATE_MUTEX_: return ntsync_create(dev, arg, NTSYNC_MUTEX);
        case NTSYNC_CREATE_EVENT_: return ntsync_create(dev, arg, NTSYNC_EVENT);
        case NTSYNC_WAIT_ANY_: return ntsync_wait_ioctl(dev, arg, false);
        case NTSYNC_WAIT_ALL_: return ntsync_wait_ioctl(dev, arg, true);
    }
    return _ENOTTY;
}

static int ntsync_dev_open(int UNUSED(major), int UNUSED(minor), struct fd *fd) {
    fd->data = ntsync_dev_new();
    return fd->data == NULL ? _ENOMEM : 0;
}

static int ntsync_dev_close(struct fd *fd) {
    if (fd->data != NULL)
        ntsync_dev_release(fd->data);
    return 0;
}

struct dev_ops ntsync_dev = {
    .open = ntsync_dev_open,
    .fd = {
        .name = "ntsync_dev",
        .read = ntsync_no_read,
        .write = ntsync_no_write,
        .poll = poll_default_mask,
        .epoll_refuses = true,
        .ioctl_size = ntsync_ioctl_size,
        .ioctl = ntsync_dev_ioctl,
        .close = ntsync_dev_close,
    },
};

// ---- checkpoint (kernel/anonfd_ckpt.h) ------------------------------------
//
// Read while every task is parked. A task that was waiting makes its ioctl
// again on the far side, with the same absolute deadline.

bool ntsync_dev_fd_is(struct fd *fd) {
    return fd != NULL && fd->ops == &ntsync_dev.fd;
}

bool ntsync_obj_fd_is(struct fd *fd) {
    return fd != NULL && fd->ops == &ntsync_obj_ops;
}

uint64_t ntsync_ckpt_dev_ident(struct fd *fd) {
    return ((struct ntsync_dev *) fd->data)->ident;
}

void ntsync_ckpt_describe(struct fd *fd, struct ntsync_ckpt *out) {
    struct ntsync_obj *obj = fd->data;
    *out = (struct ntsync_ckpt) {.dev = obj->dev->ident, .type = obj->type};
    lock(&obj->dev->lock, 0);
    switch (obj->type) {
        case NTSYNC_SEM:
            out->state[0] = obj->sem.count;
            out->state[1] = obj->sem.max;
            break;
        case NTSYNC_MUTEX:
            out->state[0] = obj->mutex.owner;
            out->state[1] = obj->mutex.count;
            out->ownerdead = obj->mutex.ownerdead;
            break;
        case NTSYNC_EVENT:
            out->state[0] = obj->event.manual;
            out->state[1] = obj->event.signaled;
            break;
    }
    unlock(&obj->dev->lock);
}

struct ntsync_dev *ntsync_ckpt_dev_new(void) {
    return ntsync_dev_new();
}

void ntsync_ckpt_dev_release(struct ntsync_dev *dev) {
    ntsync_dev_release(dev);
}

void ntsync_ckpt_dev_join(struct fd *fd, struct ntsync_dev *dev) {
    struct ntsync_dev *own = fd->data;
    fd->data = ntsync_dev_retain(dev);
    ntsync_dev_release(own);
}

struct fd *ntsync_ckpt_new(struct ntsync_dev *dev, const struct ntsync_ckpt *d) {
    if (d->type != NTSYNC_SEM && d->type != NTSYNC_MUTEX && d->type != NTSYNC_EVENT)
        return ERR_PTR(_EINVAL);
    struct ntsync_obj *obj = ntsync_obj_new(dev, (enum ntsync_type) d->type);
    if (obj == NULL)
        return ERR_PTR(_ENOMEM);
    switch (obj->type) {
        case NTSYNC_SEM:
            obj->sem.count = d->state[0];
            obj->sem.max = d->state[1];
            break;
        case NTSYNC_MUTEX:
            obj->mutex.owner = d->state[0];
            obj->mutex.count = d->state[1];
            obj->mutex.ownerdead = d->ownerdead != 0;
            break;
        case NTSYNC_EVENT:
            obj->event.manual = d->state[0] != 0;
            obj->event.signaled = d->state[1] != 0;
            break;
    }
    struct fd *fd = ntsync_obj_fd(obj);
    return fd == NULL ? ERR_PTR(_ENOMEM) : fd;
}
