#include <stdlib.h>
#include <string.h>
#include "kernel/pid_ns.h"
#include "kernel/user_ns.h"
#include "debug.h"
#include "kernel/calls.h"
#include "kernel/resource.h"
#include "kernel/fs.h"
#include "kernel/notify.h"
#include "fs/poll.h"
#include "fs/fd.h"
#include "fs/fasync.h"
#include "fs/inode.h"
#include "fs/lease.h"
#include "fs/devices.h"
#include "fs/tty.h"
#include "fs/real.h"

int fd_getflags(struct fd *fd);

// Records the credentials an open was made under (Linux's f_cred), from
// `current`. A descriptor can be made with no task running -- the console's
// tty at startup, a restore before any task is current -- and then there are
// no credentials to record; nothing is allowed to match an unknown one.
//
// Separate from fd_create because the checkpoint restore calls it again: it
// reopens a process's descriptors before that process has its own
// credentials back, and re-stamps them once it does.
void fd_open_creds_stamp(struct fd *fd) {
    if (current == NULL) {
        fd->open_creds.known = false;
        return;
    }
    fd->open_creds.known = true;
    fd->open_creds.tgid = current->tgid;
    fd->open_creds.exec_gen = current->exec_gen;
    fd->open_creds.uid = current->uid;
    fd->open_creds.gid = current->gid;
    fd->open_creds.euid = current->euid;
    fd->open_creds.egid = current->egid;
    fd->open_creds.suid = current->suid;
    fd->open_creds.sgid = current->sgid;
    fd->open_creds.fsuid = current->fsuid;
    fd->open_creds.fsgid = current->fsgid;
    fd->open_creds.cap_effective[0] = current->cap_effective[0];
    fd->open_creds.cap_effective[1] = current->cap_effective[1];
    fd->open_creds.user_ns = current->user_ns != NULL ? current->user_ns->inode : 0;
    fd->open_creds.user_ns_level = current->user_ns != NULL ? current->user_ns->level : 0;
}

__thread enum fd_pwrite_append fd_pwrite_append_now;

bool fd_pwrite_appends(const struct fd *fd) {
    if (fd_pwrite_append_now == FD_PWRITE_APPEND_FORCE)
        return true;
    if (fd_pwrite_append_now == FD_PWRITE_APPEND_NEVER)
        return false;
    return (fd->flags & O_APPEND_) != 0;
}

_Atomic long open_files = 0;

struct fd *fd_create(const struct fd_ops *ops) {
    struct fd *fd = malloc(sizeof(struct fd));
    if (fd == NULL)
        return NULL;
    *fd = (struct fd) {};
    fd->ops = ops;
    atomic_fetch_add_explicit(&open_files, 1, memory_order_relaxed);
    fd->refcount = 1;
    fd->flags = 0;
    fd->mount = NULL;
    fd->mount_flags = 0;
    fd->offset = 0;
    fd->stat.ctime = (dword_t)time(NULL);
    fd_open_creds_stamp(fd);
    list_init(&fd->poll_fds);
    lock_init(&fd->poll_lock, "fd_create_poll\0");
    lock_init(&fd->lock, "fd_create\0");
    lock_init(&fd->pos_lock, "fd_pos\0");
    cond_init(&fd->cond);
    return fd;
}

bool fd_open_creds_match(struct fd *fd) {
    if (!fd->open_creds.known || current == NULL)
        return false;
    return fd->open_creds.tgid == current->tgid &&
           fd->open_creds.exec_gen == current->exec_gen &&
           fd->open_creds.uid == current->uid &&
           fd->open_creds.gid == current->gid &&
           fd->open_creds.euid == current->euid &&
           fd->open_creds.egid == current->egid &&
           fd->open_creds.suid == current->suid &&
           fd->open_creds.sgid == current->sgid &&
           fd->open_creds.fsuid == current->fsuid &&
           fd->open_creds.fsgid == current->fsgid;
}

struct fd *fd_retain(struct fd *fd) {
    fd->refcount++;
    return fd;
}

struct fd *fd_retain_if_live(struct fd *fd) {
    unsigned expected = atomic_load(&fd->refcount);
    do {
        if (expected == 0)
            return NULL;
    } while (!atomic_compare_exchange_weak(&fd->refcount, &expected, expected + 1));
    return fd;
}

int fd_deny_write(struct fd *fd) {
    if (fd->inode == NULL || !S_ISREG(fd->type) || atomic_load(&fd->runs_inode))
        return 0;
    int err = inode_deny_write(fd->inode);
    // (Two threads may run the one description.)
    if (err >= 0 && atomic_exchange(&fd->runs_inode, true))
        inode_allow_write(fd->inode);
    return err;
}

int fd_close(struct fd *fd) {
    int err = 0;
    if (--fd->refcount == 0) {
        // On the last reference to this open file description, which is exactly
        // what Linux reports on, and before ops->close, while the path can
        // still be resolved.
        notify_closed(fd);
        poll_cleanup_fd(fd);
        if (fd->inode != NULL) {
            lease_closed(fd);
            flock_remove_owned_by(fd);
            // Open file description locks are owned by this struct fd; release
            // them when the last reference to the open file description goes
            // away (process POSIX locks, owned by the fdtable, are dropped per
            // close() in fdtable_close).
            file_lock_remove_owned_by(fd, fd);
        }
        if (fd->ops->close)
            err = fd->ops->close(fd);
        // see comment in close in kernel/fs.h
        if (fd->mount && fd->mount->fs->close && fd->mount->fs->close != fd->ops->close) {
            int new_err = fd->mount->fs->close(fd);
            if (new_err < 0)
                err = new_err;
        }

        if (fd->inode) {
            if (fd->writes_inode)
                inode_done_writing(fd->inode);
            if (fd->reads_inode)
                atomic_fetch_sub(&fd->inode->readers, 1);
            if (fd->runs_inode)
                inode_allow_write(fd->inode);
            inode_release(fd->inode);
        }
        if (fd->written_mount != NULL)
            fd->written_mount->writers--;
        if (fd->mount)
            mount_release(fd->mount);
        if (fd->bind_mount)
            mount_release(fd->bind_mount);
        if (fd->aside)
            mount_release(fd->aside);
        if (fd->owned_mount != 0)
            mount_tree_dissolve(fd->owned_mount);
        atomic_fetch_sub_explicit(&open_files, 1, memory_order_relaxed);
        free(fd);
//        fd = NULL; // KLUGE?
    }
    return err;
}

static int fdtable_resize(struct fdtable *table, unsigned size);

struct fdtable *fdtable_new(int size) {
    struct fdtable *fdt;
    if (posix_memalign((void **) &fdt, _Alignof(struct fdtable), sizeof(struct fdtable)) != 0)
        return ERR_PTR(_ENOMEM);
    fdt->refcount = 1;
    fdt->size = 0;
    fdt->files = NULL;
    fdt->cloexec = NULL;
    fdt->lowest = 0;
    fdt->newest = -1;
    lock_init(&fdt->lock, "fdtable_new\0");
    memset(&fdt->readers, 0, sizeof(fdt->readers));
    int err = fdtable_resize(fdt, size);
    if (err < 0) {
        free(fdt);
        return ERR_PTR(err);
    }
    return fdt;
}

struct fdtable *fdtable_retain(struct fdtable *table) {
    table->refcount++;
    return table;
}

static int fdtable_close(struct fdtable *table, fd_t f);

// Not the UAF it resembles in isolation: refcount is atomic, and every
// fdtable_retain() runs under the owning task's general_lock -- which do_exit
// also holds while it releases task->files and nulls the slot (kernel/exit.c).
// So a concurrent retain either precedes teardown (its +1 keeps this release
// from reaching 0) or sees task->files == NULL and skips. See the cross-task
// *_task_files_retain wrappers in fs/proc, fs/sock, and kernel/signal.
//
// The decrement must NOT be taken under table->lock, even though it used to
// be. Those cross-task wrappers exist to be callable from the signal-delivery
// path, which runs holding sighand->lock and often pids_lock, and they are
// carefully written to give up rather than block -- signalfd_wakeup_task()
// trylocks files->lock and bails out when it is busy. But the bail-out
// released the table, and a blocking lock() here meant it then waited for the
// very lock whose trylock had just failed, with pids_lock still in hand. That
// closed a three-lock cycle and wedged the whole emulator:
//
//   A exiting        pids_lock          -> waits for files->lock  (here)
//   B in close(2)    files->lock        -> waits for poll->lock   (epoll_close)
//   C in epoll_wait  poll->lock         -> waits for pids_lock    (pidfd_poll)
//
// Reproduced by tests/manual/pidfd_epoll_deadlock.c, which hammers exactly
// this interleaving; every thread that later wants pids_lock (any fork, any
// exit, any /proc/<pid> lookup) then queues behind A for ever.
//
// refcount is already atomic, so the lock was never what made the decrement
// safe. The teardown, which by definition runs when no other reference -- and
// therefore no other lock holder -- is left, needs none either.
void fdtable_release(struct fdtable *table) {
    if (atomic_fetch_sub(&table->refcount, 1) != 1)
        return;
    // Nobody else has it, so there is nothing to lock it against, and what a
    // close waits for or locks is best not waited for with a lock held.
    for (fd_t f = 0; (unsigned) f < table->size; f++) {
        fdtable_close(table, f);
    }
    free(table->files);
    free(table->cloexec);
    free(table);
}

// Whether another thread may be looking something up in `table`: only one that
// has it as its own does so without the lock.
static bool fdtable_shared(struct fdtable *table) {
    return atomic_load_explicit(&table->refcount, memory_order_seq_cst) > 1 ||
        (current != NULL &&
         __atomic_load_n(&current->native_helper_threads, __ATOMIC_ACQUIRE) != 0);
}

static int fdtable_resize(struct fdtable *table, unsigned size) {
    // currently the only legitimate use of this is to expand the table
    assert(size > table->size);

    struct fd **files = malloc(sizeof(struct fd *) * size);
    if (files == NULL)
        return _ENOMEM;
    memset(files, 0, sizeof(struct fd *) * size);
    if (table->files)
        memcpy(files, table->files, sizeof(struct fd *) * table->size);

    bits_t *cloexec = malloc(BITS_SIZE(size));
    if (cloexec == NULL) {
        free(files);
        return _ENOMEM;
    }
    memset(cloexec, 0, BITS_SIZE(size));
    if (table->cloexec)
        memcpy(cloexec, table->cloexec, BITS_SIZE(table->size));

    // The arrays first, then the size they go with: a thread looking a descriptor
    // up without the lock reads them the other way round (fdtable_find).
    struct fd **old_files = table->files;
    bits_t *old_cloexec = table->cloexec;
    __atomic_store_n(&table->files, files, __ATOMIC_SEQ_CST);
    __atomic_store_n(&table->cloexec, cloexec, __ATOMIC_SEQ_CST);
    __atomic_store_n(&table->size, size, __ATOMIC_SEQ_CST);
    if (old_files != NULL && fdtable_shared(table))
        read_marks_wait(&table->readers);
    free(old_files);
    free(old_cloexec);
    return 0;
}

struct fdtable *fdtable_copy(struct fdtable *table) {
    lock_brief(&table->lock, 0);
    int size = table->size;
    struct fdtable *new_table = fdtable_new(size);
    if (IS_ERR(new_table)) {
        unlock(&table->lock);
        return new_table;
    }
    memcpy(new_table->files, table->files, sizeof(struct fd *) * size);
    for (fd_t f = 0; f < size; f++)
        if (new_table->files[f])
            new_table->files[f]->refcount++;
    memcpy(new_table->cloexec, table->cloexec, BITS_SIZE(size));
    new_table->lowest = table->lowest;
    unlock(&table->lock);
    return new_table;
}

int fdtable_unshare_current(void) {
    struct fdtable *table = current->files;
    if (table->refcount == 1)
        return 0;
    // A copy is a new table, and none is made larger than fs.nr_open, to the
    // next 64.
    lock_brief(&table->lock, 0);
    unsigned used = table->size;
    while (used > 0 && table->files[used - 1] == NULL)
        used--;
    unlock(&table->lock);
    if ((long) used > ((fs_nr_open_value() + 63) & ~63l))
        return _EMFILE;

    struct fdtable *new_table = fdtable_copy(table);
    if (IS_ERR(new_table))
        return (int) PTR_ERR(new_table);
    // Under general_lock, as an exit gives its table up: whoever took a reference to
    // the old one there may still be at it, with locks a close cannot be under
    // (signalfd_wakeup_task), and must not be left with the last.
    lock(&current->general_lock, 0);
    current->files = new_table;
    unlock(&current->general_lock);
    fdtable_release(table);
    return 0;
}

static int fdtable_expand(struct fdtable *table, fd_t max) {
    unsigned size = max + 1;
    if (size > rlimit(RLIMIT_NOFILE_))
        return _EMFILE;
    if (table->size >= size)
        return 0;
    // To the next power of two, not by one: each time copies the table, and the
    // other threads wait for it.
    unsigned room = 64;
    while (room < size)
        room *= 2;
    return fdtable_resize(table, room);
}

// Whether f_install would find a descriptor now: a free slot below
// RLIMIT_NOFILE, or room to grow the table to one. Linux reserves the
// descriptor before accept() takes a connection off the queue
// (get_unused_fd_flags, then do_accept), so a process at its limit gets
// EMFILE at once and the connection stays queued for later. Taking the
// connection first and failing to install it closed it: the client was
// dropped. Another thread can still take the slot in between; accept then
// fails on install as before, which is no worse.
bool f_has_room(void) {
    struct fdtable *table = current->files;
    lock_brief(&table->lock, 0);
    unsigned limit = (unsigned) rlimit(RLIMIT_NOFILE_);
    unsigned size = limit < table->size ? limit : table->size;
    bool room = size < limit;
    for (unsigned f = table->lowest; !room && f < size; f++)
        room = table->files[f] == NULL;
    unlock(&table->lock);
    return room;
}

struct fd *fdtable_get(struct fdtable *table, fd_t f) {
    if (f < 0 || (unsigned) f >= table->size)
        return NULL;
    return table->files[f];
}

// ---- what a call holds on to
//
// Another thread can close a descriptor while a call is using it, and the file
// has to outlive that: Linux takes a reference where it looks the descriptor
// up, and drops it as the call ends (fdget, fdput). Here a call looks one up in
// some two hundred places, none of which kept a reference, so a read() in one
// thread and the close() of its descriptor in another was a use of freed memory
// -- the end of the app, from an ordinary program. tests/manual/fd_close_race.c.
//
// So f_get takes the reference, and the end of the call drops it: the two
// places a call comes in by (handle_syscall_interrupt, syscall_dispatch_native)
// note where they started and let go of what was added since. By host thread,
// not task: a native program's threads share one.
#define FD_HOLDS_KEPT 16
static __thread struct {
    bool in_call;
    unsigned count, room;       // room: of `more`, past the first few
    struct fd *held[FD_HOLDS_KEPT];
    struct fd **more;
} fd_holds;

unsigned fd_hold_begin(void) {
    fd_holds.in_call = true;
    return fd_holds.count;
}

void fd_hold_end(unsigned mark) {
    while (fd_holds.count > mark) {
        unsigned i = --fd_holds.count;
        fd_close(i < FD_HOLDS_KEPT ? fd_holds.held[i] : fd_holds.more[i - FD_HOLDS_KEPT]);
    }
    if (mark == 0) {
        fd_holds.in_call = false;
        if (fd_holds.more != NULL) {
            free(fd_holds.more);
            fd_holds.more = NULL;
            fd_holds.room = 0;
        }
    }
}

// Whether anything but this thread can change what current's `refcount`ed table
// or directories hold. Another task that is only looking makes it seem so for a
// moment, which costs a little and is no harm.
static bool others_change(atomic_uint *refcount) {
    return atomic_load_explicit(refcount, memory_order_acquire) != 1 ||
        __atomic_load_n(&current->native_helper_threads, __ATOMIC_ACQUIRE) != 0;
}

// Keep `fd` until the call ends. The caller holds the lock, or the mark, that
// keeps it where it was found.
static void fd_hold(struct fd *fd) {
    fd_hold_in_call(fd); // (the kernel's own work, outside any call: as it was)
}
bool fd_hold_in_call(struct fd *fd) {
    if (!fd_holds.in_call)
        return false;
    // A call mostly looks up the same one again.
    for (unsigned i = fd_holds.count, n = 0; i > 0 && n < 4; i--, n++)
        if (fd == (i <= FD_HOLDS_KEPT ? fd_holds.held[i - 1] : fd_holds.more[i - 1 - FD_HOLDS_KEPT]))
            return true;
    unsigned i = fd_holds.count;
    if (i < FD_HOLDS_KEPT) {
        fd_holds.held[i] = fd;
    } else {
        if (i - FD_HOLDS_KEPT == fd_holds.room) {
            unsigned room = fd_holds.room == 0 ? 64 : fd_holds.room * 2;
            struct fd **more = realloc(fd_holds.more, room * sizeof(*more));
            if (more == NULL)
                return false;
            fd_holds.more = more;
            fd_holds.room = room;
        }
        fd_holds.more[i - FD_HOLDS_KEPT] = fd;
    }
    fd_holds.count++;
    fd_retain(fd);
    return true;
}

void fs_hold_fds(struct fs_info *fs) {
    if (fs->root != NULL)
        fd_hold(fs->root);
    if (fs->pwd != NULL)
        fd_hold(fs->pwd);
}

// fdtable_get without the lock, for a thread that has marked itself
// (util/read_marks.h). Until it takes the mark off, what this found is not
// freed. The size before the array: fdtable_resize.
static struct fd *fdtable_find(struct fdtable *table, fd_t f) {
    if (f < 0 || (unsigned) f >= __atomic_load_n(&table->size, __ATOMIC_ACQUIRE))
        return NULL;
    struct fd **files = __atomic_load_n(&table->files, __ATOMIC_SEQ_CST);
    return __atomic_load_n(&files[f], __ATOMIC_SEQ_CST);
}

// Every read, write and fstat starts here, and the threads of a program did
// them one at a time while this took the table's lock: six threads reading
// /dev/zero, each through a descriptor of its own, got 0.65 of the reads one
// did alone (4.5 times as many on Linux).
struct fd *f_get(fd_t f) {
    struct fdtable *table = current->files;
    if (!others_change(&table->refcount))
        return fdtable_get(table, f);
    atomic_int *mark = read_mark(&table->readers);
    struct fd *fd = fdtable_find(table, f);
    if (fd != NULL)
        fd_hold(fd);
    read_unmark(mark);
    return fd;
}

// Whether `f` closes on exec, for a thread without the lock. Not whether it is open.
static bool fdtable_closes_on_exec(struct fdtable *table, fd_t f) {
    atomic_int *mark = read_mark(&table->readers);
    bool set = false;
    if (f >= 0 && (unsigned) f < __atomic_load_n(&table->size, __ATOMIC_SEQ_CST))
        set = bit_test(f, __atomic_load_n(&table->cloexec, __ATOMIC_SEQ_CST));
    read_unmark(mark);
    return set;
}

struct fd *f_get_retain(fd_t f) {
    struct fdtable *table = current->files;
    atomic_int *mark = read_mark(&table->readers);
    struct fd *fd = fdtable_find(table, f);
    if (fd != NULL)
        fd_retain(fd);
    read_unmark(mark);
    return fd;
}

// The table is locked, and `fd` comes with the reference the slot will have. On an
// error it is the caller's to close, once the table is unlocked.
static fd_t f_install_start(struct fd *fd, fd_t start) {
    assert(start >= 0);
    struct fdtable *table = current->files;
    unsigned size = (unsigned)rlimit(RLIMIT_NOFILE_);
    if (size > table->size)
        size = table->size;

    bool from_lowest = (unsigned) start <= table->lowest;
    fd_t f = from_lowest ? (fd_t) table->lowest : start;
    for (; (unsigned) f < size; f++)
        if (table->files[f] == NULL)
            break;
    if ((unsigned) f >= size) {
        int err = fdtable_expand(table, f);
        if (err < 0)
            f = err;
    }

    if (f >= 0) {
        __atomic_store_n(&table->files[f], fd, __ATOMIC_SEQ_CST);
        bit_clear(f, table->cloexec);
        if (from_lowest)
            table->lowest = (unsigned) f + 1;
    }
    return f;
}

fd_t f_install(struct fd *fd, int flags) {
    // Before it can be found, and before the lock: this may ask the host.
    if (flags & O_NONBLOCK_)
        fd_setflags(fd, O_NONBLOCK_);
    lock_brief(&current->files->lock, 0);
    fd_t f = f_install_start(fd, 0);
    if (f >= 0) {
        __atomic_store_n(&current->files->newest, f, __ATOMIC_RELAXED);
        if (flags & O_CLOEXEC_)
            bit_set(f, current->files->cloexec);
    }
    unlock(&current->files->lock);
    if (f < 0)
        fd_close(fd);
    return f;
}

// Take a descriptor out of the table without closing it, so the caller can
// drop the reference with no table lock held. Caller holds table->lock.
//
// Splitting close into these two halves is load-bearing, and it is not a
// tidiness change. fd_close runs the filesystem's ->close, and that is allowed
// to BLOCK on something arbitrary -- for a FUSE file it is a round trip to a
// guest daemon, since close(2) sends FUSE_FLUSH and waits for the answer so
// the daemon can report a write error. If that daemon is a THREAD of this
// process, it shares this fd table, and its next read of /dev/fuse wants the
// very lock the closing thread is holding. Nobody answers and both threads
// are stuck for good.
//
// That is not hypothetical: measured before this split, a program serving a
// FUSE filesystem from one of its own threads -- which is what libfuse's
// multi-threaded loop produces, and what anything that mounts a filesystem
// for its own use looks like -- hung in close(2) of a second descriptor on
// the mount and never came back. The daemon thread was seen answering the
// READ and then never receiving the FLUSH.
//
// The rule this establishes: table->lock covers the SLOT, never the
// filesystem work behind it.
static struct fd *fdtable_detach(struct fdtable *table, fd_t f) {
    struct fd *fd = fdtable_get(table, f);
    if (fd == NULL)
        return NULL;
    __atomic_store_n(&table->files[f], NULL, __ATOMIC_SEQ_CST);
    bit_clear(f, table->cloexec);
    if ((unsigned) f < table->lowest)
        table->lowest = (unsigned) f;
    return fd;
}

// Finish what fdtable_detach started. MUST run with no table lock held.
static int fdtable_finish_close(struct fd *fd, struct fdtable *owner) {
    // A thread that found it just before it was taken out may not have its
    // reference yet.
    if (fdtable_shared(owner))
        read_marks_wait(&owner->readers);
    if (fd->inode != NULL) // temporary hack for files like sockets that right now don't have inodes but will eventually
        file_lock_remove_owned_by(fd, owner);
    mq_fd_flush(fd);
    return fd_close(fd);
}

// Put `fd` at an exact descriptor number, growing the table if it is short.
//
// f_install cannot do this -- it picks the lowest free number, which is the
// right rule for open(2) and the wrong one for a restore, where the number is
// part of what is being restored. dup2 has the mechanism but not the shape:
// it copies an existing descriptor rather than adopting a new one.
//
// Takes ownership of `fd` on success, and closes it on failure, so a caller
// never has to decide which. Anything already at that number is closed.
int fdtable_install_at(struct fdtable *table, fd_t f, struct fd *fd, bool cloexec) {
    if (f < 0) {
        fd_close(fd);
        return _EBADF;
    }
    lock_brief(&table->lock, 0);
    int err = fdtable_expand(table, f);
    if (err < 0) {
        unlock(&table->lock);
        fd_close(fd);
        return err;
    }
    struct fd *replaced = fdtable_detach(table, f);
    __atomic_store_n(&table->files[f], fd, __ATOMIC_SEQ_CST);
    if (cloexec)
        bit_set(f, table->cloexec);
    else
        bit_clear(f, table->cloexec);
    unlock(&table->lock);
    if (replaced != NULL)
        fdtable_finish_close(replaced, table);
    return 0;
}

// Detach and close in one step, for fdtable_release, when no other thread can
// be sharing this table. Anywhere else, use fdtable_detach and close outside
// the lock; see the note above.
static int fdtable_close(struct fdtable *table, fd_t f) {
    struct fd *fd = fdtable_detach(table, f);
    if (fd == NULL)
        return _EBADF;
    return fdtable_finish_close(fd, table);
}

int f_close(fd_t f) {
    struct fdtable *table = current->files;
    // Past the table's end, as for most of those a program closes without
    // knowing which are open.
    if (f < 0 || (unsigned) f >= __atomic_load_n(&table->size, __ATOMIC_ACQUIRE))
        return _EBADF;
    lock_brief(&table->lock, 0);
    struct fd *fd = fdtable_detach(table, f);
    unlock(&table->lock);
    if (fd == NULL)
        return _EBADF;
    // Outside the lock: ->close may block on a guest process, and a sibling
    // thread must be able to keep using this table while it does.
    return fdtable_finish_close(fd, table);
}

dword_t sys_close(fd_t f) {
    STRACE("close(%d)", f);
    return f_close(f);
}

void fdtable_do_cloexec(struct fdtable *table) {
    for (fd_t f = 0; ; f++) {
        lock_brief(&table->lock, 0);
        while ((unsigned) f < table->size && !bit_test(f, table->cloexec))
            f++;
        bool done = (unsigned) f >= table->size;
        struct fd *fd = done ? NULL : fdtable_detach(table, f);
        unlock(&table->lock);
        if (done)
            break;
        if (fd != NULL)
            fdtable_finish_close(fd, table);
    }
}

#define F_DUPFD_ 0
#define F_GETFD_ 1
#define F_SETFD_ 2
#define F_GETFL_ 3
#define F_SETFL_ 4

#define F_SETOWN_ 8
#define F_GETOWN_ 9
#define F_SETSIG_ 10
#define F_GETSIG_ 11
#define F_SETOWN_EX_ 15
#define F_SETLEASE_ 1024
#define F_GETLEASE_ 1025
#define F_DUPFD_QUERY_ 1027
#define F_CREATED_QUERY_ 1028
#define F_GET_RW_HINT_ 1035
#define F_SET_RW_HINT_ 1036
#define RWH_WRITE_LIFE_EXTREME_ 5
#define F_SETPIPE_SZ_ 1031
#define F_GETPIPE_SZ_ 1032
#define F_GETOWN_EX_ 16

// struct f_owner_ex.type values (arch-independent; int fields).
#define F_OWNER_TID_ 0
#define F_OWNER_PID_ 1
#define F_OWNER_PGRP_ 2

// struct f_owner_ex { int type; pid_t pid; } -- identical 8-byte layout on
// every guest ABI (i386/amd64/arm64/riscv64 all use int for both fields).
struct f_owner_ex_ {
    int_t type;
    pid_t_ pid;
};

// F_SETOWN validation, shared by F_SETOWN and F_SETOWN_EX. Linux validates the
// target exists: who > 0 must be a live pid, who < 0 must be a live process
// group (kill_group uses the same pid_get() check for -pgid). who == 0 clears
// the owner and is always accepted. Returns 0 on success, _ESRCH otherwise.
int fd_setown(struct fd *fd, pid_t_ who, bool tid) {
    if (who == 0) {
        fd_setown_global(fd, 0, false);
        return 0;
    }
    complex_lockt(&pids_lock, 0);
    bool target_exists = who > 0 ?
        pid_get_task_zombie(who) != NULL :
        pid_get(-who) != NULL;
    unlock(&pids_lock);
    if (!target_exists)
        return _ESRCH;
    // Kept as the machine's number (kernel/pid_ns.h): whoever asks later
    // may be in another pid namespace.
    fd_setown_global(fd, who > 0 ? current_pid_global(who) : -current_pid_global(-who), tid);
    return 0;
}

void fd_setown_global(struct fd *fd, pid_t_ who, bool tid) {
    fd->owner = who;
    fd->async.owner_tid = tid;
    fd->async.owner_uid = current->uid;
    fd->async.owner_euid = current->euid;
    fasync_owner_changed(fd);
}

pid_t_ fd_getown(struct fd *fd) {
    return fd->owner >= 0 ? current_pid_shown(fd->owner) : -current_pid_shown(-fd->owner);
}

#define F_GETLK_ 5
#define F_SETLK_ 6
#define F_SETLKW_ 7
#define F_GETLK64_ 12
#define F_SETLK64_ 13
#define F_SETLKW64_ 14

// Open file description locks. Same flock argument layout as the matching
// F_*LK / F_*LK64 commands on each ABI, but owned by the open file description
// rather than the process. glibc (LFS) and musl both route these through the
// 64-bit struct flock, so the i386 path reads a struct flock_ (like F_*LK64).
#define F_OFD_GETLK_ 36
#define F_OFD_SETLK_ 37
#define F_OFD_SETLKW_ 38

#define F_DUPFD_CLOEXEC_ 1030
#define F_ADD_SEALS_ 1033
#define F_GET_SEALS_ 1034
#define CLOSE_RANGE_UNSHARE_ (1U << 1)
#define CLOSE_RANGE_CLOEXEC_ (1U << 2)

dword_t sys_dup(fd_t f) {
    STRACE("dup(%d)", f);
    struct fdtable *table = current->files;
    lock_brief(&table->lock, 0);
    struct fd *fd = fdtable_get(table, f);
    fd_t new_f = _EBADF;
    if (fd != NULL)
        new_f = f_install_start(fd_retain(fd), 0);
    unlock(&table->lock);
    if (fd != NULL && new_f < 0)
        fd_close(fd);
    return new_f;
}

dword_t sys_dup3(fd_t f, fd_t new_f, int_t flags) {
    STRACE("dup3(%d, %d, %d)", f, new_f, flags);
    if (flags & ~O_CLOEXEC_)
        return _EINVAL;
    if (new_f < 0)
        return _EBADF;
    if (f == new_f)
        return _EINVAL;
    struct fdtable *table = current->files;
    lock_brief(&table->lock, 0);
    struct fd *fd = fdtable_get(table, f);
    if (fd == NULL) {
        unlock(&table->lock);
        return _EBADF;
    }
    int err = fdtable_expand(table, new_f);
    if (err < 0) {
        unlock(&table->lock);
        // A number past the limit is one no descriptor can have: EBADF, and
        // not the EMFILE of a table with no room.
        return err == _EMFILE ? _EBADF : err;
    }
    fd_retain(fd);
    // Whatever was on the target slot is replaced now and closed below, once
    // the lock is gone -- its ->close may block. dup2 has already taken
    // effect by then, which is what a caller expects.
    struct fd *replaced = fdtable_detach(table, new_f);
    __atomic_store_n(&table->files[new_f], fd, __ATOMIC_SEQ_CST);
    bit_clear(new_f, table->cloexec);
    if (flags & O_CLOEXEC_)
        bit_set(new_f, table->cloexec);
    unlock(&table->lock);
    if (replaced != NULL)
        fdtable_finish_close(replaced, table);
    return new_f;
}

dword_t sys_dup2(fd_t f, fd_t new_f) {
    if (new_f < 0)
        return _EBADF;
    if (f == new_f) {
        struct fd *fd = f_get(f);
        if (fd == NULL)
            return _EBADF;
        return new_f;
    }
    return sys_dup3(f, new_f, 0);
}

dword_t sys_close_range(dword_t first, dword_t last, dword_t flags) {
    STRACE("close_range(%u, %u, %#x)", first, last, flags);
    if (flags & ~(CLOSE_RANGE_UNSHARE_ | CLOSE_RANGE_CLOEXEC_))
        return _EINVAL;
    if (last < first)
        return _EINVAL;

    if (flags & CLOSE_RANGE_UNSHARE_) {
        int err = fdtable_unshare_current();
        if (err < 0)
            return err;
    }

    struct fdtable *table = current->files;
    lock_brief(&table->lock, 0);
    if (table->size == 0 || first >= table->size) {
        unlock(&table->lock);
        return 0;
    }

    unsigned end = last;
    if (end >= table->size)
        end = table->size - 1;

    for (fd_t f = (fd_t) first; (unsigned) f <= end; f++) {
        if (table->files[f] == NULL)
            continue;
        if (flags & CLOSE_RANGE_CLOEXEC_) {
            bit_set(f, table->cloexec);
            continue;
        }
        // One at a time, each closed with the lock released: a blocking
        // ->close must not keep a sibling thread out of the table. Linux does
        // not make close_range atomic either -- descriptors go away as it
        // walks -- so the observable behaviour is the same.
        struct fd *fd = fdtable_detach(table, f);
        unlock(&table->lock);
        fdtable_finish_close(fd, table);
        lock_brief(&table->lock, 0);
        // The table can only have grown while unlocked (fdtable_expand never
        // shrinks it), so `end` stays in range; re-clamp anyway rather than
        // depend on that from here.
        if (table->size == 0)
            break;
        if (end >= table->size)
            end = table->size - 1;
    }
    unlock(&table->lock);
    return 0;
}

int fd_getflags(struct fd *fd) {
    // An O_PATH descriptor is a location, not an open file: Linux reports
    // O_PATH and the lookup flags it was opened with, never an access mode --
    // and no filesystem's getflags knows of it (realfs asks the host, whose
    // open was an ordinary read-only one).
    if (fd->flags & O_PATH_)
        return fd->flags & (O_PATH_ | O_DIRECTORY_ | O_NOFOLLOW_);
    int flags = fd->ops->getflags ? fd->ops->getflags(fd) : (int) fd->flags;
    if (flags < 0)
        return flags;
    // Linux drops the creation flags once the open is done (do_dentry_open),
    // and O_CLOEXEC is a descriptor flag (F_GETFD), never a status flag.
    // (O_NOATIME and O_DIRECT are kept here alone; no filesystem's getflags has them.)
    return (flags & ~(O_CREAT_ | O_EXCL_ | O_NOCTTY_ | O_TRUNC_ | O_CLOEXEC_)) |
        (fd->flags & (O_NOATIME_ | O_DIRECT_)) |
        (fd->async.on ? O_ASYNC_ : 0);
}

int fd_setflags(struct fd *fd, int flags) {
    if (fd->ops->setflags)
        return fd->ops->setflags(fd, flags);
    fd->flags = (fd->flags & ~FD_ALLOWED_FLAGS) | (flags & FD_ALLOWED_FLAGS);
    return 0;
}

// Held to look at a description's flags and write them back changed. Without it
// one thread's FIONBIO put back the O_APPEND another's F_SETFL had just taken off.
// One of a few for all of them: it is held for a moment, and seldom wanted.
static lock_t flags_locks[16] = {[0 ... 15] = LOCK_INITIALIZER_NAMED("fd_flags")};

lock_t *fd_flags_lock(struct fd *fd) {
    lock_t *l = &flags_locks[((uintptr_t) fd >> 8) % 16];
    lock(l, 0);
    return l;
}

int fd_set_nonblock(struct fd *fd, bool on) {
    lock_t *flags_lock = fd_flags_lock(fd);
    int flags = fd_getflags(fd);
    int err = flags < 0 ? flags : fd_setflags(fd, on ? flags | O_NONBLOCK_ : flags & ~O_NONBLOCK_);
    unlock(flags_lock);
    return err;
}

// Files and directories only, as on Linux (FMODE_ATOMIC_POS), and of those the
// ones whose position AOK keeps: the host does as much for a file whose position
// is its own. And not while nobody else can be using the description.
bool fd_pos_lock(struct fd *fd) {
    if (S_ISREG(fd->type)) {
        if (fd->ops->read == realfs_read && !fd->realfs_own_offset)
            return false;
        if (fd->refcount <= 1 && current != NULL && current->files->refcount <= 1)
            return false;
    } else if (!S_ISDIR(fd->type)) {
        return false;
    }
    lock(&fd->pos_lock, 0);
    return true;
}

void fd_pos_unlock(struct fd *fd, bool locked) {
    if (locked)
        unlock(&fd->pos_lock);
}

// F_GET_RW_HINT and F_SET_RW_HINT: how long what is written to the file is
// expected to live. A note for a disk that sorts its writes by it, and RocksDB
// reads its own back; the file keeps it while anyone has it open.
static int fcntl_write_hint(struct fd *fd, guest_addr_t arg, bool set) {
    qword_t hint = fd->inode != NULL ? atomic_load(&fd->inode->write_hint) : fd->write_hint;
    if (!set)
        return user_put(arg, hint) ? _EFAULT : 0;
    struct statbuf stat = {};
    int err = generic_fstat(fd, &stat);
    if (err < 0)
        return err;
    if (current->fsuid != stat.uid && !capable_wrt_inode(&stat, CAP_FOWNER_))
        return _EPERM;
    if (user_get(arg, hint))
        return _EFAULT;
    if (hint > RWH_WRITE_LIFE_EXTREME_)
        return _EINVAL;
    if (fd->inode != NULL)
        atomic_store(&fd->inode->write_hint, hint);
    else
        fd->write_hint = hint;
    return 0;
}

// F_DUPFD and F_DUPFD_CLOEXEC, which is the dup most programs use. It went
// without the table's lock until 2026-12-28: two threads were given the same
// number, and the bit that closes it on exec was lost. dup_together.c.
static dword_t fcntl_dupfd(struct fdtable *table, struct fd *fd, fd_t start, bool cloexec) {
    lock_brief(&table->lock, 0);
    fd_t f = f_install_start(fd_retain(fd), start);
    if (f >= 0 && cloexec)
        bit_set(f, table->cloexec);
    unlock(&table->lock);
    if (f < 0)
        fd_close(fd);
    return (dword_t) f;
}

// A process's lock on a file goes when it closes any descriptor of that file. One
// closed while this call was taking the lock did not see it, so it goes now, and
// the call says what the close made of the descriptor (as Linux's fcntl_setlk).
// The other side is fdtable_finish_close: it empties the slot, then looks for
// locks; this adds the lock, then looks at the slot.
static dword_t fcntl_process_lock(struct fdtable *table, fd_t f, struct fd *fd, struct flock_ *flock, bool blocking) {
    bool unlocks = flock->type == F_UNLCK_;
    int err = fcntl_setlk(fd, flock, blocking, false);
    if (err < 0 || unlocks || !fdtable_shared(table))
        return (dword_t) err;
    atomic_thread_fence(memory_order_seq_cst);
    atomic_int *mark = read_mark(&table->readers);
    bool there = fdtable_find(table, f) == fd;
    read_unmark(mark);
    if (there)
        return (dword_t) err;
    file_lock_remove_owned_by(fd, table);
    return _EBADF;
}

static dword_t sys_fcntl_common(fd_t f, dword_t cmd, guest_addr_t arg, bool guest64_locks) {
    struct fdtable *table = current->files;
    struct fd *fd = f_get_retain(f);
    if (fd == NULL)
        return _EBADF;
    // An O_PATH descriptor answers only what is about the descriptor itself
    // (Linux's check_fcntl_cmd); locks, seals, owners and status flags are
    // about an open file, which it is not: EBADF.
    if ((fd->flags & O_PATH_) && cmd != F_DUPFD_ && cmd != F_DUPFD_CLOEXEC_ &&
            cmd != F_GETFD_ && cmd != F_SETFD_ && cmd != F_GETFL_) {
        fd_close(fd);
        return _EBADF;
    }
    struct flock32_ flock32;
    struct flock_ flock;
    // struct flock_/flock32_ append an iSH-internal comm[16] after the guest-
    // visible fields; only the leading guest-ABI bytes (through l_pid) may cross
    // the user boundary. Copying sizeof would over-read and -- on F_GETLK
    // write-back -- overflow the guest's on-stack struct flock and smash its
    // return address (the i386 fcntl_lock/fcntl_ofd crash). The amd64 path uses
    // struct flock_amd64, which has no comm, so it was unaffected.
    const size_t flock_guest_size = offsetof(struct flock_, comm);
    const size_t flock32_guest_size = offsetof(struct flock32_, comm);
    dword_t ret;
    // A 64-bit program has no other lock commands than the plain ones.
    if (guest64_locks && (cmd == F_GETLK64_ || cmd == F_SETLK64_ || cmd == F_SETLKW64_)) {
        fd_close(fd);
        return _EINVAL;
    }
    switch (cmd) {
        case F_DUPFD_:
            STRACE("fcntl(%d, F_DUPFD, %d)", f, arg);
            // Linux: arg < 0 or arg >= RLIMIT_NOFILE is EINVAL. arg is unsigned,
            // so a negative guest value is already a huge value caught here --
            // this also avoids tripping f_install_start's assert(start >= 0).
            if ((uint64_t) arg >= (uint64_t) rlimit(RLIMIT_NOFILE_)) {
                ret = _EINVAL;
                break;
            }
            ret = fcntl_dupfd(table, fd, (fd_t) arg, false);
            break;

        case F_DUPFD_CLOEXEC_:
            STRACE("fcntl(%d, F_DUPFD_CLOEXEC, %d)", f, arg);
            if ((uint64_t) arg >= (uint64_t) rlimit(RLIMIT_NOFILE_)) {
                ret = _EINVAL;
                break;
            }
            ret = fcntl_dupfd(table, fd, (fd_t) arg, true);
            break;

        case F_GETFD_:
            STRACE("fcntl(%d, F_GETFD)", f);
            ret = fdtable_closes_on_exec(table, f);
            break;
        case F_SETFD_:
            STRACE("fcntl(%d, F_SETFD, 0x%x)", f, arg);
            lock_brief(&table->lock, 0);
            if (arg & 1)
                bit_set(f, table->cloexec);
            else
                bit_clear(f, table->cloexec);
            unlock(&table->lock);
            ret = 0;
            break;

        case F_GETFL_:
            STRACE("fcntl(%d, F_GETFL)", f);
            ret = fd_getflags(fd);
            break;
        case F_SETFL_:
            STRACE("fcntl(%d, F_SETFL, %#x)", f, arg);
            if ((arg ^ (dword_t) fd_getflags(fd)) & O_APPEND_ && file_flags(fd->mount, NULL, fd) & FILE_APPEND_) {
                ret = _EPERM;
                break;
            }
            // A pipe's is about packets; elsewhere it is for files with blocks.
            if ((arg & O_DIRECT_) && !S_ISFIFO(fd->type) && !S_ISREG(fd->type) && !S_ISBLK(fd->type)) {
                ret = _EINVAL;
                break;
            }
            // Turned on, it is its owner's to ask, as at the open.
            if ((arg & O_NOATIME_) && !(fd->flags & O_NOATIME_) && fd->mount != NULL) {
                struct statbuf stat;
                ret = fd->mount->fs->fstat(fd, &stat);
                if ((int) ret >= 0 && current->fsuid != stat.uid && !capable_wrt_inode(&stat, CAP_FOWNER_))
                    ret = _EPERM;
                if ((int) ret < 0)
                    break;
            }
            // As Linux's setfl: a file with no signals to send says yes, and
            // F_GETFL then that it is not so.
            lock_t *flags_lock = fd_flags_lock(fd);
            ret = 0;
            if (!(arg & O_ASYNC_) != !fd->async.on && fasync_supported(fd))
                ret = fasync_set(fd, f, arg & O_ASYNC_);
            if ((int) ret >= 0)
                ret = fd_setflags(fd, arg);
            if ((int) ret >= 0)
                fd->flags = (fd->flags & ~(O_NOATIME_ | O_DIRECT_)) | (arg & (O_NOATIME_ | O_DIRECT_));
            unlock(flags_lock);
            break;

        case F_GETOWN_:
            STRACE("fcntl(%d, F_GETOWN)", f);
            ret = (dword_t) fd_getown(fd);
            break;
        case F_SETOWN_: {
            pid_t_ who = (pid_t_) arg;
            STRACE("fcntl(%d, F_SETOWN, %d)", f, who);
            ret = fd_setown(fd, who, false);
            break;
        }
        // Which signal says the file has something, 0 being SIGIO and no word of
        // which file.
        case F_GETSIG_:
            STRACE("fcntl(%d, F_GETSIG)", f);
            ret = (dword_t) fd->async.sig;
            break;
        case F_SETSIG_:
            STRACE("fcntl(%d, F_SETSIG, %d)", f, arg);
            ret = _EINVAL;
            if ((dword_t) arg < NUM_SIGS) {
                fd->async.sig = (int) arg;
                ret = 0;
            }
            break;

        // glibc implements fcntl(fd, F_GETOWN) by issuing F_GETOWN_EX with a
        // pointer to struct f_owner_ex (to avoid the signed-pid ambiguity of
        // the plain return value), so a program calling F_GETOWN never reaches
        // the F_GETOWN_ case above -- F_GETOWN_EX must be handled or every
        // F_GETOWN returns EINVAL.
        case F_GETOWN_EX_: {
            STRACE("fcntl(%d, F_GETOWN_EX)", f);
            struct f_owner_ex_ owner_ex;
            pid_t_ who = fd_getown(fd);
            if (who < 0) {
                owner_ex.type = F_OWNER_PGRP_;
                owner_ex.pid = -who;
            } else {
                // who == 0 (no owner) reports as F_OWNER_TID with pid 0, like
                // Linux; who > 0 is a pid owner.
                owner_ex.type = who > 0 && !fd->async.owner_tid ? F_OWNER_PID_ : F_OWNER_TID_;
                owner_ex.pid = who;
            }
            if (user_write(arg, &owner_ex, sizeof(owner_ex))) {
                ret = _EFAULT;
                break;
            }
            ret = 0;
            break;
        }
        case F_SETOWN_EX_: {
            STRACE("fcntl(%d, F_SETOWN_EX)", f);
            struct f_owner_ex_ owner_ex;
            if (user_read(arg, &owner_ex, sizeof(owner_ex))) {
                ret = _EFAULT;
                break;
            }
            pid_t_ who;
            switch (owner_ex.type) {
                case F_OWNER_TID_:
                case F_OWNER_PID_:
                    who = owner_ex.pid;
                    break;
                case F_OWNER_PGRP_:
                    who = -owner_ex.pid;
                    break;
                default:
                    ret = _EINVAL;
                    goto owner_ex_done;
            }
            ret = fd_setown(fd, who, owner_ex.type == F_OWNER_TID_);
        owner_ex_done:
            break;
        }

        case F_GETLK_:
            STRACE("fcntl(%d, F_GETLK, %#x)", f, arg);
            if (guest64_locks) {
                // amd64 native struct flock (l_start at offset 8); translate
                // field-by-field -- it is NOT layout-compatible with flock_.
                struct flock_amd64 flock64;
                if (user_read(arg, &flock64, sizeof(flock64))) {
                    ret = _EFAULT;
                    break;
                }
                flock.type = flock64.type;
                flock.whence = flock64.whence;
                flock.start = flock64.start;
                flock.len = flock64.len;
                flock.pid = flock64.pid;
                ret = fcntl_getlk(fd, &flock, false);
                // ret is unsigned (dword_t); fcntl_getlk returns a signed int
                // that is negative on error, so test the sign rather than
                // ret >= 0 (always true for an unsigned).
                if ((sdword_t) ret >= 0) {
                    flock64.type = flock.type;
                    flock64.whence = flock.whence;
                    flock64.start = flock.start;
                    flock64.len = flock.len;
                    flock64.pid = flock.pid;
                    if (user_write(arg, &flock64, sizeof(flock64)))
                        ret = _EFAULT;
                }
            } else {
                if (user_read(arg, &flock32, flock32_guest_size)) {
                    ret = _EFAULT;
                    break;
                }
                flock.type = flock32.type;
                flock.whence = flock32.whence;
                flock.start = flock32.start;
                flock.len = flock32.len;
                flock.pid = flock32.pid;
                ret = fcntl_getlk(fd, &flock, false);
                if ((sdword_t) ret >= 0) {
                    flock32.type = flock.type;
                    flock32.whence = flock.whence;
                    flock32.start = (unsigned)flock.start;
                    flock32.len = (unsigned)flock.len;
                    flock32.pid = flock.pid;
                    if (user_write(arg, &flock32, flock32_guest_size))
                        ret = _EFAULT;
                }
            }
            break;

        case F_GETLK64_:
            STRACE("fcntl(%d, F_GETLK64, %#x)", f, arg);
            if (user_read(arg, &flock, flock_guest_size))
                ret = _EFAULT;
            else {
                ret = fcntl_getlk(fd, &flock, false);
                if ((sdword_t) ret >= 0)
                    if (user_write(arg, &flock, flock_guest_size))
                        ret = _EFAULT;
            }
            break;

        case F_SETLK_:
        case F_SETLKW_:
            STRACE("fcntl(%d, F_SETLK%*s, %#x)", f, cmd == F_SETLKW_, "W", arg);
            if (guest64_locks) {
                // amd64 native struct flock (l_start at offset 8); translate
                // field-by-field -- it is NOT layout-compatible with flock_.
                struct flock_amd64 flock64;
                if (user_read(arg, &flock64, sizeof(flock64))) {
                    ret = _EFAULT;
                    break;
                }
                flock.type = flock64.type;
                flock.whence = flock64.whence;
                flock.start = flock64.start;
                flock.len = flock64.len;
                flock.pid = flock64.pid;
                ret = fcntl_process_lock(table, f, fd, &flock, cmd == F_SETLKW_);
            } else {
                if (user_read(arg, &flock32, flock32_guest_size)) {
                    ret = _EFAULT;
                    break;
                }
                flock.type = flock32.type;
                flock.whence = flock32.whence;
                flock.start = flock32.start;
                flock.len = flock32.len;
                flock.pid = flock32.pid;
                ret = fcntl_process_lock(table, f, fd, &flock, cmd == F_SETLKW_);
            }
            break;

        case F_SETLK64_:
        case F_SETLKW64_:
            // NB: the blocking flag is cmd == F_SETLKW64_, not F_SETLKW_ -- this
            // is the 64-bit command (14), and musl on i386 always routes its
            // F_SETLKW through here (64-bit off_t). Comparing against F_SETLKW_
            // (7) made every F_SETLKW64 non-blocking, so blocking locks returned
            // EAGAIN instead of waiting.
            STRACE("fcntl(%d, F_SETLK%*s64, %#x)", f, cmd == F_SETLKW64_, "W", arg);
            if (user_read(arg, &flock, flock_guest_size))
                ret = _EFAULT;
            else
                ret = fcntl_process_lock(table, f, fd, &flock, cmd == F_SETLKW64_);
            break;

        case F_OFD_GETLK_:
            STRACE("fcntl(%d, F_OFD_GETLK, %#x)", f, arg);
            if (guest64_locks) {
                struct flock_amd64 flock64;
                if (user_read(arg, &flock64, sizeof(flock64))) {
                    ret = _EFAULT;
                    break;
                }
                flock.type = flock64.type;
                flock.whence = flock64.whence;
                flock.start = flock64.start;
                flock.len = flock64.len;
                flock.pid = flock64.pid;
                ret = fcntl_getlk(fd, &flock, true);
                if ((sdword_t) ret >= 0) {
                    flock64.type = flock.type;
                    flock64.whence = flock.whence;
                    flock64.start = flock.start;
                    flock64.len = flock.len;
                    flock64.pid = flock.pid;
                    if (user_write(arg, &flock64, sizeof(flock64)))
                        ret = _EFAULT;
                }
            } else {
                // i386: OFD locks arrive via fcntl64 with the 64-bit struct flock.
                if (user_read(arg, &flock, flock_guest_size)) {
                    ret = _EFAULT;
                    break;
                }
                ret = fcntl_getlk(fd, &flock, true);
                if ((sdword_t) ret >= 0)
                    if (user_write(arg, &flock, flock_guest_size))
                        ret = _EFAULT;
            }
            break;

        case F_OFD_SETLK_:
        case F_OFD_SETLKW_:
            STRACE("fcntl(%d, F_OFD_SETLK%*s, %#x)", f, cmd == F_OFD_SETLKW_, "W", arg);
            if (guest64_locks) {
                struct flock_amd64 flock64;
                if (user_read(arg, &flock64, sizeof(flock64))) {
                    ret = _EFAULT;
                    break;
                }
                flock.type = flock64.type;
                flock.whence = flock64.whence;
                flock.start = flock64.start;
                flock.len = flock64.len;
                flock.pid = flock64.pid;
                ret = fcntl_setlk(fd, &flock, cmd == F_OFD_SETLKW_, true);
            } else {
                if (user_read(arg, &flock, flock_guest_size)) {
                    ret = _EFAULT;
                    break;
                }
                ret = fcntl_setlk(fd, &flock, cmd == F_OFD_SETLKW_, true);
            }
            break;

        case F_GETLEASE_:
            STRACE("fcntl(%d, F_GETLEASE)", f);
            ret = (dword_t) lease_get(fd);
            break;
        case F_SETLEASE_:
            STRACE("fcntl(%d, F_SETLEASE, %d)", f, (int) arg);
            ret = (dword_t) lease_set(fd, f, (int) arg);
            break;
        case F_DUPFD_QUERY_: {
            STRACE("fcntl(%d, F_DUPFD_QUERY, %d)", f, (int) arg);
            struct fd *other = f_get_retain((fd_t) arg);
            ret = other == NULL ? _EBADF : other == fd;
            if (other != NULL)
                fd_close(other);
            break;
        }
        case F_CREATED_QUERY_:
            STRACE("fcntl(%d, F_CREATED_QUERY)", f);
            ret = fd->created;
            break;
        case F_GET_RW_HINT_:
        case F_SET_RW_HINT_:
            STRACE("fcntl(%d, %s_RW_HINT)", f, cmd == F_GET_RW_HINT_ ? "F_GET" : "F_SET");
            ret = (dword_t) fcntl_write_hint(fd, arg, cmd == F_SET_RW_HINT_);
            break;
        case F_SETPIPE_SZ_:
            STRACE("fcntl(%d, F_SETPIPE_SZ, %d)", f, (int) arg);
            ret = (dword_t) pipe_set_capacity(fd, (dword_t) arg);
            break;
        case F_GETPIPE_SZ_:
            STRACE("fcntl(%d, F_GETPIPE_SZ)", f);
            ret = (dword_t) pipe_capacity(fd);
            break;

        case F_ADD_SEALS_:
            STRACE("fcntl(%d, F_ADD_SEALS, %#x)", f, arg);
            ret = memfd_add_seals(fd, arg);
            break;
        case F_GET_SEALS_:
            STRACE("fcntl(%d, F_GET_SEALS)", f);
            ret = memfd_get_seals(fd);
            break;

        default:
            STRACE("fcntl(%d, %d)", f, cmd);
            ret = _EINVAL;
            break;
    }
    fd_close(fd);
    return ret;
}

dword_t sys_fcntl(fd_t f, dword_t cmd, dword_t arg) {
    return sys_fcntl_common(f, cmd, arg, false);
}

dword_t sys_fcntl_amd64(fd_t f, dword_t cmd, dword_t arg) {
    return sys_fcntl_common(f, cmd, arg, true);
}

dword_t sys_fcntl_amd64_guest(fd_t f, dword_t cmd, guest_addr_t arg) {
    return sys_fcntl_common(f, cmd, arg, true);
}

dword_t sys_fcntl32(fd_t fd, dword_t cmd, dword_t arg) {
    switch (cmd) {
        case F_GETLK64_:
        case F_SETLK64_:
        case F_SETLKW64_:
        // OFD locks use the 64-bit struct flock here; on i386 glibc/musl always
        // route them through fcntl64, never the legacy 32-bit fcntl syscall.
        case F_OFD_GETLK_:
        case F_OFD_SETLK_:
        case F_OFD_SETLKW_:
            return _EINVAL;
    }
    return sys_fcntl(fd, cmd, arg);
}
