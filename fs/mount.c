#include <string.h>
#include <sys/stat.h>
#include "kernel/calls.h"
#include "kernel/cgroup.h"
#include "kernel/fs.h"
#include "kernel/pid_ns.h"
#include "fs/overlay.h"
#include "fs/tty.h"
#include "fs/path.h"
#include "fs/real.h"
#include "fs/dev.h"
#include "fs/devices.h"
#include "fs/poll.h"
#include "kernel/binfmt_misc.h"
#include "kernel/fanotify.h"
#include "kernel/foreign_exec.h"
#include "kernel/mnt_ns.h"
#include "kernel/user_ns.h"
#include "kernel/ipc_ns.h" // ns_alloc_inum
#include "kernel/ns_ckpt.h"

// Sized for the static set below plus the two the iOS app registers at
// startup (iosfs and iosfs_unsafe) with room to spare -- overflowing this
// asserts at boot rather than failing gracefully, so don't run it to the rim.
#define MAX_FILESYSTEMS 16
static const struct fs_ops *filesystems[MAX_FILESYSTEMS] = {
    &realfs,
    &procfs,
    &aokfs,
    &devptsfs,
    &tmpfs,
    &devtmpfs,
    &sysfs,
    &cgroupfs,
    &cgroup2fs,
    &fakefs,
    &fusefs,
    &mqueuefs,
    &overlayfs,
};

// Filesystem by registered name. fsopen has always done this inline; native
// programs (kernel/smallclue_shim.c) need the same lookup from outside this
// file, so it is exported rather than copied.
const struct fs_ops *fs_lookup(const char *name) {
    if (name == NULL)
        return NULL;
    for (size_t i = 0; i < sizeof(filesystems) / sizeof(filesystems[0]); i++)
        if (filesystems[i] != NULL && strcmp(filesystems[i]->name, name) == 0)
            return filesystems[i];
    return NULL;
}

void fs_register(const struct fs_ops *fs) {
    for (unsigned i = 0; i < MAX_FILESYSTEMS; i++) {
        if (filesystems[i] == NULL) {
            filesystems[i] = fs;
            return;
        }
    }
    assert(!"reached filesystem limit");
}

#define BINFMT_MISC_FS_LINE "nodev    binfmt_misc\n"

char * get_filesystems(void) {
    unsigned int i;
    size_t total_len = 0;

    // Pass 1: Calculate the exact length required
    for (i = 0; i < MAX_FILESYSTEMS; i++) {
        if (filesystems[i] != NULL) {
            total_len += strlen("nodev    ") + strlen(filesystems[i]->name) + 1; // +1 for newline
        }
    }
    // binfmt_misc is a filesystem TYPE the kernel accepts but not an entry in
    // filesystems[]: mounting it does not create a mount, it brings
    // /proc/sys/fs/binfmt_misc's `register` and `status` into being (fs/proc/sys.c).
    // It has to be listed here all the same, because mount(8) reads this file
    // and refuses a type it does not find WITHOUT EVER CALLING mount(2) --
    // which is exactly why the accept-the-mount branch further down was
    // unreachable for years.
    total_len += strlen(BINFMT_MISC_FS_LINE);

    // Pass 2: Allocate and populate the buffer
    char *fs_list = malloc(total_len + 1); // +1 for null terminator
    if (fs_list == NULL)
        return NULL;

    char *ptr = fs_list;
    for (i = 0; i < MAX_FILESYSTEMS; i++) {
        if (filesystems[i] != NULL) {
            size_t name_len = strlen(filesystems[i]->name);
            memcpy(ptr, "nodev    ", 9);
            ptr += 9;
            memcpy(ptr, filesystems[i]->name, name_len);
            ptr += name_len;
            *ptr++ = '\n';
        }
    }
    memcpy(ptr, BINFMT_MISC_FS_LINE, strlen(BINFMT_MISC_FS_LINE));
    ptr += strlen(BINFMT_MISC_FS_LINE);
    *ptr = '\0';

    return fs_list;
}

// Does the calling task live in the root a scoped mount is for? Called
// without mounts_lock: working out a task's root path takes other locks.
static bool mount_scope_admits(const struct mount *mount) {
    if (current == NULL || current->fs == NULL)
        return false;
    // The task's root, which fs->lock guards -- and which this task may be
    // holding already: fs_chdir used to close the old cwd under it, the close
    // emits an inotify event, and resolving that event's path arrives here. A
    // plain lock() then waited on itself for ever (a desktop session hung in
    // its first mkdir). The lock records who took it last, so a failed trylock
    // whose owner is this thread is that case, and the root is read as the
    // holder is entitled to; anyone else's hold is waited for.
    struct fs_info *fs = current->fs;
    bool locked = trylock(&fs->lock) == 0;
    if (!locked && !pthread_equal(fs->lock.owner, pthread_self())) {
        lock(&fs->lock, 0);
        locked = true;
    }
    struct fd *root_fd = fs->root != NULL ? fd_retain(fs->root) : NULL;
    if (locked)
        unlock(&fs->lock);
    if (root_fd == NULL)
        return false;
    char root[MAX_PATH];
    int err = generic_getpath(root_fd, root);
    fd_close(root_fd);
    if (err < 0)
        return false;
    return strncmp(root, mount->scope, mount->scope_len) == 0 &&
        (root[mount->scope_len] == '\0' || root[mount->scope_len] == '/');
}

struct mount *mount_find(char *path) {
    return mount_find_len(path, NULL);
}

struct mount *mount_find_len(char *path, size_t *point_len) {
    assert(path_is_normalized(path));
    // A scoped mount (struct mount's scope) is for the tasks of one root.
    // The first one this path lands on is checked against the caller; if the
    // caller is not one of them, the search is made again as if no scoped
    // mount existed, which finds what is underneath. A task is in one root,
    // so one answer covers every scoped mount the path could meet.
    bool skip_scoped = false;
again:
    lock(&mounts_lock, 0);
    struct mount *mount = NULL;
    if (list_empty(&mounts)) {
        unlock(&mounts_lock);
        return NULL;
    }
    list_for_each_entry(&mounts, mount, mounts) {
        if (skip_scoped && mount->scope != NULL)
            continue;
        // Optimization: Use cached point_len instead of strlen(mount->point)
        size_t n = mount->point_len;
        if (strncmp(path, mount->point, n) == 0 && (path[n] == '/' || path[n] == '\0'))
            break;
    }
    if (&mount->mounts == &mounts) {
        unlock(&mounts_lock);
        return NULL;
    }
    mount->refcount++;
    if (point_len != NULL)
        *point_len = mount->point_len;
    unlock(&mounts_lock);
    if (mount->scope != NULL && !mount_scope_admits(mount)) {
        mount_release(mount);
        skip_scoped = true;
        goto again;
    }
    return mount;
}

int mount_set_scope(const char *point, const char *root) {
    char *scope = strdup(root);
    if (scope == NULL)
        return _ENOMEM;
    int err = _ENOENT;
    lock(&mounts_lock, 0);
    struct mount *mount;
    list_for_each_entry(&mounts, mount, mounts) {
        if (strcmp(mount->point, point) == 0 && mount->bind_origin != NULL) {
            // Set once, before anything can be looking: the caller has only
            // just made the mount.
            if (mount->scope == NULL) {
                mount->scope_len = strlen(scope);
                mount->scope = scope;
                scope = NULL;
            }
            err = 0;
            break;
        }
    }
    unlock(&mounts_lock);
    free(scope);
    return err;
}

// Is a filesystem mounted at exactly this point?
//
// Not the same question as mount_find, which resolves a path to the mount
// CONTAINING it and so answers "yes" for every path under a mount. This is an
// exact match on the mount point itself, which is what tells a root that
// actually mounted from one that silently did not: the app creates
// /AOK/roots/<name> and only then calls do_mount, so the directory exists
// either way and its presence proves nothing.
//
// The root's point is stored as "" (its guest path normalizes away), so accept
// the "/" spelling callers naturally use, the same way /proc/mounts prints it.
bool mount_exists_at_point(const char *point) {
    if (strcmp(point, "/") == 0)
        point = "";
    lock(&mounts_lock, 0);
    struct mount *mount;
    bool found = false;
    list_for_each_entry(&mounts, mount, mounts) {
        if (strcmp(mount->point, point) == 0) {
            found = true;
            break;
        }
    }
    unlock(&mounts_lock);
    return found;
}

// Mounts on their way (mount_expect, kernel/fs.h).
_Atomic int mounts_expected;
static lock_t expect_lock = LOCK_INITIALIZER;
static cond_t expect_cond = COND_INITIALIZER;
static const char *expected_points[4];
static unsigned mounts_arrived;     // counted while any are expected; expect_lock

void mount_expect(const char *point) {
    lock(&expect_lock, 0);
    for (size_t i = 0; i < array_size(expected_points); i++) {
        if (expected_points[i] == NULL) {
            expected_points[i] = point;
            mounts_expected++;
            break;
        }
    }
    unlock(&expect_lock);
}

void mount_expect_done(const char *point) {
    lock(&expect_lock, 0);
    for (size_t i = 0; i < array_size(expected_points); i++) {
        if (expected_points[i] != NULL && strcmp(expected_points[i], point) == 0) {
            expected_points[i] = NULL;
            mounts_expected--;
        }
    }
    notify(&expect_cond);
    unlock(&expect_lock);
}

// Something has been mounted: whoever waits for a name asks again.
static void mount_expect_arrived(void) {
    if (mounts_expected == 0)
        return;
    lock(&expect_lock, 0);
    mounts_arrived++;
    notify(&expect_cond);
    unlock(&expect_lock);
}

// Caller holds expect_lock.
static bool mount_is_expected(const char *dir, size_t len) {
    for (size_t i = 0; i < array_size(expected_points); i++)
        if (expected_points[i] != NULL && strlen(expected_points[i]) == len &&
                memcmp(expected_points[i], dir, len) == 0)
            return true;
    return false;
}

int mount_wait_expected(const char *path, size_t len, size_t dir_len) {
#ifdef __APPLE__
    // The app's own boot runs guest calls on its main thread, which the system
    // kills an app for holding up.
    if (pthread_main_np())
        return 0;
#endif
    char name[MAX_PATH];
    if (current == NULL || len >= sizeof(name))
        return 0;
    memcpy(name, path, len);
    name[len] = '\0';
    // One that never comes is not waited for for ever.
    struct timespec limit = {.tv_sec = 60};
    int err = 0;
    lock(&expect_lock, 0);
    while (mount_is_expected(name, dir_len)) {
        if (dir_len != len) {
            unsigned arrived = mounts_arrived;
            unlock(&expect_lock);
            bool there = mount_exists_at_point(name);
            lock(&expect_lock, 0);
            if (there)
                break;
            if (arrived != mounts_arrived || !mount_is_expected(name, dir_len))
                continue;
        }
        err = wait_for_blocked(&expect_cond, &expect_lock, &limit);
        if (err < 0)
            break;
    }
    unlock(&expect_lock);
    return err == _EINTR ? _EINTR : 0;
}

void mount_retain(struct mount *mount) {
    lock(&mounts_lock, 0);
    mount->refcount++;
    unlock(&mounts_lock);
}

static void mount_destroy(struct mount *mount);
static void mount_leave_group_locked(struct mount *mount);

void mount_release_locked(struct mount *mount) {
    mount->refcount--;
    // The last user of a lazily-unmounted mount finishes the unmount. Nothing
    // else can be about to take a reference: it has not been reachable through
    // the mount table since the umount2 call.
    if ((mount->lazy_umount || mount->aside) && mount->refcount == 0)
        mount_destroy(mount);
}

void mount_release(struct mount *mount) {
    lock(&mounts_lock, 0);
    mount_release_locked(mount);
    unlock(&mounts_lock);
}

// Tell a mount's filesystem it has moved (fs_ops.relocated). The caller has
// just re-pointed it under mounts_lock and taken a reference there; this runs
// after the unlock, since a filesystem may do real work in the hook (iosfs
// hands its bookmark to the main queue), and gives the reference back.
static void mount_notify_relocated(struct mount *mount, const char *old_point,
        const char *new_point) {
    // (A bind has nothing of its own for its filesystem to follow.)
    if (mount->fs->relocated != NULL && mount->bind_origin == NULL)
        mount->fs->relocated(mount, old_point, new_point);
    mount_release(mount);
}

// Mount IDs, as /proc/self/mountinfo and statx's stx_mnt_id report them. The
// two must agree -- systemd cross-checks STATX_MNT_ID against mountinfo --
// which they do by both calling mount_id.
//
// An ID used to be the mount's 1-based position in `mounts`. That list is
// kept longest point first, so the root, with the shortest point of all, was
// numbered LAST, and every mount or umount renumbered whatever sat after it
// in the list. mountinfo's parent column turned that into a loop: the root
// said its parent was 1, and 1 was the deepest mount on the list, whose own
// parent was the root (`5 1 ... / /` beside `1 5 ... / /dev/pts`). libmount
// finds the root of the tree by walking parent IDs up until one is missing
// from the table (mnt_table_get_root_fs), so plain `findmnt` spun at 100% CPU
// forever; only `findmnt -l`, which never builds the tree, worked.
//
// Linux numbers a mount when it is made and keeps the number until the mount
// is gone, and so does this, from a counter. MOUNT_ID_HIDDEN is never handed
// out; see its definition in kernel/fs.h. Numbers are not reused: a caller
// holding an ID across an umount then learns the mount is gone rather than
// finding someone else's.
static _Atomic int next_mount_id = MOUNT_ID_HIDDEN + 1;

static int mount_new_id(void) {
    return next_mount_id++;
}

// No lock: a mount's ID is set before it is published in the list and never
// changes after (but for a restore's, before anything runs: mounts_put_back_ids), and /proc/self/mountinfo asks for IDs from inside its own
// walk of the list, under mounts_lock.
const char *mount_listed_point(const struct mount *mount) {
    if (mount->covered_by != 0 && mount->covered_point != NULL && !mount->lazy_umount)
        return mount->covered_point;
    if (mount->stacked_point != NULL && !mount->detached && !mount->lazy_umount)
        return mount->stacked_point;
    return mount->point;
}

int mount_id(struct mount *mount) {
    return mount->id > 0 ? mount->id : MOUNT_ID_HIDDEN;
}

// Re-express `path`, relative to `origin`, as it is seen through `bind`, a
// bind of `origin` that the caller holds a reference on (a descriptor's
// bind_mount): the bind's point, then what follows the bind's source in
// `path`. In place; `path` is a MAX_PATH buffer. False, leaving `path` alone,
// when `path` is no longer under the source because the file was renamed out
// from under it.
//
// A bind that has been lazily unmounted is out of the mount table, so no path
// reaches it. With `detached` NULL that is false too, and the caller keeps
// the path on the origin, which still does. Otherwise the path is from the
// bind's own root -- what Linux prints for a file in a detached mount -- and
// *detached is set.
//
// Under mounts_lock: MS_MOVE replaces bind->point, and umount -l marks the
// bind. bind_prefix is fixed for the bind's life.
bool mount_path_through_bind(struct mount *bind, const struct mount *origin, char *path,
                             bool *detached) {
    if (bind->bind_origin != origin)
        return false;
    size_t prefix_len = strlen(bind->bind_prefix);
    if (strncmp(path, bind->bind_prefix, prefix_len) != 0 ||
            (path[prefix_len] != '\0' && path[prefix_len] != '/'))
        return false;
    bool done = false;
    lock(&mounts_lock, 0);
    bool gone = bind->lazy_umount;
    if (!gone || detached != NULL) {
        const char *point = bind->aside && detached != NULL ? bind->attached_point : bind->point;
        size_t point_len = gone ? 0 : strlen(point);
        size_t rest_len = strlen(path + prefix_len);
        if (point_len + rest_len < MAX_PATH) {
            memmove(path + point_len, path + prefix_len, rest_len + 1);
            memcpy(path, point, point_len);
            if (detached != NULL)
                *detached = gone;
            done = true;
        }
    }
    unlock(&mounts_lock);
    return done;
}

// Has this bind left the mount table, by umount -l or because nothing ever
// placed it, while something still holds it? No path leads through it then.
bool mount_bind_gone(const struct mount *bind) {
    lock(&mounts_lock, 0);
    bool gone = bind->lazy_umount;
    unlock(&mounts_lock);
    return gone;
}

// Put the point of the mount with ID `id` in front of `path`, a path on that
// mount, in place; `path` is a MAX_PATH buffer. False, leaving `path` alone,
// when no mount in the table has that ID any more, when it is detached, or
// when the result would not fit. Takes mounts_lock.
bool mount_path_by_id(int id, char *path) {
    bool done = false;
    lock(&mounts_lock, 0);
    struct mount *mount;
    list_for_each_entry(&mounts, mount, mounts) {
        if (mount->id != id)
            continue;
        // Detached, and no part of what is saved: no restore will have its point.
        if (mount->detached && !mount_is_saved_locked(mount))
            break;
        size_t len = strlen(path);
        if (mount->point_len + len < MAX_PATH) {
            memmove(path + mount->point_len, path, len + 1);
            memcpy(path, mount->point, mount->point_len);
            done = true;
        }
        break;
    }
    unlock(&mounts_lock);
    return done;
}

// See kernel/fs.h.
struct mount *mount_by_id(int id) {
    struct mount *found = NULL, *mount;
    lock(&mounts_lock, 0);
    list_for_each_entry(&mounts, mount, mounts) {
        if (mount->id == id) {
            found = mount;
            found->refcount++;
            break;
        }
    }
    unlock(&mounts_lock);
    return found;
}

static int mount_compare_id(const void *a, const void *b) {
    int x = (*(struct mount *const *) a)->id;
    int y = (*(struct mount *const *) b)->id;
    return (x > y) - (x < y);
}

// Every listed mount -- all but a detached fsmount() -- in the order Linux
// lists a namespace's: by mount ID (6.8 keeps a namespace's mounts in an
// rbtree on the ID, and /proc/self/mountinfo walks it), which here is the
// order they were made in. `mounts` itself is longest point first and newest
// first among equal points, and was printed as it stood, root last. A reader
// takes the LAST entry for a point as the mount on top -- libmount keeps
// "later mounted filesystems" (mnt_table_uniq_fs), df keeps the last -- so
// for a point with two mounts on it, that named the one underneath.
// Caller holds mounts_lock; free() the result. NULL only when out of memory.
struct mount **mounts_listed_locked(size_t *count_out) {
    return mounts_listed_locked_covered(count_out, false);
}

// With `covered`, the mounts that are covered too, as Linux lists them in
// /proc/<pid>/mounts and mountinfo: mounted, and out of sight under another
// (kernel/fs.h). mount_listed_point says where each is.
struct mount **mounts_listed_locked_covered(size_t *count_out, bool covered) {
    size_t count = 0;
    struct mount *mount;
    list_for_each_entry(&mounts, mount, mounts)
        if (!mount->detached || (covered && mount->covered_by != 0 && mount->covered_point != NULL && !mount->lazy_umount))
            count++;
    struct mount **listed = malloc((count > 0 ? count : 1) * sizeof(*listed));
    if (listed == NULL)
        return NULL;
    size_t i = 0;
    list_for_each_entry(&mounts, mount, mounts)
        if (!mount->detached || (covered && mount->covered_by != 0 && mount->covered_point != NULL && !mount->lazy_umount))
            listed[i++] = mount;
    qsort(listed, count, sizeof(*listed), mount_compare_id);
    *count_out = count;
    return listed;
}

// The device files on this mount report through stat(2)'s st_dev, which is
// also /proc/self/mountinfo's field 3 (major:minor). On Linux those two are
// the same number by construction, so they must be produced from one place
// here as well.
//
// There is no single field to read: a filesystem with no backing device
// (tmpfs, proc, devpts, sysfs, cgroup, and fakefs since a3ea924e) leaves
// stat.dev at 0 and gets mount->fake_dev stamped on, while realfs derives a
// real device from the host volume (fs/real.c copy_stat). Printing fake_dev
// unconditionally would therefore be wrong for exactly the realfs mounts. So
// ask the filesystem, by stat'ing the mount's own root: path "" is what
// find_mount_and_trim_path leaves behind for a path that is exactly the mount
// point, making this literally the call `stat /mountpoint` makes. Falling back
// to fake_dev when the filesystem leaves dev 0 is fs/stat.c's
// stat_stamp_fake_dev rule; the two must stay in step.
//
// Deliberately not under names_lock, which generic_statat holds across the
// same call to stop fakefs's SQLite metadata and host stat halves from being
// combined torn. Only stat.dev is read here, and that field comes wholly from
// one side -- fakefs pins it to 0, realfs takes it from the host stat -- so
// there is no torn combination to protect against, and the proc read path
// this runs on has not been shown to be free of names_lock (it is not
// recursive).
dev_t_ mount_dev(struct mount *mount) {
    // A bind carries no backing of its own (root_fd -1, data NULL), so its
    // fs's stat fails here for the same reason its statfs does; report the
    // origin's superblock, which is what bind->fake_dev already copies. See
    // mount_statfs (kernel/fs.c) for why this deref needs no lock.
    if (mount->bind_origin != NULL)
        mount = mount->bind_origin;
    // One that may block has no device of its own, and must not be asked under
    // mounts_lock, which the caller holds: a FUSE daemon that looks up a path
    // waits for that lock, and the answer waits for the daemon.
    if (mount->fs->may_block)
        return mount->fake_dev;
    struct statbuf stat = {};
    if (mount->fs->stat != NULL && mount->fs->stat(mount, "", &stat) >= 0 && stat.dev != 0)
        return stat.dev;
    return mount->fake_dev;
}

int do_mount(const struct fs_ops *fs, const char *source, const char *point, const char *info, int flags) {
    // calloc, not malloc: every field below is assigned by hand, and a field
    // added to struct mount later that nobody remembers to add HERE is
    // whatever the allocator left behind. That is not hypothetical -- adding
    // `lazy_umount` did exactly this, and under MALLOC_PERTURB_ (which meson
    // sets for the e2e suite) it read back as true on a brand-new mount, so
    // the first mount_release tore down a mount that was still in use. Zero
    // is the right default for every field here, so start from it.
    struct mount *new_mount = calloc(1, sizeof(struct mount));
    if (new_mount == NULL)
        return _ENOMEM;
    // Not a valid descriptor until the filesystem's own mount() opens one.
    new_mount->root_fd = -1;
    new_mount->point = strdup(point);
    new_mount->point_len = strlen(point);
    new_mount->source = strdup(source);
    new_mount->display_source = NULL;
    new_mount->info = strdup(info);
    new_mount->flags = flags;
    new_mount->fs = fs;
    new_mount->data = NULL;
    new_mount->refcount = 0;
    new_mount->bind_origin = NULL;
    new_mount->bind_prefix = NULL;
    // (See struct mount. A bind made here is given its origin afterwards and
    // answers for that.)
    new_mount->sb_user_ns = current != NULL && current->user_ns != NULL ?
        current->user_ns->inode : 0;
    new_mount->sb_user_ns_held = new_mount->sb_user_ns != 0 ? user_ns_retain(current->user_ns) : NULL;
    // Unique anonymous device per mount (Linux 0:xx); minors below
    // FAKE_DEV_MINOR_DYNAMIC are reserved for the static pseudo-mounts
    // (adhoc pipes/sockets, memfd).
    static _Atomic unsigned next_fake_dev_minor = FAKE_DEV_MINOR_DYNAMIC;
    new_mount->fake_dev = dev_make(0, next_fake_dev_minor++);
    if (fs->mount) {
        int err = fs->mount(new_mount);
        if (err < 0) {
            free((void *) new_mount->point);
            free((void *) new_mount->source);
            user_ns_release(new_mount->sb_user_ns_held);
            free(new_mount);
            return err;
        }
    }
    new_mount->id = mount_new_id();

    // the list must stay in descending order of mount point length
    struct mount *mount;
    list_for_each_entry(&mounts, mount, mounts) {
        // Optimization: Use cached point_len to avoid O(N) calculations in list traversal
        if (mount->point_len <= new_mount->point_len)
            break;
    }
    list_add_before(&mount->mounts, &new_mount->mounts);
    return 0;
}

// Snapshot the mount table for a caller outside this file. Every traversal of
// `mounts` lives in here because the lock discipline does -- kernel/fs.h says
// the lock must be held while traversing, and mount_statfs must NOT be called
// under it. A native `df` (kernel/smallclue_shim.c) got that wrong in both
// directions before this existed, and hung.
//
// Two passes on purpose: collect the mounts under the lock, then statfs each
// with the lock dropped. Entries are copied rather than referenced so nothing
// outlives the lock.
int mount_snapshot(struct mount_info **out, size_t *count_out) {
    if (out == NULL || count_out == NULL)
        return _EINVAL;
    *out = NULL;
    *count_out = 0;

    lock(&mounts_lock, 0);
    // Detached fsmount()s are not part of any mount listing until move_mount
    // places them -- the same rule /proc/mounts and mountinfo follow. This is
    // the list a native `df` walks (kernel/native_libc.c's getmntinfo), and
    // it was showing the private 0700 staging path: df then tried to statfs a
    // directory an unprivileged guest cannot enter and printed
    // "df: /.ish-fsmount/N: Permission denied" for a mount Linux never lists.
    // In the same order as those two files, too.
    size_t count = 0;
    struct mount **listed = mounts_listed_locked(&count);
    struct mount_info *info = listed != NULL ? calloc(count > 0 ? count : 1, sizeof(*info)) : NULL;
    if (info == NULL) {
        unlock(&mounts_lock);
        free(listed);
        return _ENOMEM;
    }
    size_t i = 0;
    for (; i < count; i++) {
        struct mount *mount = listed[i];
        const char *from = mount->display_source != NULL ? mount->display_source
                                                         : mount->source;
        snprintf(info[i].source, sizeof(info[i].source), "%s",
                 from != NULL ? from : "none");
        snprintf(info[i].point, sizeof(info[i].point), "%s",
                 (mount->point != NULL && mount->point[0] != '\0') ? mount->point : "/");
        snprintf(info[i].type, sizeof(info[i].type), "%s",
                 mount->fs != NULL && mount->fs->name != NULL ? mount->fs->name : "none");
        info[i].mount = mount;
    }
    unlock(&mounts_lock);
    free(listed);

    // Lock dropped: mount_statfs reaches into the filesystem and must not run
    // under mounts_lock.
    for (size_t j = 0; j < i; j++) {
        struct statfsbuf sb = {};
        if (mount_statfs(info[j].mount, &sb) == 0)
            info[j].statfs = sb;
    }

    *out = info;
    *count_out = i;
    return 0;
}

// See kernel/fs.h: renames a mount for display only. `display_source` NULL or
// empty restores the real source.
int mount_set_display_source(const char *point, const char *display_source) {
    char *name = NULL;
    if (display_source != NULL && display_source[0] != '\0') {
        name = strdup(display_source);
        if (name == NULL)
            return _ENOMEM;
    }

    lock(&mounts_lock, 0);
    struct mount *mount;
    list_for_each_entry(&mounts, mount, mounts) {
        // The root's point is "" internally, so accept its guest spelling too
        // (same accommodation as the MS_REMOUNT lookup below).
        bool is_root = strcmp(point, "/") == 0 && mount->point[0] == '\0';
        if (strcmp(point, mount->point) == 0 || is_root) {
            free((void *) mount->display_source);
            mount->display_source = name;
            unlock(&mounts_lock);
            return 0;
        }
    }
    unlock(&mounts_lock);
    free(name);
    return _ENOENT;
}

// The teardown half of mount_remove, once nothing is using the mount. Caller
// holds mounts_lock; list_remove on an already-removed, re-initialised node is
// a no-op, so this is safe for both entry points below.
static void mount_uncover_locked(const struct mount *top);

static void mount_destroy(struct mount *mount) {
    // What it covered is in view again (and, when a whole namespace is going,
    // is found there and taken in its turn).
    mount_uncover_locked(mount);
    // Its peers and slaves go on without it (see "Propagation").
    mount_leave_group_locked(mount);
    // A mount umount -l parked at a staging point goes as the mount it was:
    // its filesystem is told the point it was attached at. So does one that
    // was covered.
    if (mount->attached_point == NULL && mount->covered_point != NULL) {
        mount->attached_point = mount->covered_point;
        mount->covered_point = NULL;
    }
    free((void *) mount->covered_point);
    mount->covered_point = NULL;
    free((void *) mount->stacked_point);
    mount->stacked_point = NULL;
    if (mount->attached_point != NULL) {
        free((void *) mount->point);
        mount->point = mount->attached_point;
        mount->point_len = strlen(mount->point);
        mount->attached_point = NULL;
    }
    struct mount *origin = mount->bind_origin;
    if (origin != NULL) {
        // A bind owns one reference on its origin. We hold mounts_lock here
        // (do_umount / exit unmount), so drop it directly rather than via
        // mount_release, which would re-acquire the same non-recursive lock.
        origin->refcount--;
        free((void *) mount->bind_prefix);
        free((void *) mount->scope);
    } else if (mount->fs->umount) {
        mount->fs->umount(mount);
    }
    list_remove(&mount->mounts);
    free((void *) mount->info);
    free((void *) mount->source);
    free((void *) mount->display_source);
    free((void *) mount->point);
    fanotify_mount_gone(mount->id);
    user_ns_release(mount->sb_user_ns_held);
    free(mount);
    // ...and if that was the last use of a lazily unmounted origin, finish
    // its unmount, as mount_release would have. A bind now lives as long as
    // anything is open in it, so it can be the last user.
    if (origin != NULL && origin->lazy_umount && origin->refcount == 0)
        mount_destroy(origin);
}

int mount_remove(struct mount *mount) {
    if (mount->refcount != 0)
        return _EBUSY;
    mount_destroy(mount);
    return 0;
}

// One counter for every staging point, fsmount()'s and umount -l's, so no two
// detached mounts are ever parked at the same one.
static _Atomic unsigned next_staging_id = 0;

static void mount_staging_point(char *buf, size_t size) {
    snprintf(buf, size, MOUNT_STAGING_DIR "/%u", next_staging_id++);
}

// Put `mount` into `mounts` where it belongs: the list is kept longest point
// first, so mount_find's first match is the deepest mount. Caller holds
// mounts_lock.
static _Atomic unsigned mounts_changes = 1;
void mounts_changed(void) {
    atomic_fetch_add(&mounts_changes, 1);
}
static void mount_list_insert(struct mount *mount) {
    mounts_changed();
    struct mount *after;
    list_for_each_entry(&mounts, after, mounts) {
        if (after->point_len <= mount->point_len)
            break;
    }
    list_add_before(&after->mounts, &mount->mounts);
}

#include "fs/mount/tree.inc"

#include "fs/mount/namespaces.inc"

#include "fs/mount/mount_call.inc"

#include "fs/mount/new_api.inc"

#include "fs/mount/open_tree.inc"

bool mount_aside_point(const char *staging, char *point) {
    lock(&mounts_lock, 0);
    struct mount *mount = mount_at_point_locked(staging);
    const bool aside = mount != NULL && mount->aside;
    if (aside)
        strcpy(point, mount->attached_point);
    unlock(&mounts_lock);
    return aside;
}

void mount_dir_covered(struct fd *at, char *at_path) {
    const unsigned changes = atomic_load(&mounts_changes);
    if (__atomic_load_n(&at->aside_asked, __ATOMIC_ACQUIRE) == changes && !at->aside_used)
        return;
    if (!S_ISDIR(at->type) || at->mnt_id == 0)
        return;
    const char *base = strcmp(at_path, "/") == 0 ? "" : at_path;
    const size_t len = strlen(base);
    lock(&mounts_lock, 0);
    if (at->aside_asked != changes) {
        struct mount *holder = mount_by_id_locked(at->mnt_id), *top;
        bool covered = false;
        if (holder != NULL && mount_in_view(holder) && holder->stacked_point == NULL && holder->scope == NULL &&
                holder->point_len <= len && strncmp(base, holder->point, holder->point_len) == 0 &&
                (base[holder->point_len] == '\0' || base[holder->point_len] == '/'))
            list_for_each_entry(&mounts, top, mounts) { // the longest point first, the newest of one
                if (top == holder)
                    break;
                if (mount_in_view(top) && top->scope == NULL && top->stacked_point == NULL && top->point_len <= len &&
                        strncmp(base, top->point, top->point_len) == 0 &&
                        (base[top->point_len] == '\0' || base[top->point_len] == '/')) {
                    covered = true;
                    break;
                }
            }
        if (covered && at->aside == NULL) {
            char staging[MAX_PATH], prefix[MAX_PATH];
            mount_staging_point(staging, sizeof(staging));
            const int n = snprintf(prefix, sizeof(prefix), "%s%s", mount_fs_prefix(holder), base + holder->point_len);
            char *whole = n >= 0 && (size_t) n < sizeof(prefix) ? strdup(prefix) : NULL;
            char *shown = strdup(base);
            struct mount *aside = whole != NULL && shown != NULL ? mount_clone_at_locked(holder, staging) : NULL;
            if (aside == NULL) {
                free(whole);
                free(shown);
            } else {
                free((void *) aside->bind_prefix);
                aside->bind_prefix = whole;
                aside->attached_point = shown;
                aside->detached = aside->aside = true;
                aside->refcount++;
                at->aside = aside;
            }
        }
        at->aside_used = covered && at->aside != NULL;
        // (Making one was a change, and none that covers a directory.)
        __atomic_store_n(&at->aside_asked, changes, __ATOMIC_RELEASE);
    }
    if (at->aside_used)
        strcpy(at_path, at->aside->point);
    unlock(&mounts_lock);
}

#include "fs/mount/statmount.inc"

#include "fs/mount/saved.inc"
