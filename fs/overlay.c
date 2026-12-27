// overlayfs: one tree made of several, only the top one of which is written to.
//
//     mount -t overlay overlay -o lowerdir=/l2:/l1,upperdir=/u,workdir=/w /m
//
// What containers are made with (docker, podman, systemd's extensions). Names,
// errors and what is left in the upper directory are Linux 6.12's, measured
// (tests/manual/overlayfs.c), and the upper directory is in Linux's format:
// a tree made by one can be read by the other.
//
// How it is put together:
//
//  - A layer is a directory on a mount, reached with that mount's own fs_ops
//    and a path relative to it. Layers are found once, when the overlay is
//    mounted. Nothing mounted inside one is seen, as on Linux.
//  - A directory of the overlay is a stack of layer directories, the upper one
//    first (struct ovl_dir). Stacks are cached: the layers may not be changed
//    from outside while they are mounted, so only what is done here can
//    change one.
//  - A name hidden from the layers below is a "whiteout" in the upper
//    directory, a character device 0:0; a directory that hides all of theirs
//    has the attribute trusted.overlay.opaque=y.
//  - A lower file is copied to the upper directory the first time it is changed
//    or opened for writing ("copy-up"). Its attribute trusted.overlay.origin
//    keeps the inode number it had.
//  - An open file holds the layer's own descriptor of the file (struct
//    ovl_file). One open for reading on a lower file moves to the copy when the
//    file is copied up, and so reads what is written.
//
// Not there: index=, metacopy= and nfs_export= are accepted and stay off, which
// is what Linux does where the filesystem underneath cannot support them.
//
// Locks, outermost first: copy_lock (one copy-up at a time, so that file data
// is copied with nobody else held up), lock (read to look up, write to change
// names), files_lock, ovl_file.io, and then the locks of the layer.
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "kernel/calls.h"
#include "kernel/errno.h"
#include "kernel/fs.h"
#include "kernel/posix_acl.h"
#include "kernel/task.h"
#include "kernel/user_ns.h"
#include "kernel/xattr.h"
#include "fs/fd.h"
#include "fs/fifo.h"
#include "fs/inode.h"
#include "fs/overlay.h"
#include "fs/path.h"
#include "fs/poll.h"
#include "util/list.h"
#include "util/rw_locks.h"
#include "util/sync.h"
#include "debug.h"

#define OVERLAYFS_MAGIC 0x794c7630
#define OVL_MAX_LAYERS 500
// Linux's FILESYSTEM_MAX_STACK_DEPTH: an overlay may have an overlay as a lower
// layer, and that one may not.
#define OVL_MAX_DEPTH 2

struct ovl_layer {
    struct mount *mount;    // referenced
    char *root;             // its directory there, "" for the mount's own root
    char *shown;            // as the options gave it
    char *path;             // from the root of the machine
    unsigned fsid;          // which of the filesystems underneath: ovl_ino
};

enum ovl_redirect { OVL_REDIRECT_FOLLOW, OVL_REDIRECT_OFF, OVL_REDIRECT_NOFOLLOW, OVL_REDIRECT_ON };

struct ovl_fs {
    bool has_upper;         // layer[0] is the upper directory
    unsigned n;
    struct ovl_layer *layer;
    char *work;             // the directory in workdir, on the upper mount
    char *work_shown, *work_path;   // workdir itself, as a layer's
    bool plus;              // the options said lowerdir+
    bool userxattr, is_volatile;
    enum ovl_redirect redirect;
    int depth;
    struct user_namespace *mounter; // if not the machine's: ovl_mounter_may_change

    lock_t copy_lock;
    wrlock_t lock;
    struct ovl_dir *root;
    lock_t cache_lock;
#define OVL_CACHE_BUCKETS 512
#define OVL_CACHE_MAX 4096
    struct ovl_dir *cache[OVL_CACHE_BUCKETS];
    unsigned cached;

    lock_t files_lock;
    struct list files;      // every struct ovl_file
    struct list fifos;
    _Atomic unsigned next_temp;
};

// Where something is: a layer, and a path on that layer's mount.
struct ovl_at {
    unsigned layer;
    char *path;
};

// A directory: every layer's part of it, top first. Not changed once made.
struct ovl_dir {
    atomic_uint refcount;
    struct ovl_dir *next;   // in the cache
    char *path;             // in the overlay
    unsigned n;
    struct ovl_at *at;
};

struct ovl_file {
    struct list files;
    // Under files_lock. The path in the overlay, which follows renames; the
    // last one it had, once `unlinked`.
    char *path;
    bool unlinked;
    ino_t ino;
    // Regular files. `io` keeps one read or write that moves the position at a
    // time, as Linux's f_pos_lock does, and guards the three below it.
    lock_t io;
    struct fd *real;
    unsigned layer;
    char *layer_path;       // NULL in the upper layer
    struct ovl_list *list;  // a directory's entries, once read
    struct ovl_fifo *fifo;
    struct statbuf last;    // a device's, socket's or FIFO's, for when it has no name
};

#define OVL_UPPER 0

static bool ovl_in_upper(const struct ovl_fs *fs, unsigned layer) {
    return fs->has_upper && layer == OVL_UPPER;
}

static struct ovl_fs *ovl_of(const struct mount *mount) {
    return mount->data;
}

// ------------------------------------------------------------------ layers
//
// A layer's operations as fs/generic.c would call them: fakefs keeps a file and
// its metadata together with names_lock, which overlayfs is called without
// (fs_ops.may_block). `how` is NAMES_READ, or NAMES_WRITE if a name changes.

#define OVL_LAYER_CALL(l, how, expr) ({ \
    enum names_hold _names; \
    names_take(&_names, (l)->mount->fs->may_block ? NAMES_NOT_HELD : (how)); \
    __typeof__(expr) _res = (expr); \
    names_drop(&_names); \
    _res; \
})

static int ovl_layer_stat(struct ovl_fs *fs, unsigned layer, const char *path, struct statbuf *stat) {
    struct ovl_layer *l = &fs->layer[layer];
    memset(stat, 0, sizeof(*stat));
    return OVL_LAYER_CALL(l, NAMES_READ, l->mount->fs->stat(l->mount, path, stat));
}

// A whole descriptor of a layer's file, as an open by path makes one: with its
// mount and its inode, which keeps a file that loses its name alive.
static struct fd *ovl_layer_open(struct ovl_fs *fs, unsigned layer, const char *path, int flags, int mode) {
    struct mount *mount = fs->layer[layer].mount;
    enum names_hold names;
    names_take(&names, mount->fs->may_block ? NAMES_NOT_HELD :
            flags & O_CREAT_ ? NAMES_WRITE : NAMES_READ);
    struct fd *fd = mount->fs->open(mount, path, flags, mode);
    if (IS_ERR(fd)) {
        names_drop(&names);
        return fd;
    }
    mount_retain(mount);
    fd->mount = mount;
    fd->flags = flags;
    fd->internal = true;
    struct statbuf stat = {};
    int err = mount->fs->fstat(fd, &stat);
    if (err >= 0) {
        fd->inode = inode_get(mount, stat.inode);
        fd->type = stat.mode & S_IFMT;
        names_drop(&names);
        return fd;
    }
    names_drop(&names);
    fd_close(fd);
    return ERR_PTR(err);
}

static ssize_t ovl_layer_getxattr(struct ovl_fs *fs, unsigned layer, const char *path,
        const char *name, void *value, size_t size) {
    struct mount *mount = fs->layer[layer].mount;
    const struct xattr_ops *ops = xattr_ops_for_mount(mount);
    return ops == NULL ? _ENODATA : ops->get(mount, path, NULL, name, value, size);
}

static int ovl_upper_unlink(struct ovl_fs *fs, const char *path) {
    struct ovl_layer *l = &fs->layer[OVL_UPPER];
    return OVL_LAYER_CALL(l, NAMES_WRITE, l->mount->fs->unlink(l->mount, path));
}

static int ovl_upper_rmdir(struct ovl_fs *fs, const char *path) {
    struct ovl_layer *l = &fs->layer[OVL_UPPER];
    return OVL_LAYER_CALL(l, NAMES_WRITE, l->mount->fs->rmdir(l->mount, path));
}

static int ovl_upper_rename(struct ovl_fs *fs, const char *from, const char *to) {
    struct ovl_layer *l = &fs->layer[OVL_UPPER];
    return OVL_LAYER_CALL(l, NAMES_WRITE, l->mount->fs->rename(l->mount, from, to));
}

static int ovl_upper_exchange(struct ovl_fs *fs, const char *a, const char *b) {
    struct ovl_layer *l = &fs->layer[OVL_UPPER];
    if (l->mount->fs->exchange == NULL)
        return _EINVAL;
    return OVL_LAYER_CALL(l, NAMES_WRITE, l->mount->fs->exchange(l->mount, a, b));
}

static int ovl_upper_mknod(struct ovl_fs *fs, const char *path, mode_t_ mode, dev_t_ dev) {
    struct ovl_layer *l = &fs->layer[OVL_UPPER];
    return OVL_LAYER_CALL(l, NAMES_WRITE, l->mount->fs->mknod(l->mount, path, mode, dev));
}

static int ovl_upper_mkdir(struct ovl_fs *fs, const char *path, mode_t_ mode) {
    struct ovl_layer *l = &fs->layer[OVL_UPPER];
    return OVL_LAYER_CALL(l, NAMES_WRITE, l->mount->fs->mkdir(l->mount, path, mode));
}

static int ovl_upper_setattr(struct ovl_fs *fs, const char *path, struct attr attr) {
    struct mount *mount = fs->layer[OVL_UPPER].mount;
    return mount->fs->setattr(mount, path, attr);
}

static int ovl_upper_utime(struct ovl_fs *fs, const char *path, const struct statbuf *stat) {
    struct mount *mount = fs->layer[OVL_UPPER].mount;
    struct timespec atime = {.tv_sec = stat->atime, .tv_nsec = stat->atime_nsec};
    struct timespec mtime = {.tv_sec = stat->mtime, .tv_nsec = stat->mtime_nsec};
    return mount->fs->utime(mount, path, atime, mtime, false);
}

static int ovl_upper_setxattr(struct ovl_fs *fs, const char *path, const char *name,
        const void *value, size_t size) {
    struct mount *mount = fs->layer[OVL_UPPER].mount;
    return xattr_ops_for_mount(mount)->set(mount, path, NULL, name, value, size, 0);
}

static char *ovl_join(const char *dir, const char *name) {
    size_t a = strlen(dir), b = strlen(name);
    char *path = malloc(a + b + 2);
    if (path != NULL) {
        memcpy(path, dir, a);
        path[a] = '/';
        memcpy(path + a + 1, name, b + 1);
    }
    return path;
}

// Splits a path in the overlay ("/a/b", never "") at its last name.
static const char *ovl_split(const char *path, char *parent) {
    const char *slash = strrchr(path, '/');
    if (slash == NULL)
        return NULL;
    memcpy(parent, path, (size_t) (slash - path));
    parent[slash - path] = '\0';
    return slash + 1;
}

// ------------------------------------------------------------- attributes
//
// overlayfs keeps notes on files of the upper directory in attributes with a
// prefix of its own. They are not shown in the overlay; one a program sets there
// (another overlay, whose upper directory this is) is kept with the prefix
// twice.

static const char *ovl_prefix(const struct ovl_fs *fs) {
    return fs->userxattr ? "user.overlay." : "trusted.overlay.";
}

struct ovl_xname { char s[64]; };
static struct ovl_xname ovl_note(const struct ovl_fs *fs, const char *what) {
    struct ovl_xname name;
    snprintf(name.s, sizeof(name.s), "%s%s", ovl_prefix(fs), what);
    return name;
}

// The rest of a name that begins with the prefix, or NULL.
static const char *ovl_after_prefix(const struct ovl_fs *fs, const char *name) {
    size_t len = strlen(ovl_prefix(fs));
    return strncmp(name, ovl_prefix(fs), len) == 0 ? name + len : NULL;
}

static bool ovl_has_flag(struct ovl_fs *fs, unsigned layer, const char *path, const char *what) {
    char value;
    return ovl_layer_getxattr(fs, layer, path, ovl_note(fs, what).s, &value, 1) == 1 && value == 'y';
}

static int ovl_set_flag(struct ovl_fs *fs, const char *path, const char *what) {
    return ovl_upper_setxattr(fs, path, ovl_note(fs, what).s, "y", 1);
}

// Linux keeps the lower file's handle here. AOK has no handles, and all that is
// wanted of it is the inode number, so that is what this has. (One written by
// Linux does not match, and the file has its own number.)
struct ovl_origin {
    char magic[8];
    uint64_t ino;
};
#define OVL_ORIGIN_MAGIC "AOKovl1"

static bool ovl_get_origin(struct ovl_fs *fs, const char *path, uint64_t *ino) {
    struct ovl_origin origin;
    if (ovl_layer_getxattr(fs, OVL_UPPER, path, ovl_note(fs, "origin").s, &origin, sizeof(origin)) !=
            sizeof(origin) || memcmp(origin.magic, OVL_ORIGIN_MAGIC, sizeof(origin.magic)) != 0)
        return false;
    *ino = origin.ino;
    return true;
}

// An inode number for the overlay. Its files are all on one device, whatever
// filesystems they come from, so a number from any but the first of those is
// marked with which it is (Linux's xino). In the bits below 2^31 while the
// number leaves them free, for 32-bit programs.
static ino_t ovl_ino(const struct ovl_fs *fs, unsigned layer, ino_t ino) {
    uint64_t fsid = fs->layer[layer].fsid;
    if (fsid == 0)
        return ino;
    if (ino < (1u << 26) && fsid < 32)
        return (ino_t) (ino | fsid << 26);
    return (ino_t) (ino ^ fsid << 52);
}

static ino_t ovl_ino_at(struct ovl_fs *fs, unsigned layer, const char *path, ino_t ino) {
    uint64_t origin;
    if (ovl_in_upper(fs, layer) && ovl_get_origin(fs, path, &origin))
        return (ino_t) origin;
    return ovl_ino(fs, layer, ino);
}

static bool ovl_is_whiteout(const struct statbuf *stat) {
    return S_ISCHR(stat->mode) && stat->rdev == 0;
}

#include "fs/overlay/lookup.inc"

#include "fs/overlay/change.inc"

#include "fs/overlay/file.inc"

#include "fs/overlay/mount.inc"

const struct xattr_ops overlay_xattr_ops = {
    .get = overlay_getxattr,
    .set = overlay_setxattr,
    .list = overlay_listxattr,
    .remove = overlay_removexattr,
    .set_acl = overlay_set_acl,
};

const struct fs_ops overlayfs = {
    .name = "overlay", .magic = OVERLAYFS_MAGIC,
    // Called without names_lock, which the layers' own operations need.
    .may_block = true,
    .mount = overlay_mount,
    .umount = overlay_umount,
    .statfs = overlay_statfs,
    .open = overlay_open,
    .close = overlay_close,
    .readlink = overlay_readlink,
    .link = overlay_link,
    .unlink = overlay_unlink,
    .rmdir = overlay_rmdir,
    .rename = overlay_rename,
    .exchange = overlay_exchange,
    .symlink = overlay_symlink,
    .mknod = overlay_mknod,
    .mkdir = overlay_mkdir,
    .stat = overlay_stat,
    .fstat = overlay_fstat,
    .setattr = overlay_setattr,
    .fsetattr = overlay_fsetattr,
    .utime = overlay_utime,
    .futime = overlay_futime,
    .getpath = overlay_getpath,
};
