#include <stdarg.h>
#include <stdlib.h>
#include <limits.h>
#include <string.h>
#include <time.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sqlite3.h>

#include "debug.h"
#include "kernel/errno.h"
#include "kernel/task.h"
#include "fs/file_handle.h"
#include "fs/fd.h"
#include "fs/dev.h"
#include "fs/inode.h"
#include "fs/poll.h"
#include "fs/real.h"
#include "fs/tty.h"
#include "fs/fifo.h"
#include "kernel/fs.h"
#include "kernel/posix_acl.h"
#include "kernel/xattr.h"
#define ISH_INTERNAL
#include "fs/fake.h"
#include "fs/host_fifo.h"
#include "fs/fake-path.h"
#include "misc.h"

// TODO document database

// The metadata DB speaks unescaped guest paths; the host filesystem speaks
// the escaped on-disk form (see fs/fake-path.h). Every path that reaches
// realfs or a raw host syscall below must go through fakefs_host_path first.
typedef char host_path_t[MAX_PATH + 1];
static int fakefs_host_path(const char *path, host_path_t host) {
    if (fake_path_to_host(path, host, sizeof(host_path_t)) == NULL)
        return _ENAMETOOLONG;
    return 0;
}

// this exists only to override readdir to fix the returned inode numbers
static struct fd_ops fakefs_fdops;
static struct fd_ops initctl_fdops;
static struct fd_ops fakefs_fifo_fdops;

#define INITCTL_MODE (S_IFIFO | 0666)
#define INITCTL_RUN_PATH "run/initctl"
#define INITCTL_DEV_PATH "dev/initctl"
#define INITCTL_RUN_INODE ((ino_t) 0x495348696e697401ULL)
#define INITCTL_DEV_INODE ((ino_t) 0x495348696e697402ULL)

// Both initctl paths (run/initctl and the legacy dev/initctl) are one logical
// init control channel, so they share a single named pipe.
static struct fifo_file *fakefs_initctl_fifo;
static lock_t fakefs_initctl_lock = LOCK_INITIALIZER;

static struct fifo_file *fakefs_get_initctl_fifo(void) {
    lock(&fakefs_initctl_lock, 0);
    if (fakefs_initctl_fifo == NULL)
        fakefs_initctl_fifo = fifo_file_new();
    struct fifo_file *fifo = fakefs_initctl_fifo;
    unlock(&fakefs_initctl_lock);
    return fifo;
}

static bool fakefs_initctl_info(const char *path, const char **virtual_path, ino_t *inode) {
    while (*path == '/')
        path++;
    if (strcmp(path, INITCTL_RUN_PATH) == 0) {
        if (virtual_path != NULL)
            *virtual_path = INITCTL_RUN_PATH;
        if (inode != NULL)
            *inode = INITCTL_RUN_INODE;
        return true;
    }
    if (strcmp(path, INITCTL_DEV_PATH) == 0) {
        if (virtual_path != NULL)
            *virtual_path = INITCTL_DEV_PATH;
        if (inode != NULL)
            *inode = INITCTL_DEV_INODE;
        return true;
    }
    return false;
}

static void fakefs_initctl_statbuf(struct statbuf *stat, ino_t inode) {
    dword_t now = (dword_t) time(NULL);
    *stat = (struct statbuf) {
        .inode = inode,
        .mode = INITCTL_MODE,
        .nlink = 1,
        .uid = 0,
        .gid = 0,
        .blksize = 4096,
        .atime = now,
        .mtime = now,
        .ctime = now,
    };
}

static bool fakefs_is_initctl_fd(struct fd *fd) {
    return fd->ops == &initctl_fdops;
}

static bool fakefs_dpkg_trace_enabled(void) {
    if (!ENV_SWITCH("ISH_TRACE_DPKG_FAKEFS"))
        return false;
    if (current == NULL)
        return false;
    return strcmp(current->comm, "dpkg") == 0 ||
           strcmp(current->comm, "apt") == 0 ||
           strcmp(current->comm, "apt-get") == 0;
}

static void fakefs_apply_stat_override(struct statbuf *stat, ino_t inode, const struct ish_stat *ishstat) {
    // The caller filled this in from the host stat, whose st_dev names the
    // volume the backing store happens to sit on. We are about to replace the
    // inode with one from this mount's SQLite metadata, and those two numbers
    // must come from the SAME namespace or the (dev, ino) pair is meaningless.
    // Every fakefs mount on one host volume reports that same host dev, while
    // each numbers its own inodes from 1, so two roots collide constantly:
    // three files, one per /AOK/roots mount, all reported dev=265 ino=308, and
    // cp/mv/rsync/install then treat unrelated files as the same file. Leave
    // dev 0 and let generic_statat/generic_fstat stamp mount->fake_dev, the
    // per-mount anonymous device (Linux 0:xx) every other backing-less
    // filesystem here already gets.
    stat->dev = 0;
    stat->inode = inode;
    stat->mode = ishstat->mode;
    stat->uid = ishstat->uid;
    stat->gid = ishstat->gid;
    stat->rdev = ishstat->rdev;
    if (S_ISCHR(stat->mode))
        tty_stat_rdev(stat->rdev, stat);
}

// ---------------------------------------------------- files with no name
//
// O_TMPFILE. The host file behind one has to keep a name while the guest's has
// none, because Darwin will not give a name back to a file that has lost its
// last (Linux has linkat's AT_EMPTY_PATH; an app here has nothing). So it is
// kept under "unnamed", a directory beside "data" that no guest path reaches.
// linkat moves it into the tree, and the last close removes it. What a killed
// process leaves there is swept by the next mount that finds itself alone with
// the filesystem, as inodes with no name are.
#define UNNAMED_DIR "../unnamed"

struct unnamed_file {
    struct list files;
    struct mount *mount;
    inode_t inode;
    char name[32];          // in UNNAMED_DIR
    bool linkable;          // not opened O_EXCL
};
static struct list unnamed_files = LIST_INITIALIZER(unnamed_files);
static lock_t unnamed_lock = LOCK_INITIALIZER_NAMED("fakefs_unnamed");
// How many, so that a filesystem with none pays one load.
static _Atomic unsigned unnamed_count;

// A copy of its entry, taken off the list if `take`.
static bool unnamed_find(struct mount *mount, inode_t inode, struct unnamed_file *found, bool take) {
    if (atomic_load(&unnamed_count) == 0)
        return false;
    bool is = false;
    lock(&unnamed_lock, 0);
    struct unnamed_file *file;
    list_for_each_entry(&unnamed_files, file, files) {
        if (file->mount != mount || file->inode != inode)
            continue;
        is = true;
        if (found != NULL)
            *found = *file;
        if (take) {
            list_remove(&file->files);
            free(file);
            atomic_fetch_sub(&unnamed_count, 1);
        }
        break;
    }
    unlock(&unnamed_lock);
    return is;
}

static int unnamed_dir_open(struct mount *mount) {
    return openat(mount->root_fd, UNNAMED_DIR, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}

static void unnamed_remove(struct mount *mount, const char *name) {
    int dir = unnamed_dir_open(mount);
    if (dir < 0)
        return;
    unlinkat(dir, name, 0);
    close(dir);
}

static void unnamed_sweep(struct mount *mount) {
    int fd = unnamed_dir_open(mount);
    DIR *dir = fd < 0 ? NULL : fdopendir(fd);
    if (dir == NULL) {
        if (fd >= 0)
            close(fd);
        return;
    }
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL)
        if (entry->d_name[0] != '.')
            unlinkat(dirfd(dir), entry->d_name, 0);
    closedir(dir);
}

static void fakefs_snapshot_fd_stat(struct fd *fd) {
    if (fd == NULL || fd->mount == NULL || fd->fake_inode == 0)
        return;
    struct statbuf real_stat;
    if (realfs.fstat(fd, &real_stat) < 0)
        return;

    struct fakefs_db *fs = fakefs_db_thread(&fd->mount->fakefs);
    FAKEFS_LOCK_READ(fs);
    struct ish_stat ishstat;
    bool found = inode_read_stat(fs, fd->fake_inode, &ishstat);
    FAKEFS_UNLOCK_READ(fs);
    if (!found)
        return;

    fakefs_apply_stat_override(&real_stat, fd->fake_inode, &ishstat);
    if (unnamed_find(fd->mount, fd->fake_inode, NULL, false))
        real_stat.nlink = 0;
    fd->stat = real_stat;
}

static void fakefs_trace_symlink_result(struct mount *mount, struct fakefs_db *fs, const char *target, const char *link, int result, int open_errno) {
    if (!fakefs_dpkg_trace_enabled())
        return;

    host_path_t host_link;
    if (fakefs_host_path(link, host_link) < 0)
        return;
    const char *fixed = fix_path(host_link);
    struct stat st;
    int host_err = fstatat(mount->root_fd, fixed, &st, AT_SYMLINK_NOFOLLOW);
    if (host_err < 0) {
        printk("ish-dpkg-fakefs:symlink pid=%d comm=%s link=%s fix=%s target=%s result=%d errno=%d host=-1 host_errno=%d\n",
                current->pid, current->comm, link, fixed, target, result, open_errno, errno);
    } else {
        printk("ish-dpkg-fakefs:symlink pid=%d comm=%s link=%s fix=%s target=%s result=%d errno=%d host_mode=%#o host_size=%lld host_ino=%llu\n",
                current->pid, current->comm, link, fixed, target, result, open_errno,
                st.st_mode, (long long) st.st_size, (unsigned long long) st.st_ino);
    }

    struct ish_stat ishstat;
    inode_t inode;
    bool found = path_read_stat(fs, link, &ishstat, &inode);
    if (!found) {
        printk("ish-dpkg-fakefs:symlink-db pid=%d comm=%s link=%s found=0\n",
                current->pid, current->comm, link);
        return;
    }
    printk("ish-dpkg-fakefs:symlink-db pid=%d comm=%s link=%s found=1 inode=%llu mode=%#o uid=%u gid=%u rdev=%u\n",
            current->pid, current->comm, link, (unsigned long long) inode,
            ishstat.mode, ishstat.uid, ishstat.gid, ishstat.rdev);
}

struct fifo_file *fakefs_fd_fifo(struct fd *fd) {
    if (fd != NULL && fd->ops == &initctl_fdops)
        return fakefs_initctl_fifo;
    return fd != NULL && fd->ops == &fakefs_fifo_fdops ? fd->fifo : NULL;
}

// The FIFOs that are open, each with the buffer its descriptions share. The
// host's file holds the name, the times and nothing else: what is written goes
// into AOK's own (fs/fifo.h).
struct fakefs_fifo {
    struct mount *mount;
    ino_t inode;
    struct fifo_file *file;
    unsigned users;     // descriptions, and opens under way
    struct list fifos;
};
static lock_t fakefs_fifos_lock = LOCK_INITIALIZER;
static struct list fakefs_fifos = LIST_INITIALIZER(fakefs_fifos);

static struct fakefs_fifo *fakefs_fifo_find(struct fifo_file *file, struct mount *mount, ino_t inode) {
    struct fakefs_fifo *fifo;
    list_for_each_entry(&fakefs_fifos, fifo, fifos) {
        if (file != NULL ? fifo->file == file : fifo->mount == mount && fifo->inode == inode)
            return fifo;
    }
    return NULL;
}

static int fakefs_fifo_get(struct fd *fd, struct mount *mount) {
    int err = 0;
    lock(&fakefs_fifos_lock, 0);
    struct fakefs_fifo *fifo = fakefs_fifo_find(NULL, mount, fd->fake_inode);
    if (fifo == NULL) {
        fifo = calloc(1, sizeof(*fifo));
        if (fifo == NULL || (fifo->file = fifo_file_new()) == NULL) {
            free(fifo);
            err = _ENOMEM;
        } else {
            fifo->mount = mount;
            fifo->inode = fd->fake_inode;
            list_add(&fakefs_fifos, &fifo->fifos);
        }
    }
    if (err == 0) {
        fifo->users++;
        fd->fifo = fifo_file_retain(fifo->file);
    }
    unlock(&fakefs_fifos_lock);
    return err;
}

static void fakefs_fifo_put(struct fd *fd) {
    lock(&fakefs_fifos_lock, 0);
    struct fakefs_fifo *fifo = fakefs_fifo_find(fd->fifo, NULL, 0);
    if (--fifo->users == 0) {
        list_remove(&fifo->fifos);
        fifo_file_free(fifo->file);
        free(fifo);
    }
    unlock(&fakefs_fifos_lock);
    fifo_file_free(fd->fifo);
    fd->fifo = NULL;
}

static ssize_t fakefs_fifo_read(struct fd *fd, void *buf, size_t size) {
    return fifo_file_read(fd->fifo, fd, buf, size);
}

static ssize_t fakefs_fifo_write(struct fd *fd, const void *buf, size_t size) {
    return fifo_file_write(fd->fifo, fd, buf, size);
}

static int fakefs_fifo_poll(struct fd *fd) {
    return fifo_file_poll(fd->fifo, fd);
}

// See fd_ops->reopen: opened through /proc/<pid>/fd, another description of the
// same FIFO, for whichever ends are asked for.
static struct fd *fakefs_fifo_reopen(struct fd *fd, int flags) {
    struct fd *reopened = fd_create(fd->ops);
    if (reopened == NULL)
        return ERR_PTR(_ENOMEM);
    reopened->dir = NULL;
    reopened->fake_inode = fd->fake_inode;
    reopened->stat = fd->stat;
    reopened->flags = flags;
    reopened->type = S_IFIFO;
    reopened->fake_open_path = fd->fake_open_path != NULL ? strdup(fd->fake_open_path) : NULL;
    reopened->real_fd = dup(fd->real_fd);
    int err = reopened->real_fd < 0 ? errno_map() : fakefs_fifo_get(reopened, fd->mount);
    if (err >= 0)
        err = fifo_file_open(reopened->fifo, reopened);
    if (err < 0) {
        reopened->internal = true;
        fd_close(reopened);
        return ERR_PTR(err);
    }
    return reopened;
}

static ssize_t initctl_read(struct fd *fd, void *buf, size_t bufsize) {
    return fifo_file_read(fakefs_initctl_fifo, fd, buf, bufsize);
}

static ssize_t initctl_write(struct fd *fd, const void *buf, size_t bufsize) {
    return fifo_file_write(fakefs_initctl_fifo, fd, buf, bufsize);
}

static ssize_t initctl_pread(struct fd *UNUSED(fd), void *UNUSED(buf), size_t UNUSED(bufsize), off_t UNUSED(off)) {
    return _ESPIPE;
}

static ssize_t initctl_pwrite(struct fd *UNUSED(fd), const void *UNUSED(buf), size_t UNUSED(bufsize), off_t UNUSED(off)) {
    return _ESPIPE;
}

static off_t_ initctl_lseek(struct fd *UNUSED(fd), off_t_ UNUSED(off), int UNUSED(whence)) {
    return _ESPIPE;
}

static int initctl_poll(struct fd *fd) {
    return fifo_file_poll(fakefs_initctl_fifo, fd);
}

static int fakefs_close(struct fd *fd) {
    if (fakefs_is_initctl_fd(fd)) {
        if (fakefs_initctl_fifo != NULL)
            fifo_file_close(fakefs_initctl_fifo, fd);
        free(fd->fs_data);
        fd->fs_data = NULL;
        return 0;
    }
    if (fd->fifo != NULL) {
        fifo_file_close(fd->fifo, fd);
        fakefs_fifo_put(fd);
    }
    free(fd->fake_open_path);
    fd->fake_open_path = NULL;
    return realfs_close(fd);
}

static int fakefs_getpath(struct fd *fd, char *buf) {
    if (fakefs_is_initctl_fd(fd) && fd->fs_data != NULL) {
        snprintf(buf, MAX_PATH + 1, "%s", (char *) fd->fs_data);
        return 0;
    }
    if (fd->mount != NULL && fd->fake_inode != 0) {
        if (fd->fake_open_path != NULL && strlen(fd->fake_open_path) <= MAX_PATH &&
                unnamed_find(fd->mount, fd->fake_inode, NULL, false)) {
            strcpy(buf, fd->fake_open_path);
            return 0;
        }
        struct fakefs_db *fs = fakefs_db_thread(&fd->mount->fakefs);
        FAKEFS_LOCK_READ(fs);
        // The path it was opened by, while that still names this inode (not
        // after a rename or unlink of it): of a file's hard links, that is
        // the one Linux reports.
        if (fd->fake_open_path != NULL && strlen(fd->fake_open_path) <= MAX_PATH &&
                path_get_inode(fs, fd->fake_open_path) == (inode_t) fd->fake_inode) {
            strcpy(buf, fd->fake_open_path);
            FAKEFS_UNLOCK_READ(fs);
            return 0;
        }
        sqlite3_stmt *stmt = fs->stmt.path_from_inode;
        sqlite3_bind_int64(stmt, 1, fd->fake_inode);
        bool found = db_exec(fs, stmt);
        if (found) {
            const void *path_blob = sqlite3_column_blob(stmt, 0);
            int path_len = sqlite3_column_bytes(stmt, 0);
            if (path_len < 0 || path_len > MAX_PATH) {
                db_reset(fs, stmt);
                FAKEFS_UNLOCK_READ(fs);
                return _ENAMETOOLONG;
            }
            // sqlite3_column_blob returns NULL for a zero-length blob, and
            // memcpy from NULL is undefined even for zero bytes (UBSan flags
            // it: "null pointer passed as argument 2").
            if (path_len > 0)
                memcpy(buf, path_blob, (size_t) path_len);
            buf[path_len] = '\0';
            db_reset(fs, stmt);
            FAKEFS_UNLOCK_READ(fs);
            return 0;
        }
        db_reset(fs, stmt);
        FAKEFS_UNLOCK_READ(fs);
        // Made with no name, given some, and all of them gone: Linux still says
        // what it was called at first, and the host only knows where it hid.
        char own[32];
        snprintf(own, sizeof(own), "/#%llu", (unsigned long long) fd->fake_inode);
        const char *last = fd->fake_open_path == NULL ? NULL : strrchr(fd->fake_open_path, '/');
        if (last != NULL && strcmp(last, own) == 0 && strlen(fd->fake_open_path) <= MAX_PATH) {
            strcpy(buf, fd->fake_open_path);
            return 0;
        }
    }
    int err = realfs_getpath(fd, buf);
    if (err >= 0)
        // The host path is in escaped on-disk form.
        fake_path_from_host(buf);
    return err;
}

int fakefs_path_of_inode(struct mount *mount, uint64_t ino, char *path) {
    struct fakefs_db *fs = fakefs_db_thread(&mount->fakefs);
    int err = _ESTALE;
    FAKEFS_LOCK_READ(fs);
    sqlite3_stmt *stmt = fs->stmt.path_from_inode;
    sqlite3_bind_int64(stmt, 1, (sqlite3_int64) ino);
    if (db_exec(fs, stmt)) {
        const void *blob = sqlite3_column_blob(stmt, 0);
        int len = sqlite3_column_bytes(stmt, 0);
        if (len >= 0 && len < MAX_PATH) {
            if (len > 0)
                memcpy(path, blob, (size_t) len);
            path[len] = '\0';
            err = 0;
        }
    }
    db_reset(fs, stmt);
    FAKEFS_UNLOCK_READ(fs);
    return err;
}

static struct fd *fakefs_open_initctl(const char *path, int flags) {
    const char *virtual_path;
    ino_t inode;
    if (!fakefs_initctl_info(path, &virtual_path, &inode))
        return ERR_PTR(_ENOENT);
    if ((flags & (O_CREAT_ | O_EXCL_)) == (O_CREAT_ | O_EXCL_))
        return ERR_PTR(_EEXIST);
    if (flags & O_DIRECTORY_)
        return ERR_PTR(_ENOTDIR);

    struct fd *fd = fd_create(&initctl_fdops);
    if (fd == NULL)
        return ERR_PTR(_ENOMEM);
    fd->real_fd = -1;
    fd->dir = NULL;
    fd->flags = flags;
    fd->type = S_IFIFO;
    fd->fake_inode = inode;
    fakefs_initctl_statbuf(&fd->stat, inode);
    fd->fs_data = strdup(virtual_path);
    if (fd->fs_data == NULL) {
        fd_close(fd);
        return ERR_PTR(_ENOMEM);
    }
    struct fifo_file *fifo = fakefs_get_initctl_fifo();
    if (fifo == NULL) {
        fd_close(fd);
        return ERR_PTR(_ENOMEM);
    }
    int ferr = fifo_file_open(fifo, fd); // fd->flags was set above
    if (ferr < 0) {
        fd_close(fd);
        return ERR_PTR(ferr);
    }
    return fd;
}

// Linux's inode_init_owner: a newly created object takes the creating
// process's group -- UNLESS the directory it is created in is setgid, in which
// case it takes the DIRECTORY's group, and a new subdirectory inherits the
// setgid bit as well.
//
// That rule is the whole mechanism behind a shared group directory: everything
// created inside it belongs to the group whoever made it, so the next person
// can read and write it. AOK stamped the creator's own egid on every new
// object and never copied the bit down, so a shared directory stopped being
// shared the moment anybody with a different primary group created something
// in it -- and the subdirectory they made was not shared either, so the damage
// spread downwards.
//
// `path` is the mount-relative path of the object about to be created; the
// parent is everything before its last slash. Caller is inside the same db
// transaction, so this is a read against uncommitted-but-consistent state.
static void fakefs_inherit_group(struct fakefs_db *fs, const char *path,
                                 uint32_t *mode, uint32_t *gid) {
    const char *slash = strrchr(path, '/');
    if (slash == NULL)
        return;
    char parent[MAX_PATH];
    size_t len = (size_t) (slash - path);
    // A child of the mount root: the parent path is "", which is how this
    // filesystem spells its own root.
    if (len >= sizeof(parent))
        return;
    memcpy(parent, path, len);
    parent[len] = '\0';

    struct ish_stat parent_stat;
    if (!path_read_stat(fs, parent, &parent_stat, NULL))
        return;
    if (!S_ISDIR(parent_stat.mode) || !(parent_stat.mode & S_ISGID))
        return;

    *gid = parent_stat.gid;
    if (S_ISDIR(*mode))
        *mode |= S_ISGID;
    // Linux's mode_strip_sgid(): a new non-directory asking for S_ISGID with
    // group-execute keeps it only if its creator is in the group it inherits,
    // or holds CAP_FSETID. Otherwise anyone who can write in a setgid
    // directory could create a program that runs as the directory's group.
    else if ((*mode & (S_ISGID | S_IXGRP)) == (S_ISGID | S_IXGRP) &&
             current != NULL && !current_in_group(parent_stat.gid) &&
             !current_capable(CAP_FSETID_))
        *mode &= ~S_ISGID;
}

// ---------------------------------------------------------------- POSIX ACLs
//
// Kept with the other attributes, and always changed in the transaction that
// changes the mode with them, so that no reader finds one without the other:
// where there is an ACL, the group bits of the mode are its mask, and without
// it they would be the owning group's.

// An inode's ACL, malloc'd, or NULL for none. Inside the caller's transaction.
static struct posix_acl *fakefs_inode_acl(struct fakefs_db *fs, inode_t inode, const char *name, size_t *size) {
    if (!atomic_load(&fakefs_db_shared(fs)->xattr_acls_seen))
        return NULL;
    ssize_t len = inode_xattr_get(fs, inode, name, NULL, 0);
    if (len <= 0)
        return NULL;
    struct posix_acl *acl = malloc((size_t) len);
    if (acl == NULL)
        return NULL;
    len = inode_xattr_get(fs, inode, name, acl, (size_t) len);
    if (len <= 0 || posix_acl_valid(acl, posix_acl_count((size_t) len)) < 0) {
        free(acl);
        return NULL;
    }
    *size = (size_t) len;
    return acl;
}

// chmod of a file with an ACL changes the ACL with it.
static void fakefs_acl_chmod(struct fakefs_db *fs, inode_t inode, mode_t_ mode) {
    size_t size;
    struct posix_acl *acl = fakefs_inode_acl(fs, inode, XATTR_NAME_ACL_ACCESS_, &size);
    if (acl == NULL)
        return;
    posix_acl_chmod(acl, posix_acl_count(size), mode);
    inode_xattr_put(fs, inode, XATTR_NAME_ACL_ACCESS_, acl, size);
    free(acl);
}

// What a file about to be made at `path` takes from its directory's default
// ACL, if it has one: its mode, narrowed here instead of by the umask, and
// ACLs, which fakefs_acl_give stores once the inode is there.
// And chattr's no-dump and no-atime.
struct fakefs_new_acls {
    struct posix_acl *access, *dflt;
    size_t size;
    dword_t flags;
};

static void fakefs_acl_inherit(struct fakefs_db *fs, const char *path, uint32_t *mode, struct fakefs_new_acls *new) {
    *new = (struct fakefs_new_acls) {};
    const char *slash = strrchr(path, '/');
    bool flags_seen = atomic_load(&fakefs_db_shared(fs)->xattr_flags_seen) && (S_ISREG(*mode) || S_ISDIR(*mode));
    if (slash == NULL || S_ISLNK(*mode) || (!flags_seen && !atomic_load(&fakefs_db_shared(fs)->xattr_acls_seen)))
        return;
    char parent[MAX_PATH];
    size_t len = (size_t) (slash - path);
    if (len >= sizeof(parent))
        return;
    memcpy(parent, path, len);
    parent[len] = '\0';
    inode_t inode = path_get_inode(fs, parent);
    if (inode == 0)
        return;
    dword_t flags;
    if (flags_seen && inode_xattr_get(fs, inode, XATTR_NAME_FILE_FLAGS_, &flags, sizeof(flags)) == sizeof(flags))
        new->flags = file_flags_inherited(flags);
    struct posix_acl *acl = fakefs_inode_acl(fs, inode, XATTR_NAME_ACL_DEFAULT_, &new->size);
    if (acl == NULL)
        return;
    if (S_ISDIR(*mode)) {
        new->dflt = malloc(new->size);
        if (new->dflt != NULL)
            memcpy(new->dflt, acl, new->size);
    }
    mode_t_ made = (mode_t_) *mode | posix_acl_umasked;
    if (posix_acl_create(acl, posix_acl_count(new->size), &made))
        new->access = acl;
    else
        free(acl);
    *mode = made;
}

// Stores them if `inode` is not 0, and frees them either way.
static void fakefs_acl_give(struct fakefs_db *fs, inode_t inode, struct fakefs_new_acls *new) {
    if (inode != 0 && new->access != NULL)
        inode_xattr_put(fs, inode, XATTR_NAME_ACL_ACCESS_, new->access, new->size);
    if (inode != 0 && new->dflt != NULL)
        inode_xattr_put(fs, inode, XATTR_NAME_ACL_DEFAULT_, new->dflt, new->size);
    if (inode != 0 && new->flags != 0)
        inode_xattr_put(fs, inode, XATTR_NAME_FILE_FLAGS_, &new->flags, sizeof(new->flags));
    free(new->access);
    free(new->dflt);
}

// A device node is all in the database: the host has an empty file in its place,
// for the name and the times. A program that opens /dev/null wants neither, and
// opening that file for writing was 20 of the 22 us it took on an iPad (M4, iOS
// 27). So it is opened when something asks (fakefs_node_host). NULL if the name
// is no device any more.
static struct fd *fakefs_open_node(struct mount *mount, const char *path) {
    struct fakefs_db *fs = fakefs_db_thread(&mount->fakefs);
    struct ish_stat ishstat;
    inode_t inode;
    FAKEFS_LOCK_READ(fs);
    bool found = path_read_stat(fs, path, &ishstat, &inode);
    FAKEFS_UNLOCK_READ(fs);
    if (!found || !(S_ISCHR(ishstat.mode) || S_ISBLK(ishstat.mode)))
        return NULL;
    char *open_path = strdup(path);
    struct fd *fd = open_path == NULL ? NULL : fd_create(&fakefs_fdops);
    if (fd == NULL) {
        free(open_path);
        return ERR_PTR(_ENOMEM);
    }
    fd->real_fd = -1;
    fd->fake_inode = inode;
    fd->fake_open_path = open_path;
    // The times for if its name is gone before anything asks: this open's.
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    statbuf_set_times(&fd->stat, now, now);
    fd->stat.nlink = 1;
    fd->stat.blksize = 4096;
    fakefs_apply_stat_override(&fd->stat, inode, &ishstat);
    return fd;
}

// Open the host's file of a descriptor fakefs_open_node made. False if it has
// none, as once the node has lost its last name.
static bool fakefs_node_host(struct fd *fd) {
    if (__atomic_load_n(&fd->real_fd, __ATOMIC_ACQUIRE) >= 0)
        return true;
    if (!S_ISCHR(fd->stat.mode) && !S_ISBLK(fd->stat.mode))
        return false;
    struct fakefs_db *fs = fakefs_db_thread(&fd->mount->fakefs);
    char path[MAX_PATH + 1];
    host_path_t host_path;
    // Whatever has the name after the open as well as before was opened.
    for (int i = 0; i < 8; i++) {
        if (fakefs_getpath(fd, path) < 0 || fakefs_host_path(path, host_path) < 0)
            return false;
        FAKEFS_LOCK_READ(fs);
        bool named = path_get_inode(fs, path) == (inode_t) fd->fake_inode;
        FAKEFS_UNLOCK_READ(fs);
        if (!named)
            return false;
        int host = openat(fd->mount->root_fd, fix_path(host_path), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
        FAKEFS_LOCK_READ(fs);
        named = path_get_inode(fs, path) == (inode_t) fd->fake_inode;
        FAKEFS_UNLOCK_READ(fs);
        if (host >= 0 && named) {
            int none = -1;
            if (!__atomic_compare_exchange_n(&fd->real_fd, &none, host, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                close(host);    // another thread's is there
            return true;
        }
        if (host >= 0)
            close(host);
        else if (named)
            return false;
    }
    return false;
}

static struct fd *fakefs_open(struct mount *mount, const char *path, int flags, int mode) {
    if (fakefs_initctl_info(path, NULL, NULL))
        return fakefs_open_initctl(path, flags);
    if (flags & O_DEV_NODE_) {
        struct fd *fd = fakefs_open_node(mount, path);
        if (fd != NULL)
            return fd;
        flags &= ~O_DEV_NODE_;
    }
    struct fakefs_db *fs = fakefs_db_thread(&mount->fakefs);
    host_path_t host_path;
    int name_err = fakefs_host_path(path, host_path);
    if (name_err < 0)
        return ERR_PTR(name_err);
    // For O_CREAT, take the metadata transaction lock *before* the real
    // host create, so the host-side create and the SQLite metadata write
    // that describes it are atomic with each other (previously the host
    // create happened with no fakefs lock held at all, leaving a window
    // where a concurrent mkdir/unlink/symlink/mknod on the same path could
    // run its own real-op+metadata pair and interleave with this one,
    // leaving ish_stat.mode describing a different entry type than what's
    // actually on the host filesystem). This is still paired with
    // names_lock in generic_openat/generic_mkdirat/etc, which is what
    // actually serializes against those other syscalls; this ordering
    // just keeps fakefs_open internally consistent as well.
    int open_flags = flags;
    // An open that waits for a FIFO's other end is there for that end to find
    // as soon as the host has opened it, and the name may be gone right then:
    // `mkfifo p; cmd > p & exec 3< p; rm p`. So what it is is read first.
    struct ish_stat fifo_stat;
    inode_t fifo_inode = 0;
    if (flags & O_FIFO_WAIT_) {
        db_begin_read(fs);
        if (!path_read_stat(fs, path, &fifo_stat, &fifo_inode))
            fifo_inode = 0;
        db_commit(fs);
    }
retry:
    if (open_flags & O_CREAT_) {
        db_begin_write(fs);
        // Deadlock guard: opening an existing FIFO without O_NONBLOCK blocks
        // in the host openat() until a peer opens the other end. Holding the
        // write transaction (fs->lock) across that wedges every fakefs
        // operation in the process -- the peer's own open can't even stat the
        // path, so nothing ever unblocks us (observed: a shell's `cmd > fifo`
        // redirect, which is O_WRONLY|O_CREAT, racing the reader's `< fifo`
        // in start-wayland.sh's FIFO-logged spawns; whole emulator froze).
        // O_CREAT on an existing path creates nothing, so there is no host
        // create + metadata write pair to keep atomic here -- drop the
        // transaction and take the non-creating (unlocked) open path below.
        // If the FIFO is unlinked between this check and the real open,
        // realfs ENOENT retries from the top with create semantics restored.
        if (!(open_flags & O_NONBLOCK_)) {
            struct ish_stat existing_stat;
            if (path_read_stat(fs, path, &existing_stat, NULL) &&
                    S_ISFIFO(existing_stat.mode)) {
                db_rollback(fs);
                open_flags &= ~O_CREAT_;
            }
        }
    }
    // The FIFO check read the database, which took the SQLite lock; give it
    // back before the host open (fs->lock stays held, so the create and its
    // metadata are still one step to every other writer in the process). The
    // host call holds no file lock: see db_begin_write in fake-db.h.
    if (open_flags & O_CREAT_)
        db_release_sql(fs);
    struct fd *fd = realfs.open(mount, host_path, open_flags, 0666);
    if (IS_ERR(fd)) {
        if (open_flags & O_CREAT_)
            db_rollback(fs);
        // The FIFO this open was demoted for (see the deadlock guard above)
        // was unlinked before the real open; retry with O_CREAT restored.
        if (PTR_ERR(fd) == _ENOENT && (flags & O_CREAT_) && !(open_flags & O_CREAT_)) {
            open_flags = flags;
            goto retry;
        }
        return fd;
    }
    if (!(open_flags & O_CREAT_))
        db_begin_read(fs);
    fd->fake_inode = path_get_inode(fs, path);
    if (open_flags & O_CREAT_) {
        struct ish_stat ishstat;
        ishstat.mode = mode | S_IFREG;
        ishstat.uid = current->euid;
        ishstat.gid = current->egid;
        fakefs_inherit_group(fs, path, &ishstat.mode, &ishstat.gid);
        ishstat.rdev = 0;
        if (fd->fake_inode == 0) {
            struct fakefs_new_acls acls;
            fakefs_acl_inherit(fs, path, &ishstat.mode, &acls);
            fd->fake_inode = path_create(fs, path, &ishstat);
            fakefs_acl_give(fs, fd->fake_inode, &acls);
        }
    }
    db_commit(fs);
    if (fd->fake_inode == 0 && fd->host_fifo != NULL)
        fd->fake_inode = fifo_inode;
    if (fd->fake_inode == 0) {
        // File exists on the real FS but has no fakefs metadata (pre-existing inconsistency).
        fd_close(fd);
        return ERR_PTR(_ENOENT);
    }
    if (fd->host_fifo != NULL) {
        // (The host's count of its ends is of no use to this one's.)
        host_fifo_detach(fd);
        int err = fakefs_fifo_get(fd, mount);
        if (err < 0) {
            fd_close(fd);
            return ERR_PTR(err);
        }
        fd->ops = &fakefs_fifo_fdops;
        fd->flags = flags;
        fd->type = S_IFIFO;
        fd->mount = mount;
        struct statbuf stat;
        if (fd->fake_inode == fifo_inode && realfs.fstat(fd, &stat) == 0) {
            fakefs_apply_stat_override(&stat, fifo_inode, &fifo_stat);
            fd->stat = stat;
        }
        fakefs_snapshot_fd_stat(fd);
        fd->mount = NULL;   // the caller's still
        fd->fake_open_path = strdup(path);
        // Waits for the other end, unless it was opened not to.
        err = fifo_file_open(fd->fifo, fd);
        if (err < 0) {
            fd->internal = true;    // no open, so no close to tell of
            fd_close(fd);
            return ERR_PTR(err);
        }
        return fd;
    }
    fakefs_snapshot_fd_stat(fd);
    fd->fake_open_path = strdup(path);
    fd->ops = &fakefs_fdops;
    return fd;
}

struct fd *fakefs_open_unnamed(struct mount *mount, const char *dir, int flags, int mode) {
    static _Atomic unsigned next_name;
    struct unnamed_file *file = malloc(sizeof(*file));
    if (file == NULL)
        return ERR_PTR(_ENOMEM);
    if (mkdirat(mount->root_fd, UNNAMED_DIR, 0700) < 0 && errno != EEXIST) {
        free(file);
        return ERR_PTR(errno_map());
    }
    int host_dir = unnamed_dir_open(mount);
    int real_fd = -1;
    // Another process may have this filesystem mounted.
    while (host_dir >= 0) {
        snprintf(file->name, sizeof(file->name), "%d-%u", (int) getpid(), next_name++);
        // Readable and writable whatever the guest asked, so that an open of it
        // through /proc/self/fd can have what this one has not: see realfs_reopen.
        real_fd = openat(host_dir, file->name, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0666);
        if (real_fd >= 0 || errno != EEXIST)
            break;
    }
    int err = real_fd < 0 ? errno_map() : 0;
    if (host_dir >= 0)
        close(host_dir);
    if (err < 0) {
        free(file);
        return ERR_PTR(err);
    }

    struct fd *fd = fd_create(&fakefs_fdops);
    char path[MAX_PATH + 32];
    if (fd == NULL) {
        close(real_fd);
        err = _ENOMEM;
    } else {
        fd->mount = mount;
        fd->real_fd = real_fd;
        fd->dir = NULL;
        // Its own access mode, not the host descriptor's.
        fd->realfs_own_offset = true;

        struct ish_stat ishstat = {.mode = mode | S_IFREG, .uid = current->euid, .gid = current->egid};
        struct fakefs_new_acls acls;
        struct fakefs_db *fs = fakefs_db_thread(&mount->fakefs);
        snprintf(path, sizeof(path), "%s/", dir);
        db_begin_write(fs);
        fakefs_inherit_group(fs, path, &ishstat.mode, &ishstat.gid);
        fakefs_acl_inherit(fs, path, &ishstat.mode, &acls);
        fd->fake_inode = inode_create(fs, &ishstat);
        fakefs_acl_give(fs, fd->fake_inode, &acls);
        db_commit(fs);
        if (fd->fake_inode == 0)
            err = _EIO;
    }
    if (err < 0) {
        unnamed_remove(mount, file->name);
        free(file);
        if (fd != NULL) {
            fd->mount = NULL;   // the caller's still
            fd_close(fd);
        }
        return ERR_PTR(err);
    }
    file->mount = mount;
    file->inode = fd->fake_inode;
    file->linkable = !(flags & O_EXCL_);
    lock(&unnamed_lock, 0);
    list_add(&unnamed_files, &file->files);
    atomic_fetch_add(&unnamed_count, 1);
    unlock(&unnamed_lock);

    // What Linux calls it, where a name is wanted: /proc/self/fd, maps.
    snprintf(path, sizeof(path), "%s/#%llu", dir, (unsigned long long) fd->fake_inode);
    fd->fake_open_path = strdup(path);
    fakefs_snapshot_fd_stat(fd);
    return fd;
}

bool fakefs_unnamed_linkable(struct fd *fd) {
    struct unnamed_file file;
    return unnamed_find(fd->mount, fd->fake_inode, &file, false) && file.linkable;
}

int fakefs_link_unnamed(struct fd *fd, const char *dst) {
    struct mount *mount = fd->mount;
    struct unnamed_file file;
    if (!unnamed_find(mount, fd->fake_inode, &file, false) || !file.linkable)
        return _ENOENT;
    host_path_t host_dst;
    int err = fakefs_host_path(dst, host_dst);
    if (err < 0)
        return err;
    int dir = unnamed_dir_open(mount);
    if (dir < 0)
        return errno_map();
    struct fakefs_db *fs = fakefs_db_thread(&mount->fakefs);
    db_begin_write(fs);
    err = realfs_link_from(mount, dir, file.name, host_dst);
    if (err == _EEXIST && path_get_inode(fs, dst) == 0) {
        // As in fakefs_link: a host file the metadata does not know.
        db_release_sql(fs);
        int cleanup_err = realfs.unlink(mount, host_dst);
        if (cleanup_err == 0 || cleanup_err == _ENOENT)
            err = realfs_link_from(mount, dir, file.name, host_dst);
    }
    if (err < 0) {
        db_rollback(fs);
    } else {
        path_add(fs, dst, fd->fake_inode);
        db_commit(fs);
        // A file like any other now. Off the list before the hidden name goes,
        // or a stat between the two would find it with no links.
        unnamed_find(mount, fd->fake_inode, NULL, true);
        unlinkat(dir, file.name, 0);
    }
    close(dir);
    return err;
}

// WARNING: giant hack, just for file providerws
struct fd *fakefs_open_inode(struct mount *mount, ino_t inode) {
    struct fakefs_db *fs = fakefs_db_thread(&mount->fakefs);
    db_begin_read(fs);
    sqlite3_stmt *stmt = fs->stmt.path_from_inode;
    sqlite3_bind_int64(stmt, 1, inode);
step:
    if (!db_exec(fs, stmt)) {
        db_reset(fs, stmt);
        db_rollback(fs);
        return ERR_PTR(_ENOENT);
    }
    const char *path = (const char *) sqlite3_column_text(stmt, 0);
    host_path_t host_path;
    if (fakefs_host_path(path, host_path) < 0)
        goto step;
    struct fd *fd = realfs.open(mount, host_path, O_RDWR_, 0);
    if (PTR_ERR(fd) == _EISDIR)
        fd = realfs.open(mount, host_path, O_RDONLY_, 0);
    if (PTR_ERR(fd) == _ENOENT)
        goto step;
    if (IS_ERR(fd)) {
        db_reset(fs, stmt);
        db_rollback(fs);
        return fd;
    }
    db_reset(fs, stmt);
    db_commit(fs);
    fd->fake_inode = inode;
    fakefs_snapshot_fd_stat(fd);
    fd->ops = &fakefs_fdops;
    return fd;
}

static int fakefs_link(struct mount *mount, const char *src, const char *dst) {
    struct fakefs_db *fs = fakefs_db_thread(&mount->fakefs);
    host_path_t host_src, host_dst;
    int name_err = fakefs_host_path(src, host_src);
    if (name_err >= 0)
        name_err = fakefs_host_path(dst, host_dst);
    if (name_err < 0)
        return name_err;
    db_begin_write(fs);
    int err = realfs.link(mount, host_src, host_dst);
    if (err == _EEXIST && path_get_inode(fs, dst) == 0) {
        // Recover from a stale host-side temp path that is missing from fakefs.
        // No SQLite lock across the host calls; see fakefs_open.
        db_release_sql(fs);
        int cleanup_err = realfs.unlink(mount, host_dst);
        if (cleanup_err == 0 || cleanup_err == _ENOENT)
            err = realfs.link(mount, host_src, host_dst);
    }
    if (err < 0) {
        db_rollback(fs);
        return err;
    }
    path_link(fs, src, dst);
    db_commit(fs);
    return 0;
}

static int fakefs_unlink(struct mount *mount, const char *path) {
    struct fakefs_db *fs = fakefs_db_thread(&mount->fakefs);
    host_path_t host_path;
    int name_err = fakefs_host_path(path, host_path);
    if (name_err < 0)
        return name_err;
    db_begin_write(fs);
    int err = realfs.unlink(mount, host_path);
    if (err < 0) {
        db_rollback(fs);
        return err;
    }
    ino_t ino = path_unlink(fs, path);
    db_commit(fs);
    inode_check_orphaned(mount, ino);
    return 0;
}

static int fakefs_rmdir(struct mount *mount, const char *path) {
    struct fakefs_db *fs = fakefs_db_thread(&mount->fakefs);
    host_path_t host_path;
    int name_err = fakefs_host_path(path, host_path);
    if (name_err < 0)
        return name_err;
    db_begin_write(fs);
    int err = realfs.rmdir(mount, host_path);
    if (err == _ENOTDIR) {
        // The host says this is not a directory while the metadata says it is.
        // That pair is unreachable through any sequence of guest operations,
        // and it used to be a dead end: rmdir(2) fails here on the host's
        // ENOTDIR, while unlink(2) never gets this far because generic_unlinkat
        // reads the metadata and answers EISDIR. The name could then never be
        // removed or reused -- fatal for a guest gcc, which reuses temporary
        // names and aborts with "Cannot create temporary file in /tmp/: Is a
        // directory". fs/fake-db.c's path_create no longer manufactures this
        // (an inode collision used to alias one path onto another file's stat
        // blob) and the v7 pass in fs/fake-migrate.c repairs roots already
        // carrying it, but a root can still arrive here from an older build, so
        // give rmdir the power to finish what the guest asked.
        //
        // Gated on the metadata's directory bit alone. fakefs stores symlinks,
        // sockets and device nodes as ordinary host files whose real type lives
        // only in the metadata, so rmdir("symlink-to-dir") and rmdir("file")
        // still take the normal ENOTDIR path below -- as they must.
        struct ish_stat ishstat;
        bool meta_dir = path_read_stat(fs, path, &ishstat, NULL) && S_ISDIR(ishstat.mode);
        // No SQLite lock across the host call; see fakefs_open.
        db_release_sql(fs);
        if (meta_dir) {
            err = realfs.unlink(mount, host_path);
            if (err >= 0)
                printk("fakefs: removed type-mismatched entry %s (metadata said directory, host did not)\n", path);
        }
    }
    if (err < 0) {
        db_rollback(fs);
        return err;
    }
    ino_t ino = path_unlink(fs, path);
    db_commit(fs);
    inode_check_orphaned(mount, ino);
    return 0;
}

static int fakefs_rename(struct mount *mount, const char *src, const char *dst) {
    struct fakefs_db *fs = fakefs_db_thread(&mount->fakefs);
    host_path_t host_src, host_dst;
    int name_err = fakefs_host_path(src, host_src);
    if (name_err >= 0)
        name_err = fakefs_host_path(dst, host_dst);
    if (name_err < 0)
        return name_err;
    // The host rename first, then the metadata: the rename's SQLite lock is
    // taken by path_rename's first statement, so a slow host rename holds
    // none. It used to run inside the transaction, and 573 was killed for it
    // (RUNNINGBOARD 0xdead10cc, a guest thread in renameatx_np). fs->lock,
    // taken here, still makes the pair one step to every other writer.
    db_begin_write(fs);
    int err = realfs.rename(mount, host_src, host_dst);
    if (err < 0) {
        db_rollback(fs);
        return err;
    }
    // The file this takes the name from, which it may have been the last one of.
    inode_t replaced = path_get_inode(fs, dst);
    path_rename(fs, src, dst);
    db_commit(fs);
    if (replaced != 0)
        inode_check_orphaned(mount, replaced);
    return 0;
}

static int fakefs_exchange(struct mount *mount, const char *a, const char *b) {
    struct fakefs_db *fs = fakefs_db_thread(&mount->fakefs);
    host_path_t host_a, host_b;
    int err = fakefs_host_path(a, host_a);
    if (err >= 0)
        err = fakefs_host_path(b, host_b);
    if (err < 0)
        return err;
    db_begin_write(fs); // see fakefs_rename
    err = realfs_exchange(mount, host_a, host_b);
    if (err < 0) {
        db_rollback(fs);
        return err;
    }
    // By way of a name no path has: they all begin with a slash.
    path_rename(fs, a, "exchange");
    path_rename(fs, b, a);
    path_rename(fs, "exchange", b);
    db_commit(fs);
    return 0;
}

static int fakefs_symlink(struct mount *mount, const char *target, const char *link) {
    struct fakefs_db *fs = fakefs_db_thread(&mount->fakefs);
    host_path_t host_link;
    int name_err = fakefs_host_path(link, host_link);
    if (name_err < 0)
        return name_err;
    db_begin_write(fs);
    // fakefs historically stores symlinks as regular files containing the
    // link target, with metadata overridden to present them as S_IFLNK.
    // Restore that behavior to match the working branch semantics used by the
    // bundled roots and package-manager flows.
    int fd = openat(mount->root_fd, fix_path(host_link), O_WRONLY | O_CREAT | O_EXCL, 0666);
    if (fd < 0) {
        fakefs_trace_symlink_result(mount, fs, target, link, -1, errno);
        db_rollback(fs);
        return errno_map();
    }
    size_t target_len = strlen(target);
    ssize_t res = write(fd, target, target_len);
    close(fd);
    if (res != (ssize_t) target_len) {
        int saved_errno = errno;
        unlinkat(mount->root_fd, fix_path(host_link), 0);
        db_rollback(fs);
        if (res < 0) {
            errno = saved_errno;
            return errno_map();
        }
        return _EIO;
    }

    // customize the stat info so it looks like a link
    struct ish_stat ishstat;
    ishstat.mode = S_IFLNK | 0777; // symlinks always have full permissions
    ishstat.uid = current->euid;
    ishstat.gid = current->egid;
    fakefs_inherit_group(fs, link, &ishstat.mode, &ishstat.gid);
    ishstat.rdev = 0;
    if (path_create(fs, link, &ishstat) == 0) {
        // Without its metadata row the host file is not a symlink at all, just
        // a file holding a path; see fakefs_mknod.
        db_rollback(fs);
        unlinkat(mount->root_fd, fix_path(host_link), 0);
        return _EIO;
    }
    fakefs_trace_symlink_result(mount, fs, target, link, 0, 0);
    db_commit(fs);
    return 0;
}

static int fakefs_mknod(struct mount *mount, const char *path, mode_t_ mode, dev_t_ dev) {
    struct fakefs_db *fs = fakefs_db_thread(&mount->fakefs);
    mode_t_ real_mode = 0666;
    if (S_ISBLK(mode) || S_ISCHR(mode) || S_ISSOCK(mode))
        real_mode |= S_IFREG;
    else
        real_mode |= mode & S_IFMT;
    host_path_t host_path;
    int name_err = fakefs_host_path(path, host_path);
    if (name_err < 0)
        return name_err;
    db_begin_write(fs);
    int err = realfs.mknod(mount, host_path, real_mode, 0);
    if (err < 0) {
        db_rollback(fs);
        return err;
    }
    struct ish_stat stat;
    stat.mode = mode;
    stat.uid = current->euid;
    stat.gid = current->egid;
    fakefs_inherit_group(fs, path, &stat.mode, &stat.gid);
    stat.rdev = 0;
    if (S_ISBLK(mode) || S_ISCHR(mode))
        stat.rdev = dev;
    struct fakefs_new_acls acls;
    fakefs_acl_inherit(fs, path, &stat.mode, &acls);
    inode_t inode = path_create(fs, path, &stat);
    fakefs_acl_give(fs, inode, &acls);
    if (inode == 0) {
        // No metadata means no file, so take the host entry back out rather
        // than leave one the guest can see but never describe.
        db_rollback(fs);
        realfs.unlink(mount, host_path);
        return _EIO;
    }
    db_commit(fs);
    return err;
}

static int fakefs_stat(struct mount *mount, const char *path, struct statbuf *fake_stat) {
    ino_t initctl_inode;
    if (fakefs_initctl_info(path, NULL, &initctl_inode)) {
        fakefs_initctl_statbuf(fake_stat, initctl_inode);
        return 0;
    }
    struct fakefs_db *fs = fakefs_db_thread(&mount->fakefs);
    FAKEFS_LOCK_READ(fs);
    struct ish_stat ishstat;
    ino_t inode;
    if (!path_read_stat(fs, path, &ishstat, &inode)) {
        FAKEFS_UNLOCK_READ(fs);
        return _ENOENT;
    }
    FAKEFS_UNLOCK_READ(fs);

    host_path_t host_path;
    int err = fakefs_host_path(path, host_path);
    if (err < 0)
        return err;
    err = realfs.stat(mount, host_path, fake_stat);
    if (err < 0)
        return err;
    fakefs_apply_stat_override(fake_stat, inode, &ishstat);
    return 0;
}

// All of it is in the database, so the host is not asked. That is most of what a
// walk down a path costs where asking is dear: about 12 us a directory on an
// iPad (M4, iOS 27), against 1 on a Mac.
static int fakefs_stat_owner(struct mount *mount, const char *path, struct statbuf *stat) {
    if (fakefs_initctl_info(path, NULL, NULL))
        return fakefs_stat(mount, path, stat);
    struct fakefs_db *fs = fakefs_db_thread(&mount->fakefs);
    struct ish_stat ishstat;
    ino_t inode;
    FAKEFS_LOCK_READ(fs);
    bool found = path_read_stat(fs, path, &ishstat, &inode);
    FAKEFS_UNLOCK_READ(fs);
    if (!found)
        return _ENOENT;
    *stat = (struct statbuf) {};
    fakefs_apply_stat_override(stat, inode, &ishstat);
    return 0;
}

static int fakefs_fstat(struct fd *fd, struct statbuf *fake_stat) {
    if (fakefs_is_initctl_fd(fd)) {
        *fake_stat = fd->stat;
        return 0;
    }
    struct fakefs_db *fs = fakefs_db_thread(&fd->mount->fakefs);
    if (fd->real_fd >= 0 || fakefs_node_host(fd)) {
        int err = realfs.fstat(fd, fake_stat);
        if (err < 0)
            return err;
    } else {
        *fake_stat = fd->stat;
    }
    FAKEFS_LOCK_READ(fs);
    struct ish_stat ishstat;
    bool found = inode_read_stat(fs, fd->fake_inode, &ishstat);
    FAKEFS_UNLOCK_READ(fs);
    if (!found) {
        // Linux still allows fstat() on an unlinked-but-open file.
        // Preserve the most recent fake metadata snapshot on the fd.
        *fake_stat = fd->stat;
        return 0;
    }
    fakefs_apply_stat_override(fake_stat, fd->fake_inode, &ishstat);
    if (unnamed_find(fd->mount, fd->fake_inode, NULL, false))
        fake_stat->nlink = 0;
    fd->stat = *fake_stat;
    return 0;
}

static void fake_stat_setattr(struct ish_stat *ishstat, struct attr attr) {
    switch (attr.type) {
        case attr_uid:
            ishstat->uid = attr.uid;
            break;
        case attr_gid:
            ishstat->gid = attr.gid;
            break;
        case attr_mode:
            ishstat->mode = (attr.mode & S_IFMT ? attr.mode & S_IFMT : ishstat->mode & S_IFMT) |
                (attr.mode & ~S_IFMT);
            break;
    }
}

// A file's ctime is its HOST file's (fakefs_stat takes the times from the host
// stat), but a chmod or chown here changes only the database, so the host file
// never learned of it and ctime stayed put -- the one timestamp nothing can set
// and backup tools trust for exactly that reason. Re-applying the host file's
// own mode is a change the host counts, moving its ctime on APFS and on Linux
// alike, that alters nothing else about it. (A chown to -1, -1 or a utimensat
// of UTIME_OMIT twice would be as harmless, and APFS moves no ctime for either.)
// Best effort: the change has already been made, and a host that refuses this
// costs only the timestamp.
static void fakefs_touch_ctime(struct mount *mount, const char *host_path) {
    struct stat st;
    const char *p = fix_path(host_path);
    if (fstatat(mount->root_fd, p, &st, AT_SYMLINK_NOFOLLOW) == 0)
        (void) fchmodat(mount->root_fd, p, st.st_mode & 07777, AT_SYMLINK_NOFOLLOW);
}

static void fakefs_touch_ctime_fd(struct fd *fd) {
    struct stat st;
    if (fd->real_fd >= 0 && fstat(fd->real_fd, &st) == 0)
        (void) fchmod(fd->real_fd, st.st_mode & 07777);
}

static int fakefs_setattr(struct mount *mount, const char *path, struct attr attr) {
    struct fakefs_db *fs = fakefs_db_thread(&mount->fakefs);
    if (attr.type == attr_size) {
        host_path_t host_path;
        int name_err = fakefs_host_path(path, host_path);
        if (name_err < 0)
            return name_err;
        return realfs.setattr(mount, host_path, attr);
    }
    db_begin_write(fs);
    struct ish_stat ishstat;
    ino_t inode;
    if (!path_read_stat(fs, path, &ishstat, &inode)) {
        db_rollback(fs);
        return _ENOENT;
    }
    fake_stat_setattr(&ishstat, attr);
    inode_write_stat(fs, inode, &ishstat);
    if (attr.type == attr_mode)
        fakefs_acl_chmod(fs, inode, attr.mode);
    db_commit(fs);
    host_path_t host_path;
    if (fakefs_host_path(path, host_path) == 0)
        fakefs_touch_ctime(mount, host_path);
    return 0;
}

static int fakefs_fsetattr(struct fd *fd, struct attr attr) {
    struct fakefs_db *fs = fakefs_db_thread(&fd->mount->fakefs);
    if (attr.type == attr_size)
        return realfs.fsetattr(fd, attr);
    db_begin_write(fs);
    struct ish_stat ishstat;
    if (!inode_read_stat(fs, fd->fake_inode, &ishstat)) {
        db_rollback(fs);
        switch (attr.type) {
            case attr_uid:
                fd->stat.uid = attr.uid;
                return 0;
            case attr_gid:
                fd->stat.gid = attr.gid;
                return 0;
            case attr_mode:
                fd->stat.mode = (attr.mode & S_IFMT ? attr.mode & S_IFMT : fd->stat.mode & S_IFMT) |
                    (attr.mode & ~S_IFMT);
                return 0;
            default:
                return _ENOENT;
        }
    }
    fake_stat_setattr(&ishstat, attr);
    inode_write_stat(fs, fd->fake_inode, &ishstat);
    if (attr.type == attr_mode)
        fakefs_acl_chmod(fs, fd->fake_inode, attr.mode);
    db_commit(fs);
    if (fd->real_fd < 0)
        fakefs_node_host(fd);
    fakefs_touch_ctime_fd(fd);
    return 0;
}

static int fakefs_futime(struct fd *fd, struct timespec atime, struct timespec mtime) {
    if (fd->real_fd >= 0 || fakefs_node_host(fd))
        return realfs_futime(fd, atime, mtime);
    if (!S_ISCHR(fd->stat.mode) && !S_ISBLK(fd->stat.mode))
        return _EBADF;
    statbuf_set_times(&fd->stat, atime, mtime);
    return 0;
}

static int fakefs_mkdir(struct mount *mount, const char *path, mode_t_ mode) {
    struct fakefs_db *fs = fakefs_db_thread(&mount->fakefs);
    host_path_t host_path;
    int name_err = fakefs_host_path(path, host_path);
    if (name_err < 0)
        return name_err;
    db_begin_write(fs);
    int err = realfs.mkdir(mount, host_path, 0777);
    if (err < 0) {
        db_rollback(fs);
        return err;
    }
    struct ish_stat ishstat;
    ishstat.mode = mode | S_IFDIR;
    ishstat.uid = current->euid;
    ishstat.gid = current->egid;
    fakefs_inherit_group(fs, path, &ishstat.mode, &ishstat.gid);
    ishstat.rdev = 0;
    struct fakefs_new_acls acls;
    fakefs_acl_inherit(fs, path, &ishstat.mode, &acls);
    inode_t inode = path_create(fs, path, &ishstat);
    fakefs_acl_give(fs, inode, &acls);
    if (inode == 0) {
        // See fakefs_mknod: a host entry with no metadata row behind it is
        // worse than a failed mkdir.
        db_rollback(fs);
        realfs.rmdir(mount, host_path);
        return _EIO;
    }
    db_commit(fs);
    return 0;
}

static ssize_t file_readlink(struct mount *mount, const char *path, char *buf, size_t bufsize) {
    // broken symlinks can't be included in an iOS app or else Xcode craps out
    int fd = openat(mount->root_fd, fix_path(path), O_RDONLY);
    if (fd < 0)
        return errno_map();
    int err = read(fd, buf, bufsize);
    close(fd);
    if (err < 0)
        return errno_map();
    return err;
}

static ssize_t fakefs_readlink(struct mount *mount, const char *path, char *buf, size_t bufsize) {
    struct fakefs_db *fs = fakefs_db_thread(&mount->fakefs);
    db_begin_read(fs);
    struct ish_stat ishstat;
    if (!path_read_stat(fs, path, &ishstat, NULL)) {
        db_rollback(fs);
        return _ENOENT;
    }
    if (!S_ISLNK(ishstat.mode)) {
        db_rollback(fs);
        return _EINVAL;
    }

    host_path_t host_path;
    ssize_t err = fakefs_host_path(path, host_path);
    if (err >= 0) {
        err = realfs.readlink(mount, host_path, buf, bufsize);
        if (err == _EINVAL)
            err = file_readlink(mount, host_path, buf, bufsize);
    }
    if (err < 0)
        db_rollback(fs);
    else
        db_commit(fs);
    return err;
}

static int fakefs_readdir(struct fd *fd, struct dir_entry *entry) {
    assert(fd->ops == &fakefs_fdops);
    int res;
retry:
    res = realfs_fdops.readdir(fd, entry);
    if (res <= 0)
        return res;

    // this is annoying
    char entry_path[MAX_PATH + 1];
    realfs_getpath(fd, entry_path);
    if (is_dot_or_dotdot(entry->name)) {
        if (entry->name[1] == '.') {
            if (entry_path[0] != '\0') {
                *strrchr(entry_path, '/') = '\0';
            }
        }
    } else {
        size_t name_len = strlen(entry->name);
        size_t path_len = strlen(entry_path);
        // god I don't know what to do if this would overflow
        if (path_len + 1 + name_len >= sizeof(entry_path))
            goto retry;
        entry_path[path_len] = '/';
        memcpy(entry_path + path_len + 1, entry->name, name_len + 1);
    }

    // Both entry->name (from the host readdir) and entry_path (from the host
    // F_GETPATH) are in escaped on-disk form; the DB and the guest speak the
    // unescaped guest names.
    fake_path_from_host(entry_path);
    fake_path_from_host(entry->name);

    struct fakefs_db *fs = fakefs_db_thread(&fd->mount->fakefs);
    db_begin_read(fs);
    struct ish_stat ishstat;
    ino_t inode;
    bool found = path_read_stat(fs, entry_path, &ishstat, &inode);
    db_commit(fs);
    // it's quite possible that due to some mishap there's no metadata for this file
    // so just skip this entry, instead of crashing the program, so there's hope for recovery
    if (!found || inode == 0)
        goto retry;
    entry->inode = inode;
    entry->type = dir_entry_type_for_mode(ishstat.mode);
    return res;
}

static struct fd_ops fakefs_fdops;
static void __attribute__((constructor)) init_fake_fdops() {
    fakefs_fdops = realfs_fdops;
    fakefs_fdops.readdir = fakefs_readdir;
    fakefs_fdops.close = fakefs_close;
    fakefs_fifo_fdops = (struct fd_ops) {
        .name = fakefs_fdops.name,
        .read = fakefs_fifo_read,
        .write = fakefs_fifo_write,
        .poll = fakefs_fifo_poll,
        .close = fakefs_close,
        .reopen = fakefs_fifo_reopen,
    };
    initctl_fdops = (struct fd_ops) {
        .read = initctl_read,
        .write = initctl_write,
        .pread = initctl_pread,
        .pwrite = initctl_pwrite,
        .lseek = initctl_lseek,
        .poll = initctl_poll,
        .close = fakefs_close,
    };
}

static int fakefs_utime(struct mount *mount, const char *path, struct timespec atime, struct timespec mtime, bool follow_links) {
    host_path_t host_path;
    int name_err = fakefs_host_path(path, host_path);
    if (name_err < 0)
        return name_err;
    return realfs_utime(mount, host_path, atime, mtime, follow_links);
}

static int fakefs_mount(struct mount *mount) {
    const char *slash = strrchr(mount->source, '/');
    // The metadata DB lives next to the source dir as "meta.db", found by
    // swapping the final "data" path component -- an internal convention of
    // how this project's own root-installation code names its fakefs source
    // dirs, not something the mount(2) syscall enforces. Any guest process
    // with root can reach this via a raw `mount -t fake <source> <target>`
    // with an arbitrary source path, so a mismatch (or a source with no
    // directory component at all) must be a plain mount error, not an assert
    // that aborts the whole host process (found via a guest-side
    // `mount -t fake /some/other/name /AOK/roots/foo`, which used to crash
    // the entire app instead of just failing the mount).
    if (slash == NULL || strcmp(slash + 1, "data") != 0)
        return _EINVAL;
    // "meta.db" is three bytes longer than the "data" it replaces, so a source
    // that fits PATH_MAX can still make a db path that does not -- and the
    // guest chooses the source. This used to strncpy the name in unchecked: a
    // guest `mount -t fake` of a 1023-byte ".../data" wrote past db_path and
    // aborted the host process. Refuse rather than truncate, because a
    // truncated path names a different database.
    char db_path[PATH_MAX];
    size_t dir_len = (size_t) (slash + 1 - mount->source);
    if (dir_len + sizeof("meta.db") > sizeof(db_path))
        return _ENAMETOOLONG;
    memcpy(db_path, mount->source, dir_len);
    memcpy(db_path + dir_len, "meta.db", sizeof("meta.db"));

    // do this now so rebuilding can use root_fd
    int err = realfs.mount(mount);
    if (err < 0)
        return err;

    if (fake_db_forget_orphans(db_path))
        unnamed_sweep(mount);
    err = fake_db_init(&mount->fakefs, db_path, mount->root_fd);
    if (err < 0)
        return err;
    if (atomic_load(&mount->fakefs.xattr_flags_seen))
        file_flags_note();

    return 0;
}

static int fakefs_umount(struct mount *mount) {
    int err = fake_db_deinit(&mount->fakefs);
    if (err != SQLITE_OK) {
        printk("ERROR: sqlite failed to close: %d\n", err);
    }
    /* return realfs.umount(mount); */
    return 0;
}

static void fakefs_inode_orphaned(struct mount *mount, ino_t inode) {
    struct unnamed_file file;
    if (unnamed_find(mount, inode, &file, true))
        unnamed_remove(mount, file.name);
    struct fakefs_db *fs = fakefs_db_thread(&mount->fakefs);
    db_begin_write(fs);
    inode_cleanup(fs, inode);
    db_commit(fs);
}

// ---------------------------------------------------- extended attributes
//
// Kept in the metadata database beside the stat, keyed by inode
// (fs/fake-db.h's xattrs table): hard links share them, a rename keeps them,
// and an unlinked file keeps them until its last descriptor goes and
// fakefs_inode_orphaned sweeps both. kernel/xattr.c has made every permission
// and name check before any of these runs.

// The inode an xattr call is about. A descriptor carries its own -- which is
// what makes the f* calls work on an unlinked file -- and a path is looked up
// inside the caller's transaction.
static inode_t fakefs_xattr_inode(struct fakefs_db *fs, const char *path, struct fd *fd) {
    if (fd != NULL)
        return fd->fake_inode;
    return path_get_inode(fs, path);
}

// Setting or removing an attribute is a change to the inode, and moves its
// ctime as on Linux (measured on 6.12, ext4 and tmpfs alike). The attributes
// live in the database, so the host file is told the way a chmod tells it.
static void fakefs_xattr_touch_ctime(struct mount *mount, const char *path, struct fd *fd) {
    if (fd != NULL) {
        fakefs_touch_ctime_fd(fd);
        return;
    }
    host_path_t host_path;
    if (fakefs_host_path(path, host_path) == 0)
        fakefs_touch_ctime(mount, host_path);
}

static ssize_t fakefs_getxattr(struct mount *mount, const char *path, struct fd *fd,
        const char *name, void *value, size_t size) {
    struct fakefs_db *fs = fakefs_db_thread(&mount->fakefs);
    // Asked of every file's first write (the capability kill), so the answer
    // for a mount that has never held one is given without a lookup.
    if (strcmp(name, "security.capability") == 0 &&
            !atomic_load(&fakefs_db_shared(fs)->xattr_caps_seen))
        return _ENODATA;
    if (posix_acl_name(name) && !atomic_load(&fakefs_db_shared(fs)->xattr_acls_seen))
        return _ENODATA;
    if (strcmp(name, XATTR_NAME_FILE_FLAGS_) == 0 && !atomic_load(&fakefs_db_shared(fs)->xattr_flags_seen))
        return _ENODATA;
    db_begin_read(fs);
    inode_t inode = fakefs_xattr_inode(fs, path, fd);
    ssize_t res = inode == 0 ? _ENOENT : inode_xattr_get(fs, inode, name, value, size);
    db_commit(fs);
    return res;
}

static int fakefs_setxattr(struct mount *mount, const char *path, struct fd *fd,
        const char *name, const void *value, size_t size, int flags) {
    struct fakefs_db *fs = fakefs_db_thread(&mount->fakefs);
    db_begin_write(fs);
    inode_t inode = fakefs_xattr_inode(fs, path, fd);
    int err = 0;
    if (inode == 0)
        err = _ENOENT;
    if (err == 0 && (flags & (XATTR_CREATE_ | XATTR_REPLACE_))) {
        // In the same transaction as the write, so CREATE really is
        // exclusive and REPLACE really replaces.
        bool exists = inode_xattr_get(fs, inode, name, NULL, 0) >= 0;
        if ((flags & XATTR_CREATE_) && exists)
            err = _EEXIST;
        else if ((flags & XATTR_REPLACE_) && !exists)
            err = _ENODATA;
    }
    if (err == 0)
        err = inode_xattr_put(fs, inode, name, value, size);
    if (err < 0)
        db_rollback(fs);
    else
        db_commit(fs);
    if (err == 0)
        fakefs_xattr_touch_ctime(mount, path, fd);
    return err;
}

static ssize_t fakefs_listxattr(struct mount *mount, const char *path, struct fd *fd,
        char *list, size_t size) {
    struct fakefs_db *fs = fakefs_db_thread(&mount->fakefs);
    db_begin_read(fs);
    inode_t inode = fakefs_xattr_inode(fs, path, fd);
    ssize_t res = inode == 0 ? _ENOENT : inode_xattr_list(fs, inode, list, size);
    db_commit(fs);
    return res;
}

static int fakefs_removexattr(struct mount *mount, const char *path, struct fd *fd,
        const char *name) {
    struct fakefs_db *fs = fakefs_db_thread(&mount->fakefs);
    db_begin_write(fs);
    inode_t inode = fakefs_xattr_inode(fs, path, fd);
    int err = inode == 0 ? _ENOENT : inode_xattr_remove(fs, inode, name);
    if (err < 0)
        db_rollback(fs);
    else
        db_commit(fs);
    if (err == 0)
        fakefs_xattr_touch_ctime(mount, path, fd);
    return err;
}

static int fakefs_set_acl(struct mount *mount, const char *path, struct fd *fd,
        const char *name, const void *value, size_t size, int perm, bool drop_setgid) {
    struct fakefs_db *fs = fakefs_db_thread(&mount->fakefs);
    db_begin_write(fs);
    inode_t inode = fakefs_xattr_inode(fs, path, fd);
    int err = inode == 0 ? _ENOENT : 0;
    if (err == 0 && value != NULL)
        err = inode_xattr_put(fs, inode, name, value, size);
    else if (err == 0)
        inode_xattr_remove(fs, inode, name);
    struct ish_stat ishstat;
    if (err == 0 && perm >= 0 && inode_read_stat(fs, inode, &ishstat)) {
        ishstat.mode = (ishstat.mode & ~0777u) | (uint32_t) perm;
        if (drop_setgid)
            ishstat.mode &= ~(uint32_t) S_ISGID;
        inode_write_stat(fs, inode, &ishstat);
    }
    if (err < 0)
        db_rollback(fs);
    else
        db_commit(fs);
    if (err == 0)
        fakefs_xattr_touch_ctime(mount, path, fd);
    return err;
}

const struct xattr_ops fakefs_xattr_ops = {
    .set_acl = fakefs_set_acl,
    .get = fakefs_getxattr,
    .set = fakefs_setxattr,
    .list = fakefs_listxattr,
    .remove = fakefs_removexattr,
};

// statfs reports ext4's magic (EXT4_SUPER_MAGIC): fakefs is a persistent local
// disk filesystem, and a type no Linux reports is one nothing has been tested
// against. The old 'fake' (0x66616b65) was unknown to every table of local
// filesystem types, so GNU tail treated each root as remote and polled once a
// second instead of using inotify, and any program that special-cases unknown
// types took its least-tested path. The name in /proc/mounts stays "fake".
// realfs keeps its own type on purpose: a host directory changes underneath
// the guest without inotify events, so polling is right there.
const struct fs_ops fakefs = {
    .name = "fake", .magic = 0xEF53,
    .mount = fakefs_mount,
    .umount = fakefs_umount,
    .statfs = realfs_statfs,
    .open = fakefs_open,
    .readlink = fakefs_readlink,
    .link = fakefs_link,
    .unlink = fakefs_unlink,
    .rename = fakefs_rename,
    .exchange = fakefs_exchange,
    .leaves_whiteouts = true,
    .symlink = fakefs_symlink,
    .mknod = fakefs_mknod,

    .close = fakefs_close,
    .stat = fakefs_stat,
    .stat_owner = fakefs_stat_owner,
    .fstat = fakefs_fstat,
    .flock = realfs_flock,
    .setattr = fakefs_setattr,
    .fsetattr = fakefs_fsetattr,
    .getpath = fakefs_getpath,
    .utime = fakefs_utime,
    .futime = fakefs_futime,

    .mkdir = fakefs_mkdir,
    .rmdir = fakefs_rmdir,

    .inode_orphaned = fakefs_inode_orphaned,
};
