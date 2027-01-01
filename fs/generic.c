#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#include "kernel/landlock.h"
#include "kernel/fs.h"
#include "kernel/pid_ns.h"
#include "kernel/calls.h"   // MS_READONLY_ and the other mount flags
#include "fs/fuse.h"
#include "fs/fd.h"
#include "fs/inode.h"
#include "fs/lease.h"
#include "fs/path.h"
#include "fs/proc.h"
#include "fs/dev.h"
#include "fs/devices.h"
#include "kernel/notify.h"
#include "kernel/posix_acl.h"
#include "kernel/task.h"
#include "kernel/sysctl.h"
#include "kernel/user_ns.h"
#include "kernel/bpf.h"
#include "kernel/errno.h"

// The caller holds a reference on the task, so never a plain lock: see
// task_lock_unless_exiting in kernel/task.c.
static struct fdtable *procfd_task_files_retain(struct task *task) {
    struct fdtable *files = NULL;
    if (!task_lock_unless_exiting(task))
        return NULL;
    if (!task->exiting && task->files != NULL)
        files = fdtable_retain(task->files);
    unlock(&task->general_lock);
    return files;
}

static struct fd *procfd_reopen_regular(struct fd *fd, int flags) {
    if (fd->mount == NULL || fd->mount->fs == &procfs || !S_ISREG(fd->type))
        return NULL;

    // Linux reopens a /proc/<pid>/fd/N magic link's target with the CALLER's
    // flags -- that is exactly how systemd's fd_reopen() upgrades an O_PATH
    // fd to O_RDWR (xopenat_full with path=NULL). This used to reopen with
    // the ORIGINAL descriptor's flags instead, so an O_RDWR request against
    // an O_PATH fd silently produced a read-only description: ftruncate then
    // failed EINVAL, which killed systemd-machine-id-setup on a fresh Arch
    // rootfs and cascaded into the dbus-broker 90s death loop that froze the
    // whole boot. O_CREAT/O_EXCL are dropped: the target exists (we hold an
    // fd to it), and if its path was meanwhile unlinked, creating a NEW file
    // at the stale path would be wrong.
    return generic_reopen_by_path(fd, flags & ~(O_CLOEXEC_ | O_NOFOLLOW_ | O_CREAT_ | O_EXCL_));
}

// True when an fd opened with `have` flags can stand in for a description
// requested with `want` flags, access-mode-wise.
static bool procfd_accmode_ok(int have, int want) {
    have &= O_ACCMODE_;
    want &= O_ACCMODE_;
    return have == want || have == O_RDWR_;
}

// A procfs-relative path naming a magic link that holds a file: "/PID/fd/N"
// or "/PID/exe", each also under "/PID/task/TID" (where /proc/thread-self
// leads), which is the thread's own, or "/PID/map_files/START-END". `pid` is
// the task to ask: TID when there is one.
struct procfd_name {
    int pid;
    enum { PROCFD_FD, PROCFD_EXE, PROCFD_MAP } kind;
    int fd_no;
    uint64_t start, end; // pages
};
static bool procfd_parse(const char *path, struct procfd_name *name) {
    int n = 0, tid = 0;
    if (sscanf(path, "/%d%n", &name->pid, &n) != 1 || n == 0)
        return false;
    path += n;
    n = 0;
    if (sscanf(path, "/task/%d%n", &tid, &n) == 1 && n > 0) {
        name->pid = tid;
        path += n;
    }
    n = 0;
    if (sscanf(path, "/fd/%d%n", &name->fd_no, &n) == 1 && n > 0 && path[n] == '\0') {
        name->kind = PROCFD_FD;
        return true;
    }
    if (strcmp(path, "/exe") == 0) {
        name->kind = PROCFD_EXE;
        return true;
    }
    unsigned long long start, end;
    if (tid == 0 && sscanf(path, "/map_files/%llx-%llx", &start, &end) == 2) {
        // The name it is listed by, and no other spelling of it.
        char listed[64];
        snprintf(listed, sizeof(listed), "/map_files/%llx-%llx", start, end);
        if (strcmp(path, listed) != 0 || PGOFFSET(start) != 0 || PGOFFSET(end) != 0)
            return false;
        name->kind = PROCFD_MAP;
        name->start = start >> PAGE_BITS;
        name->end = end >> PAGE_BITS;
        return true;
    }
    return false;
}

// Linux's checkpoint_restore_ns_capable, for the machine: what following a
// link in map_files takes, whoever's it is.
bool current_may_follow_map_files(void) {
    return current_capable(CAP_CHECKPOINT_RESTORE_) || current_capable(CAP_SYS_ADMIN_);
}

// The executable a process is running (mm->exefile), retained; NULL if none.
static struct fd *procfd_task_exe_retain(struct task *task) {
    struct fd *exe = NULL;
    if (!task_lock_unless_exiting(task))
        return NULL;
    if (!task->exiting && task->mm != NULL && task->mm->exefile != NULL)
        exe = fd_retain(task->mm->exefile);
    unlock(&task->general_lock);
    return exe;
}

// `path`, in the /proc that `mount` is, with the machine's numbers of its processes for
// that /proc's (path_normalize_proc_link). As it was if it names nobody there, by a number
// nobody has.
void proc_link_machine_numbers(struct mount *mount, char *path) {
    struct pid_namespace *ns = proc_mount_pid_ns(mount);
    int pid, tid, n = 0, m = 0;
    if (ns == NULL || sscanf(path, "/%d%n", &pid, &n) != 1 || n == 0)
        return;
    char rest[MAX_PATH], numbers[64];
    if (sscanf(path + n, "/task/%d%n", &tid, &m) == 1 && m > 0)
        snprintf(numbers, sizeof(numbers), "/%d/task/%d", pid_ns_global(ns, pid), pid_ns_global(ns, tid));
    else
        snprintf(numbers, sizeof(numbers), "/%d", pid_ns_global(ns, pid));
    strcpy(rest, path + n + m);
    snprintf(path, MAX_PATH, "%s%s", numbers, rest);
}

// The file that `link`, a path in procfs as path_normalize_proc_link gives it,
// is the link to: /proc/PID/fd/N, /proc/PID/exe or a file mapped by the process
// (/proc/PID/map_files). A retained reference to the underlying struct fd -- for
// exe, the process's mm->exefile. False (nothing retained) for any other link,
// one to a namespace included, or when there is no such process or descriptor.
// True with *err_out set (and nothing retained) when the caller may not look at
// that process's files. *is_exe, when non-NULL, says that it was not a descriptor
// (map_files too), and the file is not to be handed out as it is.
//
// The link's text is only a description of what it holds: "pipe:[12345]" is no
// path, and a file's name may be gone, or another file's by now. So the walk
// says where it met the link and this looks behind it. (It used to be found by
// walks of its own, which took a relative link on the way to be relative to the
// working directory: chmod through one changed the file of that name.)
//
// exe is here for the same reason fd/N is: walking its text reaches the file
// only while that text still names it. It does not for
// an image started from a memfd ("/memfd:name (deleted)" names nothing) or an
// unlinked file (whose name another file may have taken since), and runc
// opens /proc/self/exe of exactly such an image to ask F_GET_SEALS
// (is_self_cloned). Linux's proc_exe_link is gated like fd/N:
// ptrace_may_access(PTRACE_MODE_READ_FSCREDS).
static bool procfd_resolve(const char *link, struct fd **fd_out, int *err_out, bool *is_exe) {
    *fd_out = NULL;
    *err_out = 0;
    if (is_exe != NULL)
        *is_exe = false;
    struct procfd_name name = {0};
    if (!procfd_parse(link, &name))
        return false;
    struct task *task = pid_get_task_global_ref(name.pid);
    if (task == NULL)
        return false;
    // Another process's descriptors are not the caller's to open. A
    // reopen by path would at least face the file's own permissions,
    // but a pipe, a socket, an unlinked or anonymous file has no path
    // and was handed back as the very description its owner holds --
    // a root daemon's pipe, or the deleted temp file it keeps its
    // secrets in, to any user. Linux's proc_fd_access_allowed:
    // ptrace_may_access(PTRACE_MODE_READ_FSCREDS), EACCES otherwise.
    if (!task_ptrace_may_access(task, PTRACE_MODE_READ_ | PTRACE_MODE_FSCREDS_)) {
        task_ref_cnt_mod(task, -1);
        *err_out = _EACCES;
        return true;
    }
    if (name.kind == PROCFD_MAP && !current_may_follow_map_files()) {
        task_ref_cnt_mod(task, -1);
        *err_out = _EPERM;
        return true;
    }
    if (name.kind != PROCFD_FD) {
        struct fd *exefile = name.kind == PROCFD_EXE ? procfd_task_exe_retain(task) :
            proc_map_file_retain(task, name.start, name.end);
        task_ref_cnt_mod(task, -1);
        if (exefile == NULL)
            return false;
        // A device that is mapped is opened by its name, by the walk.
        if (name.kind == PROCFD_MAP && !S_ISREG(exefile->type)) {
            fd_close(exefile);
            return false;
        }
        if (is_exe != NULL)
            *is_exe = true;
        *fd_out = exefile;
        return true;
    }
    struct fdtable *files = procfd_task_files_retain(task);
    if (files == NULL) {
        task_ref_cnt_mod(task, -1);
        return false;
    }
    lock(&files->lock, 0);
    struct fd *fd = fdtable_get(files, name.fd_no);
    if (fd != NULL)
        fd = fd_retain(fd);
    unlock(&files->lock);
    fdtable_release(files);
    task_ref_cnt_mod(task, -1);
    if (fd == NULL)
        return false;
    *fd_out = fd;
    return true;
}

static bool procns_parse(const char *path, int *pid, char name[32]) {
    int n = 0;
    // A thread's too, as in procfd_parse.
    if (sscanf(path, "/%*d/task/%d/ns/%31[a-z_]%n", pid, name, &n) == 2 && path[n] == '\0')
        return true;
    return sscanf(path, "/%d/ns/%31[a-z_]%n", pid, name, &n) == 2 && path[n] == '\0';
}

bool proc_link_names_file(const char *path) {
    struct procfd_name name = {0};
    int pid;
    char ns[32];
    return procfd_parse(path, &name) || procns_parse(path, &pid, ns);
}

// Is `path`, a /proc/<pid>/fd/N in procfs, the link to a descriptor that holds
// a symlink (O_PATH | O_NOFOLLOW)? The walk that follows it is then at its end:
// it jumps to that symlink and does not follow it in turn. (Reading the link's
// text has already asked whether the caller may look at the process.)
bool procfd_holds_symlink(struct mount *mount, const char *path) {
    struct procfd_name name = {0};
    if (!procfd_parse(path, &name) || name.kind != PROCFD_FD)
        return false;
    struct task *task = pid_get_task_global_ref(pid_ns_global(proc_mount_pid_ns(mount), name.pid));
    if (task == NULL)
        return false;
    struct fdtable *files = procfd_task_files_retain(task);
    bool holds = false;
    if (files != NULL) {
        lock(&files->lock, 0);
        struct fd *fd = fdtable_get(files, name.fd_no);
        holds = fd_is_opath_link(fd) && S_ISLNK(fd->type);
        unlock(&files->lock);
        fdtable_release(files);
    }
    task_ref_cnt_mod(task, -1);
    return holds;
}

// O_PATH through a magic link: a handle on the file the link holds. Linux's
// walk jumps to that file (nd_jump_link); walking the link's text instead
// reached nothing for a memfd, and for an unlinked file whatever had taken its
// name since. By path while the path still names the file, otherwise through
// the filesystem, as for any other open of it -- but with no permission check,
// as for any O_PATH open (procfd_resolve's ptrace gate still stands).
//
// NULL leaves it to the walk: a file in procfs, whose name always names it.
// What has no name to reopen by -- a pipe, a socket, an anonymous inode, a
// directory removed while held -- Linux opens too: the handle holds the
// description (opath_held), as its walk lands on that very file. Measured on
// Linux 6.12: an S_IFIFO handle on the pipe's inode, S_IFSOCK on a socket's,
// an eventfd's anon inode, and the removed directory.
static struct fd *opath_held_fd_create(struct fd *target, int flags);
static struct fd *procfd_open_path(struct fd *fd, int flags) {
    if (fd_is_opath_link(fd) && S_ISLNK(fd->type)) {
        if (flags & O_DIRECTORY_)
            return ERR_PTR(_ENOTDIR);
        struct fd *link = opath_link_fd_create(fd->opath_link.mount, fd->opath_link.path);
        if (link == NULL)
            return ERR_PTR(_ENOMEM);
        mount_retain(link->opath_link.mount);
        link->flags = flags & O_PATH_FLAGS_ & ~O_CLOEXEC_;
        link->mnt_id = fd->mnt_id;
        link->mnt_root = fd->mnt_root;
        return link;
    }
    if (fd->mount == NULL || fd->mount->fs == &procfs)
        return NULL;
    if ((flags & O_DIRECTORY_) && !S_ISDIR(fd->type))
        return ERR_PTR(_ENOTDIR);
    flags &= O_PATH_FLAGS_ & ~O_CLOEXEC_;
    if (fd_is_opath_held(fd))
        return opath_held_fd_create(fd_retain(fd->opath_held.target), flags);
    if (!(S_ISREG(fd->type) || S_ISDIR(fd->type)))
        return opath_held_fd_create(fd_retain(fd), flags);
    struct fd *reopened = generic_reopen_by_path(fd, flags);
    if (reopened == NULL && S_ISREG(fd->type))
        reopened = generic_reopen_pathless(fd, flags, false);
    // Not by the walk: the name is not this file's any more, so the walk
    // would reach nothing, or somebody else's. A directory removed while held
    // is held, as Linux opens it.
    if (reopened == NULL && S_ISDIR(fd->type))
        return opath_held_fd_create(fd_retain(fd), flags);
    if (reopened == NULL)
        return ERR_PTR(_ENOENT);
    // What F_GETFL reports: not the O_NOFOLLOW the reopen by path adds.
    if (!IS_ERR(reopened))
        reopened->flags = flags;
    return reopened;
}

// See kernel/fs.h.
struct fd *generic_opath_of(struct fd *fd, int flags) {
    if (fd->mount == NULL && !fd_is_opath_link(fd))
        return opath_held_fd_create(fd_retain(fd_is_opath_held(fd) ? fd->opath_held.target : fd), flags);
    struct fd *handle = procfd_open_path(fd, flags);
    if (handle != NULL)
        return handle;
    char path[MAX_PATH];
    int err = generic_getpath(fd, path);
    return err < 0 ? ERR_PTR(err) : generic_open_realroot(path, flags, 0);
}

// Ask whoever is to be asked about a file that has just been opened. One that is
// refused never was open, to anyone who watches.
static int open_asked(struct fd *fd, int flags) {
    int err = 0;
    if (atomic_load_explicit(&fanotify_asking, memory_order_relaxed) != 0) {
        if (flags & O_FOR_EXEC_)
            err = fanotify_ask(fd, FAN_OPEN_EXEC_PERM_);
        if (err >= 0)
            err = fanotify_ask(fd, FAN_OPEN_PERM_);
    }
    if (err < 0)
        fd->internal = true;
    return err;
}

static bool same_file(const struct statbuf *a, const struct statbuf *b);
static bool path_names_file(const char *path, const struct statbuf *held);

// The device an O_PATH handle is on, when something has been mounted over its name.
static struct fd *covered_device_open(struct fd *handle, int flags) {
    struct statbuf stat;
    if (!fd_is_opath_link(handle) || !(S_ISCHR(handle->type) || S_ISBLK(handle->type)))
        return NULL;
    struct mount *mount = handle->opath_link.mount;
    const char *path = handle->opath_link.path;
    if (mount->fs->stat(mount, path, &stat) < 0 || (stat.mode & S_IFMT) != handle->type)
        return NULL;
    const int check = flags & O_RDWR_ ? AC_R | AC_W : flags & O_WRONLY_ ? AC_W : AC_R;
    int err = (mount->flags & MS_NODEV_) || mount_sb_nodev(mount) ? _EACCES : access_check_file(&stat, check, mount, path, NULL);
    if (err < 0)
        return ERR_PTR(err);
    struct fd *fd = mount->fs->open(mount, path, flags | (mount->fs == &fakefs ? O_DEV_NODE_ : 0), 0);
    if (IS_ERR(fd))
        return fd;
    mount_retain(mount);
    fd->mount = mount;
    fd->mount_flags = mount->flags;
    fd->mnt_id = handle->mnt_id;
    fd->mnt_root = handle->mnt_root;
    fd->inode = inode_get(mount, stat.inode);
    fd->type = handle->type;
    fd->flags = flags;
    err = dev_open(dev_major((dev_t_) stat.rdev), dev_minor((dev_t_) stat.rdev), S_ISBLK(fd->type) ? DEV_BLOCK : DEV_CHAR, fd);
    if (err < 0) {
        fd->internal = true;
        fd_close(fd);
        return ERR_PTR(err);
    }
    return fd;
}

// One of /proc's own files or directories, or a device or a FIFO that is held as a
// handle, or a device held for less than is asked now. The handle runc opens /proc/self/setgroups and the
// sysctls with is an O_PATH one, which it then opens through its link, as systemd
// does a terminal; handed back as it was, reading it was EBADF and writing it
// EACCES. An error is the answer, and no reason to try another way.
static struct fd *procfd_reopen_special(struct fd *fd, int flags) {
    char path[MAX_PATH];
    struct statbuf held, got;
    if (fd->mount == NULL)
        return NULL;
    bool ours = fd->mount->fs == &procfs && (S_ISREG(fd->type) || S_ISDIR(fd->type));
    bool device = S_ISFIFO(fd->type) ? (fd->flags & O_PATH_) != 0 : (S_ISCHR(fd->type) || S_ISBLK(fd->type)) &&
        ((fd->flags & O_PATH_) || !procfd_accmode_ok(fd_getflags(fd), flags));
    if (!ours && !device)
        return NULL;
    flags &= ~(O_CLOEXEC_ | O_NOFOLLOW_ | O_CREAT_ | O_EXCL_);
    if (generic_getpath(fd, path) < 0 || generic_fstat(fd, &held) < 0 || !path_names_file(path, &held))
        return covered_device_open(fd, flags);
    struct fd *reopened = generic_open_realroot(path, flags | O_NOFOLLOW_, 0);
    if (IS_ERR(reopened))
        return reopened;
    if (ours && (generic_fstat(reopened, &got) < 0 || !same_file(&got, &held))) {
        fd_close(reopened);
        return NULL;
    }
    reopened->flags = flags & ~(O_TRUNC_ | O_NOCTTY_);
    return reopened;
}

static struct fd *procfd_openat(const char *link, int flags) {
    // O_NOFOLLOW must fail the open with ELOOP and O_PATH|O_NOFOLLOW must
    // open the magic symlink itself; both operate on the link, not the
    // target, so leave them to normal path resolution.
    if (flags & O_NOFOLLOW_)
        return NULL;
    struct fd *fd;
    int err;
    bool exe;
    if (!procfd_resolve(link, &fd, &err, &exe))
        return NULL;
    if (err < 0)
        return ERR_PTR(err);
    // An O_PATH handle on a description, opened through its own link: what
    // it holds is what opens, as Linux's walk lands on that file.
    if (!(flags & O_PATH_) && fd_is_opath_held(fd)) {
        struct fd *target = fd_retain(fd_opath_held_target(fd));
        fd_close(fd);
        fd = target;
    }
    if ((flags & O_DIRECTORY_) && !S_ISDIR(fd->type)) {
        fd_close(fd);
        return ERR_PTR(_ENOTDIR);
    }
    // Nor does a symlink, which the walk lands on and does not follow.
    if (!(flags & O_PATH_) && fd_is_opath_link(fd) && S_ISLNK(fd->type)) {
        fd_close(fd);
        return ERR_PTR(_ELOOP);
    }
    // A socket does not open through /proc: sock_no_open, ENXIO (6.12). The
    // description itself was handed back.
    if (!(flags & O_PATH_) && S_ISSOCK(fd->type)) {
        fd_close(fd);
        return ERR_PTR(_ENXIO);
    }
    if (flags & O_PATH_) {
        struct fd *handle = procfd_open_path(fd, flags);
        fd_close(fd);
        return handle;
    }

    uint32_t rights;
    err = landlock_check_reopen(fd, flags, &rights);
    if (err < 0) {
        fd_close(fd);
        return ERR_PTR(err);
    }

    // Linux procfd opens give regular files a fresh file position and the
    // CALLER's flags, which shell script loaders rely on when they execute
    // /proc/self/fd/N after the parent has already inspected the script FD.
    // Prefer a reopen for normal file-backed descriptors: by path while the
    // path still names the file, and otherwise -- a memfd, an unlinked file --
    // through the filesystem, which makes a description of its own for it.
    struct fd *reopened = procfd_reopen_regular(fd, flags);
    if (reopened == NULL)
        reopened = procfd_reopen_special(fd, flags);
    if (reopened == NULL && fd->mount != NULL && fd->mount->fs != &procfs) {
        reopened = generic_reopen_pathless(fd, flags, true);
        if (reopened != NULL && !IS_ERR(reopened)) {
            if ((err = open_asked(reopened, flags)) < 0) {
                fd_close(reopened);
                reopened = ERR_PTR(err);
            } else {
                notify_fd(reopened, FAN_OPEN_);
            }
        }
    }
    if (reopened != NULL && !IS_ERR(reopened))
        landlock_opened(reopened, rights);
    // A directory, likewise a description of its own, by path. The one held
    // can be an O_PATH handle, and reopening one of those as a directory that
    // reads is what the open is for; handed back, getdents through it was
    // EBADF. Opened for writing it is EISDIR, as any directory is.
    if (reopened == NULL && S_ISDIR(fd->type) && fd->mount != NULL && fd->mount->fs != &procfs) {
        if (flags & (O_WRONLY_ | O_RDWR_))
            reopened = ERR_PTR(_EISDIR);
        else
            reopened = generic_reopen_by_path(fd, flags & ~(O_CLOEXEC_ | O_NOFOLLOW_ | O_CREAT_ | O_EXCL_));
    }
    if (reopened != NULL) {
        fd_close(fd);
        return reopened;
    }
    // A running image is never handed out: the description behind exe can be
    // the very one the process that exec'd it still holds (exec shares it
    // when nothing else can be had; kernel/exec.c open_exec_descriptor).
    if (exe) {
        fd_close(fd);
        return ERR_PTR(_ENOENT);
    }
    // What is left has no description of its own to give: not a regular file,
    // or one on a filesystem that cannot make one. Resetting the retained
    // descriptor keeps shell interpreters from starting mid-script after apk
    // has read the shebang. Never hand back a descriptor WEAKER than the
    // caller asked for, though -- a silently read-only "O_RDWR" fd fails much
    // later and much more confusingly than an up-front error (see
    // procfd_reopen_regular's machine-id war story).
    if (!procfd_accmode_ok(fd_getflags(fd), flags)) {
        fd_close(fd);
        return ERR_PTR(_EACCES);
    }
    if (S_ISREG(fd->type) && fd->ops != NULL && fd->ops->lseek != NULL)
        fd->ops->lseek(fd, 0, SEEK_SET);
    return fd;
}

// Like procfd_openat, but for stat(2)/lstat(2)-following-the-final-symlink
// on a /proc/PID/fd/N entry: Linux gives these their own getattr that
// reports the pointee's real attributes directly. The generic symlink-
// chasing path resolution instead takes the descriptive readlink target
// ("pipe:[12345]", "socket:[67890]", "anon_inode:[eventfd]") and tries to
// re-resolve THAT as a path -- which it isn't, so it always fails ENOENT.
// Real-world hit: /dev/stdin is a plain symlink to /proc/self/fd/0; any
// tool that stat()s its source before reading it (install(1) is one) fails
// statting a pipe/socket/anon-inode fd reached that way (GH #527).
// Returns false (result untouched) when path isn't a /proc/PID/fd/N entry,
// so the caller falls through to normal resolution.
bool procfd_statat(const char *link, struct statbuf *stat, int *err_out) {
    struct fd *fd;
    int err;
    if (!procfd_resolve(link, &fd, &err, NULL))
        return false;
    if (err < 0) {
        *err_out = err;
        return true;
    }
    *err_out = generic_fstat(fd, stat);
    fd_close(fd);
    return true;
}

// See kernel/fs.h. The same resolution generic_statat_full makes, including
// the /proc/PID/fd/N case: getxattr("/proc/self/fd/3", ...) reaches the file
// descriptor 3 has open -- unlinked or not -- rather than chasing the link's
// descriptive text as a path.
int generic_xattr_lookup(struct fd *at, const char *path_raw, bool follow,
        struct fd **fd_out, struct mount **mount_out, char *path_out,
        int *mount_flags_out, char *guest_path_out, struct statbuf *stat) {
    *fd_out = NULL;
    *mount_out = NULL;
    *mount_flags_out = 0;
    guest_path_out[0] = '\0';
    char path[MAX_PATH];
    char link[MAX_PATH];
    int walk_err = path_normalize_proc_link(at, path_raw, path, follow ? N_SYMLINK_FOLLOW : N_SYMLINK_NOFOLLOW,
            link);
    int err;
    if (link[0] != '\0') {
        struct fd *fd;
        if (procfd_resolve(link, &fd, &err, NULL)) {
            if (err < 0)
                return err;
            err = generic_fstat(fd, stat);
            if (err < 0) {
                fd_close(fd);
                return err;
            }
            *fd_out = fd;
            *mount_flags_out = fd->mount_flags;
            return 0;
        }
    }
    if (walk_err < 0)
        return walk_err;
    strcpy(guest_path_out, path);
    struct mount *mount = find_mount_and_trim_path_flags(path, mount_flags_out);
    if (mount == NULL)
        return _ENOENT;
    memset(stat, 0, sizeof(*stat));
    // Under names_lock, as generic_statat_full takes the stat.
    if (!mount->fs->may_block)
        read_lock(&names_lock);
    err = mount_stat_owner(mount, path, stat);
    if (!mount->fs->may_block)
        read_unlock(&names_lock);
    if (err < 0) {
        mount_release(mount);
        return err;
    }
    strcpy(path_out, path);
    *mount_out = mount;
    return 0;
}

// The mount flags in force for `path`, which are NOT always the returned
// mount's own: see find_mount_and_trim_path_flags.
struct mount *find_mount_and_trim_path(char *path) {
    return find_mount_and_trim_path_flags(path, NULL);
}

// `mount_flags`, when non-NULL, receives the flags governing this path.
//
// ro/nosuid/nodev/noexec are per-MOUNT in Linux, not per-superblock: two binds
// of the same directory can differ, which is the entire point of
// `mount -o remount,bind,ro`. A bind here resolves to its origin for storage,
// and the origin's flags are not the bind's -- reading them off the returned
// mount answered every permission question about the ORIGIN. A read-only bind
// was therefore writable, and a nosuid or nodev one was neither.
//
// The bind's restrictions are added to the origin's rather than replacing
// them: a bind can be more restrictive than what it aliases, never less. A
// bind of a read-only filesystem stays read-only.
struct mount *find_mount_and_trim_path_flags(char *path, int *mount_flags) {
    return find_mount_and_trim_path_seen(path, mount_flags, NULL, NULL, NULL);
}

// The bind's own identity has to be read here, before the redirect below
// replaces it with the origin's: the path is on the bind, so statx's
// STATX_MNT_ID and fdinfo's mnt_id name the bind, and the bind's point is a
// mount root however deep in the origin its source sits. Reporting the
// origin's made a bind point look like an ordinary directory of its parent's
// mount to systemd's path_is_mount_point() and to mountpoint(1), which compare
// a path's mount ID with its parent's and read STATX_ATTR_MOUNT_ROOT.
//
// `seen_bind` hands back the bind itself, still referenced, for a descriptor
// to hold: see fd->bind_mount.
struct mount *find_mount_and_trim_path_seen(char *path, int *mount_flags, int *seen_id,
                                            bool *seen_root, struct mount **seen_bind) {
    if (mount_flags != NULL)
        *mount_flags = 0;
    if (seen_bind != NULL)
        *seen_bind = NULL;
    struct mount *mount = mount_find(path);
    if (mount == NULL)
        return NULL;
    if (mount_flags != NULL)
        *mount_flags = mount->flags;
    char *dst = path;
    const char *src = path + mount->point_len;
    while (*src != '\0')
        *dst++ = *src++;
    *dst = '\0';
    if (seen_id != NULL)
        *seen_id = mount_id(mount);
    if (seen_root != NULL)
        *seen_root = path[0] == '\0';

    // Bind mount: it has no backing of its own, so redirect to the origin mount.
    // Rewrite the (now mount-relative) path to bind_prefix + path and return the
    // origin instead. bind_origin/bind_prefix are immutable for the mount's life,
    // and the reference taken by mount_find keeps the bind alive (and thus those
    // fields valid) while we read them. The caller's buffer is MAX_PATH (every
    // caller normalizes into one), so a redirect that fits is safe to copy back;
    // an over-long result resolves to "not found" rather than overflowing.
    if (mount->bind_origin != NULL) {
        struct mount *origin = mount->bind_origin;
        char redirected[MAX_PATH];
        int n = snprintf(redirected, sizeof(redirected), "%s%s", mount->bind_prefix, path);
        if (n < 0 || (size_t) n >= sizeof(redirected)) {
            mount_release(mount);
            return NULL;
        }
        strcpy(path, redirected);
        mount_retain(origin);
        if (seen_bind != NULL)
            *seen_bind = mount; // mount_find's reference goes with it
        else
            mount_release(mount);
        if (mount_flags != NULL)
            *mount_flags |= origin->flags;
        return origin;
    }
    return mount;
}

// Linux fails every modifying operation on a read-only mount with EROFS. The
// flag was recorded at mount time and never consulted anywhere, so read-only
// was purely cosmetic: only /proc/mounts said "ro" while creates, writes,
// unlinks and renames all went through.
//
// Takes the flags rather than the mount because for a bind they differ; see
// find_mount_and_trim_path_flags.
static bool mount_flags_readonly(int mount_flags) {
    return (mount_flags & MS_READONLY_) != 0;
}


bool contains_mount_point(const char *path) {
    struct mount *mount;
    // Optimization: hoist strlen(path) outside the loop to avoid redundant O(N) recalculations
    int n = strlen(path);
    // mounts_lock, like every other walk of this list: it is mutated under
    // that lock, and rmdir/rename ask this question about a path while another
    // thread may be mounting or unmounting.
    bool found = false;
    lock(&mounts_lock, 0);
    list_for_each_entry(&mounts, mount, mounts) {
        if (strncmp(path, mount->point, n) == 0 &&
                (mount->point[n] == '\0' || mount->point[n] == '/')) {
            found = true;
            break;
        }
    }
    unlock(&mounts_lock);
    return found;
}

// fd referring to a symlink itself, from openat(O_PATH|O_NOFOLLOW) on a
// final symlink component (the primitive systemd's chase() is built on).
// No read/write/... ops -> those fail with EBADF, matching Linux O_PATH.
// Owns one mount reference and a malloc'd copy of the mount-relative path;
// fd->mount is deliberately left NULL (fd_close must not run the backend's
// close on an fd the backend never opened).
static int opath_link_close(struct fd *fd) {
    mount_release(fd->opath_link.mount);
    free(fd->opath_link.path);
    return 0;
}

static const struct fd_ops opath_link_ops = {
    .name = "opath_link",
    .close = opath_link_close,
};

// The O_PATH handle on a description (fd.h opath_held): fstat and getpath go
// to the description it holds, read and write are EBADF (no ops), and an open
// through its own /proc link opens the description (procfd_resolve).
static int opath_held_close(struct fd *fd) {
    fd_close(fd->opath_held.target);
    return 0;
}

static const struct fd_ops opath_held_ops = {
    .name = "opath_held",
    .close = opath_held_close,
};

bool fd_is_opath_held(struct fd *fd) {
    return fd != NULL && fd != AT_PWD && fd->ops == &opath_held_ops;
}

struct fd *fd_opath_held_target(struct fd *fd) {
    return fd->opath_held.target;
}

// Takes over the caller's reference to `target`.
static struct fd *opath_held_fd_create(struct fd *target, int flags) {
    struct fd *fd = adhoc_fd_create(&opath_held_ops);
    if (fd == NULL) {
        fd_close(target);
        return ERR_PTR(_ENOMEM);
    }
    fd->opath_held.target = target;
    fd->type = target->type;
    fd->stat = target->stat;
    fd->flags = flags;
    return fd;
}

bool fd_is_opath_link(struct fd *fd) {
    // AT_PWD (fs/path.h) is a non-dereferenceable sentinel meaning "current
    // directory", not a real struct fd* -- generic_statat_full's
    // AT_EMPTY_PATH branch runs whenever a caller passes AT_FDCWD together
    // with AT_EMPTY_PATH and an empty path (e.g. systemd's chase() internals
    // do this), so `at` can legitimately be AT_PWD here. Without this check
    // fd->ops dereferenced (struct fd *)-2 + offsetof(ops), which wraps
    // (mod 2^64) to a low, easily-reached address and crashed with SIGSEGV
    // during Arch aarch64 boot.
    return fd != NULL && fd != AT_PWD && fd->ops == &opath_link_ops;
}

struct fd *opath_link_fd_create(struct mount *mount, const char *path) {
    struct fd *fd = adhoc_fd_create(&opath_link_ops);
    if (fd == NULL)
        return NULL;
    fd->opath_link.path = strdup(path);
    if (fd->opath_link.path == NULL) {
        fd->ops = NULL; // nothing to clean up; don't run opath_link_close
        fd_close(fd);
        return NULL;
    }
    fd->opath_link.mount = mount; // takes over the caller's reference
    fd->type = S_IFLNK;
    return fd;
}

// Live stat of the symlink an O_PATH-link fd refers to (fstat/AT_EMPTY_PATH).
int opath_link_fstat(struct fd *fd, struct statbuf *stat) {
    memset(stat, 0, sizeof(*stat));
    struct mount *mount = fd->opath_link.mount;
    int err = mount->fs->stat(mount, fd->opath_link.path, stat);
    if (err >= 0 && stat->dev == 0)
        stat->dev = mount->fake_dev;
    return err;
}

struct mount *opath_link_get_mount(struct fd *fd) {
    return fd->opath_link.mount;
}

// readlinkat(fd, "", ...) on an O_PATH symlink fd (Linux allows exactly this).
// That is readlink(2), so a /proc/<pid> link answers as it does to a reader;
// see generic_readlinkat_shown.
ssize_t opath_link_readlink(struct fd *fd, char *buf, size_t bufsize) {
    struct mount *mount = fd->opath_link.mount;
    if (mount->fs == &procfs)
        return proc_readlink_shown(mount, fd->opath_link.path, buf, bufsize);
    return mount->fs->readlink(mount, fd->opath_link.path, buf, bufsize);
}

// /proc/pid/ns/* entries are nsfs magic links (readlink text "mnt:[inode]"
// is an identity token, not a path). Linux opens them into a namespace fd;
// letting normal resolution follow the link text as a path yields ENOENT,
// which nix >= 2.30 treats as fatal ("saving parent mount namespace").
static struct fd *procns_open_path(const char *link) {
    int pid;
    char name[32];
    if (!procns_parse(link, &pid, name))
        return NULL;
    return proc_ns_open(pid, name);
}

static struct fd *procns_openat(const char *link, int flags) {
    // O_NOFOLLOW must fail the open with ELOOP and O_PATH|O_NOFOLLOW must
    // open the magic symlink itself; both are the link's own semantics, so
    // leave them to normal path resolution (same rule as procfd_openat).
    if (flags & O_NOFOLLOW_)
        return NULL;
    struct fd *fd = procns_open_path(link);
    if (fd == NULL || IS_ERR(fd))
        return fd;
    if (flags & O_DIRECTORY_) {
        fd_close(fd);
        return ERR_PTR(_ENOTDIR);
    }
    if (!(flags & O_PATH_)) {
        // (nsfs marks its files immutable, and that refuses a writer first.)
        if (flags & (O_WRONLY_ | O_RDWR_ | O_TRUNC_)) {
            fd_close(fd);
            return ERR_PTR(_EPERM);
        }
        return fd;
    }
    // O_PATH alone follows the link, to a handle on the namespace.
    return opath_held_fd_create(fd, flags);
}

// stat(2)/access(2) following the final component of a /proc/PID/ns/* magic
// link, for the same reason procfd_statat exists: the readlink text is an
// identity token, not a path, so the generic symlink chase re-resolves
// "uts:[4026531838]" as a path and always fails ENOENT. Linux answers from
// the nsfs inode instead, which is what the matching open() already returns
// here -- so borrow it.
//
// systemd probes support for a namespace type with exactly
// access("/proc/self/ns/<type>", F_OK) (namespace_type_supported()). Failing
// it made systemd skip unshare(CLONE_NEWUTS) altogether and log that the
// kernel has no UTS namespaces, which kept our UTS support invisible to the
// one consumer that motivated it (GH #527).
bool procns_statat(const char *link, struct statbuf *stat, int *err_out) {
    struct fd *fd = procns_open_path(link);
    if (fd == NULL)
        return false; // not a /proc/PID/ns/* path -- fall through to normal resolution
    if (IS_ERR(fd)) {
        *err_out = (int) PTR_ERR(fd);
        return true;
    }
    *err_out = generic_fstat(fd, stat);
    fd_close(fd);
    return true;
}

// A filesystem's part in O_TMPFILE: a new file on `mount` that no directory
// lists, as it would be made in `dir` (fs/fd.h's fd, with everything but what
// the open below adds), and later a name for the file a descriptor holds --
// ENOENT when it may have none, because it was opened O_EXCL or had one and
// lost it. Both under names_lock, for writing. Kept out of struct fs_ops for
// the reason struct xattr_ops is (kernel/fs.h).
struct unnamed_ops {
    struct fd *(*open)(struct mount *mount, const char *dir, int flags, int mode);
    int (*link)(struct fd *fd, const char *dst);
    bool (*linkable)(struct fd *fd);
};

static const struct unnamed_ops *unnamed_ops_of(struct mount *mount) {
    static const struct unnamed_ops of_fakefs = {fakefs_open_unnamed, fakefs_link_unnamed, fakefs_unnamed_linkable};
    static const struct unnamed_ops of_tmpfs = {tmpfs_open_unnamed, tmpfs_link_unnamed, tmpfs_unnamed_linkable};
    if (mount->fs == &fakefs)
        return &of_fakefs;
    if (mount->fs == &tmpfs || mount->fs == &devtmpfs)
        return &of_tmpfs;
    return NULL;
}

// O_TMPFILE: an unnamed file on the filesystem holding the named directory. A
// filesystem that cannot make one says EOPNOTSUPP, as Linux does for one with
// no ->tmpfile, and its callers make a named file instead: here a bound host
// folder, an overlay, FUSE, procfs and its like. `*bind` is as in
// generic_openat_path.
static struct fd *generic_open_tmpfile(struct fd *at, const char *path_raw, int flags, int mode,
                                       int extra_norm, struct mount **bind) {
    // Decided from the flags before any filesystem is consulted (Linux's
    // build_open_flags): an unnamed file you cannot write is of no use to
    // anyone. O_CREAT is a file with a name.
    if (!(flags & (O_WRONLY_ | O_RDWR_)) || (flags & (O_DIRECTORY_ | O_CREAT_)) != O_DIRECTORY_)
        return ERR_PTR(_EINVAL);
    char path[MAX_PATH];
    int err = path_normalize(at, path_raw, path,
            (flags & O_NOFOLLOW_ ? N_SYMLINK_NOFOLLOW : N_SYMLINK_FOLLOW) | extra_norm);
    if (err < 0)
        return ERR_PTR(err);
    uint32_t rights = landlock_rights_at(path);
    int mflags, seen_id;
    bool seen_root;
    struct mount *mount = find_mount_and_trim_path_seen(path, &mflags, &seen_id, &seen_root, bind);
    if (mount == NULL)
        return ERR_PTR(_ENOENT);
    enum names_hold names; // see generic_openat_path
    names_take(&names, mount->fs->may_block ? NAMES_NOT_HELD : NAMES_WRITE);
    struct statbuf stat;
    const struct unnamed_ops *ops = unnamed_ops_of(mount);
    err = mount->fs->stat(mount, path, &stat);
    if (err >= 0 && !S_ISDIR(stat.mode))
        err = _ENOTDIR;
    if (err >= 0 && mount_flags_readonly(mflags))
        err = _EROFS;
    if (err >= 0)
        err = access_check_file(&stat, AC_W | AC_X, mount, path, NULL);
    if (err >= 0 && ops == NULL)
        err = _EOPNOTSUPP;
    if (err >= 0)
        err = mount_create_refused(mount);
    if (err >= 0)
        err = landlock_check_open(rights, S_IFREG, flags & ~O_TRUNC_);
    struct fd *fd = err < 0 ? ERR_PTR(err) : ops->open(mount, path, flags, mode);
    if (IS_ERR(fd)) {
        names_drop(&names);
        mount_release(mount);
        return fd;
    }
    fd->mount = mount;
    fd->mount_flags = mflags;
    fd->mnt_id = seen_id;
    fd->mnt_root = seen_root;
    fd->bind_mount = *bind;
    *bind = NULL;
    fd->flags = flags & ~(O_EXCL_ | O_TRUNC_ | O_NOCTTY_ | O_NONOTIFY_);
    fd->type = S_IFREG;
    // Its number always answers: the filesystem has just given it out.
    err = mount->fs->fstat(fd, &stat);
    if (err >= 0)
        fd->inode = inode_get_nameless(mount, stat.inode);
    names_drop(&names);
    if (err < 0) {
        fd_close(fd);
        return ERR_PTR(err);
    }
    fd->internal = (flags & O_NONOTIFY_) != 0;
    landlock_opened(fd, rights);
    return fd;
}

// may_open's for O_NOATIME: the owner may ask, and who may act as the owner.
static int open_noatime(const struct statbuf *stat, int flags) {
    return (flags & O_NOATIME_) && current->fsuid != stat->uid && !capable_wrt_inode(stat, CAP_FOWNER_) ?
        _EPERM : 0;
}

// may_open's rule for an append-only file: opened to write, it is opened to append.
static int open_append_only(struct mount *mount, const char *path, struct fd *fd, int flags) {
    if (!(flags & (O_WRONLY_ | O_RDWR_ | O_TRUNC_)) || !(file_flags(mount, path, fd) & FILE_APPEND_))
        return 0;
    return (flags & O_TRUNC_) || !(flags & O_APPEND_) ? _EPERM : 0;
}

int mount_parent_stat(struct mount *mount, const char *path, struct statbuf *stat) {
    char parent[MAX_PATH];
    strcpy(parent, path);
    // (The mount's root is "", whether or not the path keeps its first slash.)
    char *slash = strrchr(parent, '/');
    *(slash != NULL ? slash : parent) = '\0';
    return mount_stat_owner(mount, parent, stat);
}

// Linux's may_create_in_sticky, with fs.protected_fifos and protected_regular
// set: an O_CREAT that finds somebody else's file in a sticky directory others
// may write to found one put there for it.
static bool create_refused(struct mount *mount, const char *path, const struct statbuf *stat) {
    long level = S_ISREG(stat->mode) ? sysctl_get(&sysctl_protected_regular) :
        S_ISFIFO(stat->mode) ? sysctl_get(&sysctl_protected_fifos) : 0;
    struct statbuf dir;
    if (level == 0 || current->fsuid == stat->uid || mount_parent_stat(mount, path, &dir) < 0)
        return false;
    return (dir.mode & S_ISVTX_) && dir.uid != stat->uid &&
        ((dir.mode & 0002) || (level >= 2 && (dir.mode & 0020)));
}

// The open by path, from generic_openat_norm below. `*bind` receives the bind
// mount the path is on, referenced, or NULL, unless a descriptor made here has
// been given it already; generic_openat_norm gives it to the descriptor, or
// drops it if the open failed. `path` is what path_normalize made of the
// caller's, in a buffer of MAX_PATH that this writes in.
static struct fd *generic_openat_path(char *path, int flags, int mode, struct mount **bind) {
    int err = 0;
    // /AOK/roots itself, while the app is still filling it: to list it.
    if (mounts_expected != 0)
        err = mount_wait_expected(path, strlen(path), strlen(path));
    if (err < 0)
        return ERR_PTR(err);
    // find_mount_and_trim_path rewrites `path` in place to be MOUNT-RELATIVE
    // (and bind-redirected), but inotify watches are registered by full
    // normalized guest path (sys_inotify_add_watch) -- so notifications must
    // use the untrimmed path. On the root mount the two are identical, which
    // hid this: on any other mount (/run, /tmp, ...) trimmed notifications
    // matched nothing, and e.g. sd-bus clients parked in WATCH_BIND watching
    // /run/dbus never saw the bus socket appear. Same pattern in every
    // generic_* below that notifies.
    char guest_path[MAX_PATH];
    strcpy(guest_path, path);
    // What Landlock leaves the caller of it, asked before the lock below.
    uint32_t rights = flags & O_PATH_ ? LANDLOCK_FS_ALL_ : landlock_rights_at(guest_path);
    int mflags;
    int seen_id;
    bool seen_root;
    struct mount *mount = find_mount_and_trim_path_seen(path, &mflags, &seen_id, &seen_root, bind);
    if (mount == NULL)
        return ERR_PTR(_ENOENT);
    // A read-only mount refuses the write-mode open, and that is sufficient: an
    // fd that cannot be opened for writing cannot be written through. But it
    // is asked once the file is known, below, because what it refuses is
    // changing the FILESYSTEM. This used to be decided here from the flags
    // alone, and with / read-only `echo x > /dev/null` was EROFS (Devuan's halt
    // script, after it remounts /), and so were an O_CREAT that finds its file
    // there (EEXIST with O_EXCL, or simply opened) and a missing file opened
    // for writing (ENOENT).
    bool readonly = mount_flags_readonly(mflags);

    bool created = false;

    // A may_block filesystem (fusefs) waits on a userspace daemon inside its
    // ops, so names_lock is not taken for it: the lock guards fakefs's
    // real-op/metadata pairing, which such a filesystem doesn't have, and
    // holding it across a daemon wait deadlocks (see kernel/fs.h).
    //
    // Every other open takes it for reading until it is known to make a name,
    // which most opens with O_CREAT do not either: the file is there.
    bool fs_blocks = mount->fs->may_block;
    enum names_hold names;
    names_take(&names, fs_blocks ? NAMES_NOT_HELD : NAMES_READ);
    bool pass_creat = fs_blocks;

    struct statbuf stat;
again:
    // Stat before open so permission checks happen before backends can truncate
    // or otherwise mutate an existing file as a side effect of open. Only its
    // kind and its owner are asked: the open finds out whether the host has it.
    // Except with O_EXCL, to which that is the answer, and once the open has
    // found that it does not and O_CREAT is to make it (pass_creat, below).
    err = flags & O_EXCL_ || pass_creat ? mount->fs->stat(mount, path, &stat) :
        mount_stat_owner(mount, path, &stat);
    if (err < 0) {
        if ((flags & O_CREAT_) && err == _ENOENT && readonly) {
            // Before the parent's permissions, as in Linux's lookup_open.
            names_drop(&names);
            mount_release(mount);
            return ERR_PTR(_EROFS);
        } else if ((flags & O_CREAT_) && err == _ENOENT) {
            if (names == NAMES_READ) {
                names_drop(&names);
                names_take(&names, NAMES_WRITE);
                goto again; // somebody else may have made it
            }
            // The target does not exist, so O_CREAT is really about to create
            // a new directory entry: this is the point (unlike the "target
            // already exists" branch below) where Linux requires write+exec
            // permission on the parent directory. path is mount-relative and
            // normalized (find_mount_and_trim_path only trims the mount
            // prefix), so strip the final component to get the parent.
            {
                char parent[MAX_PATH];
                size_t last_slash = 0;
                char *slash = strrchr(path, '/');
                if (slash != NULL) {
                    last_slash = (size_t)(slash - path);
                }
                if (last_slash == 0)
                    // Root directory: this codebase's mount-relative
                    // representation of the root is "" (see
                    // generic_getpath, fix_path), not "/".
                    parent[0] = '\0';
                else {
                    memcpy(parent, path, last_slash);
                    parent[last_slash] = '\0';
                }
                struct statbuf parent_stat;
                int perr = mount_stat_owner(mount, parent, &parent_stat);
                if (perr >= 0)
                    perr = mount_create_refused(mount);
                if (perr >= 0)
                    perr = access_check_file(&parent_stat, AC_W | AC_X, mount, parent, NULL);
                if (perr >= 0 && !(rights & LANDLOCK_FS_MAKE_REG_))
                    perr = _EACCES;
                if (perr < 0) {
                    names_drop(&names);
                    mount_release(mount);
                    return ERR_PTR(perr);
                }
            }
            created = true;
        } else {
            names_drop(&names);
            mount_release(mount);
            return ERR_PTR(err);
        }
    } else {
        // The target exists and O_EXCL says it must not: that is EEXIST, and
        // Linux reports it before may_open() looks at permissions at all
        // (do_last() bails on the excl check first). AOK left O_EXCL to the
        // host open below, which sits after the target's own access check --
        // so an O_CREAT|O_EXCL|O_WRONLY open of an existing file the caller
        // cannot write reported EACCES where every Linux says EEXIST.
        if ((flags & (O_CREAT_ | O_EXCL_)) == (O_CREAT_ | O_EXCL_)) {
            names_drop(&names);
            mount_release(mount);
            return ERR_PTR(_EEXIST);
        }
        // ...and if it is a DIRECTORY, O_CREAT is EISDIR: open() cannot
        // create one, so asking it to is a request that can never be granted.
        // Linux's do_open() says so in one line --
        // `if (open_flag & O_CREAT) { ... if (d_is_dir(nd->path.dentry)) return -EISDIR; }`
        // -- with no regard for the access mode, which is why AOK refused only
        // the write-mode form (from the S_ISDIR check after the open, below)
        // and let `open("dir", O_CREAT|O_RDONLY)` hand back an fd on the
        // directory. It is also why this sits HERE: EEXIST above answers
        // first, and everything below answers later, including the target's
        // own access check -- measured, `open(dir-with-no-read-permission,
        // O_CREAT|O_RDONLY)` is EISDIR where the same open without O_CREAT is
        // EACCES.
        //
        // O_PATH is exempt because it ignores O_CREAT entirely (Linux keeps
        // only O_CLOEXEC/O_DIRECTORY/O_NOFOLLOW with it): measured,
        // open("dir", O_CREAT|O_PATH) succeeds.
        //
        // Distinct from N_SLASH_EISDIR, which is about the SPELLING: a
        // trailing slash is EISDIR whatever the name holds and even if it
        // holds nothing, and is decided inside path_normalize before any of
        // this. The two overlap only on a directory named with a trailing
        // slash, where both say EISDIR.
        if ((flags & (O_CREAT_ | O_PATH_)) == O_CREAT_ && S_ISDIR(stat.mode)) {
            names_drop(&names);
            mount_release(mount);
            return ERR_PTR(_EISDIR);
        }
        if ((flags & (O_CREAT_ | O_PATH_)) == O_CREAT_ && create_refused(mount, path, &stat)) {
            names_drop(&names);
            mount_release(mount);
            return ERR_PTR(_EACCES);
        }
        // For files with blocks. (A FIFO is given it by F_SETFL: fs/fifo.h.)
        if ((flags & (O_DIRECT_ | O_PATH_)) == O_DIRECT_ && !S_ISREG(stat.mode) && !S_ISBLK(stat.mode) &&
                !S_ISLNK(stat.mode) && !S_ISSOCK(stat.mode)) {
            names_drop(&names);
            mount_release(mount);
            return ERR_PTR(_EINVAL);
        }
        // O_DIRECTORY on anything else is refused before the file is looked at any
        // further, as in Linux: before its permissions, before ELOOP for a link,
        // and before the open itself. `rm -r` and the like try each name this way,
        // and at a FIFO waited for a writer.
        if ((flags & O_DIRECTORY_) && !S_ISDIR(stat.mode)) {
            names_drop(&names);
            mount_release(mount);
            return ERR_PTR(_ENOTDIR);
        }
        // O_NOFOLLOW: a final symlink we deliberately did not resolve is an
        // error -- unless O_PATH is also set, in which case Linux opens the
        // symlink ITSELF (fstat sees S_IFLNK, readlinkat(fd, "") returns the
        // target, read/write give EBADF). systemd's chase() opens every path
        // component this way, so without this any chase ending on a symlink
        // failed with ELOOP.
        if ((flags & O_NOFOLLOW_) && S_ISLNK(stat.mode)) {
            names_drop(&names);
            if (flags & O_PATH_) {
                if (flags & O_DIRECTORY_) {
                    mount_release(mount);
                    return ERR_PTR(_ENOTDIR);
                }
                struct fd *lfd = opath_link_fd_create(mount, path);
                if (lfd == NULL) {
                    mount_release(mount);
                    return ERR_PTR(_ENOMEM);
                }
                // opath_link_fd_create took over the mount reference.
                lfd->flags = flags;
                lfd->mnt_id = seen_id;
                lfd->mnt_root = seen_root;
                return lfd;
            }
            mount_release(mount);
            return ERR_PTR(_ELOOP);
        }
        // On a read-only mount, writing a regular file. A device, FIFO or
        // socket is only named by the filesystem, and what is written to one
        // goes somewhere else (Linux's sb_permission and do_dentry_open both
        // leave them out); a directory is EISDIR, below. O_TRUNC counts as a
        // modification even with O_RDONLY, for the same reason it needs write
        // permission.
        if (readonly && !(flags & O_PATH_)) {
            if (S_ISREG(stat.mode) && (flags & (O_WRONLY_ | O_RDWR_ | O_TRUNC_))) {
                names_drop(&names);
                mount_release(mount);
                return ERR_PTR(_EROFS);
            }
            // The file is there: nothing for the backend to create.
            flags &= ~O_CREAT_;
        }
        // O_PATH ignores the access mode: Linux performs no read/write
        // permission check for O_PATH opens (the fd can't do I/O anyway).
        // O_NOACCESS_CHECK_ is internal (open_dir, for chdir/chroot): the
        // caller has already applied the permission rule that governs it, and
        // it is not this one.
        if (!(flags & (O_PATH_ | O_NOACCESS_CHECK_))) {
            int accmode;
            if (flags & O_RDWR_) accmode = AC_R | AC_W;
            else if (flags & O_WRONLY_) accmode = AC_W;
            else accmode = AC_R;
            // O_TRUNC destroys the contents, so it needs write permission even
            // when the open itself is read-only. Without this, open(path,
            // O_RDONLY|O_TRUNC) emptied any file the caller could merely READ
            // -- a root-owned 0755 binary truncated to zero by an ordinary
            // user. truncate(2) on the same file already returns EACCES, so
            // this was the only way in. Guarded on S_ISREG because O_TRUNC is
            // meaningless on other types, which is Linux's rule too.
            if ((flags & O_TRUNC_) && S_ISREG(stat.mode))
                accmode |= AC_W;
            err = access_check_file(&stat, accmode, mount, path, NULL);
            if (err >= 0 && S_ISREG(stat.mode))
                err = open_append_only(mount, path, NULL, flags);
            if (err >= 0)
                err = open_noatime(&stat, flags);
            if (err < 0) {
                names_drop(&names);
                mount_release(mount);
                return ERR_PTR(err);
            }
        }
        err = landlock_check_open(rights, stat.mode, flags);
        if (err < 0) {
            names_drop(&names);
            mount_release(mount);
            return ERR_PTR(err);
        }
        // O_PATH on a socket or FIFO must not open the object itself: Linux
        // creates a pure path handle (a real open of a socket is ENXIO, and
        // a FIFO open would block on a peer -- both wrong under O_PATH).
        // Reuse the opath pseudo-fd built for symlinks, with the real file
        // type. Concretely: systemd's recursive chown of an existing
        // RuntimeDirectory= (exec-invoke's "special execution directory")
        // O_PATH-opens every entry; on systemd-resolved's
        // /run/systemd/resolve -- which already holds its two varlink
        // LISTENING SOCKETS from the socket units -- the ENXIO from the
        // fallthrough real open aborted the spawn at step RUNTIME_DIRECTORY
        // ("Failed to set up special execution directory in /run: No such
        // device or address") and resolved could never start. Directories
        // and regular files keep the real-open path: their O_PATH fds are
        // routinely used as dirfds, which the pseudo-fd doesn't support.
        if ((flags & O_PATH_) && (S_ISSOCK(stat.mode) || S_ISFIFO(stat.mode))) {
            names_drop(&names);
            if (flags & O_DIRECTORY_) {
                mount_release(mount);
                return ERR_PTR(_ENOTDIR);
            }
            struct fd *pfd = opath_link_fd_create(mount, path);
            if (pfd == NULL) {
                mount_release(mount);
                return ERR_PTR(_ENOMEM);
            }
            // opath_link_fd_create took over the mount reference.
            pfd->type = stat.mode & S_IFMT;
            pfd->flags = flags;
            pfd->mnt_id = seen_id;
            pfd->mnt_root = seen_root;
            return pfd;
        }

        // MS_NODEV: on such a mount a device node is not a device, and Linux
        // refuses to open it at all (may_open_dev -> EACCES). AOK recorded the
        // flag and printed it in /proc/mounts but never consulted it, so
        // `mount -o nodev` on untrusted media -- and every container runtime
        // that relies on it -- got a mount that opened character and block
        // devices exactly as if the flag had never been passed. O_PATH is
        // exempt because it opens no device: it makes a path handle, and
        // Linux skips may_open for it entirely.
        //
        // And on a filesystem that is not the machine's -- mounted by the
        // root of a user namespace, which FUSE lets fill it with whatever
        // nodes its daemon likes -- whether or not any mount of it says
        // nodev: mount(2) added the flag for such a FUSE mount, fsopen and
        // fsmount did not, and a flag is something a remount takes off.
        if (((mflags & MS_NODEV_) || mount_sb_nodev(mount)) && !(flags & O_PATH_) &&
                (S_ISCHR(stat.mode) || S_ISBLK(stat.mode))) {
            names_drop(&names);
            mount_release(mount);
            return ERR_PTR(_EACCES);
        }
    }

    // mount->fs->open can issue a host open() that blocks indefinitely -- most
    // notably opening a FIFO (e.g. syslog-ng's /dev/xconsole) with no peer,
    // which blocks until the other end is opened. Held across that, names_lock
    // would stop whoever makes or removes a name anywhere, and then everybody:
    // the whole app appears to freeze. Drop it around the open for files that
    // can block, and take it again for the inode bookkeeping below.
    bool open_may_block = !fs_blocks && !created && S_ISFIFO(stat.mode) && !(flags & O_NONBLOCK_);
    if (open_may_block)
        names_drop(&names);
    // Strip O_PATH before handing flags to the backend: its bit value
    // (0x200000) is Darwin's O_SYMLINK, so realfs would otherwise pass a
    // meaningfully different flag to the host open(). A non-symlink O_PATH
    // open behaves like an ordinary open downstream (a deliberate
    // simplification: read() on it succeeds where Linux gives EBADF).
    // One fanotify listeners may refuse is not emptied before they are asked.
    bool cut_later = (flags & O_TRUNC_) && !created && S_ISREG(stat.mode) && mount->fs->setattr != NULL &&
        atomic_load_explicit(&fanotify_asking, memory_order_relaxed) != 0;
    // A file that is there is opened as such: O_CREAT would have fakefs write
    // to its database, and could make a name under a lock taken for reading.
    int drop = O_PATH_ | O_FOR_EXEC_ | O_NONOTIFY_ | (cut_later ? O_TRUNC_ : 0) |
        (created || pass_creat ? 0 : O_CREAT_);
    // Nobody writes to a program that is running. Asked, and counted, before the open,
    // which may empty the file.
    struct inode_data *written = NULL;
    if (!created && S_ISREG(stat.mode) && (flags & (O_WRONLY_ | O_RDWR_ | O_TRUNC_)) && !(flags & O_PATH_)) {
        written = inode_get(mount, stat.inode);
        err = inode_want_write(written);
        if (err < 0) {
            names_drop(&names);
            inode_release(written);
            mount_release(mount);
            return ERR_PTR(err);
        }
        // Before the open, which may empty it. (O_TRUNC alone is a reader to them.)
        if (atomic_load(&leases_held) != 0) {
            enum names_hold had = names;
            names_drop(&names);
            err = lease_break(written, (flags & (O_WRONLY_ | O_RDWR_)) != 0, !(flags & O_NONBLOCK_));
            if (err < 0) {
                inode_done_writing(written);
                inode_release(written);
                mount_release(mount);
                return ERR_PTR(err);
            }
            names_take(&names, had);
        }
    }
    bool dev_node = !created && mount->fs == &fakefs && (S_ISCHR(stat.mode) || S_ISBLK(stat.mode));
    struct fd *fd = mount->fs->open(mount, path, (flags & ~drop) |
            (open_may_block && mount->fs == &fakefs ? O_FIFO_WAIT_ : 0) |
            (dev_node ? O_DEV_NODE_ : 0), mode);
    if (open_may_block)
        names_take(&names, NAMES_READ);
    if (IS_ERR(fd)) {
        if (written != NULL) {
            inode_done_writing(written);
            inode_release(written);
        }
        // It was there and then it was not: removed on the host's side, or a
        // FIFO while nothing held its name. O_CREAT is to make it after all.
        if (PTR_ERR(fd) == _ENOENT && (flags & drop & O_CREAT_)) {
            pass_creat = true;
            names_drop(&names);
            names_take(&names, NAMES_WRITE);
            goto again;
        }
        names_drop(&names);
        // if an error happens after this point, fd_close will release the
        // mount, but right now we need to do it manually
        mount_release(mount);
        return fd;
    }
    fd->mount = mount;
    fd->mount_flags = mflags;
    fd->mnt_id = seen_id;
    fd->mnt_root = seen_root;
    // An open that comes to nothing after this was none, and has no close.
    fd->internal = true;
    fd->bind_mount = *bind;
    *bind = NULL;

    // The times of a device node are its host file's, which is not open, and
    // nothing here is about them.
    if (dev_node && fd->real_fd < 0)
        stat = fd->stat;
    else
        err = fd->mount->fs->fstat(fd, &stat);
    if (written != NULL && (err < 0 || written->number != stat.inode || !(flags & (O_WRONLY_ | O_RDWR_)))) {
        // Another file by now, which the host can do, or opened to be emptied only.
        inode_done_writing(written);
        inode_release(written);
        written = NULL;
    }
    if (err < 0) {
        names_drop(&names);
        goto error;
    }
    fd->inode = written != NULL ? written : inode_get(mount, stat.inode);
    fd->writes_inode = written != NULL;
    names_drop(&names);
    fd->type = stat.mode & S_IFMT;
    fd->flags = flags;

    // path_normalize should have already followed every symlink component
    // (including the final one, unless O_NOFOLLOW), so fd->type should never
    // land here as S_IFLNK. It did on-device under heavy concurrent load
    // (700+ threads, many processes opening shared libraries): fakefs's
    // per-syscall metadata reads (fakefs_readlink at path_normalize time vs.
    // fakefs_fstat here, both against the same SQLite ish_stat row) are not
    // atomic with each other, so a concurrent writer can flip a path's
    // recorded type between the two reads. That is a narrow, rare
    // inconsistency in fakefs locking, not a corrupted filesystem -- but this
    // used to be an assert(), which aborted the whole app on every occurrence.
    // Fail just this open() instead, like Linux does when open() loses a
    // symlink race (ELOOP), and let the caller (sshd's dlopen, in the crash
    // that motivated this) retry or report an ordinary error.
    if (S_ISLNK(fd->type)) {
        err = _ELOOP;
        goto error;
    }
    if (S_ISBLK(fd->type) || S_ISCHR(fd->type)) {
        int type;
        if (S_ISBLK(fd->type))
            type = DEV_BLOCK;
        else
            type = DEV_CHAR;
        // O_PATH opens no device: it names the node. So a node whose device
        // will not open -- /dev/tty in a process with no controlling
        // terminal (ENXIO), a node no driver answers for -- is still a handle,
        // and what bubblewrap binds into a sandbox's /dev; and one of ptmx, which
        // runc takes first, makes no terminal. The handle made here is the one a
        // socket or FIFO gets above. (A terminal's own node is opened all the same
        // when it can be: its number goes to another when it has gone, and the
        // handle is still on this one.)
        const int major = dev_major((dev_t_) stat.rdev), minor = dev_minor((dev_t_) stat.rdev);
        const bool handle = (flags & O_PATH_) && !(flags & O_DIRECTORY_);
        err = handle && major != TTY_PSEUDO_SLAVE_MAJOR ? _ENXIO :
            flags & O_PATH_ && flags & O_DIRECTORY_ ? 0 : dev_open(major, minor, type, fd);
        if (err < 0 && handle) {
            mode_t_ node_type = fd->type;
            mount_retain(mount);
            *bind = fd->bind_mount;
            fd->bind_mount = NULL;
            fd_close(fd);
            struct fd *pfd = opath_link_fd_create(mount, path);
            if (pfd == NULL) {
                mount_release(mount);
                return ERR_PTR(_ENOMEM);
            }
            pfd->type = node_type;
            pfd->flags = flags;
            pfd->mnt_id = seen_id;
            pfd->mnt_root = seen_root;
            return pfd;
        }
        if (err < 0)
            goto error;
    }
    err = _ENXIO;
    if (S_ISSOCK(fd->type))
        goto error;
    err = _EISDIR;
    if (S_ISDIR(fd->type) && flags & (O_RDWR_ | O_WRONLY_))
        goto error;
    err = _ENOTDIR;
    if (!S_ISDIR(fd->type) && flags & O_DIRECTORY_)
        goto error;
    // To read only: counted, and then the leases that are in the way of that.
    if (S_ISREG(fd->type) && !(flags & (O_WRONLY_ | O_RDWR_ | O_PATH_))) {
        fd->reads_inode = true;
        atomic_fetch_add(&fd->inode->readers, 1);
        if (!created && (err = lease_break(fd->inode, false, !(flags & O_NONBLOCK_))) < 0)
            goto error;
    }
    // Creation is reported before the open that caused it, as in Linux.
    fd->created = created;
    if (created) {
        notify_created(guest_path, S_ISDIR(fd->type));
        // Made, and then not opened, as on Linux: the two are separate rights.
        err = landlock_check_open(rights, stat.mode, flags & ~O_TRUNC_);
        if (err < 0)
            goto error;
    }
    // The internal ones have been acted on.
    fd->internal = (flags & O_NONOTIFY_) != 0;
    if (!(flags & O_PATH_))
        landlock_opened(fd, rights);
    // Asked of a listener before anything can be done with the file, and before
    // O_TRUNC empties it.
    err = open_asked(fd, flags);
    // (By name, for a descriptor that only reads can empty the file too.)
    if (err >= 0 && cut_later && (err = mount->fs->setattr(mount, path, make_attr(size, 0))) < 0)
        fd->internal = true;
    if (err < 0) {
        // The call starts over if it could not wait for the answer, when the
        // file is to be new again.
        if (created && err == _ERESTART_NOINTR)
            generic_unlinkat(AT_PWD, guest_path);
        goto error;
    }
    notify_fd(fd, FAN_OPEN_ | (flags & O_FOR_EXEC_ ? FAN_OPEN_EXEC_ : 0));
    if (!created && !fd->internal && S_ISREG(fd->type) && (flags & O_TRUNC_))
        notify_changed(guest_path, FAN_MODIFY_);
    return fd;

error:
    fd_close(fd);
    return ERR_PTR(err);
}

// Linux's mnt_get_write_access: not for a device or a FIFO, whose data is elsewhere.
static struct fd *open_counted(struct fd *fd, int flags) {
    if (IS_ERR(fd) || !(flags & (O_WRONLY_ | O_RDWR_)) || (flags & O_PATH_) || !S_ISREG(fd->type) ||
            fd->mount == NULL || fd->written_mount != NULL)
        return fd;
    if (fd->inode != NULL && !fd->writes_inode) {
        int err = inode_want_write(fd->inode);
        if (err < 0) {
            fd_close(fd);
            return ERR_PTR(err);
        }
        fd->writes_inode = true;
    }
    fd->written_mount = fd->bind_mount != NULL ? fd->bind_mount : fd->mount;
    fd->written_mount->writers++;
    return fd;
}

struct fd *generic_openat_norm(struct fd *at, const char *path_raw, int flags, int mode, int extra_norm) {
    if (flags & O_RDWR_ && flags & O_WRONLY_)
        return ERR_PTR(_EINVAL);
    // A walk that refuses symlinks, or magic links, or is confined to a root
    // of its own (openat2's RESOLVE_*) does not take the two shortcuts below:
    // they jump straight to the file a /proc/<pid>/{fd/N,ns/*} link names,
    // which is the thing such a walk is asked not to do. The ordinary walk
    // meets the link and answers for it (fs/path.c).
    bool scoped = (extra_norm & (N_NO_SYMLINKS | N_NO_MAGICLINKS | N_IN_ROOT | N_BENEATH | N_NO_XDEV)) != 0;
    char path[MAX_PATH];
    if (!(flags & O_TMPFILE_)) {
        // O_NOFOLLOW: do not resolve a *final* symlink component (intermediate
        // components are still followed), so opening one fails with ELOOP below.
        int norm = ((flags & O_NOFOLLOW_) ? N_SYMLINK_NOFOLLOW : N_SYMLINK_FOLLOW) | extra_norm;
        // O_CREAT plus a name spelled with a trailing slash is EISDIR on Linux --
        // open() cannot create a directory -- and that answer does not depend on
        // the name existing, so N_SLASH_EISDIR decides it inside the resolution,
        // right after the parent walk. Doing it out here instead only covered the
        // name-is-missing case: `open("file/", O_CREAT|O_WRONLY)` came back
        // ENOTDIR from the resolution before this function got a say, and
        // `open("dir/", O_CREAT|O_RDONLY)` just opened the directory.
        // O_PATH is exempt: it ignores O_CREAT altogether, so neither this nor
        // the existing-directory rule below applies to it (measured:
        // open("dir/", O_CREAT|O_PATH) succeeds on Linux).
        if ((flags & (O_CREAT_ | O_PATH_)) == O_CREAT_)
            norm |= N_SLASH_EISDIR;
        // N_PARENT_DIR_WRITE is deliberately NOT used here even though O_CREAT is
        // set: at this point we don't yet know whether the target already
        // exists. O_CREAT is very commonly passed defensively on an open() of an
        // existing file (e.g. open(path, O_CREAT|O_WRONLY, mode)), and Linux
        // only requires write access to the parent directory when a new dentry
        // is actually about to be created -- if the target exists, only the
        // target's own permissions matter. So the parent-write check below is
        // deferred until after we know (via the ENOENT-from-stat below) that we
        // are really creating something.

        // One walk, not three: nearly every open meets no link in /proc.
        char link[MAX_PATH];
        int err = path_normalize_proc_link(at, path_raw, path, norm, link);
        if (link[0] != '\0' && !scoped) {
            struct fd *procfd = procfd_openat(link, flags);
            if (procfd != NULL)
                return open_counted(procfd, flags);

            struct fd *nsfd = procns_openat(link, flags);
            if (nsfd != NULL)
                return nsfd;
        }
        if (err < 0)
            return ERR_PTR(err);
    }

    // A descriptor opened through a bind holds the bind as well as the origin
    // behind it, so the bind is busy while it is open: see fd->bind_mount.
    struct mount *bind = NULL;
    struct fd *fd = flags & O_TMPFILE_
        ? generic_open_tmpfile(at, path_raw, flags, mode, extra_norm, &bind)
        : generic_openat_path(path, flags, mode, &bind);
    if (IS_ERR(fd)) {
        if (bind != NULL)
            mount_release(bind);
        return fd;
    }
    if (bind != NULL)
        fd->bind_mount = bind;
    return open_counted(fd, flags);
}

struct fd *generic_openat(struct fd *at, const char *path_raw, int flags, int mode) {
    return generic_openat_norm(at, path_raw, flags, mode, 0);
}

struct fd *generic_open(const char *path, int flags, int mode) {
    return generic_openat(AT_PWD, path, flags, mode);
}

// Open a stored, already-normalized guest path (one produced by
// path_normalize/generic_getpath earlier, possibly by another task). Such a
// path already contains any chroot prefix, so it must anchor at the REAL
// root -- re-resolving it through the caller's chroot double-applied the
// prefix and broke procfd reopen and fsmount inside chroots.
//
// And it may enter a detached mount's staging point (N_DETACHED_OK): a path
// that starts there is the path of a descriptor in that mount, since nothing
// else can produce one. Without it a /proc/self/fd/N reopen of such a file
// fell back to handing out the caller's own description, and refused a mode
// that description did not have -- an O_RDWR reopen of an O_RDONLY
// descriptor was EACCES where Linux opens the file afresh.
struct fd *generic_open_realroot(const char *path, int flags, int mode) {
    return generic_openat_norm(AT_PWD, path, flags, mode, N_REALROOT | N_DETACHED_OK | N_IN_HAND);
}

static bool same_file(const struct statbuf *a, const struct statbuf *b) {
    return a->dev == b->dev && a->inode == b->inode;
}

// Linux reaches a descriptor's file by its inode; AOK has
// paths, so it takes the descriptor's -- and a path is a name, which can
// outlive the file or be taken by another. The one an unlinked file's
// descriptor reports is the name it HAD, and when something has been created
// there since, the path is that: `cat /proc/self/fd/N` of a deleted file
// printed the new file's contents (and an O_TRUNC reopen emptied it), fexecve
// ran the new file, and linkat(fd, "", AT_EMPTY_PATH) gave it a second name.
static bool path_names_file(const char *path, const struct statbuf *held) {
    struct statbuf named;
    return path_is_normalized(path) && generic_lstat_realroot(path, &named) >= 0 &&
        same_file(&named, held);
}

// See kernel/fs.h.
bool generic_path_names_fd(const char *path, struct fd *fd) {
    struct statbuf held;
    return generic_fstat(fd, &held) >= 0 && path_names_file(path, &held);
}

// Whether the file `fd` holds still has its name in its own filesystem: what is there
// by that path is then something mounted over it, and it is not deleted. runc and
// Docker bind a container's /etc/hosts by the descriptor of the file it covers, and
// read the link afterwards to see that it is where they meant.
static bool covered_file_is_there(struct fd *fd) {
    char path[MAX_PATH];
    struct statbuf held, named;
    if (fd_is_opath_held(fd))
        fd = fd->opath_held.target;
    if (fd_is_opath_link(fd) || fd->mount == NULL || fd->mount->fs->stat == NULL ||
            generic_fstat(fd, &held) < 0 || fd->mount->fs->getpath(fd, path) < 0 || path[0] != '/' ||
            fd->mount->fs->stat(fd->mount, path, &named) < 0)
        return false;
    if (named.dev == 0)
        named.dev = fd->mount->fake_dev;
    return same_file(&named, &held);
}

// See kernel/fs.h. Only a path: a name that is not one ("pipe:[12]") has no
// file to have lost, and one the filesystem marks itself (a memfd's
// "/memfd:x (deleted)") is left as it is.
void generic_mark_deleted(struct fd *fd, char *path, size_t size) {
    static const char suffix[] = " (deleted)";
    size_t len = strlen(path), slen = sizeof(suffix) - 1;
    if (path[0] != '/' || len + slen >= size)
        return;
    if (len >= slen && strcmp(path + len - slen, suffix) == 0)
        return;
    // A message queue's name is in no directory a path walk reaches.
    if (mqueue_fd_linked(fd))
        return;
    if (!generic_path_names_fd(path, fd) && !covered_file_is_there(fd))
        memcpy(path + len, suffix, slen + 1);
}

// See kernel/fs.h. The name is looked at before it is opened, and what opened
// is checked after. Looked at first, with a stat, because an open can act on
// what it finds: O_TRUNC empties it, a FIFO blocks the opener until a writer
// comes, a terminal can become the caller's controlling tty. Checked after,
// because the name can change hands in between. O_NOFOLLOW because the path
// names the file the descriptor holds; a symlink there now is not it. The
// stored path is fully normalized (chroot prefix included), so it is opened
// against the real root, or a chrooted caller would re-prefix it.
//
// The path of a file on a bind that is gone (umount -l, or a copy open_tree()
// made and nothing placed) is its path on the bind's origin, and opened by that
// it is on the origin. But it is the bind's file still, with the bind's
// settings: crun runs itself from a read-only copy so that a container given
// /proc/<pid>/exe cannot write to its program, and by that link it could.
static struct fd *reopened_on_bind(struct fd *reopened, struct fd *held, int mount_flags) {
    if (reopened->bind_mount != NULL)
        mount_release(reopened->bind_mount);
    mount_retain(held->bind_mount);
    reopened->bind_mount = held->bind_mount;
    if (reopened->written_mount != NULL) {
        reopened->written_mount->writers--;
        reopened->written_mount = held->bind_mount;
        reopened->written_mount->writers++;
    }
    reopened->mount_flags = mount_flags;
    reopened->mnt_id = held->mnt_id;
    reopened->mnt_root = held->mnt_root;
    return reopened;
}

struct fd *generic_reopen_by_path(struct fd *fd, int flags) {
    char path[MAX_PATH];
    struct statbuf held, got;
    bool bind_gone = fd->bind_mount != NULL && mount_bind_gone(fd->bind_mount);
    int bind_flags = bind_gone ? fd->bind_mount->flags | fd->mount->flags : 0;
    if (mount_flags_readonly(bind_flags) && (flags & (O_WRONLY_ | O_RDWR_ | O_TRUNC_)) &&
            !(flags & O_PATH_) && S_ISREG(fd->type))
        return ERR_PTR(_EROFS);
    if (generic_getpath(fd, path) < 0 || generic_fstat(fd, &held) < 0 ||
            !path_names_file(path, &held))
        return NULL;
    struct fd *reopened = generic_open_realroot(path, flags | O_NOFOLLOW_, 0);
    if (IS_ERR(reopened))
        return NULL;
    if (generic_fstat(reopened, &got) < 0 || !same_file(&got, &held)) {
        fd_close(reopened);
        return NULL;
    }
    // The caller's flags, which F_GETFL reports -- not the O_NOFOLLOW this
    // lookup added (a directory reopened through /proc said O_NOFOLLOW).
    reopened->flags = flags;
    return bind_gone ? reopened_on_bind(reopened, fd, bind_flags) : reopened;
}

// See kernel/fs.h. What generic_openat_path does for a file it has found by
// name, done for one it has in hand: the open's questions first -- the
// file's permissions for the access asked (write too for O_TRUNC, which
// empties it), a read-only mount -- then the filesystem's new description of
// it, given the mount, inode and flags every description has, then O_TRUNC.
//
// Linux gets this by opening the inode behind a /proc/<pid>/fd/N or exe magic
// link. Without it the only description a file with no path had was the one
// it was reached through: /proc/self/fd/N handed out the caller's own,
// rewound, so whoever opened it moved the caller's offset, and could not open
// it for any access the caller's lacked; /proc/self/exe of an image started
// from a memfd or an unlinked file did not open at all.
struct fd *generic_reopen_pathless(struct fd *fd, int flags, bool check_access) {
    if (fd->ops == NULL || fd->ops->reopen == NULL || fd->mount == NULL ||
            (!S_ISREG(fd->type) && fd->fifo == NULL))
        return NULL;
    flags &= ~(O_CREAT_ | O_EXCL_ | O_NOFOLLOW_ | O_CLOEXEC_);
    if (flags & O_DIRECTORY_)
        return ERR_PTR(_ENOTDIR);
    if (check_access) {
        struct statbuf stat;
        int err = generic_fstat(fd, &stat);
        if (err < 0)
            return ERR_PTR(err);
        bool writes = (flags & (O_WRONLY_ | O_RDWR_ | O_TRUNC_)) != 0;
        if (writes && mount_flags_readonly(fd->mount_flags))
            return ERR_PTR(_EROFS);
        int accmode = AC_R;
        if (flags & O_RDWR_)
            accmode = AC_R | AC_W;
        else if (flags & O_WRONLY_)
            accmode = AC_W;
        if (flags & O_TRUNC_)
            accmode |= AC_W;
        err = access_check_file(&stat, accmode, fd->mount, NULL, fd);
        if (err >= 0)
            err = open_append_only(fd->mount, NULL, fd, flags);
        if (err >= 0)
            err = open_noatime(&stat, flags);
        if (err >= 0 && writes && fd->inode != NULL && S_ISREG(fd->type) &&
                (err = inode_want_write(fd->inode)) >= 0)
            inode_done_writing(fd->inode);
        if (err < 0)
            return ERR_PTR(err);
    }

    struct fd *reopened = fd->ops->reopen(fd, flags);
    if (IS_ERR(reopened))
        return reopened;
    mount_retain(fd->mount);
    reopened->mount = fd->mount;
    reopened->mount_flags = fd->mount_flags;
    reopened->mnt_id = fd->mnt_id;
    reopened->mnt_root = fd->mnt_root;
    if (fd->bind_mount != NULL)
        mount_retain(fd->bind_mount);
    reopened->bind_mount = fd->bind_mount;
    if (fd->inode != NULL)
        inode_retain(fd->inode);
    reopened->inode = fd->inode;
    reopened->type = fd->type;
    reopened->flags = flags & ~O_TRUNC_;
    if (fd->inode != NULL && S_ISREG(fd->type) && !(flags & O_PATH_)) {
        bool write = (flags & (O_WRONLY_ | O_RDWR_)) != 0;
        if (!write) {
            reopened->reads_inode = true;
            atomic_fetch_add(&fd->inode->readers, 1);
        }
        int err = lease_break(fd->inode, write, !(flags & O_NONBLOCK_));
        if (err < 0) {
            fd_close(reopened);
            return ERR_PTR(err);
        }
    }

    if ((flags & O_TRUNC_) && S_ISREG(fd->type) && reopened->mount->fs->fsetattr != NULL) {
        int err = reopened->mount->fs->fsetattr(reopened, make_attr(size, 0));
        if (err < 0) {
            fd_close(reopened);
            return ERR_PTR(err);
        }
    }
    return reopened;
}

// A descriptor opened through a bind mount has the bind's ORIGIN as its mount
// (find_mount_and_trim_path_seen redirects to it for storage), so the path its
// filesystem reports is relative to the origin, and joining it to the
// origin's point named the bind's source: after `mount --bind /tmp/bp-src
// /tmp/bp-dst; cd /tmp/bp-dst`, getcwd and /proc/self/cwd said /tmp/bp-src
// where Linux says /tmp/bp-dst. fd->bind_mount is the bind, so the path is
// re-expressed through it. That matters beyond what gets printed: every
// relative lookup starts from this path (fs/path.c path_normalize), and
// starting from the source's put it on the source's mount -- a read-only bind
// was writable from a cwd inside it, a mount inside the bind was hidden from
// relative names, and a bind of an outside directory into a chroot left a cwd
// in it outside the jail, where `..` walked on out.
//
// A bind that has been lazily unmounted is still held by the descriptor but
// has left the mount table, and there the two uses part. Linux names the file
// from the detached bind's root -- "/f" for $B/dst/f after `umount -l $B/dst`
// -- which is what a reader is SHOWN. But no path reaches a detached mount
// here, and "/f" walked from the real root is somebody else's file: a lookup
// from a cwd there has to go through the bind's source, which still reaches
// the file. So GETPATH_LOOKUP falls back to the path on the origin, and only
// GETPATH_SHOWN, which is never walked, takes Linux's answer.
//
// An ordinary mount that umount -l detached while it was busy has no source
// to fall back to. It is parked at a staging point instead (kernel/fs.h), so
// its point is still the start of a path that reaches it and only it, and
// GETPATH_LOOKUP is that path. GETPATH_SHOWN is the path from the mount's own
// root, "/f" for $B/f after `cd $B; umount -l $B`, as Linux shows it, unless
// the caller's root is in the same detached mount (a chroot into it): then
// the path is under the root like any other, and the caller's rebase against
// the root makes it the ordinary answer.
enum getpath_how {
    GETPATH_BACKING, // the origin's path, ignoring any bind
    GETPATH_LOOKUP,  // through the bind while it is mounted
    GETPATH_SHOWN,   // through the bind, mounted or lazily unmounted
};

// Is the calling process's root inside the detached mount parked at the first
// `staging` bytes of `path`? Only asked for a path in one, so the extra lookup
// is paid only there.
static bool root_in_detached(const char *path, size_t staging) {
    if (current == NULL || current->fs == NULL)
        return false;
    lock(&current->fs->lock, 0);
    struct fd *root = current->fs->root != NULL ? fd_retain(current->fs->root) : NULL;
    unlock(&current->fs->lock);
    if (root == NULL)
        return false;
    char root_path[MAX_PATH];
    bool in = generic_getpath(root, root_path) >= 0 &&
        strncmp(root_path, path, staging) == 0 &&
        (root_path[staging] == '\0' || root_path[staging] == '/');
    fd_close(root);
    return in;
}

static int getpath_common(struct fd *fd, char *buf, enum getpath_how how, bool *unreachable) {
    if (fd_is_opath_held(fd))
        return getpath_common(fd->opath_held.target, buf, how, unreachable);
    struct mount *mount;
    if (fd_is_opath_link(fd)) {
        mount = fd->opath_link.mount;
        size_t path_len = strlen(fd->opath_link.path);
        if (mount->point_len + path_len >= MAX_PATH)
            return _ENAMETOOLONG;
        memcpy(buf, fd->opath_link.path, path_len + 1);
    } else if (fd->ops != NULL) {
        mount = fd->mount;
        int err = mount->fs->getpath(fd, buf);
        if (err < 0)
            return err;
    } else {
        return _EBADF;
    }
    // Also the origin's path once the file has been renamed out from under
    // the bind's source, where no path through the bind names it.
    bool on_bind = how != GETPATH_BACKING && fd->bind_mount != NULL;
    if (!on_bind || !mount_path_through_bind(fd->bind_mount, mount, buf,
                                             how == GETPATH_SHOWN ? unreachable : NULL)) {
        // Under mounts_lock: umount -l and MS_MOVE replace the point.
        lock(&mounts_lock, 0);
        size_t point_len = mount->point_len;
        size_t buf_len = strlen(buf);
        if (buf_len + point_len >= MAX_PATH) {
            unlock(&mounts_lock);
            return _ENAMETOOLONG;
        }
        memmove(buf + point_len, buf, buf_len + 1);
        memcpy(buf, mount->point, point_len);
        unlock(&mounts_lock);
    }
    if (buf[0] == '\0')
        memcpy(buf, "/", 2);
    if (how == GETPATH_SHOWN && !*unreachable) {
        size_t len = strlen(buf);
        size_t staging = mount_staging_point_len(buf, len);
        if (staging != 0 && !root_in_detached(buf, staging)) {
            memmove(buf, buf + staging, len - staging + 1);
            if (buf[0] == '\0')
                memcpy(buf, "/", 2);
            *unreachable = true;
        }
    }
    return 0;
}

int generic_getpath(struct fd *fd, char *buf) {
    return getpath_common(fd, buf, GETPATH_LOOKUP, NULL);
}

int generic_getpath_shown(struct fd *fd, char *buf, bool *unreachable) {
    *unreachable = false;
    return getpath_common(fd, buf, GETPATH_SHOWN, unreachable);
}

int generic_getpath_backing(struct fd *fd, char *buf) {
    return getpath_common(fd, buf, GETPATH_BACKING, NULL);
}

static bool procfd_pathless(const char *link, struct fd **fd_out);
int generic_accessat(struct fd *dirfd, const char *path_raw, int mode) {
    // access() follows the final symlink, so the procfs magic links need the
    // same bypass stat() gets -- see procns_statat.
    char path[MAX_PATH];
    char link[MAX_PATH];
    int err = path_normalize_proc_link(dirfd, path_raw, path, N_SYMLINK_FOLLOW, link);
    struct statbuf ns_stat = {};
    int ns_err;
    if (procns_statat(link, &ns_stat, &ns_err))
        return ns_err < 0 ? ns_err : access_check_at(&ns_stat, mode, dirfd, path_raw, true);
    struct fd *fd;
    if (procfd_pathless(link, &fd)) {
        err = generic_fstat(fd, &ns_stat);
        if (err >= 0)
            err = access_check_file(&ns_stat, mode, fd->mount, NULL, fd);
        fd_close(fd);
        return err;
    }

    if (err < 0)
        return err;

    struct mount *mount = find_mount_and_trim_path(path);
    if (mount == NULL)
        return _ENOENT;
    struct statbuf stat = {};
    err = mount_stat_owner(mount, path, &stat);
    if (err >= 0)
        err = access_check_file(&stat, mode, mount, path, NULL);
    mount_release(mount);
    return err;
}

int access_check_at(struct statbuf *stat, int check, struct fd *at, const char *path, bool follow) {
    int denied = 0;
    // Only where an ACL could change the answer, or a FUSE daemon might, is the
    // file looked for again.
    if (!fusefs_in_use() && !file_flags_in_use() && (current->fsuid == stat->uid || !(stat->mode & 070) ||
            capable_wrt_inode(stat, CAP_DAC_OVERRIDE_))) {
        denied = access_check(stat, check);
        if (denied != _EACCES)
            return denied;
    }
    // AT_EMPTY_PATH: the descriptor is the file, except for the working
    // directory's, which has a name to go by.
    if (path[0] == '\0') {
        if (at != AT_PWD)
            return access_check_file(stat, check, at->mount, NULL, at);
        path = ".";
    }
    struct fd *fd = NULL;
    struct mount *mount = NULL;
    char mount_path[MAX_PATH], guest_path[MAX_PATH];
    int mount_flags;
    struct statbuf again;
    int err = generic_xattr_lookup(at, path, follow, &fd, &mount, mount_path, &mount_flags, guest_path, &again);
    // The caller found it, so what has no path to find it by again has nothing
    // more to be asked: /proc/PID/ns/uts, which systemd and sandboxes look for to
    // learn whether there are such namespaces.
    if (err == _ENOENT && denied == 0)
        return access_check(stat, check);
    if (err < 0)
        return denied < 0 ? denied : err;
    if (fd != NULL) {
        err = access_check_file(&again, check, fd->mount, NULL, fd);
        fd_close(fd);
    } else {
        err = access_check_file(&again, check, mount, mount_path, NULL);
        mount_release(mount);
    }
    return err;
}

// Landlock's answer about a name comes after whether it is there to be removed,
// or not there to be made.
static int landlock_refusal(int denied, struct mount *mount, const char *path, bool making) {
    if (denied >= 0)
        return 0;
    struct statbuf stat;
    int err = mount->fs->stat(mount, path, &stat);
    if (making)
        return err >= 0 ? _EEXIST : denied;
    return err < 0 ? err : denied;
}

// link(2)'s destination, which is not there yet: a normalized path to make.
static int link_dst(struct fd *dst_at, const char *dst_raw, char *dst) {
    // Only the destination: link("dir/.", new) is a different error entirely.
    // After the SOURCE lookup (do_linkat() resolves it before it calls
    // filename_create at all) and after the destination's own parent walk,
    // never before either -- see path_parent_walk().
    if (path_final_dot(dst_raw) != 0) {
        int walk = path_parent_walk(dst_at, dst_raw);
        return walk < 0 ? walk : _EEXIST;
    }
    return path_normalize(dst_at, dst_raw, dst, N_SYMLINK_NOFOLLOW | N_PARENT_ONLY | N_PARENT_DIR_WRITE | N_CREATE_EEXIST_FIRST | N_SLASH_NOT_A_DIR);
}

// See kernel/fs.h.
bool generic_fd_nameless(struct fd *fd) {
    const struct unnamed_ops *ops = fd->mount == NULL ? NULL : unnamed_ops_of(fd->mount);
    return ops != NULL && ops->linkable(fd);
}

// See kernel/fs.h.
int generic_link_pathless(struct fd *fd, struct fd *dst_at, const char *dst_raw) {
    char src[MAX_PATH], dst[MAX_PATH], guest_dst[MAX_PATH];
    int err = link_dst(dst_at, dst_raw, dst);
    if (err < 0)
        return err;
    strcpy(guest_dst, dst);
    int dst_mflags;
    struct mount *dst_mount = find_mount_and_trim_path_flags(dst, &dst_mflags);
    if (dst_mount == NULL)
        return _ENOENT;
    const struct unnamed_ops *ops = fd->mount == NULL ? NULL : unnamed_ops_of(fd->mount);
    struct statbuf stat;
    bool named = generic_getpath(fd, src) >= 0;
    if (mount_flags_readonly(dst_mflags))
        err = _EROFS;
    else if (dst_mount != fd->mount)
        err = _EXDEV;
    else if (ops == NULL)
        err = _ENOENT;
    else if (file_flags(fd->mount, NULL, fd) & (FILE_IMMUTABLE_ | FILE_APPEND_))
        err = _EPERM;
    else if (named && landlock_limits_files() && (err = generic_fstat(fd, &stat)) >= 0)
        err = landlock_refusal(landlock_check_refer(src, &stat, guest_dst, NULL, false, false),
                dst_mount, dst, true);
    if (err >= 0) {
        write_lock(&names_lock);
        err = ops->link(fd, dst);
        write_unlock(&names_lock);
    }
    mount_release(dst_mount);
    if (err >= 0 && named)
        notify_linked(src, guest_dst);
    return err;
}

// Linux's may_linkat, with fs.protected_hardlinks set: a name for a file that
// is not the caller's only if it is a plain one they may read and write, so
// that nobody keeps a set-id program past its removal.
static int link_source_check(struct mount *mount, const char *src, const char *dst) {
    struct statbuf stat, there;
    int err = mount->fs->stat(mount, src, &stat);
    if (err < 0)
        return err;
    if (current->fsuid == stat.uid || capable_wrt_inode(&stat, CAP_FOWNER_))
        return 0;
    if (S_ISREG(stat.mode) && !(stat.mode & S_ISUID) &&
            (stat.mode & (S_ISGID | S_IXGRP)) != (S_ISGID | S_IXGRP) &&
            access_check_file(&stat, AC_R | AC_W, mount, src, NULL) >= 0)
        return 0;
    return mount->fs->stat(mount, dst, &there) >= 0 ? _EEXIST : _EPERM;
}

int generic_linkat(struct fd *src_at, const char *src_raw, struct fd *dst_at, const char *dst_raw, int src_norm) {
    char src[MAX_PATH], link[MAX_PATH];
    int err = path_normalize_proc_link(src_at, src_raw, src, src_norm, link);
    // The file a /proc/<pid>/fd/N holds, when no name leads to it any more.
    struct fd *fd;
    if (procfd_pathless(link, &fd)) {
        err = generic_link_pathless(fd, dst_at, dst_raw);
        fd_close(fd);
        return err;
    }
    if (err < 0)
        return err;
    char dst[MAX_PATH];
    err = link_dst(dst_at, dst_raw, dst);
    if (err < 0)
        return err;
    // Pre-trim copies for inotify; see generic_openat.
    char guest_src[MAX_PATH], guest_dst[MAX_PATH];
    strcpy(guest_src, src);
    strcpy(guest_dst, dst);
    int mflags;
    struct mount *mount = find_mount_and_trim_path_flags(src, &mflags);
    int dst_mflags;
    struct mount *dst_mount = find_mount_and_trim_path_flags(dst, &dst_mflags);
    if (mount == NULL || dst_mount == NULL) {
        if (mount != NULL)
            mount_release(mount);
        if (dst_mount != NULL)
            mount_release(dst_mount);
        return _ENOENT;
    }
    if (mount_flags_readonly(mflags) || mount_flags_readonly(dst_mflags)) {
        mount_release(mount);
        mount_release(dst_mount);
        return _EROFS;
    }
    // Serialize against generic_openat/generic_mkdirat/etc. on the same path:
    // see the names_lock comment in fs/inode.h for why fakefs needs this
    // (a mutating fs op is a real-host-op + SQLite-metadata-update pair that
    // isn't atomic against a concurrent one of these on its own).
    bool fs_blocks = mount->fs->may_block; // see generic_openat
    struct statbuf src_stat;
    if (mount == dst_mount && landlock_limits_files() && mount->fs->stat(mount, src, &src_stat) >= 0) {
        err = landlock_refusal(landlock_check_refer(guest_src, &src_stat, guest_dst, NULL, false, false),
                mount, dst, true);
        if (err < 0) {
            mount_release(mount);
            mount_release(dst_mount);
            return err;
        }
    }
    if (!fs_blocks)
        write_lock(&names_lock);
    if (mount != dst_mount)
        err = _EXDEV;
    else if (sysctl_get(&sysctl_protected_hardlinks) && (err = link_source_check(mount, src, dst)) < 0)
        ;
    else if (mount->fs->link == NULL || (file_flags(mount, src, NULL) & (FILE_IMMUTABLE_ | FILE_APPEND_)))
        err = _EPERM;
    else
        err = mount->fs->link(mount, src, dst);
    if (!fs_blocks)
        write_unlock(&names_lock);
    mount_release(mount);
    mount_release(dst_mount);
    if (err >= 0) {
        notify_linked(guest_src, guest_dst);
    }
    return err;
}

// Linux's may_delete(), less the write permission on the directory: the flags of both,
// and check_sticky(): in a directory with the sticky bit set (S_ISVTX,
// as /tmp has), you may only remove or rename an entry if you own the entry,
// own the directory, or are privileged. Without this a world-writable /tmp is
// not safe -- any user can delete anyone else's files.
static int removal_check(struct mount *mount, const char *path, struct statbuf *entry_stat) {
    if (file_flags(mount, path, NULL) & (FILE_IMMUTABLE_ | FILE_APPEND_))
        return _EPERM;
    bool over_sticky = capable_wrt_inode(entry_stat, CAP_FOWNER_);
    if (over_sticky && !file_flags_in_use())
        return 0;
    // Derive the parent from the already mount-trimmed path; the entry and its
    // parent are necessarily on the same mount.
    char parent[MAX_PATH];
    strcpy(parent, path);
    char *slash = strrchr(parent, '/');
    // The mount root is spelled "" -- what find_mount_and_trim_path leaves for
    // a path that IS the mount point -- not "/". Asking for "/" made the stat
    // below return ENOENT, so the check bailed and allowed the unlink: any
    // user could delete another's files sitting directly in the root of a
    // sticky mount, while entries one level deeper were correctly refused.
    // Both spellings of "no directory part" mean the mount root, because a
    // trimmed path may or may not keep its leading slash depending on the
    // mount's point_len.
    if (slash == NULL || slash == parent)
        parent[0] = '\0';
    else
        *slash = '\0';
    if (file_flags(mount, parent, NULL) & FILE_APPEND_)
        return _EPERM;
    if (over_sticky)
        return 0;
    struct statbuf dir_stat;
    if (mount->fs->stat(mount, parent, &dir_stat) < 0)
        return 0;
    if (!(dir_stat.mode & S_ISVTX_))
        return 0;
    if (current->fsuid == entry_stat->uid)
        return 0;
    if (current->fsuid == dir_stat.uid)
        return 0;
    return _EPERM;
}

int generic_unlinkat(struct fd *at, const char *path_raw) {
    // Linux: unlink(".") is EISDIR, not a permission failure. Same ordering
    // point as the create family -- after the parent walk (path_parent_walk),
    // before the parent's permissions.
    if (path_final_dot(path_raw) != 0) {
        int walk = path_parent_walk(at, path_raw);
        return walk < 0 ? walk : _EISDIR;
    }
    char path[MAX_PATH];
    int err = path_normalize(at, path_raw, path,
            N_SYMLINK_NOFOLLOW | N_PARENT_ONLY | N_PARENT_DIR_WRITE |
            N_REMOVE_ENOENT_FIRST | N_SLASH_UNLINK);
    if (err < 0)
        return err;
    char guest_path[MAX_PATH]; // pre-trim path for inotify; see generic_openat
    strcpy(guest_path, path);
    int mflags;
    struct mount *mount = find_mount_and_trim_path_flags(path, &mflags);
    if (mount == NULL)
        return _ENOENT;
    if (mount_flags_readonly(mflags)) {
        mount_release(mount);
        return _EROFS;
    }
    // See the names_lock comment in fs/inode.h: this serializes the
    // stat-check + unlink pair against a concurrent open(O_CREAT)/mkdir/etc.
    // on the same path, so fakefs's real-op + metadata-update pair can't
    // interleave with another one and leave the metadata mismatched with
    // what's actually on the host filesystem.
    bool fs_blocks = mount->fs->may_block; // see generic_openat
    err = landlock_refusal(landlock_check_parent(guest_path, LANDLOCK_FS_REMOVE_FILE_), mount, path, false);
    if (err < 0) {
        mount_release(mount);
        return err;
    }
    fanotify_going(guest_path);
    if (!fs_blocks)
        write_lock(&names_lock);
    // Linux reports EISDIR for unlink of a directory. Enforce it here so the
    // host's own errno (EPERM on Darwin/iOS hosts) does not leak to the guest.
    struct statbuf ust;
    bool have_ust = mount->fs->stat(mount, path, &ust) >= 0;
    if (have_ust && S_ISDIR(ust.mode)) {
        if (!fs_blocks)
            write_unlock(&names_lock);
        mount_release(mount);
        return _EISDIR;
    }
    if (have_ust) {
        err = removal_check(mount, path, &ust);
        if (err < 0) {
            if (!fs_blocks)
                write_unlock(&names_lock);
            mount_release(mount);
            return err;
        }
    }
    err = _EPERM;
    if (mount->fs->unlink)
        err = mount->fs->unlink(mount, path);
    if (!fs_blocks)
        write_unlock(&names_lock);
    mount_release(mount);
    if (err >= 0)
        notify_deleted(guest_path, false, have_ust ? &ust : NULL);
    return err;
}

// The part of a rename that is the filesystem's, with both names judged:
// under names_lock unless the filesystem may block. *done stays false when
// both are one file already, which is no change to tell anyone of.
static int rename_in_mount(struct mount *mount, const char *src, const char *dst, int flags, bool *is_dir, bool *dst_is_dir, bool *done) {
    const struct fs_ops *fs = mount->fs;
    struct statbuf stat, dst_stat;
    int err = fs->stat(mount, src, &stat);
    bool have_src = err >= 0;
    bool have_dst = fs->stat(mount, dst, &dst_stat) >= 0;
    if ((flags & RENAME_NOREPLACE_) && have_dst)
        return have_src ? _EEXIST : err;
    // Without flags the filesystem says what is wrong with a missing source.
    if (flags & (RENAME_EXCHANGE_ | RENAME_WHITEOUT_)) {
        if (!have_src)
            return err;
        if ((flags & RENAME_EXCHANGE_) && !have_dst)
            return _ENOENT;
        if ((flags & RENAME_EXCHANGE_) ? fs->exchange == NULL : !fs->leaves_whiteouts)
            return _EINVAL;
    }
    // Two names of one file: nothing is done, and both stay.
    if (have_src && have_dst && stat.dev == dst_stat.dev && stat.inode == dst_stat.inode &&
            ((flags & RENAME_EXCHANGE_) || stat.nlink > 1 || strcmp(src, dst) == 0))
        return 0;
    if (have_src) {
        *is_dir = S_ISDIR(stat.mode);
        // Rename removes the source entry from its parent, and replaces the
        // destination if it exists, so its check applies to both.
        if ((err = removal_check(mount, src, &stat)) < 0)
            return err;
    }
    if (have_dst) {
        *dst_is_dir = S_ISDIR(dst_stat.mode);
        if ((err = removal_check(mount, dst, &dst_stat)) < 0)
            return err;
    }
    if (flags & RENAME_EXCHANGE_) {
        size_t src_len = strlen(src), dst_len = strlen(dst);
        if ((strncmp(dst, src, src_len) == 0 && dst[src_len] == '/') ||
                (strncmp(src, dst, dst_len) == 0 && src[dst_len] == '/'))
            return _EINVAL;
        err = fs->exchange(mount, src, dst);
    } else {
        err = fs->rename(mount, src, dst);
        if (err >= 0 && (flags & RENAME_WHITEOUT_)) {
            err = fs->mknod(mount, src, S_IFCHR, 0);
            if (err < 0 && !have_dst)
                fs->rename(mount, dst, src);
        }
    }
    *done = err >= 0;
    return err;
}

int generic_renameat(struct fd *src_at, const char *src_raw, struct fd *dst_at, const char *dst_raw, int flags) {
    if (flags & ~(RENAME_NOREPLACE_ | RENAME_EXCHANGE_ | RENAME_WHITEOUT_))
        return _EINVAL;
    if ((flags & RENAME_EXCHANGE_) && (flags & (RENAME_NOREPLACE_ | RENAME_WHITEOUT_)))
        return _EINVAL;
    // Linux answers EBUSY when either operand ends in "." or "..", rather than
    // the create family's EEXIST. Same ordering point: do_renameat2() runs
    // filename_parentat() on BOTH operands before it looks at either one's
    // last_type, so a dotty operand whose parent cannot be walked reports the
    // walk's error. Source first, then destination, which is Linux's order.
    if (path_final_dot(src_raw) != 0 || path_final_dot(dst_raw) != 0) {
        // BOTH parents, even the operand that is not the dotty one: measured,
        // rename("dir/.", "missing/x") is ENOENT and not EBUSY.
        int walk = path_parent_walk(src_at, src_raw);
        if (walk >= 0)
            walk = path_parent_walk(dst_at, dst_raw);
        return walk < 0 ? walk : _EBUSY;
    }
    // A trailing slash on EITHER name asks for a directory, and do_renameat2()
    // spends both of them on the SOURCE's type:
    //
    //     /* unless the source is a directory trailing slashes give -ENOTDIR */
    //     if (!d_is_dir(old_dentry)) {
    //             error = -ENOTDIR;
    //             if (old_last.name[old_last.len])
    //                     goto exit5;
    //             if (!(flags & RENAME_EXCHANGE) && new_last.name[new_last.len])
    //                     goto exit5;
    //     }
    //
    // So rename("file/", x) and rename(file, "anything/") are both ENOTDIR --
    // even when the destination IS a directory, where the same call without
    // the slash is EISDIR -- while a directory source spends the slash on
    // nothing at all and rename("dir/", "gone/") simply succeeds. AOK honoured
    // neither slash: it renamed "file/" and it CREATED "gone/", so a guest
    // asking to move something onto a directory got a new plain file instead.
    //
    // The rule reads the type of a name the slash need not be on, so it cannot
    // live in either path_normalize() call. Here it can still be given Linux's
    // order: after both parent walks, after the source must exist, after
    // RENAME_NOREPLACE's EEXIST (measured: renameat2(file, "dir/", NOREPLACE)
    // is EEXIST, and only a destination that is NOT there reaches ENOTDIR) --
    // and before either parent's write permission, which vfs_rename() asks for
    // afterwards, so rename("unwritable/f/", x) is ENOTDIR and not EACCES.
    if (path_trailing_slash(src_raw) || path_trailing_slash(dst_raw)) {
        int walk = path_parent_walk(src_at, src_raw);
        if (walk >= 0)
            walk = path_parent_walk(dst_at, dst_raw);
        if (walk < 0)
            return walk;
        struct statbuf src_stat;
        int err = path_lookup_final(src_at, src_raw, &src_stat);
        if (err < 0)
            return err;     // a source that is not there is ENOENT, as always
        struct statbuf dst_stat;
        if ((flags & RENAME_NOREPLACE_) &&
                path_lookup_final(dst_at, dst_raw, &dst_stat) >= 0)
            return _EEXIST;
        // An exchange asks each name for its own slash only.
        if (flags & RENAME_EXCHANGE_) {
            if ((err = path_lookup_final(dst_at, dst_raw, &dst_stat)) < 0)
                return err;
            if (!S_ISDIR(dst_stat.mode) && path_trailing_slash(dst_raw))
                return _ENOTDIR;
        }
        if (!S_ISDIR(src_stat.mode) && (path_trailing_slash(src_raw) || !(flags & RENAME_EXCHANGE_)))
            return _ENOTDIR;
    }
    char src[MAX_PATH];
    // Linux requires write+exec on both the source and destination parent
    // directories for rename (removing the entry from one, adding it to the
    // other), not just the destination.
    // ENOENT-first on the SOURCE only: a source that is not there is ENOENT
    // even from an unwritable parent, while a destination that is not there is
    // the ordinary case and leaves the permission error standing.
    int err = path_normalize(src_at, src_raw, src,
            N_SYMLINK_NOFOLLOW | N_PARENT_ONLY | N_PARENT_DIR_WRITE | N_REMOVE_ENOENT_FIRST);
    if (err < 0)
        return err;
    char dst[MAX_PATH];
    err = path_normalize(dst_at, dst_raw, dst, N_SYMLINK_NOFOLLOW | N_PARENT_ONLY | N_PARENT_DIR_WRITE);
    if (err < 0)
        return err;
    if (contains_mount_point(src) || ((flags & RENAME_EXCHANGE_) && contains_mount_point(dst)))
        return _EBUSY;
    char guest_src[MAX_PATH], guest_dst[MAX_PATH]; // pre-trim paths for inotify
    strcpy(guest_src, src);
    strcpy(guest_dst, dst);
    int mflags;
    struct mount *mount = find_mount_and_trim_path_flags(src, &mflags);
    int dst_mflags;
    struct mount *dst_mount = find_mount_and_trim_path_flags(dst, &dst_mflags);
    if (mount == NULL || dst_mount == NULL) {
        if (mount != NULL)
            mount_release(mount);
        if (dst_mount != NULL)
            mount_release(dst_mount);
        return _ENOENT;
    }
    if (mount_flags_readonly(mflags) || mount_flags_readonly(dst_mflags)) {
        mount_release(mount);
        mount_release(dst_mount);
        return _EROFS;
    }
    struct statbuf src_stat, dst_stat;
    if (mount == dst_mount && landlock_limits_files() && mount->fs->stat(mount, src, &src_stat) >= 0) {
        bool dst_there = mount->fs->stat(mount, dst, &dst_stat) >= 0;
        // An exchange with nothing is ENOENT, and says so below.
        if (dst_there || !(flags & RENAME_EXCHANGE_)) {
            err = landlock_check_refer(guest_src, &src_stat, guest_dst, dst_there ? &dst_stat : NULL,
                    true, (flags & RENAME_EXCHANGE_) != 0);
            if (err < 0) {
                mount_release(mount);
                mount_release(dst_mount);
                return err;
            }
        }
    }
    // What the new name is taken from, for whoever is watching that file.
    struct statbuf lost;
    bool have_lost = false;
    if ((inotify_has_instances() || fanotify_watching()) && !(flags & RENAME_EXCHANGE_)) {
        have_lost = mount == dst_mount && mount_stat_known(mount, dst, &lost) >= 0;
        fanotify_going(guest_dst);
    }
    // See the names_lock comment in fs/inode.h: serialize the
    // stat-check(s) + rename pair against a concurrent open(O_CREAT)/mkdir/
    // unlink/etc. on either path.
    bool fs_blocks = mount->fs->may_block; // see generic_openat
    if (!fs_blocks)
        write_lock(&names_lock);
    bool is_dir = false, dst_is_dir = false, done = false;
    if (mount != dst_mount)
        err = _EXDEV;
    else if (mount->fs->rename == NULL)
        err = _EPERM;
    else
        err = rename_in_mount(mount, src, dst, flags, &is_dir, &dst_is_dir, &done);
    if (!fs_blocks)
        write_unlock(&names_lock);
    mount_release(mount);
    mount_release(dst_mount);
    if (done) {
        if (flags & RENAME_EXCHANGE_)
            notify_exchanged(guest_src, guest_dst, is_dir, dst_is_dir);
        else
            notify_moved(guest_src, guest_dst, is_dir, have_lost ? &lost : NULL);
    }
    return err;
}

int generic_symlinkat(const char *target, struct fd *at, const char *link_raw) {
    char link[MAX_PATH];
    // A final "." or ".." names no creatable entry; Linux reports this from
    // filename_create() before touching the parent's permissions. Doing it the
    // other way round gave a normal user EACCES where root got EEXIST -- see
    // path_final_dot(). It comes after the parent walk, though, which is what
    // path_parent_walk() is for.
    if (path_final_dot(link_raw) != 0) {
        int walk = path_parent_walk(at, link_raw);
        return walk < 0 ? walk : _EEXIST;
    }
    int err = path_normalize(at, link_raw, link, N_SYMLINK_NOFOLLOW | N_PARENT_ONLY | N_PARENT_DIR_WRITE | N_CREATE_EEXIST_FIRST | N_SLASH_NOT_A_DIR);
    if (err < 0)
        return err;
    char guest_path[MAX_PATH]; // pre-trim path for inotify; see generic_openat
    strcpy(guest_path, link);
    int mflags;
    struct mount *mount = find_mount_and_trim_path_flags(link, &mflags);
    if (mount == NULL)
        return _ENOENT;
    if (mount_flags_readonly(mflags)) {
        mount_release(mount);
        return _EROFS;
    }
    // See the names_lock comment in fs/inode.h: serializes the
    // real-symlink-create + metadata-write pair against a concurrent
    // open(O_CREAT)/mkdir/unlink/etc. on the same path.
    bool fs_blocks = mount->fs->may_block; // see generic_openat
    err = landlock_refusal(landlock_check_make(guest_path, S_IFLNK), mount, link, true);
    if (err < 0) {
        mount_release(mount);
        return err;
    }
    if (!fs_blocks)
        write_lock(&names_lock);
    err = _EPERM;
    if (mount->fs->symlink)
        err = mount->fs->symlink(mount, target, link);
    if (!fs_blocks)
        write_unlock(&names_lock);
    mount_release(mount);
    if (err >= 0)
        notify_created(guest_path, false);
    return err;
}

int generic_mknodat(struct fd *at, const char *path_raw, mode_t_ mode, dev_t_ dev) {
    if (S_ISDIR(mode) || S_ISLNK(mode))
        return _EINVAL;
    // After the parent walk, before anything else; see path_parent_walk().
    if (path_final_dot(path_raw) != 0) {
        int walk = path_parent_walk(at, path_raw);
        return walk < 0 ? walk : _EEXIST;
    }
    // A whiteout is no device, so making one takes no privilege (Linux 5.8).
    bool whiteout = S_ISCHR(mode) && dev == 0;
    if (!current_capable(CAP_MKNOD_) && !whiteout && (S_ISBLK(mode) || S_ISCHR(mode)))
        return _EPERM;

    char path[MAX_PATH];
    int err = path_normalize(at, path_raw, path, N_SYMLINK_NOFOLLOW | N_PARENT_ONLY | N_PARENT_DIR_WRITE | N_CREATE_EEXIST_FIRST | N_SLASH_NOT_A_DIR);
    if (err < 0)
        return err;
    char guest_path[MAX_PATH]; // pre-trim path for inotify; see generic_openat
    strcpy(guest_path, path);
    int mflags;
    struct mount *mount = find_mount_and_trim_path_flags(path, &mflags);
    if (mount == NULL)
        return _ENOENT;
    if (mount_flags_readonly(mflags)) {
        mount_release(mount);
        return _EROFS;
    }
    // See the names_lock comment in fs/inode.h: serializes the
    // real-mknod + metadata-write pair against a concurrent
    // open(O_CREAT)/mkdir/unlink/etc. on the same path.
    bool fs_blocks = mount->fs->may_block; // see generic_openat
    err = landlock_refusal(landlock_check_make(guest_path, mode), mount, path, true);
    // The cgroup's say on a device, asked as late: a name that is taken is EEXIST.
    if (err >= 0 && (S_ISBLK(mode) || S_ISCHR(mode)) && !whiteout)
        err = landlock_refusal(cgroup_device_check(S_ISBLK(mode), dev, DEVICE_MKNOD), mount, path, true);
    if (err < 0) {
        mount_release(mount);
        return err;
    }
    if (!fs_blocks)
        write_lock(&names_lock);
    err = _EPERM;
    if (mount->fs->mknod)
        err = mount->fs->mknod(mount, path, mode, dev);
    if (!fs_blocks)
        write_unlock(&names_lock);
    mount_release(mount);
    if (err >= 0)
        notify_created(guest_path, false);
    return err;
}

static int generic_setattrat_checked(struct fd *at, const char *path_raw, struct attr attr,
        bool follow_links, bool check);

int generic_setattrat(struct fd *at, const char *path_raw, struct attr attr, bool follow_links) {
    return generic_setattrat_checked(at, path_raw, attr, follow_links, true);
}

// A file reached through /proc/<pid>/fd/N that has no name left: Linux's walk
// lands on the file itself, where the link's text names nothing, or whatever
// has taken the name since. True with a reference in *fd_out; false for any
// other path, a file its name still leads to included.
static bool procfd_pathless(const char *link, struct fd **fd_out) {
    struct fd *fd;
    int err;
    // (An error is the walk's to report: it asks the same question.)
    if (!procfd_resolve(link, &fd, &err, NULL) || err < 0)
        return false;
    char path[MAX_PATH];
    if (fd->mount == NULL || fd->mount->fs == &procfs || fd_is_opath_link(fd) || fd_is_opath_held(fd) ||
            generic_getpath(fd, path) < 0 || generic_path_names_fd(path, fd)) {
        fd_close(fd);
        return false;
    }
    *fd_out = fd;
    return true;
}

// Only a regular file has a length to set, and Linux says so before it asks
// whether the caller may, or whether the mount is read-only (vfs_truncate).
static int truncate_type_check(mode_t_ mode) {
    return S_ISREG(mode) ? 0 : S_ISDIR(mode) ? _EISDIR : _EINVAL;
}

static int setattr_pathless(struct fd *fd, struct attr attr, bool check) {
    struct statbuf stat = {};
    int err = generic_fstat(fd, &stat);
    if (err >= 0 && attr.type == attr_size)
        err = truncate_type_check(stat.mode);
    if (err >= 0 && mount_flags_readonly(fd->mount_flags))
        err = _EROFS;
    // By its own permissions, not the descriptor's: this was asked by path.
    if (err >= 0 && check)
        err = setattr_check(&stat, &attr, fd->mount, NULL, fd);
    if (err >= 0 && check && attr.type == attr_size && fd->landlock_no_truncate)
        err = _EACCES;
    if (err >= 0)
        err = fd->mount->fs->fsetattr == NULL ? _EPERM : fd->mount->fs->fsetattr(fd, attr);
    if (err >= 0)
        notify_fd_changed(fd, attr.type == attr_size ? FAN_MODIFY_ : FAN_ATTRIB_);
    return err;
}

// See kernel/fs.h: for a change the kernel makes on its own account.
int generic_setattrat_force(struct fd *at, const char *path_raw, struct attr attr, bool follow_links) {
    return generic_setattrat_checked(at, path_raw, attr, follow_links, false);
}

static int setattr_in_mount(struct mount *mount, const char *path, struct attr attr, bool check) {
    struct statbuf stat = {};
    int err = mount->fs->stat(mount, path, &stat);
    // A symlink's mode and size are not for changing, whichever way it was
    // reached.
    if (err >= 0 && S_ISLNK(stat.mode) && (attr.type == attr_mode || attr.type == attr_size))
        return attr.type == attr_mode ? _EOPNOTSUPP : _EINVAL;
    if (err >= 0 && check)
        err = setattr_check(&stat, &attr, mount, path, NULL);
    if (err < 0)
        return err;
    if (mount->fs->setattr == NULL)
        return _EPERM;
    if (attr.type != attr_size || !check)
        return mount->fs->setattr(mount, path, attr);
    // Not under a program that is running.
    struct inode_data *inode = inode_get(mount, stat.inode);
    err = inode_want_write(inode);
    if (err >= 0) {
        err = lease_break(inode, true, true);
        if (err >= 0)
            err = mount->fs->setattr(mount, path, attr);
        inode_done_writing(inode);
    }
    inode_release(inode);
    return err;
}

// fchownat(fd, "", ..., AT_EMPTY_PATH) and the like on an O_PATH symlink fd.
int opath_link_setattr(struct fd *fd, struct attr attr) {
    struct mount *mount = fd->opath_link.mount;
    if (mount_flags_readonly(mount->flags))
        return _EROFS;
    return setattr_in_mount(mount, fd->opath_link.path, attr, true);
}

int opath_link_utime(struct fd *fd, struct timespec atime, struct timespec mtime) {
    struct mount *mount = fd->opath_link.mount;
    if (mount_flags_readonly(mount->flags))
        return _EROFS;
    if (mount->fs->utime == NULL)
        return _EPERM;
    return mount->fs->utime(mount, fd->opath_link.path, atime, mtime, false);
}

static int generic_setattrat_checked(struct fd *at, const char *path_raw, struct attr attr,
        bool follow_links, bool check) {
    char path[MAX_PATH];
    char link[MAX_PATH];
    int err = path_normalize_proc_link(at, path_raw, path, follow_links ? N_SYMLINK_FOLLOW : N_SYMLINK_NOFOLLOW,
            link);
    struct fd *fd;
    if (procfd_pathless(link, &fd)) {
        err = setattr_pathless(fd, attr, check);
        fd_close(fd);
        return err;
    }
    if (err < 0)
        return err;
    char guest_path[MAX_PATH]; // pre-trim path for inotify; see generic_openat
    strcpy(guest_path, path);
    int mflags;
    struct mount *mount = find_mount_and_trim_path_flags(path, &mflags);
    if (mount == NULL)
        return _ENOENT;
    if (attr.type == attr_size) {
        struct statbuf stat;
        err = mount_stat_owner(mount, path, &stat);
        if (err >= 0)
            err = truncate_type_check(stat.mode);
        if (err < 0) {
            mount_release(mount);
            return err;
        }
    }
    if (mount_flags_readonly(mflags)) {
        mount_release(mount);
        return _EROFS;
    }
    if (check && attr.type == attr_size && !(landlock_rights_at(guest_path) & LANDLOCK_FS_TRUNCATE_))
        err = _EACCES;
    else
        err = setattr_in_mount(mount, path, attr, check);
    mount_release(mount);
    if (err >= 0) {
        if (attr.type == attr_size)
            notify_changed(guest_path, FAN_MODIFY_);
        else
            notify_changed(guest_path, FAN_ATTRIB_);
    }
    return err;
}

// chown(path, -1, -1) -- "change neither the owner nor the group". Linux does
// not shortcut it: chown_common() is reached only after the full lookup, so
// every error the resolution can raise is still raised, and only then does it
// find there is no uid and no gid to set. Measured on Linux 6.12, unprivileged
// and as root, 64-bit and -m32 all identical:
//
//   lchown("gone", -1, -1)            ENOENT      chown("file/", -1, -1)  ENOTDIR
//   chown("unsearchable/f", -1, -1)   EACCES      chown("dir/", -1, -1)   0
//   chown("symlink-loop", -1, -1)     ELOOP       chown("dangling", -1, -1) ENOENT
//
// Two things it does NOT do, both measured rather than assumed. There is no
// ownership check -- an unprivileged chown(-1, -1) on a root-owned file
// succeeds, because setattr_prepare() only tests ATTR_UID/ATTR_GID and neither
// is set. And it raises no inotify event, even though it does bump ctime:
// fsnotify_change() maps ATTR_UID/GID/MODE to IN_ATTRIB and a lone ATTR_CTIME
// to nothing. So this is a lookup and nothing else.
//
// Both of those hold for the file this sees, which is one with no setuid bits.
// Stripping them is a mode change, and that brings back the ownership check
// AND the IN_ATTRIB -- but it is not this function's job: the caller decides
// the strip from a stat it takes first, and applies it through the ordinary
// generic_setattrat() afterwards. See chown_privs_to_drop() in kernel/fs.c.
//
// (AOK bumps ctime for no setattr at all -- a plain chown and a chmod both
// leave it alone -- so there is nothing to bump here, and the Linux ctime
// behaviour is a separate gap rather than one this skips.)
int generic_setattrat_nochange(struct fd *at, const char *path_raw, bool follow_links) {
    char path[MAX_PATH];
    char link[MAX_PATH];
    int err = path_normalize_proc_link(at, path_raw, path, follow_links ? N_SYMLINK_FOLLOW : N_SYMLINK_NOFOLLOW,
            link);
    struct fd *fd;
    if (procfd_pathless(link, &fd)) {
        err = mount_flags_readonly(fd->mount_flags) ? _EROFS : 0;
        fd_close(fd);
        return err;
    }
    if (err < 0)
        return err;
    int mflags;
    struct mount *mount = find_mount_and_trim_path_flags(path, &mflags);
    if (mount == NULL)
        return _ENOENT;
    // Linux takes the write reference before it touches the inode, so a
    // read-only mount answers EROFS here too. This keeps the position AOK
    // already gives EROFS for every other setattr rather than inventing a new
    // one; see the note in 562a4eb5 about that ordering.
    if (mount_flags_readonly(mflags)) {
        mount_release(mount);
        return _EROFS;
    }
    // path_normalize() has resolved and vetted every component it walked, but
    // a NOFOLLOW caller's final component is only checked for existence here,
    // which is where lchown("gone", -1, -1) gets its ENOENT.
    struct statbuf stat = {};
    err = mount->fs->stat(mount, path, &stat);
    mount_release(mount);
    return err < 0 ? err : 0;
}

int generic_utime(struct fd *at, const char *path_raw, struct timespec atime, struct timespec mtime, bool follow_links,
        uint32_t told) {
    char path[MAX_PATH], guest_path[MAX_PATH];
    char link[MAX_PATH];
    int err = path_normalize_proc_link(at, path_raw, path, follow_links ? N_SYMLINK_FOLLOW : N_SYMLINK_NOFOLLOW,
            link);
    struct fd *fd;
    if (procfd_pathless(link, &fd)) {
        err = mount_flags_readonly(fd->mount_flags) ? _EROFS :
            fd->mount->fs->futime == NULL ? _EPERM : fd->mount->fs->futime(fd, atime, mtime);
        if (err >= 0 && told != 0)
            notify_fd_changed(fd, told);
        fd_close(fd);
        return err;
    }
    if (err < 0)
        return err;
    strcpy(guest_path, path);
    int mflags;
    struct mount *mount = find_mount_and_trim_path_flags(path, &mflags);
    if (mount == NULL)
        return _ENOENT;
    if (mount_flags_readonly(mflags)) {
        mount_release(mount);
        return _EROFS;
    }
    err = _EPERM;
    if (mount->fs->utime)
        // Followed already, as far as it is to be.
        err = mount->fs->utime(mount, path, atime, mtime, false);
    mount_release(mount);
    if (err >= 0 && told != 0)
        notify_changed(guest_path, told);
    return err;
}

static ssize_t readlinkat_common(struct fd *at, const char *path_raw, char *buf, size_t bufsize,
                                 bool shown) {
    char path[MAX_PATH];
    int err = path_normalize(at, path_raw, path, N_SYMLINK_NOFOLLOW);
    if (err < 0)
        return err;
    int mflags;
    struct mount *mount = find_mount_and_trim_path_flags(path, &mflags);
    if (mount == NULL)
        return _ENOENT;
    err = _EINVAL;
    if (shown && mount->fs == &procfs)
        err = proc_readlink_shown(mount, path, buf, bufsize);
    else if (mount->fs->readlink)
        err = mount->fs->readlink(mount, path, buf, bufsize);
    mount_release(mount);
    return err;
}

ssize_t generic_readlinkat(struct fd *at, const char *path_raw, char *buf, size_t bufsize) {
    return readlinkat_common(at, path_raw, buf, bufsize, false);
}

ssize_t generic_readlinkat_shown(struct fd *at, const char *path_raw, char *buf, size_t bufsize) {
    return readlinkat_common(at, path_raw, buf, bufsize, true);
}

int generic_mkdirat(struct fd *at, const char *path_raw, mode_t_ mode) {
    char path[MAX_PATH];
    // After the parent walk, before anything else; see path_parent_walk().
    if (path_final_dot(path_raw) != 0) {
        int walk = path_parent_walk(at, path_raw);
        return walk < 0 ? walk : _EEXIST;
    }
    // The final component is the name being created and is never followed, so
    // mkdir over an existing (even dangling) symlink reports EEXIST like Linux.
    int err = path_normalize(at, path_raw, path, N_SYMLINK_NOFOLLOW | N_PARENT_ONLY | N_PARENT_DIR_WRITE | N_CREATE_EEXIST_FIRST);
    if (err < 0)
        return err;
    char guest_path[MAX_PATH]; // pre-trim path for inotify; see generic_openat
    strcpy(guest_path, path);
    int mflags;
    struct mount *mount = find_mount_and_trim_path_flags(path, &mflags);
    if (mount == NULL)
        return _ENOENT;
    if (mount_flags_readonly(mflags)) {
        // EXISTENCE BEATS WRITABILITY, as on Linux: mkdir("/proc") is EEXIST
        // and not EROFS, even though procfs is read-only. mkdir -p depends on
        // it -- it walks the ancestors and treats "already there" as done, so
        // an EROFS where Linux says EEXIST stops it on a component it never
        // needed to create.
        //
        // That is what `mkdir -p /AOK/persist/pscal` hit: it failed on /AOK,
        // the read-only aokfs mount, while the directory it actually wanted
        // sits on the writable real-fs mount underneath -- so a plain
        // `mkdir /AOK/persist/pscal` worked and the -p form did not.
        struct statbuf existing;
        int exists = mount->fs->stat(mount, path, &existing);
        mount_release(mount);
        return exists == 0 ? _EEXIST : _EROFS;
    }
    // See the names_lock comment in fs/inode.h: serializes the
    // exists-check + real-mkdir + metadata-write against a concurrent
    // open(O_CREAT)/unlink/mkdir/etc. on the same path.
    bool fs_blocks = mount->fs->may_block; // see generic_openat
    err = landlock_refusal(landlock_check_make(guest_path, S_IFDIR), mount, path, true);
    if (err < 0) {
        mount_release(mount);
        return err;
    }
    if (!fs_blocks)
        write_lock(&names_lock);
    struct statbuf stat;
    err = mount->fs->stat(mount, path, &stat);
    if (err == 0) {
        if (!fs_blocks)
            write_unlock(&names_lock);
        mount_release(mount);
        return _EEXIST;
    }
    if (err < 0 && err != _ENOENT) {
        if (!fs_blocks)
            write_unlock(&names_lock);
        mount_release(mount);
        return err;
    }
    err = _EPERM;
    if (mount->fs->mkdir)
        err = mount->fs->mkdir(mount, path, mode);
    if (!fs_blocks)
        write_unlock(&names_lock);
    mount_release(mount);
    if (err >= 0)
        notify_created(guest_path, true);
    return err;
}

int generic_rmdirat(struct fd *at, const char *path_raw) {
    char path[MAX_PATH];
    // Linux: rmdir(".") is EINVAL and rmdir("..") is ENOTEMPTY. Both are
    // decided before the parent's permissions and after the parent walk, same
    // as the create family -- do_rmdir() reaches its last_type switch only
    // once filename_parentat() has returned. See path_parent_walk().
    int dot = path_final_dot(path_raw);
    if (dot != 0) {
        int walk = path_parent_walk(at, path_raw);
        if (walk < 0)
            return walk;
        return dot == 1 ? _EINVAL : _ENOTEMPTY;
    }
    // rmdir does not follow a final symlink: rmdir("symlink-to-dir") is ENOTDIR.
    int err = path_normalize(at, path_raw, path,
            N_SYMLINK_NOFOLLOW | N_PARENT_ONLY | N_PARENT_DIR_WRITE | N_REMOVE_ENOENT_FIRST);
    if (err < 0)
        return err;
    if (contains_mount_point(path))
        return _EBUSY;
    char guest_path[MAX_PATH]; // pre-trim path for inotify; see generic_openat
    strcpy(guest_path, path);
    int mflags;
    struct mount *mount = find_mount_and_trim_path_flags(path, &mflags);
    if (mount == NULL)
        return _ENOENT;
    if (mount_flags_readonly(mflags)) {
        mount_release(mount);
        return _EROFS;
    }
    // See the names_lock comment in fs/inode.h: serializes the
    // real-rmdir + metadata-update against a concurrent
    // open(O_CREAT)/mkdir/unlink/etc. on the same path.
    bool fs_blocks = mount->fs->may_block; // see generic_openat
    err = landlock_refusal(landlock_check_parent(guest_path, LANDLOCK_FS_REMOVE_DIR_), mount, path, false);
    if (err < 0) {
        mount_release(mount);
        return err;
    }
    fanotify_going(guest_path);
    if (!fs_blocks)
        write_lock(&names_lock);
    struct statbuf dst_stat;
    bool have_dst = mount->fs->stat(mount, path, &dst_stat) >= 0;
    if (have_dst) {
        err = removal_check(mount, path, &dst_stat);
        if (err < 0) {
            if (!fs_blocks)
                write_unlock(&names_lock);
            mount_release(mount);
            return err;
        }
    }
    err = _EPERM;
    if (mount->fs->rmdir)
        err = mount->fs->rmdir(mount, path);
    if (!fs_blocks)
        write_unlock(&names_lock);
    mount_release(mount);
    if (err >= 0)
        notify_deleted(guest_path, true, have_dst ? &dst_stat : NULL);
    return err;
}

int generic_seek(struct fd *fd, off_t_ off, int whence, size_t size) {
    off_t_ new_off = fd->offset;
    if (whence == LSEEK_SET) {
        fd->offset = off;
    } else if (whence == LSEEK_CUR) {
        if (__builtin_add_overflow(new_off, off, &new_off) || new_off < 0)
            return _EINVAL;
        fd->offset = new_off;
    } else if (whence == LSEEK_END) {
        new_off = size + off;
        if (new_off < 0)
            return _EINVAL;
        fd->offset = new_off;
    } else {
        return _EINVAL;
    }
    return 0;
}
