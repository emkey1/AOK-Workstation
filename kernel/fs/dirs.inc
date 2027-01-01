// Part of kernel/fs.c, which #includes it here: the working directory, chroot, umask, statfs, flock.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

// Shared prefix-matching step for fs_rebase_path_to_root and
// fs_rebase_readlink_path: computes fs's chroot root path and, if `path`
// lies under it, rewrites `path` in place to the root-relative form (root
// itself -> "/"). Returns 1 if rebased, 0 if `path` is outside the root (or
// the caller isn't chrooted at all, in which case `path` is left untouched
// and the two callers' "outside the root" handling never triggers), or a
// negative errno on failure to resolve the root's own path.
static int fs_try_rebase_path(struct fs_info *fs, char *path) {
    char root_path[MAX_PATH + 1];
    int root_err = fs_root_path(fs, root_path);
    if (root_err < 0)
        return root_err;
    if (strcmp(root_path, "/") == 0)
        return 1; // un-chrooted: nothing to rebase, path is already correct

    size_t root_len = strlen(root_path);
    if (strcmp(path, root_path) == 0) {
        strcpy(path, "/");
        return 1;
    }
    if (strncmp(path, root_path, root_len) == 0 && path[root_len] == '/') {
        memmove(path, path + root_len, strlen(path + root_len) + 1);
        return 1;
    }
    return 0;
}

int fs_root_path(struct fs_info *fs, char *out) {
    lock(&fs->lock, 0);
    struct fd *root = fs->root != NULL ? fd_retain(fs->root) : NULL;
    unlock(&fs->lock);
    if (root == NULL) {
        strcpy(out, "/");
        return 0;
    }
    int err = generic_getpath(root, out);
    fd_close(root);
    return err;
}

// Rebase a mount-absolute path (as returned by generic_getpath) to be
// relative to `fs`'s chroot root, matching Linux getcwd(2) semantics: the
// root's own path becomes "/", a path under the root has the root prefix
// stripped, and a path outside the root entirely (unreachable, e.g. chroot
// without a following chdir) is ENOENT. Mutates `path` in place; the result
// is always <= the input length.
int fs_rebase_path_to_root(struct fs_info *fs, char *path) {
    int rebased = fs_try_rebase_path(fs, path);
    if (rebased < 0)
        return rebased;
    return rebased ? 0 : _ENOENT;
}

// The WALKABLE text of a /proc/*/{cwd,root,exe,fd/N} link, for a path walk
// that goes through one: AOK re-walks the string .readlink() returns (see
// __path_normalize in fs/path.c) where Linux jumps straight to the file. A
// path under the caller's root is rebased to it. One outside it is prefixed
// with "(unreachable)", which no walk can resolve: walked as it is, the
// global path would name whatever that path means INSIDE the chroot, a
// different file. (Failing the readlink outright instead, as
// fs_rebase_path_to_root does, broke opening another process's
// /proc/<pid>/exe from inside a chroot: the open walks this text.) What
// readlink(2) is SHOWN is fs_rebase_shown_link_path, below.
int fs_rebase_readlink_path(struct fs_info *fs, char *path) {
    int rebased = fs_try_rebase_path(fs, path);
    if (rebased < 0)
        return rebased;
    if (rebased)
        return 0;
    static const char prefix[] = "(unreachable)";
    size_t path_len = strlen(path);
    if (sizeof(prefix) - 1 + path_len >= MAX_PATH)
        return _ENAMETOOLONG;
    memmove(path + sizeof(prefix) - 1, path, path_len + 1);
    memcpy(path, prefix, sizeof(prefix) - 1);
    return 0;
}

// The text readlink(2) of a /proc/*/{cwd,root,exe,fd/N} link is SHOWN: Linux's
// d_path() against the caller's root. A path under the root is rebased to it;
// one outside it is printed from the global root with no marker at all (the
// "(unreachable)" prefix is getcwd(2)'s, not d_path's); and a name that is not
// a path -- "socket:[N]", "pipe:[N]", "anon_inode:[...]" -- is printed as it
// is. Measured on Linux 6.12 in a chroot: "/etc/hostname", "/usr",
// "/memfd:crl (deleted)" and "socket:[12054799]" for descriptors opened
// before the chroot.
int fs_rebase_shown_link_path(struct fs_info *fs, char *path) {
    if (path[0] != '/')
        return 0;
    int rebased = fs_try_rebase_path(fs, path);
    return rebased < 0 ? rebased : 0;
}

static dword_t sys_getcwd_common(guest_addr_t buf_addr, dword_t size) {
    STRACE("getcwd(%#x, %#x)", buf_addr, size);
    // Held, not locked across the call: the path of a cwd in a detached mount
    // asks for the root, under this same lock.
    lock(&current->fs->lock, 0);
    struct fd *wd = fd_retain(current->fs->pwd);
    unlock(&current->fs->lock);
    char pwd[MAX_PATH + 1];
    bool unreachable;
    int err = generic_getpath_shown(wd, pwd, &unreachable);
    // A cwd that has been removed has no path: Linux's getcwd is ENOENT for
    // it (d_unlinked), where AOK gave the name it had -- which another
    // directory may have taken since.
    if (err >= 0 && !unreachable && !generic_path_names_fd(pwd, wd))
        err = _ENOENT;
    fd_close(wd);
    if (err < 0)
        return err;
    // A cwd in a lazily unmounted mount is under no root at all. Linux hands
    // back "(unreachable)/..." and glibc and musl both turn that into ENOENT,
    // the answer a cwd outside the chroot already gets below.
    if (unreachable)
        return _ENOENT;

    int rebase_err = fs_rebase_path_to_root(current->fs, pwd);
    if (rebase_err < 0)
        return rebase_err;

    size_t pwd_len = strlen(pwd);
    if (pwd_len + 1 > size)
        return _ERANGE;
    size = pwd_len + 1;
    STRACE(" \"%.*s\"", size, pwd);
    dword_t res = size;

    // Bolt: We can pass the stack-allocated buffer directly to user_write
    // instead of allocating, copying, and freeing a temporary heap buffer.
    if (user_write(buf_addr, pwd, size))
        res = _EFAULT;
    return res;
}
dword_t sys_getcwd_guest(guest_addr_t buf_addr, dword_t size) {
    return sys_getcwd_common(buf_addr, size);
}
dword_t sys_getcwd(addr_t buf_addr, dword_t size) {
    return sys_getcwd_common(buf_addr, size);
}

static struct fd *open_dir(const char *path) {
    struct statbuf stat;
    int err = generic_statat(AT_PWD, path, &stat, 0);
    if (err < 0)
        return ERR_PTR(err);
    if (!(stat.mode & S_IFDIR))
        return ERR_PTR(_ENOTDIR);

    // chdir() and chroot() need SEARCH permission on the directory, not read:
    // Linux's SYSCALL_DEFINE1(chdir) does path_permission(MAY_EXEC) and
    // nothing else. Opening it O_RDONLY asked for read as well, so an ordinary
    // user could not cd into a 0711 directory -- the standard shape for a home
    // directory or a shared drop-box, where traversal is granted and listing
    // is not. `cd /some/0711/dir` simply failed with Permission denied.
    //
    // Checked here against the stat we already have, so the open below is only
    // asked for the descriptor. A directory nobody may search still fails: the
    // check is real, just the right one.
    err = access_check_at(&stat, AC_X | AC_ASKED, AT_PWD, path, true);
    if (err < 0)
        return ERR_PTR(err);

    return generic_open(path, O_RDONLY_ | O_DIRECTORY_ | O_NOACCESS_CHECK_, 0);
}

void fs_chdir(struct fs_info *fs, struct fd *fd) {
    lock(&fs->lock, 0);
    struct fd *old = fs->pwd;
    fs->pwd = fd;
    unlock(&fs->lock);
    // Not under it: the close can emit an inotify event, whose path is found
    // from the root in this same fs_info, and drops a mount.
    fd_close(old);
}

static dword_t sys_chdir_common(guest_addr_t path_addr) {
    char path[MAX_PATH];
    int path_err = user_read_path(path_addr, path, sizeof(path));
    if (path_err)
        return path_err;
    STRACE("chdir(\"%s\")", path);

    struct fd *dir = open_dir(path);
    if (IS_ERR(dir))
        return PTR_ERR(dir);
    fs_chdir(current->fs, dir);
    return 0;
}
dword_t sys_chdir_guest(guest_addr_t path_addr) {
    return sys_chdir_common(path_addr);
}
dword_t sys_chdir(addr_t path_addr) {
    return sys_chdir_common(path_addr);
}

dword_t sys_fchdir(fd_t f) {
    STRACE("fchdir(%d)", f);
    struct fd *dir = f_get(f);
    if (dir == NULL)
        return _EBADF;
    // Linux fchdir() requires the fd to be a directory; a non-directory (e.g. a
    // socket, as stress-ng --sockabuse's fd-abuse sweep does) returns ENOTDIR
    // without touching the cwd. The path-based chdir already enforces this via
    // open_dir(); fchdir must match. Skipping the check pinned the fd as
    // current->fs->pwd (fs_chdir retains it), so closing a listening socket
    // never freed the real host socket -- the port stayed EADDRINUSE and the
    // sockabuse retry loop spun for minutes.
    if (!S_ISDIR(dir->type))
        return _ENOTDIR;
    // Search permission, as chdir needs: a directory can be open that may not be
    // gone into.
    struct statbuf stat;
    int err = generic_fstat(dir, &stat);
    if (err >= 0)
        err = access_check_file(&stat, AC_X | AC_ASKED, dir->mount, NULL, dir);
    if (err < 0)
        return err;
    dir->refcount++;
    fs_chdir(current->fs, dir);
    return 0;
}

static dword_t sys_chroot_common(guest_addr_t path_addr) {
    char path[MAX_PATH];
    int path_err = user_read_path(path_addr, path, sizeof(path));
    if (path_err)
        return path_err;
    STRACE("chroot(\"%s\")", path);

    // What is wrong with the directory is said first, as on Linux.
    struct fd *dir = open_dir(path);
    if (IS_ERR(dir))
        return PTR_ERR(dir);
    // Linux requires CAP_SYS_CHROOT. Without this an unprivileged process could
    // chroot itself, which is both unlike Linux and a way to escape a directory
    // restriction rather than enter one. In the caller's own user namespace,
    // as Linux asks it: root of a sandbox may (nix's build sandbox does), and
    // gains nothing over the machine by it -- a set-id program whose owner
    // the namespace does not map runs as nobody special (kernel/exec.c), and
    // a chrooted process can make no further user namespace.
    if (!ns_capable(current_user_ns(), CAP_SYS_CHROOT_)) {
        fd_close(dir);
        return _EPERM;
    }
    lock(&current->fs->lock, 0);
    struct fd *old = current->fs->root;
    current->fs->root = dir;
    unlock(&current->fs->lock);
    fd_close(old);  // not under it, as in fs_chdir
    return 0;
}
// open_dir, for kernel code that sets a task's root or cwd itself
// (kernel/foreign_exec.c): the same search-permission rule as chdir.
struct fd *fs_open_dir(const char *path) {
    return open_dir(path);
}

dword_t sys_chroot_guest(guest_addr_t path_addr) {
    return sys_chroot_common(path_addr);
}
dword_t sys_chroot(addr_t path_addr) {
    return sys_chroot_common(path_addr);
}

dword_t sys_umask(dword_t mask) {
    STRACE("umask(0%o)", mask);
    struct fs_info *fs = current->fs;
    lock(&fs->lock, 0);
    mode_t_ old_umask = fs->umask;
    fs->umask = ((mode_t_) mask) & 0777;
    unlock(&fs->lock);
    return old_umask;
}

int mount_statfs(struct mount *mount, struct statfsbuf *stat) {
    // A bind carries no backing of its own: do_bind_mount copies the origin's
    // fs but leaves root_fd -1 and data NULL, so running that fs's statfs
    // against the bind hands realfs/fakefs an fstatvfs(-1) -- EBADF, i.e.
    // `df /mnt/x` on a bind of any fakefs or realfs path. (tmpfs hid it: its
    // statfs needs no backing.) Report the origin's superblock, which is also
    // what Linux reports for a bind. bind_origin is immutable for the bind's
    // life and always a real mount -- do_bind_mount resolves its source through
    // find_mount_and_trim_path, which already collapses a bind-of-a-bind -- and
    // the caller's reference on the bind keeps the origin's alive, so a single
    // deref needs no lock.
    int flags = mount->flags;
    if (mount->bind_origin != NULL)
        mount = mount->bind_origin;
    int err = 0;
    if (mount->fs->statfs)
        err = mount->fs->statfs(mount, stat);
    if (stat->type == 0)
        stat->type = mount->fs->magic;
    // Which filesystem it is, and never 0: fanotify's events say it to match.
    if (stat->fsid == 0)
        stat->fsid = mount_dev(mount);
    // What a filesystem with no size of its own says, as Linux's simple_statfs.
    if (stat->bsize == 0)
        stat->bsize = 4096;
    if (stat->frsize == 0)
        stat->frsize = stat->bsize;
    if (stat->namelen == 0)
        stat->namelen = MAX_NAME - 1;
    // How it is mounted: the bind's own settings, not the origin's. statvfs(3)
    // answers with these, and takes 0x20 (ST_VALID) as the sign that it may.
    stat->flags = 0x20 | (flags & (MS_READONLY_ | MS_NOSUID_ | MS_NODEV_ | MS_NOEXEC_ | MS_NOATIME_ | MS_NODIRATIME_));
    if (!(flags & (MS_NOATIME_ | MS_STRICTATIME_)))
        stat->flags |= 0x1000; // ST_RELATIME
    return err;
}

// statfs asks which filesystem a path is on, so it follows the final symlink
// -- a link to /proc reports procfs, not the filesystem the link itself lives
// on -- and the path has to exist. Neither was true: resolution used
// N_SYMLINK_NOFOLLOW, and path_normalize does not require the last component
// to be there (which is right for open(O_CREAT) and wrong here). So
// `df /no/such/file` printed a filesystem and exited 0.
static int statfs_resolve(const char *path_raw, char *path) {
    // Existence is checked against the RAW path, not the normalized one: a
    // normalized "/" is the empty string here, which generic_statat rejects,
    // so checking the output instead made `df /` report ENOENT.
    struct statbuf stat;
    int err = generic_statat(AT_PWD, path_raw, &stat, 0);
    if (err < 0)
        return err;
    return path_normalize(AT_PWD, path_raw, path, N_SYMLINK_FOLLOW);
}

// The mount a descriptor is on, as statfs is to describe it: the bind it was
// opened through, whose settings are its own, and not the origin that has the
// files (fd->mount). Every mount of a mount namespace is a bind. crun starts
// itself again from a read-only one, and knows that it has by ST_RDONLY here:
// told the origin's settings, it started itself again for ever.
static struct mount *fd_statfs_mount(struct fd *fd) {
    if (fd_is_opath_link(fd))
        return opath_link_get_mount(fd);
    return fd->bind_mount != NULL ? fd->bind_mount : fd->mount;
}

// `fd` is the descriptor asked about, NULL when it was a path: the anonymous
// ones share a mount and are on filesystems of their own.
static int mount_or_fd_statfs(struct mount *mount, struct fd *fd, struct statfsbuf *buf) {
    if (fd != NULL && !fd_is_opath_link(fd))
        buf->type = adhoc_statfs_type(fd);
    return mount_statfs(mount, buf);
}

// A path that ends at a /proc link to what has no path ("pipe:[12]",
// "net:[4026531840]") is about that, not about /proc; and one that ends at a
// link to a file is about that file, on the mount it was opened on, which the
// link's text need not lead to (it may be gone). A descriptor of it, or NULL
// when the path is any other; *fd is what mount_or_fd_statfs is to be told.
static struct fd *statfs_held(const char *path_raw, struct mount **mount, struct fd **fd) {
    *fd = NULL;
    if ((*mount)->fs != &procfs) {
        char path[MAX_PATH], link[MAX_PATH];
        if (path_normalize_proc_link(AT_PWD, path_raw, path, N_SYMLINK_FOLLOW, link) < 0 ||
                !proc_link_names_file(link))
            return NULL;
    }
    struct fd *held = generic_open(path_raw, O_PATH_, 0);
    if (IS_ERR(held))
        return NULL;
    struct fd *target = fd_is_opath_held(held) ? fd_opath_held_target(held) : held;
    struct mount *on = target->mount == NULL ? NULL : fd_statfs_mount(target);
    if (on == NULL || on == *mount) {
        fd_close(held);
        return NULL;
    }
    mount_retain(on);
    mount_release(*mount);
    *mount = on;
    *fd = target;
    return held;
}

static int_t statfs_mount(struct mount *mount, struct fd *fd, addr_t buf_addr) {
    struct statfsbuf buf = {};
    int err = mount_or_fd_statfs(mount, fd, &buf);
    if (err < 0)
        return err;
    struct statfs_ out_buf = {
        .type = buf.type,
        .bsize = buf.bsize,
        .blocks = buf.blocks,
        .bfree = buf.bfree,
        .bavail = buf.bavail,
        .files = buf.files,
        .ffree = buf.ffree,
        .fsid = buf.fsid,
        .namelen = buf.namelen,
        .frsize = buf.frsize,
        .flags = buf.flags,
    };
    if (user_put(buf_addr, out_buf))
        return _EFAULT;
    return 0;
}

static int_t statfs_mount_amd64(struct mount *mount, struct fd *fd, guest_addr_t buf_addr) {
    struct statfsbuf buf = {};
    int err = mount_or_fd_statfs(mount, fd, &buf);
    if (err < 0)
        return err;
    struct amd64_statfs_ out_buf = {
        .type = buf.type,
        .bsize = buf.bsize,
        .blocks = buf.blocks,
        .bfree = buf.bfree,
        .bavail = buf.bavail,
        .files = buf.files,
        .ffree = buf.ffree,
        .fsid = buf.fsid,
        .namelen = buf.namelen,
        .frsize = buf.frsize,
        .flags = buf.flags,
    };
    if (user_put(buf_addr, out_buf))
        return _EFAULT;
    return 0;
}

static int_t statfs64_mount(struct mount *mount, struct fd *fd, addr_t buf_addr) {
    struct statfsbuf buf = {};
    int err = mount_or_fd_statfs(mount, fd, &buf);
    if (err < 0)
        return err;
    struct statfs64_ out_buf = {
        .type = buf.type,
        .bsize = buf.bsize,
        .blocks = buf.blocks,
        .bfree = buf.bfree,
        .bavail = buf.bavail,
        .files = buf.files,
        .ffree = buf.ffree,
        .fsid = buf.fsid,
        .namelen = buf.namelen,
        .frsize = buf.frsize,
        .flags = buf.flags,
    };
    if (user_put(buf_addr, out_buf))
        return _EFAULT;
    return 0;
}

dword_t sys_statfs(addr_t path_addr, addr_t buf_addr) {
    char path_raw[MAX_PATH];
    int path_err = user_read_path(path_addr, path_raw, sizeof(path_raw));
    if (path_err)
        return path_err;
    STRACE("statfs(\"%s\", %#x)", path_raw, buf_addr);
    char path[MAX_PATH];
    int err = statfs_resolve(path_raw, path);
    if (err < 0)
        return err;
    struct mount *mount = mount_find(path);
    if (mount == NULL)
        return _ENOENT;
    struct fd *fd, *held = statfs_held(path_raw, &mount, &fd);
    err = statfs_mount(mount, fd, buf_addr);
    mount_release(mount);
    if (held != NULL)
        fd_close(held);
    return err;
}

// ustat(2): what statfs says of the filesystem on a device, given by number.
dword_t sys_ustat(dword_t dev, addr_t buf_addr) {
    STRACE("ustat(%#x, %#x)", dev, buf_addr);
    struct mount *mount, *found = NULL;
    lock(&mounts_lock, 0);
    list_for_each_entry(&mounts, mount, mounts) {
        if (!mount->detached && mount_dev(mount) == dev) {
            found = mount;
            found->refcount++; // (mount_retain takes this lock)
            break;
        }
    }
    unlock(&mounts_lock);
    if (found == NULL)
        return _EINVAL;
    struct statfsbuf stat = {};
    int err = mount_statfs(found, &stat);
    mount_release(found);
    if (err < 0)
        return err;
    struct {
        sdword_t free;
        dword_t inodes;
        char name[6], pack[6];
    } out = {.free = (sdword_t) stat.bfree, .inodes = (dword_t) stat.ffree};
    return user_put(buf_addr, out) ? _EFAULT : 0;
}

static dword_t sys_statfs_amd64_common(guest_addr_t path_addr, guest_addr_t buf_addr) {
    char path_raw[MAX_PATH];
    int path_err = user_read_path(path_addr, path_raw, sizeof(path_raw));
    if (path_err)
        return path_err;
    STRACE("statfs_amd64(\"%s\", %#x)", path_raw, buf_addr);
    char path[MAX_PATH];
    int err = statfs_resolve(path_raw, path);
    if (err < 0)
        return err;
    struct mount *mount = mount_find(path);
    if (mount == NULL)
        return _ENOENT;
    struct fd *fd, *held = statfs_held(path_raw, &mount, &fd);
    err = statfs_mount_amd64(mount, fd, buf_addr);
    mount_release(mount);
    if (held != NULL)
        fd_close(held);
    return err;
}
dword_t sys_statfs_amd64_guest(guest_addr_t path_addr, guest_addr_t buf_addr) {
    return sys_statfs_amd64_common(path_addr, buf_addr);
}
dword_t sys_statfs_amd64(addr_t path_addr, addr_t buf_addr) {
    return sys_statfs_amd64_common(path_addr, buf_addr);
}

dword_t sys_statfs64(addr_t path_addr, dword_t buf_size, addr_t buf_addr) {
    char path_raw[MAX_PATH];
    int path_err = user_read_path(path_addr, path_raw, sizeof(path_raw));
    if (path_err)
        return path_err;
    STRACE("statfs64(\"%s\", %d, %#x)", path_raw, buf_size, buf_addr);
    if (buf_size != sizeof(struct statfs64_))
        return _EINVAL;
    char path[MAX_PATH];
    int err = statfs_resolve(path_raw, path);
    if (err < 0)
        return err;
    struct mount *mount = mount_find(path);
    if (mount == NULL)
        return _ENOENT;
    struct fd *fd, *held = statfs_held(path_raw, &mount, &fd);
    err = statfs64_mount(mount, fd, buf_addr);
    mount_release(mount);
    if (held != NULL)
        fd_close(held);
    return err;
}

// The descriptor fstatfs is about: an O_PATH handle's is what it holds.
static struct fd *fstatfs_fd(fd_t f) {
    struct fd *fd = f_get(f);
    return fd != NULL && fd_is_opath_held(fd) ? fd_opath_held_target(fd) : fd;
}

dword_t sys_fstatfs(fd_t f, addr_t buf_addr) {
    struct fd *fd = fstatfs_fd(f);
    if (fd == NULL)
        return _EBADF;
    return statfs_mount(fd_statfs_mount(fd), fd, buf_addr);
}

dword_t sys_fstatfs_amd64_guest(fd_t f, guest_addr_t buf_addr) {
    struct fd *fd = fstatfs_fd(f);
    if (fd == NULL)
        return _EBADF;
    return statfs_mount_amd64(fd_statfs_mount(fd), fd, buf_addr);
}
dword_t sys_fstatfs_amd64(fd_t f, addr_t buf_addr) {
    return sys_fstatfs_amd64_guest(f, buf_addr);
}

dword_t sys_fstatfs64(fd_t f, dword_t buf_size, addr_t buf_addr) {
    if (buf_size != sizeof(struct statfs64_))
        return _EINVAL;
    struct fd *fd = fstatfs_fd(f);
    if (fd == NULL)
        return _EBADF;
    return statfs64_mount(fd_statfs_mount(fd), fd, buf_addr);
}

dword_t sys_flock(fd_t f, dword_t operation) {
    // f_get_retain, not f_get: flock_lock() below can sleep indefinitely
    // waiting for the lock, and the struct fd is recorded as the lock's OWNER.
    // Without a reference a concurrent close() frees it mid-wait, and the lock
    // is then granted and filed under a dangling pointer -- nothing can ever
    // match it again, so it is held forever: not by a later close, not by
    // LOCK_UN from a new fd, not by process exit. sys_fcntl_common already
    // does this; flock was the odd one out. Linux's fdget/fput give the same
    // guarantee.
    struct fd *fd = f_get_retain(f);
    if (fd == NULL)
        return _EBADF;
    // (An O_PATH descriptor is no open file to lock: see f_get_io.)
    if (fd->flags & O_PATH_) {
        fd_close(fd);
        return _EBADF;
    }
    dword_t err;
    if (fd->inode != NULL) {
        err = flock_lock(fd, operation);
    } else if (fd->mount->fs->flock == NULL) {
        // TODO: POSIX doesn't allow flock to fail in this way. The check is
        // here because a segfault is worse.
        err = _EBADF;
    } else {
        err = fd->mount->fs->flock(fd, operation);
    }
    fd_close(fd);
    return (dword_t) signal_restart_or_eintr((int_t) err);   // SA_RESTART
}

// The two sentinels utimensat(2) puts in tv_nsec. Nothing below this function
// understands them, so they have to be resolved here: passed through, the
// sentinel is written as a literal nanosecond count, and UTIME_OMIT -- whose
// whole job is to leave a timestamp alone -- instead set it to 1970-01-01
// 00:00:01 (1073741822ns carried into 1s). That is what `touch -m`, `cp -p`,
// tar and rsync all use to preserve the timestamp they are not setting.
#define UTIME_NOW_  0x3fffffff
#define UTIME_OMIT_ 0x3ffffffe
