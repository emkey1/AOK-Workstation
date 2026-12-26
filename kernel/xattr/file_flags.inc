// A file's flags -- append-only, immutable, no-dump, what lsattr shows and
// chattr sets -- by ioctl (FS_IOC_GETFLAGS, FS_IOC_FSGETXATTR and their setters)
// and, since Linux 6.17, by file_getattr(2) and file_setattr(2).
//
// Reading them says there are none, which is so. Setting one is EOPNOTSUPP:
// nothing here would enforce it, and a chattr +i that succeeded and protected
// nothing would be worse than one that says it cannot. Putting back what was
// read, which is what an archiver does, succeeds.
//
// The errors are tmpfs's, measured on Linux 6.18: tests/manual/file_flags.c.

struct file_attr_ {
    qword_t xflags;
    dword_t extsize;
    dword_t nextents;
    dword_t projid;
    dword_t cowextsize;
};

// FS_IOC_FSGETXATTR's.
struct fsxattr_ {
    dword_t xflags;
    dword_t extsize;
    dword_t nextents;
    dword_t projid;
    dword_t cowextsize;
    byte_t pad[8];
};
static_assert(sizeof(struct fsxattr_) == 28, "struct fsxattr");

// Whether a file is on a filesystem that would keep flags for it.
static bool file_flags_kept(struct mount *mount, mode_t_ mode) {
    if (mount == NULL || !(S_ISREG(mode) || S_ISDIR(mode)))
        return false;
    return mount->fs == &fakefs || mount->fs == &tmpfs || mount->fs == &devtmpfs ||
            mount->fs == &overlayfs;
}

// Whether the caller may set these, and then that there is nothing to set.
static int file_flags_set(const struct xattr_target *t, bool any) {
    if (t->mount_flags & MS_READONLY_)
        return _EROFS;
    if (current->fsuid != t->stat.uid && !capable_wrt_inode(&t->stat, CAP_FOWNER_))
        return _EPERM;
    return any ? _EOPNOTSUPP : 0;
}

static bool fsxattr_any(qword_t xflags, dword_t extsize, dword_t projid, dword_t cowextsize) {
    return xflags != 0 || extsize != 0 || projid != 0 || cowextsize != 0;
}

bool file_flags_ioctl(struct fd *fd, dword_t cmd, guest_addr_t arg, int *res) {
    // The size in the number is that of a long, though the flags are an int.
    const bool is64 = guest_abi_is_64bit(current->abi);
    const dword_t getflags = is64 ? 0x80086601 : 0x80046601;
    const dword_t setflags = is64 ? 0x40086602 : 0x40046602;
    if (cmd != getflags && cmd != setflags && cmd != FS_IOC_FSGETXATTR_ && cmd != FS_IOC_FSSETXATTR_)
        return false;
    if (!file_flags_kept(fd->mount, fd->type)) {
        *res = _ENOTTY;
        return true;
    }
    dword_t flags = 0;
    struct fsxattr_ x = {};
    if (cmd == getflags) {
        *res = user_put(arg, flags) ? _EFAULT : 0;
        return true;
    }
    if (cmd == FS_IOC_FSGETXATTR_) {
        *res = user_put(arg, x) ? _EFAULT : 0;
        return true;
    }
    if (cmd == setflags ? user_get(arg, flags) : user_get(arg, x)) {
        *res = _EFAULT;
        return true;
    }
    struct xattr_target t;
    *res = target_from_fd(&t, fd);
    if (*res >= 0)
        *res = file_flags_set(&t, flags != 0 ||
                fsxattr_any(x.xflags, x.extsize, x.projid, x.cowextsize));
    target_release(&t);
    return true;
}

dword_t sys_file_getattr_guest(fd_t dfd, guest_addr_t path_addr, guest_addr_t attr_addr,
        qword_t size, dword_t at_flags) {
    STRACE("file_getattr(%d, %#llx, %#llx, %llu, %#x)", dfd, (unsigned long long) path_addr,
            (unsigned long long) attr_addr, (unsigned long long) size, at_flags);
    if (at_flags & ~XATTR_AT_FLAGS)
        return _EINVAL;
    if (size > PAGE_SIZE)
        return _E2BIG;
    if (size < sizeof(struct file_attr_))
        return _EINVAL;
    struct xattr_target t;
    int err = target_from_at(&t, dfd, path_addr, at_flags);
    if (err >= 0 && !file_flags_kept(target_mount(&t), t.stat.mode))
        err = _EOPNOTSUPP;
    target_release(&t);
    if (err < 0)
        return err;
    // A longer struct is a later version of it, whose rest is zero.
    char attr[PAGE_SIZE] = {};
    return user_write(attr_addr, attr, (size_t) size) ? _EFAULT : 0;
}

dword_t sys_file_setattr_guest(fd_t dfd, guest_addr_t path_addr, guest_addr_t attr_addr,
        qword_t size, dword_t at_flags) {
    STRACE("file_setattr(%d, %#llx, %#llx, %llu, %#x)", dfd, (unsigned long long) path_addr,
            (unsigned long long) attr_addr, (unsigned long long) size, at_flags);
    if (at_flags & ~XATTR_AT_FLAGS)
        return _EINVAL;
    struct file_attr_ attr;
    int err = user_read_struct(attr_addr, &attr, sizeof(attr), sizeof(attr), size);
    if (err < 0)
        return err;
    struct xattr_target t;
    err = target_from_at(&t, dfd, path_addr, at_flags);
    if (err >= 0 && !file_flags_kept(target_mount(&t), t.stat.mode))
        err = _EOPNOTSUPP;
    if (err >= 0)
        err = file_flags_set(&t,
                fsxattr_any(attr.xflags, attr.extsize, attr.projid, attr.cowextsize));
    target_release(&t);
    return err;
}

dword_t sys_file_getattr(fd_t dfd, addr_t path, addr_t attr, dword_t size, dword_t at_flags) {
    return sys_file_getattr_guest(dfd, path, attr, size, at_flags);
}
dword_t sys_file_setattr(fd_t dfd, addr_t path, addr_t attr, dword_t size, dword_t at_flags) {
    return sys_file_setattr_guest(dfd, path, attr, size, at_flags);
}
