// setxattrat(2), getxattrat(2), listxattrat(2) and removexattrat(2): the calls
// above with a directory descriptor, and with AT_EMPTY_PATH the descriptor
// itself. The value travels in a struct, which leaves room for more.
// Measured on Linux 6.18: tests/manual/xattrat_calls.c.

struct xattr_args_ {
    qword_t value;
    dword_t size;
    dword_t flags;
};

#define XATTR_AT_FLAGS (AT_SYMLINK_NOFOLLOW_ | AT_EMPTY_PATH_)

// What `dfd` and the path name, as every *at call takes them: a NULL path only
// with AT_EMPTY_PATH, and an empty one is then the descriptor -- which may not
// be an O_PATH one -- or, for AT_FDCWD, the working directory.
static int target_from_at(struct xattr_target *t, fd_t dfd, guest_addr_t path_addr,
        dword_t at_flags) {
    target_init(t);
    char path[MAX_PATH] = "";
    if (path_addr != 0 || !(at_flags & AT_EMPTY_PATH_)) {
        int err = user_read_path(path_addr, path, sizeof(path));
        if (err < 0)
            return err;
    }
    if (path[0] == '\0') {
        if (!(at_flags & AT_EMPTY_PATH_))
            return _ENOENT;
        if (dfd == AT_FDCWD_)
            return target_from_path(t, AT_PWD, ".", true);
        struct fd *fd = xattr_fd(dfd);
        return fd == NULL ? _EBADF : target_from_fd(t, fd);
    }
    struct fd *at = at_fd_for_path(dfd, path);
    if (at == NULL)
        return _EBADF;
    return target_from_path(t, at, path, !(at_flags & AT_SYMLINK_NOFOLLOW_));
}

static int xattr_import_args(guest_addr_t addr, qword_t size, struct xattr_args_ *args) {
    return user_read_struct(addr, args, sizeof(*args), sizeof(*args), size);
}

dword_t sys_setxattrat_guest(fd_t dfd, guest_addr_t path_addr, dword_t at_flags,
        guest_addr_t name_addr, guest_addr_t args_addr, qword_t args_size) {
    STRACE("setxattrat(%d, %#llx, %#x, %#llx, %#llx, %llu)", dfd, (unsigned long long) path_addr,
            at_flags, (unsigned long long) name_addr, (unsigned long long) args_addr,
            (unsigned long long) args_size);
    if (at_flags & ~XATTR_AT_FLAGS)
        return _EINVAL;
    struct xattr_args_ args;
    int err = xattr_import_args(args_addr, args_size, &args);
    if (err < 0)
        return err;
    char name[XATTR_NAME_MAX_ + 1];
    void *value;
    err = xattr_import_set(name_addr, args.value, args.size, (int) args.flags, name, &value);
    if (err < 0)
        return err;
    struct xattr_target t;
    err = target_from_at(&t, dfd, path_addr, at_flags);
    if (err >= 0)
        err = (int) setxattr_common(&t, name, value, args.size, (int) args.flags);
    target_release(&t);
    free(value);
    return err;
}

dword_t sys_getxattrat_guest(fd_t dfd, guest_addr_t path_addr, dword_t at_flags,
        guest_addr_t name_addr, guest_addr_t args_addr, qword_t args_size) {
    STRACE("getxattrat(%d, %#llx, %#x, %#llx, %#llx, %llu)", dfd, (unsigned long long) path_addr,
            at_flags, (unsigned long long) name_addr, (unsigned long long) args_addr,
            (unsigned long long) args_size);
    if (at_flags & ~XATTR_AT_FLAGS)
        return _EINVAL;
    struct xattr_args_ args;
    int err = xattr_import_args(args_addr, args_size, &args);
    if (err < 0)
        return err;
    if (args.flags != 0)
        return _EINVAL;
    char name[XATTR_NAME_MAX_ + 1];
    err = xattr_import_name(name_addr, name);
    if (err < 0)
        return err;
    struct xattr_target t;
    err = target_from_at(&t, dfd, path_addr, at_flags);
    dword_t res = err < 0 ? (dword_t) err : getxattr_common(&t, name, args.value, args.size);
    target_release(&t);
    return res;
}

dword_t sys_listxattrat_guest(fd_t dfd, guest_addr_t path_addr, dword_t at_flags,
        guest_addr_t list_addr, qword_t size) {
    STRACE("listxattrat(%d, %#llx, %#x, %#llx, %llu)", dfd, (unsigned long long) path_addr,
            at_flags, (unsigned long long) list_addr, (unsigned long long) size);
    if (at_flags & ~XATTR_AT_FLAGS)
        return _EINVAL;
    struct xattr_target t;
    int err = target_from_at(&t, dfd, path_addr, at_flags);
    dword_t res = err < 0 ? (dword_t) err : listxattr_common(&t, list_addr, size);
    target_release(&t);
    return res;
}

dword_t sys_removexattrat_guest(fd_t dfd, guest_addr_t path_addr, dword_t at_flags,
        guest_addr_t name_addr) {
    STRACE("removexattrat(%d, %#llx, %#x, %#llx)", dfd, (unsigned long long) path_addr,
            at_flags, (unsigned long long) name_addr);
    if (at_flags & ~XATTR_AT_FLAGS)
        return _EINVAL;
    char name[XATTR_NAME_MAX_ + 1];
    int err = xattr_import_name(name_addr, name);
    if (err < 0)
        return err;
    struct xattr_target t;
    err = target_from_at(&t, dfd, path_addr, at_flags);
    if (err >= 0)
        err = do_removexattr(&t, name);
    target_release(&t);
    return err;
}

dword_t sys_setxattrat(fd_t dfd, addr_t path, dword_t at_flags, addr_t name, addr_t args,
        dword_t args_size) {
    return sys_setxattrat_guest(dfd, path, at_flags, name, args, args_size);
}
dword_t sys_getxattrat(fd_t dfd, addr_t path, dword_t at_flags, addr_t name, addr_t args,
        dword_t args_size) {
    return sys_getxattrat_guest(dfd, path, at_flags, name, args, args_size);
}
dword_t sys_listxattrat(fd_t dfd, addr_t path, dword_t at_flags, addr_t list, dword_t size) {
    return sys_listxattrat_guest(dfd, path, at_flags, list, size);
}
dword_t sys_removexattrat(fd_t dfd, addr_t path, dword_t at_flags, addr_t name) {
    return sys_removexattrat_guest(dfd, path, at_flags, name);
}
