// Part of fs/mount.c, which #includes it here: open_tree, open_tree_attr and fspick.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.
//
// open_tree(2) is a descriptor on a place in the mount tree, and with
// OPEN_TREE_CLONE on a copy of what is mounted there, which is on no tree until
// move_mount(2) puts it somewhere. So it is what fsmount(2) hands back for a
// filesystem that is mounted already, and mount(8) makes a bind of it.
//
// A clone is a bind at a staging point (kernel/fs.h), and the clones of what is
// mounted in it are below that point, all of them detached. The descriptor
// owns the tree: closed with the tree still unplaced, it takes it along
// (mount_tree_dissolve). Measured on Linux 6.18: tests/manual/mount_tree_calls.c.

#define OPEN_TREE_CLONE_ 1
#define OPEN_TREE_CLOEXEC_ O_CLOEXEC_

// Is there an unbindable mount between `mount` and the tree's top, itself
// included? A clone leaves those out. Caller holds mounts_lock.
static bool mount_clone_skips_locked(const struct mount *mount, const struct mount *top,
        const char *base, size_t base_len) {
    const struct mount *above;
    list_for_each_entry(&mounts, above, mounts) {
        if (above->unbindable && (above == mount ||
                (mount_below_locked(above, top, base, base_len) &&
                 mount_point_below(mount->point, above->point, above->point_len))))
            return true;
    }
    return false;
}

// Clone what `named` names to a new staging point, for `staging` and *id_out.
static int mount_tree_clone(const struct mount_named *named, bool recursive, char *staging,
        size_t staging_size, int *id_out) {
    int err = 0;
    size_t count = 0;
    struct mount **subs = NULL;
    lock(&mounts_lock, 0);
    struct mount *holder = mount_by_id_locked(named->mnt_id);
    // One in the caller's tree, or in none yet (Linux's check_mnt and
    // may_copy_tree). Not one that was unmounted, nor an unbindable one.
    if (holder == NULL || holder->lazy_umount || holder->unbindable ||
            !(mount_is_unplaced(holder) || mnt_ns_has_point(mnt_ns_current(), mount_place(holder)))) {
        unlock(&mounts_lock);
        return _EINVAL;
    }
    const char *base = strcmp(named->path, "/") == 0 ? "" : named->path;
    size_t base_len = strlen(base);
    if (base_len < holder->point_len || strncmp(base, holder->point, holder->point_len) != 0) {
        unlock(&mounts_lock);
        return _EINVAL;     // moved since it was looked up
    }

    struct mount *mount;
    size_t n = 0;
    list_for_each_entry(&mounts, mount, mounts)
        n++;
    subs = calloc(n, sizeof(*subs));
    if (subs == NULL)
        err = _ENOMEM;
    // From the end of the list: the shortest point first, and of two at one
    // point the one underneath, so that the copies stack as these do.
    for (struct list *item = mounts.prev; err == 0 && item != &mounts; item = item->prev) {
        mount = list_entry(item, struct mount, mounts);
        if (!mount_below_locked(mount, holder, base, base_len))
            continue;
        if (!recursive) {
            // What is mounted there would be uncovered by a copy without it.
            if (mount->locked)
                err = _EINVAL;
        } else if (!mount_clone_skips_locked(mount, holder, base, base_len)) {
            subs[count++] = mount;
        }
    }

    mount_staging_point(staging, staging_size);
    struct mount *top = NULL;
    if (err == 0) {
        top = mount_clone_at_locked(holder, staging);
        err = top == NULL ? _ENOMEM : 0;
    }
    if (err == 0) {
        top->detached = true;
        top->shared_id = holder->shared_id;
        top->master_id = holder->master_id;
        top->locked_flags = holder->locked_flags;
        *id_out = top->id;
        // It shows the named directory, not the whole of the mount, and is
        // listed as mount(2)'s bind is: from the path it was made of.
        char prefix[MAX_PATH];
        int len = snprintf(prefix, sizeof(prefix), "%s%s", mount_fs_prefix(holder),
                base + holder->point_len);
        char *shown = strdup(prefix);
        char *source = mount_is_unplaced(holder) || mount_is_covered(holder) ? NULL : strdup(base);
        if (len < 0 || (size_t) len >= sizeof(prefix)) {
            err = _ENAMETOOLONG;
            free(shown);
        } else if (shown == NULL) {
            err = _ENOMEM;
        } else {
            free((void *) top->bind_prefix);
            top->bind_prefix = shown;
        }
        if (source != NULL) {
            free((void *) top->source);
            free((void *) top->display_source);
            top->source = source;
            top->display_source = NULL;
        }
    }
    for (size_t i = 0; err == 0 && i < count; i++) {
        char point[MAX_PATH];
        int len = snprintf(point, sizeof(point), "%s%s", staging, subs[i]->point + base_len);
        struct mount *copy = NULL;
        if (len < 0 || (size_t) len >= sizeof(point))
            err = _ENAMETOOLONG;
        else if ((copy = mount_clone_at_locked(subs[i], point)) == NULL)
            err = _ENOMEM;
        if (copy == NULL)
            break;
        copy->detached = true;
        copy->shared_id = subs[i]->shared_id;
        copy->master_id = subs[i]->master_id;
        copy->locked = subs[i]->locked;
        copy->locked_flags = subs[i]->locked_flags;
    }
    if (err < 0 && top != NULL)
        mount_tree_dissolve_locked(top);
    unlock(&mounts_lock);
    free(subs);
    return err;
}

static struct fd *open_tree_clone(fd_t dfd, const char *path, dword_t flags) {
    struct mount_named named;
    int err = mount_name(dfd, path, flags, &named);
    if (err < 0)
        return ERR_PTR(err);
    char staging[MAX_PATH];
    int id;
    err = mount_tree_clone(&named, (flags & AT_RECURSIVE_) != 0, staging, sizeof(staging), &id);
    if (err < 0)
        return ERR_PTR(err);
    // (O_NOFOLLOW: a clone of a symlink is that symlink.)
    struct fd *fd = generic_open_realroot(staging, O_PATH_ | O_NOFOLLOW_, 0);
    if (IS_ERR(fd)) {
        mount_tree_dissolve(id);
        return fd;
    }
    fd->flags = O_PATH_;
    fd->owned_mount = id;
    return fd;
}

// Without OPEN_TREE_CLONE it is an open with O_PATH.
static struct fd *open_tree_plain(fd_t dfd, const char *path, dword_t flags) {
    if (path[0] == '\0' && !(flags & AT_EMPTY_PATH_))
        return ERR_PTR(_ENOENT);
    struct fd *at = at_fd_for_path(dfd, path);
    if (at == NULL)
        return ERR_PTR(_EBADF);
    if (path[0] != '\0')
        return generic_openat(at, path,
                O_PATH_ | ((flags & AT_SYMLINK_NOFOLLOW_) ? O_NOFOLLOW_ : 0), 0);
    if (at == AT_PWD)
        return generic_openat(AT_PWD, ".", O_PATH_, 0);
    return generic_opath_of(at, O_PATH_);
}

static fd_t open_tree(fd_t dfd, guest_addr_t path_addr, dword_t flags, bool with_attr,
        guest_addr_t attr_addr, qword_t attr_size) {
    if (flags & ~(OPEN_TREE_CLONE_ | OPEN_TREE_CLOEXEC_ | AT_EMPTY_PATH_ | AT_NO_AUTOMOUNT_ |
                AT_RECURSIVE_ | AT_SYMLINK_NOFOLLOW_))
        return _EINVAL;
    if ((flags & (AT_RECURSIVE_ | OPEN_TREE_CLONE_)) == AT_RECURSIVE_)
        return _EINVAL;
    if ((flags & OPEN_TREE_CLONE_) && !current_may_mount())
        return _EPERM;
    char path[MAX_PATH];
    int err = mount_read_path(path_addr, (flags & AT_EMPTY_PATH_) != 0, path);
    if (err < 0)
        return err;
    struct fd *fd = (flags & OPEN_TREE_CLONE_) ? open_tree_clone(dfd, path, flags) :
        open_tree_plain(dfd, path, flags);
    if (IS_ERR(fd))
        return PTR_ERR(fd);
    if (with_attr && (attr_addr != 0 || attr_size != 0)) {
        struct mount_change change;
        err = attr_addr == 0 ? _EINVAL : mount_change_read(attr_addr, attr_size, &change);
        if (err >= 0 && !change.nothing)
            err = !fd->mnt_root ? _EINVAL :
                mount_change_apply(fd->mnt_id, (flags & AT_RECURSIVE_) != 0, &change);
        if (err < 0) {
            fd_close(fd);
            return err;
        }
    }
    return f_install(fd, (flags & OPEN_TREE_CLOEXEC_) ? O_CLOEXEC_ : 0);
}

fd_t sys_open_tree_guest(fd_t dfd, guest_addr_t path_addr, dword_t flags) {
    STRACE("open_tree(%d, %#llx, %#x)", dfd, (unsigned long long) path_addr, flags);
    return open_tree(dfd, path_addr, flags, false, 0, 0);
}
fd_t sys_open_tree(fd_t dfd, addr_t path_addr, dword_t flags) {
    return sys_open_tree_guest(dfd, path_addr, flags);
}

fd_t sys_open_tree_attr_guest(fd_t dfd, guest_addr_t path_addr, dword_t flags,
        guest_addr_t attr_addr, qword_t size) {
    STRACE("open_tree_attr(%d, %#llx, %#x, %#llx, %llu)", dfd, (unsigned long long) path_addr,
            flags, (unsigned long long) attr_addr, (unsigned long long) size);
    return open_tree(dfd, path_addr, flags, true, attr_addr, size);
}
fd_t sys_open_tree_attr(fd_t dfd, addr_t path_addr, dword_t flags, addr_t attr_addr, dword_t size) {
    return sys_open_tree_attr_guest(dfd, path_addr, flags, attr_addr, size);
}

// ---- fspick -----------------------------------------------------------------
//
// The configuration context of a filesystem that is mounted already, to change
// it with fsconfig(2): mount(8)'s remount.

#define FSPICK_CLOEXEC_ 1
#define FSPICK_SYMLINK_NOFOLLOW_ 2
#define FSPICK_NO_AUTOMOUNT_ 4
#define FSPICK_EMPTY_PATH_ 8

fd_t sys_fspick_guest(fd_t dfd, guest_addr_t path_addr, dword_t flags) {
    if (!current_may_mount())
        return _EPERM;
    STRACE("fspick(%d, %#llx, %#x)", dfd, (unsigned long long) path_addr, flags);
    if (flags & ~(FSPICK_CLOEXEC_ | FSPICK_SYMLINK_NOFOLLOW_ | FSPICK_NO_AUTOMOUNT_ |
                FSPICK_EMPTY_PATH_))
        return _EINVAL;
    char path[MAX_PATH];
    int err = mount_read_path(path_addr, (flags & FSPICK_EMPTY_PATH_) != 0, path);
    if (err < 0)
        return err;
    struct mount_named named;
    err = mount_name(dfd, path, ((flags & FSPICK_SYMLINK_NOFOLLOW_) ? AT_SYMLINK_NOFOLLOW_ : 0) |
            ((flags & FSPICK_EMPTY_PATH_) ? AT_EMPTY_PATH_ : 0), &named);
    if (err < 0)
        return err;
    if (!named.root)
        return _EINVAL;
    struct fscontext_data *data = calloc(1, sizeof(*data));
    if (data == NULL)
        return _ENOMEM;
    lock(&mounts_lock, 0);
    struct mount *mount = mount_by_id_locked(named.mnt_id);
    if (mount != NULL)
        data->fs = mount_sb(mount)->fs;
    unlock(&mounts_lock);
    if (data->fs == NULL) {
        free(data);
        return _EINVAL;
    }
    // Made, and mounted: neither can be done to it again.
    data->created = data->mounted = true;
    data->mount_id = named.mnt_id;
    struct fd *fd = adhoc_fd_create(&fscontext_ops);
    if (fd == NULL) {
        free(data);
        return _ENOMEM;
    }
    fd->data = data;
    return f_install(fd, (flags & FSPICK_CLOEXEC_) ? O_CLOEXEC_ : 0);
}
fd_t sys_fspick(fd_t dfd, addr_t path_addr, dword_t flags) {
    return sys_fspick_guest(dfd, path_addr, flags);
}
