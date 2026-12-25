// Part of fs/mount.c, which #includes it here: the new mount API -- fsopen, fsconfig, fsmount, mount_setattr, move_mount.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

static int fscontext_close(struct fd *fd) {
    free(fd->data);
    return 0;
}

static struct fd_ops fscontext_ops = {
    .name = "fscontext",
    .anon_inode_class = "[fscontext]",
    .close = fscontext_close,
    .poll = poll_default_mask,  // Linux's DEFAULT_POLLMASK (fs/poll.h)
    .epoll_refuses = true,      // and no poll operation: epoll_ctl is EPERM
};

#define FSOPEN_CLOEXEC_ 1

fd_t sys_fsopen_guest(guest_addr_t fsname_addr, dword_t flags) {
    // Linux requires CAP_SYS_ADMIN for every door into the mount table.
    // The app's own boot-time mounts go through do_mount() directly and are
    // unaffected; this gate is only on the guest syscall path.
    if (!current_may_mount())
        return _EPERM;
    char fsname[100] = "";
    if (user_read_string(fsname_addr, fsname, sizeof(fsname)))
        return _EFAULT;
    STRACE("fsopen(\"%s\", %#x)", fsname, flags);
    if (flags & ~FSOPEN_CLOEXEC_)
        return _EINVAL;

    const struct fs_ops *fs = NULL;
    for (size_t i = 0; i < sizeof(filesystems) / sizeof(filesystems[0]); i++) {
        if (filesystems[i] != NULL && strcmp(filesystems[i]->name, fsname) == 0) {
            fs = filesystems[i];
            break;
        }
    }
    bool is_binfmt = fs == NULL && strcmp(fsname, "binfmt_misc") == 0;
    if (fs == NULL && !is_binfmt)
        return _ENODEV;
    // As for mount(2): see fs_type_unprivileged_ok.
    if (!current_capable(CAP_SYS_ADMIN_) && !fs_type_unprivileged_ok(fsname))
        return _EPERM;

    struct fscontext_data *data = malloc(sizeof(struct fscontext_data));
    if (data == NULL)
        return _ENOMEM;
    *data = (struct fscontext_data) {.fs = fs, .binfmt_misc = is_binfmt};
    struct fd *fd = adhoc_fd_create(&fscontext_ops);
    if (fd == NULL) {
        free(data);
        return _ENOMEM;
    }
    fd->data = data;
    return f_install(fd, (flags & FSOPEN_CLOEXEC_) ? O_CLOEXEC_ : 0);
}

fd_t sys_fsopen(addr_t fsname_addr, dword_t flags) {
    return sys_fsopen_guest(fsname_addr, flags);
}

#define FSCONFIG_SET_FLAG_ 0
#define FSCONFIG_SET_STRING_ 1
#define FSCONFIG_SET_BINARY_ 2
#define FSCONFIG_SET_PATH_ 3
#define FSCONFIG_SET_PATH_EMPTY_ 4
#define FSCONFIG_SET_FD_ 5
#define FSCONFIG_CMD_CREATE_ 6
#define FSCONFIG_CMD_RECONFIGURE_ 7
#define FSCONFIG_CMD_CREATE_EXCL_ 8

// Append one option to the context's string; EINVAL when it will not fit.
static int fscontext_add_option(struct fscontext_data *data, const char *key, const char *value) {
    size_t at = strlen(data->options);
    int n = snprintf(data->options + at, sizeof(data->options) - at, "%s%s%s%s",
            at != 0 ? "," : "", key, value != NULL ? "=" : "", value != NULL ? value : "");
    if (n < 0 || (size_t) n >= sizeof(data->options) - at) {
        data->options[at] = '\0';
        return _EINVAL;
    }
    return 0;
}

// Option-name vocabularies for fsconfig().
//
// An unknown option has to be REFUSED, not swallowed. systemd decides whether a
// filesystem supports an option by asking (mount_option_supported() in
// src/basic/mountpoint-util.c), and it opens with a canary: FSCONFIG_SET_FD with
// the key "adefinitelynotexistingmountoption". A kernel whose fsconfig never
// fails is exactly what that canary is looking for, and finding one makes
// systemd give up on the whole question with EAGAIN -- "FSCONFIG_SET_FD worked
// unexpectedly for '%s', whoa!". That is where an openSUSE guest's "Unable to
// determine whether tmpfs supports 'usrquota' mount option, assuming not:
// Resource temporarily unavailable" came from, and the cgroupfs
// 'memory_hugetlb_accounting' one beside it.
//
// This is a check on the option's NAME, not a claim that AOK implements its
// effect -- AOK still models only "ro", and everything else here is accepted and
// ignored exactly as before. The vocabulary is the one a stock Linux build of
// the same filesystem parses, which is the question the caller is really asking:
// "would a kernel reject this spelling?". So size= and mode= on tmpfs still
// work, which systemd's own tmpfs setup needs, while usrquota (a CONFIG_TMPFS_
// QUOTA option, refused on a stock kernel -- measured on Linux 6.12) and
// outright nonsense are refused.
//
// A filesystem with no vocabulary here stays permissive. That keeps AOK's own
// filesystems (realfs, aokfs, fakefs, binfmt_misc) exactly as they were, so the
// tightening reaches only the filesystems whose real option sets are written
// down below.
static const char *const fsopt_generic[] = {
    "ro", "rw", "sync", "dirsync", "nosuid", "nodev", "noexec", "noatime",
    "nodiratime", "relatime", "strictatime", "lazytime", "silent", "source",
    NULL,
};
static const char *const fsopt_tmpfs[] = {
    "size", "nr_blocks", "nr_inodes", "mode", "uid", "gid", "huge", "mpol",
    "noswap", NULL,
};
static const char *const fsopt_proc[] = {"hidepid", "gid", "subset", NULL};
static const char *const fsopt_sysfs[] = {NULL};
static const char *const fsopt_devpts[] = {
    "uid", "gid", "mode", "ptmxmode", "newinstance", "max", NULL,
};
static const char *const fsopt_cgroup2[] = {
    "nsdelegate", "favordynmods", "memory_localevents", "memory_recursiveprot",
    "memory_hugetlb_accounting", "pids_localevents", NULL,
};
static const char *const fsopt_cgroup[] = {
    "none", "all", "noprefix", "xattr", "release_agent", "name",
    "clone_children", "cpu", "cpuacct", "cpuset", "memory", "devices",
    "freezer", "net_cls", "net_prio", "blkio", "perf_event", "hugetlb",
    "pids", "rdma", "misc", NULL,
};
static const char *const fsopt_overlay[] = {
    "lowerdir", "upperdir", "workdir", "default_permissions", "index",
    "metacopy", "xattr", "uuid", "volatile", "nodirsync", "userxattr", NULL,
};
static const char *const fsopt_fuse[] = {
    "fd", "rootmode", "user_id", "group_id", "default_permissions",
    "allow_other", "max_read", "blksize", NULL,
};

static const char *const fsopt_overlay[] = {
    "lowerdir", "lowerdir+", "upperdir", "workdir", "default_permissions",
    "redirect_dir", "index", "uuid", "nfs_export", "userxattr", "xino",
    "metacopy", "verity", "volatile", NULL,
};

static const struct {
    const char *fs;
    const char *const *names;
} fsopt_vocab[] = {
    {"tmpfs", fsopt_tmpfs},
    {"devtmpfs", fsopt_tmpfs},   // a devtmpfs IS a tmpfs
    {"proc", fsopt_proc},
    {"sysfs", fsopt_sysfs},
    {"devpts", fsopt_devpts},
    {"cgroup2", fsopt_cgroup2},
    {"cgroup", fsopt_cgroup},
    {"overlay", fsopt_overlay},
    {"fuse", fsopt_fuse},
    {"overlay", fsopt_overlay},
};

static bool fsopt_listed(const char *const *names, const char *key) {
    for (size_t i = 0; names[i] != NULL; i++)
        if (strcmp(names[i], key) == 0)
            return true;
    return false;
}

// True when this option name is one the filesystem would parse. Permissive for
// anything with no vocabulary, and for an empty key (a caller asking nothing).
static bool fscontext_option_known(const struct fscontext_data *data, const char *key) {
    if (key[0] == '\0')
        return true;
    if (fsopt_listed(fsopt_generic, key))
        return true;
    if (data->fs == NULL || data->fs->name == NULL)
        return true;  // binfmt_misc and anything else without a table
    for (size_t i = 0; i < sizeof(fsopt_vocab) / sizeof(fsopt_vocab[0]); i++) {
        if (strcmp(fsopt_vocab[i].fs, data->fs->name) != 0)
            continue;
        // The fuse vocabulary also covers the fuseblk spelling, which shares it.
        return fsopt_listed(fsopt_vocab[i].names, key);
    }
    return true;  // no vocabulary written down for this filesystem
}

dword_t sys_fsconfig_guest(fd_t f, dword_t cmd, guest_addr_t key_addr, guest_addr_t value_addr, int_t aux) {
    char key[100] = "";
    if (key_addr != 0 && user_read_string(key_addr, key, sizeof(key)))
        return _EFAULT;
    STRACE("fsconfig(%d, %u, \"%s\", %#llx, %d)", f, cmd, key,
            (unsigned long long) value_addr, aux);

    struct fd *fd = f_get(f);
    if (fd == NULL)
        return _EBADF;
    if (fd->ops != &fscontext_ops)
        return _EINVAL;
    struct fscontext_data *data = fd->data;

    switch (cmd) {
        case FSCONFIG_SET_FLAG_:
        case FSCONFIG_SET_STRING_: {
            // A name this filesystem would not parse is refused, the way Linux
            // refuses it; see fscontext_option_known.
            if (!fscontext_option_known(data, key))
                return _EINVAL;
            char value[256] = "";
            if (cmd == FSCONFIG_SET_STRING_) {
                if (value_addr == 0)
                    return _EINVAL;
                if (user_read_string(value_addr, value, sizeof(value)))
                    return _EFAULT;
            }
            if (strcmp(key, "ro") == 0 || strcmp(key, "rw") == 0) {
                data->readonly = key[1] == 'o';
                return 0;
            }
            if (strcmp(key, "source") == 0) {
                snprintf(data->source, sizeof(data->source), "%s", value);
                return 0;
            }
            if (data->fs == &overlayfs && cmd == FSCONFIG_SET_STRING_) {
                // A directory is looked for as it is named (a list of them,
                // lowerdir, only at the end).
                if (strcmp(key, "lowerdir+") == 0 || strcmp(key, "upperdir") == 0 || strcmp(key, "workdir") == 0) {
                    struct statbuf stat;
                    int err = strchr(value, '\\') != NULL ? 0 : generic_statat(AT_PWD, value, &stat, true);
                    if (err < 0)
                        return err;
                }
                char escaped[2 * sizeof(value)];
                if (!overlay_escape_option(key, value, escaped, sizeof(escaped)))
                    return _EINVAL;
                return fscontext_add_option(data, key, escaped);
            }
            // Everything else reaches the filesystem the way mount(2)'s option
            // string does, at FSCONFIG_CMD_CREATE or _RECONFIGURE. These were
            // accepted and dropped: `mount -t tmpfs -o size=5m` -- which
            // util-linux does through this API unless a flag like noexec sends
            // it back to mount(2) -- made a tmpfs with no size limit at all.
            return fscontext_add_option(data, key,
                    cmd == FSCONFIG_SET_STRING_ ? value : NULL);
        }
        case FSCONFIG_SET_BINARY_:
        case FSCONFIG_SET_PATH_:
        case FSCONFIG_SET_PATH_EMPTY_:
        case FSCONFIG_SET_FD_:
            // AOK has no parameter of any of these kinds -- no filesystem here
            // takes a blob, a path or a descriptor through fsconfig -- so every
            // key is an unknown one, which is EINVAL. Linux answers the same for
            // a filesystem with no such parameter, and systemd's
            // mount_option_supported() canary reads exactly this: it wants
            // EINVAL here to conclude the filesystem is converted to the new
            // mount API and its later answers can be believed.
            return _EINVAL;
        case FSCONFIG_CMD_CREATE_:
        case FSCONFIG_CMD_CREATE_EXCL_: {
            // Every superblock here is new, so the exclusive form is the same.
            if (data->created)
                return _EBUSY;
            mount_staging_point(data->point, sizeof(data->point));
            if (data->binfmt_misc) {
                // Nothing to stage. This is where Linux's fs_context creates
                // the superblock, and for binfmt_misc creating it IS the whole
                // effect -- `register` and `status` come into being. move_mount
                // then has nothing left to do but name where it already is.
                binfmt_misc_set_mounted(true);
                proc_mountinfo_notify_changed();
                data->created = true;
                return 0;
            }
            // No directory to make: MOUNT_STAGING_DIR is on no filesystem
            // (kernel/fs.h). This used to mkdir a 0700 /.ish-fsmount in the
            // guest's root, which failed on a read-only one.
            // (Looks up paths, so before the lock.)
            if (data->fs == &overlayfs) {
                int prepared = overlay_prepare(data->options, false);
                if (prepared < 0)
                    return prepared;
            }
            lock(&mounts_lock, 0);
            // With no "source", Linux's /proc/mounts says "none".
            int err = do_mount(data->fs, data->source[0] != '\0' ? data->source : "none",
                    data->point, data->options, data->readonly ? MS_READONLY_ : 0);
            if (err >= 0) {
                // Detached until move_mount places it; see struct mount.
                struct mount *staged = mount_at_point_locked(data->point);
                if (staged != NULL) {
                    staged->detached = true;
                    data->mount_id = staged->id;
                }
            }
            unlock(&mounts_lock);
            overlay_prepare_drop();
            if (err < 0)
                return err;
            data->created = true;
            // Consumed: what is set from here on is for a reconfigure.
            data->options[0] = '\0';
            proc_mountinfo_notify_changed();
            return 0;
        }
        case FSCONFIG_CMD_RECONFIGURE_: {
            if (!data->created)
                return _EINVAL;
            lock(&mounts_lock, 0);
            struct mount *mount;
            bool found = false;
            int err = 0;
            list_for_each_entry(&mounts, mount, mounts) {
                if (mount->id == data->mount_id) {
                    // (The context may have been handed to someone else.)
                    if (!mount_sb_admin(mount)) {
                        err = _EPERM;
                        found = true;
                        break;
                    }
                    if (mount->fs == &overlayfs && !data->readonly && !overlay_is_writable(mount))
                        err = _EROFS;
                    else if (mount->fs->remount != NULL && data->options[0] != '\0')
                        err = mount->fs->remount(mount, data->options);
                    if (err == 0)
                        mount->flags = (mount->flags & ~MS_READONLY_) |
                            (data->readonly ? MS_READONLY_ : 0);
                    found = true;
                    break;
                }
            }
            unlock(&mounts_lock);
            if (err < 0)
                return err;
            data->options[0] = '\0';
            if (found)
                proc_mountinfo_notify_changed();
            return found ? 0 : _EINVAL;
        }
        default:
            return 0; // lenient: unrecognized cmd accepted as a no-op
    }
}

dword_t sys_fsconfig(fd_t f, dword_t cmd, addr_t key_addr, addr_t value_addr, int_t aux) {
    return sys_fsconfig_guest(f, cmd, key_addr, value_addr, aux);
}

#define FSMOUNT_CLOEXEC_ 0x1
#define MOUNT_ATTR_RDONLY_ 0x1
#define MOUNT_ATTR_NOSUID_ 0x2
#define MOUNT_ATTR_NODEV_ 0x4
#define MOUNT_ATTR_NOEXEC_ 0x8
#define MOUNT_ATTR__ATIME_ 0x70
#define MOUNT_ATTR_RELATIME_ 0x0
#define MOUNT_ATTR_NOATIME_ 0x10
#define MOUNT_ATTR_STRICTATIME_ 0x20
#define MOUNT_ATTR_NODIRATIME_ 0x80
#define MOUNT_ATTR_NOSYMFOLLOW_ 0x200000

// fsmount's attr_flags as the mount's MS_ flags, or -1 for a value Linux
// refuses: an unknown bit, two atime modes at once, or MOUNT_ATTR_IDMAP, which
// needs a user namespace only mount_setattr can name.
static int fsmount_attr_flags(dword_t attr) {
    const dword_t known = MOUNT_ATTR_RDONLY_ | MOUNT_ATTR_NOSUID_ | MOUNT_ATTR_NODEV_ |
            MOUNT_ATTR_NOEXEC_ | MOUNT_ATTR__ATIME_ | MOUNT_ATTR_NODIRATIME_ |
            MOUNT_ATTR_NOSYMFOLLOW_;
    if (attr & ~known)
        return -1;
    int flags = 0;
    switch (attr & MOUNT_ATTR__ATIME_) {
        case MOUNT_ATTR_RELATIME_: break;   // the default, as mount(2)'s
        case MOUNT_ATTR_NOATIME_: flags |= MS_NOATIME_; break;
        case MOUNT_ATTR_STRICTATIME_: flags |= MS_STRICTATIME_; break;
        default: return -1;
    }
    if (attr & MOUNT_ATTR_RDONLY_) flags |= MS_READONLY_;
    if (attr & MOUNT_ATTR_NOSUID_) flags |= MS_NOSUID_;
    if (attr & MOUNT_ATTR_NODEV_) flags |= MS_NODEV_;
    if (attr & MOUNT_ATTR_NOEXEC_) flags |= MS_NOEXEC_;
    if (attr & MOUNT_ATTR_NODIRATIME_) flags |= MS_NODIRATIME_;
    if (attr & MOUNT_ATTR_NOSYMFOLLOW_) flags |= MS_NOSYMFOLLOW_;
    return flags;
}

fd_t sys_fsmount_guest(fd_t f, dword_t flags, dword_t attr_flags) {
    // Linux requires CAP_SYS_ADMIN for every door into the mount table.
    // The app's own boot-time mounts go through do_mount() directly and are
    // unaffected; this gate is only on the guest syscall path.
    if (!current_may_mount())
        return _EPERM;
    STRACE("fsmount(%d, %#x, %#x)", f, flags, attr_flags);
    if (flags & ~FSMOUNT_CLOEXEC_)
        return _EINVAL;
    int mount_flags = fsmount_attr_flags(attr_flags);
    if (mount_flags < 0)
        return _EINVAL;
    struct fd *fd = f_get(f);
    if (fd == NULL)
        return _EBADF;
    if (fd->ops != &fscontext_ops)
        return _EINVAL;
    struct fscontext_data *data = fd->data;
    if (!data->created)
        return _EINVAL;

    if (data->binfmt_misc) {
        // There is no staged mount to hand back: fsconfig(CREATE) above already
        // did the whole of what "mounting" binfmt_misc means. Return a
        // directory fd on the real thing, which is what move_mount will be
        // given and what /proc/self/fdinfo would show.
        struct fd *dirfd = generic_open_realroot("/proc/sys/fs/binfmt_misc",
                O_RDONLY_ | O_DIRECTORY_ | O_CLOEXEC_, 0);
        if (IS_ERR(dirfd))
            return PTR_ERR(dirfd);
        return f_install(dirfd, O_CLOEXEC_);
    }

    // The attributes go on before anything can be opened through the mount:
    // an fd takes its mount's flags when it is opened. They were ignored, so
    // noexec, nosuid and nodev asked of fsmount did nothing.
    lock(&mounts_lock, 0);
    struct mount *staged = mount_at_point_locked(data->point);
    if (staged != NULL)
        staged->flags |= mount_flags;
    // A FUSE mount's root is not opened: that is a request to a daemon that,
    // as daemons do, mounts first and serves after -- fsmount waited on it
    // forever. Linux hands back a descriptor on the mount without asking the
    // filesystem anything; so does this, a handle naming the mount's root
    // (an opath_link with an empty path), which is all move_mount wants of it.
    if (staged != NULL && staged->fs == &fusefs) {
        staged->refcount++;             // (mount_retain, under the lock held here)
        unlock(&mounts_lock);
        struct fd *handle = opath_link_fd_create(staged, "");
        if (handle == NULL) {
            mount_release(staged);
            return _ENOMEM;
        }
        handle->type = S_IFDIR;
        handle->flags = O_PATH_;
        return f_install(handle, O_CLOEXEC_);
    }
    unlock(&mounts_lock);

    // data->point is a real-root staging path (/.ish-fsmount/<n>) that is
    // not visible inside a chroot; open it against the real root, or
    // util-linux mount(8)'s new-API path fails ENOENT in every chroot. And
    // as the one walk that may enter it (N_DETACHED_OK): this descriptor is
    // how the caller reaches the mount at all.
    struct fd *dirfd = generic_openat_norm(AT_PWD, data->point,
            O_RDONLY_ | O_DIRECTORY_ | O_CLOEXEC_, 0, N_REALROOT | N_DETACHED_OK);
    if (IS_ERR(dirfd))
        return PTR_ERR(dirfd);
    return f_install(dirfd, O_CLOEXEC_);
}

fd_t sys_fsmount(fd_t f, dword_t flags, dword_t attr_flags) {
    return sys_fsmount_guest(f, flags, attr_flags);
}

// ---- mount_setattr ----------------------------------------------------------
//
// The per-mount flags of the mount whose root a path names, and with
// AT_RECURSIVE of every mount below it. It is what MS_REMOUNT|MS_BIND does,
// said without a filesystem's options in the way, and how bubblewrap makes a
// tree read-only.

#define AT_RECURSIVE_ 0x8000
#define MOUNT_ATTR_IDMAP_ 0x100000

struct mount_attr_ {
    qword_t attr_set;
    qword_t attr_clr;
    qword_t propagation;
    qword_t userns_fd;
};

// The MS_ flags the MOUNT_ATTR_ bits in `attr` stand for, the atime ones
// apart.
static int mount_attr_ms_flags(qword_t attr) {
    int flags = 0;
    if (attr & MOUNT_ATTR_RDONLY_) flags |= MS_READONLY_;
    if (attr & MOUNT_ATTR_NOSUID_) flags |= MS_NOSUID_;
    if (attr & MOUNT_ATTR_NODEV_) flags |= MS_NODEV_;
    if (attr & MOUNT_ATTR_NOEXEC_) flags |= MS_NOEXEC_;
    if (attr & MOUNT_ATTR_NODIRATIME_) flags |= MS_NODIRATIME_;
    if (attr & MOUNT_ATTR_NOSYMFOLLOW_) flags |= MS_NOSYMFOLLOW_;
    return flags;
}

dword_t sys_mount_setattr_guest(fd_t dfd, guest_addr_t path_addr, dword_t flags,
        guest_addr_t attr_addr, guest_addr_t size) {
    char path_raw[MAX_PATH];
    if (user_read_string(path_addr, path_raw, sizeof(path_raw)))
        return _EFAULT;
    STRACE("mount_setattr(%d, \"%s\", %#x, %#llx, %llu)", dfd, path_raw, flags,
            (unsigned long long) attr_addr, (unsigned long long) size);
    if (flags & ~(AT_EMPTY_PATH_ | AT_RECURSIVE_ | AT_SYMLINK_NOFOLLOW_ | AT_NO_AUTOMOUNT_))
        return _EINVAL;
    // copy_struct_from_user: a struct shorter than the first version is
    // EINVAL, one larger than a page E2BIG, and anything past what is known
    // here must be zero. Between the size and the copy, may_mount().
    struct mount_attr_ attr;
    if (size > 4096)
        return _E2BIG;
    if (size < sizeof(attr))
        return _EINVAL;
    if (!current_may_mount())
        return _EPERM;
    if (user_read(attr_addr, &attr, sizeof(attr)))
        return _EFAULT;
    for (guest_addr_t offset = sizeof(attr); offset < size; offset++) {
        char extra;
        if (user_read(attr_addr + offset, &extra, 1))
            return _EFAULT;
        if (extra != 0)
            return _E2BIG;
    }
    // Nothing asked: nothing looked at, the path included.
    if (attr.attr_set == 0 && attr.attr_clr == 0 && attr.propagation == 0)
        return 0;

    const qword_t known = MOUNT_ATTR_RDONLY_ | MOUNT_ATTR_NOSUID_ | MOUNT_ATTR_NODEV_ |
            MOUNT_ATTR_NOEXEC_ | MOUNT_ATTR__ATIME_ | MOUNT_ATTR_NODIRATIME_ |
            MOUNT_ATTR_NOSYMFOLLOW_ | MOUNT_ATTR_IDMAP_;
    if ((attr.attr_set | attr.attr_clr) & ~known)
        return _EINVAL;
    switch (attr.propagation) {
        case 0: case MS_UNBINDABLE_: case MS_PRIVATE_: case MS_SLAVE_: case MS_SHARED_: break;
        default: return _EINVAL;
    }
    // The atime mode is one field, not three bits: it changes only when the
    // whole of it is cleared, and then to the one mode set.
    int set = mount_attr_ms_flags(attr.attr_set);
    int clear = mount_attr_ms_flags(attr.attr_clr);
    if (attr.attr_clr & MOUNT_ATTR__ATIME_) {
        if ((attr.attr_clr & MOUNT_ATTR__ATIME_) != MOUNT_ATTR__ATIME_)
            return _EINVAL;
        clear |= MS_NOATIME_ | MS_STRICTATIME_ | MS_RELATIME_;
        switch (attr.attr_set & MOUNT_ATTR__ATIME_) {
            case MOUNT_ATTR_RELATIME_: set |= MS_RELATIME_; break;
            case MOUNT_ATTR_NOATIME_: set |= MS_NOATIME_; break;
            case MOUNT_ATTR_STRICTATIME_: break;
            default: return _EINVAL;
        }
    } else if (attr.attr_set & MOUNT_ATTR__ATIME_) {
        return _EINVAL;
    }
    // An id-mapped mount needs a user namespace to map through, and there
    // are none of those to name.
    if ((attr.attr_set | attr.attr_clr) & MOUNT_ATTR_IDMAP_)
        return _EINVAL;

    char point[MAX_PATH];
    if (path_raw[0] == '\0') {
        if (!(flags & AT_EMPTY_PATH_))
            return _ENOENT;
        struct fd *fd = at_fd_for_path(dfd, "");
        if (fd == NULL)
            return _EBADF;
        lock(&current->fs->lock, 0);
        if (fd == AT_PWD)
            fd = current->fs->pwd;
        fd_retain(fd);
        unlock(&current->fs->lock);
        int err = generic_getpath(fd, point);
        fd_close(fd);
        if (err < 0)
            return err;
        if (!path_is_normalized(point))
            return _EINVAL;     // a pipe, a socket: on no mount a caller may change
    } else {
        struct fd *at = at_fd_for_path(dfd, path_raw);
        if (at == NULL)
            return _EBADF;
        int err = path_normalize(at, path_raw, point,
                (flags & AT_SYMLINK_NOFOLLOW_) ? N_SYMLINK_NOFOLLOW : N_SYMLINK_FOLLOW);
        if (err < 0)
            return err;
        struct statbuf stat;
        err = generic_statat(at, path_raw, &stat,
                (flags & AT_SYMLINK_NOFOLLOW_) ? AT_SYMLINK_NOFOLLOW_ : 0);
        if (err < 0)
            return err;
    }
    if (strcmp(point, "/") == 0)
        point[0] = '\0';
    // check_mnt(): a mount in the caller's tree -- or in none yet, the one
    // fsmount() has made and move_mount() not placed, which is how systemd
    // sets the flags of the /proc it is about to give a service. Not a mount
    // of another namespace, nor one unmounted or covered.
    bool in_tree = mnt_ns_has_point(mnt_ns_current(), point);

    size_t point_len = strlen(point);
    lock(&mounts_lock, 0);
    // path_mounted(): the path is the root of a mount, not somewhere in one.
    struct mount *top = NULL, *mount;
    list_for_each_entry(&mounts, mount, mounts) {
        if (mount->lazy_umount || mount->covered_by != 0 || strcmp(mount->point, point) != 0)
            continue;
        if (in_tree ? !mount->detached : mount->detached)
            top = mount;
        break;
    }
    if (top == NULL) {
        unlock(&mounts_lock);
        return _EINVAL;
    }
    // A flag a mount was locked with stays on: one such mount among them
    // and nothing changes (can_change_locked_flags).
    for (int pass = 0; pass < 2; pass++)
    list_for_each_entry(&mounts, mount, mounts) {
        if (mount != top) {
            if (!(flags & AT_RECURSIVE_) || mount->detached || mount->lazy_umount)
                continue;
            if (strncmp(mount->point, point, point_len) != 0 || mount->point[point_len] != '/')
                continue;
            // The whole table sorts under the initial namespace's root, the
            // trees of the others included, and those are not below it.
            if (!mnt_ns_has_point(mnt_ns_current(), mount->point))
                continue;
        }
        if (pass == 0) {
            if (mount->locked_flags & clear) {
                unlock(&mounts_lock);
                return _EPERM;
            }
            continue;
        }
        mount->flags = (mount->flags & ~clear) | set;
        if (attr.propagation != 0)
            mount_set_propagation_locked(mount, (int) attr.propagation);
    }
    unlock(&mounts_lock);
    proc_mountinfo_notify_changed();
    return 0;
}

dword_t sys_mount_setattr(fd_t dfd, addr_t path_addr, dword_t flags, addr_t attr_addr, dword_t size) {
    return sys_mount_setattr_guest(dfd, path_addr, flags, attr_addr, size);
}

// The filesystem backing the mount rooted exactly at `point`, or NULL.
// Caller must hold mounts_lock.
static struct mount *mount_at_point_locked(const char *point) {
    struct mount *mount;
    list_for_each_entry(&mounts, mount, mounts) {
        if (strcmp(mount->point, point) == 0)
            return mount;
    }
    return NULL;
}

// Clear the detached mark once a mount has a real mountpoint: from here on it
// belongs in /proc/mounts and mountinfo like any other.
static void mount_mark_attached(const char *point) {
    lock(&mounts_lock, 0);
    struct mount *mount = mount_at_point_locked(point);
    if (mount != NULL)
        mount->detached = false;
    unlock(&mounts_lock);
}

static const struct fs_ops *mount_fs_at(const char *point) {
    lock(&mounts_lock, 0);
    struct mount *mount;
    const struct fs_ops *fs = NULL;
    list_for_each_entry(&mounts, mount, mounts) {
        if (strcmp(mount->point, point) == 0) {
            fs = mount->fs;
            break;
        }
    }
    unlock(&mounts_lock);
    return fs;
}

// Relocates an existing mount's point in the mounts list -- the same
// list-resplice logic as sys_mount's MS_MOVE handling above, factored out
// separately (rather than shared) so this new code path can't regress the
// already-exercised classic mount(2) MS_MOVE behavior.
static int mount_relocate(const char *from_point, const char *to_point) {
    lock(&mounts_lock, 0);
    struct mount *mount, *found = NULL;
    list_for_each_entry(&mounts, mount, mounts) {
        // An fsmount()'s mount, not one umount -l detached: that is gone
        // from every tree, and Linux's move_mount refuses it with EINVAL.
        if (!mount->lazy_umount && strcmp(mount->point, from_point) == 0) {
            found = mount;
            break;
        }
    }
    if (found == NULL) {
        unlock(&mounts_lock);
        return _EINVAL;
    }
    // Nor out from under a shared mount (see MS_MOVE). One fsmount() made
    // and nothing has placed yet sits on nothing.
    struct mount *moved_from = found->detached ? NULL : mount_parent_locked(found);
    if (moved_from != NULL && moved_from->shared_id != 0) {
        unlock(&mounts_lock);
        return _EINVAL;
    }
    // Not onto itself, nor into its own tree.
    size_t from_len = strlen(from_point);
    if (strncmp(to_point, from_point, from_len) == 0 &&
            (to_point[from_len] == '/' || to_point[from_len] == '\0')) {
        unlock(&mounts_lock);
        return _ELOOP;
    }
    const char *new_point = strdup(to_point);
    if (new_point == NULL) {
        unlock(&mounts_lock);
        return _ENOMEM;
    }
    // With what is mounted in it (mount_subtree_collect_locked).
    struct mount_subtree tree;
    int tree_err = mount_subtree_collect_locked(found, from_point, to_point, &tree);
    if (tree_err < 0) {
        free((void *) new_point);
        unlock(&mounts_lock);
        return tree_err;
    }
    // A covered mount, moved by a descriptor inside it, is covered no more;
    // and wherever it comes from, it covers what it lands on.
    mount_uncover_locked(found);
    if (found->covered_by != 0) {
        found->covered_by = 0;
        free((void *) found->covered_point);
        found->covered_point = NULL;
    }
    free((void *) found->point);
    found->point = new_point;
    found->point_len = strlen(new_point);
    list_remove(&found->mounts);
    struct mount *after;
    list_for_each_entry(&mounts, after, mounts) {
        if (after->point_len <= found->point_len)
            break;
    }
    list_add_before(&after->mounts, &found->mounts);
    bool was_detached = found->detached;
    found->detached = false;
    mount_cover_below_locked(found, MOUNT_COVER_ALL);
    found->detached = was_detached;
    mount_subtree_place_locked(&tree, from_point, to_point);
    found->detached = false;
    mount_propagate_tree_locked(found, &tree);
    found->detached = was_detached;
    found->refcount++;  // for mount_notify_relocated
    unlock(&mounts_lock);
    mount_notify_relocated(found, from_point, to_point);
    mount_subtree_notify(&tree);
    return 0;
}

#define MOVE_MOUNT_F_EMPTY_PATH_ 0x00000004

dword_t sys_move_mount_guest(fd_t from_dfd, guest_addr_t from_path_addr, fd_t to_dfd,
        guest_addr_t to_path_addr, dword_t flags) {
    // Linux requires CAP_SYS_ADMIN for every door into the mount table.
    // The app's own boot-time mounts go through do_mount() directly and are
    // unaffected; this gate is only on the guest syscall path.
    if (!current_may_mount())
        return _EPERM;
    char from_path[MAX_PATH] = "";
    if (from_path_addr != 0 && user_read_string(from_path_addr, from_path, sizeof(from_path)))
        return _EFAULT;
    char to_path_raw[MAX_PATH];
    int path_err = user_read_path(to_path_addr, to_path_raw, sizeof(to_path_raw));
    if (path_err)
        return path_err;
    STRACE("move_mount(%d, \"%s\", %d, \"%s\", %#x)", from_dfd, from_path, to_dfd,
            to_path_raw, flags);

    // Only the one usage pattern real callers exercise is supported: from_dfd
    // is a detached mount fd (from fsmount()) referenced via
    // MOVE_MOUNT_F_EMPTY_PATH, and to_path is resolved the same dfd-less way
    // sys_mount's point already is (classic mount(2) has no dfd concept
    // either, so to_dfd besides AT_FDCWD was never supported there).
    if (!(flags & MOVE_MOUNT_F_EMPTY_PATH_) || from_path[0] != '\0')
        return _EINVAL;

    struct fd *fd = f_get(from_dfd);
    if (fd == NULL)
        return _EBADF;
    char from_point[MAX_PATH];
    int err = generic_getpath(fd, from_point);
    if (err < 0)
        return err;

    struct statbuf stat;
    err = generic_statat(AT_PWD, to_path_raw, &stat, 0);
    if (err < 0)
        return err;
    if (!S_ISDIR(stat.mode))
        return _ENOTDIR;

    char to_point[MAX_PATH];
    err = path_normalize(AT_PWD, to_path_raw, to_point, N_SYMLINK_FOLLOW);
    if (err < 0)
        return err;

    // binfmt_misc has already arrived: fsconfig(CMD_CREATE) brought `register`
    // and `status` into being, and there is no mount object to relocate. The
    // fd fsmount handed back is a plain directory fd on the target itself, so
    // the move is a no-op -- succeed rather than failing after the effect has
    // happened, which is what left mount(8) reporting "wrong fs type" over a
    // directory that had in fact just been populated.
    if (strcmp(from_point, "/proc/sys/fs/binfmt_misc") == 0 &&
            strcmp(to_point, "/proc/sys/fs/binfmt_misc") == 0 &&
            binfmt_misc_is_mounted())
        return 0;

    // The same rule sys_mount_guest applies to devtmpfs, or this API would be
    // a way around it: a devtmpfs must not be moved on top of a /dev that is
    // already populated. Leave the mount detached and mount /dev in place.
    //
    // A caller doing this for real still holds the fsmount fd (that is how
    // the API works), and that fd holds a reference, so the staged mount goes
    // lazily: it stays where it is parked until the fd is closed, and then
    // it is torn down, where a plain umount could only have answered EBUSY
    // and left it there for good.
    if (mount_fs_at(from_point) == &devtmpfs && devtmpfs_target_is_populated(to_point)) {
        int flags = 0;
        lock(&mounts_lock, 0);
        struct mount *staged = mount_at_point_locked(from_point);
        if (staged != NULL) {
            flags = staged->flags;
            if (staged->detached)
                mount_remove_lazy(staged);
        }
        unlock(&mounts_lock);
        err = devtmpfs_mount_over_populated(to_point, flags);
        proc_mountinfo_notify_changed();
        return err;
    }

    err = mount_relocate(from_point, to_point);
    if (err >= 0) {
        mount_mark_attached(to_point);
        proc_mountinfo_notify_changed();
    }
    return err;
}

dword_t sys_move_mount(fd_t from_dfd, addr_t from_path_addr, fd_t to_dfd, addr_t to_path_addr,
        dword_t flags) {
    return sys_move_mount_guest(from_dfd, from_path_addr, to_dfd, to_path_addr, flags);
}
