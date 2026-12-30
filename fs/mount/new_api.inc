// Part of fs/mount.c, which #includes it here: the new mount API -- fsopen, fsconfig, fsmount, mount_setattr, move_mount.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

static int fscontext_close(struct fd *fd) {
    struct fscontext_data *data = fd->data;
    // Made, and never asked for by fsmount: nothing else can reach it.
    if (data->created && !data->mounted && data->mount_id != 0)
        mount_tree_dissolve(data->mount_id);
    free(data);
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
                data->readonly_asked = true;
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
            data->readonly = false;
            proc_mountinfo_notify_changed();
            return 0;
        }
        case FSCONFIG_CMD_RECONFIGURE_: {
            if (!data->created)
                return _EINVAL;
            lock(&mounts_lock, 0);
            struct mount *mount = mount_by_id_locked(data->mount_id);
            // The filesystem is that of what a bind is a bind of.
            struct mount *sb = mount == NULL ? NULL : mount_fs_origin(mount);
            // Read-only or not is changed only once somebody has said which;
            // but what was said is for one reconfigure, and saying nothing
            // after that means writable (measured on Linux 6.18).
            int flags = 0;
            if (mount != NULL)
                flags = !data->readonly_asked ? mount->flags :
                    (mount->flags & ~MS_READONLY_) | (data->readonly ? MS_READONLY_ : 0);
            int err = 0;
            if (mount == NULL)
                err = _EINVAL;
            // (The context may have been handed to someone else.)
            else if (!mount_sb_admin(mount) || (mount->locked_flags & ~flags & MS_READONLY_))
                err = _EPERM;
            else if (sb->fs == &overlayfs && !(flags & MS_READONLY_) && !overlay_is_writable(sb))
                err = _EROFS;
            else if ((flags & ~mount->flags & MS_READONLY_) && mount_written_locked(mount, true))
                err = _EBUSY;
            else if (sb->fs->remount != NULL && data->options[0] != '\0')
                err = sb->fs->remount(sb, data->options);
            if (err == 0)
                mount->flags = flags;
            unlock(&mounts_lock);
            if (err < 0)
                return err;
            data->options[0] = '\0';
            data->readonly = false;
            proc_mountinfo_notify_changed();
            return 0;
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
    // One mount for each context, and none for a filesystem fspick() found.
    if (data->mounted)
        return _EBUSY;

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
        handle->mnt_id = data->mount_id;
        handle->mnt_root = true;
        handle->owned_mount = data->mount_id;
        data->mounted = true;
        return f_install(handle, O_CLOEXEC_);
    }
    unlock(&mounts_lock);

    // data->point is a real-root staging path (/.ish-fsmount/<n>) that is
    // not visible inside a chroot; open it against the real root, or
    // util-linux mount(8)'s new-API path fails ENOENT in every chroot. And
    // as the one walk that may enter it (N_DETACHED_OK): this descriptor is
    // how the caller reaches the mount at all.
    struct fd *dirfd = generic_openat_norm(AT_PWD, data->point,
            O_PATH_ | O_DIRECTORY_, 0, N_REALROOT | N_DETACHED_OK);
    if (IS_ERR(dirfd))
        return PTR_ERR(dirfd);
    dirfd->flags = O_PATH_;
    dirfd->owned_mount = data->mount_id;
    data->mounted = true;
    return f_install(dirfd, O_CLOEXEC_);
}

fd_t sys_fsmount(fd_t f, dword_t flags, dword_t attr_flags) {
    return sys_fsmount_guest(f, flags, attr_flags);
}

// ---- Naming a mount ---------------------------------------------------------

// A path argument that may be empty, and then NULL as well, when the call was
// told the descriptor is meant (AT_EMPTY_PATH, by whichever name).
static int mount_read_path(guest_addr_t addr, bool empty_ok, char *path) {
    path[0] = '\0';
    if (addr == 0 && empty_ok)
        return 0;
    if (user_read_string(addr, path, MAX_PATH))
        return _EFAULT;
    return path[0] == '\0' && !empty_ok ? _ENOENT : 0;
}

// What a path, or a descriptor, names.
struct mount_named {
    char path[MAX_PATH];    // from the machine's root, "" for that root
    int mnt_id;             // the mount it is on
    bool root;              // and whether it is that mount's root
    mode_t_ mode;
};

// fsmount's descriptor on a FUSE mount says what it is without a question to the
// filesystem: its daemon may not serve until the mount is in place, and would
// never answer (fuse_fsopen.c).
static bool fuse_handle_kind(struct fd *fd, struct mount_named *out, dword_t *mode) {
    if (!fd_is_opath_link(fd) || fd->owned_mount == 0 || !S_ISDIR(fd->type))
        return false;
    out->mnt_id = fd->mnt_id;
    out->root = fd->mnt_root;
    *mode = fd->type;
    return true;
}

// `flags`: AT_EMPTY_PATH and AT_SYMLINK_NOFOLLOW are read.
static int mount_name(fd_t dfd, const char *path, dword_t flags, struct mount_named *out) {
    *out = (struct mount_named) {};
    struct fd *at = at_fd_for_path(dfd, path);
    if (at == NULL)
        return _EBADF;
    struct statbuf stat;
    int err;
    if (path[0] == '\0') {
        if (!(flags & AT_EMPTY_PATH_))
            return _ENOENT;
        lock(&current->fs->lock, 0);
        struct fd *fd = fd_retain(at == AT_PWD ? current->fs->pwd : at);
        unlock(&current->fs->lock);
        if (!fuse_handle_kind(fd, out, &stat.mode))
            err = generic_statat_full(fd, "", &stat, AT_EMPTY_PATH_, &out->root, &out->mnt_id);
        else
            err = 0;
        if (err >= 0)
            err = generic_getpath(fd, out->path);
        fd_close(fd);
        if (err >= 0 && !path_is_normalized(out->path))
            err = _EINVAL;      // a pipe, a socket: on no mount a caller may name
    } else {
        bool follow = !(flags & AT_SYMLINK_NOFOLLOW_);
        err = path_normalize(at, path, out->path, N_MOUNT_POINT | (follow ? N_SYMLINK_FOLLOW : N_SYMLINK_NOFOLLOW));
        if (err >= 0) {
            char trimmed[MAX_PATH];
            strcpy(trimmed, out->path);
            struct mount *mount = find_mount_and_trim_path_seen(trimmed, NULL, &out->mnt_id,
                    &out->root, NULL);
            if (mount == NULL)
                return _ENOENT;
            // (The top of a FUSE filesystem is a directory: see fuse_handle_kind.)
            stat.mode = S_IFDIR;
            if (!out->root || mount->fs != &fusefs || trimmed[0] != '\0')
                err = generic_statat(at, path, &stat, follow ? 0 : AT_SYMLINK_NOFOLLOW_);
            mount_release(mount);
        }
    }
    if (err < 0)
        return err;
    out->mode = stat.mode;
    return 0;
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

// What a struct mount_attr asks for.
struct mount_change {
    bool nothing;
    int set, clear;     // MS_ flags
    int propagation;    // an MS_ type, or 0
};

static int mount_change_read(guest_addr_t addr, qword_t size, struct mount_change *change) {
    struct mount_attr_ attr;
    if (size > PAGE_SIZE)
        return _E2BIG;
    if (size < sizeof(attr))
        return _EINVAL;
    // Between the size and the copy, may_mount().
    if (!current_may_mount())
        return _EPERM;
    int err = user_read_struct(addr, &attr, sizeof(attr), sizeof(attr), size);
    if (err < 0)
        return err;
    // Nothing asked: nothing looked at, the path included.
    *change = (struct mount_change) {
        .nothing = attr.attr_set == 0 && attr.attr_clr == 0 && attr.propagation == 0};
    if (change->nothing)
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
    change->set = set;
    change->clear = clear;
    change->propagation = (int) attr.propagation;
    return 0;
}

// Change the mount with this ID, and with `recursive` what is mounted in it.
static int mount_change_apply(int id, bool recursive, const struct mount_change *change) {
    lock(&mounts_lock, 0);
    // check_mnt(): a mount in the caller's tree -- or in none yet, the one
    // fsmount() has made and move_mount() not placed, which is how systemd
    // sets the flags of the /proc it is about to give a service, or a tree
    // open_tree() cloned, by its top. Not a mount of another namespace, nor
    // one unmounted or covered.
    struct mount *top = mount_by_id_locked(id), *mount;
    if (top == NULL || !(mount_is_unplaced_top(top) ||
                (mount_in_view(top) && mnt_ns_has_point(mnt_ns_current(), top->point)))) {
        unlock(&mounts_lock);
        return _EINVAL;
    }
    // A flag a mount was locked with stays on: one such mount among them
    // and nothing changes (can_change_locked_flags). Nor with one that is
    // being written, to read-only.
    for (int pass = 0; pass < 2; pass++)
    list_for_each_entry(&mounts, mount, mounts) {
        if (mount != top && !(recursive && mount_below_locked(mount, top, top->point, top->point_len)))
            continue;
        if (pass == 0) {
            if (mount->locked_flags & change->clear) {
                unlock(&mounts_lock);
                return _EPERM;
            }
            if ((change->set & ~mount->flags & MS_READONLY_) && mount_written_locked(mount, false)) {
                unlock(&mounts_lock);
                return _EBUSY;
            }
            continue;
        }
        mount->flags = (mount->flags & ~change->clear) | change->set;
        if (change->propagation != 0)
            mount_set_propagation_locked(mount, change->propagation);
    }
    unlock(&mounts_lock);
    proc_mountinfo_notify_changed();
    return 0;
}

dword_t sys_mount_setattr_guest(fd_t dfd, guest_addr_t path_addr, dword_t flags,
        guest_addr_t attr_addr, guest_addr_t size) {
    STRACE("mount_setattr(%d, %#llx, %#x, %#llx, %llu)", dfd, (unsigned long long) path_addr, flags,
            (unsigned long long) attr_addr, (unsigned long long) size);
    if (flags & ~(AT_EMPTY_PATH_ | AT_RECURSIVE_ | AT_SYMLINK_NOFOLLOW_ | AT_NO_AUTOMOUNT_))
        return _EINVAL;
    struct mount_change change;
    int err = mount_change_read(attr_addr, size, &change);
    if (err < 0 || change.nothing)
        return err;
    char path[MAX_PATH];
    err = mount_read_path(path_addr, (flags & AT_EMPTY_PATH_) != 0, path);
    if (err < 0)
        return err;
    struct mount_named named;
    err = mount_name(dfd, path, flags, &named);
    if (err < 0)
        return err;
    // path_mounted(): the path is the root of a mount, not somewhere in one.
    if (!named.root)
        return _EINVAL;
    return mount_change_apply(named.mnt_id, (flags & AT_RECURSIVE_) != 0, &change);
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

// Moves a mount to `to_point`, with what is mounted in it: one in the caller's
// tree, or one that is in none yet. `keep_id` is its ID, which it keeps -- the
// same list-resplice logic as sys_mount's MS_MOVE handling, factored out
// separately (rather than shared) so this path can't regress the
// already-exercised classic mount(2) MS_MOVE behavior.
static int mount_relocate(int keep_id, const char *to_point) {
    lock(&mounts_lock, 0);
    struct mount *found = mount_by_id_locked(keep_id), *mount;
    // Not one umount -l detached: that is gone from every tree. Of a tree
    // nothing has placed, only the top. Not one of another namespace's, nor
    // one that is locked in place, nor the root.
    bool unplaced = found != NULL && mount_is_unplaced(found);
    if (found == NULL || found->lazy_umount || (unplaced ? !mount_is_unplaced_top(found) :
                found->locked || !mnt_ns_has_point(mnt_ns_current(), mount_place(found)))) {
        unlock(&mounts_lock);
        return _EINVAL;
    }
    struct mount *moved_from = unplaced ? NULL : mount_parent_locked(found);
    // Nor out from under a shared mount (see MS_MOVE).
    if (!unplaced && !mount_is_covered(found) &&
            (moved_from == NULL || moved_from->shared_id != 0)) {
        unlock(&mounts_lock);
        return _EINVAL;
    }
    char from_point[MAX_PATH];
    snprintf(from_point, sizeof(from_point), "%s", found->point);
    // Not onto itself, nor into its own tree.
    size_t from_len = strlen(from_point);
    if (strncmp(to_point, from_point, from_len) == 0 &&
            (to_point[from_len] == '/' || to_point[from_len] == '\0')) {
        unlock(&mounts_lock);
        return _ELOOP;
    }
    // Under a shared mount it would be repeated, which an unbindable one
    // may not be.
    struct mount *onto = NULL;
    list_for_each_entry(&mounts, mount, mounts) {
        if (mount_in_view(mount) && strncmp(to_point, mount->point, mount->point_len) == 0 &&
                (to_point[mount->point_len] == '/' || to_point[mount->point_len] == '\0')) {
            onto = mount;
            break;
        }
    }
    bool unbindable = found->unbindable;
    list_for_each_entry(&mounts, mount, mounts)
        unbindable |= mount->unbindable && mount_below_locked(mount, found, from_point, from_len);
    if (unbindable && onto != NULL && onto->shared_id != 0) {
        unlock(&mounts_lock);
        return _EINVAL;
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
    // It has a place, and belongs in /proc/mounts and mountinfo like any other.
    found->detached = false;
    mount_cover_below_locked(found, MOUNT_COVER_ALL);
    mount_subtree_place_locked(&tree, from_point, to_point);
    mount_propagate_tree_locked(found, &tree);
    found->refcount++;  // for mount_notify_relocated
    unlock(&mounts_lock);
    mount_notify_relocated(found, from_point, to_point);
    mount_subtree_notify(&tree);
    return 0;
}

#define MOVE_MOUNT_F_SYMLINKS_ 0x01
#define MOVE_MOUNT_F_AUTOMOUNTS_ 0x02
#define MOVE_MOUNT_F_EMPTY_PATH_ 0x04
#define MOVE_MOUNT_T_SYMLINKS_ 0x10
#define MOVE_MOUNT_T_AUTOMOUNTS_ 0x20
#define MOVE_MOUNT_T_EMPTY_PATH_ 0x40
// Not here: MOVE_MOUNT_SET_GROUP (0x100), which joins a mount to another's
// peer group, and MOVE_MOUNT_BENEATH (0x200), which mounts under the mount on
// top. EINVAL, as from a kernel before 5.15 and 6.5.

dword_t sys_move_mount_guest(fd_t from_dfd, guest_addr_t from_path_addr, fd_t to_dfd,
        guest_addr_t to_path_addr, dword_t flags) {
    // Linux requires CAP_SYS_ADMIN for every door into the mount table.
    // The app's own boot-time mounts go through do_mount() directly and are
    // unaffected; this gate is only on the guest syscall path.
    if (!current_may_mount())
        return _EPERM;
    if (flags & ~(MOVE_MOUNT_F_SYMLINKS_ | MOVE_MOUNT_F_AUTOMOUNTS_ | MOVE_MOUNT_F_EMPTY_PATH_ |
                MOVE_MOUNT_T_SYMLINKS_ | MOVE_MOUNT_T_AUTOMOUNTS_ | MOVE_MOUNT_T_EMPTY_PATH_))
        return _EINVAL;
    char from_path[MAX_PATH], to_path[MAX_PATH];
    int err = mount_read_path(from_path_addr, (flags & MOVE_MOUNT_F_EMPTY_PATH_) != 0, from_path);
    if (err >= 0)
        err = mount_read_path(to_path_addr, (flags & MOVE_MOUNT_T_EMPTY_PATH_) != 0, to_path);
    if (err < 0)
        return err;
    STRACE("move_mount(%d, \"%s\", %d, \"%s\", %#x)", from_dfd, from_path, to_dfd, to_path, flags);

    // Unlike everywhere else, a symlink is followed only when asked for.
    struct mount_named from, to;
    err = mount_name(from_dfd, from_path, ((flags & MOVE_MOUNT_F_SYMLINKS_) ? 0 : AT_SYMLINK_NOFOLLOW_) |
            ((flags & MOVE_MOUNT_F_EMPTY_PATH_) ? AT_EMPTY_PATH_ : 0), &from);
    if (err >= 0)
        err = mount_name(to_dfd, to_path, ((flags & MOVE_MOUNT_T_SYMLINKS_) ? 0 : AT_SYMLINK_NOFOLLOW_) |
                ((flags & MOVE_MOUNT_T_EMPTY_PATH_) ? AT_EMPTY_PATH_ : 0), &to);
    if (err < 0)
        return err;
    if ((err = landlock_check_mounting()) < 0)
        return err;
    const char *from_point = from.path, *to_point = to.path;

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

    // A mount, by its root; a directory on a directory, and anything else on
    // anything else; and somewhere in the caller's tree.
    if (!from.root || S_ISDIR(from.mode) != S_ISDIR(to.mode) ||
            !mnt_ns_has_point(mnt_ns_current(), to_point))
        return _EINVAL;

    // The same rule sys_mount_guest applies to devtmpfs, or this API would be
    // a way around it: a devtmpfs must not be moved on top of a /dev that is
    // already populated. Leave the mount detached and mount /dev in place.
    //
    // A caller doing this for real still holds the fsmount fd (that is how
    // the API works), and that fd holds a reference, so the staged mount goes
    // lazily: it stays where it is parked until the fd is closed, and then
    // it is torn down, where a plain umount could only have answered EBUSY
    // and left it there for good.
    lock(&mounts_lock, 0);
    struct mount *staged = mount_by_id_locked(from.mnt_id);
    bool new_devtmpfs = staged != NULL && staged->fs == &devtmpfs && staged->bind_origin == NULL &&
        mount_is_unplaced_top(staged);
    int staged_flags = new_devtmpfs ? staged->flags : 0;
    unlock(&mounts_lock);
    if (new_devtmpfs && devtmpfs_target_is_populated(to_point)) {
        mount_tree_dissolve(from.mnt_id);
        err = devtmpfs_mount_over_populated(to_point, staged_flags);
        proc_mountinfo_notify_changed();
        return err;
    }

    err = mount_relocate(from.mnt_id, to_point);
    if (err >= 0)
        proc_mountinfo_notify_changed();
    return err;
}

dword_t sys_move_mount(fd_t from_dfd, addr_t from_path_addr, fd_t to_dfd, addr_t to_path_addr,
        dword_t flags) {
    return sys_move_mount_guest(from_dfd, from_path_addr, to_dfd, to_path_addr, flags);
}
