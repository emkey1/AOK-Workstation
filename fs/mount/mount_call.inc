// Part of fs/mount.c, which #includes it here: mount(2) -- its options, devtmpfs, bind mounts -- and umount2, pivot_root.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

// Checks whether `flag` appears as a whole comma-separated token in `info`
// (a mount option string like "rw,noexec,relatime"), not just as a substring.
bool mount_param_flag(const char *info, const char *flag) {
    // Optimization: Hoist strlen(flag) to avoid recalculating it inside the loop
    size_t flag_len = strlen(flag);
    while (*info != '\0') {
        // Corrected logic: Verify exact prefix match and then properly advance past the comma
        if (strncmp(info, flag, flag_len) == 0 && (info[flag_len] == ',' || info[flag_len] == '\0'))
            return true;
        info += strcspn(info, ",");
        if (*info == ',')
            info++;
    }
    return false;
}

// -- devtmpfs over an already-working /dev --
//
// A devtmpfs mount normally gets the real filesystem (fs/tmp.c), which
// publishes iSH's device nodes into the fresh mount. The one case that must
// NOT is a mount over a /dev that already works: iSH's main /dev is created
// on the root filesystem before init ever runs (AppDelegate.m on the app,
// main.c on the command line) and accumulates live state -- POSIX shared
// memory under /dev/shm, the devpts mount, a bound /dev/log, whatever the
// user put there -- none of which a fresh mount can carry over. Covering it
// with an empty-but-for-our-nodes tmpfs would hide all of that to publish
// device nodes that are, by definition, already present.
//
// So: if the target already holds real device nodes, the directory itself is
// what gets mounted there: a bind of it on itself, with any missing node
// repaired (devtmpfs_mount_over_populated). Everything in it stays, and it is
// a mount point, as /dev always is on Linux. Succeeding without mounting
// anything, as this did before, was not enough: systemd sets the propagation
// of /dev before it gives a service its credentials, that is EINVAL on a
// directory that is not a mount point, and journald, sysctl, sysusers and
// tmpfiles all failed to start. Otherwise -- an empty /dev, or one holding the
// regular-file stand-ins a Docker-exported tarball ships instead of real
// nodes -- do a real mount, which is the case that was silently broken:
// mounting devtmpfs there used to "succeed" and leave the directory empty.
static bool devtmpfs_target_is_populated(const char *point) {
    for (size_t i = 0; i < dev_standard_nodes_count; i++) {
        char path[MAX_PATH];
        if (snprintf(path, sizeof(path), "%s/%s", point, dev_standard_nodes[i].name) >= (int) sizeof(path))
            continue;
        struct statbuf stat;
        // Deliberately a TYPE test and not mere existence: the regular file a
        // tarball leaves at /dev/null is exactly what this must not accept.
        // Compared against the entry's own type rather than S_ISCHR, now that
        // the table can describe a block device -- otherwise a match on
        // /dev/aokswap0 would be ignored (harmless today, since a char entry
        // precedes it, and wrong the moment the table is reordered).
        mode_t_ want = dev_standard_nodes[i].is_block ? S_IFBLK : S_IFCHR;
        if (generic_statat(AT_PWD, path, &stat, false) == 0 &&
            (stat.mode & S_IFMT) == want)
            return true;
    }
    return false;
}

// Best-effort in-place equivalent of what the devtmpfs population does for a
// fresh mount. Errors are ignored on purpose: this runs on a /dev that is
// already working, so a node we cannot create is a node the caller was living
// without anyway, and failing the mount over it would be a regression.
static void devtmpfs_repair_nodes(const char *point) {
    for (size_t i = 0; i < dev_standard_nodes_count; i++) {
        char path[MAX_PATH];
        if (snprintf(path, sizeof(path), "%s/%s", point, dev_standard_nodes[i].name) >= (int) sizeof(path))
            continue;
        dev_t_ dev = dev_make(dev_standard_nodes[i].major, dev_standard_nodes[i].minor);
        // The entry's own type, since the table can describe a block device.
        mode_t_ fmt = dev_standard_nodes[i].is_block ? S_IFBLK : S_IFCHR;
        struct statbuf stat;
        int err = generic_statat(AT_PWD, path, &stat, false);
        if (err == 0 && (stat.mode & S_IFMT) == fmt && stat.rdev == dev)
            continue;
        if (err == 0 && (stat.mode & S_IFMT) != fmt)
            generic_unlinkat(AT_PWD, path); // the regular-file stand-in case
        else if (err == 0)
            continue; // right type, some other rdev: leave it alone
        generic_mknodat(AT_PWD, path, fmt | dev_standard_nodes[i].mode, dev);
    }
    char net[MAX_PATH], tun[MAX_PATH];
    if (snprintf(net, sizeof(net), "%s/net", point) < (int) sizeof(net) &&
            snprintf(tun, sizeof(tun), "%s/tun", net) < (int) sizeof(tun)) {
        generic_mkdirat(AT_PWD, net, 0755);
        generic_mknodat(AT_PWD, tun, S_IFCHR | 0666, dev_make(MISC_MAJOR, DEV_TUN_MINOR));
    }
}

#define MS_SUPPORTED (MS_READONLY_|MS_NOSUID_|MS_NODEV_|MS_NOEXEC_|MS_REMOUNT_|MS_NOATIME_|MS_NODIRATIME_|MS_SILENT_|MS_RELATIME_|MS_STRICTATIME_)
#define MS_FLAGS (MS_READONLY_|MS_NOSUID_|MS_NODEV_|MS_NOEXEC_|MS_NOATIME_|MS_NODIRATIME_|MS_RELATIME_|MS_STRICTATIME_)

// Operation-selector bits: like Linux's do_mount(), these pick *what* the call
// does rather than acting as plain mount options.
#define MS_PROPAGATION (MS_SHARED_|MS_PRIVATE_|MS_SLAVE_|MS_UNBINDABLE_)
#define MS_OP (MS_REMOUNT_|MS_BIND_|MS_MOVE_|MS_PROPAGATION)
// Flags AOK-Workstation accepts but does not act on: durability/atime/symlink-resolution
// niceties. Without mount namespaces these are effectively no-ops, so we strip
// them rather than reject the whole mount. MS_REC stays in this set so a
// recursive propagation change (mount --make-rprivate) is still accepted as a
// no-op, but the bind path does act on it (bind_replicate_submounts).
#define MS_IGNORED (MS_SYNCHRONOUS_|MS_MANDLOCK_|MS_DIRSYNC_|MS_NOSYMFOLLOW_|MS_REC_|MS_POSIXACL_|MS_I_VERSION_|MS_KERNMOUNT_|MS_LAZYTIME_)

static int do_bind_mount(const char *norm_source, const char *point, const char *info, int flags);

// See devtmpfs_target_is_populated. `flags` are those of the mount(2) call or of the fsmount().
static int devtmpfs_mount_over_populated(const char *point, int flags) {
    devtmpfs_repair_nodes(point);
    // Mounted already, by an earlier call or by whoever made this root's /dev.
    if (mount_exists_at_point(point))
        return 0;
    int err = do_bind_mount(point, point, "", flags & MS_FLAGS);
    if (err < 0)
        return err;
    mount_set_display_source(point, "devtmpfs");
    // Unlike a mount that shows something else, this one covers nothing: what
    // is mounted below (/dev/pts, /dev/shm) is below it now.
    lock(&mounts_lock, 0);
    mount_propagate_at_locked(point, false);
    unlock(&mounts_lock);
    proc_mountinfo_notify_changed();
    return 0;
}

// Create a bind mount at `point` aliasing the already-normalized guest path
// `norm_source`. The bind carries no backing of its own: it shares the source's
// real mount via bind_origin/bind_prefix, and find_mount_and_trim_path() does the
// redirect for every path operation.
static int do_bind_mount(const char *norm_source, const char *point, const char *info, int flags) {
    char src[MAX_PATH];
    if (strlen(norm_source) >= sizeof(src))
        return _ENAMETOOLONG;
    strcpy(src, norm_source);

    // Resolve the source to its real backing mount and the path relative to that
    // mount. find_mount_and_trim_path applies any existing bind redirect, so the
    // origin captured here is always a real (non-bind) mount and `src` becomes the
    // source path relative to it. The returned reference is handed to the bind.
    struct mount *origin = find_mount_and_trim_path(src);
    if (origin == NULL)
        return _EINVAL;

    // The mount the source is on, for what a bind takes from it: its peer
    // group and its master (a bind of a shared mount is its peer). An
    // unbindable one is what the name says.
    int source_shared = 0, source_master = 0;
    bool source_unbindable = false;
    lock(&mounts_lock, 0);
    struct mount *holder;
    list_for_each_entry(&mounts, holder, mounts) {
        size_t n = holder->point_len;
        if (strncmp(norm_source, holder->point, n) == 0 && (norm_source[n] == '/' || norm_source[n] == '\0')) {
            source_shared = holder->shared_id;
            source_master = holder->master_id;
            source_unbindable = holder->unbindable;
            break;
        }
    }
    unlock(&mounts_lock);
    if (source_unbindable) {
        mount_release(origin);
        return _EINVAL;
    }

    // calloc for the same reason as do_mount above.
    struct mount *bind = calloc(1, sizeof(struct mount));
    if (bind == NULL) {
        mount_release(origin);
        return _ENOMEM;
    }
    bind->point = strdup(point);
    bind->point_len = strlen(point);
    bind->source = strdup(norm_source);
    // A bind reports its origin's name (mount_display_source), but must NOT alias
    // it here, or umounting the bind would free the name out from under the
    // origin (`mount --bind / /mnt/x`).
    bind->display_source = NULL;
    bind->info = strdup(info);
    bind->bind_prefix = strdup(src);
    if (bind->point == NULL || bind->source == NULL || bind->info == NULL || bind->bind_prefix == NULL) {
        free((void *) bind->point);
        free((void *) bind->source);
        free((void *) bind->info);
        free((void *) bind->bind_prefix);
        free(bind);
        mount_release(origin);
        return _ENOMEM;
    }
    bind->flags = flags;
    bind->fs = origin->fs;
    bind->refcount = 0;
    bind->root_fd = -1;
    bind->data = NULL;
    bind->fake_dev = origin->fake_dev; // a bind shares the origin's superblock
    bind->bind_origin = origin; // keeps the reference returned above
    // A mount of its own, so an ID of its own, as a Linux bind has.
    bind->id = mount_new_id();
    bind->shared_id = source_shared;
    bind->master_id = source_master;

    lock(&mounts_lock, 0);
    // keep the mounts list ordered by descending mount-point length
    struct mount *after;
    list_for_each_entry(&mounts, after, mounts) {
        if (after->point_len <= bind->point_len)
            break;
    }
    list_add_before(&after->mounts, &bind->mounts);
    unlock(&mounts_lock);
    return 0;
}

// mount --rbind: replicate every mount already sitting under the source
// subtree at the corresponding path under the new bind. Linux clones the
// subtree atomically; here each submount is re-bound one by one, best-effort
// -- a submount that fails (ENOMEM, over-long path) is skipped rather than
// unwinding the whole operation, matching this file's lenient treatment of
// mount niceties. The snapshot is taken before any replica is created, so a
// target inside the source subtree (mount --rbind / /mnt/x) terminates
// instead of finding and copying its own copies. The one post-attach mount the
// snapshot can still see is the parent bind itself, created just before this
// runs -- when the target sits inside the source subtree it matches the scan
// and would clone itself (/mnt/x/mnt/x), which Linux's clone-then-attach
// order never produces, so it is excluded by exact point.
// The flags the mount holding `path` is locked with (kernel/fs.h): a bind of
// anything on it carries them, and they stay locked on the bind, or binding
// a read-only mount somewhere else would be the way to write to it.
// The settings the mount has, `settings`, go with a bind too, locked or not: a
// bind of a mount that is read-only and nosuid is read-only and nosuid (Linux's
// clone_mnt), until a remount says otherwise.
static int mount_locked_flags_at(const char *path, int *settings) {
    *settings = 0;
    char copy[MAX_PATH];
    if (strlen(path) >= sizeof(copy))
        return 0;
    strcpy(copy, path);
    struct mount *mount = mount_find(copy);
    if (mount == NULL)
        return 0;
    int locked_flags = mount->locked_flags;
    *settings = mount->flags & MS_FLAGS;
    mount_release(mount);
    return locked_flags;
}

// Is a locked mount mounted below `path`? A bind that is not recursive would
// show what it covers (Linux's has_locked_children).
static bool mount_locked_below(const char *path) {
    size_t len = strlen(path);
    bool found = false;
    lock(&mounts_lock, 0);
    struct mount *mount;
    list_for_each_entry(&mounts, mount, mounts) {
        if (mount->locked && !mount->detached && !mount->lazy_umount && mount->point_len > len &&
                strncmp(mount->point, path, len) == 0 && mount->point[len] == '/') {
            found = true;
            break;
        }
    }
    unlock(&mounts_lock);
    return found;
}

// The mount on top at `point` takes this lock state. (A bind just made.)
static void mount_set_lock_at(const char *point, bool locked, int locked_flags) {
    lock(&mounts_lock, 0);
    struct mount *mount;
    list_for_each_entry(&mounts, mount, mounts) {
        if (!mount->detached && !mount->lazy_umount && strcmp(mount->point, point) == 0) {
            mount->locked = locked;
            mount->locked_flags = locked_flags;
            break;
        }
    }
    unlock(&mounts_lock);
}

static void bind_replicate_submounts(const char *norm_source, const char *point, const char *info, int flags) {
    size_t src_len = strlen(norm_source);
    // Collect the submount points under the lock, then bind with it dropped:
    // do_bind_mount resolves paths and takes mounts_lock itself.
    size_t count = 0, cap = 0;
    char **subs = NULL;
    // Each copy is locked as the mount it is a copy of is, flags included.
    struct { bool locked; int flags, settings; } *locks = NULL;
    lock(&mounts_lock, 0);
    struct mount *mount;
    list_for_each_entry(&mounts, mount, mounts) {
        if (mount->point_len <= src_len || strncmp(mount->point, norm_source, src_len) != 0 ||
                mount->point[src_len] != '/')
            continue;
        if (strcmp(mount->point, point) == 0)
            continue;
        if (count == cap) {
            size_t new_cap = cap == 0 ? 8 : cap * 2;
            char **grown = realloc(subs, new_cap * sizeof(*subs));
            if (grown == NULL)
                break;
            subs = grown;
            void *grown_locks = realloc(locks, new_cap * sizeof(*locks));
            if (grown_locks == NULL)
                break;
            locks = grown_locks;
            cap = new_cap;
        }
        subs[count] = strdup(mount->point);
        if (subs[count] == NULL)
            break;
        locks[count].locked = mount->locked;
        locks[count].flags = mount->locked_flags;
        locks[count].settings = mount->flags & MS_FLAGS;
        count++;
    }
    unlock(&mounts_lock);

    for (size_t i = 0; i < count; i++) {
        char sub_point[MAX_PATH];
        int n = snprintf(sub_point, sizeof(sub_point), "%s%s", point, subs[i] + src_len);
        if (n > 0 && (size_t) n < sizeof(sub_point) &&
                do_bind_mount(subs[i], sub_point, info,
                        flags | locks[i].settings | locks[i].flags) >= 0 &&
                (locks[i].locked || locks[i].flags != 0))
            mount_set_lock_at(sub_point, locks[i].locked, locks[i].flags);
        free(subs[i]);
    }
    free(subs);
    free(locks);
}

// A directory bind made by the kernel itself, as `mount --bind SOURCE POINT`
// would make it but with no capability check -- for kernel/foreign_exec.c,
// which gives a root the /proc, /dev, ... a program run inside it needs. Both
// must be directories; POINT is resolved from the current task's view.
// Bind SOURCE at POINT, both of which exist and are of one kind: directories
// (want_dir) or regular files.
static int mount_bind_same_kind(const char *source, const char *point, bool want_dir) {
    struct statbuf stat;
    int err = generic_statat(AT_PWD, source, &stat, 0);
    if (err < 0)
        return err;
    if (want_dir ? !S_ISDIR(stat.mode) : !S_ISREG(stat.mode))
        return want_dir ? _ENOTDIR : _EINVAL;
    if ((err = generic_statat(AT_PWD, point, &stat, 0)) < 0)
        return err;
    if (want_dir ? !S_ISDIR(stat.mode) : !S_ISREG(stat.mode))
        return want_dir ? _ENOTDIR : _EINVAL;
    char norm_source[MAX_PATH], norm_point[MAX_PATH];
    if ((err = path_normalize(AT_PWD, source, norm_source, N_SYMLINK_FOLLOW | N_MOUNT_POINT)) < 0)
        return err;
    if ((err = path_normalize(AT_PWD, point, norm_point, N_SYMLINK_FOLLOW | N_MOUNT_POINT)) < 0)
        return err;
    int settings;
    int locked = mount_locked_flags_at(norm_source, &settings);
    err = do_bind_mount(norm_source, norm_point, "", settings | locked);
    if (err >= 0) {
        lock(&mounts_lock, 0);
        mount_propagate_at_locked(norm_point, false);
        unlock(&mounts_lock);
        proc_mountinfo_notify_changed();
    }
    return err;
}

int mount_bind_dir(const char *source, const char *point) {
    return mount_bind_same_kind(source, point, true);
}

int mount_bind_file(const char *source, const char *point) {
    return mount_bind_same_kind(source, point, false);
}

dword_t sys_mount_guest(guest_addr_t source_addr, guest_addr_t point_addr, guest_addr_t type_addr, dword_t flags, guest_addr_t data_addr) {
    // Linux requires CAP_SYS_ADMIN for every door into the mount table.
    // The app's own boot-time mounts go through do_mount() directly and are
    // unaffected; this gate is only on the guest syscall path.
    if (!current_may_mount())
        return _EPERM;
    // source/data/type are copy_mount_string() args in Linux (strndup_user,
    // EINVAL when over-long), NOT getname() pathnames -- so they keep the plain
    // user_read_string path. Only the mount point below is a real getname path.
    char source[MAX_PATH] = "";
    if (source_addr != 0 && user_read_string(source_addr, source, sizeof(source)))
        return _EFAULT;
    char point_raw[MAX_PATH];
    int path_err = user_read_path(point_addr, point_raw, sizeof(point_raw));
    if (path_err)
        return path_err;
    char data[MAX_PATH] = "";
    if (data_addr != 0 && user_read_string(data_addr, data, sizeof(data)))
        return _EFAULT;
    char type[100] = "";
    if (type_addr != 0 && user_read_string(type_addr, type, sizeof(type)))
        return _EFAULT;
    STRACE("mount(\"%s\", \"%s\", \"%s\", %#x, \"%s\")", source, point_raw, type, flags, data_addr != 0 ? data : NULL);

    // The magic number 2.2-era callers put in the top half of the flags, and
    // some still do (bubblewrap passes MS_MGC_VAL with every bind): Linux's
    // path_mount discards it before it reads a single flag.
    if ((flags & 0xffff0000) == 0xc0ed0000)
        flags &= ~0xffff0000;
    dword_t unhandled = flags & ~MS_SUPPORTED & ~MS_OP & ~MS_IGNORED;
    if (unhandled) {
        FIXME("missing mount flags %#x from %s[%d]", unhandled, current->comm, current->pid);
        return _EINVAL;
    }

    // A propagation-type change (mount --make-[r]private/shared/slave/
    // unbindable) is its own operation that carries no new filesystem: see
    // "Propagation" above. systemd issues these at boot, and a sandbox makes
    // its tree private or slave before anything else.
    bool change_type = (flags & MS_PROPAGATION) && !(flags & (MS_BIND_ | MS_REMOUNT_));

    struct statbuf stat;
    int err = generic_statat(AT_PWD, point_raw, &stat, 0);
    if (err < 0)
        return err;
    // A bind is exempt from the directory requirement: Linux allows binding a
    // single file over another file. Dir-onto-dir or non-dir-onto-non-dir;
    // the mixed cases are rejected in the bind branch once the source has
    // been stat'd too. Nor does changing a mount's propagation ask what it
    // is mounted on.
    if (!S_ISDIR(stat.mode) && !(flags & MS_BIND_) && !change_type)
        return _ENOTDIR;

    err = landlock_check_mounting();
    if (err < 0)
        return err;

    char point[MAX_PATH];
    err = path_normalize(AT_PWD, point_raw, point, N_SYMLINK_FOLLOW | N_MOUNT_POINT);
    if (err < 0)
        return err;
    // A point inside a detached mount -- reachable only from a cwd or dirfd
    // already in it -- is in no mount tree for a mount to join or be changed
    // in. Linux's check_mnt() refuses it with EINVAL for every operation.
    // (A mount namespace's tree is under a staging point too, and that is
    // not this: its points are in the caller's tree. kernel/mnt_ns.h.)
    if (!mnt_ns_has_point(mnt_ns_current(), point))
        return _EINVAL;

    if (change_type) {
        // One kind at a time (Linux's flags_to_propagation_type).
        int kind = flags & MS_PROPAGATION;
        if (kind & (kind - 1))
            return _EINVAL;
        return mount_change_propagation(strcmp(point, "/") == 0 ? "" : point, kind, (flags & MS_REC_) != 0);
    }

    // MS_MOVE and MS_BIND name an existing path as their "source"; resolve it
    // before taking mounts_lock (path_normalize / find_mount_and_trim_path
    // re-enter mount_find, which takes the lock).
    char op_source[MAX_PATH];
    // MS_REMOUNT names an existing mount by its POINT and ignores the source
    // -- callers pass NULL for it -- so resolving one would be resolving
    // nothing. MS_REMOUNT|MS_BIND is the common shape here: it means "change
    // the flags on the bind mounted at this point", not "make a bind".
    if ((flags & MS_BIND_) && !(flags & MS_REMOUNT_)) {
        // A namespace's file is not found by a path: it is the namespace, for as
        // long as this mount holds it, whatever becomes of the process.
        struct statbuf named;
        err = generic_statat(AT_PWD, source, &named, 0);
        if (err < 0)
            return err;
        if (named.dev == FAKE_DEV_MINOR_NSFS && S_ISREG(named.mode)) {
            if (S_ISDIR(stat.mode))
                return _ENOTDIR;
            struct fd *ns = generic_openat(AT_PWD, source, O_RDONLY_, 0);
            if (IS_ERR(ns))
                return PTR_ERR(ns);
            err = nsfs_mount(ns, point, flags & MS_FLAGS);
            fd_close(ns);
            if (err >= 0) {
                lock(&mounts_lock, 0);
                mount_propagate_at_locked(point, false);
                unlock(&mounts_lock);
                proc_mountinfo_notify_changed();
            }
            return err;
        }
    }
    if ((flags & (MS_MOVE_ | MS_BIND_)) && !(flags & MS_REMOUNT_)) {
        err = path_normalize(AT_PWD, source, op_source, N_SYMLINK_FOLLOW | N_MOUNT_POINT);
        if (err < 0)
            return err;
        // Nor is anything bound or moved out of one.
        if ((flags & MS_BIND_) && !mnt_ns_has_point(mnt_ns_current(), op_source))
            return _EINVAL;
    }

    // A bind shares the source mount's backing; do_bind_mount resolves the source
    // and takes mounts_lock itself, so dispatch it before we lock here.
    //
    // Not when MS_REMOUNT is also set. `mount -o remount,bind,ro <point>` --
    // how every caller makes an existing bind read-only, and what a container
    // runtime does for each of its read-only bind mounts -- took this branch
    // and tried to CREATE a bind from a source that was never given, so it
    // failed and the mount stayed writable. It belongs to the MS_REMOUNT
    // handling below, which changes the flags on the mount already at that
    // point.
    if ((flags & MS_BIND_) && !(flags & MS_REMOUNT_)) {
        struct statbuf source_stat;
        err = generic_statat(AT_PWD, source, &source_stat, 0);
        if (err < 0)
            return err;
        if (S_ISDIR(source_stat.mode) != S_ISDIR(stat.mode))
            return _ENOTDIR;
        if (!(flags & MS_REC_) && mount_locked_below(op_source))
            return _EINVAL;
        int settings;
        int inherited = mount_locked_flags_at(op_source, &settings);
        err = do_bind_mount(op_source, point, data, (flags & MS_FLAGS) | settings | inherited);
        if (err >= 0) {
            if (inherited != 0)
                mount_set_lock_at(point, false, inherited);
            if (flags & MS_REC_)
                bind_replicate_submounts(op_source, point, data, flags & MS_FLAGS);
            // What was mounted below the point is under the bind now. Not the
            // copies a recursive bind has just made there: they are its own.
            lock(&mounts_lock, 0);
            mount_cover_at_locked(point, true);
            mount_propagate_at_locked(point, (flags & MS_REC_) != 0);
            unlock(&mounts_lock);
            proc_mountinfo_notify_changed();
        }
        return err;
    }

    // A new filesystem, by a caller whose CAP_SYS_ADMIN is a user namespace's
    // and not the machine's: only the kinds that give it nothing but memory.
    if (!(flags & (MS_MOVE_ | MS_REMOUNT_)) && !current_capable(CAP_SYS_ADMIN_) &&
            !fs_type_unprivileged_ok(type))
        return _EPERM;
    // A daemon's device nodes are not devices to anyone it was not mounted
    // by the machine for: Linux marks a mount made in a user namespace
    // SB_I_NODEV, and here that is nodev.
    if (!(flags & (MS_MOVE_ | MS_REMOUNT_)) && !current_capable(CAP_SYS_ADMIN_) &&
            strcmp(type, "fuse") == 0)
        flags |= MS_NODEV_;

    // Before taking the lock: both helpers resolve guest paths, which re-enters
    // mount_find() and takes mounts_lock (it isn't recursive). MS_MOVE/MS_REMOUNT
    // name an existing mount rather than creating one, so they skip this.
    if (strcmp(type, "devtmpfs") == 0 && !(flags & (MS_MOVE_ | MS_REMOUNT_)) &&
            devtmpfs_target_is_populated(point))
        return devtmpfs_mount_over_populated(point, flags);
    if (strcmp(type, "overlay") == 0 && !(flags & (MS_MOVE_ | MS_REMOUNT_))) {
        int err = overlay_prepare(data, false);
        if (err < 0)
            return err;
    }

    lock(&mounts_lock, 0);
    if (flags & MS_MOVE_) {
        struct mount *mount, *found = NULL;
        list_for_each_entry(&mounts, mount, mounts) {
            // Not one umount -l has detached: see do_umount_flags.
            if (!mount->lazy_umount && strcmp(mount->point, op_source) == 0) {
                found = mount;
                break;
            }
        }
        // (A locked mount stays where it is: moving it would show what is
        // under it.)
        if (found == NULL || found->locked) {
            unlock(&mounts_lock);
            return _EINVAL;
        }
        // Nor one that sits under a shared mount: taking it away there would
        // be an unmount to propagate, and Linux refuses instead.
        struct mount *moved_from = mount_parent_locked(found);
        if (moved_from != NULL && moved_from->shared_id != 0) {
            unlock(&mounts_lock);
            return _EINVAL;
        }
        // Not onto itself, nor into its own tree.
        size_t source_len = strlen(op_source);
        if (strncmp(point, op_source, source_len) == 0 &&
                (point[source_len] == '/' || point[source_len] == '\0')) {
            unlock(&mounts_lock);
            return _ELOOP;
        }
        const char *new_point = strdup(point);
        if (new_point == NULL) {
            unlock(&mounts_lock);
            return _ENOMEM;
        }
        // With what is mounted in it (mount_subtree_collect_locked).
        struct mount_subtree tree;
        int tree_err = mount_subtree_collect_locked(found, op_source, point, &tree);
        if (tree_err < 0) {
            free((void *) new_point);
            unlock(&mounts_lock);
            return tree_err;
        }
        // It uncovers what it was over, and covers what it lands on.
        mount_uncover_locked(found);
        free((void *) found->point);
        found->point = new_point;
        found->point_len = strlen(new_point);
        // keep the mounts list ordered by descending mount-point length
        list_remove(&found->mounts);
        struct mount *after;
        list_for_each_entry(&mounts, after, mounts) {
            if (after->point_len <= found->point_len)
                break;
        }
        list_add_before(&after->mounts, &found->mounts);
        mount_cover_below_locked(found, MOUNT_COVER_ALL);
        mount_subtree_place_locked(&tree, op_source, point);
        // Where it lands it is a new mount, to whatever receives from there.
        mount_propagate_tree_locked(found, &tree);
        found->refcount++;  // for mount_notify_relocated
        unlock(&mounts_lock);
        mount_notify_relocated(found, op_source, point);
        mount_subtree_notify(&tree);
        proc_mountinfo_notify_changed();
        return 0;
    }

    if (flags & MS_REMOUNT_) {
        struct mount *mount;
        bool found = false;
        list_for_each_entry(&mounts, mount, mounts) {
            bool is_root_remount = strcmp(point, "/") == 0 && mount->point[0] == '\0';
            if (strcmp(point, mount->point) == 0 || is_root_remount) {
                // The filesystem's own options (tmpfs's size=) first, so a
                // refusal changes nothing. MS_REMOUNT|MS_BIND changes the
                // mount's flags alone, as on Linux.
                // A bind has no filesystem of its own to reconfigure: its
                // origin's is the one (and every mount of a copied mount
                // namespace is a bind, so `mount -o remount /` gets here).
                //
                // Which is why it is asked whose that filesystem is. Without
                // MS_BIND this is a reconfiguration, with options or without,
                // and it was anyone's with CAP_SYS_ADMIN in a namespace of
                // their own: the root of a sandbox could give the machine's
                // tmpfs a size of its choosing for everybody. Linux's
                // do_remount: EPERM unless the caller administers the
                // namespace the filesystem was mounted in. Measured on 6.12,
                // as the root of a new user and mount namespace: remount of /
                // and of /dev/shm EPERM, with their own flags and no options;
                // the same with MS_BIND 0; a tmpfs mounted there, remounted
                // with size= and ro, 0.
                if (!(flags & MS_BIND_) && !mount_sb_admin(mount)) {
                    unlock(&mounts_lock);
                    return _EPERM;
                }
                // Nothing to write to.
                if (mount_sb(mount)->fs == &overlayfs && !(flags & (MS_BIND_ | MS_READONLY_)) &&
                        !overlay_is_writable(mount_sb(mount))) {
                    unlock(&mounts_lock);
                    return _EROFS;
                }
                if ((flags & MS_READONLY_) && !(mount->flags & MS_READONLY_) &&
                        mount_written_locked(mount, !(flags & MS_BIND_))) {
                    unlock(&mounts_lock);
                    return _EBUSY;
                }
                if (mount->fs->remount != NULL && !(flags & MS_BIND_)) {
                    struct mount *sb = mount->bind_origin != NULL ? mount->bind_origin : mount;
                    int err = sb->fs->remount(sb, data);
                    if (err < 0) {
                        unlock(&mounts_lock);
                        return err;
                    }
                }
                // A flag the mount was locked with stays on (kernel/fs.h).
                if (mount->locked_flags & ~flags) {
                    unlock(&mounts_lock);
                    return _EPERM;
                }
                mount->flags = (mount->flags & ~MS_FLAGS) | (flags & MS_FLAGS);
                found = true;
                break;
            }
        }
        unlock(&mounts_lock);
        if (found)
            proc_mountinfo_notify_changed();
        return found ? 0 : _EINVAL;
    }

    const struct fs_ops *fs = NULL;
    for (size_t i = 0; i < sizeof(filesystems)/sizeof(filesystems[0]); i++) {
        if (filesystems[i] && (strcmp(filesystems[i]->name, type) == 0)) {
            fs = filesystems[i];
            break;
        }
    }
    // libfuse mounts with a subtype ("fuse.sshfs", "fuse.rclone"); the part
    // after the dot only names the daemon for mtab display.
    if (fs == NULL && strncmp(type, "fuse.", 5) == 0)
        fs = &fusefs;
    // binfmt_misc is not a mount in AOK's table: the directory already exists
    // in procfs and mounting it brings `register` and `status` into being, the
    // way Linux does. So this accepts the mount and flips the flag procfs
    // reads, rather than creating a mount.
    //
    // This used to accept the mount and do NOTHING, which was unreachable in
    // practice -- mount(8) reads /proc/filesystems first and refused the type
    // before ever calling mount(2) -- but would have handed a direct mount(2)
    // caller (systemd does this) a successful mount of an empty directory, a
    // state Linux cannot produce.
    if (fs == NULL &&
            strcmp(point, "/proc/sys/fs/binfmt_misc") == 0 &&
            (strcmp(type, "binfmt_misc") == 0 ||
             strcmp(source, "binfmt_misc") == 0 ||
             strcmp(source, "none") == 0)) {
        binfmt_misc_set_mounted(true);
        unlock(&mounts_lock);
        proc_mountinfo_notify_changed();
        return 0;
    }
    if (fs == NULL) {
        unlock(&mounts_lock);
        // mount(8) says "unknown filesystem type" to the second, and "wrong fs
        // type, bad option, ..." to the first.
        return type_addr == 0 ? _EINVAL : _ENODEV;
    }

    err = do_mount(fs, source, point, data, flags & MS_FLAGS);
    // The kernel's own mounts (do_mount from boot, the app, a restored
    // session) come in no particular order and cover nothing; a guest's
    // covers what was mounted below its point, as on Linux.
    if (err >= 0) {
        mount_cover_at_locked(point, false);
        mount_propagate_at_locked(point, false);
    }
    unlock(&mounts_lock);
    overlay_prepare_drop();
    if (err >= 0)
        proc_mountinfo_notify_changed();
    return err;
}

dword_t sys_mount(addr_t source_addr, addr_t point_addr, addr_t type_addr, dword_t flags, addr_t data_addr) {
    return sys_mount_guest(source_addr, point_addr, type_addr, flags, data_addr);
}

#define MNT_FORCE_ 1
#define MNT_EXPIRE_ 4
#define UMOUNT_NOFOLLOW_ 8

// Is `path`, as a caller gave it, relative to a working directory on a mount
// that is gone? What it names is on no mount of any namespace, though the path
// it comes to is that of the same file on the mount's origin.
static bool on_gone_mount(const char *path) {
    if (path[0] == '/')
        return false;
    lock(&current->fs->lock, 0);
    struct fd *pwd = fd_retain(current->fs->pwd);
    unlock(&current->fs->lock);
    bool gone = pwd->bind_mount != NULL && mount_bind_gone(pwd->bind_mount);
    fd_close(pwd);
    return gone;
}

dword_t sys_umount2_guest(guest_addr_t target_addr, dword_t flags) {
    // Linux requires CAP_SYS_ADMIN for every door into the mount table.
    // The app's own boot-time mounts go through do_mount() directly and are
    // unaffected; this gate is only on the guest syscall path.
    if (flags & ~(MNT_FORCE_ | MNT_DETACH_ | MNT_EXPIRE_ | UMOUNT_NOFOLLOW_))
        return _EINVAL;
    if (!current_may_mount())
        return _EPERM;
    char target_raw[MAX_PATH];
    int path_err = user_read_path(target_addr, target_raw, sizeof(target_raw));
    if (path_err)
        return path_err;
    char target[MAX_PATH];
    int err = path_normalize(AT_PWD, target_raw, target,
            N_MOUNT_POINT | (flags & UMOUNT_NOFOLLOW_ ? N_SYMLINK_NOFOLLOW : N_SYMLINK_FOLLOW));
    if (err < 0)
        return err;
    if (landlock_limits_files()) {
        struct statbuf there;
        err = generic_statat(AT_PWD, target_raw, &there, AT_SYMLINK_NOFOLLOW_);
        return err < 0 ? err : landlock_check_mounting();
    }

    // check_mnt(): a mount of the caller's namespace, or EINVAL. "." in a
    // directory whose mount is gone is a path on that mount's origin, which is
    // another namespace's: after pivot_root(".", ".") crun unmounts "." until it
    // is refused, and the second time that unmounted the machine's own root,
    // with its /proc and everything else.
    err = _EINVAL;
    if (mnt_ns_has_point(mnt_ns_current(), target) && !on_gone_mount(target_raw)) {
        lock(&mounts_lock, 0);
        guest_umount = true;
        err = do_umount_flags(target, (flags & MNT_DETACH_) != 0);
        guest_umount = false;
        unlock(&mounts_lock);
    }
    if (err >= 0)
        proc_mountinfo_notify_changed();
    // Nothing is mounted there; is there such a file at all?
    struct statbuf stat;
    if (err == _EINVAL && generic_statat(AT_PWD, target_raw, &stat, AT_SYMLINK_NOFOLLOW_) == _ENOENT)
        return _ENOENT;
    return err;
}

dword_t sys_umount2(addr_t target_addr, dword_t flags) {
    return sys_umount2_guest(target_addr, flags);
}

// i386's first umount, which took no flags.
dword_t sys_oldumount(addr_t target_addr) {
    return sys_umount2_guest(target_addr, 0);
}

// pivot_root(new_root, put_old): see mnt_ns_pivot_root.
dword_t sys_pivot_root_guest(guest_addr_t new_root_addr, guest_addr_t put_old_addr) {
    if (!current_may_mount())
        return _EPERM;
    char new_raw[MAX_PATH], old_raw[MAX_PATH];
    int path_err = user_read_path(new_root_addr, new_raw, sizeof(new_raw));
    if (path_err == 0)
        path_err = user_read_path(put_old_addr, old_raw, sizeof(old_raw));
    if (path_err)
        return path_err;
    STRACE("pivot_root(\"%s\", \"%s\")", new_raw, old_raw);
    // Both name directories that exist.
    char new_root[MAX_PATH], put_old[MAX_PATH];
    const char *raw[2] = {new_raw, old_raw};
    char *norm[2] = {new_root, put_old};
    for (int i = 0; i < 2; i++) {
        struct statbuf stat;
        int err = generic_statat(AT_PWD, raw[i], &stat, 0);
        if (err < 0)
            return err;
        if (!S_ISDIR(stat.mode))
            return _ENOTDIR;
        err = path_normalize(AT_PWD, raw[i], norm[i], N_SYMLINK_FOLLOW | N_MOUNT_POINT);
        if (err < 0)
            return err;
    }
    int err = landlock_check_mounting();
    return err < 0 ? err : mnt_ns_pivot_root(new_root, put_old);
}

dword_t sys_pivot_root(addr_t new_root_addr, addr_t put_old_addr) {
    return sys_pivot_root_guest(new_root_addr, put_old_addr);
}

struct list mounts = {&mounts, &mounts};
lock_t mounts_lock = LOCK_INITIALIZER;

// -- new mount API (fsopen/fsconfig/fsmount/move_mount) --
//
// systemd >= 254 unconditionally sets up a private credentials tmpfs for
// EVERY service it spawns (not just ones with LoadCredential=), via exactly
// this sequence: fsopen("tmpfs") -> fsconfig(..., FSCONFIG_CMD_CREATE) ->
// fsmount() -> [write credential files through the returned fd] ->
// fsconfig(..., FSCONFIG_CMD_RECONFIGURE) [apply "ro"] -> move_mount() to
// place it at /run/credentials/<unit>. Before this, all four syscalls were
// silent ENOSYS stubs, so every unit's credential setup failed with "Failed
// to set up credentials: Function not implemented" and the unit never ran.
//
// iSH has no per-task mount namespaces, so "detached mount, not yet visible
// anywhere" is modeled as a real mount at a private, hidden mountpoint
// (/.ish-fsmount/<n>) -- fsmount()'s returned fd is an ordinary, fully
// functional directory fd on it (so callers can write into it immediately,
// exactly as real Linux's detached-mount semantics allow), and move_mount()
// simply relocates that mount's point in the global mounts list, matching
// sys_mount's own MS_MOVE handling above. This only supports the one usage
// pattern real callers of this API actually exercise (a fresh fsopen'd
// filesystem, immediately fsmount'd and then move_mount'd into place via
// MOVE_MOUNT_F_EMPTY_PATH) -- not open_tree-sourced moves or in-place
// (MOVE_MOUNT_T_EMPTY_PATH) placement, which remain unimplemented.
static struct mount *mount_at_point_locked(const char *point);

struct fscontext_data {
    const struct fs_ops *fs;
    bool created;
    bool mounted;           // fsmount() has handed it out, or fspick() found it so
    bool readonly;
    bool readonly_asked;    // "ro" or "rw" was ever set
    // binfmt_misc is not a mount in AOK's table -- the directory already exists
    // in procfs and "mounting" it brings `register` and `status` into being
    // (fs/proc/sys.c). It still has to be reachable through the NEW mount API,
    // because util-linux 2.41's libmount tries fsopen FIRST and only falls back
    // to mount(2) on ENOSYS: an ENODEV from fsopen made it report "unknown
    // filesystem type" and never call mount(2) at all, so the working mount(2)
    // path below was dead for every caller that used the tool.
    bool binfmt_misc;
    char point[MAX_PATH];
    // What fsconfig set, as mount(2)'s option string: "size=5m,mode=1777".
    // Until FSCONFIG_CMD_CREATE these are the new filesystem's options; after
    // it, what the next FSCONFIG_CMD_RECONFIGURE applies.
    char options[MAX_PATH];
    // The "source" parameter, the first column of /proc/mounts.
    char source[256];
    // The mount CREATE made, by its ID: move_mount changes its point, and
    // a reconfigure still has to find it.
    int mount_id;
};
