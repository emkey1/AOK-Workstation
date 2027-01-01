// Part of fs/mount.c, which #includes it here: mount namespaces and pivot_root's core.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

// ---- Mount namespaces (kernel/mnt_ns.h) ------------------------------------

struct mnt_namespace init_mnt_ns = {
    .refcount = 1,
    // Linux's PROC_MNT_INIT_INO... which it has no constant for: the first
    // dynamic one a boot hands out, and what /proc/<pid>/ns/mnt has read here.
    .inode = 4026531840ul,
};

struct mnt_namespace *mnt_ns_current(void) {
    return mnt_ns_or_init(current != NULL ? current->mnt_ns : NULL);
}

// Linux's may_mount(): CAP_SYS_ADMIN in the user namespace the caller's
// mount namespace belongs to. In the machine's own that is the machine's
// CAP_SYS_ADMIN, as it always was; a mount namespace made inside a user
// namespace is its maker's to arrange.
static bool current_may_mount(void) {
    return ns_capable(mnt_ns_current()->user_ns, CAP_SYS_ADMIN_);
}

// The mount whose filesystem `mount` shows: itself, or what it is a bind of.
static const struct mount *mount_sb(const struct mount *mount) {
    while (mount->bind_origin != NULL)
        mount = mount->bind_origin;
    return mount;
}

// Linux's SB_I_NODEV: see struct mount's sb_user_ns. Not devpts, whose nodes
// are the terminals it exists to hand out and nothing a mounter chose
// (devpts_fill_super clears the flag for the same reason).
bool mount_sb_nodev(const struct mount *mount) {
    const struct mount *sb = mount_sb(mount);
    return sb->sb_user_ns != 0 && strcmp(sb->fs->name, "devpts") != 0;
}

int mount_create_refused(const struct mount *mount) {
    struct user_namespace *ns = mount_sb(mount)->sb_user_ns_held;
    return ns != NULL && (user_ns_from_kuid(ns, current->fsuid) == USER_NS_INVALID_ID ||
            user_ns_from_kgid(ns, current->fsgid) == USER_NS_INVALID_ID) ? _EOVERFLOW : 0;
}

// May the caller reconfigure the filesystem under `mount`? Linux asks
// ns_capable(sb->s_user_ns, CAP_SYS_ADMIN). Here: the machine's
// administrator, or CAP_SYS_ADMIN in the very namespace the filesystem was
// mounted in -- an ancestor namespace's holder that is not the machine's is
// refused, where Linux would let it.
static bool mount_sb_admin(const struct mount *mount) {
    if (current_capable(CAP_SYS_ADMIN_))
        return true;
    struct user_namespace *ns = current_user_ns();
    return ns != NULL && mount_sb(mount)->sb_user_ns == ns->inode &&
        ns_capable(ns, CAP_SYS_ADMIN_);
}

// The filesystems a caller without the machine's CAP_SYS_ADMIN may mount
// afresh (Linux's FS_USERNS_MOUNT): ones that are made of nothing but memory
// and the kernel's own state, and FUSE, whose files are whatever a daemon of
// the caller's own says (fs/fuse.c speaks to it in the caller's user
// namespace, and lets no one else in without allow_other, and then only that
// namespace). And overlays, which are made of directories the caller can reach
// (fs/overlay.c, ovl_mounter_may_change). Never one that is a window onto storage -- that is how a
// sandbox would mount its way to files it was not given.
static bool fs_type_unprivileged_ok(const char *type) {
    return strcmp(type, "tmpfs") == 0 ||
        // It shows a pid namespace: for its administrator.
        (strcmp(type, "proc") == 0 &&
            ns_capable(current->pid_ns != NULL ? current->pid_ns->user_ns : NULL, CAP_SYS_ADMIN_)) ||
        strcmp(type, "sysfs") == 0 || strcmp(type, "devpts") == 0 ||
        strcmp(type, "fuse") == 0 || strcmp(type, "overlay") == 0 ||
        // The message queues are the IPC namespace's: its administrator's.
        (strcmp(type, "mqueue") == 0 && ns_capable(ipc_ns_current()->user_ns, CAP_SYS_ADMIN_));
}

bool mnt_ns_has_point(const struct mnt_namespace *ns, const char *point) {
    size_t staging = mount_staging_point_len(point, strlen(point));
    if (ns->root_len == 0)
        return staging == 0;
    return staging == ns->root_len && memcmp(point, ns->root, ns->root_len) == 0;
}

// A mount that is in `ns`'s tree now: one a lazy unmount has parked is in no
// tree, wherever it is. Caller holds mounts_lock.
static bool mount_in_ns_locked(const struct mount *mount, const struct mnt_namespace *ns) {
    return !mount->detached && !mount->lazy_umount && mnt_ns_has_point(ns, mount->point);
}

struct mnt_namespace *mnt_ns_retain(struct mnt_namespace *ns) {
    if (ns == NULL || ns == &init_mnt_ns)
        return ns;
    lock(&mounts_lock, 0);
    ns->refcount++;
    unlock(&mounts_lock);
    return ns;
}

// The last task, or the last descriptor naming it, is gone: its tree goes
// with it, each mount as a lazy unmount takes one -- destroyed if nothing is
// open in it, kept alive off every tree for whoever still holds a descriptor
// there (one passed to a process in another namespace, say).
void mnt_ns_release(struct mnt_namespace *ns) {
    if (ns == NULL || ns == &init_mnt_ns)
        return;
    lock(&mounts_lock, 0);
    if (--ns->refcount != 0) {
        unlock(&mounts_lock);
        return;
    }
    for (struct mnt_namespace **link = &mnt_namespaces; *link != NULL; link = &(*link)->next_ns) {
        if (*link == ns) {
            *link = ns->next_ns;
            break;
        }
    }
    fanotify_mntns_gone_locked(ns);
    // Deepest first, which is the list's order; and from the top each time,
    // since taking one mount out can take others with it.
    bool again = true;
    while (again) {
        again = false;
        struct mount *mount;
        list_for_each_entry(&mounts, mount, mounts) {
            if (!mount_in_ns_locked(mount, ns))
                continue;
            mount_detach_one(mount);
            again = true;
            break;
        }
    }
    unlock(&mounts_lock);
    proc_mountinfo_notify_changed();
    user_ns_release(ns->user_ns);
    free(ns->home);
    free(ns);
}

void mnt_ns_home_path(const struct mnt_namespace *ns, char *out) {
    lock(&mounts_lock, 0);
    snprintf(out, MAX_PATH, "%s%s", ns->root, ns->home != NULL ? ns->home : "");
    unlock(&mounts_lock);
}

// `mount`, which is in `from`, as it appears in `to`: a bind of the same
// filesystem at the same place in the tree. Caller holds mounts_lock.
static int mount_copy_to_ns_locked(struct mount *mount, const struct mnt_namespace *from,
        const struct mnt_namespace *to, bool locked, struct mount **copy_out) {
    struct mount *origin = mount->bind_origin != NULL ? mount->bind_origin : mount;
    // A covered one is copied covered: parked, with the place it returns to
    // in the new tree (the caller says by what).
    bool covered = mount_is_covered(mount);
    const char *rel = mount_place(mount) + from->root_len;
    // calloc for the same reason as do_mount: a field nobody names starts zero.
    struct mount *copy = calloc(1, sizeof(struct mount));
    if (copy == NULL)
        return _ENOMEM;
    size_t point_len = to->root_len + strlen(rel);
    char *point = malloc(point_len + 1);
    if (point != NULL) {
        memcpy(point, to->root, to->root_len);
        strcpy(point + to->root_len, rel);
    }
    if (covered && point != NULL) {
        char staging[MAX_PATH];
        mount_staging_point(staging, sizeof(staging));
        copy->covered_point = point;
        point = strdup(staging);
        point_len = point != NULL ? strlen(point) : 0;
        copy->detached = true;
    }
    copy->point = point;
    copy->point_len = point_len;
    copy->source = strdup(mount->source != NULL ? mount->source : "");
    // What the mount is listed as is the same in both namespaces.
    copy->display_source = mount->display_source != NULL ? strdup(mount->display_source) : NULL;
    copy->info = strdup(mount->info != NULL ? mount->info : "");
    copy->bind_prefix = strdup(mount->bind_prefix != NULL ? mount->bind_prefix : "");
    if (copy->point == NULL || copy->source == NULL || copy->info == NULL || copy->bind_prefix == NULL ||
            (mount->display_source != NULL && copy->display_source == NULL)) {
        free((void *) copy->point);
        free((void *) copy->covered_point);
        free((void *) copy->source);
        free((void *) copy->display_source);
        free((void *) copy->info);
        free((void *) copy->bind_prefix);
        free(copy);
        return _ENOMEM;
    }
    copy->flags = mount->flags;
    // (Not the root of the tree: there is nothing under it to show, and
    // pivot_root has to be able to put it aside.)
    copy->locked = (locked && mount->point_len != from->root_len) || mount->locked;
    copy->locked_flags = mount->locked_flags |
        (locked ? mount->flags & (MS_READONLY_ | MS_NOSUID_ | MS_NODEV_ | MS_NOEXEC_) : 0);
    copy->fs = origin->fs;
    copy->refcount = 0;
    copy->root_fd = -1;
    copy->data = NULL;
    copy->fake_dev = origin->fake_dev;
    copy->bind_origin = origin;
    origin->refcount++; // a bind owns one reference on its origin (mount_destroy)
    copy->id = mount_new_id();
    // A peer of the mount it copies, and a slave of the same master -- or,
    // in a namespace that belongs to another user namespace, a slave of a
    // shared mount and never its peer: what is mounted there stays there.
    if (locked) {
        copy->master_id = mount->shared_id != 0 ? mount->shared_id : mount->master_id;
    } else {
        copy->shared_id = mount->shared_id;
        copy->master_id = mount->master_id;
    }
    copy->unbindable = mount->unbindable;
    mount_list_insert(copy);
    if (copy_out != NULL)
        *copy_out = copy;
    return 0;
}

struct mnt_namespace *mnt_ns_copy(struct mnt_namespace *from, struct user_namespace *owner) {
    from = mnt_ns_or_init(from);
    struct mnt_namespace *ns = calloc(1, sizeof(*ns));
    if (ns == NULL)
        return NULL;
    ns->user_ns = user_ns_retain(owner);
    bool locked = owner != from->user_ns;
    ns->refcount = 1;
    ns->inode = ns_alloc_inum();
    mount_staging_point(ns->root, sizeof(ns->root));
    ns->root_len = strlen(ns->root);

    // Whoever makes it in another installed root is to find it again there.
    char made_in[MAX_PATH];
    bool in_root = current != NULL && current->fs != NULL && fs_root_path(current->fs, made_in) >= 0 &&
        mnt_ns_has_point(from, made_in) && foreign_exec_is_root(made_in + from->root_len);

    lock(&mounts_lock, 0);
    // From the tail: shallowest first, and of mounts stacked on one point the
    // lowest first, so that inserting each (which puts it ahead of the others
    // at its point) leaves the stack in the order it was. The copies land
    // elsewhere in the list and are not in `from`, so the walk passes them.
    int err = 0;
    const char *home = in_root ? made_in + from->root_len : from->home;
    if (home != NULL && (ns->home = strdup(home)) == NULL)
        err = _ENOMEM;
    struct list *item = mounts.prev;
    while (err >= 0 && item != &mounts) {
        struct list *prev = item->prev;
        struct mount *mount = list_entry(item, struct mount, mounts);
        if (mount_in_ns_locked(mount, from)) {
            err = mount_copy_to_ns_locked(mount, from, ns, locked, NULL);
            if (err < 0)
                break;
        }
        item = prev;
    }
    // And what is covered in `from`, covered the same way in the copy: by
    // the copy of what covers it. That is found by place and ID -- the copy
    // of the mount whose ID the original names, which is at the copy's place
    // of the coverer -- so a coverer that is covered in turn is copied first.
    size_t n_covered = 0;
    struct mount *mount;
    list_for_each_entry(&mounts, mount, mounts)
        if (mount_is_covered(mount) && mnt_ns_has_point(from, mount->covered_point))
            n_covered++;
    struct { struct mount *original, *copy; } *pairs = NULL;
    size_t n_pairs = 0;
    if (err >= 0 && n_covered != 0) {
        pairs = calloc(n_covered, sizeof(*pairs));
        if (pairs == NULL)
            err = _ENOMEM;
        list_for_each_entry(&mounts, mount, mounts) {
            if (err < 0 || n_pairs == n_covered)
                break;
            if (!mount_is_covered(mount) || !mnt_ns_has_point(from, mount->covered_point))
                continue;
            struct mount *copy = NULL;
            err = mount_copy_to_ns_locked(mount, from, ns, locked, &copy);
            if (err >= 0) {
                pairs[n_pairs].original = mount;
                pairs[n_pairs].copy = copy;
                n_pairs++;
            }
        }
        // Each copy is covered by the copy of its original's coverer: the
        // mount in the new tree made from the mount with that ID.
        for (size_t i = 0; err >= 0 && i < n_pairs; i++) {
            int by = pairs[i].original->covered_by;
            struct mount *coverer = NULL, *other;
            list_for_each_entry(&mounts, other, mounts) {
                if (other->id == by) {
                    coverer = other;
                    break;
                }
            }
            int copy_by = 0;
            if (coverer != NULL) {
                for (size_t k = 0; k < n_pairs && copy_by == 0; k++)
                    if (pairs[k].original == coverer)
                        copy_by = pairs[k].copy->id;
                // In view: its copy is the bind of the same filesystem and
                // part of it at the same place in the new tree.
                char place[MAX_PATH];
                if (copy_by == 0 && snprintf(place, sizeof(place), "%s%s", ns->root,
                            coverer->point + from->root_len) < (int) sizeof(place)) {
                    list_for_each_entry(&mounts, other, mounts) {
                        if (mount_in_view(other) && strcmp(other->point, place) == 0 &&
                                mount_fs_origin(other) == mount_fs_origin(coverer) &&
                                strcmp(mount_fs_prefix(other), mount_fs_prefix(coverer)) == 0) {
                            copy_by = other->id;
                            break;
                        }
                    }
                }
            }
            // (Nothing to come back under: in view.)
            if (copy_by == 0) {
                struct mount *copy = pairs[i].copy;
                free((void *) copy->point);
                copy->point = copy->covered_point;
                copy->point_len = strlen(copy->point);
                copy->covered_point = NULL;
                copy->detached = false;
                list_remove(&copy->mounts);
                mount_list_insert(copy);
                continue;
            }
            pairs[i].copy->covered_by = copy_by;
        }
    }
    free(pairs);
    if (err >= 0) {
        ns->next_ns = mnt_namespaces;
        mnt_namespaces = ns;
    }
    unlock(&mounts_lock);
    if (err < 0) {
        mnt_ns_release(ns);
        return NULL;
    }
    return ns;
}

// The directory `dir` is, opened where it is in `to`: `from`'s root replaced
// by `to`'s in its path. NULL when it has no place in `from`'s tree (a
// directory in a detached mount) or cannot be opened there.
static struct fd *mnt_ns_same_dir(struct fd *dir, const struct mnt_namespace *from, const struct mnt_namespace *to) {
    char path[MAX_PATH], moved[MAX_PATH];
    if (generic_getpath(dir, path) < 0)
        return NULL;
    const char *rel = strcmp(path, "/") == 0 ? "" : path;
    if (!mnt_ns_has_point(from, rel))
        return NULL;
    rel += from->root_len;
    if (to->root_len + strlen(rel) + 1 >= sizeof(moved))
        return NULL;
    snprintf(moved, sizeof(moved), "%s%s", to->root, rel);
    if (moved[0] == '\0')
        strcpy(moved, "/");
    struct fd *fd = generic_open_realroot(moved, O_RDONLY_ | O_DIRECTORY_ | O_NOACCESS_CHECK_, 0);
    return IS_ERR(fd) ? NULL : fd;
}

int mnt_ns_move_fs(struct fs_info *fs, struct mnt_namespace *from, struct mnt_namespace *to, bool same_place) {
    from = mnt_ns_or_init(from);
    to = mnt_ns_or_init(to);
    lock(&fs->lock, 0);
    struct fd *old_root = fs->root != NULL ? fd_retain(fs->root) : NULL;
    struct fd *old_pwd = fs->pwd != NULL ? fd_retain(fs->pwd) : NULL;
    unlock(&fs->lock);

    struct fd *new_root = NULL, *new_pwd = NULL;
    if (same_place) {
        if (old_root != NULL)
            new_root = mnt_ns_same_dir(old_root, from, to);
        if (old_pwd != NULL)
            new_pwd = mnt_ns_same_dir(old_pwd, from, to);
    }
    // The namespace's own root for a root that has no counterpart there, and
    // for every setns: Linux's mntns_install sets both to the tree's root.
    if (new_root == NULL) {
        char home[MAX_PATH];
        mnt_ns_home_path(to, home);
        new_root = generic_open_realroot(home[0] != '\0' ? home : "/",
                O_RDONLY_ | O_DIRECTORY_ | O_NOACCESS_CHECK_, 0);
        if (IS_ERR(new_root)) {
            int err = (int) PTR_ERR(new_root);
            if (new_pwd != NULL)
                fd_close(new_pwd);
            if (old_root != NULL)
                fd_close(old_root);
            if (old_pwd != NULL)
                fd_close(old_pwd);
            return err;
        }
    }
    if (new_pwd == NULL && !same_place)
        new_pwd = fd_retain(new_root);

    lock(&fs->lock, 0);
    struct fd *dead_root = fs->root;
    fs->root = new_root;
    struct fd *dead_pwd = NULL;
    if (new_pwd != NULL) {
        dead_pwd = fs->pwd;
        fs->pwd = new_pwd;
    }
    unlock(&fs->lock);
    if (dead_root != NULL)
        fd_close(dead_root);
    if (dead_pwd != NULL)
        fd_close(dead_pwd);
    if (old_root != NULL)
        fd_close(old_root);
    if (old_pwd != NULL)
        fd_close(old_pwd);
    return 0;
}

// Is `point` the directory `base`, or below it?
static bool point_is_under(const char *point, const char *base, size_t base_len) {
    return strncmp(point, base, base_len) == 0 && (point[base_len] == '/' || point[base_len] == '\0');
}

// pivot_root: the mount at new_root becomes the root of the caller's
// namespace, and what was the root, with everything else in the tree, hangs
// at put_old inside it. In a table of points that is every point in the
// namespace rewritten at once:
//
//     under new_root:   <root><new_root><x>  ->  <root><x>
//     everything else:  <root><y>            ->  <root><put_old below new_root><y>
//
// Descriptors follow by themselves, since a descriptor's path is its mount's
// point plus the path inside it. put_old may be new_root itself --
// pivot_root(".", "."), the form that needs no directory for the old root --
// and then the old root is stacked on top of the new one at "/", where the
// umount2(".", MNT_DETACH) that always follows takes it off. On Linux nothing
// looks up through it meanwhile: the caller's "/" and "." are the new root,
// with its own mounts in it. So here the old root's tree goes to a hidden
// point in the new root, MOUNT_PIVOT_OLD plus the new root's ID, and is listed
// at "/" (struct mount's stacked_point and pivot_over, kernel/fs.h); runc's
// fchdir to an old-root descriptor, and its MS_SLAVE|MS_REC on ".", find it
// there.
//
// The root that is replaced is the caller's, which chroot may have put below
// the namespace's own: it has to be a mount point too, and then only what is
// mounted under it changes place, as Linux swaps the two mounts where the
// caller's root is mounted. A container started from inside a chroot -- Podman
// in a native root's companion -- needs that.
//
// Every process's root and working directory move to the new root where they
// were the old one (fs_move_all), so that the pivot_root command moves the
// shell that ran it.
int mnt_ns_pivot_root(const char *new_root, const char *put_old) {
    struct mnt_namespace *ns = mnt_ns_current();
    // The initial namespace's root is the machine's: the app's own paths
    // (/AOK, the other roots, a saved session's files) are all in terms of
    // it. Linux says EINVAL for a root that is the kernel's own rootfs.
    if (ns->root_len == 0)
        return _EINVAL;
    char root_path[MAX_PATH];
    int err = fs_root_path(current->fs, root_path);
    if (err < 0)
        return err;
    size_t root_len = strlen(root_path);
    if (!mnt_ns_has_point(ns, root_path))
        return _EINVAL;
    size_t new_len = strlen(new_root);
    if (!point_is_under(new_root, root_path, root_len) || !point_is_under(put_old, root_path, root_len))
        return _EINVAL;
    // put_old must be at or underneath new_root.
    if (!point_is_under(put_old, new_root, new_len))
        return _EINVAL;
    // new_root must not be the current root.
    if (new_len == root_len)
        return _EBUSY;
    const char *old_below_new = put_old + new_len; // "" or "/dir..."

    // The directory that will be the caller's root, held before any point
    // changes, while new_root still names it.
    char pwd_path[MAX_PATH] = "";
    lock(&current->fs->lock, 0);
    struct fd *pwd = current->fs->pwd != NULL ? fd_retain(current->fs->pwd) : NULL;
    unlock(&current->fs->lock);
    if (pwd != NULL) {
        if (generic_getpath(pwd, pwd_path) < 0)
            pwd_path[0] = '\0';
        fd_close(pwd);
    }
    struct fd *root_fd = generic_open_realroot(new_root, O_RDONLY_ | O_DIRECTORY_ | O_NOACCESS_CHECK_, 0);
    if (IS_ERR(root_fd))
        return (int) PTR_ERR(root_fd);

    char *home = NULL;
    if (root_len != ns->root_len && (home = strdup(root_path + ns->root_len)) == NULL) {
        fd_close(root_fd);
        return _ENOMEM;
    }

    lock(&mounts_lock, 0);
    // new_root has to be a mount point, and so does the caller's root.
    struct mount *mount, *new_mount = NULL, *old_holder = NULL, *root_mount = NULL;
    bool is_point = false, new_is_locked = false;
    size_t count = 0;
    size_t put_old_len = strlen(put_old);
    list_for_each_entry(&mounts, mount, mounts) {
        if (!mount_in_ns_locked(mount, ns) || !point_is_under(mount->point, root_path, root_len))
            continue;
        count++;
        if (root_mount == NULL && strcmp(mount->point, root_path) == 0)
            root_mount = mount;
        // (The first match is the one on top there.)
        if (strcmp(mount->point, new_root) == 0 && !is_point) {
            is_point = true;
            new_is_locked = mount->locked;
            new_mount = mount;
        }
        // The mount put_old is on: the longest point that holds it.
        if (old_holder == NULL && mount->point_len <= put_old_len &&
                strncmp(put_old, mount->point, mount->point_len) == 0 &&
                (put_old[mount->point_len] == '/' || put_old[mount->point_len] == '\0'))
            old_holder = mount;
    }
    if (!is_point || new_is_locked || root_mount == NULL) {
        unlock(&mounts_lock);
        free(home);
        fd_close(root_fd);
        return _EINVAL;
    }
    // Not while what moves would have to be propagated: the mount put_old
    // is on, and the ones the new root and the old are mounted on, may not be shared
    // (which is why a sandbox makes its tree private or slave first).
    struct mount *new_parent = mount_parent_locked(new_mount);
    struct mount *root_parent = root_len != ns->root_len ? mount_parent_locked(root_mount) : NULL;
    if ((old_holder != NULL && old_holder->shared_id != 0) ||
            (new_parent != NULL && new_parent->shared_id != 0) ||
            (root_parent != NULL && root_parent->shared_id != 0)) {
        unlock(&mounts_lock);
        free(home);
        fd_close(root_fd);
        return _EINVAL;
    }
    // Where the old root's tree goes: put_old below the new root, or for
    // pivot_root(".", ".") the hidden point the stacked old root is kept at.
    char hidden[64];
    snprintf(hidden, sizeof(hidden), MOUNT_PIVOT_OLD "%d", new_mount->id);
    bool stacked = old_below_new[0] == '\0';
    const char *old_prefix = stacked ? hidden : old_below_new;
    struct mount **moved = calloc(count, sizeof(*moved));
    char **points = calloc(count, sizeof(*points));
    char **listed = calloc(count, sizeof(*listed));
    bool *under_new = calloc(count, sizeof(*under_new));
    err = moved == NULL || points == NULL || listed == NULL || under_new == NULL ? _ENOMEM : 0;
    // Tail to head, as in mnt_ns_copy: reinserting in this order keeps each
    // stack of mounts on one point in the order it was.
    size_t n = 0;
    for (struct list *item = mounts.prev; err == 0 && item != &mounts; item = item->prev) {
        mount = list_entry(item, struct mount, mounts);
        if (!mount_in_ns_locked(mount, ns) || !point_is_under(mount->point, root_path, root_len))
            continue;
        bool under = point_is_under(mount->point, new_root, new_len);
        const char *rest = under ? mount->point + new_len : mount->point + root_len;
        size_t len = root_len + (under ? 0 : strlen(old_prefix)) + strlen(rest);
        char *point = len < MAX_PATH ? malloc(len + 1) : NULL;
        if (point == NULL) {
            err = len < MAX_PATH ? _ENOMEM : _ENAMETOOLONG;
            break;
        }
        snprintf(point, len + 1, "%s%s%s", root_path, under ? "" : old_prefix, rest);
        // (A stacked old root's mounts are listed where they are stacked.)
        if (stacked && !under) {
            size_t listed_len = root_len + strlen(rest);
            listed[n] = malloc(listed_len + 1);
            if (listed[n] == NULL) {
                free(point);
                err = _ENOMEM;
                break;
            }
            snprintf(listed[n], listed_len + 1, "%s%s", root_path, rest);
        }
        moved[n] = mount;
        points[n] = point;
        under_new[n] = under;
        n++;
    }
    if (err < 0) {
        for (size_t i = 0; i < n; i++) {
            free(points[i]);
            if (listed != NULL)
                free(listed[i]);
        }
        free(moved);
        free(points);
        free(listed);
        free(under_new);
        unlock(&mounts_lock);
        free(home);
        fd_close(root_fd);
        return err;
    }
    // The mount that is where the old root was covers what the old one did: a
    // lock goes with the place, and the old root may be unmounted.
    if (root_mount->locked) {
        root_mount->locked = false;
        new_mount->locked = true;
    }
    // Nothing can fail from here. The new root's tree first, then the old
    // one's, so that an old root put at "/" (put_old == new_root) is the one
    // on top.
    //
    // Mounts covered in this tree move with it: the point each returns to is
    // rewritten by the same rule. (Best effort: one whose new point cannot be
    // had stays parked for good.)
    list_for_each_entry(&mounts, mount, mounts) {
        if (mount->covered_by == 0 || mount->covered_point == NULL ||
                !mnt_ns_has_point(ns, mount->covered_point) ||
                !point_is_under(mount->covered_point, root_path, root_len))
            continue;
        const char *was = mount->covered_point;
        bool under = point_is_under(was, new_root, new_len);
        const char *rest = under ? was + new_len : was + root_len;
        size_t len = root_len + (under ? 0 : strlen(old_prefix)) + strlen(rest);
        char *point = len < MAX_PATH ? malloc(len + 1) : NULL;
        if (point != NULL)
            snprintf(point, len + 1, "%s%s%s", root_path, under ? "" : old_prefix, rest);
        free((void *) was);
        mount->covered_point = point;
    }
    char **old_points = calloc(n, sizeof(*old_points));
    for (size_t i = 0; i < n; i++)
        list_remove(&moved[i]->mounts);
    for (int pass = 0; pass < 2; pass++) {
        for (size_t i = 0; i < n; i++) {
            if (under_new[i] != (pass == 0))
                continue;
            if (old_points != NULL)
                old_points[i] = (char *) moved[i]->point;
            else
                free((void *) moved[i]->point);
            moved[i]->point = points[i];
            moved[i]->point_len = strlen(points[i]);
            if (listed[i] != NULL) {
                free((void *) moved[i]->stacked_point);
                moved[i]->stacked_point = listed[i];
                listed[i] = NULL;
                // The old root itself: stacked over the new one.
                if (moved[i]->point_len == root_len + strlen(hidden))
                    moved[i]->pivot_over = new_mount->id;
            }
            mount_list_insert(moved[i]);
            moved[i]->refcount++; // for mount_notify_relocated, below
        }
    }
    // Where each is now, as its filesystem is to hear it: for one just
    // covered, the point it returns to.
    char **new_points = old_points != NULL ? calloc(n, sizeof(*new_points)) : NULL;
    for (size_t i = 0; new_points != NULL && i < n; i++)
        new_points[i] = strdup(moved[i]->covered_point != NULL ? moved[i]->covered_point : moved[i]->point);
    free(ns->home);
    ns->home = home;
    unlock(&mounts_lock);
    // A filesystem with something keyed to its point hears of the move
    // (fs_ops.relocated), outside the lock as for MS_MOVE.
    for (size_t i = 0; i < n; i++) {
        if (new_points != NULL && new_points[i] != NULL)
            mount_notify_relocated(moved[i], old_points[i], new_points[i]);
        else
            mount_release(moved[i]);
        if (old_points != NULL)
            free(old_points[i]);
        if (new_points != NULL)
            free(new_points[i]);
    }
    free(new_points);
    free(old_points);
    free(moved);
    free(points);
    for (size_t i = 0; i < n; i++)
        free(listed[i]);
    free(listed);
    free(under_new);
    proc_mountinfo_notify_changed();

    // Everyone else who was at the old root, while the caller still is.
    lock(&current->fs->lock, 0);
    struct fd *old_root = current->fs->root != NULL ? fd_retain(current->fs->root) : NULL;
    unlock(&current->fs->lock);
    if (old_root != NULL) {
        fs_move_all(old_root, root_fd);
        fd_close(old_root);
    }

    // The caller's root was the old root: it is the new one now. So is its
    // working directory, if that was the old root too.
    struct fd *pwd_fd = strcmp(pwd_path, root_path) == 0 ? fd_retain(root_fd) : NULL;
    lock(&current->fs->lock, 0);
    struct fd *dead_root = current->fs->root;
    current->fs->root = root_fd;
    struct fd *dead_pwd = NULL;
    if (pwd_fd != NULL) {
        dead_pwd = current->fs->pwd;
        current->fs->pwd = pwd_fd;
    }
    unlock(&current->fs->lock);
    if (dead_root != NULL)
        fd_close(dead_root);
    if (dead_pwd != NULL)
        fd_close(dead_pwd);
    return 0;
}
