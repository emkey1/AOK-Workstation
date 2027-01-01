// Part of fs/mount.c, which #includes it here: the mounts a saved session
// carries (kernel/checkpoint/save_mounts.inc), described and made again.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

// A filesystem the boot makes for itself on every launch, which no image
// brings back: the root, AOK's own ones at /AOK and below (the other installed
// roots at /AOK/roots/<name> among them), and the folders shared from iOS.
static bool mount_is_the_boots(const struct mount *mount) {
    if (mount->bind_origin != NULL)
        return false;
    return mount->point_len == 0 || strcmp(mount->point, "/AOK") == 0 ||
        strncmp(mount->point, "/AOK/", 5) == 0 || strncmp(mount->fs->name, "ios", 3) == 0;
}

// Is any mount in the table at a point below `mount`'s?
static bool mount_has_below_locked(const struct mount *mount) {
    struct mount *other;
    list_for_each_entry(&mounts, other, mounts) {
        if (mount_in_view(other) && other->point_len > mount->point_len &&
                strncmp(other->point, mount->point, mount->point_len) == 0 &&
                other->point[mount->point_len] == '/')
            return true;
    }
    return false;
}

void mounts_saved_free(struct mount_saved *saved, size_t count) {
    for (size_t i = 0; i < count; i++)
        for (unsigned s = 0; s < MOUNT_SAVED_STRINGS; s++)
            free(saved[i].str[s]);
    free(saved);
}

// The namespace whose tree a mount is in, covered or not: NULL for none.
static bool mount_tree_saved_locked(const struct mount *mount) {
    if (mount->lazy_umount || (mount->detached && !mount_is_covered(mount)))
        return false;
    const struct mnt_namespace *ns = mnt_ns_of_point_locked(mount_place(mount));
    return ns != NULL && (ns == &init_mnt_ns || ckpt_ns_mnt_saved(ns));
}

bool mount_is_saved_locked(const struct mount *mount) {
    if (mount_tree_saved_locked(mount))
        return true;
    // Unmounted lazily, and still what a bind shows: a filesystem a container was
    // given and its maker let go of.
    // (Or a descriptor is in. One whose server goes with the session is gone.)
    return mount->lazy_umount && mount->detached && mount->bind_origin == NULL && mount->refcount != 0 &&
        mount->fs != &fusefs;
}

bool mount_path_is_saved(const char *path) {
    const size_t len = mount_staging_point_len(path, strlen(path));
    bool saved = len == 0;
    struct mount *mount;
    lock(&mounts_lock, 0);
    list_for_each_entry(&mounts, mount, mounts) {
        // (A covered mount is at a staging point of its own too.)
        if (saved)
            break;
        saved = mount->point_len == len && memcmp(mount->point, path, len) == 0 && mount_is_saved_locked(mount);
    }
    unlock(&mounts_lock);
    return saved;
}

struct mnt_namespace *mnt_ns_ckpt_new(unsigned long inode, const char *root, const char *home,
        struct user_namespace *owner) {
    struct mnt_namespace *ns = calloc(1, sizeof(*ns));
    if (ns == NULL || strlen(root) >= sizeof(ns->root) || mount_staging_point_len(root, strlen(root)) != strlen(root) ||
            (home[0] != '\0' && (ns->home = strdup(home)) == NULL)) {
        free(ns);
        return NULL;
    }
    ns->refcount = 1;
    ns->inode = inode;
    strcpy(ns->root, root);
    ns->root_len = strlen(root);
    ns->user_ns = user_ns_retain(owner);
    mount_staging_taken(root);
    lock(&mounts_lock, 0);
    ns->next_ns = mnt_namespaces;
    mnt_namespaces = ns;
    unlock(&mounts_lock);
    return ns;
}

struct mount *mount_with_id(int id) {
    struct mount *mount, *found = NULL;
    lock(&mounts_lock, 0);
    list_for_each_entry(&mounts, mount, mounts) {
        if (mount->id == id) {
            found = mount;
            mount->refcount++;
            break;
        }
    }
    unlock(&mounts_lock);
    return found;
}

// What `mount` is on, and what it is over, among those listed. Of several at one
// point, one is on the newest that is older than it is.
static void mount_saved_place(struct mount *const *listed, size_t n, const struct mount *mount, int *on, int *over) {
    const bool rootless = mount_staging_point_len(mount->point, mount->point_len) == mount->point_len &&
        mount->point_len != 0;
    const struct mount *under = NULL, *below = NULL;
    for (size_t i = 0; i < n; i++) { // by ID
        const struct mount *c = listed[i];
        if (c == mount || memcmp(c->point, mount->point, c->point_len < mount->point_len ? c->point_len : mount->point_len) != 0)
            continue;
        if (c->point_len == mount->point_len) {
            if (c->id < mount->id)
                below = c;
        } else if (c->point_len < mount->point_len && mount->point[c->point_len] == '/' && !rootless) {
            if (under == NULL || c->point_len > under->point_len ||
                    (c->point_len == under->point_len && c->id < mount->id))
                under = c;
        }
    }
    *on = under != NULL ? under->id : 0;
    *over = below != NULL ? below->id : 0;
}

struct mount_saved_rank { unsigned depth; size_t i; };
static int mount_saved_rank_compare(const void *a, const void *b) {
    const struct mount_saved_rank *x = a, *y = b;
    return x->depth != y->depth ? (x->depth < y->depth ? -1 : 1) : x->i < y->i ? -1 : x->i > y->i;
}

// Each after those it is on, over or shows; else as they are, which is by ID.
static int mounts_saved_order(struct mount_saved *saved, size_t n) {
    struct mount_saved_rank *rank = calloc(n + 1, sizeof(*rank));
    struct mount_saved *sorted = calloc(n + 1, sizeof(*sorted));
    if (rank == NULL || sorted == NULL) {
        free(rank);
        free(sorted);
        return _ENOMEM;
    }
    for (size_t i = 0; i < n; i++)
        rank[i].i = i;
    // (Bounded: a bind can be what its own origin is on.)
    bool changed = true;
    for (unsigned pass = 0; changed && pass < 64; pass++) {
        changed = false;
        for (size_t i = 0; i < n; i++) {
            const int needs[] = {saved[i].on, saved[i].over, saved[i].origin};
            for (unsigned k = 0; k < 3; k++) {
                size_t lo = 0, hi = n;
                while (needs[k] != 0 && lo < hi) {
                    const size_t mid = lo + (hi - lo) / 2;
                    if (saved[mid].id < needs[k])
                        lo = mid + 1;
                    else
                        hi = mid;
                }
                if (needs[k] != 0 && lo < n && saved[lo].id == needs[k] && rank[i].depth <= rank[lo].depth) {
                    rank[i].depth = rank[lo].depth + 1;
                    changed = true;
                }
            }
        }
    }
    qsort(rank, n, sizeof(*rank), mount_saved_rank_compare);
    for (size_t i = 0; i < n; i++)
        sorted[i] = saved[rank[i].i];
    memcpy(saved, sorted, n * sizeof(*saved));
    free(rank);
    free(sorted);
    return 0;
}

int mounts_saved(struct mount_saved **out, size_t *count_out) {
    *out = NULL;
    *count_out = 0;
    int err = 0;
    size_t listed_n = 0, n = 0;
    lock(&mounts_lock, 0);
    struct mount *each;
    list_for_each_entry(&mounts, each, mounts)
        listed_n += mount_is_saved_locked(each);
    struct mount **listed = malloc((listed_n + 1) * sizeof(*listed));
    if (listed != NULL) {
        listed_n = 0;
        list_for_each_entry(&mounts, each, mounts)
            if (mount_is_saved_locked(each))
                listed[listed_n++] = each;
        qsort(listed, listed_n, sizeof(*listed), mount_compare_id); // in the order they were made
    }
    struct mount_saved *saved = listed != NULL ? calloc(2 * listed_n + 1, sizeof(*saved)) : NULL;
    if (saved == NULL)
        err = _ENOMEM;
    for (size_t i = 0; i < listed_n && err == 0; i++) {
        struct mount *mount = listed[i];
        struct mount *origin = mount->bind_origin;
        int on, over;
        mount_saved_place(listed, listed_n, mount, &on, &over);
        // (A folder shared from iOS is as the app's settings have it now.)
        if (strncmp(mount->fs->name, "ios", 3) != 0) {
            struct mount_saved *s = &saved[n++];
            *s = (struct mount_saved) {.kind = MOUNT_SAVED_STATE, .flags = mount->flags, .shared = mount->shared_id,
                .master = mount->master_id, .unbindable = mount->unbindable, .id = mount->id,
                .origin = origin != NULL ? origin->id : 0, .on = on, .over = over, .sb_user_ns = mount->sb_user_ns,
                .locked = mount->locked, .locked_flags = mount->locked_flags, .parked = mount->lazy_umount,
                .covered_by = mount_is_covered(mount) ? mount->covered_by : 0};
            const char *where = mount->lazy_umount ? mount->attached_point : mount->covered_point;
            // (A tmpfs is made from its own, just before it is filled.)
            const bool filled = origin == NULL && mount->fs == &tmpfs;
            for (unsigned j = 0; j < MOUNT_SAVED_STRINGS; j++)
                if ((s->str[j] = strdup(j == MOUNT_SAVED_POINT ? mount->point : j == MOUNT_SAVED_TYPE ? mount->fs->name :
                                filled && j == MOUNT_SAVED_SOURCE && mount->source != NULL ? mount->source :
                                filled && j == MOUNT_SAVED_INFO && mount->info != NULL ? mount->info :
                                j == MOUNT_SAVED_COVERED && where != NULL ? where : "")) == NULL)
                    err = _ENOMEM;
        }
        // A tmpfs travels with its contents, in a section of its own.
        if (origin == NULL && mount->fs == &tmpfs)
            continue;
        bool boots = mount_is_the_boots(mount);
        // The boot makes some of its own in the background, so a session that
        // was using one has to wait for it: note those, and only those.
        if (boots && mount->refcount == 0 && !mount_has_below_locked(mount))
            continue;
        struct mount_saved *s = &saved[n++];
        s->flags = mount->flags;
        s->kind = boots ? MOUNT_SAVED_AWAIT : origin != NULL ? MOUNT_SAVED_BIND :
            mount->fs == &nsfs ? MOUNT_SAVED_NSFS : MOUNT_SAVED_FS;
        s->id = mount->id;
        s->origin = origin != NULL ? origin->id : 0;
        s->on = on;
        s->over = over;
        s->sb_user_ns = mount->sb_user_ns;
        void *ns;
        if (s->kind == MOUNT_SAVED_NSFS && nsfs_mount_info(mount->data, &s->nstype, &ns))
            s->ns = nsfs_mount_inode(mount->data);
        // A message queue filesystem is its IPC namespace's.
        if (s->kind == MOUNT_SAVED_FS && strcmp(mount->fs->name, "mqueue") == 0 && mount->data != NULL)
            s->ns = ((struct ipc_namespace *) mount->data)->inode;
        // A devpts has its own terminals, or the machine's.
        const struct mount *shown = origin != NULL ? origin : mount;
        if (shown->fs == &devptsfs && shown->data != NULL)
            s->ns = devpts_mount_instance(shown);
        // And a /proc its pid namespace's.
        if (s->kind == MOUNT_SAVED_FS && mount->fs == &procfs && proc_mount_pid_ns(mount) != NULL)
            s->ns = proc_mount_pid_ns(mount)->inode;
        // An overlay's options name directories, perhaps from a directory or a
        // root of the caller's.
        const bool overlay = origin == NULL && mount->fs == &overlayfs;
        char *options = overlay ? overlay_saved_options(mount, false) : NULL;
        char *named = overlay ? overlay_saved_options(mount, true) : NULL;
        if (overlay && (options == NULL || named == NULL))
            err = _ENOMEM;
        if (overlay && overlay_mounter(mount) != NULL)
            s->ns = overlay_mounter(mount)->inode;
        char info[MOUNT_INFO_SHOWN_MAX];
        const char *str[MOUNT_SAVED_STRINGS] = {
            [MOUNT_SAVED_TYPE] = mount->fs->name,
            [MOUNT_SAVED_POINT] = mount->point,
            [MOUNT_SAVED_SOURCE] = mount->source,
            [MOUNT_SAVED_SHOWN] = mount->display_source,
            [MOUNT_SAVED_INFO] = options != NULL ? options : mount_info_shown(mount, info, sizeof(info)),
            [MOUNT_SAVED_ORIGIN] = origin != NULL ? origin->point : NULL,
            // (A cgroup2 mount's root cgroup: it has no bind prefix.)
            [MOUNT_SAVED_PREFIX] = origin == NULL && mount->fs == &cgroup2fs ?
                cgroup2_mount_saved_root(mount) : mount->bind_prefix,
            [MOUNT_SAVED_SCOPE] = mount->scope,
            [MOUNT_SAVED_NAMED] = named,
        };
        for (unsigned j = 0; j < MOUNT_SAVED_STRINGS; j++)
            if ((s->str[j] = strdup(str[j] != NULL ? str[j] : "")) == NULL)
                err = _ENOMEM;
        free(options);
        free(named);
    }
    unlock(&mounts_lock);
    free(listed);
    if (err == 0)
        err = mounts_saved_order(saved, n);
    if (err < 0) {
        mounts_saved_free(saved, n);
        return err;
    }
    *out = saved;
    *count_out = n;
    return 0;
}

static struct mount *mount_by_saved_id_locked(int id) {
    struct mount *mount;
    if (id != 0)
        list_for_each_entry(&mounts, mount, mounts)
            if (mount->saved_id == id)
                return mount;
    return NULL;
}

void mount_staging_taken(const char *point) {
    if (mount_staging_point_len(point, strlen(point)) == 0)
        return;
    const unsigned number = (unsigned) strtoul(point + sizeof(MOUNT_STAGING_DIR), NULL, 10);
    unsigned next = atomic_load(&next_staging_id);
    while (next <= number && !atomic_compare_exchange_weak(&next_staging_id, &next, number + 1))
        ;
}

// The topmost mount at `point`, which is what a lookup finds.
static struct mount *mount_top_at_locked(const char *point) {
    struct mount *mount;
    list_for_each_entry(&mounts, mount, mounts)
        if (mount_in_view(mount) && strcmp(mount->point, point) == 0)
            return mount;
    return NULL;
}

void mounts_adopt(const struct mount_saved *saved, size_t count) {
    lock(&mounts_lock, 0);
    for (size_t i = 0; i < count; i++) {
        const struct mount_saved *s = &saved[i];
        const char *point = s->str[MOUNT_SAVED_POINT];
        if ((s->kind != MOUNT_SAVED_STATE && s->kind != MOUNT_SAVED_AWAIT) ||
                mount_staging_point_len(point, strlen(point)) != 0 || mount_by_saved_id_locked(s->id) != NULL)
            continue;
        struct mount *mount = mount_top_at_locked(point);
        if (mount != NULL && mount->saved_id == 0 && (mount->bind_origin != NULL) == (s->origin != 0) &&
                strcmp(mount->fs->name, s->str[MOUNT_SAVED_TYPE]) == 0)
            mount->saved_id = s->id;
    }
    unlock(&mounts_lock);
}

struct mount *mount_put_back_get(int id) {
    lock(&mounts_lock, 0);
    struct mount *mount = mount_by_saved_id_locked(id);
    if (mount != NULL)
        mount->refcount++;
    unlock(&mounts_lock);
    return mount;
}

bool mount_put_back_there(int id) {
    lock(&mounts_lock, 0);
    const bool there = mount_by_saved_id_locked(id) != NULL;
    unlock(&mounts_lock);
    return there;
}

void mount_put_back_mark(const char *point, int id, unsigned long sb_user_ns) {
    lock(&mounts_lock, 0);
    struct mount *mount = mount_top_at_locked(point);
    if (mount != NULL) {
        mount->saved_id = id;
        // (The namespace itself once all is back: mounts_put_back_done.)
        mount->sb_user_ns = sb_user_ns;
    }
    unlock(&mounts_lock);
}

void mounts_put_back_ids(void) {
    struct mount *mount, *other;
    lock(&mounts_lock, 0);
    list_for_each_entry(&mounts, mount, mounts)
        while (atomic_load(&next_mount_id) <= mount->saved_id)
            atomic_store(&next_mount_id, mount->saved_id + 1);
    list_for_each_entry(&mounts, mount, mounts) {
        if (mount->saved_id == 0 || mount->saved_id == mount->id)
            continue;
        // One of the boot's own that has it, or one put back that is to have another.
        list_for_each_entry(&mounts, other, mounts)
            if (other->id == mount->saved_id)
                other->id = mount_new_id();
        mount->id = mount->saved_id;
    }
    unlock(&mounts_lock);
    proc_mountinfo_notify_changed();
}

void mounts_put_back_done(void) {
    struct mount *mount;
    lock(&mounts_lock, 0);
    list_for_each_entry(&mounts, mount, mounts) {
        mount->saved_id = 0;
        // Held from now on, and so asked who makes a file: until here that was the
        // restore, whose ids a container's namespace has no numbers for.
        void *ns;
        if (mount->sb_user_ns != 0 && mount->sb_user_ns_held == NULL &&
                ckpt_ns_find(CLONE_NEWUSER_, mount->sb_user_ns, &ns))
            mount->sb_user_ns_held = user_ns_retain(ns);
    }
    // What had been unmounted lazily and nothing uses now.
    bool again = true;
    while (again) {
        again = false;
        list_for_each_entry(&mounts, mount, mounts) {
            if (mount->lazy_umount && mount->refcount == 0) {
                mount_destroy(mount);
                again = true;
                break;
            }
        }
    }
    unlock(&mounts_lock);
}

// A bind is put back by hand, not as mount(2) would make it: what it shows is
// known exactly (a filesystem and a path on it), while the path it was bound
// from may by then lead through a mount made since.
static int mount_put_back_bind(const struct mount_saved *s) {
    const char *prefix = s->str[MOUNT_SAVED_PREFIX];
    lock(&mounts_lock, 0);
    struct mount *origin = mount_by_saved_id_locked(s->origin), *mount;
    if (origin == NULL) {
        list_for_each_entry(&mounts, mount, mounts) {
            if (mount->bind_origin == NULL && mount->saved_id == 0 && mount_in_view(mount) &&
                    strcmp(mount->point, s->str[MOUNT_SAVED_ORIGIN]) == 0) {
                origin = mount;
                break;
            }
        }
    }
    if (origin != NULL)
        origin->refcount++; // the bind's, if there is one in the end
    unlock(&mounts_lock);
    if (origin == NULL)
        return _ENODEV;
    struct statbuf stat = {};
    int err = origin->fs->stat != NULL ? origin->fs->stat(origin, prefix, &stat) : 0;
    struct mount *bind = err >= 0 ? calloc(1, sizeof(*bind)) : NULL;
    if (bind == NULL) {
        mount_release(origin);
        return err < 0 ? err : _ENOMEM;
    }
    const char *shown = s->str[MOUNT_SAVED_SHOWN], *scope = s->str[MOUNT_SAVED_SCOPE];
    bind->point = strdup(s->str[MOUNT_SAVED_POINT]);
    bind->source = strdup(s->str[MOUNT_SAVED_SOURCE]);
    bind->info = strdup(s->str[MOUNT_SAVED_INFO]);
    bind->bind_prefix = strdup(prefix);
    bind->display_source = shown[0] != '\0' ? strdup(shown) : NULL;
    bind->scope = scope[0] != '\0' ? strdup(scope) : NULL;
    if (bind->point == NULL || bind->source == NULL || bind->info == NULL || bind->bind_prefix == NULL ||
            (shown[0] != '\0' && bind->display_source == NULL) ||
            (scope[0] != '\0' && bind->scope == NULL)) {
        free((void *) bind->point);
        free((void *) bind->source);
        free((void *) bind->info);
        free((void *) bind->bind_prefix);
        free((void *) bind->display_source);
        free((void *) bind->scope);
        free(bind);
        mount_release(origin);
        return _ENOMEM;
    }
    bind->point_len = strlen(bind->point);
    bind->scope_len = strlen(scope);
    bind->flags = s->flags;
    bind->fs = origin->fs;
    bind->root_fd = -1;
    bind->fake_dev = origin->fake_dev;
    bind->bind_origin = origin;
    bind->id = mount_new_id();
    lock(&mounts_lock, 0);
    mount_list_insert(bind);
    unlock(&mounts_lock);
    return 0;
}

int mount_put_back(const struct mount_saved *s) {
    const char *point = s->str[MOUNT_SAVED_POINT];
    if (s->kind == MOUNT_SAVED_STATE)
        return 0;
    // Already there: the boot's own /proc (mounts_adopt).
    if (mount_put_back_there(s->id))
        return 0;
    if (s->kind == MOUNT_SAVED_AWAIT)
        return _ENODEV;
    struct statbuf stat;
    int err = 0;
    // (The root of a mount namespace, or of a mount that is parked, is on nothing.)
    if (mount_staging_point_len(point, strlen(point)) != strlen(point))
        err = generic_lstat_realroot(point, &stat);
    if (err < 0)
        return err;
    if (s->kind == MOUNT_SAVED_BIND) {
        err = mount_put_back_bind(s);
    } else if (s->kind == MOUNT_SAVED_NSFS) {
        void *ns;
        if (!ckpt_ns_find(s->nstype, s->ns, &ns))
            return _ENODEV;
        err = nsfs_ckpt_mount(s->nstype, s->ns, ns, point, s->flags);
    } else {
        // Its server went with the session.
        const struct fs_ops *fs = fs_lookup(s->str[MOUNT_SAVED_TYPE]);
        if (fs == NULL || fs == &fusefs)
            return _ENODEV;
        // Mounts are put back before the cgroups are and again after.
        if (fs == &cgroup2fs && !cgroup2_saved_root_there(s->str[MOUNT_SAVED_PREFIX]))
            return _ENODEV;
        if (fs == &overlayfs) {
            void *mounter;
            if (!ckpt_ns_find(CLONE_NEWUSER_, s->ns, &mounter))
                return _ENODEV;
            if ((err = overlay_prepare(s->str[MOUNT_SAVED_INFO], true)) < 0 ||
                    (err = overlay_prepare_as(s->str[MOUNT_SAVED_NAMED], mounter)) < 0)
                return err;
        }
        void *ipc_ns = NULL, *pid_ns = NULL;
        if (fs == &procfs && !ckpt_ns_find(CLONE_NEWPID_, s->ns, &pid_ns))
            return _ENODEV;
        struct ipc_namespace *own_ipc_ns = current->ipc_ns;
        if (strcmp(fs->name, "mqueue") == 0 && ckpt_ns_find(CLONE_NEWIPC_, s->ns, &ipc_ns) && ipc_ns != NULL)
            current->ipc_ns = ipc_ns;
        void *ids = NULL;
        if (fs == &devptsfs && s->sb_user_ns != 0 && !ckpt_ns_find(CLONE_NEWUSER_, s->sb_user_ns, &ids))
            ids = NULL;
        const struct devpts_was was = {.instance = (uint32_t) s->ns, .ids = ids};
        devpts_mount_as(fs == &devptsfs ? &was : NULL);
        lock(&mounts_lock, 0);
        err = do_mount(fs, s->str[MOUNT_SAVED_SOURCE], point, s->str[MOUNT_SAVED_INFO], s->flags);
        devpts_mount_as(NULL);
        current->ipc_ns = own_ipc_ns;
        if (err >= 0 && fs == &cgroup2fs) {
            struct mount *mount;
            list_for_each_entry(&mounts, mount, mounts) {
                if (mount->fs == &cgroup2fs && strcmp(mount->point, point) == 0) {
                    cgroup2_mount_put_back_root(mount, s->str[MOUNT_SAVED_PREFIX]);
                    break;
                }
            }
        }
        if (err >= 0 && fs == &procfs) {
            struct mount *mount;
            list_for_each_entry(&mounts, mount, mounts) {
                if (mount->fs == &procfs && strcmp(mount->point, point) == 0) {
                    proc_mount_set_pid_ns(mount, pid_ns);
                    break;
                }
            }
        }
        unlock(&mounts_lock);
        overlay_prepare_drop();
        if (err >= 0 && s->str[MOUNT_SAVED_SHOWN][0] != '\0')
            mount_set_display_source(point, s->str[MOUNT_SAVED_SHOWN]);
    }
    if (err >= 0) {
        mount_put_back_mark(point, s->id, (unsigned long) s->sb_user_ns);
        proc_mountinfo_notify_changed();
    }
    return err < 0 ? err : 1;
}

void mounts_put_back_state(const struct mount_saved *saved, size_t count) {
    // The groups' numbers then, and now: this boot may have some of its own.
    int (*groups)[2] = calloc(2 * count + 1, sizeof(*groups));
    size_t n = 0;
    if (groups == NULL)
        return;
    bool changed = false;
    lock(&mounts_lock, 0);
    for (size_t i = 0; i < count; i++) {
        const struct mount_saved *s = &saved[i];
        if (s->kind != MOUNT_SAVED_STATE)
            continue;
        // (The boot's own that nothing was using: by where it is.)
        struct mount *found = mount_by_saved_id_locked(s->id);
        if (found == NULL && (found = mount_top_at_locked(s->str[MOUNT_SAVED_POINT])) != NULL && found->saved_id != 0)
            found = NULL;
        if (found == NULL)
            continue;
        int old[2] = {s->shared, s->master}, new[2] = {0, 0};
        for (unsigned j = 0; j < 2; j++) {
            size_t g = 0;
            if (old[j] == 0)
                continue;
            while (g < n && groups[g][0] != old[j])
                g++;
            if (g == n) {
                groups[n][0] = old[j];
                groups[n++][1] = next_peer_group++;
            }
            new[j] = groups[g][1];
        }
        int flags = (found->flags & ~MS_FLAGS) | (s->flags & MS_FLAGS);
        changed |= found->flags != flags || found->shared_id != new[0] || found->master_id != new[1];
        found->flags = flags;
        found->shared_id = new[0];
        found->master_id = new[1];
        found->unbindable = s->unbindable;
        found->locked = s->locked != 0;
        found->locked_flags = s->locked_flags;
        // Out of sight again, under the mount that covers it or for good.
        struct mount *by = mount_by_saved_id_locked(s->covered_by);
        if (by != NULL && (found->covered_point = strdup(s->str[MOUNT_SAVED_COVERED])) != NULL) {
            found->covered_by = by->id;
            found->detached = true;
        } else if (s->parked) {
            found->attached_point = strdup(s->str[MOUNT_SAVED_COVERED]);
            found->detached = found->lazy_umount = true;
        }
    }
    unlock(&mounts_lock);
    free(groups);
    if (changed)
        proc_mountinfo_notify_changed();
}
