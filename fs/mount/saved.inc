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

int mounts_saved(struct mount_saved **out, size_t *count_out) {
    *out = NULL;
    *count_out = 0;
    int err = 0;
    size_t listed_n = 0, n = 0;
    lock(&mounts_lock, 0);
    struct mount **listed = mounts_listed_locked(&listed_n); // in the order they were made
    struct mount_saved *saved = listed != NULL ? calloc(listed_n + 1, sizeof(*saved)) : NULL;
    if (saved == NULL)
        err = _ENOMEM;
    for (size_t i = 0; i < listed_n && err == 0; i++) {
        struct mount *mount = listed[i];
        if (!mount_in_view(mount) || mnt_ns_of_point_locked(mount->point) != &init_mnt_ns)
            continue;
        struct mount *origin = mount->bind_origin;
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
        s->kind = boots ? MOUNT_SAVED_AWAIT : origin != NULL ? MOUNT_SAVED_BIND : MOUNT_SAVED_FS;
        // An overlay's options name directories, perhaps from a directory or a
        // root of the caller's.
        char *options = origin == NULL && mount->fs == &overlayfs ? overlay_saved_options(mount) : NULL;
        const char *str[MOUNT_SAVED_STRINGS] = {
            [MOUNT_SAVED_TYPE] = mount->fs->name,
            [MOUNT_SAVED_POINT] = mount->point,
            [MOUNT_SAVED_SOURCE] = mount->source,
            [MOUNT_SAVED_SHOWN] = mount->display_source,
            [MOUNT_SAVED_INFO] = options != NULL ? options : mount->info,
            [MOUNT_SAVED_ORIGIN] = origin != NULL ? origin->point : NULL,
            [MOUNT_SAVED_PREFIX] = mount->bind_prefix,
            [MOUNT_SAVED_SCOPE] = mount->scope,
        };
        for (unsigned j = 0; j < MOUNT_SAVED_STRINGS; j++)
            if ((s->str[j] = strdup(str[j] != NULL ? str[j] : "")) == NULL)
                err = _ENOMEM;
        free(options);
    }
    unlock(&mounts_lock);
    free(listed);
    if (err < 0) {
        mounts_saved_free(saved, n);
        return err;
    }
    *out = saved;
    *count_out = n;
    return 0;
}

// A bind is put back by hand, not as mount(2) would make it: what it shows is
// known exactly (a filesystem and a path on it), while the path it was bound
// from may by then lead through a mount made since.
static int mount_put_back_bind(const struct mount_saved *s) {
    const char *prefix = s->str[MOUNT_SAVED_PREFIX];
    struct mount *origin = NULL, *mount;
    lock(&mounts_lock, 0);
    list_for_each_entry(&mounts, mount, mounts) {
        if (mount->bind_origin == NULL && mount_in_view(mount) &&
                strcmp(mount->point, s->str[MOUNT_SAVED_ORIGIN]) == 0) {
            origin = mount;
            origin->refcount++; // the bind's, if there is one in the end
            break;
        }
    }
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
    // Already there: the boot's own /proc, or one put back a moment ago.
    if (mount_exists_at_point(point))
        return 0;
    if (s->kind == MOUNT_SAVED_AWAIT)
        return _ENODEV;
    struct statbuf stat;
    int err = generic_lstat_realroot(point, &stat);
    if (err < 0)
        return err;
    if (s->kind == MOUNT_SAVED_BIND) {
        err = mount_put_back_bind(s);
    } else {
        // Its server went with the session.
        const struct fs_ops *fs = fs_lookup(s->str[MOUNT_SAVED_TYPE]);
        if (fs == NULL || fs == &fusefs)
            return _ENODEV;
        if (fs == &overlayfs && (err = overlay_prepare(s->str[MOUNT_SAVED_INFO], true)) < 0)
            return err;
        lock(&mounts_lock, 0);
        err = do_mount(fs, s->str[MOUNT_SAVED_SOURCE], point, s->str[MOUNT_SAVED_INFO], s->flags);
        unlock(&mounts_lock);
        overlay_prepare_drop();
        if (err >= 0 && s->str[MOUNT_SAVED_SHOWN][0] != '\0')
            mount_set_display_source(point, s->str[MOUNT_SAVED_SHOWN]);
    }
    if (err >= 0)
        proc_mountinfo_notify_changed();
    return err < 0 ? err : 1;
}
