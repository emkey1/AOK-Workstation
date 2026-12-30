// Part of fs/overlay.c, which #includes it here: options, mounting and
// unmounting.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

struct ovl_options {
    char **lower;
    unsigned n_lower;
    char *upper, *work;
    bool plus, userxattr, is_volatile;
    enum ovl_redirect redirect;
    bool redirect_said, metacopy;
};

static void ovl_options_free(struct ovl_options *o) {
    for (unsigned i = 0; i < o->n_lower; i++)
        free(o->lower[i]);
    free(o->lower);
    free(o->upper);
    free(o->work);
}

// `len` bytes of an option's value, with what a backslash was protecting.
static char *ovl_unescape(const char *value, size_t len) {
    char *out = malloc(len + 1);
    size_t n = 0;
    for (size_t i = 0; out != NULL && i < len; i++) {
        if (value[i] == '\\' && i + 1 < len)
            i++;
        out[n++] = value[i];
    }
    if (out != NULL)
        out[n] = '\0';
    return out;
}

// To the next `stop` that no backslash protects.
static size_t ovl_span(const char *s, size_t len, char stop) {
    size_t i = 0;
    while (i < len && s[i] != stop)
        i += s[i] == '\\' && i + 1 < len ? 2 : 1;
    return i;
}

static int ovl_add_lower(struct ovl_options *o, const char *value, size_t len) {
    if (len == 0 || o->n_lower >= OVL_MAX_LAYERS)
        return _EINVAL;
    char **lower = realloc(o->lower, (o->n_lower + 1) * sizeof(*lower));
    if (lower == NULL)
        return _ENOMEM;
    o->lower = lower;
    if ((o->lower[o->n_lower] = ovl_unescape(value, len)) == NULL)
        return _ENOMEM;
    o->n_lower++;
    return 0;
}

static bool ovl_one_of(const char *value, const char *const *allowed) {
    for (; *allowed != NULL; allowed++)
        if (strcmp(value, *allowed) == 0)
            return true;
    return false;
}

static int ovl_parse_one(struct ovl_options *o, const char *opt, size_t len) {
    static const char *const on_off[] = {"on", "off", NULL};
    static const char *const xino[] = {"on", "off", "auto", NULL};
    static const char *const uuid[] = {"on", "off", "null", "auto", NULL};
    static const char *const verity[] = {"on", "off", "require", NULL};
    static const struct { const char *key; const char *const *values; } switches[] = {
        {"index", on_off},
        {"nfs_export", on_off},
        {"metacopy", on_off},
        {"xino", xino},
        {"uuid", uuid},
        {"verity", verity},
    };
    const char *eq = memchr(opt, '=', len);
    size_t key_len = eq != NULL ? (size_t) (eq - opt) : len;
    const char *value = eq != NULL ? eq + 1 : NULL;
    size_t value_len = eq != NULL ? len - key_len - 1 : 0;
    char key[32];
    if (key_len >= sizeof(key))
        return _EINVAL;
    memcpy(key, opt, key_len);
    key[key_len] = '\0';

    if (value == NULL) {
        if (strcmp(key, "userxattr") == 0)
            o->userxattr = true;
        else if (strcmp(key, "volatile") == 0)
            o->is_volatile = true;
        else if (strcmp(key, "default_permissions") != 0)
            return _EINVAL;
        return 0;
    }
    if (strcmp(key, "lowerdir") == 0) {
        for (unsigned i = 0; i < o->n_lower; i++)
            free(o->lower[i]);
        o->n_lower = 0;
        // (An empty one takes back those before it.)
        for (size_t at = 0; at < value_len; ) {
            size_t n = ovl_span(value + at, value_len - at, ':');
            int err = ovl_add_lower(o, value + at, n);
            if (err < 0)
                return err;
            at += n + 1;
            // "a:" names an empty one last.
            if (at == value_len)
                return _EINVAL;
        }
        return 0;
    }
    if (strcmp(key, "lowerdir+") == 0) {
        o->plus = true;
        return ovl_add_lower(o, value, value_len);
    }
    if (strcmp(key, "upperdir") == 0 || strcmp(key, "workdir") == 0) {
        char **dir = key[0] == 'u' ? &o->upper : &o->work;
        free(*dir);
        if (value_len == 0) {
            *dir = NULL;
            return _EINVAL;
        }
        *dir = ovl_unescape(value, value_len);
        return *dir == NULL ? _ENOMEM : 0;
    }

    char word[16];
    if (value_len >= sizeof(word))
        return _EINVAL;
    memcpy(word, value, value_len);
    word[value_len] = '\0';
    if (strcmp(key, "redirect_dir") == 0) {
        static const char *const names[] = {[OVL_REDIRECT_FOLLOW] = "follow", [OVL_REDIRECT_OFF] = "off",
            [OVL_REDIRECT_NOFOLLOW] = "nofollow", [OVL_REDIRECT_ON] = "on"};
        for (unsigned i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
            if (strcmp(word, names[i]) == 0) {
                // "off" makes none and follows those there are, as "follow".
                o->redirect = i == OVL_REDIRECT_OFF ? OVL_REDIRECT_FOLLOW : (enum ovl_redirect) i;
                o->redirect_said = true;
                return 0;
            }
        }
        return _EINVAL;
    }
    for (unsigned i = 0; i < sizeof(switches) / sizeof(switches[0]); i++)
        if (strcmp(key, switches[i].key) == 0) {
            if (strcmp(key, "metacopy") == 0)
                o->metacopy = strcmp(word, "on") == 0;
            return ovl_one_of(word, switches[i].values) ? 0 : _EINVAL;
        }
    return _EINVAL;
}

static int ovl_parse(struct ovl_options *o, const char *options) {
    size_t len = strlen(options);
    for (size_t at = 0; at < len; ) {
        size_t n = ovl_span(options + at, len - at, ',');
        int err = n == 0 ? 0 : ovl_parse_one(o, options + at, n);
        if (err < 0)
            return err;
        at += n + 1;
    }
    if (o->n_lower == 0)
        return _EINVAL;
    if (o->upper == NULL) {
        // Nothing to write to, so nowhere to work in either.
        free(o->work);
        o->work = NULL;
        o->is_volatile = false;
        if (o->n_lower < 2)
            return _EINVAL;
    } else if (o->work == NULL) {
        return _EINVAL;
    }
    // Anyone may set user attributes, and a redirect leads past the
    // permissions of what is on the way.
    if (o->userxattr) {
        if (o->metacopy || (o->redirect_said && o->redirect != OVL_REDIRECT_NOFOLLOW))
            return _EINVAL;
        o->redirect = OVL_REDIRECT_NOFOLLOW;
    }
    return 0;
}

// See fs/overlay.h.
bool overlay_escape_option(const char *key, const char *value, char *out, size_t size) {
    // A path as it is, for lowerdir+; the others are escaped by the caller but
    // for the comma, which ends an option only in mount(2)'s string.
    bool whole = strcmp(key, "lowerdir+") == 0;
    size_t n = 0;
    for (size_t i = 0; value[i] != '\0'; i++) {
        bool escaped = !whole && value[i] == '\\' && value[i + 1] != '\0';
        if (n + 3 > size)
            return false;
        if (value[i] == ',' || (whole && value[i] == '\\'))
            out[n++] = '\\';
        out[n++] = value[i];
        if (escaped)
            out[n++] = value[++i];
    }
    out[n] = '\0';
    return true;
}

// -------------------------------------------------------------- the layers

static __thread struct ovl_fs *overlay_pending;

static void ovl_fs_free(struct ovl_fs *fs, void (*release)(struct mount *)) {
    if (fs == NULL)
        return;
    ovl_cache_clear(fs);
    ovl_dir_release(fs->root);
    for (unsigned i = 0; i < fs->n; i++) {
        if (fs->layer[i].mount != NULL)
            release(fs->layer[i].mount);
        free(fs->layer[i].root);
        free(fs->layer[i].shown);
        free(fs->layer[i].path);
    }
    free(fs->layer);
    free(fs->work);
    free(fs->work_shown);
    free(fs->work_path);
    if (fs->mounter != NULL)
        user_ns_release(fs->mounter);
    write_lock(&fs->lock);
    write_unlock_and_destroy(&fs->lock);
    free(fs);
}

// Finds a directory an option names.
static int ovl_find_dir(const char *shown, bool realroot, struct ovl_layer *l, int *flags) {
    char path[MAX_PATH];
    int norm = N_SYMLINK_FOLLOW | (realroot ? N_REALROOT | N_DETACHED_OK | N_IN_HAND : 0);
    int err = path_normalize(AT_PWD, shown, path, norm);
    if (err < 0)
        return err;
    l->shown = strdup(shown);
    l->path = strdup(path[0] != '\0' ? path : "/");
    l->mount = find_mount_and_trim_path_flags(path, flags);
    l->root = strdup(path);
    if (l->mount == NULL)
        return _ENOENT;
    if (l->shown == NULL || l->path == NULL || l->root == NULL)
        return _ENOMEM;
    // A mount's root is "" there, and the rest have no slash at the end.
    if (strcmp(l->root, "/") == 0)
        l->root[0] = '\0';
    struct statbuf stat = {};
    err = OVL_LAYER_CALL(l, NAMES_READ, l->mount->fs->stat(l->mount, l->root, &stat));
    if (err < 0)
        return err;
    return S_ISDIR(stat.mode) ? 0 : _EINVAL;
}

// The same directory, or one inside the other.
static bool ovl_dir_within(const struct ovl_layer *in, const struct ovl_layer *l) {
    return in->mount == l->mount && (strcmp(in->root, l->root) == 0 || ovl_path_below(in->root, l->root));
}

// May whoever mounted this change what is in an upper directory? Everyone the
// machine's administrator lets in is let in by the overlay's own permissions.
// But a user can mount one too, in a user namespace, and could otherwise have
// files of theirs copied into directories of the machine's.
static bool ovl_mounter_may_change(const struct ovl_fs *fs, const struct statbuf *stat) {
    return fs->mounter == NULL || (stat->mode & 0002) != 0 ||
        (user_ns_from_kuid(fs->mounter, stat->uid) != USER_NS_INVALID_ID &&
         user_ns_from_kgid(fs->mounter, stat->gid) != USER_NS_INVALID_ID);
}

// Makes the directory work is done in, or empties the one there is of what an
// overlay that ended in the middle of something left.
static int ovl_prepare_work(struct ovl_fs *fs, const char *workdir) {
    struct statbuf stat;
    int err = ovl_layer_stat(fs, OVL_UPPER, workdir, &stat);
    if (err >= 0 && !ovl_mounter_may_change(fs, &stat))
        return _EACCES;
    if (err < 0 || (fs->work = ovl_join(workdir, "work")) == NULL)
        return err < 0 ? err : _ENOMEM;
    err = ovl_layer_stat(fs, OVL_UPPER, fs->work, &stat);
    if (err == _ENOENT) {
        err = ovl_upper_mkdir(fs, fs->work, 0);
    } else if (err >= 0 && !S_ISDIR(stat.mode)) {
        return _EINVAL;
    } else if (err >= 0) {
        struct ovl_list *list = calloc(1, sizeof(*list));
        err = list == NULL ? _ENOMEM :
            ovl_list_layer(fs, &(struct ovl_at) {.layer = OVL_UPPER, .path = fs->work}, list);
        for (size_t i = 0; err >= 0 && i < list->n; i++) {
            char *path = ovl_join(fs->work, list->entries[i].name);
            if (path != NULL)
                ovl_temp_remove(fs, path, list->entries[i].type == DT_DIR);
            free(path);
        }
        ovl_list_free(list);
    }
    // Nothing made there is to get an owner's group or an ACL from it.
    if (err >= 0)
        err = ovl_upper_setattr(fs, fs->work, make_attr(mode, 0));
    const struct xattr_ops *ops = xattr_ops_for_mount(fs->layer[OVL_UPPER].mount);
    if (err >= 0 && ops->set_acl != NULL)
        ops->set_acl(fs->layer[OVL_UPPER].mount, fs->work, NULL, XATTR_NAME_ACL_DEFAULT_, NULL, 0, -1, false);
    return err;
}

static int ovl_build(struct ovl_fs *fs, const struct ovl_options *o, bool realroot) {
    fs->has_upper = o->upper != NULL;
    fs->plus = o->plus;
    fs->userxattr = o->userxattr;
    fs->is_volatile = o->is_volatile;
    fs->redirect = o->redirect;
    if (current != NULL && current->user_ns != NULL && current->user_ns->inode != 0 && !current_capable(CAP_SYS_ADMIN_))
        fs->mounter = user_ns_retain(current->user_ns);
    // As for user attributes: see ovl_parse.
    if (fs->mounter != NULL)
        fs->redirect = OVL_REDIRECT_NOFOLLOW;
    fs->layer = calloc(o->n_lower + 1, sizeof(*fs->layer));
    if (fs->layer == NULL)
        return _ENOMEM;
    struct ovl_layer work = {};
    int err = 0, flags = 0;
    if (fs->has_upper) {
        struct ovl_layer *upper = &fs->layer[fs->n++];
        err = ovl_find_dir(o->upper, realroot, upper, &flags);
        if (err >= 0) {
            const struct fs_ops *on = upper->mount->fs;
            // What has to be kept on files there is kept as attributes.
            if ((on != &fakefs && on != &tmpfs && on != &devtmpfs) || (flags & MS_READONLY_) != 0)
                err = _EINVAL;
        }
        if (err >= 0)
            err = ovl_find_dir(o->work, realroot, &work, &flags);
        if (err >= 0 && (work.mount != fs->layer[OVL_UPPER].mount || (flags & MS_READONLY_) != 0 ||
                    ovl_dir_within(&work, &fs->layer[OVL_UPPER]) ||
                    ovl_dir_within(&fs->layer[OVL_UPPER], &work)))
            err = _EINVAL;
    }
    for (unsigned i = 0; err >= 0 && i < o->n_lower; i++) {
        struct ovl_layer *l = &fs->layer[fs->n++];
        err = ovl_find_dir(o->lower[i], realroot, l, &flags);
        if (err < 0)
            break;
        if (l->mount->fs == &overlayfs) {
            int depth = ovl_of(l->mount)->depth + 1;
            if (depth > fs->depth)
                fs->depth = depth;
            if (depth > OVL_MAX_DEPTH)
                err = _EINVAL;
        }
        if (work.mount != NULL && ovl_dir_within(l, &work))
            err = _ELOOP;
    }
    if (fs->depth == 0)
        fs->depth = 1;
    // A lower layer inside another layer would be in the overlay twice.
    for (unsigned i = fs->has_upper; err >= 0 && i < fs->n; i++)
        for (unsigned j = 0; err >= 0 && j < fs->n; j++)
            if (i != j && ovl_dir_within(&fs->layer[i], &fs->layer[j]))
                err = _ELOOP;
    unsigned filesystems = 0;
    for (unsigned i = 0; err >= 0 && i < fs->n; i++) {
        unsigned j = 0;
        while (j < i && fs->layer[j].mount != fs->layer[i].mount)
            j++;
        fs->layer[i].fsid = j < i ? fs->layer[j].fsid : filesystems++;
    }
    if (err >= 0 && fs->has_upper)
        err = ovl_prepare_work(fs, work.root);
    if (work.mount != NULL)
        mount_release(work.mount);
    fs->work_shown = work.shown;
    fs->work_path = work.path;
    free(work.root);
    if (err < 0)
        return err;

    fs->root = ovl_dir_new();
    if (fs->root == NULL || (fs->root->path = strdup("")) == NULL)
        return _ENOMEM;
    for (unsigned i = 0; err >= 0 && i < fs->n; i++) {
        char *root = strdup(fs->layer[i].root);
        err = root == NULL ? _ENOMEM : ovl_dir_add(fs->root, i, root);
    }
    // The root of the overlay keeps its number whichever layer comes to be on
    // top: that is the first one's own.
    return err;
}

int overlay_prepare(const char *options, bool realroot) {
    overlay_prepare_drop();
    struct ovl_options o = {};
    struct ovl_fs *fs = NULL;
    int err = ovl_parse(&o, options);
    if (err >= 0 && (fs = calloc(1, sizeof(*fs))) == NULL)
        err = _ENOMEM;
    if (err >= 0) {
        lock_init(&fs->copy_lock, "ovl_copy\0");
        lock_init(&fs->cache_lock, "ovl_cache\0");
        lock_init(&fs->files_lock, "ovl_files\0");
        wrlock_init(&fs->lock);
        list_init(&fs->files);
        list_init(&fs->fifos);
        err = ovl_build(fs, &o, realroot);
        if (err < 0)
            ovl_fs_free(fs, mount_release);
        else
            overlay_pending = fs;
    }
    ovl_options_free(&o);
    return err;
}

void overlay_prepare_drop(void) {
    ovl_fs_free(overlay_pending, mount_release);
    overlay_pending = NULL;
}

// ----------------------------------------------------- mounted, unmounted

// How a path is written: to be read again, or as Linux shows it, where what would
// end a field or an option is in octal. (lowerdir's own backslashes are shown,
// as they were given.)
enum ovl_style { OVL_READABLE, OVL_SHOWN, OVL_SHOWN_LIST };

static void ovl_show_path(FILE *out, const char *path, enum ovl_style style) {
    for (; *path != '\0'; path++) {
        bool special = *path == ',' || *path == ':' || *path == '\\';
        if (special && style == OVL_READABLE)
            fputc('\\', out);
        else if (special && style == OVL_SHOWN_LIST)
            fputs("\\134", out);
        if (style != OVL_READABLE && strchr(",\\ \t\n", *path) != NULL)
            fprintf(out, "\\%03o", (unsigned char) *path);
        else
            fputc(*path, out);
    }
}

// The options, as /proc/mounts shows them; or to mount it again with, every path from
// the root of the machine, or as it was given.
enum ovl_show_as { OVL_SHOW, OVL_SHOW_WHOLE, OVL_SHOW_NAMED };
static char *ovl_show(const struct ovl_fs *fs, enum ovl_show_as as) {
    const bool whole = as == OVL_SHOW_WHOLE, readable = as != OVL_SHOW;
    char *text = NULL;
    size_t size;
    FILE *out = open_memstream(&text, &size);
    if (out == NULL)
        return NULL;
    for (unsigned i = fs->has_upper; i < fs->n; i++) {
        bool first = i == fs->has_upper;
        fputs(fs->plus ? first ? "lowerdir+=" : ",lowerdir+=" : first ? "lowerdir=" : ":", out);
        ovl_show_path(out, whole ? fs->layer[i].path : fs->layer[i].shown,
                readable ? OVL_READABLE : fs->plus ? OVL_SHOWN : OVL_SHOWN_LIST);
    }
    if (fs->has_upper) {
        fputs(",upperdir=", out);
        ovl_show_path(out, whole ? fs->layer[OVL_UPPER].path : fs->layer[OVL_UPPER].shown,
                readable ? OVL_READABLE : OVL_SHOWN);
        fputs(",workdir=", out);
        ovl_show_path(out, whole ? fs->work_path : fs->work_shown, readable ? OVL_READABLE : OVL_SHOWN);
    }
    if (fs->redirect == OVL_REDIRECT_ON)
        fputs(",redirect_dir=on", out);
    else if (fs->redirect == OVL_REDIRECT_NOFOLLOW)
        fputs(",redirect_dir=nofollow", out);
    if (fs->is_volatile)
        fputs(",volatile", out);
    if (fs->userxattr)
        fputs(",userxattr", out);
    if (fclose(out) != 0) {
        free(text);
        return NULL;
    }
    return text;
}

char *overlay_saved_options(struct mount *mount, bool named) {
    return ovl_show(ovl_of(mount), named ? OVL_SHOW_NAMED : OVL_SHOW_WHOLE);
}

struct user_namespace *overlay_mounter(struct mount *mount) {
    return ovl_of(mount)->mounter;
}

static int ovl_rename(char **shown, char **name) {
    if (*name == NULL)
        return _EINVAL;
    free(*shown);
    *shown = *name;
    *name = NULL;
    return 0;
}

int overlay_prepare_as(const char *named, struct user_namespace *mounter) {
    struct ovl_fs *fs = overlay_pending;
    struct ovl_options o = {};
    int err = ovl_parse(&o, named);
    if (err >= 0 && (o.n_lower != fs->n - fs->has_upper || (o.upper != NULL) != fs->has_upper))
        err = _EINVAL;
    for (unsigned i = 0; err >= 0 && i < o.n_lower; i++)
        err = ovl_rename(&fs->layer[fs->has_upper + i].shown, &o.lower[i]);
    if (err >= 0 && fs->has_upper && (err = ovl_rename(&fs->layer[OVL_UPPER].shown, &o.upper)) >= 0)
        err = ovl_rename(&fs->work_shown, &o.work);
    ovl_options_free(&o);
    if (err >= 0 && mounter != NULL && fs->mounter == NULL)
        fs->mounter = user_ns_retain(mounter);
    if (err < 0)
        overlay_prepare_drop();
    return err;
}

// With mounts_lock held, as do_mount is.
static int overlay_mount(struct mount *mount) {
    struct ovl_fs *fs = overlay_pending;
    if (fs == NULL)
        return _EINVAL;
    char *info = ovl_show(fs, OVL_SHOW);
    if (info == NULL)
        return _ENOMEM;
    free((void *) mount->info);
    mount->info = info;
    if (!fs->has_upper)
        mount->flags |= MS_READONLY_;
    for (unsigned i = 0; i < fs->n; i++)
        fs->layer[i].mount->layered++;
    overlay_pending = NULL;
    mount->data = fs;
    return 0;
}

static void ovl_layer_release_locked(struct mount *mount) {
    mount->layered--;
    mount_release_locked(mount);
}

// With mounts_lock held, so nothing here may touch a layer's files: that takes
// inodes_lock, which goes outside it.
static int overlay_umount(struct mount *mount) {
    ovl_fs_free(ovl_of(mount), ovl_layer_release_locked);
    mount->data = NULL;
    return 0;
}

static int overlay_statfs(struct mount *mount, struct statfsbuf *stat) {
    struct mount *top = ovl_of(mount)->layer[0].mount;
    int err = top->fs->statfs != NULL ? top->fs->statfs(top, stat) : 0;
    stat->type = OVERLAYFS_MAGIC;
    stat->namelen = 255;
    return err;
}

bool overlay_is_writable(const struct mount *mount) {
    return ovl_of(mount)->has_upper;
}
