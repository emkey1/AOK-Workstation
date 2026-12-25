// Part of fs/overlay.c, which #includes it here: finding a name in the layers,
// and listing a directory.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

static struct ovl_dir *ovl_dir_retain(struct ovl_dir *dir) {
    atomic_fetch_add(&dir->refcount, 1);
    return dir;
}

static void ovl_dir_release(struct ovl_dir *dir) {
    if (dir == NULL || atomic_fetch_sub(&dir->refcount, 1) != 1)
        return;
    for (unsigned i = 0; i < dir->n; i++)
        free(dir->at[i].path);
    free(dir->at);
    free(dir->path);
    free(dir);
}

static struct ovl_dir *ovl_dir_new(void) {
    struct ovl_dir *dir = calloc(1, sizeof(*dir));
    if (dir != NULL)
        atomic_init(&dir->refcount, 1);
    return dir;
}

// Takes `path` over, whatever comes of it.
static int ovl_dir_add(struct ovl_dir *dir, unsigned layer, char *path) {
    struct ovl_at *at = realloc(dir->at, (dir->n + 1) * sizeof(*at));
    if (at == NULL) {
        free(path);
        return _ENOMEM;
    }
    dir->at = at;
    dir->at[dir->n++] = (struct ovl_at) {.layer = layer, .path = path};
    return 0;
}

static unsigned ovl_cache_bucket(const char *path, size_t len) {
    unsigned hash = 5381;
    for (size_t i = 0; i < len; i++)
        hash = hash * 33 + (unsigned char) path[i];
    return hash % OVL_CACHE_BUCKETS;
}

// The cached directory at the first `len` bytes of `path`, retained.
static struct ovl_dir *ovl_cache_get(struct ovl_fs *fs, const char *path, size_t len) {
    if (len == 0)
        return ovl_dir_retain(fs->root);
    lock(&fs->cache_lock, 0);
    struct ovl_dir *dir = fs->cache[ovl_cache_bucket(path, len)];
    while (dir != NULL && (strncmp(dir->path, path, len) != 0 || dir->path[len] != '\0'))
        dir = dir->next;
    if (dir != NULL)
        ovl_dir_retain(dir);
    unlock(&fs->cache_lock);
    return dir;
}

static void ovl_cache_clear_locked(struct ovl_fs *fs) {
    for (unsigned i = 0; fs->cached != 0 && i < OVL_CACHE_BUCKETS; i++) {
        while (fs->cache[i] != NULL) {
            struct ovl_dir *dir = fs->cache[i];
            fs->cache[i] = dir->next;
            ovl_dir_release(dir);
        }
    }
    fs->cached = 0;
}

static void ovl_cache_clear(struct ovl_fs *fs) {
    lock(&fs->cache_lock, 0);
    ovl_cache_clear_locked(fs);
    unlock(&fs->cache_lock);
}

static void ovl_cache_put(struct ovl_fs *fs, struct ovl_dir *dir) {
    unsigned bucket = ovl_cache_bucket(dir->path, strlen(dir->path));
    lock(&fs->cache_lock, 0);
    struct ovl_dir *other = fs->cache[bucket];
    while (other != NULL && strcmp(other->path, dir->path) != 0)
        other = other->next;
    // (Another thread may have found it at the same time.)
    if (other == NULL) {
        if (fs->cached >= OVL_CACHE_MAX)
            ovl_cache_clear_locked(fs);
        dir->next = fs->cache[bucket];
        fs->cache[bucket] = ovl_dir_retain(dir);
        fs->cached++;
    }
    unlock(&fs->cache_lock);
}

// What a name is: a directory, or something at one place in one layer.
struct ovl_found {
    struct ovl_dir *dir;
    struct ovl_at file;     // when there is no `dir`
    struct statbuf stat;    // the layer's own
    bool whiteout;          // the upper directory hides the name
};

static const struct ovl_at *ovl_top(const struct ovl_found *f) {
    return f->dir != NULL ? &f->dir->at[0] : &f->file;
}

static bool ovl_found_upper(const struct ovl_fs *fs, const struct ovl_found *f) {
    return ovl_in_upper(fs, ovl_top(f)->layer);
}

// Does anything below the upper directory go into it?
static bool ovl_found_lower(const struct ovl_fs *fs, const struct ovl_found *f) {
    return !ovl_found_upper(fs, f) || (f->dir != NULL && f->dir->n > 1);
}

static void ovl_found_release(struct ovl_found *f) {
    ovl_dir_release(f->dir);
    free(f->file.path);
    f->dir = NULL;
    f->file.path = NULL;
}

// One layer has something at `path`, which is taken over. Returns whether the
// layers below still count (1) or not (0). *redirect receives where they have
// it, if the directory says so (redirect_dir=on, here or on Linux, renamed it).
static int ovl_found_add(struct ovl_fs *fs, struct ovl_found *f, unsigned layer, char *path,
        const struct statbuf *stat, char **redirect) {
    if (ovl_is_whiteout(stat)) {
        if (f->dir == NULL && ovl_in_upper(fs, layer))
            f->whiteout = true;
        free(path);
        return 0;
    }
    if (!S_ISDIR(stat->mode)) {
        // Under a directory a file is hidden, and hides what is below it.
        if (f->dir != NULL) {
            free(path);
        } else {
            f->file = (struct ovl_at) {.layer = layer, .path = path};
            f->stat = *stat;
        }
        return 0;
    }
    if (f->dir == NULL) {
        f->dir = ovl_dir_new();
        if (f->dir == NULL) {
            free(path);
            return _ENOMEM;
        }
        f->stat = *stat;
    }
    int err = ovl_dir_add(f->dir, layer, path);
    if (err < 0)
        return err;
    if (layer + 1 >= fs->n || ovl_has_flag(fs, layer, path, "opaque"))
        return 0;
    if (fs->redirect == OVL_REDIRECT_FOLLOW || fs->redirect == OVL_REDIRECT_ON) {
        char *to = malloc(MAX_PATH);
        if (to == NULL)
            return _ENOMEM;
        ssize_t len = ovl_layer_getxattr(fs, layer, path, ovl_note(fs, "redirect").s, to, MAX_PATH - 1);
        if (len <= 0) {
            free(to);
        } else {
            to[len] = '\0';
            // A path from the root of the overlay, or another name in the same
            // directory.
            if (to[0] != '/' && strchr(to, '/') != NULL) {
                free(to);
                return _EIO;
            }
            *redirect = to;
        }
    }
    return 1;
}

// `path` from a layer's root, for a redirect. 1 with *at (malloc'd) and *stat
// if it is there, 0 if not, _ENOENT if this layer hides it from the rest.
// *last if nothing below this layer counts.
static int ovl_layer_walk(struct ovl_fs *fs, unsigned layer, const char *path, char **at_out,
        struct statbuf *stat, bool *last) {
    char *at = strdup(fs->layer[layer].root);
    while (at != NULL && *path != '\0') {
        path += strspn(path, "/");
        size_t len = strcspn(path, "/");
        if (len == 0)
            break;
        char *name = strndup(path, len);
        char *next = name != NULL ? ovl_join(at, name) : NULL;
        free(name);
        free(at);
        at = next;
        path += len;
        if (at == NULL)
            break;
        int err = ovl_layer_stat(fs, layer, at, stat);
        bool more = path[strspn(path, "/")] != '\0';
        if (err < 0 || (more && !S_ISDIR(stat->mode))) {
            free(at);
            return err == _ENOENT ? 0 : err < 0 ? err : _ENOENT;
        }
        if (more && ovl_has_flag(fs, layer, at, "opaque"))
            *last = true;
    }
    if (at == NULL)
        return _ENOMEM;
    *at_out = at;
    return 1;
}

// The layers from `layer` down, for a directory that has the path `to` there.
// Takes `to` over.
static int ovl_step_redirected(struct ovl_fs *fs, struct ovl_found *f, unsigned layer, char *to) {
    int err = 0;
    bool last = false;
    for (; layer < fs->n && !last; layer++) {
        char *at = NULL, *again = NULL;
        struct statbuf stat;
        err = ovl_layer_walk(fs, layer, to, &at, &stat, &last);
        if (err == 0)
            continue;
        if (err < 0) {
            if (err == _ENOENT)
                err = 0;
            break;
        }
        err = ovl_found_add(fs, f, layer, at, &stat, &again);
        if (err <= 0)
            break;
        if (again != NULL && again[0] != '/') {
            char *slash = strrchr(to, '/');
            *slash = '\0';
            char *joined = ovl_join(to, again);
            free(again);
            again = joined;
            if (again == NULL) {
                err = _ENOMEM;
                break;
            }
        }
        if (again != NULL) {
            free(to);
            to = again;
        }
    }
    free(to);
    return err;
}

// `name` in `parent`. On _ENOENT f->whiteout is still told.
static int ovl_step(struct ovl_fs *fs, const struct ovl_dir *parent, const char *name, struct ovl_found *f) {
    memset(f, 0, sizeof(*f));
    char *as = NULL;    // what the layers below call it
    int err = 0;
    for (unsigned i = 0; i < parent->n; i++) {
        const struct ovl_at *in = &parent->at[i];
        char *path = ovl_join(in->path, as != NULL ? as : name);
        if (path == NULL) {
            err = _ENOMEM;
            break;
        }
        struct statbuf stat;
        err = strlen(path) >= MAX_PATH ? _ENAMETOOLONG : ovl_layer_stat(fs, in->layer, path, &stat);
        if (err < 0) {
            free(path);
            if (err != _ENOENT && err != _ENOTDIR)
                break;
            err = 0;
            continue;
        }
        char *redirect = NULL;
        err = ovl_found_add(fs, f, in->layer, path, &stat, &redirect);
        if (err <= 0)
            break;
        if (redirect != NULL) {
            free(as);
            as = redirect;
            if (as[0] == '/') {
                err = ovl_step_redirected(fs, f, in->layer + 1, as);
                as = NULL;
                break;
            }
        }
    }
    free(as);
    if (err < 0) {
        ovl_found_release(f);
        return err;
    }
    return f->dir != NULL || f->file.path != NULL ? 0 : _ENOENT;
}

// The directory at `path`, retained, or an error.
static struct ovl_dir *ovl_dir_get(struct ovl_fs *fs, const char *path) {
    size_t len = strlen(path), at = len;
    struct ovl_dir *dir;
    while ((dir = ovl_cache_get(fs, path, at)) == NULL)
        while (at > 0 && path[--at] != '/')
            ;
    while (at < len) {
        size_t end = at + 1 + strcspn(path + at + 1, "/");
        char name[DIR_ENTRY_NAME_SIZE];
        int err = _ENAMETOOLONG;
        struct ovl_found f = {};
        if (end - at - 1 < sizeof(name)) {
            memcpy(name, path + at + 1, end - at - 1);
            name[end - at - 1] = '\0';
            err = ovl_step(fs, dir, name, &f);
        }
        ovl_dir_release(dir);
        if (err >= 0 && f.dir == NULL)
            err = _ENOTDIR;
        if (err >= 0 && (f.dir->path = strndup(path, end)) == NULL)
            err = _ENOMEM;
        if (err < 0) {
            ovl_found_release(&f);
            return ERR_PTR(err);
        }
        dir = f.dir;
        ovl_cache_put(fs, dir);
        at = end;
    }
    return dir;
}

// Under fs->lock. On success the caller releases *f.
static int ovl_lookup(struct ovl_fs *fs, const char *path, struct ovl_found *f) {
    memset(f, 0, sizeof(*f));
    struct ovl_dir *dir = NULL;
    char parent[MAX_PATH];
    const char *name = path[0] == '\0' ? NULL : ovl_split(path, parent);
    if (name == NULL)
        dir = ovl_dir_retain(fs->root);
    else
        dir = ovl_cache_get(fs, path, strlen(path));
    if (dir != NULL) {
        int err = ovl_layer_stat(fs, dir->at[0].layer, dir->at[0].path, &f->stat);
        if (err < 0) {
            ovl_dir_release(dir);
            return err;
        }
        f->dir = dir;
        return 0;
    }
    dir = ovl_dir_get(fs, parent);
    if (IS_ERR(dir))
        return (int) PTR_ERR(dir);
    int err = ovl_step(fs, dir, name, f);
    ovl_dir_release(dir);
    if (err >= 0 && f->dir != NULL) {
        if ((f->dir->path = strdup(path)) == NULL) {
            ovl_found_release(f);
            return _ENOMEM;
        }
        ovl_cache_put(fs, f->dir);
    }
    return err;
}

// Would `name` be in `parent` without the upper directory? What says whether
// removing it takes a whiteout.
static int ovl_lower_has(struct ovl_fs *fs, const struct ovl_dir *parent, const char *name) {
    for (unsigned i = 0; i < parent->n; i++) {
        if (ovl_in_upper(fs, parent->at[i].layer))
            continue;
        char *path = ovl_join(parent->at[i].path, name);
        if (path == NULL)
            return _ENOMEM;
        struct statbuf stat;
        int err = ovl_layer_stat(fs, parent->at[i].layer, path, &stat);
        free(path);
        if (err >= 0)
            return !ovl_is_whiteout(&stat);
        if (err != _ENOENT && err != _ENOTDIR)
            return err;
    }
    return 0;
}

// The overlay's stat of what was found.
static void ovl_show_stat(struct ovl_fs *fs, const struct ovl_found *f, struct statbuf *stat) {
    *stat = f->stat;
    stat->inode = ovl_ino_at(fs, ovl_top(f)->layer, ovl_top(f)->path, f->stat.inode);
    stat->dev = 0;  // the overlay's own: struct mount's fake_dev
    // Counting the directories in a merged one would mean reading it.
    if (f->dir != NULL && f->dir->n > 1)
        stat->nlink = 1;
}

static int overlay_stat(struct mount *mount, const char *path, struct statbuf *stat) {
    struct ovl_fs *fs = ovl_of(mount);
    struct ovl_found f;
    read_lock(&fs->lock);
    int err = ovl_lookup(fs, path, &f);
    if (err >= 0) {
        ovl_show_stat(fs, &f, stat);
        ovl_found_release(&f);
    }
    read_unlock(&fs->lock);
    return err;
}

static ssize_t overlay_readlink(struct mount *mount, const char *path, char *buf, size_t bufsize) {
    struct ovl_fs *fs = ovl_of(mount);
    struct ovl_found f;
    read_lock(&fs->lock);
    ssize_t res = ovl_lookup(fs, path, &f);
    if (res >= 0) {
        struct mount *layer = fs->layer[ovl_top(&f)->layer].mount;
        res = !S_ISLNK(f.stat.mode) || layer->fs->readlink == NULL ? _EINVAL :
            layer->fs->readlink(layer, ovl_top(&f)->path, buf, bufsize);
        ovl_found_release(&f);
    }
    read_unlock(&fs->lock);
    return res;
}

// ------------------------------------------------------------- directories

struct ovl_list_entry {
    char *name;
    ino_t ino;
    byte_t type;
    bool hidden;    // a whiteout: listed so that lower layers' is not
};
struct ovl_list {
    size_t n, cap;
    struct ovl_list_entry *entries;
    size_t slots;   // a power of two; each is an entry's index plus one
    unsigned *hash;
};

static void ovl_list_free(struct ovl_list *list) {
    if (list == NULL)
        return;
    for (size_t i = 0; i < list->n; i++)
        free(list->entries[i].name);
    free(list->entries);
    free(list->hash);
    free(list);
}

static unsigned *ovl_list_slot(const struct ovl_list *list, const char *name) {
    size_t hash = 5381;
    for (const char *c = name; *c != '\0'; c++)
        hash = hash * 33 + (unsigned char) *c;
    size_t i = hash & (list->slots - 1);
    while (list->hash[i] != 0 && strcmp(list->entries[list->hash[i] - 1].name, name) != 0)
        i = (i + 1) & (list->slots - 1);
    return &list->hash[i];
}

static int ovl_list_add(struct ovl_list *list, const char *name, ino_t ino, byte_t type, bool hidden) {
    if (list->n == list->cap) {
        size_t cap = list->cap != 0 ? list->cap * 2 : 32;
        struct ovl_list_entry *entries = realloc(list->entries, cap * sizeof(*entries));
        if (entries == NULL)
            return _ENOMEM;
        list->entries = entries;
        list->cap = cap;
        unsigned *hash = calloc(cap * 2, sizeof(*hash));
        if (hash == NULL)
            return _ENOMEM;
        free(list->hash);
        list->hash = hash;
        list->slots = cap * 2;
        for (size_t i = 0; i < list->n; i++)
            *ovl_list_slot(list, list->entries[i].name) = (unsigned) i + 1;
    }
    unsigned *slot = ovl_list_slot(list, name);
    if (*slot != 0)
        return 0;
    char *copy = strdup(name);
    if (copy == NULL)
        return _ENOMEM;
    list->entries[list->n++] = (struct ovl_list_entry) {.name = copy, .ino = ino, .type = type, .hidden = hidden};
    // (Found again: the slot is by name, and the name is there now.)
    *slot = (unsigned) list->n;
    return 0;
}

// Adds one layer's directory. Its names are read before anything else is asked
// of them, so that the caller may remove them.
static int ovl_list_layer(struct ovl_fs *fs, const struct ovl_at *at, struct ovl_list *list) {
    struct fd *fd = ovl_layer_open(fs, at->layer, at->path, O_RDONLY_ | O_DIRECTORY_, 0);
    if (IS_ERR(fd))
        return (int) PTR_ERR(fd);
    // Whether anything in it may have a number from a lower layer.
    bool impure = ovl_in_upper(fs, at->layer) && ovl_has_flag(fs, at->layer, at->path, "impure");
    struct dir_entry *entry = malloc(sizeof(*entry));
    int err = entry == NULL ? _ENOMEM : fd->ops->readdir == NULL ? _ENOTDIR : 0;
    if (err == 0 && fd->ops->readdir_begin != NULL)
        fd->ops->readdir_begin(fd);
    while (err == 0) {
        *entry = (struct dir_entry) {.type = DT_UNKNOWN};
        int res = fd->ops->readdir(fd, entry);
        if (res <= 0) {
            err = res;
            break;
        }
        if (strcmp(entry->name, ".") == 0 || strcmp(entry->name, "..") == 0)
            continue;
        ino_t ino = ovl_ino(fs, at->layer, (ino_t) entry->inode);
        bool hidden = false;
        if (impure || entry->type == DT_CHR || entry->type == DT_UNKNOWN) {
            char *path = ovl_join(at->path, entry->name);
            struct statbuf stat;
            if (path == NULL) {
                err = _ENOMEM;
            } else if (ovl_layer_stat(fs, at->layer, path, &stat) >= 0) {
                hidden = ovl_is_whiteout(&stat);
                entry->type = dir_entry_type_for_mode(stat.mode);
                ino = ovl_ino_at(fs, at->layer, path, stat.inode);
            }
            free(path);
        }
        if (err == 0)
            err = ovl_list_add(list, entry->name, ino, entry->type, hidden);
    }
    if (entry != NULL && fd->ops->readdir_end != NULL)
        fd->ops->readdir_end(fd);
    free(entry);
    fd_close(fd);
    return err;
}

// Everything in a directory, once each. Under fs->lock.
static int ovl_list_dir(struct ovl_fs *fs, const struct ovl_dir *dir, struct ovl_list **out) {
    struct ovl_list *list = calloc(1, sizeof(*list));
    int err = list == NULL ? _ENOMEM : 0;
    for (unsigned i = 0; err == 0 && i < dir->n; i++)
        err = ovl_list_layer(fs, &dir->at[i], list);
    if (err < 0) {
        ovl_list_free(list);
        return err;
    }
    *out = list;
    return 0;
}

static int ovl_dir_check_empty(struct ovl_fs *fs, const struct ovl_dir *dir) {
    struct ovl_list *list;
    int err = ovl_list_dir(fs, dir, &list);
    if (err < 0)
        return err;
    for (size_t i = 0; err == 0 && i < list->n; i++)
        if (!list->entries[i].hidden)
            err = _ENOTEMPTY;
    ovl_list_free(list);
    return err;
}
