// Part of fs/overlay.c, which #includes it here: copying files up, and
// everything that changes names or attributes.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

// Open files (fs/overlay/file.inc), told of what happens to their names. All
// with fs->lock held for writing.
static void ovl_files_copied(struct ovl_fs *fs, const char *path, const char *upper);
static void ovl_files_renamed(struct ovl_fs *fs, const char *from, const char *to);
static void ovl_files_removed(struct ovl_fs *fs, const char *path, const struct statbuf *stat);

// A name in the work directory nothing else has.
static char *ovl_temp(struct ovl_fs *fs) {
    char name[32];
    snprintf(name, sizeof(name), "#%x", atomic_fetch_add(&fs->next_temp, 1));
    return ovl_join(fs->work, name);
}

static void ovl_temp_remove(struct ovl_fs *fs, const char *temp, bool dir) {
    if (dir)
        ovl_upper_rmdir(fs, temp);
    else
        ovl_upper_unlink(fs, temp);
}

// --------------------------------------------------------------- copying up

// Is this attribute overlayfs's own note, not to be copied or shown?
static bool ovl_is_own_note(const struct ovl_fs *fs, const char *name) {
    const char *rest = ovl_after_prefix(fs, name);
    return rest != NULL && strncmp(rest, "overlay.", strlen("overlay.")) != 0;
}

// Every attribute, ACLs among them, but overlayfs's own.
static int ovl_copy_xattrs(struct ovl_fs *fs, const struct ovl_at *from, const char *to) {
    struct mount *mount = fs->layer[from->layer].mount;
    const struct xattr_ops *ops = xattr_ops_for_mount(mount);
    if (ops == NULL)
        return 0;
    char *names = malloc(XATTR_LIST_MAX_), *value = malloc(XATTR_SIZE_MAX_);
    ssize_t len = names == NULL || value == NULL ? _ENOMEM :
        ops->list(mount, from->path, NULL, names, XATTR_LIST_MAX_);
    int err = len == _EOPNOTSUPP || len == _ENODATA ? 0 : len < 0 ? (int) len : 0;
    for (ssize_t i = 0; err == 0 && i < len; i += (ssize_t) strlen(names + i) + 1) {
        if (ovl_is_own_note(fs, names + i))
            continue;
        ssize_t size = ops->get(mount, from->path, NULL, names + i, value, XATTR_SIZE_MAX_);
        if (size >= 0)
            err = ovl_upper_setxattr(fs, to, names + i, value, (size_t) size);
        else if (size != _ENODATA)
            err = (int) size;
    }
    free(names);
    free(value);
    return err;
}

#define OVL_COPY_CHUNK (128 * 1024)
static int ovl_copy_data(struct ovl_fs *fs, const struct ovl_at *from, const char *to) {
    struct fd *in = ovl_layer_open(fs, from->layer, from->path, O_RDONLY_, 0);
    if (IS_ERR(in))
        return (int) PTR_ERR(in);
    struct fd *out = ovl_layer_open(fs, OVL_UPPER, to, O_WRONLY_, 0);
    if (IS_ERR(out)) {
        fd_close(in);
        return (int) PTR_ERR(out);
    }
    char *buf = malloc(OVL_COPY_CHUNK);
    int err = buf == NULL ? _ENOMEM : in->ops->pread == NULL || out->ops->pwrite == NULL ? _EIO : 0;
    off_t at = 0;
    bool hole = false;
    while (err == 0) {
        ssize_t n = in->ops->pread(in, buf, OVL_COPY_CHUNK, at);
        if (n <= 0) {
            err = (int) n;
            break;
        }
        // What is all zeroes stays a hole.
        hole = buf[0] == 0 && memcmp(buf, buf + 1, (size_t) n - 1) == 0;
        for (ssize_t done = 0; !hole && err == 0 && done < n; ) {
            ssize_t wrote = out->ops->pwrite(out, buf + done, (size_t) (n - done), at + done);
            if (wrote <= 0)
                err = wrote < 0 ? (int) wrote : _EIO;
            else
                done += wrote;
        }
        at += n;
    }
    free(buf);
    fd_close(in);
    int closed = fd_close(out);
    if (err == 0)
        err = closed;
    if (err == 0 && hole)
        err = ovl_upper_setattr(fs, to, make_attr(size, at));
    return err;
}

// Makes `temp` a copy of what `f` found, whole but for a file's data when
// `data` is false. Not where anyone sees it, so no lock is needed: a lower
// layer does not change.
static int ovl_copy_make(struct ovl_fs *fs, const struct ovl_found *f, const char *temp, bool data) {
    const struct ovl_at *from = ovl_top(f);
    const struct statbuf *stat = &f->stat;
    int err;
    if (S_ISDIR(stat->mode)) {
        err = ovl_upper_mkdir(fs, temp, 0700);
    } else if (S_ISLNK(stat->mode)) {
        struct mount *lower = fs->layer[from->layer].mount;
        struct ovl_layer *upper = &fs->layer[OVL_UPPER];
        char *target = calloc(1, MAX_PATH + 1);
        ssize_t len = target == NULL ? _ENOMEM : lower->fs->readlink(lower, from->path, target, MAX_PATH);
        err = len < 0 ? (int) len :
            OVL_LAYER_CALL(upper, NAMES_WRITE, upper->mount->fs->symlink(upper->mount, target, temp));
        free(target);
    } else {
        err = ovl_upper_mknod(fs, temp, S_ISREG(stat->mode) ? S_IFREG | 0600 : stat->mode, stat->rdev);
    }
    if (err < 0)
        return err;
    if (S_ISREG(stat->mode) && data)
        err = ovl_copy_data(fs, from, temp);
    if (err >= 0)
        err = ovl_upper_setattr(fs, temp, make_attr(uid, stat->uid));
    if (err >= 0)
        err = ovl_upper_setattr(fs, temp, make_attr(gid, stat->gid));
    if (err >= 0 && !S_ISLNK(stat->mode))
        err = ovl_upper_setattr(fs, temp, make_attr(mode, stat->mode & 07777));
    if (err >= 0)
        err = ovl_copy_xattrs(fs, from, temp);
    // One of several names of a lower file becomes a file of its own, with a
    // number of its own: the other names keep the old one.
    if (err >= 0 && (S_ISDIR(stat->mode) || stat->nlink <= 1)) {
        struct ovl_origin origin = {.magic = OVL_ORIGIN_MAGIC,
            .ino = ovl_ino_at(fs, from->layer, from->path, stat->inode)};
        err = ovl_upper_setxattr(fs, temp, ovl_note(fs, "origin").s, &origin, sizeof(origin));
    }
    if (err >= 0)
        err = ovl_upper_utime(fs, temp, stat);
    if (err < 0)
        ovl_temp_remove(fs, temp, S_ISDIR(stat->mode));
    return err < 0 ? err : 0;
}

static bool ovl_mounter_may_change(const struct ovl_fs *fs, const struct statbuf *stat);

// Puts the copy of `path` where it belongs, if `from` is still what the name
// means. 1 if so, 0 to look again.
static int ovl_copy_place(struct ovl_fs *fs, const char *path, const struct ovl_at *from, const char *temp) {
    char parent[MAX_PATH];
    const char *name = ovl_split(path, parent);
    struct ovl_found now;
    int err = ovl_lookup(fs, path, &now);
    if (err < 0)
        return err;
    bool same = ovl_top(&now)->layer == from->layer && strcmp(ovl_top(&now)->path, from->path) == 0;
    ovl_found_release(&now);
    struct ovl_dir *dir = ovl_dir_get(fs, parent);
    if (IS_ERR(dir))
        return (int) PTR_ERR(dir);
    char *to = NULL;
    if (same && ovl_in_upper(fs, dir->at[0].layer)) {
        // The directory only gains a copy of what was in it already.
        struct statbuf times;
        err = ovl_layer_stat(fs, OVL_UPPER, dir->at[0].path, &times);
        if (err >= 0 && !ovl_mounter_may_change(fs, &times))
            err = _EACCES;
        to = ovl_join(dir->at[0].path, name);
        if (to == NULL)
            err = _ENOMEM;
        if (err >= 0)
            err = ovl_set_flag(fs, dir->at[0].path, "impure");
        if (err >= 0)
            err = ovl_upper_rename(fs, temp, to);
        if (err >= 0) {
            ovl_upper_utime(fs, dir->at[0].path, &times);
            ovl_files_copied(fs, path, to);
            err = 1;
        }
    }
    ovl_dir_release(dir);
    free(to);
    return err;
}

// One name, whose directory is in the upper layer already. Under copy_lock.
static int ovl_copy_up_one(struct ovl_fs *fs, const char *path, bool data) {
    int err = 0;
    while (err == 0) {
        struct ovl_found f;
        read_lock(&fs->lock);
        err = ovl_lookup(fs, path, &f);
        read_unlock(&fs->lock);
        if (err < 0)
            return err;
        if (ovl_found_upper(fs, &f)) {
            ovl_found_release(&f);
            return 0;
        }
        char *temp = ovl_temp(fs);
        err = temp == NULL ? _ENOMEM : ovl_copy_make(fs, &f, temp, data);
        if (err >= 0) {
            write_lock(&fs->lock);
            err = ovl_copy_place(fs, path, ovl_top(&f), temp);
            // A directory is found in one more layer now, and so is all in it.
            if (err > 0 && f.dir != NULL)
                ovl_cache_clear(fs);
            write_unlock(&fs->lock);
            if (err <= 0)
                ovl_temp_remove(fs, temp, f.dir != NULL);
        }
        ovl_found_release(&f);
        free(temp);
    }
    return err < 0 ? err : 0;
}

// Sees to it that `path` is in the upper layer, and the directories it is in.
// Called with no lock held; another thread may have removed it by the return.
static int ovl_copy_up(struct ovl_fs *fs, const char *path, bool data) {
    if (!fs->has_upper)
        return _EROFS;
    struct ovl_found f;
    read_lock(&fs->lock);
    int err = ovl_lookup(fs, path, &f);
    read_unlock(&fs->lock);
    if (err < 0)
        return err;
    bool there = ovl_found_upper(fs, &f);
    ovl_found_release(&f);
    if (there)
        return 0;
    char *part = strdup(path);
    if (part == NULL)
        return _ENOMEM;
    lock(&fs->copy_lock, 0);
    for (size_t i = 1; err >= 0 && path[i - 1] != '\0'; i++) {
        if (path[i] != '/' && path[i] != '\0')
            continue;
        part[i] = '\0';
        err = ovl_copy_up_one(fs, part, data || path[i] != '\0');
        part[i] = path[i];
    }
    unlock(&fs->copy_lock);
    free(part);
    return err;
}

// ---------------------------------------------------------------- new names

// Takes fs->lock for writing with the directory `path` is in copied up, and
// returns that directory (retained). An error leaves it unlocked.
static struct ovl_dir *ovl_lock_parent(struct ovl_fs *fs, const char *path, const char **name) {
    if (!fs->has_upper)
        return ERR_PTR(_EROFS);
    char parent[MAX_PATH];
    const char *last = ovl_split(path, parent);
    if (last == NULL)
        return ERR_PTR(_EBUSY);
    *name = last;
    for (;;) {
        int err = ovl_copy_up(fs, parent, true);
        if (err < 0)
            return ERR_PTR(err);
        write_lock(&fs->lock);
        struct ovl_dir *dir = ovl_dir_get(fs, parent);
        if (!IS_ERR(dir) && ovl_in_upper(fs, dir->at[0].layer))
            return dir;
        write_unlock(&fs->lock);
        if (IS_ERR(dir))
            return dir;
        ovl_dir_release(dir);
    }
}

// A whiteout belongs to whoever mounted the overlay, not to whoever removed the
// file, and has no permissions.
static int ovl_make_whiteout(struct ovl_fs *fs, const char *path) {
    int err = ovl_upper_mknod(fs, path, S_IFCHR, 0);
    uid_t_ uid = fs->mounter != NULL ? user_ns_make_kuid(fs->mounter, 0) : 0;
    uid_t_ gid = fs->mounter != NULL ? user_ns_make_kgid(fs->mounter, 0) : 0;
    if (err >= 0 && current != NULL && uid != USER_NS_INVALID_ID && gid != USER_NS_INVALID_ID &&
            (current->euid != uid || current->egid != gid)) {
        ovl_upper_setattr(fs, path, make_attr(uid, uid));
        ovl_upper_setattr(fs, path, make_attr(gid, gid));
    }
    return err;
}

// A name about to be made: its directory, where it goes, and whether a whiteout
// was there, which goes back if the making fails.
struct ovl_new {
    struct ovl_dir *dir;
    char *upper;
    bool whiteout;
};

static int ovl_new_begin(struct ovl_fs *fs, const char *path, struct ovl_new *new) {
    const char *name;
    *new = (struct ovl_new) {};
    struct ovl_dir *dir = ovl_lock_parent(fs, path, &name);
    if (IS_ERR(dir))
        return (int) PTR_ERR(dir);
    struct ovl_found f;
    int err = ovl_step(fs, dir, name, &f);
    if (err >= 0)
        err = _EEXIST;
    else if (err == _ENOENT)
        err = 0;
    new->whiteout = f.whiteout;
    ovl_found_release(&f);
    if (err == 0 && (new->upper = ovl_join(dir->at[0].path, name)) == NULL)
        err = _ENOMEM;
    if (err == 0 && new->whiteout)
        err = ovl_upper_unlink(fs, new->upper);
    if (err < 0) {
        free(new->upper);
        ovl_dir_release(dir);
        write_unlock(&fs->lock);
        return err;
    }
    new->dir = dir;
    return 0;
}

static int ovl_new_end(struct ovl_fs *fs, struct ovl_new *new, int err) {
    if (err < 0 && new->whiteout)
        ovl_make_whiteout(fs, new->upper);
    free(new->upper);
    ovl_dir_release(new->dir);
    write_unlock(&fs->lock);
    return err;
}

static int overlay_mknod(struct mount *mount, const char *path, mode_t_ mode, dev_t_ dev) {
    struct ovl_fs *fs = ovl_of(mount);
    // It would be a whiteout.
    if (S_ISCHR(mode) && dev == 0)
        return _EPERM;
    struct ovl_new new;
    int err = ovl_new_begin(fs, path, &new);
    if (err < 0)
        return err;
    return ovl_new_end(fs, &new, ovl_upper_mknod(fs, new.upper, mode, dev));
}

static int overlay_symlink(struct mount *mount, const char *target, const char *path) {
    struct ovl_fs *fs = ovl_of(mount);
    struct ovl_new new;
    int err = ovl_new_begin(fs, path, &new);
    if (err < 0)
        return err;
    struct ovl_layer *upper = &fs->layer[OVL_UPPER];
    return ovl_new_end(fs, &new,
            OVL_LAYER_CALL(upper, NAMES_WRITE, upper->mount->fs->symlink(upper->mount, target, new.upper)));
}

static int overlay_mkdir(struct mount *mount, const char *path, mode_t_ mode) {
    struct ovl_fs *fs = ovl_of(mount);
    struct ovl_new new;
    int err = ovl_new_begin(fs, path, &new);
    if (err < 0)
        return err;
    err = ovl_upper_mkdir(fs, new.upper, mode);
    // A lower directory of the name was removed, and is not to come back.
    if (err >= 0 && new.whiteout && (err = ovl_set_flag(fs, new.upper, "opaque")) < 0)
        ovl_upper_rmdir(fs, new.upper);
    return ovl_new_end(fs, &new, err);
}

static int overlay_link(struct mount *mount, const char *src, const char *dst) {
    struct ovl_fs *fs = ovl_of(mount);
    for (;;) {
        int err = ovl_copy_up(fs, src, true);
        if (err < 0)
            return err;
        struct ovl_new new;
        err = ovl_new_begin(fs, dst, &new);
        if (err < 0)
            return err;
        struct ovl_found f;
        err = ovl_lookup(fs, src, &f);
        if (err < 0)
            return ovl_new_end(fs, &new, err);
        bool there = ovl_found_upper(fs, &f);
        if (f.dir != NULL) {
            err = _EPERM;
        } else if (there) {
            struct ovl_layer *upper = &fs->layer[OVL_UPPER];
            uint64_t origin;
            err = OVL_LAYER_CALL(upper, NAMES_WRITE, upper->mount->fs->link(upper->mount, f.file.path, new.upper));
            if (err >= 0 && ovl_get_origin(fs, f.file.path, &origin))
                ovl_set_flag(fs, new.dir->at[0].path, "impure");
        }
        ovl_found_release(&f);
        // (Replaced by a lower file in between: put things back and again.)
        ovl_new_end(fs, &new, there ? err : _EAGAIN);
        if (there || err < 0)
            return err;
    }
}

// ------------------------------------------------------------ removed names

// Empties the upper part of a directory that shows as empty: of whiteouts.
static int ovl_clear_whiteouts(struct ovl_fs *fs, const char *upper) {
    struct ovl_list *list = calloc(1, sizeof(*list));
    if (list == NULL)
        return _ENOMEM;
    int err = ovl_list_layer(fs, &(struct ovl_at) {.layer = OVL_UPPER, .path = (char *) upper}, list);
    for (size_t i = 0; err >= 0 && i < list->n; i++) {
        char *path = ovl_join(upper, list->entries[i].name);
        err = path == NULL ? _ENOMEM : ovl_upper_unlink(fs, path);
        free(path);
    }
    ovl_list_free(list);
    return err;
}

static int ovl_remove(struct mount *mount, const char *path, bool dir) {
    struct ovl_fs *fs = ovl_of(mount);
    const char *name;
    struct ovl_dir *parent = ovl_lock_parent(fs, path, &name);
    if (IS_ERR(parent))
        return (int) PTR_ERR(parent);
    struct ovl_found f;
    char *upper = NULL, *temp = NULL;
    int hide = 0;
    int err = ovl_lookup(fs, path, &f);
    if (err >= 0 && dir != (f.dir != NULL))
        err = dir ? _ENOTDIR : _EISDIR;
    if (err >= 0 && dir)
        err = ovl_dir_check_empty(fs, f.dir);
    if (err >= 0)
        err = hide = ovl_lower_has(fs, parent, name);
    if (err >= 0 && (upper = ovl_join(parent->at[0].path, name)) == NULL)
        err = _ENOMEM;
    // The whiteout is made first, aside: what is removed must not leave the
    // lower layer's showing because there was no room for one.
    if (err >= 0 && hide) {
        temp = ovl_temp(fs);
        err = temp == NULL ? _ENOMEM : ovl_make_whiteout(fs, temp);
        if (err < 0) {
            free(temp);
            temp = NULL;
        }
    }
    if (err >= 0) {
        struct statbuf stat;
        ovl_show_stat(fs, &f, &stat);
        if (ovl_found_upper(fs, &f)) {
            if (dir)
                err = ovl_clear_whiteouts(fs, upper);
            if (err >= 0)
                err = dir ? ovl_upper_rmdir(fs, upper) : ovl_upper_unlink(fs, upper);
        }
        if (err >= 0 && hide)
            err = ovl_upper_rename(fs, temp, upper);
        if (err >= 0)
            ovl_files_removed(fs, path, &stat);
        else if (temp != NULL)
            ovl_upper_unlink(fs, temp);
        if (dir)
            ovl_cache_clear(fs);
    }
    ovl_found_release(&f);
    free(upper);
    free(temp);
    ovl_dir_release(parent);
    write_unlock(&fs->lock);
    return err < 0 ? err : 0;
}

static int overlay_unlink(struct mount *mount, const char *path) {
    return ovl_remove(mount, path, false);
}

static int overlay_rmdir(struct mount *mount, const char *path) {
    return ovl_remove(mount, path, true);
}

// ------------------------------------------------------------------ rename

static bool ovl_path_below(const char *path, const char *dir) {
    size_t len = strlen(dir);
    return strncmp(path, dir, len) == 0 && path[len] == '/';
}

// The redirect a directory has already, malloc'd, or NULL.
static char *ovl_get_redirect(struct ovl_fs *fs, const char *upper) {
    char *to = calloc(1, MAX_PATH);
    if (to != NULL && ovl_layer_getxattr(fs, OVL_UPPER, upper, ovl_note(fs, "redirect").s, to, MAX_PATH - 1) <= 0) {
        free(to);
        to = NULL;
    }
    return to;
}

// Where the lower layers have the directory at `path`, for one that is leaving
// its parent: its names from the root, each as those layers know it.
static int ovl_lower_path(struct ovl_fs *fs, const char *path, char *out) {
    char at[MAX_PATH], parent[MAX_PATH], tail[MAX_PATH] = "";
    strcpy(at, path);
    while (at[0] != '\0') {
        const char *name = ovl_split(at, parent);
        struct ovl_dir *dir = ovl_dir_get(fs, at);
        if (IS_ERR(dir))
            return (int) PTR_ERR(dir);
        char *redirect = ovl_in_upper(fs, dir->at[0].layer) ? ovl_get_redirect(fs, dir->at[0].path) : NULL;
        ovl_dir_release(dir);
        const char *as = redirect != NULL ? redirect : name;
        bool whole = as[0] == '/';
        int len = snprintf(out, MAX_PATH, "%s%s%s", whole ? "" : "/", as, tail);
        free(redirect);
        if (len >= MAX_PATH)
            return _ENAMETOOLONG;
        strcpy(tail, out);
        if (whole)
            return 0;
        strcpy(at, parent);
    }
    return 0;
}

static int ovl_set_redirect(struct ovl_fs *fs, const char *path, const char *upper, bool same_dir) {
    char *old = ovl_get_redirect(fs, upper);
    bool keep = old != NULL && (same_dir || old[0] == '/');
    free(old);
    if (keep)
        return 0;
    char to[MAX_PATH];
    if (same_dir) {
        strcpy(to, strrchr(path, '/') + 1);
    } else {
        int err = ovl_lower_path(fs, path, to);
        if (err < 0)
            return err;
    }
    return ovl_upper_setxattr(fs, upper, ovl_note(fs, "redirect").s, to, strlen(to));
}

// May `s` go where `d` is? `have` says whether there is a `d`.
static int ovl_rename_check(struct ovl_fs *fs, const struct ovl_found *s, bool have, const struct ovl_found *d) {
    if (have && s->dir == NULL && d->dir != NULL)
        return _EISDIR;
    if (have && s->dir != NULL && d->dir == NULL)
        return _ENOTDIR;
    // The lower layers' part of a directory cannot move, only be pointed at.
    if (s->dir != NULL && ovl_found_lower(fs, s) && fs->redirect != OVL_REDIRECT_ON)
        return _EXDEV;
    if (have && d->dir != NULL)
        return ovl_dir_check_empty(fs, d->dir);
    return 0;
}

// Under fs->lock, with both parents and `s` in the upper layer.
static int ovl_rename_locked(struct ovl_fs *fs, const char *src, const char *dst,
        struct ovl_dir *sdir, struct ovl_dir *ddir, const struct ovl_found *s,
        bool have, const struct ovl_found *d) {
    const char *sname = strrchr(src, '/') + 1, *dname = strrchr(dst, '/') + 1;
    const char *from = ovl_top(s)->path;
    bool d_upper = have && ovl_found_upper(fs, d);
    // Two names of one file: nothing to do, as rename(2) says.
    if (d_upper && s->dir == NULL && s->stat.inode == d->stat.inode)
        return 0;
    int hide = ovl_lower_has(fs, sdir, sname);
    int beneath = ovl_lower_has(fs, ddir, dname);
    if (hide < 0 || beneath < 0)
        return hide < 0 ? hide : beneath;
    char *to = ovl_join(ddir->at[0].path, dname);
    char *temp = hide ? ovl_temp(fs) : NULL;
    int err = to == NULL || (hide && temp == NULL) ? _ENOMEM : 0;
    if (err >= 0 && hide && (err = ovl_make_whiteout(fs, temp)) < 0) {
        free(temp);
        temp = NULL;
    }
    if (err >= 0 && s->dir != NULL) {
        if (ovl_found_lower(fs, s))
            err = ovl_set_redirect(fs, src, from, sdir == ddir || strcmp(sdir->path, ddir->path) == 0);
        else if (beneath || d->whiteout)
            err = ovl_set_flag(fs, from, "opaque");
        // What it replaces goes first: a directory does not go over a
        // whiteout, nor over a directory with whiteouts in it.
        if (err >= 0 && d_upper && (err = ovl_clear_whiteouts(fs, to)) >= 0)
            err = ovl_upper_rmdir(fs, to);
        else if (err >= 0 && d->whiteout)
            err = ovl_upper_unlink(fs, to);
    }
    uint64_t origin;
    if (err >= 0 && ovl_get_origin(fs, from, &origin))
        err = ovl_set_flag(fs, ddir->at[0].path, "impure");
    if (err >= 0)
        err = ovl_upper_rename(fs, from, to);
    if (err >= 0) {
        if (temp != NULL)
            err = ovl_upper_rename(fs, temp, from);
        if (have) {
            struct statbuf stat;
            ovl_show_stat(fs, d, &stat);
            ovl_files_removed(fs, dst, &stat);
        }
        ovl_files_renamed(fs, src, dst);
    }
    if (err < 0 && temp != NULL)
        ovl_upper_unlink(fs, temp);
    if (s->dir != NULL)
        ovl_cache_clear(fs);
    free(to);
    free(temp);
    return err < 0 ? err : 0;
}

static int overlay_rename(struct mount *mount, const char *src, const char *dst) {
    struct ovl_fs *fs = ovl_of(mount);
    char sparent[MAX_PATH], dparent[MAX_PATH];
    if (!fs->has_upper)
        return _EROFS;
    if (ovl_split(src, sparent) == NULL || ovl_split(dst, dparent) == NULL)
        return _EBUSY;
    if (strcmp(src, dst) == 0)
        return 0;
    if (ovl_path_below(dst, src))
        return _EINVAL;
    if (ovl_path_below(src, dst))
        return _ENOTEMPTY;
    for (bool ready = false; ; ready = true) {
        // Nothing is copied for a rename that will be refused, so it is judged
        // twice: before the copying, and again with the lock that makes it so.
        if (ready) {
            int err = ovl_copy_up(fs, src, true);
            if (err >= 0)
                err = ovl_copy_up(fs, dparent, true);
            if (err < 0)
                return err;
        }
        write_lock(&fs->lock);
        struct ovl_found s = {}, d = {};
        struct ovl_dir *sdir = ovl_dir_get(fs, sparent), *ddir = ovl_dir_get(fs, dparent);
        int err = IS_ERR(sdir) ? (int) PTR_ERR(sdir) : IS_ERR(ddir) ? (int) PTR_ERR(ddir) :
            ovl_lookup(fs, src, &s);
        bool have = false, done = false;
        if (err >= 0) {
            err = ovl_lookup(fs, dst, &d);
            have = err >= 0;
            if (err == _ENOENT)
                err = 0;
        }
        if (err >= 0)
            err = ovl_rename_check(fs, &s, have, &d);
        if (err >= 0 && ovl_found_upper(fs, &s) && ovl_in_upper(fs, sdir->at[0].layer) &&
                ovl_in_upper(fs, ddir->at[0].layer)) {
            err = ovl_rename_locked(fs, src, dst, sdir, ddir, &s, have, &d);
            done = true;
        }
        ovl_found_release(&s);
        ovl_found_release(&d);
        if (!IS_ERR(sdir))
            ovl_dir_release(sdir);
        if (!IS_ERR(ddir))
            ovl_dir_release(ddir);
        write_unlock(&fs->lock);
        if (err < 0 || done)
            return err;
    }
}

// What is at `path` before it takes the place of what is in `other`: a
// directory with a lower part is pointed at it, and one without hides what the
// layers below have where it goes.
static int ovl_exchange_prepare(struct ovl_fs *fs, const char *path, const struct ovl_found *f,
        struct ovl_dir *other, const char *other_name, bool same_dir) {
    const char *upper = ovl_top(f)->path;
    int err = 0;
    if (f->dir != NULL) {
        if (ovl_found_lower(fs, f))
            err = ovl_set_redirect(fs, path, upper, same_dir);
        else if ((err = ovl_lower_has(fs, other, other_name)) > 0)
            err = ovl_set_flag(fs, upper, "opaque");
    }
    uint64_t origin;
    if (err >= 0 && ovl_get_origin(fs, upper, &origin))
        err = ovl_set_flag(fs, other->at[0].path, "impure");
    return err;
}

static int overlay_exchange(struct mount *mount, const char *a, const char *b) {
    struct ovl_fs *fs = ovl_of(mount);
    char aparent[MAX_PATH], bparent[MAX_PATH];
    if (!fs->has_upper)
        return _EROFS;
    const char *aname = ovl_split(a, aparent), *bname = ovl_split(b, bparent);
    if (aname == NULL || bname == NULL)
        return _EBUSY;
    bool same_dir = strcmp(aparent, bparent) == 0;
    // Judged before anything is copied, and again after, as overlay_rename does.
    for (bool ready = false; ; ready = true) {
        if (ready) {
            int err = ovl_copy_up(fs, a, true);
            if (err >= 0)
                err = ovl_copy_up(fs, b, true);
            if (err < 0)
                return err;
        }
        write_lock(&fs->lock);
        struct ovl_found fa = {}, fb = {};
        struct ovl_dir *adir = ovl_dir_get(fs, aparent), *bdir = ovl_dir_get(fs, bparent);
        int err = IS_ERR(adir) ? (int) PTR_ERR(adir) : IS_ERR(bdir) ? (int) PTR_ERR(bdir) :
            ovl_lookup(fs, a, &fa);
        if (err >= 0)
            err = ovl_lookup(fs, b, &fb);
        if (err >= 0 && fs->redirect != OVL_REDIRECT_ON &&
                ((fa.dir != NULL && ovl_found_lower(fs, &fa)) || (fb.dir != NULL && ovl_found_lower(fs, &fb))))
            err = _EXDEV;
        bool done = false;
        if (err >= 0 && ovl_found_upper(fs, &fa) && ovl_found_upper(fs, &fb)) {
            done = true;
            err = ovl_exchange_prepare(fs, a, &fa, bdir, bname, same_dir);
            if (err >= 0)
                err = ovl_exchange_prepare(fs, b, &fb, adir, aname, same_dir);
            if (err >= 0)
                err = ovl_upper_exchange(fs, ovl_top(&fa)->path, ovl_top(&fb)->path);
            if (err >= 0) {
                // By way of a name no path has: they all begin with a slash.
                ovl_files_renamed(fs, a, "exchange");
                ovl_files_renamed(fs, b, a);
                ovl_files_renamed(fs, "exchange", b);
            }
            if (fa.dir != NULL || fb.dir != NULL)
                ovl_cache_clear(fs);
        }
        ovl_found_release(&fa);
        ovl_found_release(&fb);
        if (!IS_ERR(adir))
            ovl_dir_release(adir);
        if (!IS_ERR(bdir))
            ovl_dir_release(bdir);
        write_unlock(&fs->lock);
        if (err < 0 || done)
            return err < 0 ? err : 0;
    }
}

// -------------------------------------------------------------- attributes

// The file an operation is on, by path or by descriptor: the layer's mount, and
// a path or a descriptor there. For a change, copied up first.
struct ovl_target {
    struct mount *mount;
    char *path;
    struct fd *fd;
    bool locked;
};

static int ovl_file_copy_up(struct ovl_fs *fs, struct ovl_file *file);
static struct fd *ovl_file_real(struct ovl_file *file);
static char *ovl_file_path(struct ovl_fs *fs, struct ovl_file *file, bool *unlinked);

static void ovl_target_release(struct ovl_fs *fs, struct ovl_target *t) {
    if (t->locked)
        read_unlock(&fs->lock);
    if (t->fd != NULL)
        fd_close(t->fd);
    free(t->path);
}

static int ovl_target_get(struct ovl_fs *fs, const char *path, struct fd *fd, bool change,
        bool data, struct ovl_target *t) {
    *t = (struct ovl_target) {};
    if (change && !fs->has_upper)
        return _EROFS;
    char *own = NULL;
    if (fd != NULL) {
        struct ovl_file *file = fd->ovl;
        if (file == NULL)
            return _EBADF;
        if (S_ISREG(fd->type)) {
            int err = change ? ovl_file_copy_up(fs, file) : 0;
            if (err < 0)
                return err;
            t->fd = ovl_file_real(file);
            t->mount = t->fd->mount;
            return 0;
        }
        bool unlinked;
        path = own = ovl_file_path(fs, file, &unlinked);
        if (own == NULL || unlinked) {
            free(own);
            return own == NULL ? _ENOMEM : _ENOENT;
        }
    }
    int err = 0;
    while (err >= 0 && !t->locked) {
        if (change && (err = ovl_copy_up(fs, path, data)) < 0)
            break;
        struct ovl_found f;
        read_lock(&fs->lock);
        err = ovl_lookup(fs, path, &f);
        if (err >= 0 && (!change || ovl_found_upper(fs, &f))) {
            t->mount = fs->layer[ovl_top(&f)->layer].mount;
            t->path = strdup(ovl_top(&f)->path);
            t->locked = true;
            if (t->path == NULL)
                err = _ENOMEM;
        }
        if (err >= 0)
            ovl_found_release(&f);
        if (!t->locked)
            read_unlock(&fs->lock);
    }
    free(own);
    if (err < 0)
        ovl_target_release(fs, t);
    return err;
}

static int overlay_setattr(struct mount *mount, const char *path, struct attr attr) {
    struct ovl_fs *fs = ovl_of(mount);
    struct ovl_target t;
    // Data that is to be cut off is not worth copying.
    int err = ovl_target_get(fs, path, NULL, true, attr.type != attr_size || attr.size != 0, &t);
    if (err < 0)
        return err;
    err = t.mount->fs->setattr(t.mount, t.path, attr);
    ovl_target_release(fs, &t);
    return err;
}

static int overlay_utime(struct mount *mount, const char *path, struct timespec atime,
        struct timespec mtime, bool follow_links) {
    struct ovl_fs *fs = ovl_of(mount);
    struct ovl_target t;
    int err = ovl_target_get(fs, path, NULL, true, true, &t);
    if (err < 0)
        return err;
    err = t.mount->fs->utime(t.mount, t.path, atime, mtime, follow_links);
    ovl_target_release(fs, &t);
    return err;
}

// The name an attribute is kept under, which is another one for a program's own
// that looks like overlayfs's. False if it would be too long.
static bool ovl_stored_name(const struct ovl_fs *fs, const char *name, char *stored) {
    const char *rest = ovl_after_prefix(fs, name);
    int len = rest == NULL ? snprintf(stored, XATTR_NAME_MAX_ + 1, "%s", name) :
        snprintf(stored, XATTR_NAME_MAX_ + 1, "%soverlay.%s", ovl_prefix(fs), rest);
    return len <= XATTR_NAME_MAX_;
}

static ssize_t overlay_getxattr(struct mount *mount, const char *path, struct fd *fd,
        const char *name, void *value, size_t size) {
    struct ovl_fs *fs = ovl_of(mount);
    char stored[XATTR_NAME_MAX_ + 1];
    if (!ovl_stored_name(fs, name, stored))
        return _ENODATA;
    struct ovl_target t;
    ssize_t res = ovl_target_get(fs, path, fd, false, false, &t);
    if (res < 0)
        return res;
    const struct xattr_ops *ops = xattr_ops_for_mount(t.mount);
    res = ops == NULL ? _ENODATA : ops->get(t.mount, t.path, t.fd, stored, value, size);
    ovl_target_release(fs, &t);
    return res;
}

static int overlay_setxattr(struct mount *mount, const char *path, struct fd *fd,
        const char *name, const void *value, size_t size, int flags) {
    struct ovl_fs *fs = ovl_of(mount);
    char stored[XATTR_NAME_MAX_ + 1];
    if (!ovl_stored_name(fs, name, stored))
        return _ERANGE;
    struct ovl_target t;
    int err = ovl_target_get(fs, path, fd, true, true, &t);
    if (err < 0)
        return err;
    err = xattr_ops_for_mount(t.mount)->set(t.mount, t.path, t.fd, stored, value, size, flags);
    ovl_target_release(fs, &t);
    return err;
}

static int overlay_removexattr(struct mount *mount, const char *path, struct fd *fd, const char *name) {
    struct ovl_fs *fs = ovl_of(mount);
    char stored[XATTR_NAME_MAX_ + 1];
    // Nothing is copied up to remove what is not there.
    ssize_t has = overlay_getxattr(mount, path, fd, name, NULL, 0);
    if (has < 0)
        return (int) has;
    if (!ovl_stored_name(fs, name, stored))
        return _ENODATA;
    struct ovl_target t;
    int err = ovl_target_get(fs, path, fd, true, true, &t);
    if (err < 0)
        return err;
    err = xattr_ops_for_mount(t.mount)->remove(t.mount, t.path, t.fd, stored);
    ovl_target_release(fs, &t);
    return err;
}

static ssize_t overlay_listxattr(struct mount *mount, const char *path, struct fd *fd,
        char *list, size_t size) {
    struct ovl_fs *fs = ovl_of(mount);
    struct ovl_target t;
    ssize_t res = ovl_target_get(fs, path, fd, false, false, &t);
    if (res < 0)
        return res;
    const struct xattr_ops *ops = xattr_ops_for_mount(t.mount);
    char *all = malloc(XATTR_LIST_MAX_);
    res = all == NULL ? _ENOMEM : ops == NULL ? 0 : ops->list(t.mount, t.path, t.fd, all, XATTR_LIST_MAX_);
    ovl_target_release(fs, &t);
    size_t out = 0, skip = strlen("overlay.");
    for (ssize_t i = 0, n; i < res; i += n) {
        n = (ssize_t) strlen(all + i) + 1;
        if (ovl_is_own_note(fs, all + i))
            continue;
        const char *rest = ovl_after_prefix(fs, all + i);
        // (Never longer than what was read, so it goes in the same buffer.)
        size_t head = rest != NULL ? (size_t) (rest - (all + i)) : 0;
        size_t left = (size_t) n - head - (rest != NULL ? skip : 0);
        memmove(all + out, all + i, head);
        memmove(all + out + head, all + i + head + (rest != NULL ? skip : 0), left);
        out += head + left;
    }
    if (res >= 0) {
        res = (ssize_t) out;
        if (size != 0 && out > size)
            res = _ERANGE;
        else if (size != 0)
            memcpy(list, all, out);
    }
    free(all);
    return res;
}

static int overlay_set_acl(struct mount *mount, const char *path, struct fd *fd,
        const char *name, const void *value, size_t size, int perm, bool drop_setgid) {
    struct ovl_fs *fs = ovl_of(mount);
    struct ovl_target t;
    int err = ovl_target_get(fs, path, fd, true, true, &t);
    if (err < 0)
        return err;
    const struct xattr_ops *ops = xattr_ops_for_mount(t.mount);
    err = ops->set_acl == NULL ? _EOPNOTSUPP :
        ops->set_acl(t.mount, t.path, t.fd, name, value, size, perm, drop_setgid);
    ovl_target_release(fs, &t);
    return err;
}
