// Part of fs/overlay.c, which #includes it here: open files.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.
//
// An open file's bytes, position and mode are those of the layer's descriptor
// it holds; its name is the overlay's. What has no bytes of its own in a layer --
// a FIFO's buffer, a device, a socket -- belongs to the overlay's file, as it
// would to its inode on Linux: the upper copy of a FIFO is the same FIFO.

struct ovl_fifo {
    struct list fifos;
    ino_t ino;
    unsigned refs;
    struct fifo_file *file;
};

static const struct fd_ops overlay_fdops;

// The layer's descriptor, retained. Which one it is changes at a copy-up.
static struct fd *ovl_file_real(struct ovl_file *file) {
    lock(&file->io, 0);
    struct fd *real = fd_retain(file->real);
    unlock(&file->io);
    return real;
}

static char *ovl_file_path(struct ovl_fs *fs, struct ovl_file *file, bool *unlinked) {
    lock(&fs->files_lock, 0);
    char *path = strdup(file->path);
    *unlinked = file->unlinked;
    unlock(&fs->files_lock);
    return path;
}

// Moves a file open for reading in a lower layer to its copy. Under files_lock.
static int ovl_file_move_up(struct ovl_fs *fs, struct ovl_file *file, const char *upper) {
    int flags = fd_getflags(file->real) & ~(O_ACCMODE_ | O_DIRECTORY_);
    struct fd *copy = ovl_layer_open(fs, OVL_UPPER, upper, flags, 0);
    if (IS_ERR(copy))
        return (int) PTR_ERR(copy);
    lock(&file->io, 0);
    struct fd *old = file->real;
    off_t_ at = old->ops->lseek != NULL ? old->ops->lseek(old, 0, LSEEK_CUR) : 0;
    if (at > 0)
        copy->ops->lseek(copy, at, LSEEK_SET);
    file->real = copy;
    file->layer = OVL_UPPER;
    free(file->layer_path);
    file->layer_path = NULL;
    file->ino = ovl_ino_at(fs, OVL_UPPER, upper, copy->inode->number);
    unlock(&file->io);
    fd_close(old);
    return 0;
}

static void ovl_files_copied(struct ovl_fs *fs, const char *path, const char *upper) {
    struct ovl_file *file;
    lock(&fs->files_lock, 0);
    list_for_each_entry(&fs->files, file, files)
        if (file->layer_path != NULL && !file->unlinked && strcmp(file->path, path) == 0)
            ovl_file_move_up(fs, file, upper);
    unlock(&fs->files_lock);
}

static void ovl_files_renamed(struct ovl_fs *fs, const char *from, const char *to) {
    size_t from_len = strlen(from), to_len = strlen(to);
    struct ovl_file *file;
    lock(&fs->files_lock, 0);
    list_for_each_entry(&fs->files, file, files) {
        if (file->unlinked || (strcmp(file->path, from) != 0 && !ovl_path_below(file->path, from)))
            continue;
        const char *rest = file->path + from_len;
        char *path = malloc(to_len + strlen(rest) + 1);
        if (path == NULL)
            continue;
        memcpy(path, to, to_len);
        strcpy(path + to_len, rest);
        free(file->path);
        file->path = path;
    }
    unlock(&fs->files_lock);
}

static void ovl_files_removed(struct ovl_fs *fs, const char *path, const struct statbuf *stat) {
    struct ovl_file *file;
    lock(&fs->files_lock, 0);
    list_for_each_entry(&fs->files, file, files) {
        if (file->unlinked || strcmp(file->path, path) != 0)
            continue;
        file->unlinked = true;
        file->last = *stat;
        file->last.nlink = S_ISDIR(stat->mode) || stat->nlink == 0 ? 0 : stat->nlink - 1;
    }
    unlock(&fs->files_lock);
}

// Before a change made through a descriptor.
static int ovl_file_copy_up(struct ovl_fs *fs, struct ovl_file *file) {
    if (!fs->has_upper)
        return _EROFS;
    for (;;) {
        lock(&fs->files_lock, 0);
        bool there = file->layer_path == NULL, unlinked = file->unlinked;
        char *path = there || unlinked ? NULL : strdup(file->path);
        unlock(&fs->files_lock);
        if (there)
            return 0;
        // Nowhere to put the copy. The error is Linux's.
        if (unlinked)
            return _EEXIST;
        if (path == NULL)
            return _ENOMEM;
        int err = ovl_copy_up(fs, path, true);
        free(path);
        // Removed or renamed meanwhile: look again.
        if (err == _ENOENT)
            continue;
        if (err < 0)
            return err;
        lock(&fs->files_lock, 0);
        bool moved = file->layer_path == NULL || file->unlinked;
        unlock(&fs->files_lock);
        // (It is there, and the descriptor could not be moved to it.)
        if (!moved)
            return _EIO;
    }
}

// ------------------------------------------------------------------- open

// Puts an open file on the list. With fs->lock held, so that nothing happens
// to the name unseen. Takes `real` over.
static struct fd *ovl_fd_new(struct ovl_fs *fs, const char *path, unsigned layer,
        const char *layer_path, struct fd *real, ino_t ino) {
    struct fd *fd = fd_create(&overlay_fdops);
    struct ovl_file *file = calloc(1, sizeof(*file));
    bool lower = real != NULL && !ovl_in_upper(fs, layer);
    if (file != NULL) {
        file->path = strdup(path);
        file->layer_path = lower ? strdup(layer_path) : NULL;
    }
    if (fd == NULL || file == NULL || file->path == NULL || (lower && file->layer_path == NULL)) {
        if (file != NULL) {
            free(file->path);
            free(file->layer_path);
        }
        free(file);
        if (fd != NULL)
            fd_close(fd);
        if (real != NULL)
            fd_close(real);
        return ERR_PTR(_ENOMEM);
    }
    fd->real_fd = -1;
    lock_init(&file->io, "ovl_file\0");
    file->real = real;
    file->layer = layer;
    file->ino = ino;
    fd->ovl = file;
    lock(&fs->files_lock, 0);
    list_add(&fs->files, &file->files);
    unlock(&fs->files_lock);
    return fd;
}

static void ovl_fifo_release(struct ovl_fs *fs, struct ovl_fifo *fifo) {
    lock(&fs->files_lock, 0);
    bool last = --fifo->refs == 0;
    if (last)
        list_remove(&fifo->fifos);
    unlock(&fs->files_lock);
    if (last) {
        fifo_file_free(fifo->file);
        free(fifo);
    }
}

static struct ovl_fifo *ovl_fifo_get(struct ovl_fs *fs, ino_t ino) {
    struct ovl_fifo *fifo;
    lock(&fs->files_lock, 0);
    list_for_each_entry(&fs->fifos, fifo, fifos) {
        if (fifo->ino == ino) {
            fifo->refs++;
            unlock(&fs->files_lock);
            return fifo;
        }
    }
    fifo = calloc(1, sizeof(*fifo));
    if (fifo != NULL && (fifo->file = fifo_file_new()) == NULL) {
        free(fifo);
        fifo = NULL;
    }
    if (fifo != NULL) {
        fifo->ino = ino;
        fifo->refs = 1;
        list_add(&fs->fifos, &fifo->fifos);
    }
    unlock(&fs->files_lock);
    return fifo;
}

static struct fd *ovl_create(struct ovl_fs *fs, const char *path, int flags, int mode) {
    struct ovl_new new;
    int err = ovl_new_begin(fs, path, &new);
    if (err < 0)
        return ERR_PTR(err);
    struct fd *real = ovl_layer_open(fs, OVL_UPPER, new.upper, flags | O_CREAT_ | O_EXCL_, mode);
    struct fd *fd = IS_ERR(real) ? real :
        ovl_fd_new(fs, path, OVL_UPPER, NULL, real, ovl_ino(fs, OVL_UPPER, real->inode->number));
    ovl_new_end(fs, &new, IS_ERR(fd) ? (int) PTR_ERR(fd) : 0);
    return fd;
}

static struct fd *overlay_open(struct mount *mount, const char *path, int flags, int mode) {
    struct ovl_fs *fs = ovl_of(mount);
    bool changes = !(flags & O_PATH_) && ((flags & O_ACCMODE_) != O_RDONLY_ || (flags & O_TRUNC_));
    for (;;) {
        struct ovl_found f;
        read_lock(&fs->lock);
        int err = ovl_lookup(fs, path, &f);
        if (err < 0) {
            read_unlock(&fs->lock);
            if (err != _ENOENT || !(flags & O_CREAT_))
                return ERR_PTR(err);
            struct fd *fd = ovl_create(fs, path, flags, mode);
            // Someone else made it first, which only O_EXCL minds.
            if (IS_ERR(fd) && PTR_ERR(fd) == _EEXIST && !(flags & O_EXCL_))
                continue;
            return fd;
        }
        if (S_ISREG(f.stat.mode) && changes && !ovl_found_upper(fs, &f)) {
            ovl_found_release(&f);
            read_unlock(&fs->lock);
            // The data is not worth copying to be thrown away.
            err = ovl_copy_up(fs, path, !(flags & O_TRUNC_));
            if (err < 0 && err != _ENOENT)
                return ERR_PTR(err);
            continue;
        }
        struct statbuf stat;
        ovl_show_stat(fs, &f, &stat);
        const struct ovl_at *top = ovl_top(&f);
        struct fd *real = NULL;
        if (S_ISREG(stat.mode))
            real = ovl_layer_open(fs, top->layer, top->path, flags & ~(O_CREAT_ | O_EXCL_), 0);
        struct fd *fd = real != NULL && IS_ERR(real) ? real :
            ovl_fd_new(fs, path, top->layer, top->path, real, stat.inode);
        ovl_found_release(&f);
        read_unlock(&fs->lock);
        if (IS_ERR(fd) || !S_ISFIFO(stat.mode) || (flags & O_PATH_))
            return fd;
        // Which may wait for the other end.
        struct ovl_fifo *fifo = ovl_fifo_get(fs, stat.inode);
        err = fifo == NULL ? _ENOMEM : 0;
        if (err >= 0) {
            fd->ovl->fifo = fifo;
            fd->flags = (unsigned) flags;
            err = fifo_file_open(fifo->file, fd);
        }
        if (err < 0) {
            // It has no mount yet for overlay_close to find the lists by.
            mount_retain(mount);
            fd->mount = mount;
            fd_close(fd);
            return ERR_PTR(err);
        }
        return fd;
    }
}

static int overlay_close(struct fd *fd) {
    struct ovl_file *file = fd->ovl;
    if (file == NULL)
        return 0;
    struct ovl_fs *fs = ovl_of(fd->mount);
    fd->ovl = NULL;
    lock(&fs->files_lock, 0);
    list_remove(&file->files);
    unlock(&fs->files_lock);
    if (file->fifo != NULL) {
        fifo_file_close(file->fifo->file, fd);
        ovl_fifo_release(fs, file->fifo);
    }
    int err = file->real != NULL ? fd_close(file->real) : 0;
    ovl_list_free(file->list);
    free(file->layer_path);
    free(file->path);
    free(file);
    return err;
}

struct fifo_file *overlay_fd_fifo(struct fd *fd) {
    return fd->mount != NULL && fd->mount->fs == &overlayfs && fd->ovl != NULL && fd->ovl->fifo != NULL ?
        fd->ovl->fifo->file : NULL;
}

static int overlay_getpath(struct fd *fd, char *buf) {
    struct ovl_fs *fs = ovl_of(fd->mount);
    if (fd->ovl == NULL)
        return _EBADF;
    lock(&fs->files_lock, 0);
    int err = strlen(fd->ovl->path) >= MAX_PATH ? _ENAMETOOLONG : 0;
    if (err == 0)
        strcpy(buf, fd->ovl->path);
    unlock(&fs->files_lock);
    return err;
}

static int overlay_fstat(struct fd *fd, struct statbuf *stat) {
    struct ovl_fs *fs = ovl_of(fd->mount);
    struct ovl_file *file = fd->ovl;
    if (file == NULL)
        return _EBADF;
    if (file->real != NULL) {
        struct fd *real = ovl_file_real(file);
        memset(stat, 0, sizeof(*stat));
        int err = real->mount->fs->fstat(real, stat);
        fd_close(real);
        stat->inode = file->ino;
        stat->dev = 0;
        return err;
    }
    for (;;) {
        bool unlinked;
        char *path = ovl_file_path(fs, file, &unlinked);
        if (path == NULL)
            return _ENOMEM;
        int err = 0;
        if (unlinked) {
            lock(&fs->files_lock, 0);
            *stat = file->last;
            unlock(&fs->files_lock);
        } else {
            err = overlay_stat(fd->mount, path, stat);
        }
        free(path);
        // (Removed or renamed between the two.)
        if (err != _ENOENT)
            return err;
    }
}

static int overlay_fsetattr(struct fd *fd, struct attr attr) {
    struct ovl_fs *fs = ovl_of(fd->mount);
    struct ovl_target t;
    int err = ovl_target_get(fs, NULL, fd, true, true, &t);
    if (err == _ENOENT) {
        // A directory or a special file with no name: it is what was kept of it.
        lock(&fs->files_lock, 0);
        struct statbuf *last = &fd->ovl->last;
        if (attr.type == attr_uid)
            last->uid = attr.uid;
        else if (attr.type == attr_gid)
            last->gid = attr.gid;
        else if (attr.type == attr_mode)
            last->mode = (last->mode & S_IFMT) | (attr.mode & 07777);
        unlock(&fs->files_lock);
        return 0;
    }
    if (err < 0)
        return err;
    err = t.fd != NULL ? t.mount->fs->fsetattr(t.fd, attr) : t.mount->fs->setattr(t.mount, t.path, attr);
    ovl_target_release(fs, &t);
    return err;
}

static int overlay_futime(struct fd *fd, struct timespec atime, struct timespec mtime) {
    struct ovl_fs *fs = ovl_of(fd->mount);
    struct ovl_target t;
    int err = ovl_target_get(fs, NULL, fd, true, true, &t);
    if (err < 0)
        return err == _ENOENT ? 0 : err;
    err = t.fd != NULL ? t.mount->fs->futime(t.fd, atime, mtime) :
        t.mount->fs->utime(t.mount, t.path, atime, mtime, false);
    ovl_target_release(fs, &t);
    return err;
}

// ------------------------------------------------------------- operations

static ssize_t overlay_read(struct fd *fd, void *buf, size_t size) {
    struct ovl_file *file = fd->ovl;
    if (file->fifo != NULL)
        return fifo_file_read(file->fifo->file, fd, buf, size);
    if (file->real == NULL)
        return S_ISDIR(fd->type) ? _EISDIR : _EINVAL;
    lock(&file->io, 0);
    ssize_t res = generic_read(file->real, buf, size);
    unlock(&file->io);
    return res;
}

static ssize_t overlay_write(struct fd *fd, const void *buf, size_t size) {
    struct ovl_file *file = fd->ovl;
    if (file->fifo != NULL)
        return fifo_file_write(file->fifo->file, fd, buf, size);
    if (file->real == NULL)
        return _EINVAL;
    lock(&file->io, 0);
    ssize_t res = generic_write(file->real, buf, size);
    unlock(&file->io);
    return res;
}

static ssize_t overlay_pread(struct fd *fd, void *buf, size_t size, off_t off) {
    if (fd->ovl->real == NULL)
        return S_ISDIR(fd->type) ? _EISDIR : _ESPIPE;
    struct fd *real = ovl_file_real(fd->ovl);
    ssize_t res = real->ops->pread != NULL ? real->ops->pread(real, buf, size, off) : _EINVAL;
    fd_close(real);
    return res;
}

static ssize_t overlay_pwrite(struct fd *fd, const void *buf, size_t size, off_t off) {
    struct ovl_file *file = fd->ovl;
    if (file->real == NULL)
        return S_ISDIR(fd->type) ? _EBADF : _ESPIPE;
    if (fd->pwrite_append != FD_PWRITE_APPEND_DEFAULT) {
        // For this one call, so nobody else's may come between.
        lock(&file->io, 0);
        struct fd *real = file->real;
        real->pwrite_append = fd->pwrite_append;
        ssize_t res = real->ops->pwrite != NULL ? real->ops->pwrite(real, buf, size, off) : _EINVAL;
        real->pwrite_append = FD_PWRITE_APPEND_DEFAULT;
        unlock(&file->io);
        return res;
    }
    struct fd *real = ovl_file_real(file);
    ssize_t res = real->ops->pwrite != NULL ? real->ops->pwrite(real, buf, size, off) : _EINVAL;
    fd_close(real);
    return res;
}

static off_t_ overlay_lseek(struct fd *fd, off_t_ off, int whence) {
    struct ovl_file *file = fd->ovl;
    if (file->fifo != NULL)
        return _ESPIPE;
    if (file->real == NULL) {
        // A directory's position counts entries (overlay_readdir).
        if (whence == LSEEK_CUR)
            off += (off_t_) fd->offset;
        else if (whence != LSEEK_SET)
            return _EINVAL;
        if (off < 0)
            return _EINVAL;
        fd->offset = (unsigned long) off;
        return off;
    }
    lock(&file->io, 0);
    off_t_ res = file->real->ops->lseek != NULL ? file->real->ops->lseek(file->real, off, whence) : _ESPIPE;
    unlock(&file->io);
    return res;
}

static int overlay_mmap(struct fd *fd, struct mem *mem, page_t start, pages_t pages, off_t offset,
        int prot, int flags) {
    if (fd->ovl->real == NULL)
        return _ENODEV;
    struct fd *real = ovl_file_real(fd->ovl);
    int err = real->ops->mmap != NULL ? real->ops->mmap(real, mem, start, pages, offset, prot, flags) : _ENODEV;
    fd_close(real);
    return err;
}

static int overlay_mmap_prepare(struct fd *fd, off_t offset, size_t len) {
    if (fd->ovl->real == NULL)
        return 0;
    struct fd *real = ovl_file_real(fd->ovl);
    int err = real->ops->mmap_prepare != NULL ? real->ops->mmap_prepare(real, offset, len) : 0;
    fd_close(real);
    return err;
}

static int overlay_poll(struct fd *fd) {
    return fd->ovl->fifo != NULL ? fifo_file_poll(fd->ovl->fifo->file, fd) : poll_default_mask(fd);
}

static ssize_t overlay_ioctl_size(int cmd) {
    return cmd == FIONREAD_ ? (ssize_t) sizeof(dword_t) : -1;
}

static int overlay_ioctl(struct fd *fd, int cmd, void *arg) {
    if (cmd != FIONREAD_ || fd->ovl->real == NULL)
        return _ENOTTY;
    struct statbuf stat;
    int err = overlay_fstat(fd, &stat);
    off_t_ at = overlay_lseek(fd, 0, LSEEK_CUR);
    if (err < 0 || at < 0)
        return err < 0 ? err : (int) at;
    *(dword_t *) arg = (off_t_) stat.size > at ? (dword_t) ((off_t_) stat.size - at) : 0;
    return 0;
}

static int overlay_fsync(struct fd *fd) {
    if (fd->ovl->real == NULL || ovl_of(fd->mount)->is_volatile)
        return 0;
    struct fd *real = ovl_file_real(fd->ovl);
    int err = real->ops->fsync != NULL ? real->ops->fsync(real) : 0;
    fd_close(real);
    return err;
}

static int overlay_setflags(struct fd *fd, dword_t arg) {
    int err = 0;
    if (fd->ovl->real != NULL) {
        lock(&fd->ovl->io, 0);
        err = fd_setflags(fd->ovl->real, (int) arg);
        unlock(&fd->ovl->io);
    }
    if (err >= 0)
        fd->flags = (fd->flags & ~FD_ALLOWED_FLAGS) | (arg & FD_ALLOWED_FLAGS);
    return err;
}

static struct fd *overlay_reopen(struct fd *fd, int flags) {
    struct ovl_fs *fs = ovl_of(fd->mount);
    struct ovl_file *file = fd->ovl;
    if ((flags & O_ACCMODE_) != O_RDONLY_ || (flags & O_TRUNC_)) {
        int err = ovl_file_copy_up(fs, file);
        if (err < 0)
            return ERR_PTR(err);
    }
    struct fd *held = ovl_file_real(file);
    // (The caller empties it, through this file.)
    struct fd *real = generic_reopen_pathless(held, flags & ~O_TRUNC_, false);
    fd_close(held);
    if (real == NULL)
        return ERR_PTR(_ENOENT);
    if (IS_ERR(real))
        return real;
    real->internal = true;
    read_lock(&fs->lock);
    lock(&fs->files_lock, 0);
    char *path = strdup(file->path);
    char *layer_path = file->layer_path != NULL ? strdup(file->layer_path) : NULL;
    unsigned layer = file->layer;
    bool unlinked = file->unlinked;
    struct statbuf last = file->last;
    unlock(&fs->files_lock);
    struct fd *reopened = ovl_fd_new(fs, path != NULL ? path : "", layer, layer_path, real, file->ino);
    if (!IS_ERR(reopened)) {
        reopened->ovl->unlinked = unlinked;
        reopened->ovl->last = last;
    }
    read_unlock(&fs->lock);
    free(path);
    free(layer_path);
    return reopened;
}

// The whole directory is read when reading starts, and again after a rewind.
// The position is an entry's place in it, after "." and "..".
static int overlay_readdir(struct fd *fd, struct dir_entry *entry) {
    struct ovl_fs *fs = ovl_of(fd->mount);
    struct ovl_file *file = fd->ovl;
    if (!S_ISDIR(fd->type))
        return _ENOTDIR;
    bool unlinked;
    char *path = ovl_file_path(fs, file, &unlinked);
    if (path == NULL)
        return _ENOMEM;
    int res = 0;
    if (unlinked) {
        res = _ENOENT;
    } else if (file->list == NULL || fd->offset == 0) {
        struct ovl_list *list = NULL;
        read_lock(&fs->lock);
        struct ovl_dir *dir = ovl_dir_get(fs, path);
        res = IS_ERR(dir) ? (int) PTR_ERR(dir) : ovl_list_dir(fs, dir, &list);
        if (!IS_ERR(dir))
            ovl_dir_release(dir);
        read_unlock(&fs->lock);
        if (res >= 0) {
            ovl_list_free(file->list);
            file->list = list;
        }
    }
    if (res >= 0 && fd->offset < 2) {
        char parent[MAX_PATH] = "";
        if (fd->offset == 1 && path[0] != '\0')
            ovl_split(path, parent);
        struct statbuf stat;
        res = overlay_stat(fd->mount, fd->offset == 0 ? path : parent, &stat);
        if (res >= 0) {
            strcpy(entry->name, fd->offset == 0 ? "." : "..");
            entry->inode = stat.inode;
            entry->type = DT_DIR;
            fd->offset++;
            res = 1;
        }
    } else if (res >= 0) {
        while (fd->offset - 2 < file->list->n && file->list->entries[fd->offset - 2].hidden)
            fd->offset++;
        if (fd->offset - 2 < file->list->n) {
            const struct ovl_list_entry *e = &file->list->entries[fd->offset - 2];
            snprintf(entry->name, sizeof(entry->name), "%s", e->name);
            entry->inode = e->ino;
            entry->type = e->type;
            fd->offset++;
            res = 1;
        }
    }
    free(path);
    return res;
}

static const struct fd_ops overlay_fdops = {
    .name = "overlay",
    .read = overlay_read,
    .write = overlay_write,
    .pread = overlay_pread,
    .pwrite = overlay_pwrite,
    .lseek = overlay_lseek,
    .readdir = overlay_readdir,
    .mmap = overlay_mmap,
    .mmap_prepare = overlay_mmap_prepare,
    .poll = overlay_poll,
    .ioctl_size = overlay_ioctl_size,
    .ioctl = overlay_ioctl,
    .fsync = overlay_fsync,
    .close = overlay_close,
    .setflags = overlay_setflags,
    .reopen = overlay_reopen,
};
