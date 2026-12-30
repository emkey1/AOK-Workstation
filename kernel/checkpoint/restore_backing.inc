// Part of kernel/checkpoint.c, which #includes it here: shared memory and deleted files, made again (backing.inc is the other half).
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

struct ckpt_restored_backing {
    uint32_t kind;
    struct fd *rd, *wr;        // the file, as its mappings had it open
    char *path;                // CKPT_BACK_DELETED: the name it has until the
                               // restore is over, for its descriptors to open;
                               // NULL for an O_TMPFILE file, opened through `wr`
    page_t page;               // CKPT_BACK_ANON: where in st->holder
    uint64_t size;
    struct ipc_namespace *shm_ns;
    int shm_id;
    bool noted;
};

typedef ssize_t (*ckpt_write_fn)(struct ckpt_restore_state *st,
        struct ckpt_restored_backing *b, const void *buf, size_t len, uint64_t off);

static ssize_t ckpt_write_file(struct ckpt_restore_state *UNUSED(st),
        struct ckpt_restored_backing *b, const void *buf, size_t len, uint64_t off) {
    return b->wr->ops->pwrite(b->wr, buf, len, (off_t) off);
}
static ssize_t ckpt_write_shm(struct ckpt_restore_state *UNUSED(st),
        struct ckpt_restored_backing *b, const void *buf, size_t len, uint64_t off) {
    return shm_ckpt_io(b->shm_ns, b->shm_id, (void *) buf, len, off, true);
}
static ssize_t ckpt_write_holder(struct ckpt_restore_state *st,
        struct ckpt_restored_backing *b, const void *buf, size_t len, uint64_t off) {
    const struct data *data = mem_pt(st->holder, b->page)->data;
    memcpy((char *) data->data + off, buf, len);
    return (ssize_t) len;
}

static int ckpt_read_contents(FILE *f, struct ckpt_restore_state *st,
        struct ckpt_restored_backing *b, ckpt_write_fn write_at) {
    char *buf = malloc(CKPT_EXTENT_SIZE);
    if (buf == NULL)
        return _ENOMEM;
    int err;
    for (;;) {
        struct ckpt_extent x;
        if ((err = rd(f, &x, sizeof(x))) < 0 || x.len == 0)
            break;
        if (x.len > CKPT_EXTENT_SIZE || x.offset > b->size || x.len > b->size - x.offset) {
            err = _EINVAL;
            break;
        }
        if ((err = rd(f, buf, (size_t) x.len)) < 0)
            break;
        for (uint64_t done = 0; done < x.len && err == 0; ) {
            ssize_t n = write_at(st, b, buf + done, (size_t) (x.len - done), x.offset + done);
            if (n <= 0)
                err = n < 0 ? (int) n : _EIO;
            else
                done += (uint64_t) n;
        }
        if (err < 0)
            break;
    }
    free(buf);
    return err;
}

// By a path as the image has them: from the machine's own root, and maybe in a
// container's tree, where no walk from here leads.
static void ckpt_unlink_real(const char *path) {
    char trimmed[MAX_PATH + 1];
    snprintf(trimmed, sizeof(trimmed), "%s", path);
    struct mount *mount = find_mount_and_trim_path(trimmed);
    if (mount == NULL)
        return;
    if (mount->fs->unlink != NULL)
        mount->fs->unlink(mount, trimmed);
    mount_release(mount);
}

// A deleted file, made again: at the name it had when that is free, so that
// /proc/<pid>/fd and maps say what they said, and otherwise beside it. It keeps
// the name while the restore runs, and loses it in ckpt_backings_done.
static int ckpt_remake_deleted(struct ckpt_restored_backing *b, const char *path,
        const struct ckpt_backing_rec *rec, uint32_t index) {
    char tries[4][MAX_PATH + 1];
    const char *slash = strrchr(path, '/');
    int dir = slash != NULL && slash - path < MAX_PATH - 32 ? (int) (slash - path) : 0;
    snprintf(tries[0], sizeof(tries[0]), "%s", path);
    snprintf(tries[1], sizeof(tries[1]), "%.*s/.aok-restored-%u", dir, path, index);
    snprintf(tries[2], sizeof(tries[2]), "/tmp/.aok-restored-%u", index);
    snprintf(tries[3], sizeof(tries[3]), "/.aok-restored-%u", index);
    struct fd *fd = ERR_PTR(_ENOENT);
    unsigned t = 0;
    // One that never had a name is made the way it was, so that it can still be
    // given one.
    if (rec->access & CKPT_BACK_NAMELESS) {
        snprintf(tries[1], sizeof(tries[1]), "%.*s", dir == 0 ? 1 : dir, path);
        fd = generic_open_realroot(tries[1], O_RDWR_ | O_TMPFILE_ | O_DIRECTORY_, 0600);
        snprintf(tries[1], sizeof(tries[1]), "%.*s/.aok-restored-%u", dir, path, index);
    }
    bool nameless = !IS_ERR(fd);
    for (; !nameless && t < 4; t++) {
        fd = generic_open_realroot(tries[t], O_RDWR_ | O_CREAT_ | O_EXCL_, 0600);
        if (!IS_ERR(fd))
            break;
    }
    if (IS_ERR(fd))
        return (int) PTR_ERR(fd);
    b->wr = fd;
    if (!nameless && (b->path = strdup(tries[t])) == NULL) {
        ckpt_unlink_real(tries[t]);
        return _ENOMEM;
    }
    int (*set)(struct fd *, struct attr) = fd->mount->fs->fsetattr;
    int err = set == NULL ? _EPERM : set(fd, make_attr(size, (off_t_) rec->size));
    // Its owner, then its mode, which a change of owner may take bits from.
    // Not fatal: the descriptors are open already.
    if (err >= 0) {
        set(fd, make_attr(uid, rec->uid));
        set(fd, make_attr(gid, rec->gid));
        set(fd, make_attr(mode, rec->mode & 07777));
    }
    return err < 0 ? err : 0;
}

static struct fd *ckpt_open_deleted(struct ckpt_restored_backing *b, int flags) {
    if (b->path != NULL)
        return generic_open_realroot(b->path, flags, 0);
    struct fd *fd = generic_reopen_pathless(b->wr, flags, false);
    return fd == NULL ? ERR_PTR(_ENOENT) : fd;
}

static int ckpt_restore_backing(FILE *f, struct ckpt_restore_state *st, uint32_t index) {
    struct ckpt_restored_backing *b = &st->backings[index];
    struct ckpt_backing_rec rec;
    char path[MAX_PATH + 1] = "";
    int err = rd(f, &rec, sizeof(rec));
    if (err < 0)
        return err;
    if (rec.path_len > MAX_PATH || rec.blob_len > CKPT_ANON_MAX)
        return _EINVAL;
    if ((err = rd(f, path, rec.path_len)) < 0)
        return err;
    b->kind = rec.kind;
    b->size = rec.size;
    CKPT_TRACE("load backing %u: kind %u, %llu bytes %s\n", index, rec.kind,
               (unsigned long long) rec.size, path);
    switch (rec.kind) {
    case 0:   // counted, and nothing refers to it
        return 0;
    case CKPT_BACK_FILE:
        // One that will not open is said when a mapping needs it.
        if (rec.access & CKPT_BACK_WRITE)
            b->wr = generic_open_realroot(path, O_RDWR_, 0);
        if (rec.access & CKPT_BACK_READ)
            b->rd = generic_open_realroot(path, O_RDONLY_, 0);
        if (IS_ERR(b->wr))
            b->wr = NULL;
        if (IS_ERR(b->rd))
            b->rd = NULL;
        if ((b->path = strdup(path)) == NULL)
            return _ENOMEM;
        return 0;
    case CKPT_BACK_DELETED:
        if ((err = ckpt_remake_deleted(b, path, &rec, index)) < 0)
            return err;
        if (rec.access & CKPT_BACK_READ) {
            b->rd = ckpt_open_deleted(b, O_RDONLY_);
            if (IS_ERR(b->rd))
                b->rd = NULL;
        }
        return ckpt_read_contents(f, st, b, ckpt_write_file);
    case CKPT_BACK_MEMFD: {
        char *blob = malloc((size_t) rec.blob_len + 1);
        if (blob == NULL)
            return _ENOMEM;
        if ((err = rd(f, blob, (size_t) rec.blob_len)) == 0) {
            b->wr = ckpt_memfd_restore(st, blob, (size_t) rec.blob_len);
            if (IS_ERR(b->wr)) {
                err = (int) PTR_ERR(b->wr);
                b->wr = NULL;
            }
        }
        free(blob);
        return err;
    }
    case CKPT_BACK_ANON: {
        pages_t pages = PAGE_ROUND_UP(rec.size);
        if (rec.size > ((uint64_t) 1 << 46) || pages > st->holder_limit - st->holder_next)
            return _ENOMEM;
        if (pages == 0)
            pages = 1;
        b->page = st->holder_next;
        b->size = (uint64_t) pages * PAGE_SIZE;
        write_lock(&st->holder->lock);
        err = pt_map_nothing(st->holder, b->page, pages, P_READ | P_WRITE | P_SHARED);
        write_unlock(&st->holder->lock);
        if (err < 0)
            return err;
        st->holder_next += pages;
        return ckpt_read_contents(f, st, b, ckpt_write_holder);
    }
    case CKPT_BACK_SYSV:
        b->shm_ns = ckpt_ns_ipc(rec.shm.ns);
        b->shm_id = rec.shm.id;
        if (rec.size != shm_ckpt_length(&rec.shm))
            return _EINVAL;
        st->shm_restored = true;
        if ((err = shm_ckpt_new(&rec.shm)) < 0)
            return err;
        return ckpt_read_contents(f, st, b, ckpt_write_shm);
    }
    return _EINVAL;
}

static int ckpt_restore_backings(FILE *f, uint32_t n, struct ckpt_restore_state *st) {
    if (n == 0)
        return 0;
    if (n > (1u << 20))
        return _EINVAL;
    st->backings = calloc(n, sizeof(*st->backings));
    st->holder = calloc(1, sizeof(*st->holder));
    if (st->backings == NULL || st->holder == NULL) {
        free(st->holder);
        st->holder = NULL;
        return _ENOMEM;
    }
    st->n_backings = n;
    mem_init(st->holder);
    mem_set_page_limit(st->holder, MEM_MAX_PAGE_LIMIT);
    st->holder_limit = st->holder->page_limit;
    st->holder_next = 1;
    for (uint32_t i = 0; i < n; i++) {
        int err = ckpt_restore_backing(f, st, i);
        if (err < 0) {
            ckpt_refuse("shared memory object %u (%s) could not be restored: %d", i,
                        st->backings[i].path != NULL ? st->backings[i].path : "no name", err);
            return err;
        }
    }
    return 0;
}

// One CKPT_MAP_BACKED mapping. mem locked for writing.
static int ckpt_map_backing(struct ckpt_restore_state *st, struct mem *mem,
        const struct ckpt_map *m, uint32_t pid) {
    if (m->backing >= st->n_backings)
        return _EINVAL;
    struct ckpt_restored_backing *b = &st->backings[m->backing];
    page_t start = (page_t) (m->start >> PAGE_BITS);
    pages_t pages = (pages_t) m->pages;
    // Checked here, because an fd's ->mmap publishes over what is there.
    if (pt_unmap_always(mem, start, pages) < 0)
        return _EINVAL;
    if (b->kind == CKPT_BACK_SYSV)
        return shm_ckpt_map(b->shm_ns, b->shm_id, mem, start, pages, m->offset, m->flags);
    if (b->kind == CKPT_BACK_ANON) {
        if (PGOFFSET(m->offset) != 0 || m->offset > b->size ||
                m->pages > (b->size - m->offset) >> PAGE_BITS)
            return _EINVAL;
        write_lock(&st->holder->lock);
        int err = pt_share(st->holder, b->page + (page_t) (m->offset >> PAGE_BITS),
                           mem, start, pages, m->flags);
        write_unlock(&st->holder->lock);
        return err;
    }
    struct fd *fd = (m->access & CKPT_BACK_WRITE) || b->rd == NULL ? b->wr : b->rd;
    if (fd == NULL)
        fd = b->rd;
    int err = _ENOENT;
    if (fd != NULL) {
        int prot = (int) (m->flags & ~(P_COW | P_DONTFORK));
        int how = (m->flags & P_SHARED) ? MMAP_SHARED : MMAP_PRIVATE;
        err = memfd_fd_is(fd)
                ? memfd_ckpt_mmap(fd, mem, start, pages, (off_t) m->offset, prot, how)
                : fd->ops->mmap(fd, mem, start, pages, (off_t) m->offset, prot, how);
    }
    if (err >= 0) {
        // As sys_mmap does, for /proc/<pid>/maps and for the next save.
        struct data *data = mem_pt(mem, start)->data;
        data->fd = fd_retain(fd);
        data->file_offset = (size_t) m->offset;
        if (m->flags & P_DONTFORK)
            mem_set_dontfork(mem, start, start + pages, true);
        return 0;
    }
    // Like a descriptor whose file has gone: this mapping is lost, the session
    // is not. It reads as zeroes.
    if (!b->noted) {
        b->noted = true;
        char why[160];
        snprintf(why, sizeof(why), "%s could not be mapped again (%d); it reads as zeroes",
                 b->path != NULL ? b->path : "a shared file", err);
        ckpt_note_restore(pid, 0, why);
        printk("WARNING: checkpoint: pid %u: %s\n", pid, why);
    }
    return pt_map_nothing(mem, start, pages, (m->flags & ~P_COW) | P_ANONYMOUS);
}

static void ckpt_backings_done(struct ckpt_restore_state *st, bool failed) {
    for (uint32_t i = 0; i < st->n_backings; i++) {
        struct ckpt_restored_backing *b = &st->backings[i];
        if (b->kind == CKPT_BACK_DELETED && b->path != NULL)
            ckpt_unlink_real(b->path);
        if (b->wr != NULL)
            fd_close(b->wr);
        if (b->rd != NULL)
            fd_close(b->rd);
        free(b->path);
    }
    free(st->backings);
    st->backings = NULL;
    st->n_backings = 0;
    if (st->holder != NULL) {
        mem_destroy(st->holder);
        free(st->holder);
        st->holder = NULL;
    }
    if (failed && st->shm_restored)
        shm_ckpt_discard();
}
