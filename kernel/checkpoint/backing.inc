// Part of kernel/checkpoint.c, which #includes it here: memory that more than one mapping reaches, and files that have lost their name.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

// ---- backings --------------------------------------------------------------
//
// A mapping's bytes travel with it, and come back as memory of its own. That is
// exact for private memory. For shared memory it was not: a parent and child
// over one MAP_SHARED page, two processes with one file mapped, a SysV segment,
// each came back with a private copy, and what one wrote the other never saw
// again. Nothing failed and nothing said so.
//
// So what is behind a shared mapping travels ONCE, here, before any task, and
// each mapping says which backing it shows and from where (struct ckpt_map).
// The same for a private mapping of a file that something in the image can
// still write: it shows the file until the guest writes the page itself, which
// is how Wine's programs watch the wineserver's session objects. A private
// mapping of any other file -- a library's text -- keeps travelling as bytes:
// the same thing while nobody writes the file, and still right if it has been
// replaced by the time the session is resumed.
//
// A file with no name left is one of these too, for its descriptors as well as
// its mappings. By name it came back as /dev/null, or as whatever had taken the
// name since.
enum ckpt_backing_kind {
    CKPT_BACK_FILE = 1,   // a file that still has its name: opened again by it
    CKPT_BACK_DELETED,    // one that has none: made again, with its contents
    CKPT_BACK_MEMFD,      // a memfd_ckpt_describe blob
    CKPT_BACK_ANON,       // memory only, with its contents
    CKPT_BACK_SYSV,       // a shared memory segment, with its contents
};
// A deleted file bigger than this is not carried: its descriptors come back as
// /dev/null, as they always did, and its mappings as bytes.
#define CKPT_DELETED_MAX (1ull << 30)

struct ckpt_backing_rec {
    uint32_t kind;
    uint32_t access;      // CKPT_BACK_READ, CKPT_BACK_WRITE, CKPT_BACK_NAMELESS
    uint32_t path_len;    // the path follows the record
    uint32_t mode, uid, gid;
    uint64_t blob_len;    // CKPT_BACK_MEMFD: its description follows the path
    uint64_t size;
    struct shm_ckpt shm;  // CKPT_BACK_SYSV
};
// The contents of the kinds that have them follow, as runs of these, each with
// `len` bytes after it, ended by one with len 0. What is not in any is zeroes.
struct ckpt_extent {
    uint64_t offset, len;
};
#define CKPT_EXTENT_SIZE (64u << 10)

// What makes two mappings the same memory: the file (its guest device and
// inode, which its descriptors know too), the segment, or the struct data.
enum ckpt_backing_class { CKPT_CLASS_FILE, CKPT_CLASS_MEMFD, CKPT_CLASS_SYSV, CKPT_CLASS_DATA };

struct ckpt_backing {
    enum ckpt_backing_class cls;
    uint64_t key[2];
    uint32_t kind;             // enum ckpt_backing_kind, or 0: cannot be carried
    uint32_t access;
    struct fd *fd;             // CKPT_CLASS_FILE and _MEMFD: a description of it
    const struct data *data;   // CKPT_CLASS_DATA
    struct shm_ckpt shm;       // CKPT_CLASS_SYSV
    uint64_t size;
    char *path;
};

// On fakefs and realfs a file's descriptor is a host descriptor of it.
static bool ckpt_fd_has_host_file(const struct fd *fd) {
    return fd->mount != NULL && (fd->mount->fs == &fakefs || fd->mount->fs == &realfs);
}

// Is this a file by a name on a filesystem the restore will have, or one it can
// make again? Not FUSE's: its server is a task in the image, and asking it for
// anything while it is stopped would never return.
static bool ckpt_fd_is_plain_file(struct fd *fd) {
    if (fd == NULL || !S_ISREG(fd->type) || fd->mount == NULL || fd->host_stdio != 0 ||
            (fd->flags & O_PATH_))
        return false;
    return fd->mount->fs == &tmpfs || fd->mount->fs == &overlayfs || ckpt_fd_has_host_file(fd);
}

static bool ckpt_file_is_live(const struct ckpt_writer *w, uint64_t dev, uint64_t ino) {
    for (uint32_t i = 0; i < w->n_live; i++)
        if (w->live[i].dev == dev && w->live[i].ino == ino)
            return true;
    return false;
}

static void ckpt_note_live(struct ckpt_writer *w, uint64_t dev, uint64_t ino) {
    if (ckpt_file_is_live(w, dev, ino))
        return;
    if (w->n_live == w->live_cap) {
        uint32_t cap = w->live_cap ? w->live_cap * 2 : 64;
        void *n = realloc(w->live, cap * sizeof(*w->live));
        if (n == NULL) {
            w->err = _ENOMEM;
            return;
        }
        w->live = n;
        w->live_cap = cap;
    }
    w->live[w->n_live].dev = dev;
    w->live[w->n_live++].ino = ino;
}

static int ckpt_backing_lookup(const struct ckpt_writer *w, enum ckpt_backing_class cls,
        uint64_t k0, uint64_t k1) {
    for (uint32_t i = 0; i < w->n_backings; i++) {
        const struct ckpt_backing *b = &w->backings[i];
        if (b->cls == cls && b->key[0] == k0 && b->key[1] == k1)
            return (int) i;
    }
    return -1;
}

static int ckpt_backing_add(struct ckpt_writer *w, const struct ckpt_backing *b) {
    if (w->n_backings == w->backing_cap) {
        uint32_t cap = w->backing_cap ? w->backing_cap * 2 : 32;
        void *n = realloc(w->backings, cap * sizeof(*w->backings));
        if (n == NULL) {
            w->err = _ENOMEM;
            return -1;
        }
        w->backings = n;
        w->backing_cap = cap;
    }
    w->backings[w->n_backings] = *b;
    return (int) w->n_backings++;
}

// The backing of the file behind `fd`, found or -- while they are gathered --
// added. With `deleted_only`, only one that has lost its name: a descriptor of
// any other file is reopened by path and needs nothing here.
static int ckpt_file_backing(struct ckpt_writer *w, struct fd *fd, bool deleted_only) {
    struct statbuf st;
    if (memfd_fd_is(fd)) {
        if (generic_fstat(fd, &st) < 0)
            return -1;
        int found = ckpt_backing_lookup(w, CKPT_CLASS_MEMFD, st.inode, 0);
        if (found >= 0 || !w->gathering)
            return found;
        // One too big to describe still shares its bytes. (A descriptor of one
        // refuses the save, as before: ckpt_describe_anon.)
        uint64_t size = memfd_ckpt_size(fd);
        return ckpt_backing_add(w, &(struct ckpt_backing) {
            .cls = CKPT_CLASS_MEMFD, .key = {st.inode, 0}, .fd = fd, .size = size,
            .kind = size > CKPT_MEMFD_MAX ? CKPT_BACK_ANON : CKPT_BACK_MEMFD,
        });
    }
    if (!ckpt_fd_is_plain_file(fd) || generic_fstat(fd, &st) < 0)
        return -1;
    int found = ckpt_backing_lookup(w, CKPT_CLASS_FILE, st.dev, st.inode);
    if (found >= 0 || !w->gathering) {
        // The contents are read through the description, which one opened for
        // writing only cannot do.
        if (found >= 0 && (w->backings[found].fd->flags & O_ACCMODE_) == O_WRONLY_)
            w->backings[found].fd = fd;
        return found >= 0 && deleted_only && w->backings[found].kind != CKPT_BACK_DELETED
                ? -1 : found;
    }
    char path[MAX_PATH + 1];
    if (generic_getpath_backing(fd, path) < 0 || path[0] != '/')
        return -1;
    struct ckpt_backing b = {
        .cls = CKPT_CLASS_FILE, .key = {st.dev, st.inode}, .fd = fd, .size = st.size,
    };
    if (!generic_path_names_fd(path, fd))
        b.kind = st.size > CKPT_DELETED_MAX ? 0 : CKPT_BACK_DELETED;
    else if (deleted_only)
        return -1;
    else if (fd->mount->fs == &tmpfs && st.size > CKPT_TMPFS_MAX_FILE)
        b.kind = CKPT_BACK_ANON;   // the tmpfs contents leave it out
    else
        b.kind = CKPT_BACK_FILE;
    if ((b.path = strdup(path)) == NULL) {
        w->err = _ENOMEM;
        return -1;
    }
    return ckpt_backing_add(w, &b);
}

// The backing behind one struct data's pages, or -1 when they travel as bytes.
static int ckpt_data_backing(struct ckpt_writer *w, const struct data *data, bool shared) {
    if (shared && data->shared_key != 0)
        return ckpt_backing_lookup(w, CKPT_CLASS_SYSV, data->shared_key, 0);
    if (shared && !data->host_file_known) {
        uint64_t key = (uintptr_t) data;
        int found = ckpt_backing_lookup(w, CKPT_CLASS_DATA, key, 0);
        if (found >= 0 || !w->gathering)
            return found;
        return ckpt_backing_add(w, &(struct ckpt_backing) {
            .cls = CKPT_CLASS_DATA, .key = {key, 0}, .data = data,
            .kind = CKPT_BACK_ANON, .size = data->size,
        });
    }
    if (!data->host_file_known || data->fd == NULL)
        return -1;
    if (!shared && ckpt_fd_has_host_file(data->fd) &&
            !ckpt_file_is_live(w, data->host_dev, data->host_ino))
        return -1;
    int found = ckpt_file_backing(w, data->fd, false);
    if (found >= 0) {
        bool writes = (data->fd->flags & O_ACCMODE_) == O_RDWR_;
        w->backings[found].access |= writes ? CKPT_BACK_WRITE : CKPT_BACK_READ;
        if (w->backings[found].kind == 0)
            return -1;
    }
    return found;
}

// See struct ckpt_page_src. Neighbouring pages are nearly always the same
// struct data's, so the last answer is kept.
static struct ckpt_page_src ckpt_page_src_of(struct ckpt_writer *w, const struct pt_entry *e) {
    const struct data *data = e->data;
    bool shared = (e->flags & P_SHARED) != 0;
    struct ckpt_page_src src = {.kind = CKPT_MAP_PAGES};
    if (shared || ((e->flags & P_COW) && data->host_file_known)) {
        if (data != w->last_data || shared != w->last_shared) {
            w->last_backing = ckpt_data_backing(w, data, shared);
            w->last_data = data;
            w->last_shared = shared;
        }
        if (w->last_backing >= 0) {
            src.kind = CKPT_MAP_BACKED;
            src.backing = (uint32_t) w->last_backing;
            src.offset = data->host_file_known ? data->host_offset + pt_offset(e) : pt_offset(e);
            // Memory standing in for a file has to reach as far as its mappings,
            // which may run past the file's end.
            struct ckpt_backing *b = &w->backings[src.backing];
            if (w->gathering && b->kind == CKPT_BACK_ANON && b->size < src.offset + PAGE_SIZE)
                b->size = src.offset + PAGE_SIZE;
            return src;
        }
    }
    // A PROT_NONE reservation that got entries -- a split, a fork -- but no
    // memory. Wine reserves 2.5 GB of these in every process.
    if (!shared && data->data == NULL)
        src.kind = CKPT_MAP_EMPTY;
    return src;
}

// Which backings the image needs. First every descriptor and every shared
// mapping, which also say what files something can still write; then the
// private mappings, for which that decides.
static void ckpt_gather_task(struct ckpt_writer *w, struct task **tasks, unsigned index,
        bool private_pass) {
    struct task *task = tasks[index];
    current = task;
    if (!private_pass && task->files != NULL &&
            ckpt_owner_of(tasks, index, CKPT_SHARE_FILES) == 0) {
        struct fdtable *files = task->files;
        lock(&files->lock, 0);
        unsigned size = files->size;
        struct fd **held = calloc(size != 0 ? size : 1, sizeof(*held));
        for (unsigned i = 0; held != NULL && i < size; i++) {
            bool moved;
            struct fd *fd = ckpt_recorded_fd(task, files, i, &moved);
            if (fd != NULL)
                held[i] = fd_retain(fd);
        }
        unlock(&files->lock);
        if (held == NULL) {
            w->err = _ENOMEM;
            return;
        }
        for (unsigned i = 0; i < size; i++) {
            if (held[i] == NULL)
                continue;
            if (ckpt_fd_is_plain_file(held[i])) {
                struct stat host;
                if ((held[i]->flags & O_ACCMODE_) != O_RDONLY_ &&
                        ckpt_fd_has_host_file(held[i]) && fstat(held[i]->real_fd, &host) == 0)
                    ckpt_note_live(w, (uint64_t) host.st_dev, (uint64_t) host.st_ino);
                ckpt_file_backing(w, held[i], true);
            }
            // The task still holds it, and the task is stopped.
            fd_close(held[i]);
        }
        free(held);
    }
    if (native_program_running(task) != NULL || task->mem == NULL ||
            ckpt_owner_of(tasks, index, CKPT_SHARE_MM) != 0)
        return;
    struct mem *mem = task->mem;
    read_lock(&mem->lock);
    page_t page = 0;
    while (page < mem->page_limit && w->err == 0) {
        struct pt_entry *e = mem_pt(mem, page);
        if (e != NULL && ((e->flags & P_SHARED) != 0) != private_pass) {
            if (!private_pass && e->data->host_file_known && e->data->fd != NULL &&
                    (e->data->fd->flags & O_ACCMODE_) == O_RDWR_ && e->data != w->last_data)
                ckpt_note_live(w, e->data->host_dev, e->data->host_ino);
            ckpt_page_src_of(w, e);
        }
        mem_next_page(mem, &page);
    }
    read_unlock(&mem->lock);
}

typedef ssize_t (*ckpt_read_fn)(struct ckpt_writer *w, const struct ckpt_backing *b,
        void *buf, size_t len, uint64_t off);

static ssize_t ckpt_read_fd(struct ckpt_writer *UNUSED(w), const struct ckpt_backing *b,
        void *buf, size_t len, uint64_t off) {
    return b->fd->ops->pread != NULL ? b->fd->ops->pread(b->fd, buf, len, (off_t) off) : _EBADF;
}
static ssize_t ckpt_read_shm(struct ckpt_writer *UNUSED(w), const struct ckpt_backing *b,
        void *buf, size_t len, uint64_t off) {
    return shm_ckpt_io(ckpt_ns_saved_ipc(b->shm.ns), b->shm.id, buf, len, off, false);
}
static ssize_t ckpt_read_data(struct ckpt_writer *w, const struct ckpt_backing *b,
        void *buf, size_t len, uint64_t off) {
    if (b->data->data == NULL)
        return 0;
    // Not all of it need be readable: a device's memory, or a file's past its
    // end, where the host would be killed for looking.
    size_t frame = mem_frame_size();
    for (size_t done = 0; done < len; ) {
        const char *p = (const char *) b->data->data + off + done;
        size_t n = frame - ((uintptr_t) p & (frame - 1));
        if (n > len - done)
            n = len - done;
        int readable = ckpt_host_page_readable(w, p);
        if (readable < 0)
            return readable;
        if (readable)
            memcpy((char *) buf + done, p, n);
        else
            memset((char *) buf + done, 0, n);
        done += n;
    }
    return (ssize_t) len;
}

static void ckpt_write_contents(struct ckpt_writer *w, const struct ckpt_backing *b,
        ckpt_read_fn read_at) {
    char *buf = malloc(CKPT_EXTENT_SIZE);
    if (buf == NULL) {
        w->err = _ENOMEM;
        return;
    }
    for (uint64_t off = 0; off < b->size && w->err == 0; ) {
        uint64_t left = b->size - off;
        ssize_t n = read_at(w, b, buf, left < CKPT_EXTENT_SIZE ? (size_t) left : CKPT_EXTENT_SIZE, off);
        // A deleted file nothing in the image can read (a log a daemon still
        // appends to) comes back at its length, empty.
        if (n == _EBADF || n == 0)
            break;
        if (n < 0) {
            ckpt_refuse("could not read %s to save it (%d)",
                        b->path != NULL ? b->path : "shared memory", (int) -n);
            w->err = (int) n;
            break;
        }
        if (!ckpt_all_zero(buf, (size_t) n)) {
            struct ckpt_extent x = {.offset = off, .len = (uint64_t) n};
            wr(w, &x, sizeof(x));
            wr(w, buf, (size_t) n);
        }
        off += (uint64_t) n;
    }
    free(buf);
    struct ckpt_extent end = {0};
    wr(w, &end, sizeof(end));
}

static void ckpt_write_backing(struct ckpt_writer *w, const struct ckpt_backing *b) {
    struct ckpt_backing_rec rec = {
        .kind = b->kind, .access = b->access, .size = b->size, .shm = b->shm,
        .path_len = b->path != NULL ? (uint32_t) strlen(b->path) : 0,
    };
    char *blob = NULL;
    if (b->kind == CKPT_BACK_MEMFD) {
        size_t len = 0;
        blob = memfd_ckpt_describe(b->fd, &len, CKPT_MEMFD_MAX);
        if (blob == NULL) {
            ckpt_refuse("a mapped memfd could not be read to save it");
            w->err = _EIO;
            return;
        }
        rec.blob_len = len;
    }
    struct statbuf st;
    if (b->kind == CKPT_BACK_DELETED && generic_fstat(b->fd, &st) >= 0) {
        rec.mode = st.mode;
        rec.uid = st.uid;
        rec.gid = st.gid;
        if (generic_fd_nameless(b->fd))
            rec.access |= CKPT_BACK_NAMELESS;
    }
    CKPT_TRACE("save backing: kind %u, %llu bytes%s%s\n", rec.kind,
               (unsigned long long) rec.size, b->path != NULL ? ", " : "",
               b->path != NULL ? b->path : "");
    wr(w, &rec, sizeof(rec));
    wr(w, b->path, rec.path_len);
    wr(w, blob, (size_t) rec.blob_len);
    free(blob);
    if (b->kind == CKPT_BACK_SYSV)
        ckpt_write_contents(w, b, ckpt_read_shm);
    else if (b->kind == CKPT_BACK_DELETED || (b->kind == CKPT_BACK_ANON && b->fd != NULL))
        ckpt_write_contents(w, b, ckpt_read_fd);
    else if (b->kind == CKPT_BACK_ANON)
        ckpt_write_contents(w, b, ckpt_read_data);
}

static int ckpt_save_backings(struct ckpt_writer *w, struct task **tasks, unsigned count,
        uint32_t *n_out) {
    struct task *entered_with = current;
    w->gathering = true;
    struct ckpt_backing b = {.cls = CKPT_CLASS_SYSV, .kind = CKPT_BACK_SYSV};
    uintptr_t key;
    for (unsigned i = 0; i < ckpt_ns_saved.n_ipc; i++)
        for (unsigned n = 0; w->err == 0 && shm_ckpt_nth(ckpt_ns_saved.ipc[i], n, &b.shm, &key); n++) {
            b.key[0] = key;
            b.size = shm_ckpt_length(&b.shm);
            ckpt_backing_add(w, &b);
        }
    for (int pass = 0; pass < 2; pass++) {
        w->last_data = NULL;
        for (unsigned i = 0; i < count && w->err == 0; i++)
            if (!tasks[i]->zombie && !ckpt_task_departed(tasks[i]) &&
                    !ckpt_task_as_killed(tasks[i]) && !ckpt_task_is_leaving(tasks[i]))
                ckpt_gather_task(w, tasks, i, pass == 1);
    }
    w->last_data = NULL;
    w->gathering = false;
    current = tasks[0];
    for (uint32_t i = 0; i < w->n_backings && w->err == 0; i++)
        ckpt_write_backing(w, &w->backings[i]);
    current = entered_with;
    *n_out = w->n_backings;
    return w->err;
}

static void ckpt_free_backings(struct ckpt_writer *w) {
    for (uint32_t i = 0; i < w->n_backings; i++)
        free(w->backings[i].path);
    free(w->backings);
    free(w->live);
    w->backings = NULL;
    w->live = NULL;
    w->n_backings = w->n_live = 0;
}
