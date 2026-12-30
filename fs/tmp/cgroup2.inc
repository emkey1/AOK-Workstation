// Part of fs/tmp.c, which #includes it here: cgroup2 mounts.
// Not compiled on its own: the parts share the file's static helpers, which one
// translation unit keeps private and inlinable.
//
// A cgroup2 mount is this tmpfs's directories and nothing stored: each directory
// has a cgroup (kernel/cgroup.h) and the interface files that cgroup has, and
// reading or writing one of those asks the cgroup. There is one hierarchy, which
// every mount shows and which outlives them all, as on Linux: its processes stay
// in their cgroups while nothing is mounted.

static struct tmp_dirent *cgroup2_root;

static struct cgroup *cgroup2_dir_cgroup(struct tmp_dirent *dirent) {
    return dirent->inode->cgroup;
}

// An interface file's cgroup is its directory's. (There are no links to one.)
static struct cgroup *cgroup2_file_cgroup(struct tmp_dirent *dirent) {
    return dirent->parent->inode->cgroup;
}

// Give a cgroup's directory the files the cgroup has now, and take away the ones
// it no longer has: all of them once it is removed. Call with dir->lock held.
static int cgroup2_sync_files(struct tmp_dirent *dir) {
    const struct cgroup_file *file;
    for (unsigned i = 0; (file = cgroup_file_at(i)) != NULL; i++) {
        struct tmp_dirent *there = tmpfs_dir_lookup(dir, cgroup_file_name(file));
        bool present = cgroup_file_present(file, cgroup2_dir_cgroup(dir));
        if (!IS_ERR(there)) {
            if (!present) {
                list_remove(&there->dir);
                there->inode->stat.nlink = 0;
                tmp_dirent_release(there); // the tree's
            }
            tmp_dirent_release(there);
            continue;
        }
        if (!present)
            continue;
        struct tmp_inode *inode = tmp_inode_new(S_IFREG | cgroup_file_mode(file), NULL);
        if (inode == NULL)
            return _ENOMEM;
        inode->cgroup_file = file;
        tmpfs_update_mtime_and_ctime(inode);
        inode->stat.atime = inode->stat.mtime;
        inode->stat.atime_nsec = inode->stat.mtime_nsec;
        int err = tmpfs_dir_link(dir, cgroup_file_name(file), inode, NULL);
        tmp_inode_release(inode);
        if (err < 0)
            return err;
    }
    return 0;
}

// The hierarchy's root directory, made the first time it is asked for, and root's
// whoever asks. A reference for the caller.
static struct tmp_dirent *cgroup2_root_get(void) {
    static lock_t root_lock = LOCK_INITIALIZER;
    lock(&root_lock, 0);
    if (cgroup2_root == NULL) {
        struct tmp_inode *inode = tmp_inode_new(S_IFDIR | 0555, NULL);
        struct tmp_dirent *root = calloc(1, sizeof(*root));
        if (inode != NULL && root != NULL) {
            inode->cgroup = cgroup_retain(cgroup_root);
            tmpfs_update_mtime_and_ctime(inode);
            tmp_dirent_init(root);
            root->inode = inode;
            lock(&root->lock, 0);
            int err = cgroup2_sync_files(root);
            struct tmp_dirent *file;
            list_for_each_entry(&root->children, file, dir)
                file->inode->stat.uid = file->inode->stat.gid = 0;
            unlock(&root->lock);
            inode->stat.uid = inode->stat.gid = 0;
            if (err == 0)
                cgroup2_root = root;
        } else {
            if (inode != NULL)
                tmp_inode_release(inode);
            free(root);
        }
    }
    struct tmp_dirent *root = cgroup2_root != NULL ? tmp_dirent_retain(cgroup2_root) : NULL;
    unlock(&root_lock);
    return root;
}

// The options a cgroup2 mount takes, which are the hierarchy's: cgroup_options
// has a bit for each. nsdelegate does something here; the others are what Linux
// offers, and AOK does anyway or has no use for.
static const char *const cgroup2_options[] = {
    "nsdelegate", "favordynmods", "memory_localevents", "memory_recursiveprot",
    "memory_hugetlb_accounting", "pids_localevents",
};

int cgroup2_show_features(char *buf, size_t size) {
    size_t len = 0;
    for (unsigned i = 0; i < array_size(cgroup2_options); i++)
        if (len < size)
            len += (size_t) snprintf(buf + len, size - len, "%s\n", cgroup2_options[i]);
    return (int) len;
}

static int cgroup2_parse_options(const char *info, unsigned *options) {
    *options = 0;
    while (info != NULL && *info != '\0') {
        size_t len = strcspn(info, ",");
        bool found = len == 0;
        for (unsigned i = 0; i < array_size(cgroup2_options); i++) {
            if (strlen(cgroup2_options[i]) != len || strncmp(cgroup2_options[i], info, len) != 0)
                continue;
            found = true;
            *options |= 1u << i;
        }
        if (!found)
            return _EINVAL;
        info += len + (info[len] == ',');
    }
    return 0;
}

// Every mount and remount in the initial cgroup namespace sets them, to what it
// was given or to none; in any other they are read and let be.
static int cgroup2_set_options(const char *info) {
    unsigned options;
    int err = cgroup2_parse_options(info, &options);
    if (err == 0 && current_cgroup_ns() == NULL)
        atomic_store(&cgroup_options, options);
    return err;
}

const char *mount_info_shown(struct mount *mount, char *buf, size_t size) {
    if (!tmpfs_is_cgroup2_mount(mount) || size == 0)
        return mount->info != NULL ? mount->info : "";
    unsigned options = atomic_load(&cgroup_options);
    size_t len = 0;
    buf[0] = '\0';
    for (unsigned i = 0; i < array_size(cgroup2_options); i++)
        if ((options & (1u << i)) && len < size)
            len += (size_t) snprintf(buf + len, size - len, "%s%s", len != 0 ? "," : "", cgroup2_options[i]);
    return buf;
}

static int cgroup2_mount(struct mount *mount) {
    struct tmp_dirent *root = cgroup2_root_get();
    if (root == NULL)
        return _ENOMEM;
    // What the mounter's cgroup namespace shows as its root.
    struct cgroup *top = cgroup_ns_root(current_cgroup_ns());
    if (top != cgroup_root) {
        struct mount at = {.data = root};
        struct tmp_dirent *dir = cgroup_is_dead(top) ? ERR_PTR(_ENOENT) : tmpfs_lookup(&at, cgroup_path(top));
        tmp_dirent_release(root);
        if (IS_ERR(dir))
            return (int) PTR_ERR(dir);
        root = dir;
    }
    int err = cgroup2_set_options(mount->info);
    if (err < 0) {
        tmp_dirent_release(root);
        return err;
    }
    mount->data = root;
    // One filesystem, however often it is mounted, and so one device.
    static dev_t_ dev;
    if (dev == 0)
        dev = mount->fake_dev;
    mount->fake_dev = dev;
    return 0;
}

static int cgroup2_remount(struct mount *UNUSED(mount), const char *info) {
    return cgroup2_set_options(info);
}

bool mount_cgroup_root_shown(struct mount *mount, char *buf, size_t size) {
    if (!tmpfs_is_cgroup2_mount(mount) || size == 0)
        return false;
    struct mount *sb = mount->bind_origin != NULL ? mount->bind_origin : mount;
    if (sb->data == NULL)
        return false;
    const char *below = mount->bind_origin != NULL && mount->bind_prefix != NULL ? mount->bind_prefix : "";
    struct tmp_dirent *dirent = tmpfs_lookup(sb, below);
    if (IS_ERR(dirent))
        return false;
    // (A bind may be of one file.)
    struct tmp_dirent *dir = cgroup2_dir_cgroup(dirent) != NULL ? dirent : dirent->parent;
    cgroup_path_from(cgroup2_dir_cgroup(dir), cgroup_ns_root(current_cgroup_ns()), buf, size);
    if (dir != dirent) {
        size_t len = strcmp(buf, "/") == 0 ? 0 : strlen(buf);
        snprintf(buf + len, size - len, "/%s", dirent->name);
    }
    tmp_dirent_release(dirent);
    return true;
}

// The cgroup a mount shows is the root of the namespace it was made in, which a
// saved session puts back by name.
const char *cgroup2_mount_saved_root(struct mount *mount) {
    return tmpfs_is_cgroup2_mount(mount) && mount->data != NULL ?
        cgroup_path(cgroup2_dir_cgroup(mount->data)) : NULL;
}

// The directory for one of those, NULL if there is none yet. A reference.
static struct tmp_dirent *cgroup2_saved_dir(const char *path) {
    struct tmp_dirent *root = cgroup2_root_get();
    if (root == NULL)
        return NULL;
    struct mount at = {.data = root};
    // (To tmpfs the root's own path is empty.)
    struct tmp_dirent *dir = tmpfs_lookup(&at, strcmp(path, "/") == 0 ? "" : path);
    tmp_dirent_release(root);
    return IS_ERR(dir) ? NULL : dir;
}

bool cgroup2_saved_root_there(const char *path) {
    struct tmp_dirent *dir = cgroup2_saved_dir(path);
    if (dir == NULL)
        return false;
    tmp_dirent_release(dir);
    return true;
}

struct cgroup *cgroup2_saved_cgroup(const char *path) {
    struct tmp_dirent *dir = cgroup2_saved_dir(path);
    struct cgroup *cg = dir != NULL ? cgroup2_dir_cgroup(dir) : NULL;
    if (cg != NULL)
        cgroup_retain(cg);
    if (dir != NULL)
        tmp_dirent_release(dir);
    return cg;
}

void cgroup2_mount_put_back_root(struct mount *mount, const char *path) {
    struct tmp_dirent *root = mount->data, *dir = cgroup2_saved_dir(path);
    if (dir == NULL)
        return;
    mount->data = dir;
    tmp_dirent_release(root);
}

static int cgroup2_umount(struct mount *mount) {
    if (mount->data != NULL)
        tmp_dirent_release(mount->data);
    mount->data = NULL;
    return 0;
}

// The files are the cgroup's own, not the guest's, and go with it. Call with
// parent->lock held.
static int cgroup2_remove(struct tmp_dirent *parent, const char *name) {
    struct tmp_dirent *dirent = tmpfs_dir_lookup(parent, name);
    if (IS_ERR(dirent))
        return PTR_ERR(dirent);
    int err = cgroup2_dir_cgroup(dirent) == NULL ? _ENOTDIR : cgroup_remove(cgroup2_dir_cgroup(dirent));
    if (err == 0) {
        lock(&dirent->lock, 0);
        cgroup2_sync_files(dirent);
        unlock(&dirent->lock);
        err = tmpfs_dir_unlink(parent, name, true);
    }
    tmp_dirent_release(dirent);
    return err;
}

static int cgroup2_rmdir(struct mount *mount, const char *path) {
    const char *filename;
    struct tmp_dirent *parent = tmpfs_lookup_parent(mount, path, &filename);
    if (IS_ERR(parent))
        return PTR_ERR(parent);
    if (parent == NULL)
        return _EBUSY;
    lock(&parent->lock, 0);
    int err = cgroup2_remove(parent, filename);
    unlock(&parent->lock);
    tmp_dirent_release(parent);
    return err;
}

// mkdir: a cgroup under `parent`, whose directory `inode` is to be.
static int cgroup2_new_dir(struct tmp_dirent *parent, const char *name, struct tmp_inode *inode) {
    struct cgroup *cg = cgroup_create(cgroup2_dir_cgroup(parent), name);
    if (IS_ERR(cg))
        return (int) PTR_ERR(cg);
    inode->cgroup = cg;
    tmpfs_update_mtime_and_ctime(inode);
    return 0;
}

static int cgroup2_unlink(struct mount *UNUSED(mount), const char *UNUSED(path)) {
    return _EPERM;
}

// ---- open interface files ----

// Every open one, for poll: cgroup2_file_changed wakes those of the file that
// changed.
static struct list cgroup2_fds = LIST_INITIALIZER(cgroup2_fds);
static lock_t cgroup2_fds_lock = LOCK_INITIALIZER;

static void cgroup2_fd_opened(struct fd *fd) {
    if (fd->tmpfs.dirent->inode->cgroup_file == NULL)
        return;
    fd->tmpfs.cgroup_ns = cgroup_ns_retain(current_cgroup_ns());
    lock(&cgroup2_fds_lock, 0);
    list_add(&cgroup2_fds, &fd->tmpfs.cgroup_link);
    unlock(&cgroup2_fds_lock);
}

static void cgroup2_fd_closed(struct fd *fd) {
    if (fd->tmpfs.dirent->inode->cgroup_file == NULL)
        return;
    lock(&cgroup2_fds_lock, 0);
    list_remove(&fd->tmpfs.cgroup_link);
    unlock(&cgroup2_fds_lock);
    free(fd->tmpfs.text);
    fd->tmpfs.text = NULL;
    cgroup_ns_release(fd->tmpfs.cgroup_ns);
    fd->tmpfs.cgroup_ns = NULL;
}

// A read at offset 0 asks the cgroup; what it said is kept on the description for
// the reads that go on from there, as Linux's seq_file does.
static ssize_t cgroup2_read(struct fd *fd, void *buf, size_t bufsize, size_t off) {
    struct tmp_inode *inode = fd->tmpfs.dirent->inode;
    struct cgroup *cg = cgroup2_file_cgroup(fd->tmpfs.dirent);
    if (!cgroup_file_present(inode->cgroup_file, cg))
        return _ENODEV;
    lock(&inode->lock, 0);
    bool ask = off == 0 || !fd->tmpfs.text_read;
    unlock(&inode->lock);
    if (ask) {
        // Before the text: a change in between is one the reader has not seen.
        unsigned seq = cgroup_file_event_seq(inode->cgroup_file, cg);
        char *text = NULL;
        ssize_t len = cgroup_file_read(inode->cgroup_file, cg, &text);
        if (len < 0)
            return len;
        lock(&inode->lock, 0);
        char *old = fd->tmpfs.text;
        fd->tmpfs.text = text;
        fd->tmpfs.text_len = (size_t) len;
        fd->tmpfs.text_read = true;
        atomic_store(&fd->tmpfs.event_seen, seq);
        unlock(&inode->lock);
        free(old);
    }
    lock(&inode->lock, 0);
    size_t left = off < fd->tmpfs.text_len ? fd->tmpfs.text_len - off : 0;
    if (bufsize > left)
        bufsize = left;
    if (bufsize != 0)
        memcpy(buf, fd->tmpfs.text + off, bufsize);
    unlock(&inode->lock);
    return (ssize_t) bufsize;
}

// May the caller write this cgroup's cgroup.procs?
static int cgroup2_procs_access(struct tmp_dirent *dir) {
    lock(&dir->lock, 0);
    struct tmp_dirent *procs = tmpfs_dir_lookup(dir, "cgroup.procs");
    unlock(&dir->lock);
    if (IS_ERR(procs))
        return _ENODEV;
    lock(&procs->inode->lock, 0);
    struct statbuf stat = procs->inode->stat;
    unlock(&procs->inode->lock);
    int err = access_check(&stat, AC_W);
    tmp_dirent_release(procs);
    return err;
}

// May a process go from `from` to the cgroup of `dir`? Only root moves one
// anywhere: anyone else also has to be able to write the cgroup.procs of the
// nearest cgroup above both its old place and its new one, so that nobody takes a
// process out of what was delegated to them, or into it from outside. And where
// namespaces delegate, nobody in one, root or not, reaches out of it.
static int cgroup2_may_move(struct cgroup *from, struct tmp_dirent *dir, const struct cgroup_namespace *ns) {
    struct cgroup *to = cgroup2_dir_cgroup(dir), *common = cgroup_common_ancestor(from, to);
    while (cgroup2_dir_cgroup(dir) != common)
        dir = dir->parent;
    int err = cgroup2_procs_access(dir);
    if (err == 0 && ns != NULL && (atomic_load(&cgroup_options) & CGROUP_NSDELEGATE) &&
            !(cgroup_within(from, ns->root) && cgroup_within(to, ns->root)))
        err = _ENOENT;
    return err;
}

static int cgroup2_write_procs(struct tmp_dirent *dirent, char *text, const struct cgroup_namespace *ns) {
    bool thread = cgroup_file_is_threads(dirent->inode->cgroup_file);
    struct cgroup *to = cgroup2_file_cgroup(dirent), *from;
    pid_t_ pid;
    int err = cgroup_move_parse(text, thread, &pid, &from);
    if (err < 0)
        return err;
    err = cgroup2_may_move(from, dirent->parent, ns);
    if (err == 0)
        err = cgroup_move(pid, thread, to);
    cgroup_release(from);
    return err;
}

struct cgroup *cgroup2_fd_cgroup(struct fd *fd) {
    if (fd->ops != &tmpfs_fdops || !tmpfs_is_cgroup2_mount(fd->mount) || !S_ISDIR(fd->type))
        return NULL;
    struct cgroup *cg = cgroup2_dir_cgroup(fd->tmpfs.dirent);
    return cg == NULL ? NULL : cgroup_retain(cg);
}

int cgroup2_fork_into(struct fd *fd, bool thread, struct cgroup **into) {
    *into = NULL;
    if (fd_is_opath_held(fd))
        fd = fd->opath_held.target;
    if (fd->ops != &tmpfs_fdops || !tmpfs_is_cgroup2_mount(fd->mount) || !S_ISDIR(fd->type))
        return _EBADF;
    struct tmp_dirent *dir = tmp_dirent_retain(fd->tmpfs.dirent);
    struct cgroup *to = cgroup2_dir_cgroup(dir), *from;
    if (cgroup_is_dead(to)) {
        tmp_dirent_release(dir);
        return _ENOENT;
    }
    complex_lockt(&pids_lock, 0);
    from = cgroup_of_task(current);
    unlock(&pids_lock);
    int err = cgroup2_procs_access(dir);
    if (err == 0)
        err = cgroup2_may_move(from, dir, current_cgroup_ns());
    if (err == 0 && to != from) {
        if (thread)
            err = cgroup_takes_thread(from, to);
        if (err == 0)
            *into = cgroup_retain(to);
    }
    cgroup_release(from);
    tmp_dirent_release(dir);
    return err;
}

#define CGROUP2_WRITE_MAX 4096

static ssize_t cgroup2_write(struct fd *fd, const void *buf, size_t bufsize) {
    struct tmp_dirent *dirent = fd->tmpfs.dirent;
    const struct cgroup_file *file = dirent->inode->cgroup_file;
    struct cgroup *cg = cgroup2_file_cgroup(dirent);
    if (bufsize == 0)
        return 0;
    if (bufsize > CGROUP2_WRITE_MAX)
        return _E2BIG;
    if (!cgroup_file_present(file, cg))
        return _ENODEV;
    int err = cgroup_file_ns_check(file, cg, fd->tmpfs.cgroup_ns);
    if (err < 0)
        return err;
    char *text = malloc(bufsize + 1);
    if (text == NULL)
        return _ENOMEM;
    memcpy(text, buf, bufsize);
    text[bufsize] = '\0';
    err = cgroup_file_is_procs(file) || cgroup_file_is_threads(file) ? cgroup2_write_procs(dirent, text, fd->tmpfs.cgroup_ns) :
        cgroup_file_write(file, cg, text);
    free(text);
    if (err < 0)
        return err;
    if (cgroup_file_is_type(file)) {
        // A threaded cgroup has no memory.*.
        lock(&dirent->parent->lock, 0);
        err = cgroup2_sync_files(dirent->parent);
        unlock(&dirent->parent->lock);
        if (err < 0)
            return err;
    }
    if (cgroup_file_is_subtree_control(file)) {
        // The children have more files now, or fewer.
        struct tmp_dirent *dir = dirent->parent, *child;
        lock(&dir->lock, 0);
        list_for_each_entry(&dir->children, child, dir) {
            if (cgroup2_dir_cgroup(child) == NULL)
                continue;
            lock(&child->lock, 0);
            err = cgroup2_sync_files(child);
            unlock(&child->lock);
            if (err < 0)
                break;
        }
        unlock(&dir->lock);
        if (err < 0)
            return err;
    }
    return (ssize_t) bufsize;
}

// Linux's kernfs_generic_poll: always readable and writable, and with an event to
// report from when the file changes until it is next read. Takes no lock, which
// poll_wakeup asks of it.
static int cgroup2_poll(struct fd *fd) {
    struct tmp_dirent *dirent = fd->tmpfs.dirent;
    int events = POLL_READ | POLL_WRITE;
    if (atomic_load(&fd->tmpfs.event_seen) !=
            cgroup_file_event_seq(dirent->inode->cgroup_file, cgroup2_file_cgroup(dirent)))
        events |= POLL_PRI | POLL_ERR;
    return events;
}

void cgroup2_file_changed(struct cgroup *cg, const char *file) {
    lock(&cgroup2_fds_lock, 0);
    struct fd *fd;
    list_for_each_entry(&cgroup2_fds, fd, tmpfs.cgroup_link) {
        struct tmp_dirent *dirent = fd->tmpfs.dirent;
        if (cgroup2_file_cgroup(dirent) == cg && strcmp(dirent->name, file) == 0)
            poll_wakeup(fd, POLL_PRI | POLL_ERR);
    }
    unlock(&cgroup2_fds_lock);

    if (!inotify_has_instances() && !fanotify_watching())
        return;
    // Watches go by path here, so in every place the hierarchy is mounted.
    char *points[8];
    unsigned npoints = 0;
    lock(&mounts_lock, 0);
    struct mount *mount;
    list_for_each_entry(&mounts, mount, mounts) {
        if (mount->fs == &cgroup2fs && npoints < array_size(points))
            points[npoints++] = strdup(mount->point);
    }
    unlock(&mounts_lock);
    const char *dir = cgroup_path(cg);
    for (unsigned i = 0; i < npoints; i++) {
        char path[MAX_PATH];
        if (points[i] != NULL && snprintf(path, sizeof(path), "%s%s/%s", points[i],
                    strcmp(dir, "/") == 0 ? "" : dir, file) < (int) sizeof(path))
            notify_changed(path, FAN_MODIFY_);
        free(points[i]);
    }
}

// ---- checkpoint ----
//
// The hierarchy is not a mount's, so it is not with the mounts in an image but
// beside them: every directory from the top down, with who may use it and its
// files, its attributes (systemd marks what it delegates with one), its settings,
// and its processes, or a threaded cgroup's threads.

struct cgroup2_ckpt_dir {
    uint32_t path_len;      // the path follows, then the files, the attributes
    uint32_t n_files;       // (each a header, name and value) and the pids
    uint32_t n_xattrs;
    uint32_t n_pids;
    uint32_t devices_size;  // and the programs that say what devices it may use
    uint32_t mode, uid, gid;
    struct cgroup_saved cgroup;
};

struct cgroup2_ckpt_file {
    char name[32];
    uint32_t mode, uid, gid;
};

struct cgroup2_ckpt_xattr {
    uint32_t name_len, size;
};

struct cgroup2_blob {
    char *data;
    size_t size, cap;
    bool failed;
};

static void cgroup2_blob_add(struct cgroup2_blob *b, const void *data, size_t size) {
    if (b->failed || size == 0)
        return;
    if (b->size + size > b->cap) {
        size_t cap = (b->size + size) * 2;
        char *more = realloc(b->data, cap);
        if (more == NULL) {
            b->failed = true;
            return;
        }
        b->data = more;
        b->cap = cap;
    }
    memcpy(b->data + b->size, data, size);
    b->size += size;
}

// The machine is frozen: nothing here changes meanwhile, but the app's own
// threads can still be looking.
static void cgroup2_ckpt_save_dir(struct cgroup2_blob *b, struct tmp_dirent *dir) {
    struct cgroup *cg = cgroup2_dir_cgroup(dir);
    pid_t_ *pids = NULL;
    lock(&dir->lock, 0);
    lock(&dir->inode->lock, 0);
    struct cgroup2_ckpt_dir rec = {
        .path_len = (uint32_t) strlen(cgroup_path(cg)),
        .n_pids = cgroup_members(cg, &pids),
        .mode = dir->inode->stat.mode, .uid = dir->inode->stat.uid, .gid = dir->inode->stat.gid,
    };
    cgroup_save(cg, &rec.cgroup);
    char *devices;
    size_t devices_size;
    if (cgroup_devices_save(cg, &devices, &devices_size) < 0)
        b->failed = true;
    rec.devices_size = (uint32_t) devices_size;
    struct tmp_dirent *child;
    list_for_each_entry(&dir->children, child, dir)
        rec.n_files += child->inode->cgroup_file != NULL;
    for (struct tmp_xattr *x = dir->inode->xattrs; x != NULL; x = x->next)
        rec.n_xattrs++;
    cgroup2_blob_add(b, &rec, sizeof(rec));
    cgroup2_blob_add(b, cgroup_path(cg), rec.path_len);
    list_for_each_entry(&dir->children, child, dir) {
        if (child->inode->cgroup_file == NULL)
            continue;
        struct cgroup2_ckpt_file file = {
            .mode = child->inode->stat.mode, .uid = child->inode->stat.uid, .gid = child->inode->stat.gid,
        };
        snprintf(file.name, sizeof(file.name), "%s", child->name);
        cgroup2_blob_add(b, &file, sizeof(file));
    }
    for (struct tmp_xattr *x = dir->inode->xattrs; x != NULL; x = x->next) {
        struct cgroup2_ckpt_xattr head = {.name_len = (uint32_t) strlen(x->name), .size = (uint32_t) x->size};
        cgroup2_blob_add(b, &head, sizeof(head));
        cgroup2_blob_add(b, x->name, head.name_len);
        cgroup2_blob_add(b, x->value, x->size);
    }
    cgroup2_blob_add(b, pids, rec.n_pids * sizeof(*pids));
    cgroup2_blob_add(b, devices, devices_size);
    free(devices);
    unlock(&dir->inode->lock);
    free(pids);
    list_for_each_entry(&dir->children, child, dir)
        if (cgroup2_dir_cgroup(child) != NULL)
            cgroup2_ckpt_save_dir(b, child);
    unlock(&dir->lock);
}

int cgroup2_ckpt_save(char **data, size_t *size) {
    *data = NULL;
    *size = 0;
    // Never mounted: there is only the root, with everything in it.
    if (cgroup2_root == NULL)
        return 0;
    struct cgroup2_blob b = {};
    cgroup2_ckpt_save_dir(&b, cgroup2_root);
    if (b.failed) {
        free(b.data);
        return _ENOMEM;
    }
    *data = b.data;
    *size = b.size;
    return 0;
}

static void cgroup2_ckpt_set_owner(struct tmp_inode *inode, uint32_t mode, uint32_t uid, uint32_t gid) {
    lock(&inode->lock, 0);
    inode->stat.mode = (inode->stat.mode & S_IFMT) | (mode & ~S_IFMT);
    inode->stat.uid = uid;
    inode->stat.gid = gid;
    unlock(&inode->lock);
}

// The directory of `path`, whose parent is there already: made, if it is not. A
// reference for the caller.
static struct tmp_dirent *cgroup2_ckpt_dir(struct tmp_dirent *root, const char *path) {
    if (strcmp(path, "/") == 0)
        return tmp_dirent_retain(root);
    struct mount at = {.data = root};
    struct tmp_dirent *dir = tmpfs_lookup(&at, path);
    if (dir != ERR_PTR(_ENOENT))
        return dir;
    const char *name;
    struct tmp_dirent *parent = tmpfs_lookup_parent(&at, path, &name);
    if (parent == NULL || IS_ERR(parent))
        return parent == NULL ? ERR_PTR(_EINVAL) : parent;
    dir = NULL;
    int err = cgroup2_dir_cgroup(parent) == NULL ? _EINVAL : _ENOMEM;
    struct tmp_inode *inode = err == _ENOMEM ? tmp_inode_new(S_IFDIR | 0755, NULL) : NULL;
    lock(&parent->lock, 0);
    if (inode != NULL && (err = cgroup2_new_dir(parent, name, inode)) == 0 &&
            (err = tmpfs_dir_link(parent, name, inode, &dir)) == 0)
        parent->inode->stat.nlink++;
    unlock(&parent->lock);
    if (inode != NULL)
        tmp_inode_release(inode);
    tmp_dirent_release(parent);
    return err < 0 ? ERR_PTR(err) : dir;
}

struct cgroup2_reader {
    const char *at;
    size_t left;
};

static bool cgroup2_take(struct cgroup2_reader *r, void *out, size_t size) {
    if (size > r->left)
        return false;
    if (out != NULL)
        memcpy(out, r->at, size);
    r->at += size;
    r->left -= size;
    return true;
}

static int cgroup2_ckpt_restore_dir(struct cgroup2_reader *r, struct tmp_dirent *root,
        struct cgroup_member **members, unsigned *count) {
    struct cgroup2_ckpt_dir rec;
    char path[MAX_PATH + 1];
    if (!cgroup2_take(r, &rec, sizeof(rec)) || rec.path_len > MAX_PATH ||
            !cgroup2_take(r, path, rec.path_len))
        return _EINVAL;
    path[rec.path_len] = '\0';
    struct tmp_dirent *dir = cgroup2_ckpt_dir(root, path);
    if (IS_ERR(dir))
        return PTR_ERR(dir);
    struct cgroup *cg = cgroup2_dir_cgroup(dir);
    int err = cg == NULL ? _EINVAL : 0;
    if (err < 0)
        goto out;
    // Before its children are made, which have the files this gives them.
    cgroup_restore(cg, &rec.cgroup);
    cgroup2_ckpt_set_owner(dir->inode, rec.mode, rec.uid, rec.gid);
    lock(&dir->lock, 0);
    err = cgroup2_sync_files(dir);
    for (uint32_t i = 0; err == 0 && i < rec.n_files; i++) {
        struct cgroup2_ckpt_file file;
        if (!cgroup2_take(r, &file, sizeof(file))) {
            err = _EINVAL;
            break;
        }
        file.name[sizeof(file.name) - 1] = '\0';
        struct tmp_dirent *there = tmpfs_dir_lookup(dir, file.name);
        if (IS_ERR(there))
            continue;
        cgroup2_ckpt_set_owner(there->inode, file.mode, file.uid, file.gid);
        tmp_dirent_release(there);
    }
    unlock(&dir->lock);
    for (uint32_t i = 0; err == 0 && i < rec.n_xattrs; i++) {
        struct cgroup2_ckpt_xattr head;
        char name[256];
        err = _EINVAL;
        if (!cgroup2_take(r, &head, sizeof(head)) || head.name_len >= sizeof(name) ||
                !cgroup2_take(r, name, head.name_len) || head.size > r->left)
            break;
        name[head.name_len] = '\0';
        struct tmp_xattr *x = tmp_xattr_new(name, r->at, head.size);
        cgroup2_take(r, NULL, head.size);
        err = x == NULL ? _ENOMEM : 0;
        if (x != NULL) {
            lock(&dir->inode->lock, 0);
            tmpfs_xattr_place(dir->inode, x);
            unlock(&dir->inode->lock);
        }
    }
    if (err == 0 && rec.n_pids > r->left / sizeof(pid_t_))
        err = _EINVAL;
    if (err == 0 && rec.n_pids != 0) {
        struct cgroup_member *more = realloc(*members, (*count + (size_t) rec.n_pids) * sizeof(*more));
        if (more == NULL) {
            err = _ENOMEM;
            goto out;
        }
        *members = more;
        for (uint32_t i = 0; i < rec.n_pids; i++) {
            struct cgroup_member *member = &(*members)[(*count)++];
            cgroup2_take(r, &member->pid, sizeof(member->pid));
            member->cgroup = cgroup_retain(cg);
        }
    }
    if (err == 0) {
        const char *devices = r->at;
        err = cgroup2_take(r, NULL, rec.devices_size) ? cgroup_devices_restore(cg, devices, rec.devices_size) : _EINVAL;
    }
out:
    tmp_dirent_release(dir);
    return err;
}

int cgroup2_ckpt_restore(const char *data, size_t size, struct cgroup_member **members, unsigned *count) {
    *members = NULL;
    *count = 0;
    if (size == 0)
        return 0;
    struct tmp_dirent *root = cgroup2_root_get();
    if (root == NULL)
        return _ENOMEM;
    struct cgroup2_reader r = {.at = data, .left = size};
    int err = 0;
    atomic_store(&cgroup_making_again, true);
    while (err == 0 && r.left != 0)
        err = cgroup2_ckpt_restore_dir(&r, root, members, count);
    atomic_store(&cgroup_making_again, false);
    tmp_dirent_release(root);
    return err;
}

static void cgroup2_ckpt_forget_below(struct tmp_dirent *dir) {
    lock(&dir->lock, 0);
    struct tmp_dirent *child, *tmp;
    list_for_each_entry_safe(&dir->children, child, tmp, dir) {
        if (cgroup2_dir_cgroup(child) == NULL)
            continue;
        cgroup2_ckpt_forget_below(child);
        cgroup2_remove(dir, child->name);
    }
    unlock(&dir->lock);
}

void cgroup2_ckpt_forget(void) {
    if (cgroup2_root != NULL)
        cgroup2_ckpt_forget_below(cgroup2_root);
}
