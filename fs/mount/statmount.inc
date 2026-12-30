// Part of fs/mount.c, which #includes it here: statmount and listmount.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.
//
// statmount(2) and listmount(2) are /proc/self/mountinfo as calls: the IDs of
// what is mounted below a mount, and what is known of one of them. They name a
// mount by its unique ID, which is never used again, and never small enough to
// be taken for the ID mountinfo prints (statx gives both). Here no ID is used
// again anyway, so the unique one is the same number out of that range.
// Measured on Linux 6.18: tests/manual/mount_list_calls.c.


struct mnt_id_req_ {
    dword_t size;
    dword_t mnt_ns_fd;
    qword_t mnt_id;
    qword_t param;
    qword_t mnt_ns_id;
};
#define MNT_ID_REQ_SIZE_VER0_ 24

#define STATMOUNT_SB_BASIC_ 0x1
#define STATMOUNT_MNT_BASIC_ 0x2
#define STATMOUNT_PROPAGATE_FROM_ 0x4
#define STATMOUNT_MNT_ROOT_ 0x8
#define STATMOUNT_MNT_POINT_ 0x10
#define STATMOUNT_FS_TYPE_ 0x20
#define STATMOUNT_MNT_NS_ID_ 0x40
#define STATMOUNT_MNT_OPTS_ 0x80
#define STATMOUNT_SB_SOURCE_ 0x200
#define STATMOUNT_OPT_ARRAY_ 0x400
#define STATMOUNT_SUPPORTED_MASK_ 0x1000
// What Linux 6.18 says it knows. Of the ones not above, a subtype, security
// options and ID maps, no mount here has any, and a mount without one leaves
// the bit clear.
#define STATMOUNT_SUPPORTED_ 0x7fff

struct statmount_ {
    dword_t size;
    dword_t mnt_opts;
    qword_t mask;
    dword_t sb_dev_major;
    dword_t sb_dev_minor;
    qword_t sb_magic;
    dword_t sb_flags;
    dword_t fs_type;
    qword_t mnt_id;
    qword_t mnt_parent_id;
    dword_t mnt_id_old;
    dword_t mnt_parent_id_old;
    qword_t mnt_attr;
    qword_t mnt_propagation;
    qword_t mnt_peer_group;
    qword_t mnt_master;
    qword_t propagate_from;
    dword_t mnt_root;
    dword_t mnt_point;
    qword_t mnt_ns_id;
    dword_t fs_subtype;
    dword_t sb_source;
    dword_t opt_num;
    dword_t opt_array;
    dword_t opt_sec_num;
    dword_t opt_sec_array;
    qword_t supported_mask;
    dword_t mnt_uidmap_num;
    dword_t mnt_uidmap;
    dword_t mnt_gidmap_num;
    dword_t mnt_gidmap;
    qword_t spare[43];
};
static_assert(sizeof(struct statmount_) == 512, "struct statmount");

static int mnt_id_req_read(guest_addr_t addr, struct mnt_id_req_ *req) {
    dword_t size;
    if (user_get(addr, size))
        return _EFAULT;
    if (size > PAGE_SIZE)
        return _E2BIG;
    if (size < MNT_ID_REQ_SIZE_VER0_)
        return _EINVAL;
    int err = user_read_struct(addr, req, sizeof(*req), MNT_ID_REQ_SIZE_VER0_, size);
    if (err < 0)
        return err;
    // The old kind of ID is no mount's unique one.
    return req->mnt_id <= MOUNT_ID_UNIQUE_BASE ? _EINVAL : 0;
}

// The mount namespace a request is about, with a reference: the caller's, or
// the one a descriptor or an ID names, for who administers it.
static int mnt_id_req_ns(const struct mnt_id_req_ *req, struct mnt_namespace **out) {
    struct mnt_namespace *ns = mnt_ns_current();
    if (req->mnt_ns_fd != 0) {
        struct fd *fd = f_get((fd_t) req->mnt_ns_fd);
        if (fd == NULL)
            return _EBADF;
        unsigned type;
        void *of;
        if (!proc_ns_fd_info(fd, &type, &of) || type != CLONE_NEWNS_)
            return _EINVAL;
        ns = mnt_ns_or_init(of);
    } else if (req->mnt_ns_id != 0 && req->mnt_ns_id != ns->inode) {
        ns = req->mnt_ns_id == init_mnt_ns.inode ? &init_mnt_ns : NULL;
        lock(&mounts_lock, 0);
        for (struct mnt_namespace *other = mnt_namespaces; ns == NULL && other != NULL; other = other->next_ns)
            if (other->inode == req->mnt_ns_id)
                ns = other;
        if (ns != NULL && ns != &init_mnt_ns)
            ns->refcount++;
        unlock(&mounts_lock);
        if (ns == NULL)
            return _ENOENT;
        *out = ns;
        goto check;
    }
    mnt_ns_retain(ns);
    *out = ns;
check:
    if (ns != mnt_ns_current() && !ns_capable(ns->user_ns, CAP_SYS_ADMIN_)) {
        mnt_ns_release(ns);
        return _ENOENT;
    }
    return 0;
}

// The root a listing of `ns` is relative to: the caller's, or that of a
// namespace it is not in.
static int mnt_ns_listing_root(const struct mnt_namespace *ns, char *root) {
    if (ns == mnt_ns_current())
        return fs_root_path(current->fs, root);
    strcpy(root, ns->root_len == 0 ? "/" : ns->root);
    return 0;
}

// The namespace's mounts in order of ID, covered ones included. The caller
// holds mounts_lock and frees the array.
static struct mount **mnt_ns_listed_locked(const struct mnt_namespace *ns, size_t *count_out) {
    size_t n, kept = 0;
    struct mount **listed = mounts_listed_locked_covered(&n, true);
    for (size_t i = 0; listed != NULL && i < n; i++)
        if (mnt_ns_has_point(ns, mount_listed_point(listed[i])))
            listed[kept++] = listed[i];
    *count_out = kept;
    return listed;
}

struct mount_placed *mnt_ns_placed_locked(const struct mnt_namespace *ns, size_t *count) {
    size_t n;
    struct mount **listed = mnt_ns_listed_locked(ns, &n);
    struct mount_placed *placed = malloc((n + 1) * sizeof(*placed));
    for (size_t i = 0; listed != NULL && placed != NULL && i < n; i++) {
        const char *point = mount_listed_point(listed[i]);
        int parent = proc_mountinfo_parent_id(listed[i]);
        // The parent's point is the start of it, but for a root's.
        size_t on = 0;
        for (size_t j = 0; j < n; j++) {
            if (mount_id(listed[j]) == parent)
                on = strlen(mount_listed_point(listed[j]));
        }
        uint64_t hash = 0xcbf29ce484222325u ^ (unsigned) parent;
        for (const char *c = strlen(point) >= on ? point + on : point; *c != '\0'; c++)
            hash = (hash ^ (unsigned char) *c) * 0x100000001b3u;
        placed[i] = (struct mount_placed) {.id = mount_id(listed[i]), .place = hash};
    }
    if (listed == NULL) {
        free(placed);
        placed = NULL;
    }
    free(listed);
    *count = n;
    return placed;
}

static struct mount *mount_by_unique_id(struct mount **listed, size_t n, qword_t id) {
    for (size_t i = 0; i < n; i++)
        if (MOUNT_ID_UNIQUE_BASE + (qword_t) mount_id(listed[i]) == id)
            return listed[i];
    return NULL;
}

// The strings of an answer, one after the other. The first is an empty one,
// which is what the fields of those that were not asked for name.
struct statmount_strings {
    char *buf;
    size_t len, cap;
    bool failed;
};

static dword_t statmount_add(struct statmount_strings *strings, const char *string) {
    size_t n = strlen(string) + 1;
    if (strings->len + n > strings->cap) {
        size_t cap = strings->cap * 2 + n + 256;
        char *grown = realloc(strings->buf, cap);
        if (grown == NULL) {
            strings->failed = true;
            return 0;
        }
        strings->buf = grown;
        strings->cap = cap;
    }
    memcpy(strings->buf + strings->len, string, n);
    strings->len += n;
    return (dword_t) (strings->len - n);
}

// The peer group nearest above `mount`, a slave, that has a member in the
// listing: Linux's propagate_from.
static int mount_propagates_from_locked(const struct mount *mount, struct mount **listed, size_t n,
        const char *root) {
    int group = mount->master_id;
    for (int depth = 0; group != 0 && depth < 64; depth++) {
        char point[MAX_PATH + 1];
        for (size_t i = 0; i < n; i++)
            if (listed[i]->shared_id == group &&
                    proc_mount_point_in_root(mount_listed_point(listed[i]), root, point))
                return group;
        int above = 0;
        struct mount *member;
        list_for_each_entry(&mounts, member, mounts)
            if (member->shared_id == group)
                above = member->master_id;
        group = above;
    }
    return 0;
}

dword_t sys_statmount_guest(guest_addr_t req_addr, guest_addr_t buf_addr, qword_t buf_size, dword_t flags) {
    STRACE("statmount(%#llx, %#llx, %llu, %#x)", (unsigned long long) req_addr,
            (unsigned long long) buf_addr, (unsigned long long) buf_size, flags);
    if (flags != 0)
        return _EINVAL;
    struct mnt_id_req_ req;
    int err = mnt_id_req_read(req_addr, &req);
    if (err < 0)
        return err;
    struct mnt_namespace *ns;
    err = mnt_id_req_ns(&req, &ns);
    if (err < 0)
        return err;
    bool admin = ns_capable(ns->user_ns, CAP_SYS_ADMIN_);
    char root[MAX_PATH + 1];
    err = mnt_ns_listing_root(ns, root);
    if (err < 0) {
        mnt_ns_release(ns);
        return err;
    }

    struct statmount_ st = {};
    struct statmount_strings strings = {};
    lock(&mounts_lock, 0);
    size_t n;
    struct mount **listed = mnt_ns_listed_locked(ns, &n);
    struct mount *mount = listed == NULL ? NULL : mount_by_unique_id(listed, n, req.mnt_id);
    char point[MAX_PATH + 1];
    bool in_root = mount != NULL && proc_mount_point_in_root(mount_listed_point(mount), root, point);
    if (mount == NULL)
        err = listed == NULL ? _ENOMEM : _ENOENT;
    else if (!in_root && !admin)
        err = _EPERM;
    if (err < 0)
        goto out;

    const struct mount *sb = mount_sb(mount);
    if (req.param & STATMOUNT_SB_BASIC_) {
        st.mask |= STATMOUNT_SB_BASIC_;
        dev_t_ dev = mount_dev(mount);
        st.sb_dev_major = dev_major(dev);
        st.sb_dev_minor = dev_minor(dev);
        st.sb_magic = (dword_t) mount->fs->magic;
        st.sb_flags = sb->flags & MS_READONLY_;
    }
    if (req.param & STATMOUNT_MNT_BASIC_) {
        st.mask |= STATMOUNT_MNT_BASIC_;
        st.mnt_id_old = (dword_t) mount_id(mount);
        st.mnt_parent_id_old = (dword_t) proc_mountinfo_parent_id(mount);
        st.mnt_id = MOUNT_ID_UNIQUE_BASE + st.mnt_id_old;
        st.mnt_parent_id = MOUNT_ID_UNIQUE_BASE + st.mnt_parent_id_old;
        static const struct { int ms; dword_t attr; } attrs[] = {
            {MS_READONLY_, MOUNT_ATTR_RDONLY_}, {MS_NOSUID_, MOUNT_ATTR_NOSUID_},
            {MS_NODEV_, MOUNT_ATTR_NODEV_}, {MS_NOEXEC_, MOUNT_ATTR_NOEXEC_},
            {MS_NODIRATIME_, MOUNT_ATTR_NODIRATIME_}, {MS_NOSYMFOLLOW_, MOUNT_ATTR_NOSYMFOLLOW_},
        };
        for (size_t i = 0; i < sizeof(attrs) / sizeof(attrs[0]); i++)
            if (mount->flags & attrs[i].ms)
                st.mnt_attr |= attrs[i].attr;
        if (mount->flags & MS_NOATIME_)
            st.mnt_attr |= MOUNT_ATTR_NOATIME_;
        else if (mount->flags & MS_STRICTATIME_)
            st.mnt_attr |= MOUNT_ATTR_STRICTATIME_;
        if (mount->shared_id != 0)
            st.mnt_propagation |= MS_SHARED_;
        if (mount->master_id != 0)
            st.mnt_propagation |= MS_SLAVE_;
        if (mount->unbindable)
            st.mnt_propagation |= MS_UNBINDABLE_;
        if (st.mnt_propagation == 0)
            st.mnt_propagation = MS_PRIVATE_;
        st.mnt_peer_group = (qword_t) mount->shared_id;
        st.mnt_master = (qword_t) mount->master_id;
    }
    if (req.param & STATMOUNT_PROPAGATE_FROM_) {
        st.mask |= STATMOUNT_PROPAGATE_FROM_;
        st.propagate_from = (qword_t) mount_propagates_from_locked(mount, listed, n, root);
    }
    if (req.param & STATMOUNT_MNT_NS_ID_) {
        st.mask |= STATMOUNT_MNT_NS_ID_;
        st.mnt_ns_id = ns->inode;
    }
    if (req.param & STATMOUNT_SUPPORTED_MASK_) {
        st.mask |= STATMOUNT_SUPPORTED_MASK_;
        st.supported_mask = STATMOUNT_SUPPORTED_;
    }

    char options_buf[MOUNT_INFO_SHOWN_MAX], cgroup_root_path[MAX_PATH + 1];
    const char *options = mount_info_shown(mount, options_buf, sizeof(options_buf));
    const char *shown = mount->bind_origin != NULL && !mount_is_devtmpfs_in_place(mount) ?
        mount_fs_prefix(mount) : "";
    if (mount_cgroup_root_shown(mount, cgroup_root_path, sizeof(cgroup_root_path)))
        shown = cgroup_root_path;
    const char *source = mount_display_source(mount);
    const struct {
        qword_t mask;
        dword_t *field;
        const char *string;     // NULL for one it has not got
    } names[] = {
        {STATMOUNT_FS_TYPE_, &st.fs_type, mount_fs_name(mount)},
        {STATMOUNT_MNT_ROOT_, &st.mnt_root, shown[0] == '\0' ? "/" : shown},
        {STATMOUNT_MNT_POINT_, &st.mnt_point, in_root ? point : NULL},
        {STATMOUNT_MNT_OPTS_, &st.mnt_opts, options[0] == '\0' ? NULL : options},
        {STATMOUNT_OPT_ARRAY_, &st.opt_array, options[0] == '\0' ? NULL : options},
        {STATMOUNT_SB_SOURCE_, &st.sb_source, source[0] == '\0' ? "/" : source},
    };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        if (!(req.param & names[i].mask) || names[i].string == NULL)
            continue;
        if (strings.len == 0)
            statmount_add(&strings, "");
        *names[i].field = statmount_add(&strings, names[i].string);
        st.mask |= names[i].mask;
        // The same options, each a string of its own.
        if (names[i].mask == STATMOUNT_OPT_ARRAY_ && !strings.failed) {
            st.opt_num = 1;
            for (char *c = strings.buf + st.opt_array; *c != '\0'; c++) {
                if (*c == ',') {
                    *c = '\0';
                    st.opt_num++;
                }
            }
        }
    }
    if (strings.failed)
        err = _ENOMEM;
out:
    unlock(&mounts_lock);
    free(listed);
    mnt_ns_release(ns);

    // Room for the struct and every string, or for as much of the struct as
    // the caller knows when there are none.
    if (err >= 0 && strings.len != 0 && buf_size < sizeof(st) + strings.len)
        err = _EOVERFLOW;
    if (err >= 0) {
        st.size = (dword_t) (sizeof(st) + strings.len);
        size_t n_st = buf_size < sizeof(st) ? (size_t) buf_size : sizeof(st);
        if ((n_st != 0 && user_write(buf_addr, &st, n_st)) ||
                (strings.len != 0 && user_write(buf_addr + sizeof(st), strings.buf, strings.len)))
            err = _EFAULT;
    }
    free(strings.buf);
    return err;
}

dword_t sys_statmount(addr_t req, addr_t buf, dword_t buf_size, dword_t flags) {
    return sys_statmount_guest(req, buf, buf_size, flags);
}

#define LISTMOUNT_REVERSE_ 1
#define LSMT_ROOT_ (~(qword_t) 0)

// Is `mount` mounted, at whatever depth, in the mount with this ID? By the
// parents mountinfo names, which always end. Caller holds mounts_lock.
static bool mount_descends_locked(struct mount *mount, int ancestor, struct mount **listed, size_t n) {
    while (mount != NULL) {
        int parent = proc_mountinfo_parent_id(mount);
        if (parent == ancestor)
            return true;
        mount = mount_by_unique_id(listed, n, MOUNT_ID_UNIQUE_BASE + (qword_t) parent);
    }
    return false;
}

dword_t sys_listmount_guest(guest_addr_t req_addr, guest_addr_t ids_addr, qword_t count, dword_t flags) {
    STRACE("listmount(%#llx, %#llx, %llu, %#x)", (unsigned long long) req_addr,
            (unsigned long long) ids_addr, (unsigned long long) count, flags);
    if (flags & ~LISTMOUNT_REVERSE_)
        return _EINVAL;
    // More than any namespace may have (/proc/sys/fs/mount-max).
    if (count > 1000000)
        return _EOVERFLOW;
    struct mnt_id_req_ req;
    int err = mnt_id_req_read(req_addr, &req);
    if (err < 0)
        return err;
    // Where to go on from: the last ID of the call before.
    if (req.param != 0 && req.param <= MOUNT_ID_UNIQUE_BASE)
        return _EINVAL;
    struct mnt_namespace *ns;
    err = mnt_id_req_ns(&req, &ns);
    if (err < 0)
        return err;
    bool admin = ns_capable(ns->user_ns, CAP_SYS_ADMIN_);
    char root[MAX_PATH + 1];
    err = mnt_ns_listing_root(ns, root);
    if (err < 0) {
        mnt_ns_release(ns);
        return err;
    }

    qword_t *ids = NULL;
    size_t found = 0, n;
    lock(&mounts_lock, 0);
    struct mount **listed = mnt_ns_listed_locked(ns, &n);
    char point[MAX_PATH + 1];
    struct mount *top = NULL;
    if (listed == NULL)
        err = _ENOMEM;
    if (err >= 0 && req.mnt_id != LSMT_ROOT_) {
        top = mount_by_unique_id(listed, n, req.mnt_id);
        if (top == NULL)
            err = _ENOENT;
        else if (!admin && !proc_mount_point_in_root(mount_listed_point(top), root, point))
            err = _EPERM;
    }
    if (err >= 0 && (ids = calloc(n + 1, sizeof(*ids))) == NULL)
        err = _ENOMEM;
    bool reverse = (flags & LISTMOUNT_REVERSE_) != 0;
    for (size_t i = 0; err >= 0 && found < count && i < n; i++) {
        struct mount *mount = listed[reverse ? n - 1 - i : i];
        qword_t id = MOUNT_ID_UNIQUE_BASE + (qword_t) mount_id(mount);
        // The ID after the last one there can be is the first: Linux adds one
        // to it.
        if (req.param != 0 && (reverse ? id >= req.param : id <= req.param && req.param != UINT64_MAX))
            continue;
        if (top != NULL ? mount == top || !mount_descends_locked(mount, mount_id(top), listed, n) :
                !proc_mount_point_in_root(mount_listed_point(mount), root, point))
            continue;
        ids[found++] = id;
    }
    unlock(&mounts_lock);
    free(listed);
    mnt_ns_release(ns);
    if (err >= 0 && found != 0 && user_write(ids_addr, ids, found * sizeof(*ids)))
        err = _EFAULT;
    free(ids);
    return err < 0 ? (dword_t) err : (dword_t) found;
}

dword_t sys_listmount(addr_t req, addr_t ids, dword_t count, dword_t flags) {
    return sys_listmount_guest(req, ids, count, flags);
}
