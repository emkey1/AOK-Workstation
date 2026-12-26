// Extended attributes and ACLs on a FUSE mount. Part of fs/fuse.c.
//
// Every name is the daemon's to keep or refuse, and so are XATTR_CREATE and a
// buffer that is too short: a call is one request, and its answer the call's.
// What Linux decides above the filesystem is decided in kernel/xattr.c.
//
// Ids go to the daemon, and come from it, as its user namespace has them: those
// in an ACL, and the root a file's capabilities are for. So what a daemon in a
// sandbox says of a file means nothing outside the sandbox.

// Linux reads an ACL into a page, and has none that is longer.
#define FUSE_ACL_MAX 4096

// The file an attribute call names, the caller's to put.
static int fuse_xattr_node(struct mount *mount, const char *path, struct fd *fd,
        struct fuse_conn **conn_out, struct fuse_node **node_out) {
    int err = _ENOTCONN;
    struct fuse_conn *conn = fd != NULL ? fuse_mount_conn(mount) : fuse_mount_conn_for_current(mount, &err);
    if (conn == NULL)
        return err;
    *conn_out = conn;
    if (fd == NULL)
        return fuse_resolve(conn, path, node_out, NULL);
    // A device's descriptor, or an O_PATH one of a symlink, is not ours.
    if (fd->ops != &fusefs_fd_ops)
        return _EOPNOTSUPP;
    struct fuse_node *node = ((struct fuse_file *) fd->data)->node;
    lock(&conn->names.lock, 0);
    node->refs++;
    unlock(&conn->names.lock);
    *node_out = node;
    return 0;
}

// One attribute request about `node`. `in` is what goes with it, all of which a
// SETXATTR has, a GETXATTR and a LISTXATTR its size, and a REMOVEXATTR nothing;
// `data` follows. What comes back, if anything does, goes in `out`, which has
// room for in->size.
static ssize_t fuse_xattr_ask(struct fuse_conn *conn, struct fuse_node *node, uint32_t opcode,
        const struct fuse_setxattr_in *in, const void *data, size_t data_len, void *out) {
    atomic_bool *refused = &conn->no_xattr[opcode - FUSE_SETXATTR];
    if (atomic_load(refused))
        return _EOPNOTSUPP;
    size_t in_len = opcode == FUSE_REMOVEXATTR ? 0 :
        opcode == FUSE_SETXATTR && conn->setxattr_ext ? sizeof(*in) : FUSE_COMPAT_SETXATTR_IN_SIZE;
    void *answer = NULL;
    size_t len = 0;
    ssize_t res = fuse_conn_call(conn, opcode, node->nodeid, in, in_len, data, data_len, &answer, &len, true);
    if (res == _ENOSYS) {
        atomic_store(refused, true);
        res = _EOPNOTSUPP;
    }
    if (res == 0 && (opcode == FUSE_SETXATTR || opcode == FUSE_REMOVEXATTR)) {
        fuse_attrs_changed(conn, node); // its ctime
    } else if (res == 0 && in->size != 0) {
        // (fuse_dev_write lets no more than was asked for through.)
        memcpy(out, answer, len);
        res = (ssize_t) len;
    } else if (res == 0) {
        res = len < sizeof(struct fuse_getxattr_out) ? _EIO : (ssize_t) ((struct fuse_getxattr_out *) answer)->size;
        if (res > XATTR_SIZE_MAX_)
            res = XATTR_SIZE_MAX_;
    }
    free(answer);
    return res;
}

static ssize_t fuse_xattr_once(struct mount *mount, const char *path, struct fd *fd, uint32_t opcode,
        const struct fuse_setxattr_in *in, const void *data, size_t data_len, void *out) {
    struct fuse_conn *conn;
    struct fuse_node *node;
    ssize_t res = fuse_xattr_node(mount, path, fd, &conn, &node);
    if (res < 0)
        return res;
    res = fuse_xattr_ask(conn, node, opcode, in, data, data_len, out);
    fuse_node_put(conn, node);
    return res;
}

static ssize_t fuse_xattr(struct mount *mount, const char *path, struct fd *fd, uint32_t opcode,
        const struct fuse_setxattr_in *in, const void *data, size_t data_len, void *out) {
    return FUSE_STALE_RETRY(mount, fuse_xattr_once(mount, path, fd, opcode, in, data, data_len, out));
}

static ssize_t fuse_xattr_get(struct mount *mount, const char *path, struct fd *fd,
        const char *name, void *value, size_t size) {
    struct fuse_setxattr_in in = {.size = (uint32_t) size};
    return fuse_xattr(mount, path, fd, FUSE_GETXATTR, &in, name, strlen(name) + 1, value);
}

static int fuse_xattr_set(struct mount *mount, const char *path, struct fd *fd,
        const char *name, const void *value, size_t size, int flags, uint32_t setxattr_flags) {
    size_t name_len = strlen(name) + 1;
    char *data = malloc(name_len + size);
    if (data == NULL)
        return _ENOMEM;
    memcpy(data, name, name_len);
    if (size != 0)
        memcpy(data + name_len, value, size);
    struct fuse_setxattr_in in = {
        .size = (uint32_t) size,
        .flags = (uint32_t) flags,
        .setxattr_flags = setxattr_flags,
    };
    int err = (int) fuse_xattr(mount, path, fd, FUSE_SETXATTR, &in, data, name_len + size, NULL);
    free(data);
    return err;
}

// getxattr's answer, from a value that is already here.
static ssize_t fuse_xattr_give(const void *from, ssize_t len, void *value, size_t size) {
    if (len <= 0 || size == 0)
        return len;
    if ((size_t) len > size)
        return _ERANGE;
    memcpy(value, from, (size_t) len);
    return len;
}

// -- ACLs --

static enum fuse_acls fuse_conn_acls(struct fuse_conn *conn) {
    if (conn->posix_acl)
        return FUSE_ACLS_ENFORCED;
    return conn->user_ns == NULL ? FUSE_ACLS_HANDED_ON : FUSE_ACLS_NONE;
}

enum fuse_acls fusefs_acls(struct mount *mount) {
    struct fuse_conn *conn = fuse_mount_conn(mount);
    return conn == NULL ? FUSE_ACLS_NONE : fuse_conn_acls(conn);
}

// What the daemon answered for an ACL, made one of ours: its length, ENODATA if
// there is none, or EINVAL for what is not one, which nothing above may see.
static ssize_t fuse_acl_read(struct fuse_conn *conn, struct posix_acl *acl, ssize_t len) {
    if (len == 0 || (len == _EOPNOTSUPP && atomic_load(&conn->no_xattr[FUSE_GETXATTR - FUSE_SETXATTR])))
        return _ENODATA;
    if (len == _ERANGE)
        return _E2BIG;
    if (len < 0)
        return len;
    int count = posix_acl_count((size_t) len);
    if (count == 0 && acl->version == POSIX_ACL_VERSION_)
        return _ENODATA;
    if (count < 0 || acl->version != POSIX_ACL_VERSION_ || posix_acl_valid(acl, count) < 0)
        return _EINVAL;
    for (int i = 0; i < count; i++) {
        struct posix_acl_entry *e = &acl->entries[i];
        if (e->tag != ACL_USER_ && e->tag != ACL_GROUP_)
            continue;
        e->id = e->tag == ACL_USER_ ? user_ns_make_kuid(conn->user_ns, e->id) : user_ns_make_kgid(conn->user_ns, e->id);
        if (e->id == USER_NS_INVALID_ID)
            return _EINVAL;
    }
    return len;
}

static ssize_t fuse_acl_ask(struct fuse_conn *conn, struct fuse_node *node, const char *name, struct posix_acl *acl) {
    struct fuse_setxattr_in in = {.size = FUSE_ACL_MAX};
    return fuse_acl_read(conn, acl, fuse_xattr_ask(conn, node, FUSE_GETXATTR, &in, name, strlen(name) + 1, acl));
}

static ssize_t fuse_acl_get(struct mount *mount, const char *path, struct fd *fd,
        const char *name, void *value, size_t size) {
    char buf[FUSE_ACL_MAX] __attribute__((aligned(4)));
    struct fuse_conn *conn;
    struct fuse_node *node;
    int err = fuse_xattr_node(mount, path, fd, &conn, &node);
    if (err < 0)
        return err;
    ssize_t len = fuse_conn_acls(conn) == FUSE_ACLS_NONE ? _EOPNOTSUPP :
        fuse_acl_ask(conn, node, name, (struct posix_acl *) buf);
    fuse_node_put(conn, node);
    return fuse_xattr_give(buf, len, value, size);
}

// Kept with the file's attributes, and for as long as they are believed.
static ssize_t fuse_access_acl_once(struct mount *mount, const char *path, struct fd *fd, void *value, size_t size) {
    char buf[FUSE_ACL_MAX] __attribute__((aligned(4)));
    struct fuse_conn *conn;
    struct fuse_node *node;
    int err = fuse_xattr_node(mount, path, fd, &conn, &node);
    if (err < 0)
        return err;
    struct fuse_names *names = &conn->names;
    ssize_t len = 0;
    lock(&names->lock, 0);
    bool believed = fuse_believed(names, node->attr_until, node->attr_epoch);
    bool known = believed && node->acl_known && node->acl_version == node->attr_version;
    if (known) {
        len = node->acl_size == 0 ? _ENODATA : (ssize_t) node->acl_size;
        memcpy(buf, node->acl, node->acl_size);
    }
    uint64_t version = node->attr_version, seq = names->attrs_seq;
    unlock(&names->lock);
    if (!known)
        len = fuse_acl_ask(conn, node, XATTR_NAME_ACL_ACCESS_, (struct posix_acl *) buf);
    if (!known && believed && (len > 0 || len == _ENODATA)) {
        size_t keep = len > 0 ? (size_t) len : 0;
        void *copy = keep != 0 ? malloc(keep) : NULL, *old = copy;
        if (copy != NULL)
            memcpy(copy, buf, keep);
        lock(&names->lock, 0);
        if ((copy != NULL || keep == 0) && node->attr_version == version && names->attrs_seq == seq) {
            old = node->acl;
            node->acl = copy;
            node->acl_size = (uint32_t) keep;
            node->acl_version = version;
            node->acl_known = true;
        }
        unlock(&names->lock);
        free(old);
    }
    fuse_node_put(conn, node);
    return fuse_xattr_give(buf, len, value, size);
}

ssize_t fusefs_access_acl(struct mount *mount, const char *path, struct fd *fd, void *value, size_t size) {
    return FUSE_STALE_RETRY(mount, fuse_access_acl_once(mount, path, fd, value, size));
}

static int fusefs_set_acl(struct mount *mount, const char *path, struct fd *fd,
        const char *name, const void *value, size_t size, int perm, bool drop_setgid) {
    struct fuse_conn *conn = fuse_mount_conn(mount);
    if (conn == NULL)
        return _ENOTCONN;
    if (fuse_conn_acls(conn) == FUSE_ACLS_NONE || atomic_load(&conn->no_xattr[0]))
        return _EOPNOTSUPP;
    int err;
    if (value == NULL) {
        struct fuse_setxattr_in in = {0};
        err = (int) fuse_xattr(mount, path, fd, FUSE_REMOVEXATTR, &in, name, strlen(name) + 1, NULL);
    } else if (size > FUSE_ACL_MAX) {
        return _E2BIG;
    } else {
        char buf[FUSE_ACL_MAX] __attribute__((aligned(4)));
        struct posix_acl *acl = (struct posix_acl *) buf;
        memcpy(buf, value, size);
        for (int i = 0; i < posix_acl_count(size); i++) {
            struct posix_acl_entry *e = &acl->entries[i];
            if (e->tag == ACL_USER_)
                e->id = user_ns_from_kuid(conn->user_ns, e->id);
            else if (e->tag == ACL_GROUP_)
                e->id = user_ns_from_kgid(conn->user_ns, e->id);
        }
        err = fuse_xattr_set(mount, path, fd, name, acl, size, 0,
                conn->posix_acl && drop_setgid ? FUSE_SETXATTR_ACL_KILL_SGID : 0);
    }
    // The mode that goes with it is the daemon's to set, except for an overlay's
    // layer, which is told it.
    if (perm < 0 || (err < 0 && (value != NULL || err != _ENODATA)))
        return err;
    struct statbuf stat;
    err = fd != NULL ? fusefs_fstat(fd, &stat) : fusefs_stat(mount, path, &stat);
    if (err < 0)
        return err;
    mode_t_ mode = (stat.mode & 07000) | (mode_t_) perm;
    if (drop_setgid)
        mode &= ~S_ISGID;
    struct attr attr = make_attr(mode, mode);
    return fd != NULL ? fusefs_fsetattr(fd, attr) : fusefs_setattr(mount, path, attr);
}

// -- the calls --

static ssize_t fusefs_getxattr(struct mount *mount, const char *path, struct fd *fd,
        const char *name, void *value, size_t size) {
    if (posix_acl_name(name))
        return FUSE_STALE_RETRY(mount, fuse_acl_get(mount, path, fd, name, value, size));
    struct fuse_conn *conn = fuse_mount_conn(mount);
    if (conn == NULL || conn->user_ns == NULL || strcmp(name, XATTR_NAME_CAPS_) != 0)
        return fuse_xattr_get(mount, path, fd, name, value, size);
    unsigned char caps[64];
    ssize_t len = fuse_xattr_get(mount, path, fd, name, caps, sizeof(caps));
    if (len > 0)
        len = xattr_caps_from_ns(conn->user_ns, caps, (size_t) len);
    return fuse_xattr_give(caps, len, value, size);
}

static int fusefs_setxattr(struct mount *mount, const char *path, struct fd *fd,
        const char *name, const void *value, size_t size, int flags) {
    struct fuse_conn *conn = fuse_mount_conn(mount);
    unsigned char caps[XATTR_CAPS_SIZE_MAX_];
    if (posix_acl_name(name))
        return fusefs_set_acl(mount, path, fd, name, value, size, -1, false);
    if (conn != NULL && conn->user_ns != NULL && strcmp(name, XATTR_NAME_CAPS_) == 0) {
        if (size > sizeof(caps))
            return _EINVAL;
        memcpy(caps, value, size);
        ssize_t len = xattr_caps_to_ns(conn->user_ns, caps, size);
        if (len < 0)
            return (int) len;
        value = caps;
        size = (size_t) len;
    }
    return fuse_xattr_set(mount, path, fd, name, value, size, flags, 0);
}

static ssize_t fusefs_listxattr(struct mount *mount, const char *path, struct fd *fd,
        char *list, size_t size) {
    struct fuse_setxattr_in in = {.size = (uint32_t) size};
    ssize_t len = fuse_xattr(mount, path, fd, FUSE_LISTXATTR, &in, NULL, 0, list);
    if (len <= 0 || size == 0)
        return len;
    // Names, each with its end, or it is no answer.
    for (ssize_t at = 0; at < len; ) {
        size_t left = (size_t) (len - at), n = strnlen(list + at, left);
        if (n == 0 || n == left)
            return _EIO;
        at += (ssize_t) n + 1;
    }
    return len;
}

static int fusefs_removexattr(struct mount *mount, const char *path, struct fd *fd, const char *name) {
    struct fuse_setxattr_in in = {0};
    return (int) fuse_xattr(mount, path, fd, FUSE_REMOVEXATTR, &in, name, strlen(name) + 1, NULL);
}

const struct xattr_ops fusefs_xattr_ops = {
    .get = fusefs_getxattr,
    .set = fusefs_setxattr,
    .list = fusefs_listxattr,
    .remove = fusefs_removexattr,
    .set_acl = fusefs_set_acl,
};

// -- being refused --

bool fusefs_recheck(struct mount *mount, const char *path, struct fd *fd, struct statbuf *stat) {
    if (mount == NULL || mount->fs != &fusefs)
        return false;
    struct fuse_conn *conn;
    struct fuse_node *node;
    if (fuse_xattr_node(mount, path, fd, &conn, &node) < 0)
        return false;
    lock(&conn->names.lock, 0);
    bool remembered = fuse_believed(&conn->names, node->attr_until, node->attr_epoch);
    unlock(&conn->names.lock);
    struct fuse_wire_attr attr;
    bool again = remembered && fuse_getattr(conn, node, false, 0, &attr) == 0;
    fuse_node_put(conn, node);
    if (again) {
        qword_t dev = stat->dev;
        fuse_attr_to_statbuf(conn, &attr, stat);
        stat->dev = dev;
    }
    return again;
}
