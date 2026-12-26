// What a FUSE mount remembers between calls. Part of fs/fuse.c.
//
// A fuse_node is a file the daemon has told us of, a fuse_name one name of one
// (Linux's inode and dentry). The daemon counts how often it has handed a file
// out, and may free what it keeps of one when the count is given back. Linux
// gives it back when it drops the file from its cache, so daemons are written
// against a kernel that holds on to what it has looked up: here a node is held
// by its names, by the names in it and by whoever is using it, and the last of
// those to go sends the FORGET.
//
// How long a name or its attributes may be believed is the daemon's to say
// (entry_valid, attr_valid). One past its time is asked about again, and still
// held meanwhile.
//
// ->lock is never held over a request, so an answer can arrive after a change
// that overtook it. `names_seq` and `attrs_seq` count the changes; whoever asks
// notes them first, and an answer that finds them moved on is used once and
// not believed again.

struct fuse_seq {
    uint64_t names, attrs;
};

static uint64_t fuse_now(void) {
    struct timespec now = timespec_now(CLOCK_MONOTONIC);
    return (uint64_t) now.tv_sec * 1000000000 + (uint64_t) now.tv_nsec;
}

// 0 is "not at all". Daemons that mean "always" send very large numbers.
static uint64_t fuse_until(uint64_t sec, uint32_t nsec) {
    if (sec == 0 && nsec == 0)
        return 0;
    if (sec > UINT32_MAX)
        return UINT64_MAX;
    if (nsec > 999999999)
        nsec = 999999999;
    return fuse_now() + sec * 1000000000 + nsec;
}

static bool fuse_believed(struct fuse_names *names, uint64_t until, uint64_t epoch) {
    return epoch == names->epoch && (until == UINT64_MAX || until > fuse_now());
}

static struct fuse_seq fuse_seq_now(struct fuse_conn *conn) {
    lock(&conn->names.lock, 0);
    struct fuse_seq seq = {conn->names.names_seq, conn->names.attrs_seq};
    unlock(&conn->names.lock);
    return seq;
}

static void fuse_names_init(struct fuse_names *names) {
    lock_init(&names->lock, "fuse_names\0");
    list_init(&names->lru);
    list_init(&names->root.children);
    names->root.nodeid = FUSE_ROOT_ID;
    names->root.refs = 1; // never looked up, never forgotten
    names->root.attr.mode = S_IFDIR;
    names->root.attr.ino = FUSE_ROOT_ID;
}

// One that nothing refers to. The static analyzer cannot follow the count, and
// says of every use of a node that it may have been freed by the last.
static void fuse_node_free(struct fuse_node *node) {
#ifndef __clang_analyzer__
    free(node->acl);
    free(node);
#else
    (void) node;
#endif
}

static void fuse_names_free(struct fuse_names *names) {
    struct fuse_name *name, *tmp;
    list_for_each_entry_safe(&names->lru, name, tmp, lru)
        free(name);
    free(names->root.acl);
    for (unsigned i = 0; i < FUSE_NAME_BUCKETS; i++) {
        struct fuse_node *node = names->nodes[i], *next;
        for (; node != NULL; node = next) {
            next = node->hash_next;
            fuse_node_free(node);
        }
    }
}

// Gives back `count` of the daemon's references. No reply comes, so this never
// waits.
static void fuse_forget(struct fuse_conn *conn, uint64_t nodeid, uint64_t count) {
    if (nodeid == 0 || nodeid == FUSE_ROOT_ID || count == 0)
        return;
    struct fuse_forget_in in = {.nlookup = count};
    fuse_conn_call(conn, FUSE_FORGET, nodeid, &in, sizeof(in), NULL, 0,
            NULL, NULL, false);
}

// Nodes that went while ->lock was held, to be forgotten without it.
static void fuse_forget_dead(struct fuse_conn *conn, struct fuse_node *dead) {
    while (dead != NULL) {
        struct fuse_node *next = dead->work;
        fuse_forget(conn, dead->nodeid, dead->nlookup);
        fuse_node_free(dead);
        dead = next;
    }
}

static struct fuse_node **fuse_node_slot(struct fuse_names *names, uint64_t nodeid) {
    uint64_t mixed = nodeid * 0x9e3779b97f4a7c15ull;
    struct fuse_node **slot = &names->nodes[(mixed >> 32) % FUSE_NAME_BUCKETS];
    while (*slot != NULL && (*slot)->nodeid != nodeid)
        slot = &(*slot)->hash_next;
    return slot;
}

static struct fuse_node *fuse_node_find(struct fuse_names *names, uint64_t nodeid) {
    return nodeid == FUSE_ROOT_ID ? &names->root : *fuse_node_slot(names, nodeid);
}

static void fuse_node_unref(struct fuse_names *names, struct fuse_node *node, struct fuse_node **dead) {
    if (--node->refs > 0)
        return;
    struct fuse_node **slot = fuse_node_slot(names, node->nodeid);
    *slot = node->hash_next;
    node->work = *dead;
    *dead = node;
}

// The end of a use of `node`: after the request that names it, since the daemon
// may free it on the FORGET.
static void fuse_node_put(struct fuse_conn *conn, struct fuse_node *node) {
    if (node == NULL)
        return;
    struct fuse_node *dead = NULL;
    lock(&conn->names.lock, 0);
    fuse_node_unref(&conn->names, node, &dead);
    unlock(&conn->names.lock);
    fuse_forget_dead(conn, dead);
}

static uint32_t fuse_name_hash(struct fuse_node *parent, const char *name) {
    uint32_t hash = 2166136261u ^ (uint32_t) ((uintptr_t) parent >> 4);
    for (; *name != '\0'; name++)
        hash = (hash ^ (byte_t) *name) * 16777619u;
    return hash;
}

static struct fuse_name *fuse_name_find(struct fuse_names *names, struct fuse_node *parent, const char *name) {
    uint32_t hash = fuse_name_hash(parent, name);
    struct fuse_name *n = names->names[hash % FUSE_NAME_BUCKETS];
    while (n != NULL && (n->hash != hash || n->parent != parent || strcmp(n->name, name) != 0))
        n = n->hash_next;
    return n;
}

static struct fuse_name *fuse_name_alloc(const char *name) {
    size_t size = strlen(name) + 1;
    struct fuse_name *n = calloc(1, sizeof(*n) + size);
    if (n != NULL)
        memcpy(n->name, name, size);
    return n;
}

static void fuse_name_insert(struct fuse_names *names, struct fuse_name *n,
        struct fuse_node *parent, struct fuse_node *node) {
    n->hash = fuse_name_hash(parent, n->name);
    n->hash_next = names->names[n->hash % FUSE_NAME_BUCKETS];
    names->names[n->hash % FUSE_NAME_BUCKETS] = n;
    n->parent = parent;
    parent->refs++;
    list_add_tail(&parent->children, &n->siblings);
    n->node = node;
    if (node != NULL)
        node->refs++;
    list_add_tail(&names->lru, &n->lru);
    names->count++;
}

static void fuse_name_remove(struct fuse_names *names, struct fuse_name *n, struct fuse_node **dead) {
    struct fuse_name **slot = &names->names[n->hash % FUSE_NAME_BUCKETS];
    while (*slot != n)
        slot = &(*slot)->hash_next;
    *slot = n->hash_next;
    list_remove(&n->siblings);
    list_remove(&n->lru);
    names->count--;
    fuse_node_unref(names, n->parent, dead);
    if (n->node != NULL)
        fuse_node_unref(names, n->node, dead);
    free(n);
}

// A name that is no more, and everything known below it, which would hold a
// deleted directory for as long as the mount lasts.
static void fuse_name_drop(struct fuse_names *names, struct fuse_name *n, struct fuse_node **dead) {
    struct fuse_node *todo = n->node;
    if (todo != NULL) {
        todo->refs++;
        todo->pruning = true;
        todo->work = NULL;
    }
    fuse_name_remove(names, n, dead);
    while (todo != NULL) {
        struct fuse_node *node = todo;
        todo = node->work;
        struct fuse_name *child, *tmp;
        list_for_each_entry_safe(&node->children, child, tmp, siblings) {
            struct fuse_node *below = child->node;
            if (below != NULL && !below->pruning && !list_empty(&below->children)) {
                below->refs++;
                below->pruning = true;
                below->work = todo;
                todo = below;
            }
            fuse_name_remove(names, child, dead);
        }
        node->pruning = false;
        fuse_node_unref(names, node, dead);
    }
}

// Takes in the entry a LOOKUP or a creation answered with, and the reference
// that is in it. *out is the caller's to put; NULL for an entry that says there
// is no such file. On an error the reference is still the caller's to give back.
static int fuse_name_enter(struct fuse_conn *conn, struct fuse_node *parent, const char *name,
        const struct fuse_entry_out *entry, struct fuse_seq seq, struct fuse_node **out) {
    struct fuse_names *names = &conn->names;
    *out = NULL;
    // The root is nobody's child (fuse_lookup_name, create_new_entry).
    if (entry->nodeid == FUSE_ROOT_ID)
        return _EIO;
    struct fuse_name *n = fuse_name_alloc(name);
    struct fuse_node *fresh = calloc(1, sizeof(*fresh));
    if (n == NULL || fresh == NULL) {
        free(n);
        free(fresh);
        return _ENOMEM;
    }
    uint64_t name_until = fuse_until(entry->entry_valid, entry->entry_valid_nsec);
    uint64_t attr_until = fuse_until(entry->attr_valid, entry->attr_valid_nsec);

    struct fuse_node *node = NULL, *dead = NULL;
    lock(&names->lock, 0);
    if (seq.names != names->names_seq)
        name_until = 0;
    if (seq.attrs != names->attrs_seq)
        attr_until = 0;
    if (entry->nodeid != 0) {
        struct fuse_node **slot = fuse_node_slot(names, entry->nodeid);
        if (*slot == NULL) {
            list_init(&fresh->children);
            fresh->nodeid = entry->nodeid;
            *slot = fresh;
            fresh = NULL;
        }
        node = *slot;
        node->nlookup++;
        node->refs++;
        node->attr = entry->attr;
        node->attr_version++;
        node->attr_until = attr_until;
        node->attr_epoch = names->epoch;
    }
    struct fuse_name *old = fuse_name_find(names, parent, name);
    if (old != NULL && old->node != node) {
        fuse_name_drop(names, old, &dead);
        old = NULL;
    }
    if (old == NULL && (node != NULL || name_until != 0)) {
        fuse_name_insert(names, n, parent, node);
        old = n;
        n = NULL;
    }
    if (old != NULL) {
        old->until = name_until;
        old->epoch = names->epoch;
        list_remove(&old->lru);
        list_add_tail(&names->lru, &old->lru);
    }
    while (names->count > FUSE_NAMES_MAX)
        fuse_name_remove(names, list_first_entry(&names->lru, struct fuse_name, lru), &dead);
    unlock(&names->lock);
    fuse_forget_dead(conn, dead);
    free(n);
    free(fresh);
    *out = node;
    return 0;
}

// One FUSE_LOOKUP: parent node and name to an entry, whose nodeid is 0 when the
// daemon says for how long there is no such file.
static int fuse_lookup(struct fuse_conn *conn, struct fuse_node *parent, const char *name,
        struct fuse_entry_out *entry_out) {
    void *out = NULL;
    size_t out_len = 0;
    int err = fuse_conn_call(conn, FUSE_LOOKUP, parent->nodeid, name, strlen(name) + 1,
            NULL, 0, &out, &out_len, true);
    if (err < 0)
        return err;
    if (out_len < sizeof(struct fuse_entry_out)) {
        free(out);
        return _EIO;
    }
    *entry_out = *(struct fuse_entry_out *) out;
    free(out);
    return 0;
}

// A node's attributes from the daemon, whatever is known of them.
static int fuse_getattr(struct fuse_conn *conn, struct fuse_node *node, bool fh_valid,
        uint64_t fh, struct fuse_wire_attr *attr_out) {
    struct fuse_seq seq = fuse_seq_now(conn);
    struct fuse_getattr_in in = {
        .getattr_flags = fh_valid ? FUSE_GETATTR_FH : 0,
        .fh = fh,
    };
    void *out = NULL;
    size_t out_len = 0;
    int err = fuse_conn_call(conn, FUSE_GETATTR, node->nodeid, &in, sizeof(in),
            NULL, 0, &out, &out_len, true);
    if (err < 0)
        return err;
    if (out_len < sizeof(struct fuse_attr_out)) {
        free(out);
        return _EIO;
    }
    struct fuse_attr_out got = *(struct fuse_attr_out *) out;
    free(out);
    uint64_t until = fuse_until(got.attr_valid, got.attr_valid_nsec);
    lock(&conn->names.lock, 0);
    node->attr = got.attr;
    node->attr_version++;
    node->attr_until = seq.attrs == conn->names.attrs_seq ? until : 0;
    node->attr_epoch = conn->names.epoch;
    unlock(&conn->names.lock);
    *attr_out = got.attr;
    return 0;
}

// The same, asking only when what is known has run out.
static int fuse_node_attr(struct fuse_conn *conn, struct fuse_node *node, bool fh_valid,
        uint64_t fh, struct fuse_wire_attr *attr_out) {
    lock(&conn->names.lock, 0);
    bool known = fuse_believed(&conn->names, node->attr_until, node->attr_epoch);
    if (known)
        *attr_out = node->attr;
    unlock(&conn->names.lock);
    return known ? 0 : fuse_getattr(conn, node, fh_valid, fh, attr_out);
}

// What kind of file it is, which does not change.
static uint32_t fuse_node_type(struct fuse_conn *conn, struct fuse_node *node) {
    lock(&conn->names.lock, 0);
    uint32_t type = node->attr.mode & S_IFMT;
    unlock(&conn->names.lock);
    return type;
}

// Something changed the file, or its attributes.
static void fuse_attrs_changed(struct fuse_conn *conn, struct fuse_node *node) {
    lock(&conn->names.lock, 0);
    conn->names.attrs_seq++;
    node->attr_until = 0;
    unlock(&conn->names.lock);
}

// It was read: only its atime is out of date, and an answer under way will do.
static void fuse_attrs_read(struct fuse_conn *conn, struct fuse_node *node) {
    lock(&conn->names.lock, 0);
    node->attr_until = 0;
    unlock(&conn->names.lock);
}

// One step of a walk: *out is the file `name` is in `parent`, the caller's to
// put. attr_out (optional) has its attributes: those that came with the name if
// it had to be asked for.
static int fuse_step(struct fuse_conn *conn, struct fuse_node *parent, const char *name,
        struct fuse_node **out, struct fuse_wire_attr *attr_out) {
    struct fuse_names *names = &conn->names;
    *out = NULL;
    if (strlen(name) > NAME_MAX)
        return _ENAMETOOLONG;
    lock(&names->lock, 0);
    struct fuse_name *n = fuse_name_find(names, parent, name);
    if (n != NULL && fuse_believed(names, n->until, n->epoch)) {
        list_remove(&n->lru);
        list_add_tail(&names->lru, &n->lru);
        struct fuse_node *node = n->node;
        if (node != NULL)
            node->refs++;
        unlock(&names->lock);
        if (node == NULL)
            return _ENOENT;
        int err = attr_out != NULL ? fuse_node_attr(conn, node, false, 0, attr_out) : 0;
        if (err < 0)
            fuse_node_put(conn, node);
        else
            *out = node;
        return err;
    }
    struct fuse_seq seq = {names->names_seq, names->attrs_seq};
    unlock(&names->lock);

    struct fuse_entry_out entry;
    int err = fuse_lookup(conn, parent, name, &entry);
    if (err == _ENOENT) {
        struct fuse_node *dead = NULL;
        lock(&names->lock, 0);
        n = fuse_name_find(names, parent, name);
        if (n != NULL && seq.names == names->names_seq)
            fuse_name_drop(names, n, &dead);
        unlock(&names->lock);
        fuse_forget_dead(conn, dead);
    }
    if (err < 0)
        return err;
    err = fuse_name_enter(conn, parent, name, &entry, seq, out);
    if (err < 0) {
        fuse_forget(conn, entry.nodeid, 1);
        return err;
    }
    if (*out == NULL)
        return _ENOENT;
    if (attr_out != NULL)
        *attr_out = entry.attr;
    return 0;
}

// Nothing known is to be believed: something happened that nobody can say more
// about. All of it is still held.
static void fuse_names_expire(struct fuse_conn *conn) {
    lock(&conn->names.lock, 0);
    conn->names.epoch++;
    conn->names.names_seq++;
    conn->names.attrs_seq++;
    unlock(&conn->names.lock);
}

// A file lost a name. How many are left is asked again by whoever stats it; this
// is for who may not ask (fusefs_stat_known).
static void fuse_link_gone(struct fuse_node *node) {
    if (node != NULL && node->attr.nlink > 0)
        node->attr.nlink--;
}

// `name` in `dir` was taken away, or, with `failed`, may not be what was
// thought. `child`, unless 0, is the file it has to be. False if there was no
// such name.
static bool fuse_name_gone(struct fuse_conn *conn, struct fuse_node *dir, const char *name,
        uint64_t child, bool failed) {
    struct fuse_names *names = &conn->names;
    struct fuse_node *dead = NULL;
    lock(&names->lock, 0);
    names->names_seq++;
    names->attrs_seq++;
    dir->attr_until = 0;
    struct fuse_name *n = fuse_name_find(names, dir, name);
    if (n != NULL && child != 0 && (n->node == NULL || n->node->nodeid != child))
        n = NULL;
    if (n != NULL && n->node != NULL)
        n->node->attr_until = 0;
    if (n != NULL && failed)
        n->until = 0;
    else if (n != NULL) {
        fuse_link_gone(n->node);
        fuse_name_drop(names, n, &dead);
    }
    unlock(&names->lock);
    fuse_forget_dead(conn, dead);
    return n != NULL;
}

// A rename the daemon has carried out. What is known below a directory goes
// with it: names are kept by the directory they are in, not by path.
static void fuse_name_moved(struct fuse_conn *conn, struct fuse_node *src_dir, const char *src,
        struct fuse_node *dst_dir, const char *dst, bool exchange) {
    struct fuse_names *names = &conn->names;
    struct fuse_node *dead = NULL;
    struct fuse_name *moved = fuse_name_alloc(dst);
    lock(&names->lock, 0);
    names->names_seq++;
    names->attrs_seq++;
    src_dir->attr_until = dst_dir->attr_until = 0;
    struct fuse_name *a = fuse_name_find(names, src_dir, src);
    struct fuse_name *b = fuse_name_find(names, dst_dir, dst);
    if (a != NULL && a->node != NULL)
        a->node->attr_until = 0;
    if (b != NULL && b->node != NULL)
        b->node->attr_until = 0;
    if (exchange && a != NULL && b != NULL) {
        struct fuse_name was = *a;
        a->node = b->node;
        a->until = b->until;
        a->epoch = b->epoch;
        b->node = was.node;
        b->until = was.until;
        b->epoch = was.epoch;
    } else {
        struct fuse_node *node = a != NULL && !exchange ? a->node : NULL;
        if (node != NULL) {
            node->refs++;
            if (moved != NULL) {
                moved->until = a->until;
                moved->epoch = a->epoch;
            }
        }
        // Before the other: dropping that takes all that was below it.
        if (a != NULL)
            fuse_name_remove(names, a, &dead);
        b = fuse_name_find(names, dst_dir, dst);
        if (b != NULL) {
            if (b->node != node)
                fuse_link_gone(b->node);
            fuse_name_drop(names, b, &dead);
        }
        if (node != NULL) {
            if (moved != NULL) {
                fuse_name_insert(names, moved, dst_dir, node);
                moved = NULL;
            }
            fuse_node_unref(names, node, &dead);
        }
    }
    unlock(&names->lock);
    fuse_forget_dead(conn, dead);
    free(moved);
}

// The answer to a request nobody waited for: whoever asked was interrupted. What
// it handed out is given back, and what it changed is found out anew, since it
// may have happened after others asked.
static void fuse_answered_late(struct fuse_conn *conn, struct fuse_req *req) {
    if (req->err < 0)
        return;
    const struct fuse_in_header *in = (const struct fuse_in_header *) req->in;
    const struct fuse_open_out *opened = NULL;
    uint64_t nodeid = in->nodeid;
    switch (req->opcode) {
        case FUSE_LOOKUP: case FUSE_CREATE: case FUSE_MKDIR: case FUSE_MKNOD:
        case FUSE_SYMLINK: case FUSE_LINK:
            if (req->out_len < sizeof(struct fuse_entry_out))
                break;
            nodeid = ((struct fuse_entry_out *) req->out)->nodeid;
            if (req->opcode == FUSE_CREATE && req->out_len >= sizeof(struct fuse_entry_out) + sizeof(*opened))
                opened = (struct fuse_open_out *) (req->out + sizeof(struct fuse_entry_out));
            break;
        case FUSE_OPEN: case FUSE_OPENDIR:
            if (req->out_len >= sizeof(*opened))
                opened = (struct fuse_open_out *) req->out;
            break;
    }
    if (opened != NULL) {
        struct fuse_release_in release = {.fh = opened->fh};
        fuse_conn_call(conn, req->opcode == FUSE_OPENDIR ? FUSE_RELEASEDIR : FUSE_RELEASE,
                nodeid, &release, sizeof(release), NULL, 0, NULL, NULL, false);
    }
    if (nodeid != in->nodeid)
        fuse_forget(conn, nodeid, 1);
    switch (req->opcode) {
        case FUSE_SETATTR: case FUSE_SYMLINK: case FUSE_MKNOD: case FUSE_MKDIR:
        case FUSE_UNLINK: case FUSE_RMDIR: case FUSE_RENAME: case FUSE_RENAME2:
        case FUSE_LINK: case FUSE_WRITE: case FUSE_CREATE: case FUSE_SETXATTR: case FUSE_REMOVEXATTR:
            fuse_names_expire(conn);
    }
}
