// Part of kernel/checkpoint.c, which #includes it here: the namespaces a session's
// processes were in, saved and made again.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.
//
// What a container is, or any other sandbox: processes with users, numbers, mounts, a
// network of their own. Each namespace is written once, before everything that names
// it, and comes back with the number it had (/proc/<pid>/ns/), by which everything
// else in the image names it: 0 is the initial one.
//
// What is IN one travels with its like, and says whose it is: the mounts
// (save_mounts.inc), the links, routes and rules (fs/net_vif.c, fs/sock/nf_tables.c),
// the System V objects (kernel/ipc.c), the sockets (fs/sock/ckpt.c).

// A task's, in the order its record has them. Made in the order of `ckpt_ns_order`.
enum {
    CKPT_NS_USER, CKPT_NS_PID, CKPT_NS_PID_CHILDREN, CKPT_NS_NET, CKPT_NS_CGROUP, CKPT_NS_TIME,
    CKPT_NS_TIME_CHILDREN, CKPT_NS_MNT, CKPT_NS_UTS, CKPT_NS_IPC, CKPT_NS_COUNT,
};
_Static_assert(CKPT_NS_COUNT == CKPT_TASK_NS, "a task record has room for each");
static const unsigned ckpt_ns_type[CKPT_NS_COUNT] = {
    CLONE_NEWUSER_, CLONE_NEWPID_, CLONE_NEWPID_, CLONE_NEWNET_, CLONE_NEWCGROUP_, CLONE_NEWTIME_,
    CLONE_NEWTIME_, CLONE_NEWNS_, CLONE_NEWUTS_, CLONE_NEWIPC_,
};

struct ckpt_ns_head {
    uint32_t type, level;
    uint64_t inode;
    uint64_t owner, parent;     // the user namespace it was made in; and a user or pid one's parent
};
struct ckpt_ns_pid { int32_t init_pid, last_nr; uint32_t dead, n_numbers; };
struct ckpt_ns_number { int32_t pid, nr; };
struct ckpt_ns_user { uint32_t owner, group, setgroups_denied, maps_set; uint64_t nproc_max; };
struct ckpt_ns_net {
    uint32_t lo_up, lo_addr4, lo_addr6, tcp_congestion;
    int64_t ping_group[2];
};
struct ckpt_ns_ipc {
    uint32_t queues_max, msg_max, msgsize_max, msg_default, msgsize_default;
    int32_t shmmni, shm_rmid_forced, msgmax, msgmnb, msgmni, sem[4];
    uint64_t shmmax, shmall;
};
struct ckpt_ns_time { int64_t monotonic_ns, boottime_ns; uint32_t in_use, pad; };
#define CKPT_MAX_NAMESPACES 65536

struct ckpt_ns {
    struct ckpt_ns_head head;
    void *ns;
    // While restoring: a cgroup namespace's root, until there are cgroups; and who
    // had which number in a pid namespace.
    char *cgroup;
    struct ckpt_ns_number *numbers;
    uint32_t n_numbers;
};

struct ckpt_ns_table {
    struct ckpt_ns *all;
    unsigned n, cap;
    bool failed;
};

static struct ckpt_ns *ckpt_ns_in(const struct ckpt_ns_table *table, unsigned type, uint64_t inode) {
    for (unsigned i = 0; i < table->n; i++)
        if (table->all[i].head.inode == inode && table->all[i].head.type == type)
            return &table->all[i];
    return NULL;
}

static struct ckpt_ns *ckpt_ns_push(struct ckpt_ns_table *table, const struct ckpt_ns_head *head, void *ns) {
    if (table->n == table->cap) {
        unsigned cap = table->cap == 0 ? 32 : table->cap * 2;
        struct ckpt_ns *grown = realloc(table->all, cap * sizeof(*grown));
        if (grown == NULL) {
            table->failed = true;
            return NULL;
        }
        table->all = grown;
        table->cap = cap;
    }
    table->all[table->n] = (struct ckpt_ns) {.head = *head, .ns = ns};
    return &table->all[table->n++];
}

// ---- saving ----------------------------------------------------------------

// The namespaces that go with the session being written, and of those the ones other
// parts ask for all of. The initial IPC namespace is among its kind's.
static struct {
    struct ckpt_ns_table table;
    struct ipc_namespace **ipc;
    struct net_namespace **net;
    unsigned n_ipc, n_net;
} ckpt_ns_saved;

static void ckpt_ns_saved_free(void) {
    free(ckpt_ns_saved.table.all);
    free(ckpt_ns_saved.ipc);
    free(ckpt_ns_saved.net);
    memset(&ckpt_ns_saved, 0, sizeof(ckpt_ns_saved));
}

bool ckpt_ns_net_saved(const struct net_namespace *ns) {
    return ns != NULL && ckpt_ns_in(&ckpt_ns_saved.table, CLONE_NEWNET_, ns->inode) != NULL;
}

bool ckpt_ns_mnt_saved(const struct mnt_namespace *ns) {
    return ns != NULL && ckpt_ns_in(&ckpt_ns_saved.table, CLONE_NEWNS_, ns->inode) != NULL;
}

static struct ipc_namespace *ckpt_ns_saved_ipc(uint64_t inode) {
    for (unsigned i = 0; i < ckpt_ns_saved.n_ipc; i++)
        if (ckpt_ns_saved.ipc[i]->inode == inode)
            return ckpt_ns_saved.ipc[i];
    return NULL;
}

// Its number, 0 for the initial one.
static uint64_t ckpt_ns_number_of(unsigned type, const void *ns) {
    if (ns == NULL)
        return 0;
    unsigned long inode;
    switch (type) {
    case CLONE_NEWUSER_: inode = ((const struct user_namespace *) ns)->inode; break;
    case CLONE_NEWPID_: inode = ((const struct pid_namespace *) ns)->inode; break;
    case CLONE_NEWNET_: inode = ((const struct net_namespace *) ns)->inode; break;
    case CLONE_NEWCGROUP_: inode = ((const struct cgroup_namespace *) ns)->inode; break;
    case CLONE_NEWTIME_: inode = ((const struct time_namespace *) ns)->inode; break;
    case CLONE_NEWNS_: inode = ((const struct mnt_namespace *) ns)->inode; break;
    case CLONE_NEWUTS_: inode = ((const struct uts_namespace *) ns)->inode; break;
    case CLONE_NEWIPC_: inode = ((const struct ipc_namespace *) ns)->inode; break;
    default: return 0;
    }
    return inode >= NS_INUM_FIRST_PRIVATE ? inode : 0;
}

bool ckpt_ns_user_saved(const struct user_namespace *ns, uint64_t *inode) {
    *inode = 0;
    for (unsigned i = 0; ns != NULL && i < ckpt_ns_saved.table.n; i++)
        if (ckpt_ns_saved.table.all[i].ns == ns)
            *inode = ckpt_ns_saved.table.all[i].head.inode;
    return ns == NULL || *inode != 0;
}

static void ckpt_ns_add(unsigned type, void *ns) {
    const uint64_t inode = ckpt_ns_number_of(type, ns);
    if (inode == 0 || ckpt_ns_in(&ckpt_ns_saved.table, type, inode) != NULL)
        return;
    struct user_namespace *owner = NULL;
    struct ckpt_ns_head head = {.type = type, .inode = inode};
    switch (type) {
    case CLONE_NEWUSER_: {
        struct user_namespace *user = ns;
        head.level = user->level;
        head.parent = ckpt_ns_number_of(type, user->parent);
        ckpt_ns_add(type, user->parent);
        break;
    }
    case CLONE_NEWPID_: {
        struct pid_namespace *pid = ns;
        owner = pid->user_ns;
        head.level = pid->level;
        head.parent = ckpt_ns_number_of(type, pid->parent);
        ckpt_ns_add(type, pid->parent);
        break;
    }
    case CLONE_NEWNET_: owner = ((struct net_namespace *) ns)->user_ns; break;
    case CLONE_NEWCGROUP_: owner = ((struct cgroup_namespace *) ns)->user_ns; break;
    case CLONE_NEWTIME_: owner = ((struct time_namespace *) ns)->user_ns; break;
    case CLONE_NEWNS_: owner = ((struct mnt_namespace *) ns)->user_ns; break;
    case CLONE_NEWUTS_: owner = ((struct uts_namespace *) ns)->user_ns; break;
    case CLONE_NEWIPC_: owner = ((struct ipc_namespace *) ns)->user_ns; break;
    }
    head.owner = ckpt_ns_number_of(CLONE_NEWUSER_, owner);
    ckpt_ns_add(CLONE_NEWUSER_, owner);
    ckpt_ns_push(&ckpt_ns_saved.table, &head, ns);
}

static void *ckpt_ns_of_task(const struct task *t, unsigned which) {
    switch (which) {
    case CKPT_NS_USER: return t->user_ns;
    case CKPT_NS_PID: return t->pid_ns;
    case CKPT_NS_PID_CHILDREN: return t->pid_ns_for_children;
    case CKPT_NS_NET: return t->net_ns;
    case CKPT_NS_CGROUP: return t->cgroup_ns;
    case CKPT_NS_TIME: return t->time_ns;
    case CKPT_NS_TIME_CHILDREN: return t->time_ns_for_children;
    case CKPT_NS_MNT: return t->mnt_ns;
    case CKPT_NS_UTS: return t->uts_ns;
    case CKPT_NS_IPC: return t->ipc_ns;
    }
    return NULL;
}

static void ckpt_ns_of_fds(struct task *t) {
    struct fdtable *files = t->files;
    if (files == NULL)
        return;
    lock(&files->lock, 0);
    for (unsigned i = 0; i < files->size; i++) {
        struct fd *fd = files->files[i];
        unsigned type;
        void *ns;
        if (fd == NULL)
            continue;
        if (proc_ns_fd_info(fd, &type, &ns))
            ckpt_ns_add(type, ns);
        else if (tun_fd_is(fd))
            ckpt_ns_add(CLONE_NEWNET_, tun_ckpt_net_ns(fd)), ckpt_ns_add(CLONE_NEWNET_, tun_ckpt_link_ns(fd));
        else
            ckpt_ns_add(CLONE_NEWNET_, sock_ckpt_net_ns(fd));
    }
    unlock(&files->lock);
}

// By type in the order they are made, and a parent before what is in it.
static int ckpt_ns_rank(unsigned type) {
    return type == CLONE_NEWUSER_ ? 0 : type == CLONE_NEWPID_ ? 1 : 2;
}
static int ckpt_ns_compare(const void *a, const void *b) {
    const struct ckpt_ns_head *x = &((const struct ckpt_ns *) a)->head, *y = &((const struct ckpt_ns *) b)->head;
    const int rank = ckpt_ns_rank(x->type) - ckpt_ns_rank(y->type);
    if (rank != 0)
        return rank;
    if (x->level != y->level)
        return x->level < y->level ? -1 : 1;
    return x->inode < y->inode ? -1 : x->inode > y->inode;
}

// Every one that a process that goes with the session is in, or that a descriptor, a
// socket or a mount of theirs keeps, and those these belong to. Frozen.
static int ckpt_ns_collect(struct task **tasks, unsigned count) {
    ckpt_ns_saved_free();
    struct ckpt_ns_table *table = &ckpt_ns_saved.table;
    for (unsigned i = 0; i < count; i++) {
        struct task *t = tasks[i];
        const bool gone = t->zombie || ckpt_task_as_killed(t) || ckpt_task_departed(t);
        for (unsigned k = 0; k < CKPT_NS_COUNT; k++)
            if (!gone || k == CKPT_NS_PID)
                ckpt_ns_add(ckpt_ns_type[k], ckpt_ns_of_task(t, k));
        if (!gone)
            ckpt_ns_of_fds(t);
    }
    // A mount can keep one, and be in the tree of another that is kept so.
    unsigned before;
    do {
        before = table->n;
        lock(&mounts_lock, 0);
        struct mount *mount;
        list_for_each_entry(&mounts, mount, mounts) {
            unsigned type;
            void *ns;
            if (!mount_is_saved_locked(mount) || mount->bind_origin != NULL)
                continue;
            if (mount->fs == &nsfs && nsfs_mount_info(mount->data, &type, &ns))
                ckpt_ns_add(type, ns);
            else if (strcmp(mount->fs->name, "mqueue") == 0)
                ckpt_ns_add(CLONE_NEWIPC_, mount->data);
            else if (mount->fs == &procfs)
                ckpt_ns_add(CLONE_NEWPID_, proc_mount_pid_ns(mount));
        }
        unlock(&mounts_lock);
    } while (table->n != before && !table->failed);
    if (table->n > CKPT_MAX_NAMESPACES)
        return _E2BIG;
    if (table->n != 0)
        qsort(table->all, table->n, sizeof(*table->all), ckpt_ns_compare);
    ckpt_ns_saved.ipc = calloc(table->n + 1, sizeof(*ckpt_ns_saved.ipc));
    ckpt_ns_saved.net = calloc(table->n + 1, sizeof(*ckpt_ns_saved.net));
    if (table->failed || ckpt_ns_saved.ipc == NULL || ckpt_ns_saved.net == NULL)
        return _ENOMEM;
    ckpt_ns_saved.ipc[ckpt_ns_saved.n_ipc++] = &init_ipc_ns;
    for (unsigned i = 0; i < table->n; i++) {
        if (table->all[i].head.type == CLONE_NEWIPC_)
            ckpt_ns_saved.ipc[ckpt_ns_saved.n_ipc++] = table->all[i].ns;
        else if (table->all[i].head.type == CLONE_NEWNET_)
            ckpt_ns_saved.net[ckpt_ns_saved.n_net++] = table->all[i].ns;
    }
    return 0;
}

static void ckpt_ns_put_string(struct ckpt_blob *b, const char *s) {
    const uint32_t len = s != NULL ? (uint32_t) strlen(s) : 0;
    ckpt_blob_put(b, &len, sizeof(len));
    ckpt_blob_put(b, s, len);
}

static void ckpt_ns_put_map(struct ckpt_blob *b, const struct id_map *map) {
    const uint32_t n = atomic_load(&map->set) ? map->count : 0;
    ckpt_blob_put(b, &n, sizeof(n));
    ckpt_blob_put(b, map->extent, n * sizeof(map->extent[0]));
}

static void ckpt_ns_put(struct ckpt_blob *b, const struct ckpt_ns *entry) {
    ckpt_blob_put(b, &entry->head, sizeof(entry->head));
    switch (entry->head.type) {
    case CLONE_NEWUSER_: {
        struct user_namespace *ns = entry->ns;
        struct ckpt_ns_user d = {
            .owner = ns->owner, .group = ns->group, .setgroups_denied = ns->setgroups_denied,
            .maps_set = (atomic_load(&ns->uid_map.set) ? 1u : 0) | (atomic_load(&ns->gid_map.set) ? 2u : 0),
            .nproc_max = ns->nproc_max,
        };
        ckpt_blob_put(b, &d, sizeof(d));
        ckpt_ns_put_map(b, &ns->uid_map);
        ckpt_ns_put_map(b, &ns->gid_map);
        break;
    }
    case CLONE_NEWPID_: {
        struct pid_namespace *ns = entry->ns;
        struct ckpt_ns_pid d = {
            .init_pid = atomic_load(&ns->init_pid), .last_nr = ns->last_nr, .dead = atomic_load(&ns->dead),
        };
        for (int32_t pid = 1; pid <= MAX_PID; pid++)
            d.n_numbers += pid_ns_ckpt_number(ns, pid) != 0;
        ckpt_blob_put(b, &d, sizeof(d));
        for (int32_t pid = 1; pid <= MAX_PID; pid++) {
            const struct ckpt_ns_number number = {pid, pid_ns_ckpt_number(ns, pid)};
            if (number.nr != 0)
                ckpt_blob_put(b, &number, sizeof(number));
        }
        break;
    }
    case CLONE_NEWNET_: {
        struct net_namespace *ns = entry->ns;
        struct ckpt_ns_net d = {
            .lo_up = atomic_load(&ns->lo_up), .lo_addr4 = atomic_load(&ns->lo_addr4),
            .lo_addr6 = atomic_load(&ns->lo_addr6), .tcp_congestion = atomic_load(&ns->tcp_congestion),
            .ping_group = {atomic_load(&ns->ping_group[0]), atomic_load(&ns->ping_group[1])},
        };
        ckpt_blob_put(b, &d, sizeof(d));
        net_sysctls_ckpt_save(ns, b);
        break;
    }
    case CLONE_NEWUTS_: {
        struct uts_namespace *ns = entry->ns;
        ckpt_blob_put(b, ns->hostname, sizeof(ns->hostname));
        ckpt_blob_put(b, ns->domainname, sizeof(ns->domainname));
        break;
    }
    case CLONE_NEWIPC_: {
        struct ipc_namespace *ns = entry->ns;
        struct ckpt_ns_ipc d = {ns->mq_queues_max, ns->mq_msg_max, ns->mq_msgsize_max, ns->mq_msg_default,
            ns->mq_msgsize_default, .shmmni = ns->limits.shmmni, .shm_rmid_forced = ns->limits.shm_rmid_forced,
            .msgmax = ns->limits.msgmax, .msgmnb = ns->limits.msgmnb, .msgmni = ns->limits.msgmni,
            .sem = {ns->limits.sem[0], ns->limits.sem[1], ns->limits.sem[2], ns->limits.sem[3]},
            .shmmax = ns->limits.shmmax, .shmall = ns->limits.shmall};
        ckpt_blob_put(b, &d, sizeof(d));
        break;
    }
    case CLONE_NEWTIME_: {
        struct time_namespace *ns = entry->ns;
        struct ckpt_ns_time d = {atomic_load(&ns->monotonic_ns), atomic_load(&ns->boottime_ns), ns->in_use, 0};
        ckpt_blob_put(b, &d, sizeof(d));
        break;
    }
    case CLONE_NEWCGROUP_:
        ckpt_ns_put_string(b, cgroup_path(((struct cgroup_namespace *) entry->ns)->root));
        break;
    case CLONE_NEWNS_: {
        struct mnt_namespace *ns = entry->ns;
        ckpt_ns_put_string(b, ns->root);
        ckpt_ns_put_string(b, ns->home);
        break;
    }
    }
}

static int ckpt_ns_save(struct ckpt_writer *w, uint64_t *size) {
    struct ckpt_blob b = {0};
    for (unsigned i = 0; i < ckpt_ns_saved.table.n; i++) {
        const struct ckpt_ns *entry = &ckpt_ns_saved.table.all[i];
        ckpt_ns_put(&b, entry);
        CKPT_TRACE("namespace %#x number %llu\n", entry->head.type, (unsigned long long) entry->head.inode);
    }
    const struct ckpt_ns_head end = {0};
    ckpt_blob_put(&b, &end, sizeof(end));
    mq_ckpt_save(ckpt_ns_saved.ipc, ckpt_ns_saved.n_ipc, &b);
    if (!b.failed)
        wr(w, b.buf, b.len);
    *size = b.len;
    free(b.buf);
    return b.failed ? _ENOMEM : 0;
}

static void *ckpt_ns_retain(unsigned type, void *ns) {
    switch (type) {
    case CLONE_NEWUSER_: return user_ns_retain(ns);
    case CLONE_NEWPID_: return pid_ns_retain(ns);
    case CLONE_NEWNET_: return net_ns_retain(ns);
    case CLONE_NEWCGROUP_: return cgroup_ns_retain(ns);
    case CLONE_NEWTIME_: return time_ns_retain(ns);
    case CLONE_NEWNS_: return mnt_ns_retain(ns);
    case CLONE_NEWUTS_: return uts_ns_retain(ns);
    case CLONE_NEWIPC_: return ipc_ns_retain(ns);
    }
    return ns;
}

// ---- restoring -------------------------------------------------------------

// Those of the session being restored, each with a reference of the restore's own.
static struct ckpt_ns_table ckpt_ns_made;

bool ckpt_ns_find(unsigned nstype, uint64_t inode, void **ns) {
    *ns = NULL;
    if (inode < NS_INUM_FIRST_PRIVATE)
        return true;
    const struct ckpt_ns *entry = ckpt_ns_in(&ckpt_ns_made, nstype, inode);
    if (entry == NULL || entry->ns == NULL)
        return false;
    *ns = entry->ns;
    return true;
}

bool ckpt_ns_net(uint64_t inode, struct net_namespace **ns) {
    void *found;
    const bool there = ckpt_ns_find(CLONE_NEWNET_, inode, &found);
    *ns = found;
    return there;
}

struct ipc_namespace *ckpt_ns_ipc(uint64_t inode) {
    void *found;
    if (!ckpt_ns_find(CLONE_NEWIPC_, inode, &found))
        return NULL;
    return found != NULL ? found : &init_ipc_ns;
}

static char *ckpt_ns_get_string(struct ckpt_blob_rd *in) {
    uint32_t len = 0;
    ckpt_blob_get(in, &len, sizeof(len));
    char *s = in->bad || len > MAX_PATH ? NULL : calloc(1, (size_t) len + 1);
    if (s == NULL)
        in->bad = true;
    else
        ckpt_blob_get(in, s, len);
    return s;
}

static void ckpt_ns_get_map(struct ckpt_blob_rd *in, struct id_map *map, bool set) {
    uint32_t n = 0;
    ckpt_blob_get(in, &n, sizeof(n));
    if (n > USER_NS_MAP_EXTENTS) {
        in->bad = true;
        return;
    }
    ckpt_blob_get(in, map->extent, n * sizeof(map->extent[0]));
    map->count = n;
    atomic_store(&map->set, set);
}

static struct user_namespace *ckpt_ns_user_make(struct ckpt_blob_rd *in, const struct ckpt_ns_head *head,
        struct user_namespace *parent) {
    struct user_namespace *ns = calloc(1, sizeof(*ns));
    if (ns == NULL)
        return NULL;
    struct ckpt_ns_user d;
    ckpt_blob_get(in, &d, sizeof(d));
    atomic_init(&ns->refcount, 1);
    lock_init(&ns->lock, "user_ns\0");
    ns->parent = user_ns_retain(parent);
    ns->level = head->level;
    ns->owner = d.owner;
    ns->group = d.group;
    ns->setgroups_denied = d.setgroups_denied != 0;
    ns->nproc_max = d.nproc_max;
    ns->inode = (unsigned long) head->inode;
    ckpt_ns_get_map(in, &ns->uid_map, (d.maps_set & 1) != 0);
    ckpt_ns_get_map(in, &ns->gid_map, (d.maps_set & 2) != 0);
    return ns;
}

// One, from its record. False when the image is damaged or there is no memory.
static bool ckpt_ns_make(struct ckpt_blob_rd *in) {
    struct ckpt_ns_head head;
    ckpt_blob_get(in, &head, sizeof(head));
    void *owner, *parent;
    if (in->bad || head.inode < NS_INUM_FIRST_PRIVATE ||
            !ckpt_ns_find(CLONE_NEWUSER_, head.owner, &owner) || !ckpt_ns_find(head.type, head.parent, &parent))
        return false;
    struct ckpt_ns *entry = ckpt_ns_push(&ckpt_ns_made, &head, NULL);
    if (entry == NULL)
        return false;
    ns_inum_taken((unsigned long) head.inode);
    switch (head.type) {
    case CLONE_NEWUSER_:
        entry->ns = ckpt_ns_user_make(in, &head, parent);
        break;
    case CLONE_NEWPID_: {
        int err = 0;
        struct ckpt_ns_pid d;
        ckpt_blob_get(in, &d, sizeof(d));
        struct pid_namespace *ns = d.n_numbers > MAX_PID ? NULL : pid_ns_new(parent, owner, &err);
        if ((entry->ns = ns) == NULL)
            return false;
        ns->inode = (unsigned long) head.inode;
        atomic_store(&ns->init_pid, d.init_pid);
        atomic_store(&ns->dead, d.dead != 0);
        ns->last_nr = d.last_nr;
        entry->numbers = calloc((size_t) d.n_numbers + 1, sizeof(*entry->numbers));
        if (entry->numbers == NULL)
            return false;
        ckpt_blob_get(in, entry->numbers, d.n_numbers * sizeof(*entry->numbers));
        entry->n_numbers = d.n_numbers;
        break;
    }
    case CLONE_NEWNET_: {
        struct ckpt_ns_net d;
        ckpt_blob_get(in, &d, sizeof(d));
        struct net_namespace *ns = net_ns_new(owner);
        if ((entry->ns = ns) == NULL)
            return false;
        ns->inode = (unsigned long) head.inode;
        atomic_store(&ns->lo_up, d.lo_up != 0);
        atomic_store(&ns->lo_addr4, d.lo_addr4 != 0);
        atomic_store(&ns->lo_addr6, d.lo_addr6 != 0);
        atomic_store(&ns->tcp_congestion, d.tcp_congestion);
        atomic_store(&ns->ping_group[0], (long) d.ping_group[0]);
        atomic_store(&ns->ping_group[1], (long) d.ping_group[1]);
        if (net_sysctls_ckpt_restore(ns, in) < 0)
            return false;
        break;
    }
    case CLONE_NEWUTS_: {
        struct uts_namespace *ns = uts_ns_copy(&init_uts_ns);
        if ((entry->ns = ns) == NULL)
            return false;
        ns->inode = (unsigned long) head.inode;
        ns->user_ns = user_ns_retain(owner);
        ckpt_blob_get(in, ns->hostname, sizeof(ns->hostname));
        ckpt_blob_get(in, ns->domainname, sizeof(ns->domainname));
        ns->hostname[sizeof(ns->hostname) - 1] = ns->domainname[sizeof(ns->domainname) - 1] = '\0';
        break;
    }
    case CLONE_NEWIPC_: {
        struct ckpt_ns_ipc d;
        ckpt_blob_get(in, &d, sizeof(d));
        struct ipc_namespace *ns = ipc_ns_new(owner);
        if ((entry->ns = ns) == NULL)
            return false;
        ns->inode = (unsigned long) head.inode;
        ns->mq_queues_max = d.queues_max;
        ns->mq_msg_max = d.msg_max;
        ns->mq_msgsize_max = d.msgsize_max;
        ns->mq_msg_default = d.msg_default;
        ns->mq_msgsize_default = d.msgsize_default;
        ns->limits.shmmni = d.shmmni;
        ns->limits.shm_rmid_forced = d.shm_rmid_forced;
        ns->limits.msgmax = d.msgmax;
        ns->limits.msgmnb = d.msgmnb;
        ns->limits.msgmni = d.msgmni;
        for (int i = 0; i < 4; i++)
            ns->limits.sem[i] = d.sem[i];
        ns->limits.shmmax = d.shmmax;
        ns->limits.shmall = d.shmall;
        break;
    }
    case CLONE_NEWTIME_: {
        struct ckpt_ns_time d;
        ckpt_blob_get(in, &d, sizeof(d));
        struct time_namespace *ns = time_ns_new(NULL, owner);
        if ((entry->ns = ns) == NULL)
            return false;
        ns->inode = (unsigned long) head.inode;
        atomic_store(&ns->monotonic_ns, d.monotonic_ns);
        atomic_store(&ns->boottime_ns, d.boottime_ns);
        ns->in_use = d.in_use != 0;
        break;
    }
    case CLONE_NEWCGROUP_:
        // (Made by ckpt_ns_make_cgroups.)
        entry->cgroup = ckpt_ns_get_string(in);
        return !in->bad;
    case CLONE_NEWNS_: {
        char *root = ckpt_ns_get_string(in), *home = ckpt_ns_get_string(in);
        if (!in->bad)
            entry->ns = mnt_ns_ckpt_new((unsigned long) head.inode, root, home, owner);
        free(root);
        free(home);
        break;
    }
    default:
        return false;
    }
    return entry->ns != NULL && !in->bad;
}

static int ckpt_ns_restore(FILE *f, uint64_t size) {
    if (size > CKPT_SYSV_MAX)
        return _EINVAL;
    char *data = malloc((size_t) size + 1);
    int err = data == NULL ? _ENOMEM : rd(f, data, (size_t) size);
    struct ckpt_blob_rd in = {.p = data, .left = (size_t) size};
    struct ckpt_ns_head head = {0};
    while (err == 0 && in.left >= sizeof(head)) {
        memcpy(&head, in.p, sizeof(head));
        if (head.type == 0)
            break;
        if (!ckpt_ns_make(&in))
            err = in.bad ? _EINVAL : _ENOMEM;
    }
    if (err == 0) {
        ckpt_blob_get(&in, &head, sizeof(head));
        err = in.bad ? _EINVAL : mq_ckpt_restore(&in);
    }
    free(data);
    if (err < 0)
        ckpt_refuse("the session's namespaces could not be made again (%d)", -err);
    return err;
}

// The cgroup namespaces, once their cgroups are there. One whose cgroup had been
// removed is at the one above it.
static int ckpt_ns_make_cgroups(void) {
    for (unsigned i = 0; i < ckpt_ns_made.n; i++) {
        struct ckpt_ns *entry = &ckpt_ns_made.all[i];
        if (entry->cgroup == NULL)
            continue;
        void *owner;
        struct cgroup *root = NULL;
        while ((root = cgroup2_saved_cgroup(entry->cgroup[0] != '\0' ? entry->cgroup : "/")) == NULL &&
                entry->cgroup[0] != '\0')
            *strrchr(entry->cgroup, '/') = '\0';
        if (!ckpt_ns_find(CLONE_NEWUSER_, entry->head.owner, &owner))
            owner = NULL;
        struct cgroup_namespace *ns = cgroup_ns_new(owner, root);
        if (root != NULL)
            cgroup_release(root);
        if (ns == NULL)
            return _ENOMEM;
        ns->inode = (unsigned long) entry->head.inode;
        entry->ns = ns;
    }
    return 0;
}

// `task` is in the namespaces its record names, instead of the initial ones it was
// built in. Last of all, since from here on what it may do is what it may do there.
static int ckpt_ns_enter(struct task *task, const uint64_t inodes[CKPT_NS_COUNT]) {
    void *ns[CKPT_NS_COUNT];
    for (unsigned k = 0; k < CKPT_NS_COUNT; k++)
        if (!ckpt_ns_find(ckpt_ns_type[k], inodes[k], &ns[k]))
            return _EINVAL;
    lock(&task->general_lock, 0);
    if (ns[CKPT_NS_PID] != NULL)
        task->pid_ns = pid_ns_retain(ns[CKPT_NS_PID]);
    if (!task->zombie && !task->exiting) {
        task->user_ns = user_ns_retain(ns[CKPT_NS_USER]);
        task->pid_ns_for_children = pid_ns_retain(ns[CKPT_NS_PID_CHILDREN]);
        task->net_ns = net_ns_retain(ns[CKPT_NS_NET]);
        task->cgroup_ns = cgroup_ns_retain(ns[CKPT_NS_CGROUP]);
        task->time_ns = time_ns_retain(ns[CKPT_NS_TIME]);
        task->time_ns_for_children = time_ns_retain(ns[CKPT_NS_TIME_CHILDREN]);
        task->mnt_ns = mnt_ns_retain(ns[CKPT_NS_MNT]);
        if (ns[CKPT_NS_UTS] != NULL) {
            struct uts_namespace *was = task->uts_ns;
            task->uts_ns = uts_ns_retain(ns[CKPT_NS_UTS]);
            uts_ns_release(was);
        }
        if (ns[CKPT_NS_IPC] != NULL) {
            struct ipc_namespace *was = task->ipc_ns;
            task->ipc_ns = ipc_ns_retain(ns[CKPT_NS_IPC]);
            ipc_ns_release(was);
        }
    }
    unlock(&task->general_lock);
    return 0;
}

// The first task, after a restore that failed: the boot goes on in it.
static void ckpt_ns_leave(struct task *task) {
    lock(&task->general_lock, 0);
    user_ns_release(task->user_ns);
    pid_ns_release(task->pid_ns);
    pid_ns_release(task->pid_ns_for_children);
    net_ns_release(task->net_ns);
    cgroup_ns_release(task->cgroup_ns);
    time_ns_release(task->time_ns);
    time_ns_release(task->time_ns_for_children);
    mnt_ns_release(task->mnt_ns);
    uts_ns_release(task->uts_ns);
    ipc_ns_release(task->ipc_ns);
    task->user_ns = NULL;
    task->pid_ns = task->pid_ns_for_children = NULL;
    task->net_ns = NULL;
    task->cgroup_ns = NULL;
    task->time_ns = task->time_ns_for_children = NULL;
    task->mnt_ns = NULL;
    task->uts_ns = uts_ns_retain(&init_uts_ns);
    task->ipc_ns = ipc_ns_retain(&init_ipc_ns);
    unlock(&task->general_lock);
}

// And everyone has the numbers they had, a namespace before those inside it.
static void ckpt_ns_number_tasks(void) {
    complex_lockt(&pids_lock, 0);
    for (unsigned i = 0; i < ckpt_ns_made.n; i++) {
        const struct ckpt_ns *entry = &ckpt_ns_made.all[i];
        for (uint32_t n = 0; n < entry->n_numbers; n++)
            pid_ns_ckpt_set_number(entry->ns, entry->numbers[n].pid, entry->numbers[n].nr);
    }
    unlock(&pids_lock);
}

// The restore's own references. What nobody took goes with them.
static void ckpt_ns_done(void) {
    for (unsigned i = ckpt_ns_made.n; i-- > 0; ) {
        struct ckpt_ns *entry = &ckpt_ns_made.all[i];
        switch (entry->head.type) {
        case CLONE_NEWUSER_: user_ns_release(entry->ns); break;
        case CLONE_NEWPID_: pid_ns_release(entry->ns); break;
        case CLONE_NEWNET_: net_ns_release(entry->ns); break;
        case CLONE_NEWCGROUP_: cgroup_ns_release(entry->ns); break;
        case CLONE_NEWTIME_: time_ns_release(entry->ns); break;
        case CLONE_NEWNS_: mnt_ns_release(entry->ns); break;
        case CLONE_NEWUTS_: if (entry->ns != NULL) uts_ns_release(entry->ns); break;
        case CLONE_NEWIPC_: if (entry->ns != NULL) ipc_ns_release(entry->ns); break;
        }
        free(entry->cgroup);
        free(entry->numbers);
    }
    free(ckpt_ns_made.all);
    memset(&ckpt_ns_made, 0, sizeof(ckpt_ns_made));
}
