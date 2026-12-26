// Landlock (kernel/landlock.h). The answers are Linux 6.18's, whose interface
// version is 7: tests/manual/landlock_calls.c was written against it.
//
// Linux ties a rule to an inode and walks from a file up through its
// directories, taking what each one's rule allows. So does this, with an
// inode_data for the inode: held, it keeps the inode's number from being used
// again. A file is a path here, so the walk is over the path's directories; one
// a bind mount shows somewhere else is found from there, as Linux finds it from
// the mount it was reached through.
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include "debug.h"
#include "fs/fd.h"
#include "fs/inode.h"
#include "fs/path.h"
#include "fs/sock.h"
#include "kernel/calls.h"
#include "kernel/fs.h"
#include "kernel/landlock.h"
#include "kernel/task.h"
#include "kernel/user_ns.h"
#include "util/list.h"

#define LANDLOCK_ABI_VERSION 7
#define LANDLOCK_ERRATA 0xf
#define LANDLOCK_MAX_LAYERS 16

#define CREATE_RULESET_VERSION_ 1
#define CREATE_RULESET_ERRATA_ 2
#define RESTRICT_SELF_LOG_ALL_ 7            // what an audit log would leave out
#define RESTRICT_SELF_LOG_SUBDOMAINS_OFF_ 4
#define RULE_PATH_BENEATH_ 1
#define RULE_NET_PORT_ 2

#define NET_BIND_TCP_ 1
#define NET_CONNECT_TCP_ 2
#define NET_ALL_ 3
#define SCOPE_ABSTRACT_UNIX_ 1
#define SCOPE_SIGNAL_ 2
#define SCOPE_ALL_ 3

// The rights that say something about a file rather than about what is in a
// directory.
#define FILE_RIGHTS_ (LANDLOCK_FS_EXECUTE_ | LANDLOCK_FS_WRITE_FILE_ | LANDLOCK_FS_READ_FILE_ | \
        LANDLOCK_FS_TRUNCATE_ | LANDLOCK_FS_IOCTL_DEV_)

struct file_rule {
    struct inode_data *inode;       // from inode_get_ruled
    uint32_t access;
};
struct port_rule {
    uint16_t port;
    uint32_t access;
};

// What a ruleset says, and what a layer made from one goes on saying.
struct rules {
    uint32_t fs, net, scoped;       // what it handles: anything else is allowed
    struct file_rule *files;
    struct port_rule *ports;
    size_t n_files, n_ports;
};

struct landlock_domain {
    atomic_uint refcount;
    unsigned depth;                 // 0 for the first
    struct landlock_domain *parent; // the layer under it, one reference
    struct rules rules;
};

// struct fd's data for a ruleset.
struct ruleset {
    lock_t lock;
    struct rules rules;
};

// ---- rules --------------------------------------------------------------------

static void rules_free(struct rules *rules) {
    for (size_t i = 0; i < rules->n_files; i++)
        inode_release_ruled(rules->files[i].inode);
    free(rules->files);
    free(rules->ports);
    *rules = (struct rules) {};
}

static int rules_copy(struct rules *to, const struct rules *from) {
    *to = *from;
    to->files = malloc((from->n_files + 1) * sizeof(*to->files));
    to->ports = malloc((from->n_ports + 1) * sizeof(*to->ports));
    if (to->files == NULL || to->ports == NULL) {
        free(to->files);
        free(to->ports);
        *to = (struct rules) {};
        return _ENOMEM;
    }
    if (from->n_ports != 0)
        memcpy(to->ports, from->ports, from->n_ports * sizeof(*to->ports));
    for (size_t i = 0; i < from->n_files; i++) {
        to->files[i] = from->files[i];
        inode_get_ruled(to->files[i].inode->mount, to->files[i].inode->number);
    }
    return 0;
}

// One rule for each inode: a second adds to it.
static int rules_add_file(struct rules *rules, struct mount *mount, ino_t ino, uint32_t access) {
    for (size_t i = 0; i < rules->n_files; i++) {
        struct inode_data *inode = rules->files[i].inode;
        if (inode->mount == mount && inode->number == ino) {
            rules->files[i].access |= access;
            return 0;
        }
    }
    struct file_rule *grown = realloc(rules->files, (rules->n_files + 1) * sizeof(*grown));
    if (grown == NULL)
        return _ENOMEM;
    rules->files = grown;
    grown[rules->n_files++] = (struct file_rule) {inode_get_ruled(mount, ino), access};
    return 0;
}

static int rules_add_port(struct rules *rules, uint16_t port, uint32_t access) {
    for (size_t i = 0; i < rules->n_ports; i++) {
        if (rules->ports[i].port == port) {
            rules->ports[i].access |= access;
            return 0;
        }
    }
    struct port_rule *grown = realloc(rules->ports, (rules->n_ports + 1) * sizeof(*grown));
    if (grown == NULL)
        return _ENOMEM;
    rules->ports = grown;
    grown[rules->n_ports++] = (struct port_rule) {port, access};
    return 0;
}

// ---- layers -------------------------------------------------------------------

struct landlock_domain *landlock_retain(struct landlock_domain *domain) {
    if (domain != NULL)
        domain->refcount++;
    return domain;
}

void landlock_release(struct landlock_domain *domain) {
    while (domain != NULL && --domain->refcount == 0) {
        struct landlock_domain *parent = domain->parent;
        rules_free(&domain->rules);
        free(domain);
        domain = parent;
    }
}

struct landlock_domain *landlock_current(void) {
    return current != NULL ? current->landlock : NULL;
}

// A restore is putting tasks together, as each of them, and what it opens for
// them they had open. Nothing else runs meanwhile.
static bool restoring;

// The rules the calling thread is held to.
static struct landlock_domain *in_force(void) {
    return restoring ? NULL : landlock_current();
}

// `parent`'s reference goes with the new layer. Takes a copy of `rules`.
static struct landlock_domain *domain_new(struct landlock_domain *parent, const struct rules *rules) {
    struct landlock_domain *domain = calloc(1, sizeof(*domain));
    if (domain == NULL)
        return NULL;
    if (rules_copy(&domain->rules, rules) < 0) {
        free(domain);
        return NULL;
    }
    domain->refcount = 1;
    domain->parent = parent;
    domain->depth = parent != NULL ? parent->depth + 1 : 0;
    return domain;
}

// Linux's domain_is_scoped: does something `client` runs under keep it from
// what runs under `server` (NULL for no Landlock)? A layer that scopes keeps it
// to that layer and the ones above it.
static bool domain_scoped_from(const struct landlock_domain *client,
        const struct landlock_domain *server, uint32_t scope) {
    for (; client != NULL; client = client->parent) {
        while (server != NULL && server->depth > client->depth)
            server = server->parent;
        if ((client->rules.scoped & scope) && server != client)
            return true;
    }
    return false;
}

static bool domain_is_above(const struct landlock_domain *above, const struct landlock_domain *domain) {
    while (domain != NULL && domain->depth > above->depth)
        domain = domain->parent;
    return domain == above;
}

// ---- files --------------------------------------------------------------------

bool landlock_limits_files(void) {
    for (struct landlock_domain *d = in_force(); d != NULL; d = d->parent)
        if (d->rules.fs != 0)
            return true;
    return false;
}

// What each layer's rules give on the way from `path` up, by depth.
struct granted {
    uint32_t layer[LANDLOCK_MAX_LAYERS];
};

static void granted_by(struct granted *granted, struct mount *mount, ino_t ino) {
    for (struct landlock_domain *d = in_force(); d != NULL; d = d->parent) {
        for (size_t i = 0; i < d->rules.n_files; i++) {
            const struct file_rule *rule = &d->rules.files[i];
            if (rule->inode->mount == mount && rule->inode->number == ino)
                granted->layer[d->depth] |= rule->access;
        }
    }
}

static void granted_walk(struct granted *granted, const char *path) {
    char at[MAX_PATH], trimmed[MAX_PATH];
    snprintf(at, sizeof(at), "%s", path);
    for (;;) {
        strcpy(trimmed, at);
        struct mount *mount = find_mount_and_trim_path(trimmed);
        if (mount != NULL) {
            struct statbuf stat;
            if (mount->fs->stat(mount, trimmed, &stat) >= 0)
                granted_by(granted, mount, stat.inode);
            mount_release(mount);
        }
        char *slash = strrchr(at, '/');
        if (slash == NULL)
            break;
        *slash = '\0';
    }
}

// REFER is refused by a layer that handles any right about files, whether it
// names it or not.
static uint32_t rules_handled(const struct rules *rules) {
    return rules->fs != 0 ? rules->fs | LANDLOCK_FS_REFER_ : 0;
}

static uint32_t granted_by_all(const struct granted *granted) {
    uint32_t rights = LANDLOCK_FS_ALL_;
    for (struct landlock_domain *d = in_force(); d != NULL; d = d->parent)
        rights &= ~rules_handled(&d->rules) | granted->layer[d->depth];
    return rights;
}

uint32_t landlock_rights_at(const char *path) {
    if (!landlock_limits_files())
        return LANDLOCK_FS_ALL_;
    struct granted granted = {};
    granted_walk(&granted, path);
    return granted_by_all(&granted);
}

static void parent_of(const char *path, char *parent) {
    snprintf(parent, MAX_PATH, "%s", path);
    char *slash = strrchr(parent, '/');
    if (slash != NULL)
        *slash = '\0';
}

uint32_t landlock_rights_in_parent(const char *path) {
    if (!landlock_limits_files())
        return LANDLOCK_FS_ALL_;
    char parent[MAX_PATH];
    parent_of(path, parent);
    return landlock_rights_at(parent);
}

int landlock_check_parent(const char *path, uint32_t right) {
    return (landlock_rights_in_parent(path) & right) == right ? 0 : _EACCES;
}

static uint32_t right_to_make(mode_t_ mode) {
    switch (mode & S_IFMT) {
        case S_IFLNK: return LANDLOCK_FS_MAKE_SYM_;
        case S_IFDIR: return LANDLOCK_FS_MAKE_DIR_;
        case S_IFCHR: return LANDLOCK_FS_MAKE_CHAR_;
        case S_IFBLK: return LANDLOCK_FS_MAKE_BLOCK_;
        case S_IFIFO: return LANDLOCK_FS_MAKE_FIFO_;
        case S_IFSOCK: return LANDLOCK_FS_MAKE_SOCK_;
        default: return LANDLOCK_FS_MAKE_REG_;
    }
}

int landlock_check_make(const char *path, mode_t_ mode) {
    return landlock_check_parent(path, right_to_make(mode));
}

int landlock_check_open(uint32_t rights, mode_t_ mode, int flags) {
    if ((flags & O_PATH_) || rights == LANDLOCK_FS_ALL_)
        return 0;
    // chdir, chroot and the kernel's own opens; an exec is one and says so.
    if ((flags & O_NOACCESS_CHECK_) && !(flags & O_FOR_EXEC_))
        return 0;
    uint32_t need = 0;
    if (!(flags & O_WRONLY_))
        need |= S_ISDIR(mode) ? LANDLOCK_FS_READ_DIR_ : LANDLOCK_FS_READ_FILE_;
    if (flags & (O_WRONLY_ | O_RDWR_)) {
        if (S_ISDIR(mode))
            return 0;           // EISDIR, which the open says itself
        need |= LANDLOCK_FS_WRITE_FILE_;
    }
    if ((flags & O_TRUNC_) && S_ISREG(mode))
        need |= LANDLOCK_FS_TRUNCATE_;
    if (flags & O_FOR_EXEC_)
        need |= LANDLOCK_FS_EXECUTE_;
    return (rights & need) == need ? 0 : _EACCES;
}

// A file on no filesystem a caller can name: a pipe, a memfd, a socket.
static bool fd_is_nowhere(struct fd *fd) {
    return fd_is_opath_held(fd) || (!fd_is_opath_link(fd) && (fd->mount == NULL || is_adhoc_fd(fd)));
}

int landlock_check_reopen(struct fd *fd, int flags, uint32_t *rights) {
    *rights = LANDLOCK_FS_ALL_;
    if (!landlock_limits_files() || fd_is_nowhere(fd))
        return 0;
    // By the path it has, or had: the directories are what the rules name, and
    // the file's own inode is known whatever has its name now.
    char path[MAX_PATH];
    struct granted granted = {};
    if (generic_getpath(fd, path) < 0 || path[0] != '/')
        path[0] = '\0';
    struct statbuf stat;
    if (generic_fstat(fd, &stat) >= 0 && fd->mount != NULL && !fd_is_opath_link(fd))
        granted_by(&granted, fd->mount, stat.inode);
    if (!generic_path_names_fd(path, fd))
        parent_of(path, path);
    granted_walk(&granted, path);
    *rights = granted_by_all(&granted);
    return landlock_check_open(*rights, fd->type, flags);
}

void landlock_opened(struct fd *fd, uint32_t rights) {
    fd->landlock_no_truncate = !(rights & LANDLOCK_FS_TRUNCATE_);
    fd->landlock_no_ioctl = !(rights & LANDLOCK_FS_IOCTL_DEV_) &&
        (S_ISCHR(fd->type) || S_ISBLK(fd->type));
}

// Would a file that the rules on `from` restrict, as `child`, be allowed more
// under `to`? Layer by layer, each being its own set of rules.
static bool allows_more(const struct granted *child, const struct granted *to, bool is_dir) {
    uint32_t rights = is_dir ? LANDLOCK_FS_ALL_ : FILE_RIGHTS_;
    for (struct landlock_domain *d = in_force(); d != NULL; d = d->parent)
        if (to->layer[d->depth] & ~child->layer[d->depth] & rules_handled(&d->rules) & rights)
            return true;
    return false;
}

int landlock_check_refer(const char *src, const struct statbuf *src_stat, const char *dst,
        const struct statbuf *dst_there, bool removable, bool exchange) {
    if (!landlock_limits_files())
        return 0;
    // Exchanged, the second name's file is made in the first's directory.
    uint32_t in_src = exchange && dst_there != NULL ? right_to_make(dst_there->mode) : 0;
    uint32_t in_dst = right_to_make(src_stat->mode);
    if (removable) {
        in_src |= S_ISDIR(src_stat->mode) ? LANDLOCK_FS_REMOVE_DIR_ : LANDLOCK_FS_REMOVE_FILE_;
        if (dst_there != NULL)
            in_dst |= S_ISDIR(dst_there->mode) ? LANDLOCK_FS_REMOVE_DIR_ : LANDLOCK_FS_REMOVE_FILE_;
    }
    char src_dir[MAX_PATH], dst_dir[MAX_PATH];
    parent_of(src, src_dir);
    parent_of(dst, dst_dir);
    if (strcmp(src_dir, dst_dir) == 0)
        return (landlock_rights_at(src_dir) & (in_src | in_dst)) == (in_src | in_dst) ? 0 : _EACCES;

    struct granted src_at = {}, dst_at = {}, moved = {}, replaced = {};
    granted_walk(&src_at, src_dir);
    granted_walk(&dst_at, dst_dir);
    granted_walk(&moved, src);
    uint32_t rights_src = granted_by_all(&src_at), rights_dst = granted_by_all(&dst_at);
    if ((rights_src & in_src) != in_src || (rights_dst & in_dst) != in_dst)
        return _EACCES;
    if (!(rights_src & rights_dst & LANDLOCK_FS_REFER_) ||
            allows_more(&moved, &dst_at, S_ISDIR(src_stat->mode)))
        return _EXDEV;
    if (exchange && dst_there != NULL) {
        granted_walk(&replaced, dst);
        if (allows_more(&replaced, &src_at, S_ISDIR(dst_there->mode)))
            return _EXDEV;
    }
    return 0;
}

int landlock_check_mounting(void) {
    return landlock_limits_files() ? _EPERM : 0;
}

// Linux's is_masked_device_ioctl: these are the kernel's to answer, whatever
// the device is.
int landlock_check_ioctl(struct fd *fd, dword_t cmd) {
    if (!fd->landlock_no_ioctl)
        return 0;
    switch (cmd) {
        case 0x5421: case 0x5450: case 0x5451: case 0x5452: // FIONBIO, FIONCLEX, FIOCLEX, FIOASYNC
        case 0x5460:                                        // FIOQSIZE
        case 0x2:                                           // FIGETBSZ
        case 0xc0045877: case 0xc0045878:                   // FIFREEZE, FITHAW
        case 0xc020660b:                                    // FS_IOC_FIEMAP
        case 0x40049409: case 0x4020940d: case 0xc0189436:  // FICLONE, FICLONERANGE, FIDEDUPERANGE
        case 0x80111500: case 0x80811501:                   // FS_IOC_GETFSUUID, FS_IOC_GETFSSYSFSPATH
            return 0;
    }
    return _EACCES;
}

// ---- processes ------------------------------------------------------------------

bool landlock_may_be_traced(struct task *tracer, struct task *child) {
    struct landlock_domain *domain = restoring || tracer == NULL ? NULL : tracer->landlock;
    return domain == NULL || domain_is_above(domain, child->landlock);
}

bool landlock_may_trace(struct task *target) {
    return landlock_may_be_traced(current, target);
}

bool landlock_may_signal(struct task *target) {
    return target->tgid == current->tgid ||
        !domain_scoped_from(in_force(), target->landlock, SCOPE_SIGNAL_);
}

// ---- sockets --------------------------------------------------------------------

bool landlock_may_reach_abstract(struct landlock_domain *owner) {
    return !domain_scoped_from(in_force(), owner, SCOPE_ABSTRACT_UNIX_);
}

int landlock_check_tcp(int family, bool is_bind, const void *addr, size_t len) {
    uint32_t need = is_bind ? NET_BIND_TCP_ : NET_CONNECT_TCP_;
    bool handled = false;
    for (struct landlock_domain *d = in_force(); d != NULL; d = d->parent)
        handled |= (d->rules.net & need) != 0;
    if (!handled)
        return 0;
    uint16_t to, port;
    if (len < sizeof(to))
        return _EINVAL;
    memcpy(&to, addr, sizeof(to));
    if (to == AF_UNSPEC && !is_bind)
        return 0;                       // to let go of a connection
    if (to != AF_UNSPEC && to != AF_INET_ && to != AF_INET6_)
        return 0;                       // the socket refuses it itself
    // Both have the port after the family. An IPv6 address may leave out its
    // scope (RFC 2133).
    if (len < (to == AF_INET6_ ? 24u : 16u))
        return _EINVAL;
    memcpy(&port, (const char *) addr + 2, sizeof(port));
    if (to == AF_UNSPEC) {
        // Linux takes AF_UNSPEC for AF_INET where the address is no address.
        uint32_t in;
        memcpy(&in, (const char *) addr + 4, sizeof(in));
        if (family != AF_INET_ || in != 0)
            return _EAFNOSUPPORT;
    } else if (to != family) {
        return _EINVAL;
    }
    port = ntohs(port);
    for (struct landlock_domain *d = in_force(); d != NULL; d = d->parent) {
        bool allowed = !(d->rules.net & need);
        for (size_t i = 0; !allowed && i < d->rules.n_ports; i++)
            allowed = d->rules.ports[i].port == port && (d->rules.ports[i].access & need);
        if (!allowed)
            return _EACCES;
    }
    return 0;
}

// ---- system calls ---------------------------------------------------------------

static ssize_t ruleset_read(struct fd *UNUSED(fd), void *UNUSED(buf), size_t UNUSED(size)) {
    return _EINVAL;
}
static ssize_t ruleset_write(struct fd *UNUSED(fd), const void *UNUSED(buf), size_t UNUSED(size)) {
    return _EINVAL;
}
static int ruleset_close(struct fd *fd) {
    struct ruleset *ruleset = fd->data;
    if (ruleset != NULL) {
        rules_free(&ruleset->rules);
        free(ruleset);
    }
    return 0;
}
static const struct fd_ops ruleset_ops = {
    .name = "landlock-ruleset",
    .anon_inode_class = "[landlock-ruleset]",
    .read = ruleset_read,
    .write = ruleset_write,
    .close = ruleset_close,
};

static struct fd *ruleset_fd_new(struct ruleset **ruleset_out) {
    struct ruleset *ruleset = calloc(1, sizeof(*ruleset));
    if (ruleset == NULL)
        return NULL;
    lock_init(&ruleset->lock, "landlock_ruleset\0");
    struct fd *fd = adhoc_fd_create(&ruleset_ops);
    if (fd == NULL) {
        free(ruleset);
        return NULL;
    }
    fd->data = ruleset;
    fd->flags = O_RDWR_;
    *ruleset_out = ruleset;
    return fd;
}

int_t sys_landlock_create_ruleset(guest_addr_t attr_addr, qword_t size, dword_t flags) {
    STRACE("landlock_create_ruleset(%#llx, %llu, %#x)", (unsigned long long) attr_addr,
            (unsigned long long) size, flags);
    if (flags != 0) {
        if (attr_addr != 0 || size != 0)
            return _EINVAL;
        if (flags == CREATE_RULESET_VERSION_)
            return LANDLOCK_ABI_VERSION;
        if (flags == CREATE_RULESET_ERRATA_)
            return LANDLOCK_ERRATA;
        return _EINVAL;
    }
    struct { qword_t fs, net, scoped; } attr = {};
    int err = user_read_struct(attr_addr, &attr, sizeof(attr), sizeof(attr.fs), size);
    if (err < 0)
        return err;
    if ((attr.fs & ~(qword_t) LANDLOCK_FS_ALL_) || (attr.net & ~(qword_t) NET_ALL_) ||
            (attr.scoped & ~(qword_t) SCOPE_ALL_))
        return _EINVAL;
    if (attr.fs == 0 && attr.net == 0 && attr.scoped == 0)
        return _ENOMSG;
    struct ruleset *ruleset;
    struct fd *fd = ruleset_fd_new(&ruleset);
    if (fd == NULL)
        return _ENOMEM;
    ruleset->rules = (struct rules) {
        .fs = (uint32_t) attr.fs, .net = (uint32_t) attr.net, .scoped = (uint32_t) attr.scoped,
    };
    return f_install(fd, O_CLOEXEC_);
}

// The ruleset behind a descriptor, with a reference on the descriptor.
static int ruleset_get(fd_t f, struct fd **fd_out) {
    struct fd *fd = f_get_retain(f);
    if (fd == NULL)
        return _EBADF;
    if (fd->ops != &ruleset_ops) {
        bool only_a_path = fd_is_opath_link(fd) || (fd_getflags(fd) & O_PATH_);
        fd_close(fd);
        return only_a_path ? _EBADF : _EBADFD;
    }
    *fd_out = fd;
    return 0;
}

static int add_path_rule(struct ruleset *ruleset, guest_addr_t attr_addr) {
    struct { qword_t access; sdword_t fd; } __attribute__((packed)) attr;
    if (user_get(attr_addr, attr))
        return _EFAULT;
    if (attr.access == 0)
        return _ENOMSG;
    if (attr.access & ~(qword_t) ruleset->rules.fs)
        return _EINVAL;
    struct fd *fd = f_get_retain(attr.fd);
    if (fd == NULL)
        return _EBADF;
    int err = _EBADFD;
    struct statbuf stat;
    if (!fd_is_nowhere(fd) && (err = generic_fstat(fd, &stat)) >= 0) {
        if (!S_ISDIR(stat.mode) && (attr.access & ~(qword_t) FILE_RIGHTS_)) {
            err = _EINVAL;
        } else {
            struct mount *mount = fd_is_opath_link(fd) ? fd->opath_link.mount : fd->mount;
            lock(&ruleset->lock, 0);
            err = rules_add_file(&ruleset->rules, mount, stat.inode, (uint32_t) attr.access);
            unlock(&ruleset->lock);
        }
    }
    fd_close(fd);
    return err;
}

static int add_port_rule(struct ruleset *ruleset, guest_addr_t attr_addr) {
    struct { qword_t access, port; } attr;
    if (user_get(attr_addr, attr))
        return _EFAULT;
    if (attr.access == 0)
        return _ENOMSG;
    if ((attr.access & ~(qword_t) ruleset->rules.net) || attr.port > UINT16_MAX)
        return _EINVAL;
    lock(&ruleset->lock, 0);
    int err = rules_add_port(&ruleset->rules, (uint16_t) attr.port, (uint32_t) attr.access);
    unlock(&ruleset->lock);
    return err;
}

int_t sys_landlock_add_rule(fd_t ruleset_fd, dword_t type, guest_addr_t attr_addr, dword_t flags) {
    STRACE("landlock_add_rule(%d, %u, %#llx, %#x)", ruleset_fd, type,
            (unsigned long long) attr_addr, flags);
    if (flags != 0)
        return _EINVAL;
    struct fd *fd;
    int err = ruleset_get(ruleset_fd, &fd);
    if (err < 0)
        return err;
    if (type == RULE_PATH_BENEATH_)
        err = add_path_rule(fd->data, attr_addr);
    else if (type == RULE_NET_PORT_)
        err = add_port_rule(fd->data, attr_addr);
    else
        err = _EINVAL;
    fd_close(fd);
    return err;
}

int_t sys_landlock_restrict_self(fd_t ruleset_fd, dword_t flags) {
    STRACE("landlock_restrict_self(%d, %#x)", ruleset_fd, flags);
    if (!current->no_new_privs && !ns_capable(current_user_ns(), CAP_SYS_ADMIN_))
        return _EPERM;
    if (flags & ~RESTRICT_SELF_LOG_ALL_)
        return _EINVAL;
    // There is no audit log, so what to leave out of it needs no remembering.
    if (ruleset_fd == -1 && flags == RESTRICT_SELF_LOG_SUBDOMAINS_OFF_)
        return 0;
    struct fd *fd;
    int err = ruleset_get(ruleset_fd, &fd);
    if (err < 0)
        return err;
    struct landlock_domain *old = current->landlock;
    if (old != NULL && old->depth + 1 >= LANDLOCK_MAX_LAYERS) {
        err = _E2BIG;
    } else {
        struct ruleset *ruleset = fd->data;
        lock(&ruleset->lock, 0);
        // The thread's reference on the old layer is the new one's.
        struct landlock_domain *domain = domain_new(old, &ruleset->rules);
        unlock(&ruleset->lock);
        if (domain != NULL)
            __atomic_store_n(&current->landlock, domain, __ATOMIC_RELEASE);
        else
            err = _ENOMEM;
    }
    fd_close(fd);
    return err;
}

int_t sys_landlock_create_ruleset32(addr_t attr_addr, dword_t size, dword_t flags) {
    return sys_landlock_create_ruleset(attr_addr, size, flags);
}
int_t sys_landlock_add_rule32(fd_t ruleset_fd, dword_t type, addr_t attr_addr, dword_t flags) {
    return sys_landlock_add_rule(ruleset_fd, type, attr_addr, flags);
}

// ---- checkpoint -----------------------------------------------------------------
//
// A block of layers, the first one first. A rule's inode is written as the point
// its mount is at and its number there: the same root comes back with the same
// numbers, and a mount the image carries has its inodes back as they were.

struct ckpt_layer {
    uint64_t id;                    // which layer: the same in every task's block
    uint32_t fs, net, scoped;
    uint32_t n_files, n_ports;
    uint32_t reserved;
};
struct ckpt_file {
    uint64_t inode;
    uint32_t access;
    uint32_t point_len;             // and that many bytes follow
};

struct block {
    char *data;
    size_t len, cap;
    bool failed;
};
static void block_put(struct block *block, const void *data, size_t len) {
    if (block->failed || len == 0)
        return;
    if (block->len + len > block->cap) {
        size_t cap = (block->len + len) * 2;
        char *grown = realloc(block->data, cap);
        if (grown == NULL) {
            block->failed = true;
            return;
        }
        block->data = grown;
        block->cap = cap;
    }
    memcpy(block->data + block->len, data, len);
    block->len += len;
}
static bool block_take(struct block *block, void *data, size_t len) {
    if (len > block->len)
        return false;
    memcpy(data, block->data, len);
    block->data += len;
    block->len -= len;
    return true;
}

static void rules_export(struct block *block, const struct rules *rules, uint64_t id) {
    struct ckpt_layer layer = {
        .id = id, .fs = rules->fs, .net = rules->net, .scoped = rules->scoped,
        .n_files = (uint32_t) rules->n_files, .n_ports = (uint32_t) rules->n_ports,
    };
    block_put(block, &layer, sizeof(layer));
    for (size_t i = 0; i < rules->n_files; i++) {
        const char *point = rules->files[i].inode->mount->point;
        struct ckpt_file file = {
            .inode = rules->files[i].inode->number, .access = rules->files[i].access,
            .point_len = (uint32_t) strlen(point),
        };
        block_put(block, &file, sizeof(file));
        block_put(block, point, file.point_len);
    }
    block_put(block, rules->ports, rules->n_ports * sizeof(*rules->ports));
}

static int rules_import(struct block *block, struct rules *rules, uint64_t *id) {
    struct ckpt_layer layer;
    *rules = (struct rules) {};
    if (!block_take(block, &layer, sizeof(layer)))
        return _EINVAL;
    *id = layer.id;
    rules->fs = layer.fs & LANDLOCK_FS_ALL_;
    rules->net = layer.net & NET_ALL_;
    rules->scoped = layer.scoped & SCOPE_ALL_;
    for (uint32_t i = 0; i < layer.n_files; i++) {
        struct ckpt_file file;
        char point[MAX_PATH];
        if (!block_take(block, &file, sizeof(file)) || file.point_len >= sizeof(point) ||
                !block_take(block, point, file.point_len))
            return _EINVAL;
        point[file.point_len] = '\0';
        // A mount that did not come back has no files to allow anything on.
        struct mount *mount = find_mount_and_trim_path(point);
        if (mount == NULL)
            continue;
        int err = point[0] == '\0' ? rules_add_file(rules, mount, file.inode, file.access) : 0;
        mount_release(mount);
        if (err < 0)
            return err;
    }
    for (uint32_t i = 0; i < layer.n_ports; i++) {
        struct port_rule port;
        if (!block_take(block, &port, sizeof(port)))
            return _EINVAL;
        int err = rules_add_port(rules, port.port, port.access);
        if (err < 0)
            return err;
    }
    return 0;
}

void *landlock_ckpt_export(struct landlock_domain *domain, size_t *len) {
    struct block block = {};
    unsigned layers = domain != NULL ? domain->depth + 1 : 0;
    for (unsigned depth = 0; depth < layers; depth++) {
        struct landlock_domain *d = domain;
        while (d->depth != depth)
            d = d->parent;
        rules_export(&block, &d->rules, (uint64_t) (uintptr_t) d);
    }
    if (block.failed) {
        free(block.data);
        block = (struct block) {};
    }
    *len = block.len;
    return block.data;
}

// The layers the restore has made, by the number each had, one reference held.
static struct { uint64_t id; struct landlock_domain *domain; } *imported;
static size_t n_imported;

int landlock_ckpt_import(const void *data, size_t len, struct landlock_domain **out) {
    struct block block = {.data = (char *) data, .len = len};
    struct landlock_domain *domain = NULL;
    int err = 0;
    while (err == 0 && block.len != 0) {
        struct rules rules;
        uint64_t id;
        err = rules_import(&block, &rules, &id);
        struct landlock_domain *made = NULL;
        for (size_t i = 0; err == 0 && i < n_imported; i++)
            if (imported[i].id == id && imported[i].domain->parent == domain)
                made = landlock_retain(imported[i].domain);
        if (err == 0 && made != NULL) {
            landlock_release(domain);   // which `made` has one on already
            domain = made;
        } else if (err == 0) {
            void *grown = realloc(imported, (n_imported + 1) * sizeof(*imported));
            if (grown != NULL)
                imported = grown;
            if (domain != NULL && domain->depth + 1 >= LANDLOCK_MAX_LAYERS)
                err = _EINVAL;
            else if (grown == NULL || (made = domain_new(domain, &rules)) == NULL)
                err = _ENOMEM;
            if (err == 0) {
                domain = made;
                imported[n_imported].id = id;
                imported[n_imported++].domain = landlock_retain(made);
            }
        }
        rules_free(&rules);
    }
    if (err < 0) {
        landlock_release(domain);
        return err;
    }
    *out = domain;
    restoring = true;
    return 0;
}

void landlock_ckpt_done(void) {
    for (size_t i = 0; i < n_imported; i++)
        landlock_release(imported[i].domain);
    free(imported);
    imported = NULL;
    n_imported = 0;
    restoring = false;
}

bool landlock_ruleset_fd_is(struct fd *fd) {
    return fd->ops == &ruleset_ops;
}

void *landlock_ruleset_ckpt_describe(struct fd *fd, size_t *len) {
    struct ruleset *ruleset = fd->data;
    struct block block = {};
    lock(&ruleset->lock, 0);
    rules_export(&block, &ruleset->rules, 0);
    unlock(&ruleset->lock);
    if (block.failed) {
        free(block.data);
        return NULL;
    }
    *len = block.len;
    return block.data;
}

struct fd *landlock_ruleset_ckpt_new(const void *data, size_t len) {
    struct ruleset *ruleset;
    struct fd *fd = ruleset_fd_new(&ruleset);
    if (fd == NULL)
        return NULL;
    struct block block = {.data = (char *) data, .len = len};
    uint64_t id;
    if (rules_import(&block, &ruleset->rules, &id) < 0) {
        fd_close(fd);
        return NULL;
    }
    return fd;
}
