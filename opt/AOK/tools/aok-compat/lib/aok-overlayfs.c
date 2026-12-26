// Raw FUSE 7.31 overlayfs daemon for AOK-Workstation. No libfuse dependency.
// Used as a rootfs-installable fallback when the AOK kernel has not been
// rebuilt with the native overlayfs patch. Speaks only the opcodes AOK's
// fs/fuse.c implements, and never claims an operation it cannot perform.
#define _GNU_SOURCE
#include "overlay_opts.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/vfs.h>
#include <unistd.h>

#define FUSE_ROOT_ID 1
#define FUSE_LOOKUP 1
#define FUSE_FORGET 2
#define FUSE_GETATTR 3
#define FUSE_SETATTR 4
#define FUSE_READLINK 5
#define FUSE_SYMLINK 6
#define FUSE_MKNOD 8
#define FUSE_MKDIR 9
#define FUSE_UNLINK 10
#define FUSE_RMDIR 11
#define FUSE_RENAME 12
#define FUSE_LINK 13
#define FUSE_OPEN 14
#define FUSE_READ 15
#define FUSE_WRITE 16
#define FUSE_STATFS 17
#define FUSE_RELEASE 18
#define FUSE_FSYNC 20
#define FUSE_FLUSH 25
#define FUSE_INIT 26
#define FUSE_OPENDIR 27
#define FUSE_READDIR 28
#define FUSE_RELEASEDIR 29
#define FUSE_FSYNCDIR 30
#define FUSE_CREATE 35
#define FUSE_INTERRUPT 36
#define FUSE_DESTROY 38

#define FATTR_MODE (1 << 0)
#define FATTR_UID (1 << 1)
#define FATTR_GID (1 << 2)
#define FATTR_SIZE (1 << 3)
#define FATTR_ATIME (1 << 4)
#define FATTR_MTIME (1 << 5)

#define OVL_WH_PREFIX ".wh."
#define OVL_OPAQUE ".wh..wh..opq"
#define MAX_PATH 4096

struct fuse_in_header { uint32_t len, opcode; uint64_t unique, nodeid; uint32_t uid, gid, pid, padding; };
struct fuse_out_header { uint32_t len; int32_t error; uint64_t unique; };
struct fuse_wire_attr {
    uint64_t ino, size, blocks, atime, mtime, ctime;
    uint32_t atimensec, mtimensec, ctimensec, mode, nlink, uid, gid, rdev, blksize, padding;
};
struct fuse_entry_out {
    uint64_t nodeid, generation, entry_valid, attr_valid;
    uint32_t entry_valid_nsec, attr_valid_nsec;
    struct fuse_wire_attr attr;
};
struct fuse_attr_out { uint64_t attr_valid; uint32_t attr_valid_nsec, dummy; struct fuse_wire_attr attr; };
struct fuse_init_in { uint32_t major, minor, max_readahead, flags; };
struct fuse_init_out {
    uint32_t major, minor, max_readahead, flags;
    uint16_t max_background, congestion_threshold;
    uint32_t max_write, time_gran;
    uint16_t max_pages, map_alignment;
    uint32_t unused[8];
};
struct fuse_setattr_in {
    uint32_t valid, padding; uint64_t fh, size, lock_owner;
    uint64_t atime, mtime, ctime;
    uint32_t atimensec, mtimensec, ctimensec, mode, unused4, uid, gid, unused5;
};
struct fuse_open_in { uint32_t flags, open_flags; };
struct fuse_open_out { uint64_t fh; uint32_t open_flags, padding; };
struct fuse_create_in { uint32_t flags, mode, umask, padding; };
struct fuse_read_in { uint64_t fh, offset; uint32_t size, read_flags; uint64_t lock_owner; uint32_t flags, padding; };
struct fuse_write_in { uint64_t fh, offset; uint32_t size, write_flags; uint64_t lock_owner; uint32_t flags, padding; };
struct fuse_write_out { uint32_t size, padding; };
struct fuse_mkdir_in { uint32_t mode, umask; };
struct fuse_mknod_in { uint32_t mode, rdev, umask, padding; };
struct fuse_rename_in { uint64_t newdir; };
struct fuse_link_in { uint64_t oldnodeid; };
struct fuse_kstatfs {
    uint64_t blocks, bfree, bavail, files, ffree;
    uint32_t bsize, namelen, frsize, padding, spare[6];
};
struct fuse_statfs_out { struct fuse_kstatfs st; };
struct fuse_dirent { uint64_t ino, off; uint32_t namelen, type; };

struct node { char *path; uint64_t nlookup; };
static struct node *nodes;
static unsigned nnodes, cap_nodes;
static struct aok_ov_opts cfg;
static int fuse_fd = -1;
static uint8_t read_buf[256 * 1024];

static int node_add(const char *path) {
    if (path[0] == '\0')
        return FUSE_ROOT_ID;
    for (unsigned i = 1; i < nnodes; i++)
        if (nodes[i].path != NULL && strcmp(nodes[i].path, path) == 0)
            return (int) (i + 1);
    if (nnodes == cap_nodes) {
        unsigned cap = cap_nodes == 0 ? 64 : cap_nodes * 2;
        struct node *p = realloc(nodes, cap * sizeof(*p));
        if (p == NULL) return -ENOMEM;
        memset(p + cap_nodes, 0, (cap - cap_nodes) * sizeof(*p));
        nodes = p;
        cap_nodes = cap;
    }
    unsigned slot = nnodes++;
    nodes[slot].path = strdup(path);
    if (nodes[slot].path == NULL) return -ENOMEM;
    return (int) (slot + 1);
}

static const char *node_path(uint64_t nodeid) {
    if (nodeid == FUSE_ROOT_ID) return "";
    unsigned slot = (unsigned) (nodeid - 1);
    return slot < nnodes && nodes[slot].path != NULL ? nodes[slot].path : NULL;
}

static void node_unref(uint64_t nodeid, uint64_t count) {
    if (nodeid == FUSE_ROOT_ID) return;
    unsigned slot = (unsigned) (nodeid - 1);
    if (slot >= nnodes || nodes[slot].path == NULL) return;
    if (count >= nodes[slot].nlookup) {
        free(nodes[slot].path);
        nodes[slot].path = NULL;
        nodes[slot].nlookup = 0;
    } else nodes[slot].nlookup -= count;
}

static int join_path(const char *dir, const char *rel, char *out, size_t cap) {
    int n = snprintf(out, cap, "%s%s%s", dir, rel[0] != '\0' ? "/" : "", rel);
    return n < 0 || (size_t) n >= cap ? -ENAMETOOLONG : 0;
}

static int layer_path(unsigned layer, const char *rel, char *out, size_t cap) {
    if (layer == 0 && cfg.upper != NULL)
        return join_path(cfg.upper, rel, out, cap);
    unsigned idx = (layer == 0 && cfg.upper == NULL) ? 0 : (cfg.upper != NULL ? layer - 1 : layer);
    if (idx >= (unsigned) cfg.nlower) return -ENOENT;
    return join_path(cfg.lower[idx], rel, out, cap);
}

static bool is_whiteout(const struct stat *st) {
    return S_ISCHR(st->st_mode) && major(st->st_rdev) == 0 && minor(st->st_rdev) == 0;
}

static bool wh_marker_present(const char *rel) {
    if (cfg.upper == NULL) return false;
    const char *slash = strrchr(rel, '/');
    char parent[MAX_PATH], marker[MAX_PATH];
    size_t plen = slash != NULL ? (size_t) (slash - rel) : 0;
    memcpy(parent, rel, plen);
    parent[plen] = '\0';
    if (join_path(cfg.upper, parent, marker, sizeof(marker)) < 0) return false;
    char full[MAX_PATH];
    if (join_path(marker, OVL_WH_PREFIX, full, sizeof(full)) < 0) return false;
    size_t n = strlen(full);
    const char *leaf = slash != NULL ? slash + 1 : rel;
    if (n + strlen(leaf) >= sizeof(full)) return false;
    strcpy(full + n, leaf);
    struct stat st;
    return lstat(full, &st) == 0;
}

static bool is_opaque(const char *rel) {
    if (cfg.upper == NULL) return false;
    char dir[MAX_PATH], marker[MAX_PATH];
    if (join_path(cfg.upper, rel, dir, sizeof(dir)) < 0 ||
            join_path(dir, OVL_OPAQUE, marker, sizeof(marker)) < 0)
        return false;
    struct stat st;
    return lstat(marker, &st) == 0;
}

static int resolve(const char *rel, struct stat *st, unsigned *layer) {
    if (rel[0] == '\0') {
        const char *base = cfg.upper != NULL ? cfg.upper : cfg.lower[0];
        if (stat(base, st) == 0) { *layer = cfg.upper != NULL ? 0 : 1; return 0; }
        return -errno;
    }
    unsigned layers = cfg.upper != NULL ? cfg.nlower + 1 : cfg.nlower;
    for (unsigned i = 0; i < layers; i++) {
        if (i > 0 && wh_marker_present(rel)) return -ENOENT;
        char p[MAX_PATH];
        if (layer_path(i, rel, p, sizeof(p)) < 0) continue;
        if (lstat(p, st) == 0) {
            if (is_whiteout(st)) return -ENOENT;
            *layer = i;
            return 0;
        }
        if (errno != ENOENT) return -errno;
        const char *slash = strrchr(rel, '/');
        char parent[MAX_PATH];
        size_t plen = slash != NULL ? (size_t) (slash - rel) : 0;
        memcpy(parent, rel, plen);
        parent[plen] = '\0';
        if (is_opaque(parent)) break;
    }
    return -ENOENT;
}

static void copy_meta(const char *dst, const struct stat *st) {
    chmod(dst, st->st_mode & 07777);
    chown(dst, st->st_uid, st->st_gid);
    struct timespec ts[2] = { st->st_atim, st->st_mtim };
    utimensat(AT_FDCWD, dst, ts, AT_SYMLINK_NOFOLLOW);
}

static int copy_up(const char *rel, unsigned *layer_out) {
    if (cfg.upper == NULL) return -EROFS;
    char up[MAX_PATH];
    int err = join_path(cfg.upper, rel, up, sizeof(up));
    if (err < 0) return err;
    struct stat ust;
    if (lstat(up, &ust) == 0 && !is_whiteout(&ust)) { *layer_out = 0; return 0; }
    unsigned src_layer = 0;
    struct stat st;
    err = resolve(rel, &st, &src_layer);
    if (err < 0) return err;
    if (src_layer == 0) { *layer_out = 0; return 0; }
    const char *slash = strrchr(rel, '/');
    if (slash != NULL) {
        char parent[MAX_PATH];
        size_t plen = (size_t) (slash - rel);
        memcpy(parent, rel, plen);
        parent[plen] = '\0';
        unsigned dummy;
        err = copy_up(parent, &dummy);
        if (err < 0) return err;
    }
    char sp[MAX_PATH];
    err = layer_path(src_layer, rel, sp, sizeof(sp));
    if (err < 0) return err;
    if (S_ISDIR(st.st_mode)) {
        if (mkdir(up, st.st_mode & 07777) < 0 && errno != EEXIST) return -errno;
        char marker[MAX_PATH];
        if (join_path(up, OVL_OPAQUE, marker, sizeof(marker)) == 0) {
            int fd = open(marker, O_CREAT | O_WRONLY | O_TRUNC, 0644);
            if (fd >= 0) close(fd);
        }
    } else if (S_ISLNK(st.st_mode)) {
        char target[MAX_PATH];
        ssize_t n = readlink(sp, target, sizeof(target) - 1);
        if (n < 0) return -errno;
        target[n] = '\0';
        if (symlink(target, up) < 0 && errno != EEXIST) return -errno;
    } else if (S_ISREG(st.st_mode)) {
        int s = open(sp, O_RDONLY);
        if (s < 0) return -errno;
        int d = open(up, O_CREAT | O_EXCL | O_WRONLY, st.st_mode & 07777);
        if (d < 0) { int e = errno; close(s); return -e; }
        char buf[65536];
        for (;;) {
            ssize_t n = read(s, buf, sizeof(buf));
            if (n <= 0) { err = n == 0 ? 0 : -errno; break; }
            ssize_t w = write(d, buf, (size_t) n);
            if (w != n) { err = w < 0 ? -errno : -EIO; break; }
        }
        close(d);
        close(s);
        if (err < 0) return err;
    } else {
        if (mknod(up, st.st_mode, st.st_rdev) < 0 && errno != EEXIST) return -errno;
    }
    copy_meta(up, &st);
    *layer_out = 0;
    return 0;
}

static int whiteout(const char *rel) {
    if (cfg.upper == NULL) return -EROFS;
    char up[MAX_PATH];
    int err = join_path(cfg.upper, rel, up, sizeof(up));
    if (err < 0) return err;
    if (mknod(up, S_IFCHR | 0, makedev(0, 0)) == 0) return 0;
    const char *slash = strrchr(rel, '/');
    char parent[MAX_PATH], leaf[MAX_PATH], dir[MAX_PATH], full[MAX_PATH];
    size_t plen = slash != NULL ? (size_t) (slash - rel) : 0;
    memcpy(parent, rel, plen);
    parent[plen] = '\0';
    snprintf(leaf, sizeof(leaf), "%s%s", OVL_WH_PREFIX, slash != NULL ? slash + 1 : rel);
    if (join_path(cfg.upper, parent, dir, sizeof(dir)) < 0 ||
            join_path(dir, leaf, full, sizeof(full)) < 0)
        return -ENAMETOOLONG;
    int fd = open(full, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0) return -errno;
    close(fd);
    return 0;
}

static void wire_attr(const struct stat *st, struct fuse_wire_attr *a) {
    memset(a, 0, sizeof(*a));
    a->ino = st->st_ino;
    a->size = st->st_size;
    a->blocks = st->st_blocks;
    a->atime = st->st_atim.tv_sec;
    a->mtime = st->st_mtim.tv_sec;
    a->ctime = st->st_ctim.tv_sec;
    a->atimensec = st->st_atim.tv_nsec;
    a->mtimensec = st->st_mtim.tv_nsec;
    a->ctimensec = st->st_ctim.tv_nsec;
    a->mode = st->st_mode;
    a->nlink = st->st_nlink;
    a->uid = st->st_uid;
    a->gid = st->st_gid;
    a->rdev = st->st_rdev;
    a->blksize = 4096;
}

static void send_reply(uint64_t unique, int err, const void *data, size_t len) {
    if (fuse_fd < 0) return;
    if (err < 0) { data = NULL; len = 0; }
    static uint8_t out_buf[256 * 1024 + 64];
    struct fuse_out_header h = { .len = (uint32_t) (sizeof(h) + len), .error = err, .unique = unique };
    memcpy(out_buf, &h, sizeof(h));
    if (len != 0)
        memcpy(out_buf + sizeof(h), data, len);
    size_t total = sizeof(h) + len, done = 0;
    while (done < total) {
        ssize_t n = write(fuse_fd, out_buf + done, total - done);
        if (n < 0) { if (errno == EINTR) continue; break; }
        if (n == 0) break;
        done += (size_t) n;
    }
}

static void handle(uint64_t unique, uint32_t opcode, uint64_t nodeid, const void *body, size_t blen) {
    const char *rel = node_path(nodeid);
    if (rel == NULL) { send_reply(unique, -ENOENT, NULL, 0); return; }
    struct stat st;
    unsigned layer = 0;
    char p[MAX_PATH];
    int err;

    switch (opcode) {
        case FUSE_INIT: {
            if (blen < sizeof(struct fuse_init_in)) { send_reply(unique, -EINVAL, NULL, 0); return; }
            const struct fuse_init_in *in = body;
            struct fuse_init_out out = {
                .major = 7, .minor = 31,
                .max_readahead = in->max_readahead,
                .max_write = 128 * 1024,
                .time_gran = 1,
            };
            send_reply(unique, 0, &out, sizeof(out));
            return;
        }
        case FUSE_FORGET: {
            uint64_t n = 1;
            if (blen >= sizeof(n)) memcpy(&n, body, sizeof(n));
            node_unref(nodeid, n);
            return; // no reply
        }
        case FUSE_INTERRUPT:
        case FUSE_DESTROY:
            return; // no reply
        case FUSE_LOOKUP: {
            const char *name = body;
            if (blen == 0 || name[blen - 1] != '\0') { send_reply(unique, -EINVAL, NULL, 0); return; }
            char child[MAX_PATH];
            if (join_path(rel, name, child, sizeof(child)) < 0) { send_reply(unique, -ENAMETOOLONG, NULL, 0); return; }
            err = resolve(child, &st, &layer);
            if (err < 0) { send_reply(unique, err, NULL, 0); return; }
            int id = node_add(child);
            if (id < 0) { send_reply(unique, id, NULL, 0); return; }
            nodes[id - 1].nlookup++;
            struct fuse_entry_out out = { .nodeid = (uint64_t) id, .generation = 1, .entry_valid = 1 };
            wire_attr(&st, &out.attr);
            send_reply(unique, 0, &out, sizeof(out));
            return;
        }
        case FUSE_GETATTR:
            err = resolve(rel, &st, &layer);
            if (err == 0) {
                struct fuse_attr_out out = { .attr_valid = 1 };
                wire_attr(&st, &out.attr);
                send_reply(unique, 0, &out, sizeof(out));
            } else send_reply(unique, err, NULL, 0);
            return;
        case FUSE_READLINK:
            err = resolve(rel, &st, &layer);
            if (err == 0) {
                err = layer_path(layer, rel, p, sizeof(p));
                if (err == 0) {
                    ssize_t n = readlink(p, (char *) read_buf, sizeof(read_buf) - 1);
                    if (n < 0) err = -errno;
                    else { read_buf[n] = '\0'; send_reply(unique, 0, read_buf, (size_t) n); return; }
                }
            }
            send_reply(unique, err, NULL, 0);
            return;
        case FUSE_SETATTR: {
            if (blen < sizeof(struct fuse_setattr_in)) { send_reply(unique, -EINVAL, NULL, 0); return; }
            const struct fuse_setattr_in *in = body;
            err = copy_up(rel, &layer);
            if (err == 0) {
                err = layer_path(0, rel, p, sizeof(p));
                if (err == 0) {
                    if (in->valid & FATTR_MODE) err = chmod(p, in->mode & 07777) < 0 ? -errno : 0;
                    if (err == 0 && (in->valid & (FATTR_UID | FATTR_GID))) {
                        uid_t u = (in->valid & FATTR_UID) ? in->uid : (uid_t) -1;
                        gid_t g = (in->valid & FATTR_GID) ? in->gid : (gid_t) -1;
                        err = chown(p, u, g) < 0 ? -errno : 0;
                    }
                    if (err == 0 && (in->valid & FATTR_SIZE))
                        err = truncate(p, (off_t) in->size) < 0 ? -errno : 0;
                    if (err == 0 && (in->valid & (FATTR_ATIME | FATTR_MTIME))) {
                        struct timespec ts[2];
                        ts[0] = (in->valid & FATTR_ATIME) ?
                            (struct timespec) { (time_t) in->atime, (long) in->atimensec } :
                            (struct timespec) { 0, UTIME_OMIT };
                        ts[1] = (in->valid & FATTR_MTIME) ?
                            (struct timespec) { (time_t) in->mtime, (long) in->mtimensec } :
                            (struct timespec) { 0, UTIME_OMIT };
                        err = utimensat(AT_FDCWD, p, ts, AT_SYMLINK_NOFOLLOW) < 0 ? -errno : 0;
                    }
                    if (err == 0) {
                        lstat(p, &st);
                        struct fuse_attr_out out = { .attr_valid = 1 };
                        wire_attr(&st, &out.attr);
                        send_reply(unique, 0, &out, sizeof(out));
                        return;
                    }
                }
            }
            send_reply(unique, err, NULL, 0);
            return;
        }
        case FUSE_MKDIR: {
            if (blen < sizeof(struct fuse_mkdir_in)) { send_reply(unique, -EINVAL, NULL, 0); return; }
            const char *name = (const char *) body + sizeof(struct fuse_mkdir_in);
            if (cfg.upper == NULL) { send_reply(unique, -EROFS, NULL, 0); return; }
            char child[MAX_PATH], up[MAX_PATH];
            if (join_path(rel, name, child, sizeof(child)) < 0 ||
                    join_path(cfg.upper, rel, p, sizeof(p)) < 0 ||
                    join_path(p, name, up, sizeof(up)) < 0) { send_reply(unique, -ENAMETOOLONG, NULL, 0); return; }
            struct stat cst;
            unsigned clayer, dummy;
            if (resolve(child, &cst, &clayer) == 0) { send_reply(unique, -EEXIST, NULL, 0); return; }
            err = copy_up(rel, &dummy);
            if (err == 0) err = mkdir(up, ((const struct fuse_mkdir_in *) body)->mode & 07777) < 0 ? -errno : 0;
            if (err == 0) {
                int id = node_add(child);
                nodes[id - 1].nlookup++;
                lstat(up, &st);
                struct fuse_entry_out out = { .nodeid = (uint64_t) id, .generation = 1, .entry_valid = 1 };
                wire_attr(&st, &out.attr);
                send_reply(unique, 0, &out, sizeof(out));
            } else send_reply(unique, err, NULL, 0);
            return;
        }
        case FUSE_MKNOD:
        case FUSE_CREATE: {
            const char *name;
            uint32_t mode = 0644, rdev = 0, flags = 0;
            if (opcode == FUSE_MKNOD) {
                if (blen < sizeof(struct fuse_mknod_in)) { send_reply(unique, -EINVAL, NULL, 0); return; }
                const struct fuse_mknod_in *in = body;
                mode = in->mode; rdev = in->rdev;
                name = (const char *) body + sizeof(*in);
            } else {
                if (blen < sizeof(struct fuse_create_in)) { send_reply(unique, -EINVAL, NULL, 0); return; }
                const struct fuse_create_in *in = body;
                mode = S_IFREG | (in->mode & 07777); flags = in->flags;
                name = (const char *) body + sizeof(*in);
            }
            if ((size_t) (name - (const char *) body) >= blen) { send_reply(unique, -EINVAL, NULL, 0); return; }
            if (cfg.upper == NULL) { send_reply(unique, -EROFS, NULL, 0); return; }
            char child[MAX_PATH], up[MAX_PATH];
            if (join_path(rel, name, child, sizeof(child)) < 0 ||
                    join_path(cfg.upper, rel, p, sizeof(p)) < 0 ||
                    join_path(p, name, up, sizeof(up)) < 0) { send_reply(unique, -ENAMETOOLONG, NULL, 0); return; }
            struct stat cst;
            unsigned clayer, dummy;
            if (resolve(child, &cst, &clayer) == 0) { send_reply(unique, -EEXIST, NULL, 0); return; }
            err = copy_up(rel, &dummy);
            if (err == 0) {
                int fd = -1;
                if (opcode == FUSE_CREATE) {
                    int host_flags = O_CREAT | O_EXCL | O_NOFOLLOW;
                    if ((flags & 3) == 1) host_flags |= O_WRONLY;
                    else if ((flags & 3) == 2) host_flags |= O_RDWR;
                    else host_flags |= O_RDONLY;
                    fd = open(up, host_flags, mode & 07777);
                    err = fd < 0 ? -errno : 0;
                } else {
                    err = mknod(up, mode, rdev) < 0 ? -errno : 0;
                }
                if (err == 0) {
                    int id = node_add(child);
                    nodes[id - 1].nlookup++;
                    lstat(up, &st);
                    if (opcode == FUSE_CREATE) {
                        struct {
                            struct fuse_entry_out e;
                            struct fuse_open_out o;
                        } out = { .o = { .fh = (uint64_t) fd + 1 } };
                        out.e.nodeid = (uint64_t) id;
                        out.e.generation = 1;
                        out.e.entry_valid = 1;
                        wire_attr(&st, &out.e.attr);
                        send_reply(unique, 0, &out, sizeof(out));
                        return;
                    }
                    struct fuse_entry_out out = { .nodeid = (uint64_t) id, .generation = 1, .entry_valid = 1 };
                    wire_attr(&st, &out.attr);
                    send_reply(unique, 0, &out, sizeof(out));
                    return;
                }
            }
            send_reply(unique, err, NULL, 0);
            return;
        }
        case FUSE_SYMLINK: {
            if (blen < 2) { send_reply(unique, -EINVAL, NULL, 0); return; }
            const char *target = body, *name = target + strlen(target) + 1;
            if ((size_t) (name - (const char *) body) >= blen) { send_reply(unique, -EINVAL, NULL, 0); return; }
            if (cfg.upper == NULL) { send_reply(unique, -EROFS, NULL, 0); return; }
            char child[MAX_PATH], up[MAX_PATH];
            struct stat cst;
            unsigned clayer, dummy;
            if (join_path(rel, name, child, sizeof(child)) < 0 ||
                    join_path(cfg.upper, rel, p, sizeof(p)) < 0 ||
                    join_path(p, name, up, sizeof(up)) < 0) { send_reply(unique, -ENAMETOOLONG, NULL, 0); return; }
            if (resolve(child, &cst, &clayer) == 0) { send_reply(unique, -EEXIST, NULL, 0); return; }
            err = copy_up(rel, &dummy);
            if (err == 0) err = symlink(target, up) < 0 ? -errno : 0;
            if (err == 0) {
                int id = node_add(child);
                nodes[id - 1].nlookup++;
                lstat(up, &st);
                struct fuse_entry_out out = { .nodeid = (uint64_t) id, .generation = 1, .entry_valid = 1 };
                wire_attr(&st, &out.attr);
                send_reply(unique, 0, &out, sizeof(out));
            } else send_reply(unique, err, NULL, 0);
            return;
        }
        case FUSE_UNLINK:
        case FUSE_RMDIR: {
            const char *name = body;
            if (blen == 0 || name[blen - 1] != '\0') { send_reply(unique, -EINVAL, NULL, 0); return; }
            if (cfg.upper == NULL) { send_reply(unique, -EROFS, NULL, 0); return; }
            char child[MAX_PATH], up[MAX_PATH];
            if (join_path(rel, name, child, sizeof(child)) < 0 ||
                    join_path(cfg.upper, rel, p, sizeof(p)) < 0 ||
                    join_path(p, name, up, sizeof(up)) < 0) { send_reply(unique, -ENAMETOOLONG, NULL, 0); return; }
            err = resolve(child, &st, &layer);
            if (err < 0) { send_reply(unique, err, NULL, 0); return; }
            if ((opcode == FUSE_UNLINK && S_ISDIR(st.st_mode)) ||
                    (opcode == FUSE_RMDIR && !S_ISDIR(st.st_mode))) {
                send_reply(unique, -(opcode == FUSE_UNLINK ? EISDIR : ENOTDIR), NULL, 0);
                return;
            }
            if (layer != 0) err = whiteout(child);
            else err = (opcode == FUSE_UNLINK ? unlink(up) : rmdir(up)) < 0 ? -errno : 0;
            send_reply(unique, err, NULL, 0);
            return;
        }
        case FUSE_RENAME: {
            if (blen < sizeof(struct fuse_rename_in)) { send_reply(unique, -EINVAL, NULL, 0); return; }
            const char *oldname = (const char *) body + sizeof(struct fuse_rename_in);
            const char *newname = oldname + strlen(oldname) + 1;
            if ((size_t) (newname - (const char *) body) >= blen) { send_reply(unique, -EINVAL, NULL, 0); return; }
            const char *newdir = node_path(((const struct fuse_rename_in *) body)->newdir);
            if (newdir == NULL || cfg.upper == NULL) { send_reply(unique, -EROFS, NULL, 0); return; }
            char src[MAX_PATH], dst[MAX_PATH], up[MAX_PATH], dp[MAX_PATH];
            if (join_path(rel, oldname, src, sizeof(src)) < 0 ||
                    join_path(newdir, newname, dst, sizeof(dst)) < 0 ||
                    join_path(cfg.upper, src, up, sizeof(up)) < 0 ||
                    join_path(cfg.upper, dst, dp, sizeof(dp)) < 0) { send_reply(unique, -ENAMETOOLONG, NULL, 0); return; }
            unsigned sl, dl, dummy;
            err = resolve(src, &st, &sl);
            if (err < 0) { send_reply(unique, err, NULL, 0); return; }
            err = copy_up(src, &dummy);
            if (err == 0) {
                copy_up(dst, &dummy); // ensure parent of dst exists
                if (resolve(dst, &st, &dl) == 0 && dl != 0)
                    whiteout(dst);
                err = rename(up, dp) < 0 ? -errno : 0;
            }
            send_reply(unique, err, NULL, 0);
            return;
        }
        case FUSE_LINK: {
            if (blen < sizeof(struct fuse_link_in)) { send_reply(unique, -EINVAL, NULL, 0); return; }
            const char *newname = (const char *) body + sizeof(struct fuse_link_in);
            const char *oldrel = node_path(((const struct fuse_link_in *) body)->oldnodeid);
            if (oldrel == NULL || cfg.upper == NULL) { send_reply(unique, -EROFS, NULL, 0); return; }
            char dst[MAX_PATH], a[MAX_PATH], b[MAX_PATH];
            if (join_path(rel, newname, dst, sizeof(dst)) < 0 ||
                    join_path(cfg.upper, oldrel, a, sizeof(a)) < 0 ||
                    join_path(cfg.upper, dst, b, sizeof(b)) < 0) { send_reply(unique, -ENAMETOOLONG, NULL, 0); return; }
            unsigned dummy;
            err = copy_up(oldrel, &dummy);
            if (err == 0) err = link(a, b) < 0 ? -errno : 0;
            if (err == 0) {
                int id = node_add(dst);
                nodes[id - 1].nlookup++;
                lstat(b, &st);
                struct fuse_entry_out out = { .nodeid = (uint64_t) id, .generation = 1, .entry_valid = 1 };
                wire_attr(&st, &out.attr);
                send_reply(unique, 0, &out, sizeof(out));
            } else send_reply(unique, err, NULL, 0);
            return;
        }
        case FUSE_OPEN:
        case FUSE_OPENDIR: {
            err = resolve(rel, &st, &layer);
            if (err < 0) { send_reply(unique, err, NULL, 0); return; }
            uint64_t fd = 0;
            if (opcode == FUSE_OPEN) {
                unsigned dummy;
                int cup = copy_up(rel, &dummy);
                if (cup < 0 && cup != -EROFS) { send_reply(unique, cup, NULL, 0); return; }
                err = layer_path(cup == -EROFS ? layer : 0, rel, p, sizeof(p));
                if (err == 0) {
                    const struct fuse_open_in *in = body;
                    int host = O_NOFOLLOW;
                    uint32_t f = in->flags;
                    if ((f & 3) == 0) host |= O_RDONLY;
                    else if ((f & 3) == 1) host |= O_WRONLY;
                    else host |= O_RDWR;
                    if (f & O_TRUNC) host |= O_TRUNC;
                    if (f & O_APPEND) host |= O_APPEND;
                    int h = open(p, host);
                    if (h < 0) err = -errno; else fd = (uint64_t) h + 1;
                }
            }
            if (err < 0) send_reply(unique, err, NULL, 0);
            else {
                struct fuse_open_out out = { .fh = fd };
                send_reply(unique, 0, &out, sizeof(out));
            }
            return;
        }
        case FUSE_READ: {
            if (blen < sizeof(struct fuse_read_in)) { send_reply(unique, -EINVAL, NULL, 0); return; }
            const struct fuse_read_in *in = body;
            int fd = (int) in->fh - 1;
            ssize_t n = pread(fd, read_buf, in->size, (off_t) in->offset);
            if (n < 0) send_reply(unique, -errno, NULL, 0);
            else send_reply(unique, 0, read_buf, (size_t) n);
            return;
        }
        case FUSE_WRITE: {
            if (blen < sizeof(struct fuse_write_in)) { send_reply(unique, -EINVAL, NULL, 0); return; }
            const struct fuse_write_in *in = body;
            int fd = (int) in->fh - 1;
            ssize_t n = pwrite(fd, (const char *) body + sizeof(*in), in->size, (off_t) in->offset);
            if (n < 0) send_reply(unique, -errno, NULL, 0);
            else {
                struct fuse_write_out out = { .size = (uint32_t) n };
                send_reply(unique, 0, &out, sizeof(out));
            }
            return;
        }
        case FUSE_RELEASE:
        case FUSE_RELEASEDIR:
        case FUSE_FLUSH:
        case FUSE_FSYNC:
        case FUSE_FSYNCDIR: {
            uint64_t fh = 0;
            if (blen >= sizeof(uint64_t)) memcpy(&fh, body, sizeof(fh));
            if (fh > 0) {
                if (opcode == FUSE_FLUSH || opcode == FUSE_FSYNC || opcode == FUSE_FSYNCDIR)
                    fsync((int) fh - 1);
                close((int) fh - 1);
            }
            send_reply(unique, 0, NULL, 0);
            return;
        }
        case FUSE_READDIR: {
            if (blen < sizeof(struct fuse_read_in)) { send_reply(unique, -EINVAL, NULL, 0); return; }
            const struct fuse_read_in *in = body;
            size_t at = 0;
            uint64_t cursor = 0;
            const char *dot[2] = { ".", ".." };
            for (int d = 0; d < 2; d++) {
                if (cursor++ < in->offset) continue;
                struct fuse_dirent e = { .ino = 1, .off = cursor, .namelen = 1 + (unsigned) d, .type = DT_DIR };
                size_t need = sizeof(e) + ((e.namelen + 7) & ~7ul);
                if (at + need > in->size) break;
                memset(read_buf + at, 0, need);
                memcpy(read_buf + at, &e, sizeof(e));
                memcpy(read_buf + at + sizeof(e), dot[d], e.namelen);
                at += need;
            }
            unsigned layers = cfg.upper != NULL ? cfg.nlower + 1 : cfg.nlower;
            for (unsigned i = 0; i < layers && at + 64 <= in->size; i++) {
                if (i > 0 && is_opaque(rel)) break;
                char dir[MAX_PATH];
                if (layer_path(i, rel, dir, sizeof(dir)) < 0) continue;
                DIR *dp = opendir(dir);
                if (dp == NULL) continue;
                struct dirent *de;
                while ((de = readdir(dp)) != NULL && at + 64 <= in->size) {
                    const char *name = de->d_name;
                    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0 ||
                            strcmp(name, OVL_OPAQUE) == 0 ||
                            strncmp(name, OVL_WH_PREFIX, sizeof(OVL_WH_PREFIX) - 1) == 0)
                        continue;
                    char child[MAX_PATH];
                    struct stat cs;
                    unsigned clayer;
                    if (join_path(rel, name, child, sizeof(child)) < 0 ||
                            resolve(child, &cs, &clayer) < 0)
                        continue;
                    if (cursor++ < in->offset) continue;
                    bool seen = false;
                    size_t scan = 0;
                    while (scan < at) {
                        struct fuse_dirent *pe = (struct fuse_dirent *) (read_buf + scan);
                        if (pe->namelen == strlen(name) &&
                                memcmp(read_buf + scan + sizeof(*pe), name, pe->namelen) == 0) {
                            seen = true; break;
                        }
                        scan += sizeof(*pe) + ((pe->namelen + 7) & ~7ul);
                    }
                    if (seen) continue;
                    struct fuse_dirent e = {
                        .ino = cs.st_ino, .off = cursor,
                        .namelen = (uint32_t) strlen(name),
                        .type = S_ISDIR(cs.st_mode) ? DT_DIR : S_ISREG(cs.st_mode) ? DT_REG :
                                S_ISLNK(cs.st_mode) ? DT_LNK : S_ISCHR(cs.st_mode) ? DT_CHR :
                                S_ISBLK(cs.st_mode) ? DT_BLK : S_ISFIFO(cs.st_mode) ? DT_FIFO :
                                S_ISSOCK(cs.st_mode) ? DT_SOCK : DT_UNKNOWN,
                    };
                    size_t need = sizeof(e) + ((e.namelen + 7) & ~7ul);
                    if (at + need > in->size) break;
                    memset(read_buf + at, 0, need);
                    memcpy(read_buf + at, &e, sizeof(e));
                    memcpy(read_buf + at + sizeof(e), name, e.namelen);
                    at += need;
                }
                closedir(dp);
            }
            send_reply(unique, 0, read_buf, at);
            return;
        }
        case FUSE_STATFS: {
            struct fuse_statfs_out out = {};
            struct statfs sfs;
            const char *base = cfg.upper != NULL ? cfg.upper : cfg.lower[0];
            if (statfs(base, &sfs) == 0) {
                out.st.blocks = sfs.f_blocks;
                out.st.bfree = sfs.f_bfree;
                out.st.bavail = sfs.f_bavail;
                out.st.files = sfs.f_files;
                out.st.ffree = sfs.f_ffree;
                out.st.bsize = sfs.f_bsize;
                out.st.namelen = 255;
                out.st.frsize = sfs.f_frsize;
            }
            send_reply(unique, 0, &out, sizeof(out));
            return;
        }
        default:
            send_reply(unique, -ENOSYS, NULL, 0);
            return;
    }
}

int main(int argc, char **argv) {
    const char *opts = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) opts = argv[++i];
        else if (strncmp(argv[i], "-o", 2) == 0) opts = argv[i] + 2;
    }
    if (opts == NULL) {
        fprintf(stderr, "aok-overlayfs: missing -o lowerdir=...\n");
        return 2;
    }
    if (aok_ov_opts_parse(opts, &cfg) < 0) {
        fprintf(stderr, "aok-overlayfs: invalid options: %s\n", opts);
        return 22;
    }
    // The parent opens /dev/fuse and passes fd 3; it mounts using that fd.
    fuse_fd = 3;
    for (;;) {
        ssize_t n = read(fuse_fd, read_buf, sizeof(read_buf) - 64);
        if (n < (ssize_t) sizeof(struct fuse_in_header)) {
            if (n < 0 && errno == EINTR) continue;
            break;
        }
        struct fuse_in_header h;
        memcpy(&h, read_buf, sizeof(h));
        if ((size_t) n < h.len || h.len < sizeof(h))
            break;
        handle(h.unique, h.opcode, h.nodeid, read_buf + sizeof(h), h.len - sizeof(h));
    }
    aok_ov_opts_free(&cfg);
    free(nodes);
    return 0;
}
