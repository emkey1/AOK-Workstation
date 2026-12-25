// Overlayfs for AOK-Workstation: a stacking filesystem over the guest's own
// VFS. It resolves lowerdir/upperdir/workdir as guest paths and implements
// copy-up, character-0/0 and .wh.* whiteouts, opaque directories, and merged
// readdir on top of generic_* path operations. No host path assumptions, so it
// works over fakefs, tmpfs, realfs or any other backing filesystem.

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "debug.h"
#include "kernel/calls.h"
#include "kernel/errno.h"
#include "kernel/fs.h"
#include "fs/fd.h"
#include "fs/path.h"
#include "fs/poll.h"
#include "fs/real.h"
#include "util/list.h"

#define OVL_MAX_LOWER 16
#define OVL_WHITEOUT_PREFIX ".wh."
#define OVL_OPAQUE_MARKER ".wh..wh..opq"
#define OVL_COPY_BUF 65536

struct overlay_data {
    // Guest-absolute normalized paths, topmost lower first.
    char *lower[OVL_MAX_LOWER];
    unsigned nlower;
    char *upper;
    char *work;
    lock_t lock;
    struct statbuf root_stat;
};

struct overlay_fd_data {
    struct fd *backing;
    char *relpath;          // mount-relative path this fd was opened with
    char **names;           // materialized merged directory entries
    unsigned nnames, max_names;
    unsigned pos;           // 0 = ".", 1 = "..", 2+ = names[pos-2]
    bool listed;            // merged name list materialized once
};

static _Atomic uint64_t next_overlay_ino = 2;

// ---- option parsing ----

static bool ovl_tok(const char *opt, size_t len, const char *key, const char **val) {
    size_t klen = strlen(key);
    if (len < klen || strncmp(opt, key, klen) != 0)
        return false;
    if (opt[klen] != '=' || len == klen)
        return false;
    *val = opt + klen + 1;
    return true;
}

// Split a colon-separated lowerdir list, honouring \: escapes. `list` is
// modified in place. The FIRST entry in the option is the topmost lower;
// `data->lower` is stored in lookup order (topmost first).
static int ovl_parse_lowers(char *list, struct overlay_data *o) {
    char *p = list;
    while (*p != '\0') {
        if (o->nlower >= OVL_MAX_LOWER)
            return _EINVAL;
        char *start = p;
        while (*p != '\0') {
            if (*p == '\\' && p[1] == ':') {
                memmove(p, p + 1, strlen(p + 1) + 1);
                p++;
                continue;
            }
            if (*p == ':')
                break;
            p++;
        }
        bool end = *p == '\0';
        if (!end)
            *p++ = '\0';
        if (*start == '\0')
            return _EINVAL;
        o->lower[o->nlower++] = strdup(start);
        if (o->lower[o->nlower - 1] == NULL)
            return _ENOMEM;
        if (end)
            break;
    }
    return o->nlower > 0 ? 0 : _EINVAL;
}

static bool ovl_eq(const char *opt, size_t len, const char *lit) {
    return strlen(lit) == len && memcmp(opt, lit, len) == 0;
}

static int ovl_parse(const char *info, struct overlay_data *o) {
    const char *opt = info;
    while (opt != NULL && *opt != '\0') {
        const char *end = strchr(opt, ',');
        size_t len = end != NULL ? (size_t) (end - opt) : strlen(opt);
        const char *val = NULL;
        if (ovl_tok(opt, len, "lowerdir", &val)) {
            char *copy = strndup(val, len - 9);
            if (copy == NULL)
                return _ENOMEM;
            // Multiple lowerdir= options behave like one colon list appended.
            int err = ovl_parse_lowers(copy, o);
            free(copy);
            if (err < 0)
                return err;
        } else if (ovl_tok(opt, len, "upperdir", &val)) {
            free(o->upper);
            o->upper = strndup(val, len - 9);
            if (o->upper == NULL)
                return _ENOMEM;
        } else if (ovl_tok(opt, len, "workdir", &val)) {
            free(o->work);
            o->work = strndup(val, len - 8);
            if (o->work == NULL)
                return _ENOMEM;
        } else if (ovl_eq(opt, len, "ro") || ovl_eq(opt, len, "rw") ||
                ovl_eq(opt, len, "index=off") || ovl_eq(opt, len, "volatile") ||
                ovl_eq(opt, len, "default_permissions") || ovl_eq(opt, len, "nodirsync")) {
            // Accepted and ignored: AOK has no index, no dirsync semantic and
            // the VFS handles ro/rw and permissions from mount flags.
        } else if (ovl_eq(opt, len, "metacopy=off")) {
        } else if (len == 6 && strncmp(opt, "xattr=", 6) == 0) {
        } else {
            // Linux refuses unknown options with EINVAL rather than ignoring
            // them, and mount(8) relies on that to report bad options.
            return _EINVAL;
        }
        opt = end != NULL ? end + 1 : "";
    }
    if (o->nlower == 0)
        return _EINVAL;                 // "missing 'lowerdir'"
    if (o->upper != NULL && o->work == NULL)
        return _EINVAL;                 // "missing 'workdir'"
    if (o->upper == NULL)
        return 0;                       // read-only overlay
    if (o->upper[0] != '/' || o->work[0] != '/')
        return _EINVAL;
    if (strcmp(o->upper, o->work) == 0 ||
            (strncmp(o->work, o->upper, strlen(o->upper)) == 0 && o->work[strlen(o->upper)] == '/'))
        return _EINVAL;
    for (unsigned i = 0; i < o->nlower; i++)
        if (o->lower[i][0] != '/')
            return _EINVAL;
    return 0;
}

// Resolve relative option paths against the caller's cwd. Called from the
// mount syscall BEFORE mounts_lock is taken, so path_normalize is safe here.
// Returns 0 or an error; `data` is updated in place when it fits in `cap`.
int overlay_normalize_options(char *data, size_t cap) {
    // cwd via GETPATH_SHOWN: inside a private mount namespace, cwd's mount
    // point is under MOUNT_STAGING_DIR, which is not a guest-visible path.
    char cwd[MAX_PATH] = "/";
    if (current != NULL && current->fs != NULL && current->fs->pwd != NULL) {
        bool unreachable = false;
        if (generic_getpath_shown(current->fs->pwd, cwd, &unreachable) == 0 && !unreachable) {
            size_t staging = mount_staging_point_len(cwd, strlen(cwd));
            if (staging != 0) {
                memmove(cwd, cwd + staging, strlen(cwd + staging) + 1);
                if (cwd[0] == '\0')
                    strcpy(cwd, "/");
            }
        } else {
            strcpy(cwd, "/");
        }
    }
    char out[MAX_PATH * 2];
    const char *p = data;
    size_t at = 0;
    while (*p != '\0') {
        const char *end = strchr(p, ',');
        size_t len = end != NULL ? (size_t) (end - p) : strlen(p);
        const char *val = NULL;
        if (ovl_tok(p, len, "lowerdir", &val) || ovl_tok(p, len, "upperdir", &val) ||
                ovl_tok(p, len, "workdir", &val)) {
            size_t prefix = (size_t) (val - p);
            if (at + prefix >= sizeof(out))
                return _EINVAL;
            memcpy(out + at, p, prefix);
            at += prefix;
            char *list = strndup(val, len - prefix);
            if (list == NULL)
                return _ENOMEM;
            char *q = list;
            bool first = true;
            while (*q != '\0') {
                char *colon = strchr(q, ':');
                if (colon != NULL)
                    *colon = '\0';
                char resolved[MAX_PATH];
                char joined[MAX_PATH];
                if (q[0] == '/')
                    snprintf(joined, sizeof(joined), "%s", q);
                else
                    snprintf(joined, sizeof(joined), "%s/%s", cwd, q);
                int err = path_normalize(AT_PWD, joined, resolved, N_SYMLINK_FOLLOW);
                if (err < 0) {
                    free(list);
                    return err;
                }
                // path_normalize returns the internal normalized path, which
                // in a private mount namespace carries MOUNT_STAGING_DIR.
                // Store the guest-visible absolute path; backend generic_*
                // calls will add the prefix back when they resolve it.
                size_t staging = mount_staging_point_len(resolved, strlen(resolved));
                if (staging != 0) {
                    memmove(resolved, resolved + staging, strlen(resolved + staging) + 1);
                    if (resolved[0] == '\0')
                        strcpy(resolved, "/");
                }
                if (at + (first ? 0 : 1) + strlen(resolved) >= sizeof(out)) {
                    free(list);
                    return _EINVAL;
                }
                if (!first)
                    out[at++] = ':';
                strcpy(out + at, resolved);
                at += strlen(resolved);
                first = false;
                if (colon == NULL)
                    break;
                q = colon + 1;
            }
            free(list);
        } else {
            if (at + len + 1 >= sizeof(out))
                return _EINVAL;
            memcpy(out + at, p, len);
            at += len;
        }
        if (end == NULL)
            break;
        if (at + 1 >= sizeof(out))
            return _EINVAL;
        out[at++] = ',';
        p = end + 1;
    }
    out[at] = '\0';
    if (at + 1 > cap)
        return _EINVAL;
    strcpy(data, out);
    return 0;
}

// ---- path helpers ----

static bool ovl_is_wh_marker(const char *name);
static bool ovl_wh_marker_present(struct overlay_data *o, const char *rel);

static int ovl_join(const char *dir, const char *rel, char *out, size_t cap) {
    int n = snprintf(out, cap, "%s%s%s", dir, rel[0] != '\0' ? "/" : "", rel);
    return n < 0 || (size_t) n >= cap ? _ENAMETOOLONG : 0;
}

static int ovl_join_layer(struct overlay_data *o, unsigned layer, const char *rel, char *out, size_t cap) {
    if (layer == 0 && o->upper != NULL)
        return ovl_join(o->upper, rel, out, cap);
    unsigned idx = (layer == 0 && o->upper == NULL) ? 0 : (o->upper != NULL ? layer - 1 : layer);
    if (idx >= o->nlower)
        return _ENOENT;
    return ovl_join(o->lower[idx], rel, out, cap);
}

static bool ovl_is_whiteout(const struct statbuf *st) {
    return S_ISCHR(st->mode) && st->dev == 0;
}

// Does `layer` (0 = upper, 1.. = lower) have a visible entry for rel?
// Returns 0 and fills `st` when yes, -ENOENT when absent, -ESTALE for a
// whiteout (which hides every lower layer).
static int ovl_layer_stat(struct overlay_data *o, unsigned layer, const char *rel, struct statbuf *st) {
    char path[MAX_PATH];
    int err = ovl_join_layer(o, layer, rel, path, sizeof(path));
    if (err < 0)
        return err;
    err = generic_statat(AT_PWD, path, st, AT_SYMLINK_NOFOLLOW_);
    if (err < 0)
        return err;
    if (ovl_is_whiteout(st))
        return _ESTALE;
    return 0;
}

// Is `dir` in the upper layer opaque (copied up, so lower entries are hidden)?
static bool ovl_is_opaque(struct overlay_data *o, const char *rel) {
    if (o->upper == NULL)
        return false;
    char path[MAX_PATH];
    if (ovl_join(o->upper, rel, path, sizeof(path)) < 0)
        return false;
    char marker[MAX_PATH];
    if (ovl_join(path, OVL_OPAQUE_MARKER, marker, sizeof(marker)) < 0)
        return false;
    struct statbuf st;
    return generic_statat(AT_PWD, marker, &st, AT_SYMLINK_NOFOLLOW_) == 0;
}

// Look up rel in the merged view. Returns 0 with `st` (merged attributes) and
// `layer` (0 = upper, 1.. = lower), or -errno.
static int ovl_lookup(struct overlay_data *o, const char *rel, struct statbuf *st, unsigned *layer) {
    if (rel[0] == '\0') {
        *st = o->root_stat;
        *layer = 0;
        return 0;
    }
    unsigned layers = o->upper != NULL ? o->nlower + 1 : o->nlower;
    for (unsigned i = 0; i < layers; i++) {
        // An OCI-style .wh.<name> marker in the upper hides this name below.
        if (i > 0 && o->upper != NULL && ovl_wh_marker_present(o, rel))
            return _ENOENT;
        // A whiteout or an opaque parent hides everything below it.
        struct statbuf s;
        int err = ovl_layer_stat(o, i, rel, &s);
        if (err == 0) {
            *st = s;
            *layer = i;
            st->dev = 0; // VFS stamps the overlay's own anonymous device
            // Stable per-object inode number across repeated lookups.
            st->inode = (ino_t) ((uint64_t) s.inode ^ ((uint64_t) (i + 1) * 0x9e3779b97f4a7c15ull));
            if (st->inode == 0)
                st->inode = 1;
            return 0;
        }
        if (err != _ENOENT)
            return _ENOENT; // a whiteout hides all lower layers
        // If this layer's directory is opaque, lower layers cannot contribute
        // anything below here.
        char parent[MAX_PATH];
        const char *slash = strrchr(rel, '/');
        if (slash != NULL)
            memcpy(parent, rel, (size_t) (slash - rel));
        else
            parent[0] = '\0';
        parent[slash != NULL ? (size_t) (slash - rel) : 0] = '\0';
        if (ovl_is_opaque(o, parent))
            break;
    }
    return _ENOENT;
}

static int ovl_need_upper(struct overlay_data *o) {
    return o->upper != NULL ? 0 : _EROFS;
}

// ---- copy-up and whiteouts ----

// Mark a name as deleted in the upper layer, so lower layers cannot show it.
static int ovl_whiteout(struct overlay_data *o, const char *rel) {
    int err = ovl_need_upper(o);
    if (err < 0)
        return err;
    char upath[MAX_PATH];
    err = ovl_join(o->upper, rel, upath, sizeof(upath));
    if (err < 0)
        return err;
    // Linux's overlayfs whiteout is a character device 0/0.
    if (generic_mknodat(AT_PWD, upath, S_IFCHR | 0, dev_make(0, 0)) == 0)
        return 0;
    // On filesystems that refuse device nodes (unprivileged mounts, some
    // host filesystems), fall back to the OCI image-layer .wh.<name> marker.
    const char *slash = strrchr(rel, '/');
    char parent[MAX_PATH], leaf[MAX_PATH], marker[MAX_PATH];
    if (slash != NULL) {
        memcpy(parent, rel, (size_t) (slash - rel));
        parent[slash - rel] = '\0';
        snprintf(leaf, sizeof(leaf), "%s%s", OVL_WHITEOUT_PREFIX, slash + 1);
    } else {
        parent[0] = '\0';
        snprintf(leaf, sizeof(leaf), "%s%s", OVL_WHITEOUT_PREFIX, rel);
    }
    err = ovl_join(o->upper, parent, marker, sizeof(marker));
    if (err < 0)
        return err;
    char full[MAX_PATH];
    err = ovl_join(marker, leaf, full, sizeof(full));
    if (err < 0)
        return err;
    struct fd *f = generic_openat(AT_PWD, full, O_CREAT_ | O_WRONLY_ | O_TRUNC_, 0644);
    if (IS_ERR(f))
        return PTR_ERR(f);
    fd_close(f);
    return 0;
}

static bool ovl_is_wh_marker(const char *name) {
    return strncmp(name, OVL_WHITEOUT_PREFIX, sizeof(OVL_WHITEOUT_PREFIX) - 1) == 0 &&
        strcmp(name, OVL_OPAQUE_MARKER) != 0;
}

static bool ovl_wh_marker_present(struct overlay_data *o, const char *rel) {
    if (o->upper == NULL)
        return false;
    const char *slash = strrchr(rel, '/');
    char parent[MAX_PATH], marker[MAX_PATH];
    if (slash != NULL) {
        memcpy(parent, rel, (size_t) (slash - rel));
        parent[slash - rel] = '\0';
    } else {
        parent[0] = '\0';
    }
    if (ovl_join(o->upper, parent, marker, sizeof(marker)) < 0)
        return false;
    char full[MAX_PATH];
    if (ovl_join(marker, OVL_WHITEOUT_PREFIX, full, sizeof(full)) < 0)
        return false;
    size_t base = strlen(full);
    const char *leaf = slash != NULL ? slash + 1 : rel;
    if (base + strlen(leaf) >= sizeof(full))
        return false;
    strcpy(full + base, leaf);
    struct statbuf st;
    return generic_statat(AT_PWD, full, &st, AT_SYMLINK_NOFOLLOW_) == 0;
}

static int ovl_copy_up(struct overlay_data *o, const char *rel, unsigned *layer_out);

static void ovl_copy_meta(struct overlay_data *o, const char *dst_rel, const struct statbuf *st) {
    char dpath[MAX_PATH];
    if (ovl_join(o->upper, dst_rel, dpath, sizeof(dpath)) < 0)
        return;
    struct attr attr = make_attr(mode, st->mode & 07777);
    generic_setattrat(AT_PWD, dpath, attr, false);
    generic_setattrat(AT_PWD, dpath, make_attr(uid, st->uid), false);
    generic_setattrat(AT_PWD, dpath, make_attr(gid, st->gid), false);
    generic_utime(AT_PWD, dpath, (struct timespec) {.tv_sec = st->atime, .tv_nsec = st->atime_nsec},
            (struct timespec) {.tv_sec = st->mtime, .tv_nsec = st->mtime_nsec}, false);
}

static int ovl_copy_up(struct overlay_data *o, const char *rel, unsigned *layer_out) {
    int err = ovl_need_upper(o);
    if (err < 0)
        return err;
    char upath[MAX_PATH];
    err = ovl_join(o->upper, rel, upath, sizeof(upath));
    if (err < 0)
        return err;
    struct statbuf ust;
    if (generic_statat(AT_PWD, upath, &ust, AT_SYMLINK_NOFOLLOW_) == 0 && !ovl_is_whiteout(&ust)) {
        *layer_out = 0;
        return 0;
    }
    unsigned src_layer = 0;
    struct statbuf st;
    err = ovl_lookup(o, rel, &st, &src_layer);
    if (err < 0)
        return err;
    if (src_layer == 0) {
        *layer_out = 0;
        return 0;
    }
    const char *slash = strrchr(rel, '/');
    if (slash != NULL) {
        char parent[MAX_PATH];
        memcpy(parent, rel, (size_t) (slash - rel));
        parent[slash - rel] = '\0';
        unsigned dummy = 0;
        err = ovl_copy_up(o, parent, &dummy);
        if (err < 0)
            return err;
    }
    char spath[MAX_PATH];
    err = ovl_join_layer(o, src_layer, rel, spath, sizeof(spath));
    if (err < 0)
        return err;
    if (S_ISDIR(st.mode)) {
        err = generic_mkdirat(AT_PWD, upath, st.mode & 07777);
        if (err < 0 && err != _EEXIST)
            return err;
        char marker[MAX_PATH];
        if (ovl_join(upath, OVL_OPAQUE_MARKER, marker, sizeof(marker)) == 0) {
            struct fd *f = generic_openat(AT_PWD, marker, O_CREAT_ | O_WRONLY_ | O_TRUNC_, 0644);
            if (!IS_ERR(f))
                fd_close(f);
        }
    } else if (S_ISLNK(st.mode)) {
        char target[MAX_PATH];
        ssize_t n = generic_readlinkat(AT_PWD, spath, target, sizeof(target) - 1);
        if (n < 0)
            return n;
        target[n] = '\0';
        err = generic_symlinkat(target, AT_PWD, upath);
        if (err < 0 && err != _EEXIST)
            return err;
    } else if (S_ISREG(st.mode)) {
        struct fd *src = generic_openat(AT_PWD, spath, O_RDONLY_, 0);
        if (IS_ERR(src))
            return PTR_ERR(src);
        struct fd *dst = generic_openat(AT_PWD, upath, O_CREAT_ | O_EXCL_ | O_WRONLY_, st.mode & 07777);
        if (IS_ERR(dst)) {
            fd_close(src);
            return PTR_ERR(dst);
        }
        char buf[OVL_COPY_BUF];
        err = 0;
        for (;;) {
            ssize_t n = generic_read(src, buf, sizeof(buf));
            if (n < 0) {
                err = n;
                break;
            }
            if (n == 0)
                break;
            ssize_t w = generic_write(dst, buf, (size_t) n);
            if (w < 0) {
                err = w;
                break;
            }
        }
        fd_close(dst);
        fd_close(src);
        if (err < 0)
            return err;
    } else {
        err = generic_mknodat(AT_PWD, upath, st.mode & (S_IFMT | 07777), st.dev);
        if (err < 0 && err != _EEXIST)
            return err;
    }
    ovl_copy_meta(o, rel, &st);
    *layer_out = 0;
    return 0;
}

// ---- fd wrapper ----

static void ovl_fd_free(struct overlay_fd_data *d) {
    if (d == NULL)
        return;
    if (d->backing != NULL && !IS_ERR(d->backing))
        fd_close(d->backing);
    for (unsigned i = 0; i < d->nnames; i++)
        free(d->names[i]);
    free(d->relpath);
    free(d);
}

static struct overlay_fd_data *ovl_fd_data(struct fd *fd) {
    return fd->fs_data;
}

static ssize_t ovl_read(struct fd *fd, void *buf, size_t size) {
    struct fd *b = ovl_fd_data(fd)->backing;
    return b->ops->read != NULL ? b->ops->read(b, buf, size) : _EBADF;
}
static ssize_t ovl_write(struct fd *fd, const void *buf, size_t size) {
    struct fd *b = ovl_fd_data(fd)->backing;
    return b->ops->write != NULL ? b->ops->write(b, buf, size) : _EBADF;
}
static ssize_t ovl_pread(struct fd *fd, void *buf, size_t size, off_t off) {
    struct fd *b = ovl_fd_data(fd)->backing;
    return b->ops->pread != NULL ? b->ops->pread(b, buf, size, off) : _ESPIPE;
}
static ssize_t ovl_pwrite(struct fd *fd, const void *buf, size_t size, off_t off) {
    struct fd *b = ovl_fd_data(fd)->backing;
    return b->ops->pwrite != NULL ? b->ops->pwrite(b, buf, size, off) : _ESPIPE;
}
static off_t_ ovl_lseek(struct fd *fd, off_t_ off, int whence) {
    struct overlay_fd_data *d = ovl_fd_data(fd);
    if (d->backing->type == S_IFDIR && d->listed) {
        if (whence == LSEEK_SET && off >= 0)
            d->pos = (unsigned) off;
        return (off_t_) d->pos;
    }
    return d->backing->ops->lseek != NULL ? d->backing->ops->lseek(d->backing, off, whence) : _ESPIPE;
}
static int ovl_mmap(struct fd *fd, struct mem *mem, page_t start, pages_t pages, off_t off, int prot, int flags) {
    struct fd *b = ovl_fd_data(fd)->backing;
    return b->ops->mmap != NULL ? b->ops->mmap(b, mem, start, pages, off, prot, flags) : _ENODEV;
}
static int ovl_mmap_prepare(struct fd *fd, off_t off, size_t len) {
    struct fd *b = ovl_fd_data(fd)->backing;
    return b->ops->mmap_prepare != NULL ? b->ops->mmap_prepare(b, off, len) : 0;
}
static int ovl_poll(struct fd *fd) {
    struct fd *b = ovl_fd_data(fd)->backing;
    return b->ops->poll != NULL ? b->ops->poll(b) : poll_default_mask(b);
}
static ssize_t ovl_ioctl_size(int cmd) {
    return realfs_fdops.ioctl_size != NULL ? realfs_fdops.ioctl_size(cmd) : -1;
}
static int ovl_ioctl(struct fd *fd, int cmd, void *arg) {
    struct fd *b = ovl_fd_data(fd)->backing;
    return b->ops->ioctl != NULL ? b->ops->ioctl(b, cmd, arg) : _ENOTTY;
}
static int ovl_fsync(struct fd *fd) {
    struct fd *b = ovl_fd_data(fd)->backing;
    return b->ops->fsync != NULL ? b->ops->fsync(b) : 0;
}
static int ovl_getflags(struct fd *fd) {
    struct fd *b = ovl_fd_data(fd)->backing;
    return b->ops->getflags != NULL ? b->ops->getflags(b) : (int) fd->flags;
}
static int ovl_setflags(struct fd *fd, dword_t arg) {
    struct fd *b = ovl_fd_data(fd)->backing;
    return b->ops->setflags != NULL ? b->ops->setflags(b, arg) : 0;
}

// ---- merged directory listing ----

static void ovl_add_name(struct overlay_fd_data *d, const char *name) {
    for (unsigned i = 0; i < d->nnames; i++)
        if (strcmp(d->names[i], name) == 0)
            return;
    if (d->nnames >= d->max_names) {
        unsigned cap = d->max_names == 0 ? 64 : d->max_names * 2;
        char **p = realloc(d->names, cap * sizeof(*p));
        if (p == NULL)
            return;
        d->names = p;
        d->max_names = cap;
    }
    d->names[d->nnames] = strdup(name);
    if (d->names[d->nnames] != NULL)
        d->nnames++;
}

static void ovl_readdir_begin(struct fd *fd) {
    struct overlay_fd_data *d = ovl_fd_data(fd);
    // getdents calls readdir_begin/end around EVERY call, so materialize the
    // merged list once and keep d->pos across calls.
    if (d->listed)
        return;
    d->listed = true;
    d->pos = 0;
    struct mount *m = fd->mount;
    struct overlay_data *o = m->data;
    for (unsigned i = 0; i < d->nnames; i++)
        free(d->names[i]);
    d->nnames = 0;

    char relpath[MAX_PATH];
    if (ovl_join(d->relpath, "", relpath, sizeof(relpath)) < 0)
        return;
    unsigned layers = o->upper != NULL ? o->nlower + 1 : o->nlower;
    for (unsigned i = 0; i < layers; i++) {
        if (i > 0 && ovl_is_opaque(o, d->relpath))
            break;
        char dir[MAX_PATH];
        if (ovl_join_layer(o, i, d->relpath, dir, sizeof(dir)) < 0)
            continue;
        struct fd *b = generic_openat(AT_PWD, dir, O_RDONLY_ | O_DIRECTORY_, 0);
        if (IS_ERR(b))
            continue;
        if (b->ops->readdir != NULL) {
            struct dir_entry e;
            while (b->ops->readdir(b, &e) == 1) {
                if (strcmp(e.name, ".") == 0 || strcmp(e.name, "..") == 0 ||
                        strcmp(e.name, OVL_OPAQUE_MARKER) == 0 || ovl_is_wh_marker(e.name))
                    continue;
                if (e.type == DT_CHR) {
                    char child[MAX_PATH];
                    struct statbuf st;
                    if (ovl_join(dir, e.name, child, sizeof(child)) == 0 &&
                            generic_statat(AT_PWD, child, &st, AT_SYMLINK_NOFOLLOW_) == 0 &&
                            ovl_is_whiteout(&st))
                        continue;
                }
                ovl_add_name(d, e.name);
            }
        }
        fd_close(b);
    }
}

static void ovl_readdir_end(struct fd *UNUSED(fd)) {
    // The merged listing and position live until the fd is closed or seeked.
}

static int ovl_readdir(struct fd *fd, struct dir_entry *entry) {
    struct overlay_fd_data *d = ovl_fd_data(fd);
    struct overlay_data *o = fd->mount->data;
    memset(entry, 0, sizeof(*entry));
    if (d->pos == 0) {
        entry->inode = o->root_stat.inode;
        entry->type = DT_DIR;
        strcpy(entry->name, ".");
        d->pos++;
        return 1;
    }
    if (d->pos == 1) {
        entry->inode = o->root_stat.inode;
        entry->type = DT_DIR;
        strcpy(entry->name, "..");
        d->pos++;
        return 1;
    }
    unsigned idx = d->pos - 2;
    if (idx >= d->nnames)
        return 0;
    char child[MAX_PATH];
    struct statbuf st;
    unsigned layer;
    if (ovl_join(d->relpath, d->names[idx], child, sizeof(child)) == 0 &&
            ovl_lookup(o, child, &st, &layer) == 0) {
        entry->inode = st.inode;
        entry->type = dir_entry_type_for_mode(st.mode);
    } else {
        entry->type = DT_UNKNOWN;
    }
    snprintf(entry->name, sizeof(entry->name), "%s", d->names[idx]);
    d->pos++;
    return 1;
}

static unsigned long ovl_telldir(struct fd *fd) {
    return ovl_fd_data(fd)->pos;
}
static void ovl_seekdir(struct fd *fd, unsigned long ptr) {
    ovl_fd_data(fd)->pos = (unsigned) ptr;
}

const struct fd_ops overlay_fdops = {
    .name = "overlay",
    .read = ovl_read, .write = ovl_write,
    .pread = ovl_pread, .pwrite = ovl_pwrite,
    .lseek = ovl_lseek,
    .readdir = ovl_readdir, .readdir_begin = ovl_readdir_begin,
    .readdir_end = ovl_readdir_end,
    .telldir = ovl_telldir, .seekdir = ovl_seekdir,
    .mmap = ovl_mmap, .mmap_prepare = ovl_mmap_prepare,
    .poll = ovl_poll,
    .ioctl_size = ovl_ioctl_size, .ioctl = ovl_ioctl,
    .fsync = ovl_fsync,
    .getflags = ovl_getflags, .setflags = ovl_setflags,
};

// ---- fs_ops ----

static void ovl_free(struct overlay_data *o) {
    if (o == NULL)
        return;
    for (unsigned i = 0; i < o->nlower; i++)
        free(o->lower[i]);
    free(o->upper);
    free(o->work);
    free(o);
}

static int overlayfs_mount(struct mount *mount) {
    // Called with mounts_lock held: only parse strings, never resolve paths.
    struct overlay_data *o = calloc(1, sizeof(*o));
    if (o == NULL)
        return _ENOMEM;
    lock_init(&o->lock, "overlay_data\0\0\0");
    int err = ovl_parse(mount->info, o);
    if (err < 0) {
        ovl_free(o);
        return err;
    }
    o->root_stat.mode = S_IFDIR | 0755;
    o->root_stat.nlink = 2;
    o->root_stat.inode = (ino_t) atomic_fetch_add(&next_overlay_ino, 1);
    mount->data = o;
    return 0;
}

static int overlayfs_umount(struct mount *mount) {
    ovl_free(mount->data);
    mount->data = NULL;
    return 0;
}

static int overlayfs_remount(struct mount *mount, const char *info) {
    (void) mount;
    // The VFS applies ro/rw from mount flags; changing the layer stack of a
    // live mount is not supported (Linux refuses it too).
    return info[0] == '\0' ? 0 : _EINVAL;
}

static int overlayfs_statfs(struct mount *mount, struct statfsbuf *stat) {
    struct overlay_data *o = mount->data;
    char path[MAX_PATH];
    const char *dir = o->upper != NULL ? o->upper : o->lower[0];
    if (ovl_join(dir, "", path, sizeof(path)) < 0)
        return _ENAMETOOLONG;
    struct statbuf st;
    int err = generic_statat(AT_PWD, path, &st, AT_SYMLINK_NOFOLLOW_);
    if (err < 0)
        return err;
    memset(stat, 0, sizeof(*stat));
    stat->type = 0x794c7630; // OVERLAYFS_SUPER_MAGIC
    stat->bsize = 4096;
    stat->namelen = NAME_MAX;
    return 0;
}

static int overlayfs_stat(struct mount *mount, const char *path, struct statbuf *stat) {
    // May be called under mounts_lock for mount_dev() on ""; the cached root
    // stat keeps that path lock-free.
    if (path[0] == '\0') {
        *stat = ((struct overlay_data *) mount->data)->root_stat;
        return 0;
    }
    unsigned layer;
    return ovl_lookup(mount->data, path, stat, &layer);
}

static int overlayfs_fstat(struct fd *fd, struct statbuf *stat) {
    struct overlay_fd_data *d = ovl_fd_data(fd);
    struct fd *b = d->backing;
    int err = b->mount->fs->fstat(b, stat);
    if (err < 0)
        return err;
    struct overlay_data *o = fd->mount->data;
    unsigned layer;
    struct statbuf merged;
    if (ovl_lookup(o, d->relpath, &merged, &layer) == 0) {
        stat->inode = merged.inode;
        stat->dev = 0;
    }
    return 0;
}

static int overlayfs_getpath(struct fd *fd, char *buf) {
    // getpath_common prepends fd->mount->point; return the mount-relative path.
    struct overlay_fd_data *d = ovl_fd_data(fd);
    snprintf(buf, MAX_PATH + 1, "%s", d->relpath);
    return 0;
}

static int overlayfs_close(struct fd *fd) {
    ovl_fd_free(fd->fs_data);
    fd->fs_data = NULL;
    return 0;
}

static struct fd *overlayfs_open(struct mount *mount, const char *path, int flags, int mode) {
    struct overlay_data *o = mount->data;
    struct statbuf st;
    unsigned layer;
    int err = ovl_lookup(o, path, &st, &layer);
    if (err < 0 && err != _ENOENT)
        return ERR_PTR(err);
    bool exists = err == 0;
    bool create = (flags & O_CREAT_) != 0;
    bool write_intent = (flags & (O_WRONLY_ | O_RDWR_ | O_TRUNC_ | O_APPEND_)) != 0;

    if (create && (flags & O_EXCL_) && exists)
        return ERR_PTR(_EEXIST);
    if (create && !exists) {
        err = ovl_need_upper(o);
        if (err < 0)
            return ERR_PTR(err);
        // Copy up the parent so mkdir/touch of a new name in a lower-only
        // directory puts the new entry in the upper layer.
        const char *slash = strrchr(path, '/');
        if (slash != NULL) {
            char parent[MAX_PATH];
            memcpy(parent, path, (size_t) (slash - path));
            parent[slash - path] = '\0';
            unsigned dummy = 0;
            err = ovl_copy_up(o, parent, &dummy);
            if (err < 0)
                return ERR_PTR(err);
        }
    } else if (exists && layer != 0 && write_intent) {
        err = ovl_copy_up(o, path, &layer);
        if (err < 0)
            return ERR_PTR(err);
    }
    if (!exists && !create)
        return ERR_PTR(_ENOENT);

    char backing_path[MAX_PATH];
    if (create && !exists)
        layer = 0; // newly created names live only in the upper layer
    err = ovl_join_layer(o, layer, path, backing_path, sizeof(backing_path));
    if (err < 0)
        return ERR_PTR(err);
    int open_flags = flags;
    if (create && exists)
        open_flags &= ~O_CREAT_;
    struct fd *b = generic_openat(AT_PWD, backing_path, open_flags, mode);
    if (IS_ERR(b))
        return b;
    struct overlay_fd_data *d = calloc(1, sizeof(*d));
    if (d == NULL) {
        fd_close(b);
        return ERR_PTR(_ENOMEM);
    }
    d->backing = b;
    d->relpath = strdup(path);
    if (d->relpath == NULL) {
        ovl_fd_free(d);
        return ERR_PTR(_ENOMEM);
    }
    struct fd *f = fd_create(&overlay_fdops);
    if (f == NULL) {
        ovl_fd_free(d);
        return ERR_PTR(_ENOMEM);
    }
    f->fs_data = d;
    f->flags = flags;
    return f;
}

static ssize_t overlayfs_readlink(struct mount *mount, const char *path, char *buf, size_t bufsize) {
    unsigned layer;
    struct statbuf st;
    int err = ovl_lookup(mount->data, path, &st, &layer);
    if (err < 0)
        return err;
    char full[MAX_PATH];
    err = ovl_join_layer(mount->data, layer, path, full, sizeof(full));
    if (err < 0)
        return err;
    return generic_readlinkat(AT_PWD, full, buf, bufsize);
}

static int overlayfs_mkdir(struct mount *mount, const char *path, mode_t_ mode) {
    struct overlay_data *o = mount->data;
    int err = ovl_need_upper(o);
    if (err < 0)
        return err;
    struct statbuf st;
    unsigned layer;
    err = ovl_lookup(o, path, &st, &layer);
    if (err == 0)
        return _EEXIST;
    if (err != _ENOENT)
        return err;
    const char *slash = strrchr(path, '/');
    if (slash != NULL) {
        char parent[MAX_PATH];
        memcpy(parent, path, (size_t) (slash - path));
        parent[slash - path] = '\0';
        unsigned dummy = 0;
        err = ovl_copy_up(o, parent, &dummy);
        if (err < 0)
            return err;
    }
    char up[MAX_PATH];
    err = ovl_join(o->upper, path, up, sizeof(up));
    if (err < 0)
        return err;
    return generic_mkdirat(AT_PWD, up, mode);
}

static int overlayfs_mknod(struct mount *mount, const char *path, mode_t_ mode, dev_t_ dev) {
    struct overlay_data *o = mount->data;
    int err = ovl_need_upper(o);
    if (err < 0)
        return err;
    struct statbuf st;
    unsigned layer;
    if (ovl_lookup(o, path, &st, &layer) == 0)
        return _EEXIST;
    char up[MAX_PATH];
    err = ovl_join(o->upper, path, up, sizeof(up));
    if (err < 0)
        return err;
    return generic_mknodat(AT_PWD, up, mode, dev);
}

static int overlayfs_symlink(struct mount *mount, const char *target, const char *link) {
    struct overlay_data *o = mount->data;
    int err = ovl_need_upper(o);
    if (err < 0)
        return err;
    struct statbuf st;
    unsigned layer;
    if (ovl_lookup(o, link, &st, &layer) == 0)
        return _EEXIST;
    char up[MAX_PATH];
    err = ovl_join(o->upper, link, up, sizeof(up));
    if (err < 0)
        return err;
    return generic_symlinkat(target, AT_PWD, up);
}

static int overlayfs_link(struct mount *mount, const char *src, const char *dst) {
    struct overlay_data *o = mount->data;
    int err = ovl_need_upper(o);
    if (err < 0)
        return err;
    unsigned layer;
    err = ovl_copy_up(o, src, &layer);
    if (err < 0)
        return err;
    char a[MAX_PATH], b[MAX_PATH];
    err = ovl_join(o->upper, src, a, sizeof(a));
    if (err < 0)
        return err;
    err = ovl_join(o->upper, dst, b, sizeof(b));
    if (err < 0)
        return err;
    return generic_linkat(AT_PWD, a, AT_PWD, b, 0);
}

static int overlayfs_unlink(struct mount *mount, const char *path) {
    struct overlay_data *o = mount->data;
    int err = ovl_need_upper(o);
    if (err < 0)
        return err;
    struct statbuf st;
    unsigned layer;
    err = ovl_lookup(o, path, &st, &layer);
    if (err < 0)
        return err;
    if (S_ISDIR(st.mode))
        return _EISDIR;
    if (layer != 0)
        return ovl_whiteout(o, path);
    char up[MAX_PATH];
    err = ovl_join(o->upper, path, up, sizeof(up));
    if (err < 0)
        return err;
    err = generic_unlinkat(AT_PWD, up);
    if (err == 0 || err != _ENOENT)
        return err;
    // Unlink removed a .wh.* marker or whiteout: leave nothing behind.
    return 0;
}

static int overlayfs_rmdir(struct mount *mount, const char *path) {
    struct overlay_data *o = mount->data;
    int err = ovl_need_upper(o);
    if (err < 0)
        return err;
    struct statbuf st;
    unsigned layer;
    err = ovl_lookup(o, path, &st, &layer);
    if (err < 0)
        return err;
    if (!S_ISDIR(st.mode))
        return _ENOTDIR;
    // Non-empty merged directory must be refused even when the upper is empty.
    char rel[MAX_PATH];
    if (ovl_join(path, "", rel, sizeof(rel)) == 0) {
        unsigned layers = o->nlower + 1;
        for (unsigned i = 0; i < layers; i++) {
            if (i > 0 && ovl_is_opaque(o, path))
                break;
            char dir[MAX_PATH];
            if (ovl_join_layer(o, i, rel, dir, sizeof(dir)) < 0)
                continue;
            struct fd *b = generic_openat(AT_PWD, dir, O_RDONLY_ | O_DIRECTORY_, 0);
            if (IS_ERR(b))
                continue;
            struct dir_entry e;
            bool nonempty = false;
            while (b->ops->readdir != NULL && b->ops->readdir(b, &e) == 1) {
                if (strcmp(e.name, ".") == 0 || strcmp(e.name, "..") == 0 ||
                        strcmp(e.name, OVL_OPAQUE_MARKER) == 0 || ovl_is_wh_marker(e.name))
                    continue;
                char child[MAX_PATH];
                struct statbuf cs;
                if (ovl_join(rel, e.name, child, sizeof(child)) == 0 &&
                        ovl_lookup(o, child, &cs, &(unsigned) {0}) == 0) {
                    nonempty = true;
                    break;
                }
            }
            fd_close(b);
            if (nonempty)
                return _ENOTEMPTY;
        }
    }
    if (layer != 0)
        return ovl_whiteout(o, path);
    char up[MAX_PATH];
    err = ovl_join(o->upper, path, up, sizeof(up));
    if (err < 0)
        return err;
    return generic_rmdirat(AT_PWD, up);
}

static int overlayfs_rename(struct mount *mount, const char *src, const char *dst) {
    struct overlay_data *o = mount->data;
    int err = ovl_need_upper(o);
    if (err < 0)
        return err;
    struct statbuf st;
    unsigned layer;
    err = ovl_lookup(o, src, &st, &layer);
    if (err < 0)
        return err;
    err = ovl_copy_up(o, src, &layer);
    if (err < 0)
        return err;
    const char *slash = strrchr(dst, '/');
    if (slash != NULL) {
        char parent[MAX_PATH];
        memcpy(parent, dst, (size_t) (slash - dst));
        parent[slash - dst] = '\0';
        unsigned dummy = 0;
        err = ovl_copy_up(o, parent, &dummy);
        if (err < 0)
            return err;
    }
    struct statbuf dst_st;
    unsigned dst_layer;
    if (ovl_lookup(o, dst, &dst_st, &dst_layer) == 0 && dst_layer != 0) {
        err = ovl_whiteout(o, dst);
        if (err < 0)
            return err;
    }
    char a[MAX_PATH], b[MAX_PATH];
    err = ovl_join(o->upper, src, a, sizeof(a));
    if (err < 0)
        return err;
    err = ovl_join(o->upper, dst, b, sizeof(b));
    if (err < 0)
        return err;
    return generic_renameat(AT_PWD, a, AT_PWD, b, 0);
}

static int overlayfs_setattr(struct mount *mount, const char *path, struct attr attr) {
    struct overlay_data *o = mount->data;
    unsigned layer;
    int err = ovl_copy_up(o, path, &layer);
    if (err < 0)
        return err;
    char up[MAX_PATH];
    err = ovl_join(o->upper, path, up, sizeof(up));
    if (err < 0)
        return err;
    return generic_setattrat(AT_PWD, up, attr, false);
}

static int overlayfs_fsetattr(struct fd *fd, struct attr attr) {
    struct fd *b = ovl_fd_data(fd)->backing;
    return b->mount->fs->fsetattr != NULL ? b->mount->fs->fsetattr(b, attr) : _EINVAL;
}

static int overlayfs_utime(struct mount *mount, const char *path, struct timespec atime,
        struct timespec mtime, bool follow_links) {
    struct overlay_data *o = mount->data;
    unsigned layer;
    int err = ovl_copy_up(o, path, &layer);
    if (err < 0)
        return err;
    char up[MAX_PATH];
    err = ovl_join(o->upper, path, up, sizeof(up));
    if (err < 0)
        return err;
    return generic_utime(AT_PWD, up, atime, mtime, follow_links);
}

static int overlayfs_futime(struct fd *fd, struct timespec atime, struct timespec mtime) {
    struct fd *b = ovl_fd_data(fd)->backing;
    return b->mount->fs->futime != NULL ? b->mount->fs->futime(b, atime, mtime) : _EINVAL;
}

static int overlayfs_flock(struct fd *fd, int operation) {
    struct fd *b = ovl_fd_data(fd)->backing;
    return b->mount->fs->flock != NULL ? b->mount->fs->flock(b, operation) : 0;
}

const struct fs_ops overlayfs = {
    .name = "overlay", .magic = 0x794c7630,
    .may_block = true, // operations re-enter the VFS via generic_*
    .mount = overlayfs_mount,
    .umount = overlayfs_umount,
    .remount = overlayfs_remount,
    .statfs = overlayfs_statfs,
    .open = overlayfs_open,
    .close = overlayfs_close,
    .stat = overlayfs_stat,
    .fstat = overlayfs_fstat,
    .readlink = overlayfs_readlink,
    .mkdir = overlayfs_mkdir,
    .mknod = overlayfs_mknod,
    .symlink = overlayfs_symlink,
    .link = overlayfs_link,
    .unlink = overlayfs_unlink,
    .rmdir = overlayfs_rmdir,
    .rename = overlayfs_rename,
    .setattr = overlayfs_setattr,
    .fsetattr = overlayfs_fsetattr,
    .utime = overlayfs_utime,
    .futime = overlayfs_futime,
    .getpath = overlayfs_getpath,
    .flock = overlayfs_flock,
};
