// POSIX access control lists: the rules, which are Linux's fs/posix_acl.c. The
// attribute calls are in kernel/xattr.c, the storage in fs/fake.c and fs/tmp.c.

#include <stdlib.h>
#include <string.h>
#include "kernel/calls.h"
#include "kernel/errno.h"
#include "kernel/fs.h"
#include "kernel/posix_acl.h"
#include "kernel/xattr.h"
#include "fs/fuse.h"
#include "fs/stat.h"

__thread mode_t_ posix_acl_umasked;

bool posix_acl_name(const char *name) {
    return strcmp(name, XATTR_NAME_ACL_ACCESS_) == 0 || strcmp(name, XATTR_NAME_ACL_DEFAULT_) == 0;
}

int posix_acl_count(size_t size) {
    if (size < sizeof(struct posix_acl))
        return -1;
    size -= sizeof(struct posix_acl);
    if (size % sizeof(struct posix_acl_entry) != 0)
        return -1;
    return (int) (size / sizeof(struct posix_acl_entry));
}

int posix_acl_valid(const struct posix_acl *acl, int count) {
    // The tag that may come next; users and groups may repeat.
    int state = ACL_USER_OBJ_;
    bool needs_mask = false;
    for (int i = 0; i < count; i++) {
        const struct posix_acl_entry *e = &acl->entries[i];
        if (e->perm & ~7)
            return _EINVAL;
        switch (e->tag) {
            case ACL_USER_OBJ_:
                if (state != ACL_USER_OBJ_)
                    return _EINVAL;
                state = ACL_USER_;
                break;
            case ACL_USER_:
                if (state != ACL_USER_ || e->id == ACL_UNDEFINED_ID_)
                    return _EINVAL;
                needs_mask = true;
                break;
            case ACL_GROUP_OBJ_:
                if (state != ACL_USER_)
                    return _EINVAL;
                state = ACL_GROUP_;
                break;
            case ACL_GROUP_:
                if (state != ACL_GROUP_ || e->id == ACL_UNDEFINED_ID_)
                    return _EINVAL;
                needs_mask = true;
                break;
            case ACL_MASK_:
                if (state != ACL_GROUP_)
                    return _EINVAL;
                state = ACL_OTHER_;
                break;
            case ACL_OTHER_:
                if (state != ACL_OTHER_ && !(state == ACL_GROUP_ && !needs_mask))
                    return _EINVAL;
                state = 0;
                break;
            default:
                return _EINVAL;
        }
    }
    return state == 0 ? 0 : _EINVAL;
}

bool posix_acl_equiv_mode(const struct posix_acl *acl, int count, mode_t_ *perm) {
    mode_t_ mode = 0;
    bool equiv = true;
    for (int i = 0; i < count; i++) {
        const struct posix_acl_entry *e = &acl->entries[i];
        switch (e->tag) {
            case ACL_USER_OBJ_: mode |= e->perm << 6; break;
            case ACL_GROUP_OBJ_: mode |= e->perm << 3; break;
            case ACL_OTHER_: mode |= e->perm; break;
            case ACL_MASK_:
                mode = (mode & ~070) | e->perm << 3;
                equiv = false;
                break;
            default:
                equiv = false;
        }
    }
    *perm = mode;
    return equiv;
}

static struct posix_acl_entry *acl_find(struct posix_acl *acl, int count, word_t tag) {
    for (int i = 0; i < count; i++)
        if (acl->entries[i].tag == tag)
            return &acl->entries[i];
    return NULL;
}

// The entry the group bits of the mode stand for.
static struct posix_acl_entry *acl_group_class(struct posix_acl *acl, int count) {
    struct posix_acl_entry *mask = acl_find(acl, count, ACL_MASK_);
    return mask != NULL ? mask : acl_find(acl, count, ACL_GROUP_OBJ_);
}

void posix_acl_chmod(struct posix_acl *acl, int count, mode_t_ mode) {
    acl_find(acl, count, ACL_USER_OBJ_)->perm = mode >> 6 & 7;
    acl_group_class(acl, count)->perm = mode >> 3 & 7;
    acl_find(acl, count, ACL_OTHER_)->perm = mode & 7;
}

bool posix_acl_create(struct posix_acl *acl, int count, mode_t_ *mode) {
    struct posix_acl_entry *user = acl_find(acl, count, ACL_USER_OBJ_);
    struct posix_acl_entry *group = acl_group_class(acl, count);
    struct posix_acl_entry *other = acl_find(acl, count, ACL_OTHER_);
    user->perm &= *mode >> 6;
    group->perm &= *mode >> 3;
    other->perm &= *mode;
    *mode = (*mode & ~0777) | user->perm << 6 | group->perm << 3 | other->perm;
    mode_t_ perm;
    return !posix_acl_equiv_mode(acl, count, &perm);
}

bool mount_keeps_acls(struct mount *mount) {
    return mount != NULL && (mount->fs == &fakefs || mount->fs == &tmpfs ||
        mount->fs == &devtmpfs || mount->fs == &overlayfs ||
        (mount->fs == &fusefs && fusefs_acls(mount) != FUSE_ACLS_NONE));
}

static int acl_check(const struct posix_acl *acl, int count, const struct statbuf *stat, int check) {
    // The first entry that is the caller's decides, narrowed by the mask; of
    // the groups, the first that grants all that is asked.
    int perm = -1;
    bool in_a_group = false;
    for (int i = 0; i < count && perm < 0; i++) {
        const struct posix_acl_entry *e = &acl->entries[i];
        switch (e->tag) {
            case ACL_USER_OBJ_:
                if (current->fsuid == stat->uid)
                    return (e->perm & check) == check ? 0 : _EACCES;
                break;
            case ACL_USER_:
                if (current->fsuid == e->id)
                    perm = e->perm;
                break;
            case ACL_GROUP_OBJ_:
            case ACL_GROUP_:
                if (current_in_group(e->tag == ACL_GROUP_ ? e->id : stat->gid)) {
                    in_a_group = true;
                    if ((e->perm & check) == check)
                        perm = e->perm;
                }
                break;
            case ACL_OTHER_:
                if (in_a_group)
                    return _EACCES;
                return (e->perm & check) == check ? 0 : _EACCES;
        }
    }
    for (int i = 0; i < count; i++)
        if (acl->entries[i].tag == ACL_MASK_)
            perm &= acl->entries[i].perm;
    return (perm & check) == check ? 0 : _EACCES;
}

int posix_acl_permission(struct mount *mount, const char *path, struct fd *fd,
        const struct statbuf *stat, int check) {
    if (!mount_keeps_acls(mount))
        return _EAGAIN;
    bool fuse = mount->fs == &fusefs;
    if (fuse && fusefs_acls(mount) != FUSE_ACLS_ENFORCED)
        return _EAGAIN;
    const struct xattr_ops *ops = xattr_ops_for_mount(mount);
    // Nearly every ACL fits here.
    char small[sizeof(struct posix_acl) + 16 * sizeof(struct posix_acl_entry)]
        __attribute__((aligned(4)));
    void *value = small;
    ssize_t len = fuse ? fusefs_access_acl(mount, path, fd, small, sizeof(small)) :
        ops->get(mount, path, fd, XATTR_NAME_ACL_ACCESS_, small, sizeof(small));
    if (len == _ERANGE) {
        value = malloc(XATTR_SIZE_MAX_);
        if (value == NULL)
            return _ENOMEM;
        len = fuse ? fusefs_access_acl(mount, path, fd, value, XATTR_SIZE_MAX_) :
            ops->get(mount, path, fd, XATTR_NAME_ACL_ACCESS_, value, XATTR_SIZE_MAX_);
    }
    int err;
    if (len == _ENODATA || len == _EOPNOTSUPP)
        err = _EAGAIN;      // (an overlay's layer may keep none)
    else if (len < 0 && fuse)
        err = len == _EINVAL ? _EACCES : (int) len;
    else if (len < 0)
        err = _EACCES;      // it went away since the stat
    else {
        int count = posix_acl_count((size_t) len);
        // Not one of ours, if a root came with it: it grants nothing.
        err = posix_acl_valid(value, count) < 0 ? _EACCES : acl_check(value, count, stat, check);
    }
    if (value != small)
        free(value);
    return err;
}
