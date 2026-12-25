#ifndef KERNEL_POSIX_ACL_H
#define KERNEL_POSIX_ACL_H

#include "misc.h"

struct fd;
struct mount;
struct statbuf;
struct xattr_ops;

// POSIX access control lists, as Linux keeps them: a file's in the attribute
// system.posix_acl_access, and a directory's default one, which what is made
// in it starts with, in system.posix_acl_default.
//
// An ACL is handled in the attribute's own form throughout, a header and then
// entries, which is also how the filesystems store it. The ids in a stored one
// are kernel ids; kernel/xattr.c converts them for a caller in a user
// namespace. Every stored one has passed posix_acl_valid.
#define XATTR_NAME_ACL_ACCESS_ "system.posix_acl_access"
#define XATTR_NAME_ACL_DEFAULT_ "system.posix_acl_default"

#define POSIX_ACL_VERSION_ 2
struct posix_acl_entry {
    word_t tag;
    word_t perm;
    dword_t id;
};
struct posix_acl {
    dword_t version;
    struct posix_acl_entry entries[];
};

#define ACL_USER_OBJ_ 0x01
#define ACL_USER_ 0x02
#define ACL_GROUP_OBJ_ 0x04
#define ACL_GROUP_ 0x08
#define ACL_MASK_ 0x10
#define ACL_OTHER_ 0x20
#define ACL_UNDEFINED_ID_ ((dword_t) -1)

bool posix_acl_name(const char *name);
// The number of entries in an attribute of `size` bytes, or -1 if no ACL is
// that long.
int posix_acl_count(size_t size);
// Linux's posix_acl_valid: 0 for an ACL in the one order and shape they come
// in, otherwise EINVAL.
int posix_acl_valid(const struct posix_acl *acl, int count);
// posix_acl_equiv_mode: the permission bits a file with this ACL has, and
// whether they say all of it, so that no ACL need be kept.
bool posix_acl_equiv_mode(const struct posix_acl *acl, int count, mode_t_ *perm);
// chmod of a file that has one: the group bits are the mask's, if it has one.
void posix_acl_chmod(struct posix_acl *acl, int count, mode_t_ mode);
// The ACL and the mode of a file created with `mode` in a directory with this
// default ACL: both are narrowed, in place. True if the ACL has to be kept.
bool posix_acl_create(struct posix_acl *acl, int count, mode_t_ *mode);

// Whether a filesystem keeps ACLs (its xattr_ops then have set_acl).
bool mount_keeps_acls(struct mount *mount);

// What the ACL of the file `fd`, or `path` on `mount`, says to a caller who is
// not the owner and has no capability over it: 0 or EACCES, or EAGAIN when it
// has none and the mode bits decide.
int posix_acl_permission(struct mount *mount, const char *path, struct fd *fd,
        const struct statbuf *stat, int check);

// The permission bits the umask took from the mode this thread is creating a
// file with. A default ACL is applied instead of the umask, not after it, and
// only the filesystem knows whether the directory has one: it puts these back
// if so. Zero outside a create.
extern __thread mode_t_ posix_acl_umasked;

#endif
