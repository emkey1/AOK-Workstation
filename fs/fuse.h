#ifndef FS_FUSE_H
#define FS_FUSE_H

#include "misc.h"

struct fd;
struct mount;
struct statbuf;
struct xattr_ops;

// What a FUSE mount's daemon has made of ACLs (kernel/posix_acl.h). One that
// said nothing of them is handed those that programs set, and only it knows
// what they mean; one that asked for FUSE_POSIX_ACL has them enforced here. In
// a user namespace the first kind has none at all.
enum fuse_acls { FUSE_ACLS_NONE, FUSE_ACLS_HANDED_ON, FUSE_ACLS_ENFORCED };
enum fuse_acls fusefs_acls(struct mount *mount);
// The access ACL of a file, as xattr_ops.get gives it, from what is remembered
// if that is as fresh as the file's attributes.
ssize_t fusefs_access_acl(struct mount *mount, const char *path, struct fd *fd, void *value, size_t size);

// Somebody is about to be refused by *stat: if it was remembered and not asked
// for, asks the daemon, in case it says otherwise by now. True if *stat is new.
// False for any other filesystem.
bool fusefs_recheck(struct mount *mount, const char *path, struct fd *fd, struct statbuf *stat);

extern const struct xattr_ops fusefs_xattr_ops;

#endif
