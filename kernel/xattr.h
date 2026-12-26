#ifndef KERNEL_XATTR_H
#define KERNEL_XATTR_H

#include "misc.h"

struct fd;
struct mount;
struct user_namespace;

// linux/xattr.h
#define XATTR_CREATE_ 1
#define XATTR_REPLACE_ 2
#define XATTR_NAME_MAX_ 255
#define XATTR_SIZE_MAX_ 65536
#define XATTR_LIST_MAX_ 65536

#define XATTR_NAME_CAPS_ "security.capability"

// A file's capabilities (security.capability), as exec applies them: Linux's
// cpu_vfs_cap_data.
struct file_caps {
    bool effective;
    dword_t permitted[2];
    dword_t inheritable[2];
};

// The capabilities an exec of the open file `fd` takes from it: Linux's
// get_vfs_caps_from_disk. 0 with *caps filled for a well-formed attribute of
// revision 1, 2 or 3 written for the root of the caller's user namespace or of
// one above it; _ENODATA for none that apply (no attribute, or one written
// for another root -- a sandbox's, read from outside it); _EINVAL for an
// attribute that is no valid revision at all, which fails the exec.
int xattr_exec_file_caps(struct fd *fd, struct file_caps *caps);

// A security.capability that a FUSE daemon in the user namespace `ns` keeps,
// where the root it is for goes by that namespace's ids, as the kernel has it,
// and the other way round. In place, in a buffer with room for
// XATTR_CAPS_SIZE_MAX_: the length, ENODATA for one that is for nobody here, or
// EINVAL for one that is for nobody there.
#define XATTR_CAPS_SIZE_MAX_ 24
ssize_t xattr_caps_from_ns(struct user_namespace *ns, void *value, size_t len);
ssize_t xattr_caps_to_ns(struct user_namespace *ns, void *value, size_t len);

// Linux's killpriv: a file that is written, truncated or chowned loses its
// capabilities, whoever does it. No permission is asked -- the change that
// triggers it was already allowed. Harmless on a file without them.
void xattr_kill_caps_fd(struct fd *fd);
void xattr_kill_caps_path(struct mount *mount, const char *path);
// By path, resolved as the xattr calls resolve it.
void xattr_kill_caps_at(struct fd *at, const char *path, bool follow);

#endif
