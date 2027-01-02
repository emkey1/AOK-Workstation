// overlayfs (fs/overlay.c): what the rest of the kernel needs of it.
#ifndef FS_OVERLAY_H
#define FS_OVERLAY_H
#include <stdbool.h>
#include <stddef.h>

struct fd;
struct fifo_file;
struct mount;
struct xattr_ops;

// An overlay's options name directories, and looking one up takes mounts_lock,
// which do_mount is called with. So whoever mounts one calls overlay_prepare
// first, without the lock: it reads the options and holds the layers for the
// do_mount of an overlay this thread makes next. overlay_prepare_drop after
// it lets go of whatever that did not take. `realroot` is for paths the kernel
// kept, which are not to be read through the caller's chroot.
int overlay_prepare(const char *options, bool realroot);
void overlay_prepare_drop(void);

// An option from fsconfig as mount(2)'s string would have it. False if it does
// not fit.
bool overlay_escape_option(const char *key, const char *value, char *out, size_t size);

// False for one mounted without an upperdir, which nothing makes writable.
bool overlay_is_writable(const struct mount *mount);
// Options that mount it again from anywhere: every path absolute; or `named`, as they were
// given. malloc'd.
char *overlay_saved_options(struct mount *mount, bool named);
// The user namespace whose rules its mounter was under, NULL for none; and of one
// that is made again, those two of the one there was, before do_mount.
struct user_namespace *overlay_mounter(struct mount *mount);
int overlay_prepare_as(const char *named, struct user_namespace *mounter);
// The FIFO behind an open one, NULL for anything else (as tmpfs_fd_fifo).
struct fifo_file *overlay_fd_fifo(struct fd *fd);
// The layer's file behind an open one, retained; NULL for anything else. It is another
// after a copy-up, and may be an overlay's in turn.
struct fd *overlay_fd_layers(struct fd *fd);

extern const struct xattr_ops overlay_xattr_ops;

#endif
