#ifndef KERNEL_NOTIFY_H
#define KERNEL_NOTIFY_H

// What happens to a file, for inotify and fanotify both. Call with neither
// inodes_lock nor the fd's lock held. A path is a normalized one from the real
// root; `mask` is of fanotify.h's FAN_ values.

#include <stdbool.h>
#include <stdint.h>
#include "kernel/fanotify.h"
#include "kernel/inotify.h"

struct fd;
struct mount;
struct statbuf;

// Something was done with an open file. No news of an O_PATH descriptor, nor of
// one the kernel opened for itself.
static inline void notify_fd(struct fd *fd, uint32_t mask) {
    inotify_fd(fd, mask);
    fanotify_file(fd, mask);
}
// Something was done to the file, not through a descriptor that says so.
void notify_changed(const char *path, uint32_t mask);
void notify_fd_changed(struct fd *fd, uint32_t mask);

void notify_closed(struct fd *fd); // as its last user goes
void notify_created(const char *path, bool is_dir);
void notify_linked(const char *old_path, const char *new_path);
// `stat` is from before, or NULL when it could not be had. fanotify_going comes
// before a name goes.
void notify_deleted(const char *path, bool is_dir, const struct statbuf *stat);
// `lost`: what the new name was of, if anything.
void notify_moved(const char *old_path, const char *new_path, bool is_dir, const struct statbuf *lost);
void notify_exchanged(const char *old_path, const char *new_path, bool is_dir, bool new_is_dir);
// Which filesystem a path is on, with a reference, and where on it (MAX_PATH
// bytes). A root is "", here and in `path`, which may also say "/". NULL for what is no path: generic_getpath says
// "pipe:[7]" of a pipe.
struct mount *notify_resolve(const char *path, char *on_mount);
// While a restore opens what was open (kernel/checkpoint/restore_task.inc).
void notify_pause(bool pause);
// The last user of a file with no name is gone (fs/inode.c).
void notify_gone(struct mount *mount, uint64_t ino, bool is_dir);

#endif
