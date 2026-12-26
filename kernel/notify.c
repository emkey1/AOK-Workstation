// What happens to a file, said once to both who listen: inotify and fanotify.
#include "kernel/fs.h"
#include "kernel/notify.h"
#include "fs/fd.h"
#include "fs/inode.h"
#include "fs/path.h"

static bool notify_listened(void) {
    return inotify_has_instances() || fanotify_watching();
}

struct mount *notify_resolve(const char *path, char *on_mount) {
    if (path == NULL || strlen(path) >= MAX_PATH || !path_is_normalized(path))
        return NULL;
    strcpy(on_mount, path);
    struct mount *mount = find_mount_and_trim_path(on_mount);
    if (strcmp(on_mount, "/") == 0)
        on_mount[0] = '\0';
    return mount;
}

void notify_changed(const char *path, uint32_t mask) {
    inotify_path(path, mask);
    fanotify_path(path, mask);
}

void notify_fd_changed(struct fd *fd, uint32_t mask) {
    char path[MAX_PATH];
    if (notify_listened() && fd->mount != NULL && generic_getpath(fd, path) == 0)
        notify_changed(path, mask);
}

void notify_closed(struct fd *fd) {
    if (!notify_listened())
        return;
    unsigned accmode = fd_getflags(fd) & O_ACCMODE_;
    notify_fd(fd, accmode == O_WRONLY_ || accmode == O_RDWR_ ? FAN_CLOSE_WRITE_ : FAN_CLOSE_NOWRITE_);
}

void notify_created(const char *path, bool is_dir) {
    inotify_created(path, is_dir);
    fanotify_created(path, false);
}

void notify_linked(const char *old_path, const char *new_path) {
    inotify_linked(old_path, new_path);
    fanotify_created(new_path, true);
}

// Whether a file that has just lost a name lives on, by another or open. In
// the second case notify_gone is to come.
static bool notify_lives(const char *path, const struct statbuf *stat) {
    if (!S_ISDIR(stat->mode) && stat->nlink > 1)
        return true;
    char on_mount[MAX_PATH];
    struct mount *mount = notify_resolve(path, on_mount);
    if (mount == NULL)
        return false;
    bool open = inode_deleted_open(mount, stat->inode, S_ISDIR(stat->mode));
    mount_release(mount);
    return open;
}

void notify_deleted(const char *path, bool is_dir, const struct statbuf *stat) {
    if (!notify_listened())
        return;
    bool lives = stat != NULL && notify_lives(path, stat);
    inotify_deleted(path, is_dir, stat != NULL ? stat->inode : 0, lives);
    if (stat != NULL)
        fanotify_deleted(path, stat, lives);
}

void notify_moved(const char *old_path, const char *new_path, bool is_dir, const struct statbuf *lost) {
    if (!notify_listened())
        return;
    bool lives = lost != NULL && notify_lives(new_path, lost);
    inotify_moved(old_path, new_path, is_dir, INOTIFY_NO_EXCHANGE, lost, lives);
    fanotify_moved(old_path, new_path, lost, lives);
}

void notify_exchanged(const char *old_path, const char *new_path, bool is_dir, bool new_is_dir) {
    inotify_moved(old_path, new_path, is_dir, INOTIFY_EXCHANGE_FIRST, NULL, false);
    fanotify_moved(old_path, new_path, NULL, false);
    inotify_moved(new_path, old_path, new_is_dir, INOTIFY_EXCHANGE_SECOND, NULL, false);
    fanotify_moved(new_path, old_path, NULL, false);
}

void notify_gone(struct mount *mount, uint64_t ino, bool is_dir) {
    inotify_gone(mount->id, ino);
    fanotify_inode_gone(mount, ino, is_dir);
}

void notify_pause(bool pause) {
    inotify_pause(pause);
    fanotify_pause(pause);
}
