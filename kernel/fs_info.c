#include "kernel/fs.h"
#include "fs/fd.h"

struct fs_info *fs_info_new() {
    struct fs_info *fs = malloc(sizeof(struct fs_info));
    if (fs == NULL)
        return NULL;
    fs->refcount = 1;
    fs->users = 1;
    fs->in_exec = 0;
    fs->umask = 0;
    fs->pwd = fs->root = NULL;
    lock_init(&fs->lock, "fs_info\0");
    return fs;
}

struct fs_info *fs_info_retain(struct fs_info *fs) {
    fs->refcount++;
    return fs;
}

int fs_info_share(struct fs_info *fs) {
    lock(&fs->lock, 0);
    int err = fs->in_exec > 0 ? _EAGAIN : 0;
    if (err == 0) {
        fs->users++;
        fs->refcount++;
    }
    unlock(&fs->lock);
    return err;
}

void fs_info_leave(struct fs_info *fs) {
    lock(&fs->lock, 0);
    fs->users--;
    unlock(&fs->lock);
}

struct fs_info *fs_info_copy(struct fs_info *fs) {
    struct fs_info *new_fs = fs_info_new();
    if (new_fs == NULL)
        return NULL;
    // Another thread may be changing directory, and closes the old one once it has.
    lock(&fs->lock, 0);
    new_fs->umask = fs->umask;
    new_fs->pwd = fd_retain(fs->pwd);
    new_fs->root = fd_retain(fs->root);
    unlock(&fs->lock);
    return new_fs;
}

void fs_info_release(struct fs_info *fs) {
    if (--fs->refcount == 0) {
        fd_close(fs->pwd);
        fd_close(fs->root);
        free(fs);
    }
}
