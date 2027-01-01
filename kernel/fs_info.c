#include <string.h>
#include "kernel/fs.h"
#include "kernel/task.h"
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

// The same directory of the same mount: a bind mount of it elsewhere, or another
// namespace's copy, is a different place.
static bool same_place(struct fd *fd, struct fd *from, const char *from_path) {
    char path[MAX_PATH];
    return fd->mount == from->mount && generic_getpath(fd, path) >= 0 && strcmp(path, from_path) == 0;
}

static void fs_move(struct fs_info *fs, struct fd *from, const char *from_path, struct fd *to) {
    struct fd **const places[] = {&fs->root, &fs->pwd};
    for (int i = 0; i < 2; i++) {
        lock(&fs->lock, 0);
        struct fd *was = *places[i] != NULL ? fd_retain(*places[i]) : NULL;
        unlock(&fs->lock);
        if (was == NULL)
            continue;
        // Looked up outside the lock. One who has gone elsewhere since stays there.
        if (same_place(was, from, from_path)) {
            lock(&fs->lock, 0);
            bool still = *places[i] == was;
            if (still)
                *places[i] = fd_retain(to);
            unlock(&fs->lock);
            if (still)
                fd_close(was); // the reference that was fs's
        }
        fd_close(was);
    }
}

void fs_move_all(struct fd *from, struct fd *to) {
    char from_path[MAX_PATH];
    struct task_snapshot all = {0};
    if (generic_getpath(from, from_path) < 0 || task_snapshot_collect(&all, false) < 0)
        return;
    for (unsigned i = 0; i < all.count; i++) {
        struct task *task = all.tasks[i];
        if (!task_lock_unless_exiting(task))
            continue;
        struct fs_info *fs = task->fs != NULL && task->fs != current->fs ? fs_info_retain(task->fs) : NULL;
        unlock(&task->general_lock);
        if (fs == NULL)
            continue;
        fs_move(fs, from, from_path, to);
        fs_info_release(fs);
    }
    task_snapshot_release(&all);
}
