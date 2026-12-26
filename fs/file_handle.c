// name_to_handle_at and open_by_handle_at: a file by its number.
#include <string.h>
#include "kernel/calls.h"
#include "kernel/fs.h"
#include "fs/fd.h"
#include "fs/file_handle.h"
#include "fs/path.h"
#include "fs/real.h"

#define AT_HANDLE_FID_ 0x200
#define AT_HANDLE_MNT_ID_UNIQUE_ 0x1
#define AT_HANDLE_CONNECTABLE_ 0x2

// Linux's exportfs_can_decode_fh. An overlay has none there either (without
// nfs_export), nor have proc, sysfs and devpts.
bool mount_opens_handles(struct mount *mount) {
    return mount->fs == &fakefs || mount->fs == &tmpfs || mount->fs == &devtmpfs ||
        mount->fs == &cgroup2fs || mount->fs == &realfs;
}

int mount_path_of_inode(struct mount *mount, uint64_t ino, char *path) {
    if (mount->fs == &fakefs)
        return fakefs_path_of_inode(mount, ino, path);
    if (mount->fs == &realfs)
        return realfs_path_of_inode(mount, ino, path);
    if (mount_opens_handles(mount))
        return tmpfs_path_of_inode(mount, ino, path);
    return _ESTALE;
}

int file_handle_make(struct mount *mount, const struct statbuf *stat, bool fid, struct file_handle_ *out) {
    bool opens = mount_opens_handles(mount);
    if (!opens && !fid)
        return _EOPNOTSUPP;
    uint64_t ino = stat->inode;
    // No filesystem here gives a number out twice, so there is no generation to
    // tell two files with one number apart by. The type in its place keeps a
    // handle from opening a file of another kind of filesystem.
    uint32_t gen = (uint32_t) mount->fs->magic;
    memset(out, 0, sizeof(*out));
    memcpy(out->id, &ino, sizeof(ino));
    if (mount->fs == &cgroup2fs) {
        out->bytes = sizeof(ino);
        out->type = FILEID_KERNFS_;
        return 0;
    }
    memcpy(out->id + sizeof(ino), &gen, sizeof(gen));
    out->bytes = FILE_HANDLE_BYTES;
    out->type = opens ? FILEID_INO32_GEN_ : FILEID_INO64_GEN_;
    return 0;
}

int file_lookup(struct fd *at, const char *path, bool follow, int access,
        struct mount **mount_out, int *seen_id, struct statbuf *stat) {
    char mount_path[MAX_PATH], guest_path[MAX_PATH];
    struct fd *fd = NULL;
    struct mount *mount = NULL;
    int err;
    *seen_id = MOUNT_ID_HIDDEN;
    memset(stat, 0, sizeof(*stat));
    if (path[0] == '\0' && at != AT_PWD) {
        fd = fd_retain(at);
        err = generic_fstat(fd, stat);
    } else {
        int mount_flags;
        err = generic_xattr_lookup(at, path[0] == '\0' ? "." : path, follow, &fd, &mount, mount_path,
                &mount_flags, guest_path, stat);
    }
    if (err < 0) {
        if (fd != NULL)
            fd_close(fd);
        return err;
    }
    if (fd != NULL)
        mount = fd_is_opath_link(fd) ? opath_link_get_mount(fd) : fd->mount;
    if (mount == NULL) {
        if (fd != NULL)
            fd_close(fd);
        return _EOPNOTSUPP;
    }
    if (fd != NULL) {
        mount_retain(mount);
        *seen_id = fd->mnt_id != 0 ? fd->mnt_id : mount_id(mount);
        if (access != 0)
            err = access_check_file(stat, access, mount, NULL, fd);
        fd_close(fd);
    } else {
        struct mount *seen = find_mount_and_trim_path_seen(guest_path, NULL, seen_id, NULL, NULL);
        if (seen != NULL)
            mount_release(seen);
        if (access != 0)
            err = access_check_file(stat, access, mount, mount_path, NULL);
    }
    if (err < 0) {
        mount_release(mount);
        return err;
    }
    *mount_out = mount;
    return 0;
}

dword_t sys_name_to_handle_at_guest(fd_t at_f, guest_addr_t path_addr, guest_addr_t handle_addr,
        guest_addr_t mnt_id_addr, dword_t flags) {
    STRACE("name_to_handle_at(%d, %#llx, %#llx, %#llx, %#x)", at_f, (unsigned long long) path_addr,
            (unsigned long long) handle_addr, (unsigned long long) mnt_id_addr, flags);
    if (flags & ~(AT_SYMLINK_FOLLOW_ | AT_EMPTY_PATH_ | AT_HANDLE_FID_ | AT_HANDLE_MNT_ID_UNIQUE_ |
                AT_HANDLE_CONNECTABLE_))
        return _EINVAL;
    if ((flags & AT_HANDLE_FID_) && (flags & AT_HANDLE_CONNECTABLE_))
        return _EINVAL;
    // One that finds its parent too: no filesystem here has them.
    if (flags & AT_HANDLE_CONNECTABLE_)
        return _EOPNOTSUPP;

    char path[MAX_PATH];
    int err = user_read_path(path_addr, path, sizeof(path));
    if (err < 0)
        return err;
    if (path[0] == '\0' && !(flags & AT_EMPTY_PATH_))
        return _ENOENT;
    struct fd *at = at_fd_for_path(at_f, path);
    if (at == NULL)
        return _EBADF;

    struct mount *mount;
    struct statbuf stat;
    int seen_id;
    err = file_lookup(at, path, (flags & AT_SYMLINK_FOLLOW_) != 0, 0, &mount, &seen_id, &stat);
    if (err < 0)
        return err;

    struct file_handle_ handle;
    err = file_handle_make(mount, &stat, (flags & AT_HANDLE_FID_) != 0, &handle);
    mount_release(mount);
    if (err < 0)
        return err;

    uint32_t room;
    if (user_get(handle_addr, room))
        return _EFAULT;
    if (room > FILE_HANDLE_MAX_BYTES)
        return _EINVAL;
    size_t size = offsetof(struct file_handle_, id) + handle.bytes;
    if (room < handle.bytes) {
        handle.type = FILEID_INVALID_;
        size = offsetof(struct file_handle_, id);
        err = _EOVERFLOW;
    }
    if (flags & AT_HANDLE_MNT_ID_UNIQUE_) {
        qword_t id = MOUNT_ID_UNIQUE_BASE + (qword_t) seen_id;
        if (user_put(mnt_id_addr, id))
            return _EFAULT;
    } else if (user_put(mnt_id_addr, seen_id)) {
        return _EFAULT;
    }
    if (user_write(handle_addr, &handle, size))
        return _EFAULT;
    return err;
}

// The descriptor says which filesystem, and through which of its mounts.
fd_t sys_open_by_handle_at_guest(fd_t mount_f, guest_addr_t handle_addr, dword_t flags) {
    STRACE("open_by_handle_at(%d, %#llx, %#x)", mount_f, (unsigned long long) handle_addr, flags);
    struct { uint32_t bytes; int32_t type; } head;
    if (user_get(handle_addr, head))
        return _EFAULT;
    if (head.bytes > FILE_HANDLE_MAX_BYTES || head.bytes == 0 || head.type < 0)
        return _EINVAL;
    struct fd *at = mount_f == AT_FDCWD_ ? AT_PWD : f_get(mount_f);
    if (at == NULL)
        return _EBADF;
    // A number passes by every directory on the way.
    if (!current_capable(CAP_DAC_READ_SEARCH_))
        return _EPERM;
    unsigned char id[FILE_HANDLE_MAX_BYTES] = {0};
    if (user_read(handle_addr + sizeof(head), id, head.bytes))
        return _EFAULT;

    struct mount *mount, *bind = NULL;
    if (at == AT_PWD) {
        char cwd[MAX_PATH];
        int err = path_normalize(AT_PWD, ".", cwd, N_SYMLINK_FOLLOW);
        if (err < 0)
            return err;
        mount = find_mount_and_trim_path_seen(cwd, NULL, NULL, NULL, &bind);
        if (mount == NULL)
            return _ESTALE;
    } else {
        mount = fd_is_opath_link(at) ? opath_link_get_mount(at) : at->mount;
        if (mount == NULL)
            return _ESTALE;
        mount_retain(mount);
        bind = at->bind_mount;
        if (bind != NULL)
            mount_retain(bind);
    }

    uint64_t ino;
    uint32_t gen;
    memcpy(&ino, id, sizeof(ino));
    memcpy(&gen, id + sizeof(ino), sizeof(gen));
    struct fd *fd = ERR_PTR(_ESTALE);
    char path[MAX_PATH];
    bool ours = mount->fs == &cgroup2fs ?
        head.type == FILEID_KERNFS_ && head.bytes == sizeof(ino) :
        head.type == FILEID_INO32_GEN_ && head.bytes == FILE_HANDLE_BYTES && gen == (uint32_t) mount->fs->magic;
    if (ours && mount_path_of_inode(mount, ino, path) >= 0 &&
            ((bind != NULL && mount_path_through_bind(bind, mount, path, NULL)) ||
             mount_path_by_id(mount_id(mount), path))) {
        fd = generic_open_realroot(path[0] != '\0' ? path : "/",
                (int) ((flags & O_VALID_FLAGS_ & ~(O_CREAT_ | O_EXCL_)) | O_NOFOLLOW_), 0);
        // The name may have gone to another file since, or be under a mount.
        struct statbuf stat = {};
        if (!IS_ERR(fd)) {
            if (generic_fstat(fd, &stat) < 0 || stat.inode != ino) {
                fd_close(fd);
                fd = ERR_PTR(_ESTALE);
            } else if (!(flags & O_NOFOLLOW_)) {
                fd->flags &= ~O_NOFOLLOW_;
            }
        } else if (PTR_ERR(fd) == _ENOENT) {
            fd = ERR_PTR(_ESTALE);
        }
    }
    if (bind != NULL)
        mount_release(bind);
    mount_release(mount);
    if (IS_ERR(fd))
        return PTR_ERR(fd);
    return f_install(fd, flags);
}

dword_t sys_name_to_handle_at(fd_t at, addr_t path, addr_t handle, addr_t mnt_id, dword_t flags) {
    return sys_name_to_handle_at_guest(at, path, handle, mnt_id, flags);
}
fd_t sys_open_by_handle_at(fd_t mount, addr_t handle, dword_t flags) {
    return sys_open_by_handle_at_guest(mount, handle, flags);
}
