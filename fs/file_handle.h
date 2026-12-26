#ifndef FS_FILE_HANDLE_H
#define FS_FILE_HANDLE_H

#include <stdbool.h>
#include <stdint.h>
#include "fs/stat.h"

// What name_to_handle_at gives a program, and fanotify's events carry: a file
// named by its number on its filesystem, not by a path. struct file_handle is
// the first two fields and as many of the bytes as handle_bytes says.
#define FILE_HANDLE_MAX_BYTES 128
#define FILE_HANDLE_BYTES 12
#define FILEID_INO32_GEN_ 1     // the number, and the filesystem's type
#define FILEID_INO64_GEN_ 0x81  // the same, of a filesystem that opens none
#define FILEID_KERNFS_ 0xfe     // cgroup2: the number alone, 8 bytes
#define FILEID_INVALID_ 0xff

struct file_handle_ {
    uint32_t bytes;
    int32_t type;
    unsigned char id[FILE_HANDLE_BYTES];
};

struct mount;
struct fd;
// The handle of a file on `mount`, which is no bind. With `fid`, a handle only
// to compare (AT_HANDLE_FID), which every filesystem has; without, one that
// open_by_handle_at takes, or _EOPNOTSUPP.
int file_handle_make(struct mount *mount, const struct statbuf *stat, bool fid, struct file_handle_ *out);
bool mount_opens_handles(struct mount *mount);
// Where on `mount` the file with this number is, any one of its names, or
// _ESTALE. `path` is a MAX_PATH buffer.
int mount_path_of_inode(struct mount *mount, uint64_t ino, char *path);

// The file at `path` from `at`, or `at` itself for an empty one, as a caller who
// keeps to the file and not its name wants it: its filesystem (`mount`, with a
// reference), which mount it is seen on, and what it is. With `access` (AC_R),
// _EACCES unless the caller has that too.
int file_lookup(struct fd *at, const char *path, bool follow, int access,
        struct mount **mount, int *seen_id, struct statbuf *stat);

// Each filesystem's part of that.
int fakefs_path_of_inode(struct mount *mount, uint64_t ino, char *path);
int tmpfs_path_of_inode(struct mount *mount, uint64_t ino, char *path);
int realfs_path_of_inode(struct mount *mount, uint64_t ino, char *path);

#endif
