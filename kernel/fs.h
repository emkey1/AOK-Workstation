#ifndef FS_H
#define FS_H

#include "misc.h"
#include "util/list.h"
#include "fs/stat.h"
#include "fs/dev.h"
#include "fs/fake-db.h"
#include "fs/fix_path.h"
#include "emu/memory.h"
#include <dirent.h>
#include <string.h>
#include <sqlite3.h>

struct fs_info {
    atomic_uint refcount;
    // Of those, how many are tasks' own, and how many execs that may gain
    // privilege it is held still for (exec_shares_fs). Under `lock`.
    unsigned users, in_exec;
    mode_t_ umask;
    struct fd *pwd;
    struct fd *root;
    lock_t lock;
};
struct fs_info *fs_info_new(void);
struct fs_info *fs_info_retain(struct fs_info *fs);
struct fs_info *fs_info_copy(struct fs_info *fs);
// One more task's (CLONE_FS). _EAGAIN while an exec has it held.
int fs_info_share(struct fs_info *fs);
// A task's own reference goes. Before the task stops pointing at it.
void fs_info_leave(struct fs_info *fs);
// Every process but the caller whose root, or working directory, is the
// directory `from` has it be `to` instead (pivot_root; Linux's chroot_fs_refs).
void fs_move_all(struct fd *from, struct fd *to);
void fs_info_release(struct fs_info *fs);

void fs_chdir(struct fs_info *fs, struct fd *pwd);

#define MAX_PATH 4096
#define MAX_NAME 256

struct attr {
    enum attr_type {
        attr_uid,
        attr_gid,
        attr_mode,
        attr_size,
    } type;
    union {
        uid_t_ uid;
        uid_t_ gid;
        mode_t_ mode;
        off_t_ size;
    };
};
#define make_attr(_type, thing) \
    ((struct attr) {.type = attr_##_type, ._type = thing})

#define AT_EMPTY_PATH_ 0x1000
#define AT_SYMLINK_NOFOLLOW_ 0x100
#define AT_SYMLINK_FOLLOW_ 0x400
#define AT_NO_AUTOMOUNT_ 0x800

// renameat2 flags
#define RENAME_NOREPLACE_ (1 << 0)
#define RENAME_EXCHANGE_ (1 << 1)
#define RENAME_WHITEOUT_ (1 << 2)

struct fd *generic_open(const char *path, int flags, int mode);
struct fd *generic_openat(struct fd *at, const char *path, int flags, int mode);
// generic_openat with extra path_normalize flags (fs/path.h's N_*). openat2's
// RESOLVE_* constraints ride in here.
struct fd *generic_openat_norm(struct fd *at, const char *path, int flags, int mode, int extra_norm);
// For stored, already-normalized paths (chroot prefix included): anchors at
// the real root instead of the caller's chroot, and may enter a detached
// mount's staging point. See fs/generic.c.
struct fd *generic_open_realroot(const char *path, int flags, int mode);
// A new description of the file `fd` holds, opened with `flags` by the path
// the descriptor reports -- only while that path still names that file. NULL
// when it does not: the file was unlinked or never had a path (a memfd), the
// name now belongs to another file, or the path would not open. What such a
// descriptor gets instead is the caller's to decide. EROFS for a write to a
// file on a read-only bind that is gone. See fs/generic.c.
struct fd *generic_reopen_by_path(struct fd *fd, int flags);
// A new description of the regular file `fd` holds, opened with `flags`,
// without a path: through the filesystem's fd_ops->reopen, for the files
// generic_reopen_by_path cannot reach. `check_access`: face the file's
// permissions and the mount's read-only flag as an open(2) would; exec, which
// has already asked its own question, does not. NULL when the filesystem has
// no way to (the caller decides what then), an ERR_PTR when it refuses.
struct fd *generic_reopen_pathless(struct fd *fd, int flags, bool check_access);
// Is `path` -- a descriptor's own, from generic_getpath -- still a name of the
// file the descriptor holds? Not once the file is unlinked: the path is then
// the name it had, which another file may have taken. See fs/generic.c.
bool generic_path_names_fd(const char *path, struct fd *fd);
// Linux's d_path shows a file whose name no longer reaches it -- unlinked, or
// a directory removed -- by the name it had with " (deleted)" after it, in the
// /proc/<pid> links and maps. Appends that to `path`, as generic_getpath_shown
// gave it for `fd` and before any rebase against the caller's root, when it
// applies; `size` is path's buffer. Not for getcwd, which is ENOENT there.
void generic_mark_deleted(struct fd *fd, char *path, size_t size);
// lstat of a stored, already-normalized path, anchored as generic_open_realroot
// anchors one.
int generic_lstat_realroot(const char *path, struct statbuf *stat);
// The number, type and link count of a file on `mount`, for telling a listener
// of it (kernel/notify.c). A FUSE daemon must not see that anyone listens.
int mount_stat_known(struct mount *mount, const char *path, struct statbuf *stat);
// Its number, mode, owner, group and device; nothing else of `stat` is to be used.
int mount_stat_owner(struct mount *mount, const char *path, struct statbuf *stat);
// The descriptor's full path, through the mount it was opened on: for one
// opened through a bind, the bind's path, as Linux's d_path gives it. This is
// the path a lookup starts from (a cwd, a dirfd), so it is always one that
// reaches the file: in a bind that has been lazily unmounted, where no path
// names the bind any more, it is the path through the bind's source.
int generic_getpath(struct fd *fd, char *buf);
// The path as a reader is shown it -- getcwd, readlink of the /proc/<pid>
// links, /proc/<pid>/maps. The same as generic_getpath, except in a lazily
// unmounted bind: there it is the path from the bind's own root, as Linux
// prints it, and *unreachable is set, since no root reaches it. Never walk
// it. `unreachable` must not be NULL.
int generic_getpath_shown(struct fd *fd, char *buf, bool *unreachable);
// The same file's path on the mount that backs it, ignoring any bind it was
// opened through. For a path that has to outlive the guest's binds: a
// checkpoint restore reopens by path in a boot that never made them.
int generic_getpath_backing(struct fd *fd, char *buf);
int fs_rebase_path_to_root(struct fs_info *fs, char *path);
// The path of fs's root ("/" when not chrooted) into out (MAX_PATH + 1 bytes).
int fs_root_path(struct fs_info *fs, char *out);
int fs_rebase_readlink_path(struct fs_info *fs, char *path);
int fs_rebase_shown_link_path(struct fs_info *fs, char *path);
// src_norm are the fs/path.h N_* flags the SOURCE is resolved with: which of
// N_SYMLINK_FOLLOW/N_SYMLINK_NOFOLLOW linkat's AT_SYMLINK_FOLLOW asked for,
// plus N_REALROOT | N_DETACHED_OK when the source is a stored path rather
// than a guest one (the AT_EMPTY_PATH case, whose source is generic_getpath's
// answer). The DESTINATION's resolution is fixed and not the caller's
// business.
int generic_linkat(struct fd *src_at, const char *src_raw, struct fd *dst_at, const char *dst_raw, int src_norm);
// Gives a name to the file `fd` holds, which its own path does not lead to: one
// opened O_TMPFILE, or whose other names it was not opened by. ENOENT when it
// may have none.
int generic_link_pathless(struct fd *fd, struct fd *dst_at, const char *dst_raw);
// Is it one that has had no name yet and may be given one?
bool generic_fd_nameless(struct fd *fd);
int generic_unlinkat(struct fd *at, const char *path);
int generic_rmdirat(struct fd *at, const char *path);
int generic_renameat(struct fd *src_at, const char *src, struct fd *dst_at, const char *dst, int flags);
int generic_symlinkat(const char *target, struct fd *at, const char *link);
int generic_mknodat(struct fd *at, const char *path, mode_t_ mode, dev_t_ dev);
int generic_seek(struct fd *fd, off_t_ off, int whence, size_t size);
// The sticky bit. Shared: fs/generic.c enforces it, kernel/fs.c must not
// mask it off in mkdir.
#define S_ISVTX_ 01000

#define AC_R 4
#define AC_W 2
#define AC_X 1
#define AC_F 0
// With them: access(2) and chdir(2) ask, which a FUSE daemon that decides for itself
// is told of (Linux's MAY_ACCESS and MAY_CHDIR).
#define AC_ASKED 0x100
// Instead of them: may the caller do what only a file's owner may? EPERM if not.
#define AC_OWNER 0x200
// Neither read, write nor execute: only whether the file's flags allow its times to be
// set, or with AC_W to be set to now.
#define AC_TIMES 0x400

// A file's flags, chattr's (kernel/xattr/file_flags.inc). Immutable: nothing about it
// changes, nor what a directory holds. Append-only: a file is only added to, and a
// directory's entries stay. Both are refused to root too, with EPERM.
#define FILE_IMMUTABLE_ 0x10
#define FILE_APPEND_ 0x20
#define FILE_NODUMP_ 0x40
#define FILE_NOATIME_ 0x80
// Kept as an extended attribute no guest sees.
#define XATTR_NAME_FILE_FLAGS_ FAKEFS_XATTR_FLAGS
// The object is as struct xattr_ops has it. 0 until a file has had a flag.
dword_t file_flags(struct mount *mount, const char *path, struct fd *fd);
dword_t file_flags_at(struct fd *at, const char *path, bool follow); // for a path
void file_flags_note(void); // one is there now
bool file_flags_in_use(void);
// What a new file takes of its directory's.
dword_t file_flags_inherited(dword_t dir_flags);
// A restore puts files back that have them.
void file_flags_pause(bool pause);
int generic_accessat(struct fd *dirfd, const char *path, int mode);
int generic_statat(struct fd *at, const char *path, struct statbuf *stat, int flags);
// Same as generic_statat, but also reports (via is_mount_root, when non-NULL)
// whether path resolved to exactly the root of its mount.
int generic_statat_ext(struct fd *at, const char *path, struct statbuf *stat, int flags, bool *is_mount_root);
// Also reports (via mnt_id, when non-NULL) the mountinfo/statx mount ID the
// path (or fd, for AT_EMPTY_PATH) resolved into.
int generic_statat_full(struct fd *at, const char *path, struct statbuf *stat, int flags, bool *is_mount_root, int *mnt_id);
// fstat with the mount's anonymous st_dev stamped when the fs leaves dev 0
int generic_fstat(struct fd *fd, struct statbuf *stat);
// Which file a descriptor is, as stat would name it, without asking a FUSE
// daemon. Zeros where it cannot be told.
void fd_identity(struct fd *fd, uint64_t *ino, dev_t_ *dev);
bool procfd_holds_symlink(struct mount *mount, const char *path);
// Is `path`, in procfs, a link to a file (/proc/<pid>/fd/N, exe, map_files/...)
// or to a namespace, whose text is not to be walked?
bool proc_link_names_file(const char *path);
void proc_link_machine_numbers(struct mount *mount, char *path);
// Whether the caller may follow a link in /proc/<pid>/map_files.
bool current_may_follow_map_files(void);
// stat of the file such a link holds (`link` as path_normalize_proc_link gives
// it), rather than of whatever its text names. False if it is not one to a file,
// or holds none: *stat is untouched and the walk's answer stands.
bool procfd_statat(const char *link, struct statbuf *stat, int *err_out);
// Same, for a /proc/PID/ns/* nsfs magic link. systemd's namespace-support
// probe is access() on one of these, so a miss here disables namespace setup
// for the whole unit.
bool procns_statat(const char *link, struct statbuf *stat, int *err_out);
int generic_setattrat(struct fd *at, const char *path, struct attr attr, bool follow_links);
// The same change without the caller's permission to make it: for what the
// kernel does on its own account -- a truncate stripping the set-id bits of a
// file its caller may write but does not own. EROFS still applies.
int generic_setattrat_force(struct fd *at, const char *path, struct attr attr, bool follow_links);
// chown(path, -1, -1) asks for no change at all. Linux still resolves the path
// and reports everything the resolution finds, so this runs exactly the lookup
// generic_setattrat runs and then changes nothing. See sys_fchownat_common.
int generic_setattrat_nochange(struct fd *at, const char *path, bool follow_links);
// `told`: what whoever watches is told, as in kernel/notify.h; 0 for nothing.
int generic_utime(struct fd *at, const char *path, struct timespec atime, struct timespec mtime, bool follow_links,
        uint32_t told);
ssize_t generic_readlinkat(struct fd *at, const char *path, char *buf, size_t bufsize);
// readlink(2)'s answer, which for a /proc/<pid>/{fd/N,cwd,root,exe} link is
// generic_getpath_shown's rather than the walkable one generic_readlinkat
// gives the path walk. See proc_readlink_shown in fs/proc.c.
ssize_t generic_readlinkat_shown(struct fd *at, const char *path, char *buf, size_t bufsize);
int generic_mkdirat(struct fd *at, const char *path, mode_t_ mode);

int access_check(struct statbuf *stat, int check);
// The same for a file that may have an ACL: it is `fd`, or `path` on `mount`.
// access_check goes by the mode bits alone, and is for what has only those.
// The directory a file is in, given its path in its mount.
// Of the directory a path is in, as mount_stat_owner.
int mount_parent_stat(struct mount *mount, const char *path, struct statbuf *stat);
int access_check_file(struct statbuf *stat, int check, struct mount *mount, const char *path, struct fd *fd);
// ...and for one known by the name it was stat'ed with (fs/generic.c).
int access_check_at(struct statbuf *stat, int check, struct fd *at, const char *path, bool follow);
// May change *attr: an allowed chmod can still lose its S_ISGID bit.
int setattr_check(struct statbuf *stat, struct attr *attr, struct mount *mount, const char *path, struct fd *fd);
// Linux's in_group_p(): gid is the caller's fsgid or one of its supplementary
// groups.
bool current_in_group(uid_t_ gid);

// Write a HOST buffer to a guest fd number. write(2) copies from guest memory
// first; code that already holds host memory -- natively-implemented programs
// (kernel/native.h), which run as host code and never had a guest buffer --
// needs to skip that copy rather than fake one.
ssize_t fd_write_host_buf(fd_t fd_no, const void *buf, size_t size);

// Read or write an open descriptor at its offset, with a host buffer, as read(2)
// and write(2) do. For a caller holding a struct fd, such as the app reading a
// guest file. Don't call ->read or ->write directly: /proc has only pread and
// pwrite, and a guest path can name anything.
ssize_t generic_read(struct fd *fd, void *buf, size_t size);
ssize_t generic_write(struct fd *fd, const void *buf, size_t size);

// iSH-internal mount flag, NOT part of the guest mount(2) ABI. fs/mount.c's
// sys_mount masks incoming guest flags to MS_FLAGS before calling do_mount(),
// so a guest process can never set or clear this bit; only native do_mount()
// callers (app/AppDelegate+Boot.m, and main.c's ISH_REAL_MNT_SHARED) and the
// ios filesystem's own mount (app/iOSFS.m) do. Marks a realfs mount whose
// backing directory is a single app-owned host area shared by every guest uid
// (/AOK/persist, /AOK/roots, a folder from Files) rather than a real
// multi-user filesystem: every file in it is owned, at the host, by the app's
// own uid whichever guest uid made it, and the host can record no other
// owner. realfs reports such a file as owned by whoever asks, and takes a
// chown only to that owner (fs/real.c, realfs_shared_owner).
#define MOUNT_ISH_SHARED_ (1 << 30)

struct user_namespace;
struct mount {
    const char *point;
    size_t point_len;
    const char *source;
    // Name reported for this mount in /proc/mounts and /proc/self/mountinfo
    // (df's "Filesystem" column), when the real `source` is not worth showing
    // the guest. The root's source is a host path -- on device one containing
    // the app group UUID -- which df wraps onto its own line and which the
    // guest can do nothing with, so the root reports its own name instead
    // ("Devuan6-arm64"). NULL means "report source", which is every mount the
    // guest itself made: mount(2) shows the string the guest passed, like
    // Linux. Deliberately not a copy of source: realfs (fs/real.c) and iosfs
    // (app/iOSFS.m) replace mount->source after the mount completes, and a
    // snapshot taken here would go stale.
    const char *display_source;
    const char *info;
    // A mount created by fsmount() but not yet placed by move_mount(). Linux
    // has no mountpoint for one of these at all -- it exists only as the fd --
    // so it appears in no mount listing until it is moved. AOK has no mount
    // namespaces and models it as a real mount at a hidden staging path
    // (/.ish-fsmount/<n>, fs/mount.c), which made it visible in /proc/mounts
    // and mountinfo. df then tried to statfs a 0700 staging directory it could
    // not enter and printed "Permission denied" for a mount Linux never would
    // have shown. Listed again the moment move_mount gives it a real point.
    // umount -l parks a mount that is still in use the same way, for good
    // (mount_remove_lazy): see MOUNT_STAGING_DIR below.
    bool detached;
    // umount2(MNT_DETACH): taken out of the mount table immediately so no new
    // lookup can reach it, but not torn down until the last reference on it
    // goes. See mount_remove_lazy in fs/mount.c.
    bool lazy_umount;
    int flags;
    const struct fs_ops *fs;
    unsigned refcount;
    struct list mounts;

    // Anonymous device number for this mount (Linux 0:xx semantics), stamped
    // into stat results when the filesystem doesn't provide one (stat->dev
    // left 0: tmpfs, proc, sys, devpts, cgroup...). Filesystems that derive a
    // real device (realfs/fakefs via the host st_dev) are left alone. Unique
    // per mount so st_dev comparisons (df mount matching, find -xdev, du -x)
    // can tell virtual mounts apart. Binds copy their origin's, matching
    // Linux (a bind shares the origin superblock).
    dev_t_ fake_dev;

    int root_fd;
    union {
        void *data;
        struct fakefs_db fakefs;
    };

    // Bind mounts (MS_BIND): a bind has no backing of its own. bind_origin is the
    // real mount whose storage it aliases (held with a reference for the bind's
    // lifetime), and bind_prefix is the source path relative to bind_origin->point.
    // find_mount_and_trim_path() rewrites a bound path to bind_prefix + remainder
    // and resolves it against bind_origin. NULL for ordinary mounts.
    struct mount *bind_origin;
    const char *bind_prefix;

    // A bind the kernel made for the tasks of one root and nobody else: the
    // guest path of that root ("/AOK/roots/Devuan"), or NULL for every
    // ordinary mount. Path lookup takes such a mount only for a task whose
    // root directory is that root or below it; anyone else sees what the
    // mount point holds underneath. See mount_set_scope.
    const char *scope;
    size_t scope_len;

    // This mount's ID in /proc/self/mountinfo and statx's stx_mnt_id: handed
    // out when the mount is made, then fixed for its whole life and never
    // reused (fs/mount.c). 0 for the static internal mounts no listing shows
    // (sockets and pipes, memfd); mount_id reports those as MOUNT_ID_HIDDEN.
    int id;

    // Where a busy mount was attached before umount -l parked it at a
    // staging point (mount_remove_lazy, fs/mount.c), and NULL otherwise. Its
    // filesystem's umount hook is shown this point again when the last user
    // lets go: iosfs keys a mount's bookmark by it.
    const char *attached_point;

    // A mount another was mounted over: `mount -t tmpfs none /dev` hides the
    // devpts at /dev/pts, and unmounting that tmpfs brings it back. In a
    // table of points the two would both answer for "/dev/pts" -- the longer
    // point wins every lookup, so the mount underneath stayed in view and the
    // new /dev came with the old /dev/pts in it. So a covered mount is parked
    // at a staging point, as a busy lazily-unmounted one is and for the same
    // reason (what is open in it goes on working), with the ID of the mount
    // that covers it and the point it returns to when that one goes.
    // fs/mount.c, mount_cover_below_locked.
    int covered_by;
    const char *covered_point;
    // The directory of a descriptor that something was mounted over, for lookups
    // from it: see mount_dir_covered. A bind at a staging point that its users
    // hold, and what its files are named by is `attached_point`.
    bool aside;

    // The old root after pivot_root(".", "."), and what is mounted in it. On
    // Linux it is stacked over the new root at "/", where no lookup goes
    // through it (a lookup starts at the root and never climbs onto what is
    // mounted on top of it), until umount2(".", MNT_DETACH) takes it off. In a
    // table of points the top of a stack is what lookups find, so it is put
    // at a hidden point inside the namespace instead (mnt_ns_pivot_root) and
    // listed at the point it is stacked at, `stacked_point`. pivot_over is
    // the new root's ID, on the old root alone: an unmount of the new root's
    // point takes the old root instead, as it does on Linux.
    int pivot_over;
    const char *stacked_point;

    // Copied into a mount namespace owned by a less privileged user
    // namespace than the one it came from (mnt_ns_copy): not to be unmounted
    // by itself there, nor to lose the restrictive flags it arrived with.
    bool locked;
    int locked_flags;

    // Whose filesystem this is: the user namespace of the task that mounted
    // it, by identity (user_namespace.inode; 0 for the machine's, which is
    // also every mount the app makes itself). Linux's sb->s_user_ns. A mount
    // tree copied into a namespace is made of binds, and what is asked about
    // is the filesystem underneath (mount_sb). Two rules read it:
    //   - only an administrator of that namespace may reconfigure the
    //     filesystem -- mount(MS_REMOUNT) without MS_BIND, fsconfig's
    //     reconfigure -- since that changes it for everyone who has it
    //     mounted (mount_sb_admin);
    //   - a filesystem that is not the machine's has no device nodes, however
    //     it was mounted and whatever flags its mounts carry: Linux's
    //     SB_I_NODEV (generic_open);
    //   - nobody makes a file in it whose ids that namespace does not map
    //     (mount_create_refused), which asks the namespace itself: a reference,
    //     or NULL where a restored session no longer had it.
    unsigned long sb_user_ns;
    struct user_namespace *sb_user_ns_held;

    // Propagation (fs/mount.c, "Propagation"). shared_id is the peer group
    // the mount is in, 0 for none: a mount or unmount under one member is
    // repeated under every other. master_id is the peer group it receives
    // from without giving back (a slave), 0 for none; a mount can have both.
    // Neither: private. unbindable is private, and not to be bound either.
    // What /proc/self/mountinfo prints as shared:N, master:N and unbindable.
    int shared_id;
    int master_id;
    bool unbindable;

    // While a session is being restored: the ID it had in it, or 0.
    int saved_id;

    // How many of `refcount` are overlays that have a layer here (fs/overlay.c).
    // Linux gives each a mount of its own to keep, so they do not make this one
    // busy: it is unmounted, and lives on for them.
    unsigned layered;
    // And how many are Landlock rules' (inode_get_ruled), the same.
    unsigned ruled;
    // The files open for writing on it, by this mount and not another of the same
    // filesystem: it cannot be made read-only while there are any.
    atomic_uint writers;
};
extern lock_t mounts_lock;

// Where detached mounts are parked, at "/.ish-fsmount/<n>": a mount fsmount()
// has made and move_mount() not yet placed, and a mount umount -l took out of
// the tree while something was still using it. The string model of paths
// needs SOME path to a mount -- a descriptor's path is its mount's point plus
// the path inside it, and every relative lookup starts there -- so a
// detached mount keeps one, at a point no other path can collide with. It is
// not a directory on any filesystem, the guest cannot walk into it
// (N_DETACHED_OK, fs/path.h), `..` at a staging point stays there, and a
// path shown to the guest is from the mount's own root, as Linux shows it.
#define MOUNT_STAGING_DIR "/.ish-fsmount"
// Where pivot_root(".", ".") keeps the old root, inside the new one, while it
// is stacked over it (struct mount's stacked_point); the new root's ID follows.
#define MOUNT_PIVOT_OLD "/.ish-pivot-old."

// If the first `len` bytes of the real-root path `path` start with a staging
// point -- MOUNT_STAGING_DIR, a slash, and one more component -- the length
// of that point, else 0.
static inline size_t mount_staging_point_len(const char *path, size_t len) {
    const size_t dir_len = sizeof(MOUNT_STAGING_DIR) - 1;
    if (len <= dir_len + 1 || memcmp(path, MOUNT_STAGING_DIR "/", dir_len + 1) != 0)
        return 0;
    size_t end = dir_len + 1;
    while (end < len && path[end] != '/')
        end++;
    return end > dir_len + 1 ? end : 0;
}
// Is `path` a staging point itself, or the directory they are said to be in?
static inline bool mount_staging_root_covers(const char *path) {
    return strcmp(path, MOUNT_STAGING_DIR) == 0 ||
        mount_staging_point_len(path, strlen(path)) == strlen(path);
}

// The ID of a mount no mountinfo lists: on Linux, the rootfs that the root
// mount itself is mounted on. It lies outside every process's root, so the
// root mount names it as its parent and nothing names it as its own ID (camd:
// "29 1 254:0 / / rw ..."). Never handed to a real mount.
#define MOUNT_ID_HIDDEN 1

// The mounts a listing shows, in the order it shows them; see fs/mount.c.
// Caller holds mounts_lock and frees the array.
// A filesystem mounted from inside a user namespace has no device nodes
// (struct mount's sb_user_ns).
bool mount_sb_nodev(const struct mount *mount);
// EOVERFLOW when a file the caller made on `mount` would be of an owner or a
// group that the filesystem's user namespace has no number for; else 0.
int mount_create_refused(const struct mount *mount);
struct mount **mounts_listed_locked(size_t *count_out);
struct mount **mounts_listed_locked_covered(size_t *count_out, bool covered);
// Where a listed mount is in its tree: its point, or for a covered one the
// point it is covered at.
const char *mount_listed_point(const struct mount *mount);

// returns a reference, which must be released
struct mount *mount_find(char *path);
// And how much of `path` was its point as it was found: the mount can be moved,
// or lazily unmounted, once this returns, and its point is another then.
struct mount *mount_find_len(char *path, size_t *point_len);
void mount_retain(struct mount *mount);
void mount_release(struct mount *mount);
void mount_release_locked(struct mount *mount); // for a caller holding mounts_lock
// statfs for a mount, filling in the filesystem's magic and following a bind
// to the mount that actually backs it. Every statfs(2)/fstatfs(2) variant goes
// through this; call it rather than mount->fs->statfs, which is wrong for a
// bind (see kernel/fs.c).
int mount_statfs(struct mount *mount, struct statfsbuf *stat);

// A copied snapshot of the mount table, for callers outside fs/mount.c. See
// mount_snapshot's comment there for why the traversal cannot be done by the
// caller. Free the returned array with free().
struct mount_info {
    char source[256];
    char point[256];
    char type[64];
    struct statfsbuf statfs;
    struct mount *mount; // for identity only; do not deref without the lock
};
int mount_snapshot(struct mount_info **out, size_t *count_out);
// A mount's ID, as mountinfo and statx report it; see fs/mount.c.
int mount_id(struct mount *mount);
// The ID STATX_MNT_ID_UNIQUE, statmount(2) and listmount(2) know a mount by is
// its ID plus this. As on Linux no such ID is one that mountinfo could print.
#define MOUNT_ID_UNIQUE_BASE (1ull << 31)
// As mountinfo has them (fs/proc/root.c): a mount's point as it is from a
// root, false for one outside it, in a MAX_PATH + 1 buffer; its filesystem's
// name; and what it is mounted on, for which the caller holds mounts_lock.
bool proc_mount_point_in_root(const char *point, const char *root, char *out);
const char *mount_fs_name(const struct mount *mount);
// Its options as they are listed, "" for none. A cgroup2 mount's are the
// hierarchy's, the same for every mount of it: they are written to buf.
#define MOUNT_INFO_SHOWN_MAX 128
const char *mount_info_shown(struct mount *mount, char *buf, size_t size);
// Which cgroup a cgroup2 mount, or a bind of one, shows as its root, seen from the
// reader's cgroup namespace. False for any other filesystem.
bool mount_cgroup_root_shown(struct mount *mount, char *buf, size_t size);
int proc_mountinfo_parent_id(struct mount *target);
// Rewrite an origin-relative path to its full path through `bind`, a bind
// mount of `origin` the caller holds a reference on. A lazily unmounted bind
// has no path: with `detached` NULL that is false, and otherwise the path is
// from the bind's root and *detached says so. Takes mounts_lock. See
// fs/mount.c.
// The directory `at` is, whose path is `at_path`, may be under a mount made since
// at it or above it. A lookup from the descriptor starts in the directory on Linux,
// whatever is over it: `at_path` is changed for a path that does.
void mount_dir_covered(struct fd *at, char *at_path);
// Where the directory is that such a path starts in: false for any other point.
bool mount_aside_point(const char *staging, char *point);
void mounts_changed(void); // one was made, moved or unmounted
bool mount_path_through_bind(struct mount *bind, const struct mount *origin, char *path,
                             bool *detached);
bool mount_bind_gone(const struct mount *bind);
// Put the point of the mount with ID `id` in front of `path`, a path on it;
// false if there is no such mount any more, or it is detached. Takes
// mounts_lock. See fs/mount.c.
bool mount_path_by_id(int id, char *path);
// That mount, with a reference, or NULL. Takes mounts_lock.
struct mount *mount_by_id(int id);
// The st_dev files on this mount report, i.e. mountinfo's device field; asks
// the filesystem rather than assuming, since only backing-less filesystems use
// mount->fake_dev. Follows a bind to its origin. See fs/mount.c.
dev_t_ mount_dev(struct mount *mount);

// O_PATH|O_NOFOLLOW fd referring to a symlink itself; see fs/generic.c
bool fd_is_opath_link(struct fd *fd);
bool fd_is_opath_held(struct fd *fd);
struct fd *fd_opath_held_target(struct fd *fd);
struct fd *opath_link_fd_create(struct mount *mount, const char *path);
// An O_PATH descriptor on what `fd` is open on, whatever that is; `flags` are
// what F_GETFL then says. As an O_PATH open of /proc/self/fd/N makes one.
struct fd *generic_opath_of(struct fd *fd, int flags);
// Take apart the mount tree whose top has this ID, if nothing has placed it.
// fs/mount/tree.inc.
void mount_tree_dissolve(int id);
int opath_link_fstat(struct fd *fd, struct statbuf *stat);
struct mount *opath_link_get_mount(struct fd *fd);
int opath_link_setattr(struct fd *fd, struct attr attr);
int opath_link_utime(struct fd *fd, struct timespec atime, struct timespec mtime);
ssize_t opath_link_readlink(struct fd *fd, char *buf, size_t bufsize);

// The name to report for a mount in /proc/mounts and /proc/self/mountinfo. A bind
// is a mount of the same filesystem as what it was made from, so it reports that
// one's, as on Linux; which directory of it the bind shows is mountinfo's root
// field. (Not for a /dev of our own, which has a name although it is a bind.)
static inline const char *mount_display_source(struct mount *mount) {
    if (mount->bind_origin != NULL && mount->display_source == NULL)
        mount = mount->bind_origin;
    return mount->display_source != NULL ? mount->display_source : mount->source;
}

// Set the name the mount at `point` reports in /proc/mounts and
// /proc/self/mountinfo, leaving mount->source (the host path the filesystem
// code opens) alone. Takes mounts_lock, so call it without the lock held.
int mount_set_display_source(const char *point, const char *display_source);
// Is this AOK's own /dev, which a guest mounted devtmpfs on? It is a bind of
// the directory on itself (devtmpfs_mount_over_populated in fs/mount.c), told
// apart by the name it is given, which every copy of a mount and a saved
// session carry already. The listings show it as the devtmpfs it stands for.
static inline bool mount_is_devtmpfs_in_place(const struct mount *mount) {
    return mount->bind_origin != NULL && mount->display_source != NULL &&
        strcmp(mount->display_source, "devtmpfs") == 0;
}

// True if a filesystem is mounted at exactly `point` ("/" accepted for the
// root). Takes mounts_lock, so call it without the lock held.
bool mount_exists_at_point(const char *point);

// Bind directory SOURCE onto directory POINT, as the kernel's own act (no
// capability check). Takes mounts_lock itself.
int mount_bind_dir(const char *source, const char *point);
// The same for one regular file: SOURCE shows at POINT, which must be a
// regular file already.
int mount_bind_file(const char *source, const char *point);
// Make the mount at exactly POINT visible only to tasks rooted at ROOT or
// below it (struct mount's scope). What running a program inside another
// root binds into that root gets this (kernel/foreign_exec.c): those binds
// show the BOOTED root's /home, /tmp, /dev and more at paths under
// /AOK/roots/<name>, and seen from the booted root they made
// `rm -rf /AOK/roots/<name>` delete the booted root's own home directories.
int mount_set_scope(const char *point, const char *root);
// The mounts of the machine's own tree, and of the mount namespaces that go with a
// saved session, as it describes them, each after those it is on or shows
// (fs/mount/saved.inc). Every string is allocated and
// none is NULL.
enum { MOUNT_SAVED_TYPE, MOUNT_SAVED_POINT, MOUNT_SAVED_SOURCE, MOUNT_SAVED_SHOWN, MOUNT_SAVED_INFO,
    MOUNT_SAVED_ORIGIN, MOUNT_SAVED_PREFIX, MOUNT_SAVED_SCOPE, MOUNT_SAVED_COVERED,
    MOUNT_SAVED_NAMED, // an overlay's INFO with its directories as its mounter named them
    MOUNT_SAVED_STRINGS };
enum mount_saved_kind {
    MOUNT_SAVED_FS = 1, // a filesystem a program mounted
    MOUNT_SAVED_BIND,   // a bind: PREFIX on the filesystem mounted at ORIGIN
    MOUNT_SAVED_AWAIT,  // the boot's own, which the session was using
    MOUNT_SAVED_NSFS,   // a namespace, kept by a file (nstype, ns)
    MOUNT_SAVED_STATE,  // no mount to make: how the one there was set, whoever made it
};
struct mount_saved {
    uint32_t kind;
    int32_t flags;
    int32_t shared, master, unbindable; // a STATE's: struct mount's propagation
    int32_t locked, locked_flags;       // ...and what may not be changed of it
    int32_t covered_by;                 // ...and the ID of what is mounted over it, at COVERED
    int32_t id, origin;     // its ID, and a bind's origin's: numbers of the session's
    int32_t on, over;       // the mount its point is on, and the one just below it at that point
    uint32_t parked;        // a filesystem unmounted lazily that binds still show
    uint32_t nstype;        // NSFS; NS is also an mqueue's IPC namespace, an overlay's mounter's, and which devpts one is or shows
    uint64_t ns, sb_user_ns;
    char *str[MOUNT_SAVED_STRINGS];
};
int mounts_saved(struct mount_saved **out, size_t *count_out);
// The mount with this ID, with a reference; NULL for none.
struct mount *mount_with_id(int id);
// Does it go with a session that is saved: is it in the machine's tree, or in a
// saved mount namespace's, or does something there show it? mounts_lock is held.
bool mount_is_saved_locked(const struct mount *mount);
// The same of what a normalized path from the machine's root is in, for one that
// starts at a staging point.
bool mount_path_is_saved(const char *path);
// The boot's own mounts are the ones the session had where they are.
void mounts_adopt(const struct mount_saved *saved, size_t count);
// Is the mount that had this ID there? And it itself, with a reference, or NULL.
bool mount_put_back_there(int id);
struct mount *mount_put_back_get(int id);
// The topmost mount at `point` is the one that had this ID.
void mount_put_back_mark(const char *point, int id, unsigned long sb_user_ns);
// No ID of the session's means anything any more.
void mounts_put_back_done(void);
// The mounts put back have the IDs they had, and mountinfo their order. Once every one is
// there and before anything that remembers a mount by its ID.
void mounts_put_back_ids(void);
// The staging points of a session that is restored are taken.
void mount_staging_taken(const char *point);
void mounts_saved_free(struct mount_saved *saved, size_t count);
// Make one again: 1 when it was made, 0 when something is mounted there
// already, _ENODEV when what it needs is not mounted (yet).
int mount_put_back(const struct mount_saved *saved);
// Once the rest of the session is there: the flags and the propagation of each, from the STATEs.
void mounts_put_back_state(const struct mount_saved *saved, size_t count);
// A directory, opened as chdir() and chroot() open one (search permission).
struct fd *fs_open_dir(const char *path);

// must hold mounts_lock while calling these, or traversing mounts
int do_mount(const struct fs_ops *fs, const char *source, const char *point, const char *info, int flags);
int do_umount(const char *point);
int do_umount_lazy(const char *point);
int mount_remove(struct mount *mount);
extern struct list mounts;

// do_mount/do_umount for callers outside fs/ -- the app, which attaches and
// detaches the /AOK/roots/<name> exposure mounts from its own threads while
// the guest is running. These take mounts_lock and post the mount-table
// change themselves, so call them WITHOUT the lock held. See fs/mount.c.
int mount_attach(const struct fs_ops *fs, const char *source, const char *point, const char *info, int flags);
// The app mounts some filesystems in the background, after the guest has
// started: the other roots below /AOK/roots, and /AOK/fakefs. Between
// mount_expect(point) and mount_expect_done(point), looking up a name in the
// directory `point` waits, for as long as nothing is mounted on that name, and
// so does opening `point`; so a boot script finds what it asks for. `point` is
// not copied. mount_wait_expected is the wait: for the name that ends the first
// `len` bytes of `path`, in the directory its first `dir_len` bytes name; or,
// with the two the same, for opening that directory. _EINTR for a signal, else 0.
void mount_expect(const char *point);
void mount_expect_done(const char *point);
extern _Atomic int mounts_expected;
int mount_wait_expected(const char *path, size_t len, size_t dir_len);
int mount_detach(const char *point);
// mount_detach of `point` and, lazily, of everything mounted below it; EBUSY
// without touching anything while `point` itself is in use. For the app's
// root rename and delete. See fs/mount.c.
int mount_detach_tree(const char *point);

bool mount_param_flag(const char *info, const char *flag);

// open flags
#define O_ACCMODE_ 3
// Internal only, never from the guest: the caller has already made the access
// decision that applies (see open_dir), so generic_open must not add its own.
// Chosen above every real O_* bit so it cannot collide with a guest flag word.
#define O_NOACCESS_CHECK_ (1 << 30)
// Internal too: the open is an exec's, of a program or of what runs it.
#define O_FOR_EXEC_ (1 << 29)
// And one nobody is told of, whose descriptor's use nobody is either: made to
// be what fanotify hands a program with an event (Linux's FMODE_NONOTIFY).
#define O_NONOTIFY_ (1 << 28)
// And one of a FIFO that is there, whose open waits for the other end.
#define O_FIFO_WAIT_ (1 << 27)
// And one of a device node that is there: a filesystem may leave fd->real_fd
// at -1 then, and fd->stat says what the node is.
#define O_DEV_NODE_ (1 << 26)
#define O_RDONLY_ 0
#define O_WRONLY_ (1 << 0)
#define O_RDWR_ (1 << 1)
#define O_CREAT_ (1 << 6)
#define O_EXCL_ (1 << 7)
#define O_NOCTTY_ (1 << 8)
#define O_TRUNC_ (1 << 9)
#define O_APPEND_ (1 << 10)
#define O_NONBLOCK_ (1 << 11)
// O_LARGEFILE (0100000; arm64 relocates it, calls.c). Every open by a 64-bit
// task gets it (Linux's force_o_largefile in build_open_flags) and F_GETFL
// reports it; a 32-bit task has it only if it asked, which musl always does.
#define O_ASYNC_ (1 << 13)     // fs/fasync.c
#define O_DIRECT_ (1 << 14)    // of a pipe: each write is a packet (fs/fifo.h)
#define O_LARGEFILE_ (1 << 15)
#define O_DIRECTORY_ (1 << 16)
#define O_NOFOLLOW_ (1 << 17)
#define O_NOATIME_ (1 << 18)    // a tmpfs keeps to it; elsewhere the host sets the time
#define O_CLOEXEC_ (1 << 19)
// O_PATH: same value (010000000) on i386, amd64, and asm-generic (arm64/
// riscv64), so no per-ABI translation is needed. Combined with O_NOFOLLOW on
// a final symlink it opens the symlink ITSELF (fstat sees S_IFLNK,
// readlinkat(fd, "") returns the target, read/write give EBADF) -- the
// primitive systemd's chase() uses for every path component. Without it,
// any chase() ending on a symlink got ELOOP ("Too many levels of symbolic
// links" for /etc/os-release and, fatally, the /etc/localtime timezone
// watch during Arch aarch64 boot).
#define O_PATH_ (1 << 21)
// All an O_PATH open keeps (Linux's O_PATH_FLAGS): it performs no permission
// check, so it does nothing the check would have guarded -- no access mode, no
// O_TRUNC, no O_CREAT. open() and openat() drop the rest; openat2() refuses it.
#define O_PATH_FLAGS_ (O_PATH_ | O_DIRECTORY_ | O_NOFOLLOW_ | O_CLOEXEC_)
// O_TMPFILE is this bit PLUS O_DIRECTORY, on every ABI: the directory bit is
// what makes an old kernel reject it rather than create a file called
// whatever the path said. The arm64 translation relocates O_DIRECTORY and
// leaves this one alone, so the internal value is the same for both guests.
#define O_TMPFILE_ (1 << 22)
// Every flag a program can give (Linux's VALID_OPEN_FLAGS); the same bits on
// every ABI, some of them in another order. open() and openat() drop the rest,
// and openat2() refuses it.
#define O_VALID_FLAGS_ 0x7fffc3

// generic ioctls
// On sockets 0x5411 is SIOCOUTQ (bytes queued in the send buffer); it shares
// its value with the tty TIOCOUTQ ioctl.
#define SIOCOUTQ_ 0x5411
#define FIONREAD_ 0x541b
#define FIONBIO_ 0x5421
#define FIOASYNC_ 0x5452
#define FIOSETOWN_ 0x8901
#define SIOCSPGRP_ 0x8902
#define FIOGETOWN_ 0x8903
#define SIOCGPGRP_ 0x8904
#define FIONCLEX_ 0x5450
#define FIOCLEX_ 0x5451

// All operations are optional unless otherwise specified
struct fs_ops {
    const char *name;
    int magic;

    // True for a filesystem whose operations can block indefinitely on
    // something outside the kernel (fusefs: a userspace daemon). generic.c and
    // stat.c drop names_lock across calls into such a filesystem -- holding a
    // global lock while waiting on a daemon whose own filesystem work needs
    // that lock is a deadlock, and even without the cycle it would wedge every
    // other file operation in the emulator behind one slow daemon.
    //
    // And for one whose operations wait on the kernel's own locks: procfs,
    // whose handlers take a task's lock, pids_lock and memory locks (fs/proc.c
    // has the ring that made it one).
    bool may_block;

    // renameat2 may leave a whiteout, a character device 0:0, where the file was
    // (RENAME_WHITEOUT): what an overlay's upper directory has for a deleted one.
    bool leaves_whiteouts;

    int (*mount)(struct mount *mount);
    int (*umount)(struct mount *mount);
    // Optional. Called when an existing mount moves from old_point to
    // new_point: move_mount(2), and mount(2)'s MS_MOVE. For a filesystem that
    // keeps anything keyed by where it is mounted. A mount made through the
    // new mount API is created at a private staging path (/.ish-fsmount/<n>)
    // and only moved into place afterwards, so what it saw at ->mount is not
    // where it ends up. Called without mounts_lock, holding a reference.
    void (*relocated)(struct mount *mount, const char *old_point, const char *new_point);
    // Optional. The option string of mount(2)'s MS_REMOUNT, or what fsconfig
    // set before FSCONFIG_CMD_RECONFIGURE, for a filesystem with parameters a
    // live mount can change (tmpfs's size=). Called with mounts_lock held; an
    // error leaves the mount as it was.
    int (*remount)(struct mount *mount, const char *info);
    int (*statfs)(struct mount *mount, struct statfsbuf *stat);

    struct fd *(*open)(struct mount *mount, const char *path, int flags, int mode); // required
    ssize_t (*readlink)(struct mount *mount, const char *path, char *buf, size_t bufsize);

    // These return _EPERM if not present
    int (*link)(struct mount *mount, const char *src, const char *dst);
    int (*unlink)(struct mount *mount, const char *path);
    int (*rmdir)(struct mount *mount, const char *path);
    int (*rename)(struct mount *mount, const char *src, const char *dst);
    // Two names that exist, each neither the other nor inside it, change places
    // in one step (renameat2's RENAME_EXCHANGE). _EINVAL if not present.
    int (*exchange)(struct mount *mount, const char *a, const char *b);
    int (*symlink)(struct mount *mount, const char *target, const char *link);
    int (*mknod)(struct mount *mount, const char *path, mode_t_ mode, dev_t_ dev);
    int (*mkdir)(struct mount *mount, const char *path, mode_t_ mode);

    // There's a close function in both the fs and fd to handle device files
    // where, for instance, there's a real_fd needed for getpath and also a tty
    // reference, and both need to be released when the fd is closed.
    // If they are the same function, it will only be called once.
    int (*close)(struct fd *fd);

    int (*stat)(struct mount *mount, const char *path, struct statbuf *stat); // required
    int (*fstat)(struct fd *fd, struct statbuf *stat); // required
    // Optional, for a filesystem whose stat asks somebody else: what is
    // remembered of a file, asking nobody. Good for its number, type and link
    // count. Not 0: use stat. See mount_stat_known.
    int (*stat_known)(struct mount *mount, const char *path, struct statbuf *stat);
    // Optional, for a filesystem that knows this much more cheaply than a whole
    // stat: the file's number, mode, owner, group and device, as up to date as
    // stat's, and zeroes for the rest. What a permission check wants, and so
    // what is asked of every directory on the way to a file. See
    // mount_stat_owner.
    int (*stat_owner)(struct mount *mount, const char *path, struct statbuf *stat);
    int (*setattr)(struct mount *mount, const char *path, struct attr attr);
    int (*fsetattr)(struct fd *fd, struct attr attr);
    int (*utime)(struct mount *mount, const char *path, struct timespec atime, struct timespec mtime, bool follow_links);
    // Set atime/mtime directly on an open fd (the futimens/utimensat(fd, NULL)
    // form). No path resolution happens, so it must work on unlinked files and
    // non-path fds (sockets, pipes). Optional; sys_utime_common falls back to
    // resolving the fd's own path when absent.
    int (*futime)(struct fd *fd, struct timespec atime, struct timespec mtime);
    // Returns the path of the file descriptor, null terminated, buf must be at least MAX_PATH+1
    int (*getpath)(struct fd *fd, char *buf); // required

    int (*flock)(struct fd *fd, int operation);

    // If present, called when all references to an inode_data for this
    // filesystem go away.
    void (*inode_orphaned)(struct mount *mount, ino_t inode);
};

// Extended attributes (kernel/xattr.c). Kept out of struct fs_ops on purpose:
// app/iOSFS.m defines fs_ops tables of its own, and a field appended there
// would be read past the end of any stale object the Xcode build did not
// recompile. Which filesystems keep attributes is xattr_ops_for_mount's list.
//
// These only store. Every check Linux makes above the filesystem -- the name
// and size limits, permission, the namespace rules, security.capability's
// shape -- has already been made when they are called. The object is `fd`
// when it is not NULL (the f* calls, and a /proc/PID/fd link) and `path` on
// `mount` otherwise; `fd` must work on an unlinked file. get and list follow
// getxattr(2)'s size rules: with `size` 0 the answer is the size needed, and a
// nonzero size too small for it is ERANGE. set takes XATTR_CREATE and
// XATTR_REPLACE, which it must decide atomically with the write.
struct xattr_ops {
    ssize_t (*get)(struct mount *mount, const char *path, struct fd *fd,
            const char *name, void *value, size_t size);
    int (*set)(struct mount *mount, const char *path, struct fd *fd,
            const char *name, const void *value, size_t size, int flags);
    ssize_t (*list)(struct mount *mount, const char *path, struct fd *fd,
            char *list, size_t size);
    int (*remove)(struct mount *mount, const char *path, struct fd *fd,
            const char *name);
    // An ACL (kernel/posix_acl.h) and the permission bits that go with it, as
    // one change: `value` NULL removes it, which is no error if there is none.
    // `perm` below zero leaves the mode alone; otherwise it replaces the
    // permission bits, and S_ISGID goes too with drop_setgid. NULL for a
    // filesystem that keeps no ACLs.
    int (*set_acl)(struct mount *mount, const char *path, struct fd *fd,
            const char *name, const void *value, size_t size, int perm, bool drop_setgid);
};
extern const struct xattr_ops fakefs_xattr_ops;
extern const struct xattr_ops tmpfs_xattr_ops;
// NULL for a filesystem without extended attributes (and for no mount at
// all: a pipe, a socket, an anonymous descriptor).
const struct xattr_ops *xattr_ops_for_mount(struct mount *mount);
// The object an xattr call names by path (kernel/xattr.c): resolved as stat
// resolves it -- a /proc/PID/fd/N link that is followed reaches the open file
// it names, as on Linux -- into either that file (*fd_out, retained) or a mount
// (*mount_out, retained) with the mount-relative path and its mount flags.
// guest_path_out gets the full path for inotify, or "" for the fd case. Both
// path buffers are MAX_PATH. *stat is what the permission checks look at, and
// has no more than mount_stat_owner gives: no size and no times.
int generic_xattr_lookup(struct fd *at, const char *path_raw, bool follow,
        struct fd **fd_out, struct mount **mount_out, char *path_out,
        int *mount_flags_out, char *guest_path_out, struct statbuf *stat);

struct mount *find_mount_and_trim_path(char *path);
// Same, but also reports the mount flags governing the path. For a bind these
// are NOT the returned mount's own -- see fs/generic.c. Pass NULL to ignore.
struct mount *find_mount_and_trim_path_flags(char *path, int *mount_flags);
// Same again, and also which mount the path is ON as mountinfo lists it: for a
// bind, the bind itself, where the returned mount is the origin backing it.
// `seen_id` receives its mount ID and `seen_root` whether the path is that
// mount's root. `seen_bind`, for a path on a bind, receives the bind with a
// reference the caller must release, and NULL otherwise. Any of the four may
// be NULL.
struct mount *find_mount_and_trim_path_seen(char *path, int *mount_flags, int *seen_id,
                                            bool *seen_root, struct mount **seen_bind);

// adhoc fs
struct fd *adhoc_fd_create(const struct fd_ops *ops);
// The next adhoc inode, for two fds that must SHARE one -- fs/pipe.c, where
// both ends of a pipe are one object to everything that reads /proc/<pid>/fd,
// and the only thing that tells kernel/checkpoint.c they are a pair.
qword_t adhoc_next_inode(void);
// Both ends of a fresh pipe, uninstalled, sharing `shared_inode`. For
// kernel/checkpoint.c -- see the definition in fs/pipe.c.
int pipe_create_pair(struct fd **read_end, struct fd **write_end,
        qword_t shared_inode);
// this is for the "wtf is apple smoking" section
bool is_adhoc_fd(struct fd *fd);
// What statfs(2) calls the filesystem such an fd is on, 0 for any other fd.
dword_t adhoc_statfs_type(struct fd *fd);

// filesystems
extern const struct fs_ops procfs;
extern const struct fs_ops aokfs;

// If fd refers to a /AOK/native/<name> entry, the <name> that identifies the
// natively-implemented program behind it (kernel/native.h); NULL otherwise.
// Keyed off the already-resolved fd rather than the path execve was handed, so
// a symlink from anywhere in the guest reaches the same program.
const char *aokfs_native_program_name(struct fd *fd);
extern const struct fs_ops fakefs;
extern const struct fs_ops devptsfs;
extern const struct fs_ops tmpfs;
uint64_t tmpfs_next_inode(uint64_t least);
void tmpfs_ckpt_set_inode(struct mount *mount, const char *path, uint64_t ino, struct timespec made);
extern const struct fs_ops devtmpfs;
// O_TMPFILE on these: fs/generic.c's struct unnamed_ops.
struct fd *fakefs_open_unnamed(struct mount *mount, const char *dir, int flags, int mode);
int fakefs_link_unnamed(struct fd *fd, const char *dst);
bool fakefs_unnamed_linkable(struct fd *fd);
struct fd *tmpfs_open_unnamed(struct mount *mount, const char *dir, int flags, int mode);
int tmpfs_link_unnamed(struct fd *fd, const char *dst);
bool tmpfs_unnamed_linkable(struct fd *fd);
extern const struct fs_ops sysfs;
extern const struct fs_ops cgroupfs;
extern const struct fs_ops cgroup2fs;
extern const struct fs_ops fusefs;
extern const struct fs_ops mqueuefs;
// Whether `fd` is a message queue that still has its name.
bool mqueue_fd_linked(struct fd *fd);
extern const struct fs_ops overlayfs;
void fs_register(const struct fs_ops *fs);
const struct fs_ops *fs_lookup(const char *name); // by registered name, NULL if unknown
char* get_filesystems(void); // For /proc/filesystems

// System-wide bytes moved through file-backed fds (kernel/fs.c), feeding
// /proc/vmstat's pgpgin/pgpgout (which are in KiB).
extern _Atomic qword_t io_disk_read_bytes;
extern _Atomic qword_t io_disk_write_bytes;

#endif
