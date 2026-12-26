// quotactl(2) and quotactl_fd(2). No filesystem in AOK keeps disk quotas, and
// what Linux says of one that keeps none is ENOSYS -- after it has looked at
// everything else about the call, which is what tells a caller whether it asked
// properly. So this is Linux's checking, in Linux's order, and then that answer,
// as on a tmpfs, an overlay or a /proc there. systemd and the quota tools take it
// for a filesystem without quotas and carry on.
//
// quotactl_fd names the filesystem by any descriptor on it, an O_PATH one too.
// quotactl names it by the block device it is mounted from, and no filesystem in
// AOK is mounted from one, so a block device it accepts has nothing on it:
// ENODEV.
//
// Measured on Linux 6.18 by tests/manual/quotactl_calls.c.
#include "kernel/calls.h"
#include "kernel/fs.h"
#include "fs/fd.h"
#include "fs/path.h"

#define QUOTA_TYPES_ 3 // user, group, project
#define Q_SYNC_ 0x800001
#define Q_GETFMT_ 0x800004
#define Q_GETINFO_ 0x800005
#define Q_XGETQUOTA_ 0x5803
#define Q_XGETQSTAT_ 0x5805
#define Q_XQUOTASYNC_ 0x5807
#define Q_XGETQSTATV_ 0x5808
#define Q_XGETNEXTQUOTA_ 0x5809

// Linux's quotactl_cmd_write: does the command need a mount that can be
// written? Everything does but these, reading one user's limits (Q_GETQUOTA)
// and a command there is none of included.
static bool quota_cmd_writes(dword_t cmd) {
    switch (cmd) {
        case Q_SYNC_:
        case Q_GETFMT_:
        case Q_GETINFO_:
        case Q_XGETQUOTA_:
        case Q_XGETQSTAT_:
        case Q_XQUOTASYNC_:
        case Q_XGETQSTATV_:
        case Q_XGETNEXTQUOTA_:
            return false;
        default:
            return true;
    }
}

// The mount a descriptor is on: a bind mount has flags of its own.
static const struct mount *quota_fd_mount(struct fd *fd) {
    if (fd_is_opath_held(fd))
        fd = fd_opath_held_target(fd);
    if (fd_is_opath_link(fd))
        return fd->opath_link.mount;
    return fd->bind_mount != NULL ? fd->bind_mount : fd->mount;
}

int_t sys_quotactl_fd_guest(fd_t f, dword_t cmd, dword_t id, guest_addr_t addr) {
    STRACE("quotactl_fd(%d, %#x, %u, %#llx)", f, cmd, id, (unsigned long long) addr);
    struct fd *fd = f_get_retain(f);
    if (fd == NULL)
        return _EBADF;
    int_t err = _ENOSYS;
    if ((cmd & 0xff) >= QUOTA_TYPES_) {
        err = _EINVAL;
    } else if (quota_cmd_writes(cmd >> 8)) {
        const struct mount *mount = quota_fd_mount(fd);
        if (mount != NULL && (mount->flags & MS_READONLY_))
            err = _EROFS;
    }
    fd_close(fd);
    return err;
}

int_t sys_quotactl_fd(fd_t f, dword_t cmd, dword_t id, addr_t addr) {
    return sys_quotactl_fd_guest(f, cmd, id, addr);
}

int_t sys_quotactl_guest(dword_t cmd, guest_addr_t special_addr, dword_t id, guest_addr_t addr) {
    STRACE("quotactl(%#x, %#llx, %u, %#llx)", cmd, (unsigned long long) special_addr, id,
           (unsigned long long) addr);
    if ((cmd & 0xff) >= QUOTA_TYPES_)
        return _EINVAL;
    // With no device, Q_SYNC is every filesystem that keeps quotas: none.
    if (special_addr == 0)
        return cmd >> 8 == Q_SYNC_ ? 0 : _ENODEV;
    char special[MAX_PATH];
    int err = user_read_path(special_addr, special, sizeof(special));
    if (err < 0)
        return err;
    struct fd *fd = generic_openat(AT_PWD, special, O_PATH_, 0);
    if (IS_ERR(fd))
        return (int_t) PTR_ERR(fd);
    const struct mount *mount = quota_fd_mount(fd);
    if (!S_ISBLK(fd->type))
        err = _ENOTBLK;
    else if (mount != NULL && ((mount->flags & MS_NODEV_) || mount_sb_nodev(mount)))
        err = _EACCES;
    else
        err = _ENODEV;
    fd_close(fd);
    return err;
}

int_t sys_quotactl(dword_t cmd, addr_t special_addr, dword_t id, addr_t addr) {
    return sys_quotactl_guest(cmd, special_addr, id, addr);
}
