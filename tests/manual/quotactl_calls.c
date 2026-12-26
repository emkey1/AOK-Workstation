// quotactl_calls.c -- quotactl and quotactl_fd on filesystems that keep no
// quotas, which is every one in AOK: what Linux checks, in its order, before it
// says so (ENOSYS). Linux 6.18's answers, on tmpfs and /proc.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>
#include "test_common.h"

enum { SYNC = 0x800001, QUOTAON = 0x800002, GETFMT = 0x800004, GETINFO = 0x800005, SETINFO = 0x800006,
       GETQUOTA = 0x800007, SETQUOTA = 0x800008, GETNEXT = 0x800009, XGETQSTAT = 0x5805, XSETQLIM = 0x5804 };
#define CMD(cmd, type) (((unsigned) (cmd) << 8) | (type))

static void works(const char *label, long ret) {
    test_check(ret == 0, "%s: %ld, %s", label, ret, strerror(errno));
}

static char out[512];
static long by_fd(int fd, int cmd, unsigned type) { return syscall(443, fd, CMD(cmd, type), 0, out); }
static long by_name(int cmd, unsigned type, const char *special) {
    return syscall(SYS_quotactl, CMD(cmd, type), special, 0, out);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(30));
    char dir[] = "/tmp/quota.XXXXXX", ro[64], nodev[64], dev[64], blk[96], blk_nodev[96];
    if (mkdtemp(dir) == NULL) {
        perror("mkdtemp");
        return 1;
    }
    snprintf(ro, sizeof(ro), "%s/ro", dir);
    snprintf(nodev, sizeof(nodev), "%s/nodev", dir);
    snprintf(dev, sizeof(dev), "%s/dev", dir);
    snprintf(blk, sizeof(blk), "%s/dev/blk", dir);
    snprintf(blk_nodev, sizeof(blk_nodev), "%s/nodev/blk", dir);
    mkdir(ro, 0755);
    mkdir(nodev, 0755);
    mkdir(dev, 0755);
    works("a read-only mount", mount("ro", ro, "tmpfs", MS_RDONLY, NULL));
    works("a nodev mount", mount("nodev", nodev, "tmpfs", MS_NODEV, NULL));
    works("a mount with devices", mount("dev", dev, "tmpfs", 0, NULL));
    works("a block device", mknod(blk, S_IFBLK | 0600, makedev(7, 0)));
    works("one on nodev", mknod(blk_nodev, S_IFBLK | 0600, makedev(7, 0)));

    // By descriptor.
    int rw = open(dev, O_RDONLY), handle = open(dev, O_PATH), readonly = open(ro, O_RDONLY),
        proc = open("/proc", O_RDONLY);
    static const struct { const char *name; int cmd, writes; } cmds[] = {
        {"Q_SYNC", SYNC, 0}, {"Q_QUOTAON", QUOTAON, 1}, {"Q_GETFMT", GETFMT, 0}, {"Q_GETINFO", GETINFO, 0},
        {"Q_SETINFO", SETINFO, 1}, {"Q_GETQUOTA", GETQUOTA, 1}, {"Q_SETQUOTA", SETQUOTA, 1},
        {"Q_GETNEXTQUOTA", GETNEXT, 1}, {"Q_XGETQSTAT", XGETQSTAT, 0}, {"Q_XSETQLIM", XSETQLIM, 1},
        {"no command", 0x123456, 1},
    };
    for (unsigned i = 0; i < sizeof(cmds) / sizeof(cmds[0]); i++) {
        test_check_errno(cmds[i].name, by_fd(rw, cmds[i].cmd, 0), ENOSYS);
        // A command that changes something, on what cannot be changed.
        test_check_errno(cmds[i].name, by_fd(readonly, cmds[i].cmd, 0), cmds[i].writes ? EROFS : ENOSYS);
    }
    test_check_errno("an O_PATH descriptor", by_fd(handle, GETQUOTA, 1), ENOSYS);
    test_check_errno("/proc", by_fd(proc, GETINFO, 2), ENOSYS);
    test_check_errno("a type there is none of", by_fd(rw, GETQUOTA, 3), EINVAL);
    test_check_errno("and on a read-only mount", by_fd(readonly, SETQUOTA, 5), EINVAL);
    test_check_errno("no descriptor", by_fd(-1, GETQUOTA, 0), EBADF);
    test_check_errno("nor type", by_fd(-1, GETQUOTA, 9), EBADF);

    // By the device a filesystem is mounted from.
    works("Q_SYNC of every filesystem", by_name(SYNC, 0, NULL));
    test_check_errno("of a type there is none of", by_name(SYNC, 3, NULL), EINVAL);
    test_check_errno("no device", by_name(GETQUOTA, 0, NULL), ENODEV);
    test_check_errno("a bad pointer", by_name(GETQUOTA, 0, (const char *) 1), EFAULT);
    test_check_errno("a name for nothing", by_name(GETQUOTA, 0, "/nonexistent"), ENOENT);
    test_check_errno("the type comes first", by_name(GETQUOTA, 9, "/nonexistent"), EINVAL);
    test_check_errno("an empty name", by_name(GETQUOTA, 0, ""), ENOENT);
    test_check_errno("through a file", by_name(GETQUOTA, 0, "/dev/null/x"), ENOTDIR);
    test_check_errno("a directory", by_name(GETQUOTA, 0, dir), ENOTBLK);
    test_check_errno("a character device", by_name(GETQUOTA, 0, "/dev/null"), ENOTBLK);
    test_check_errno("a device nothing is mounted from", by_name(GETQUOTA, 0, blk), ENODEV);
    test_check_errno("nor synced", by_name(SYNC, 0, blk), ENODEV);
    test_check_errno("a device on a nodev mount", by_name(GETQUOTA, 0, blk_nodev), EACCES);

    // Nobody in particular is told the same, and cannot reach through a
    // directory that is not theirs.
    chmod(dev, 0700);
    pid_t child = fork();
    if (child == 0) {
        if (setgid(65534) != 0 || setuid(65534) != 0)
            _exit(9);
        test_check_errno("unprivileged", by_fd(rw, GETQUOTA, 0), ENOSYS);
        test_check_errno("unprivileged, read-only", by_fd(readonly, SETQUOTA, 0), EROFS);
        test_check_errno("unprivileged, closed directory", by_name(GETQUOTA, 0, blk), EACCES);
        _exit(finish_suite("quotactl_calls, unprivileged"));
    }
    int status;
    waitpid(child, &status, 0);
    test_check(WIFEXITED(status) && WEXITSTATUS(status) == 0, "unprivileged: %#x", status);

    close(rw);
    close(handle);
    close(readonly);
    close(proc);
    umount(ro);
    umount(nodev);
    umount(dev);
    rmdir(ro);
    rmdir(nodev);
    rmdir(dev);
    rmdir(dir);
    return finish_suite("quotactl_calls");
}
