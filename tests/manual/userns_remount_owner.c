// userns_remount_owner.c -- a filesystem belongs to the user namespace it
// was mounted in, and only an administrator of that namespace may
// reconfigure it. A process that makes itself root of a user namespace and a
// mount namespace gets a copy of the mount tree, and the filesystems in it
// are still the machine's: mount(MS_REMOUNT) on one is EPERM, whatever the
// options, because a remount reconfigures the filesystem for everyone who
// has it mounted -- a tmpfs's size, read-only. The mount's own flags are the
// namespace's to change (MS_REMOUNT|MS_BIND), and a filesystem it mounts
// itself is its own to reconfigure. Measured on Linux 6.12.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <unistd.h>
#include "test_common.h"

static void bad(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    printf("FAIL ");
    vprintf(fmt, ap);
    printf("\n");
    va_end(ap);
    failures_total++;
}

static int fails;
#define CBAD(...) do { printf("FAIL "); printf(__VA_ARGS__); printf("\n"); fails++; } while (0)

static int write_file(const char *path, const char *text) {
    int fd = open(path, O_WRONLY);
    if (fd < 0)
        return -1;
    int ok = write(fd, text, strlen(text)) == (ssize_t) strlen(text);
    close(fd);
    return ok ? 0 : -1;
}

// The mount flags a mount has now, so that a remount asks to change none of
// them (a copied mount's are locked, and changing one is refused for that
// reason before anything else is looked at).
static unsigned long flags_of(const char *path) {
    struct statvfs v;
    unsigned long f = 0;
    if (statvfs(path, &v) < 0)
        return 0;
    if (v.f_flag & ST_RDONLY) f |= MS_RDONLY;
    if (v.f_flag & ST_NOSUID) f |= MS_NOSUID;
    if (v.f_flag & ST_NODEV) f |= MS_NODEV;
    if (v.f_flag & ST_NOEXEC) f |= MS_NOEXEC;
    if (v.f_flag & ST_NOATIME) f |= MS_NOATIME;
    if (v.f_flag & ST_NODIRATIME) f |= MS_NODIRATIME;
    if (v.f_flag & ST_RELATIME) f |= MS_RELATIME;
    return f;
}

// A tmpfs mounted by the test as the machine's root, when it is that.
static char made_shared[64];

static int in_ns(void) {
    unsigned uid = getuid(), gid = getgid();
    char map[64];
    // an inherited tmpfs to ask about: the one main() mounted, or one that
    // is there
    const char *shared = made_shared[0] != '\0' ? made_shared : NULL;
    static const char *const candidates[] = {"/dev/shm", "/run", "/tmp", "/dev"};
    for (unsigned i = 0; i < sizeof(candidates) / sizeof(candidates[0]) && shared == NULL; i++) {
        struct statfs sfs;
        struct stat a, b;
        char up[64];
        snprintf(up, sizeof(up), "%s/..", candidates[i]);
        if (statfs(candidates[i], &sfs) == 0 && sfs.f_type == 0x01021994 &&
                stat(candidates[i], &a) == 0 && stat(up, &b) == 0 && a.st_dev != b.st_dev)
            shared = candidates[i];
    }
    if (unshare(CLONE_NEWUSER | CLONE_NEWNS) < 0) {
        printf("SKIP unshare(CLONE_NEWUSER|CLONE_NEWNS): %s\n", strerror(errno));
        return 77;
    }
    write_file("/proc/self/setgroups", "deny");
    snprintf(map, sizeof(map), "0 %u 1", uid);
    if (write_file("/proc/self/uid_map", map) < 0)
        CBAD("uid_map: %s", strerror(errno));
    snprintf(map, sizeof(map), "0 %u 1", gid);
    if (write_file("/proc/self/gid_map", map) < 0)
        CBAD("gid_map: %s", strerror(errno));

    // the machine's filesystems: the root, and a tmpfs
    const char *theirs[2] = {"/", shared};
    for (int i = 0; i < 2; i++) {
        const char *p = theirs[i];
        if (p == NULL) {
            test_logf("no inherited tmpfs mount to ask about\n");
            continue;
        }
        unsigned long f = flags_of(p);
        struct statfs before, after;
        statfs(p, &before);
        errno = 0;
        int r = mount(NULL, p, NULL, MS_REMOUNT | f, NULL);
        test_logf("remount %-8s flags %#lx: %d errno %d\n", p, f, r, errno);
        if (r != -1 || errno != EPERM)
            CBAD("remount of the machine's %s from a user namespace: %d errno %d, want -1 EPERM", p, r, errno);
        if (i == 1) {
            errno = 0;
            r = mount(NULL, p, NULL, MS_REMOUNT | f, "size=64k");
            test_logf("remount %-8s size=64k: %d errno %d\n", p, r, errno);
            if (r != -1 || errno != EPERM)
                CBAD("remount,size= of the machine's %s from a user namespace: %d errno %d, want -1 EPERM", p, r, errno);
            statfs(p, &after);
            if (after.f_blocks != before.f_blocks)
                CBAD("%s went from %llu blocks to %llu", p, (unsigned long long) before.f_blocks,
                     (unsigned long long) after.f_blocks);
        }
        // the mount's own flags are another matter
        errno = 0;
        r = mount(NULL, p, NULL, MS_REMOUNT | MS_BIND | f, NULL);
        test_logf("remount,bind %-8s: %d errno %d\n", p, r, errno);
        if (r != 0)
            CBAD("remount,bind of %s with its own flags: errno %d", p, errno);
    }

    // a filesystem of the namespace's own
    char dir[] = "/tmp/userns_remount_owner.XXXXXX";
    if (mkdtemp(dir) == NULL) {
        CBAD("mkdtemp: %s", strerror(errno));
        return 1;
    }
    if (mount("tmpfs", dir, "tmpfs", 0, "size=1m") < 0) {
        CBAD("mounting a tmpfs in the namespace: %s", strerror(errno));
    } else {
        struct statfs a, b;
        statfs(dir, &a);
        if (mount(NULL, dir, NULL, MS_REMOUNT, "size=2m") < 0)
            CBAD("remount,size= of the namespace's own tmpfs: %s", strerror(errno));
        statfs(dir, &b);
        test_logf("own tmpfs: %llu -> %llu bytes\n", (unsigned long long) a.f_blocks * a.f_bsize,
                  (unsigned long long) b.f_blocks * b.f_bsize);
        if ((unsigned long long) b.f_blocks * b.f_bsize != 2u << 20)
            CBAD("own tmpfs after remount,size=2m: %llu bytes", (unsigned long long) b.f_blocks * b.f_bsize);
        if (mount(NULL, dir, NULL, MS_REMOUNT | MS_RDONLY, NULL) < 0)
            CBAD("remount,ro of the namespace's own tmpfs: %s", strerror(errno));
        umount(dir);
    }
    rmdir(dir);
    return fails ? 1 : 0;
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    if (geteuid() == 0) {
        strcpy(made_shared, "/tmp/userns_remount_owner.shared.XXXXXX");
        if (mkdtemp(made_shared) == NULL || mount("tmpfs", made_shared, "tmpfs", 0, "size=1m") < 0) {
            test_logf("no tmpfs of the test's own: %s\n", strerror(errno));
            rmdir(made_shared);
            made_shared[0] = '\0';
        }
    }
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        int f = in_ns();
        fflush(stdout);
        _exit(f);
    }
    int st;
    if (pid < 0 || waitpid(pid, &st, 0) != pid)
        bad("fork/waitpid: %s", strerror(errno));
    else if (WIFEXITED(st) && WEXITSTATUS(st) == 77)
        test_logf("skipped: no user namespaces here\n");
    else if (!WIFEXITED(st) || WEXITSTATUS(st) != 0)
        bad("child status %#x", st);
    if (made_shared[0] != '\0') {
        // still the machine's to reconfigure
        if (mount(NULL, made_shared, NULL, MS_REMOUNT, "size=2m") < 0)
            bad("remount,size= of its own tmpfs by the machine's root: %s", strerror(errno));
        umount(made_shared);
        rmdir(made_shared);
    }
    return finish_suite("userns_remount_owner");
}
