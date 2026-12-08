// userns_map_opener.c -- a user namespace's id maps are written through
// /proc/<pid>/uid_map and gid_map, and whether a write is allowed is asked of
// two parties: the task that writes and the one that opened the file. A
// descriptor is easily handed on, or kept across a change of privilege, and
// Linux lets neither side lend the other what it lacks (map_write's
// file_ns_capable): CAP_SYS_ADMIN over the namespace is asked of the opener.
// Here one process, the root of a namespace of its own, puts its effective
// capabilities down and takes them up again around the open and the write.
// Measured on Linux 6.12.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/capability.h>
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

static struct __user_cap_data_struct full[2];

static int caps_set(int effective) {
    struct __user_cap_header_struct hdr = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2] = {full[0], full[1]};
    if (!effective)
        d[0].effective = d[1].effective = 0;
    return syscall(SYS_capset, &hdr, d);
}

// open `name` of this process with the effective set as `open_caps` says,
// write `text` with it as `write_caps` says; the write's result, errno kept.
// -2 when the open itself was refused.
static long through(const char *name, int open_caps, int write_caps, const char *text, int *open_errno) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/self/%s", name);
    if (caps_set(open_caps) < 0)
        return -3;
    int fd = open(path, O_WRONLY);
    *open_errno = errno;
    if (fd < 0) {
        caps_set(1);
        return -2;
    }
    caps_set(write_caps);
    errno = 0;
    long r = write(fd, text, strlen(text));
    int e = errno;
    caps_set(1);
    close(fd);
    errno = e;
    return r;
}

static int in_child(void) {
    int fails = 0;
#define CBAD(...) do { printf("FAIL "); printf(__VA_ARGS__); printf("\n"); fails++; } while (0)
    unsigned uid = getuid(), gid = getgid();
    if (unshare(CLONE_NEWUSER) < 0) {
        if (errno == EPERM || errno == ENOSYS || errno == EINVAL || errno == ENOSPC) {
            printf("SKIP unshare(CLONE_NEWUSER): %s\n", strerror(errno));
            return 77;
        }
        CBAD("unshare(CLONE_NEWUSER): %s", strerror(errno));
        return 1;
    }
    struct __user_cap_header_struct hdr = {_LINUX_CAPABILITY_VERSION_3, 0};
    if (syscall(SYS_capget, &hdr, full) < 0 || full[0].effective == 0) {
        CBAD("capget in the new namespace: errno %d effective %#x", errno, full[0].effective);
        return 1;
    }
    char umap[64], gmap[64];
    snprintf(umap, sizeof(umap), "0 %u 1", uid);
    snprintf(gmap, sizeof(gmap), "0 %u 1", gid);
    int oe;
    long r;

    // opened without the capability, written with it
    r = through("uid_map", 0, 1, umap, &oe);
    test_logf("uid_map opened without, written with: %ld errno %d\n", r, errno);
    if (r != -1 || errno != EPERM)
        CBAD("uid_map opened without CAP_SYS_ADMIN, written with it: %ld errno %d, want -1 EPERM", r, errno);
    // setgroups: Linux asks at the open, EACCES; refusing the write does too
    r = through("setgroups", 0, 1, "deny", &oe);
    test_logf("setgroups opened without: %ld open errno %d errno %d\n", r, oe, errno);
    if (!(r == -2 && oe == EACCES) && !(r == -1 && errno == EPERM))
        CBAD("setgroups opened without CAP_SYS_ADMIN: %ld (open errno %d, write errno %d), want it refused", r, oe, errno);
    {
        char buf[16] = "";
        int fd = open("/proc/self/setgroups", O_RDONLY);
        if (fd < 0 || read(fd, buf, sizeof(buf) - 1) <= 0 || strncmp(buf, "allow", 5) != 0)
            CBAD("setgroups reads \"%s\" after the refused write, want allow", buf);
        if (fd >= 0)
            close(fd);
    }
    // nothing above was taken: the ids are still unmapped
    if (getuid() != 65534)
        CBAD("uid reads %u before any map was written, want 65534", (unsigned) getuid());

    // both with it: the ordinary way, and it works
    r = through("setgroups", 1, 1, "deny", &oe);
    if (r != 4)
        CBAD("setgroups deny: %ld errno %d (open errno %d)", r, errno, oe);
    // Opened with it, written without: it is the opener who is asked, so
    // this is written -- one id, the caller's own, needs nothing more.
    r = through("uid_map", 1, 0, umap, &oe);
    test_logf("uid_map opened with, written without: %ld errno %d\n", r, errno);
    if (r != (long) strlen(umap))
        CBAD("uid_map opened with CAP_SYS_ADMIN, written without it: %ld errno %d, want it written", r, errno);
    r = through("gid_map", 0, 1, gmap, &oe);
    if (r != -1 || errno != EPERM)
        CBAD("gid_map opened without CAP_SYS_ADMIN, written with it: %ld errno %d, want -1 EPERM", r, errno);
    r = through("gid_map", 1, 1, gmap, &oe);
    if (r != (long) strlen(gmap))
        CBAD("gid_map written the ordinary way: %ld errno %d", r, errno);
    if (getuid() != 0 || getgid() != 0)
        CBAD("after the maps: uid %u gid %u, want 0 0", (unsigned) getuid(), (unsigned) getgid());
    return fails ? 1 : 0;
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        int f = in_child();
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
    return finish_suite("userns_map_opener");
}
