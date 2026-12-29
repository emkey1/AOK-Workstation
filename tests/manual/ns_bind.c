// A namespace bound to a file is kept by the mount, with nobody in it: `ip netns
// add`, and what Podman makes for each container's network. It used to be a bind
// of the process's file in /proc, and went when the process did.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
#define CHECK(ok, ...) do { int ok_ = (ok); if (!ok_) fails++; printf(ok_ ? "ok    " : "FAIL  "); \
    printf(__VA_ARGS__); printf("\n"); fflush(stdout); } while (0)

static char dir[] = "/tmp/nsbind.XXXXXX";
static ino_t inode_of(const char *path) {
    struct stat st;
    return stat(path, &st) < 0 ? 0 : st.st_ino;
}
static int mounted(const char *path, char *root, char *type) {
    FILE *f = fopen("/proc/self/mountinfo", "r");
    char line[1024], point[256];
    int n = 0;
    while (fgets(line, sizeof(line), f) != NULL)
        if (sscanf(line, "%*d %*d %*s %63s %255s", root, point) == 2 && strcmp(point, path) == 0) {
            sscanf(strstr(line, " - "), " - %31s", type);
            n++;
        }
    fclose(f);
    return n;
}

static void one(const char *kind, int flag) {
    char path[64], other[64], source[64], root[64] = "", type[32] = "", want[64];
    snprintf(path, sizeof(path), "%s/%s", dir, kind);
    snprintf(other, sizeof(other), "%s/%s2", dir, kind);
    snprintf(source, sizeof(source), "/proc/self/ns/%s", kind);
    close(open(path, O_CREAT | O_WRONLY, 0644)), close(open(other, O_CREAT | O_WRONLY, 0644));
    ino_t mine = inode_of(source), made = 0;
    int pipes[2];
    if (pipe(pipes) < 0)
        return;
    pid_t child = fork();
    if (child == 0) {
        ino_t n = unshare(flag) < 0 ? 0 : inode_of(source);
        if (n != 0 && mount(source, path, NULL, MS_BIND, NULL) < 0)
            n = 0;
        _exit(write(pipes[1], &n, sizeof(n)) < 0);
    }
    close(pipes[1]);
    if (read(pipes[0], &made, sizeof(made)) < 0)
        made = 0;
    close(pipes[0]);
    waitpid(child, NULL, 0);
    CHECK(made != 0 && made != mine, "%s: one made and bound (%lu)", kind, (unsigned long) made);
    CHECK(inode_of(path) == made, "%s: there after its process", kind);
    struct stat a, b;
    CHECK(stat(path, &a) == 0 && stat(source, &b) == 0 && a.st_dev == b.st_dev && S_ISREG(a.st_mode) && (a.st_mode & 07777) == 0444,
            "%s: on the same filesystem as every other", kind);
    struct statfs fs;
    CHECK(statfs(path, &fs) == 0 && fs.f_type == 0x6e736673, "%s: nsfs", kind);
    snprintf(want, sizeof(want), "%s:[%lu]", kind, (unsigned long) made);
    CHECK(mounted(path, root, type) == 1 && strcmp(root, want) == 0 && strcmp(type, "nsfs") == 0, "%s: listed as %s (%s)", kind, root, type);
    child = fork();
    if (child == 0) {
        int fd = open(path, O_RDONLY);
        _exit(fd < 0 ? 1 : setns(fd, flag) < 0 ? 2 : inode_of(source) != made ? 3 : 0);
    }
    int status;
    waitpid(child, &status, 0);
    CHECK(status == 0, "%s: entered (%#x)", kind, status);
    CHECK(open(path, O_WRONLY) < 0 && errno == EPERM, "%s: not written (%s)", kind, strerror(errno));

    CHECK(mount(path, other, NULL, MS_BIND, NULL) == 0 && inode_of(other) == made, "%s: bound a second time", kind);
    CHECK(umount(path) == 0 && inode_of(path) != made, "%s: the first unmounted", kind);
    CHECK(inode_of(other) == made, "%s: and the second still there", kind);
    int held = open(other, O_RDONLY);
    CHECK(umount2(other, MNT_DETACH) == 0 && inode_of(other) != made, "%s: and that one unmounted, held open", kind);
    child = fork();
    if (child == 0)
        _exit(setns(held, flag) < 0 ? 2 : inode_of(source) != made ? 3 : 0);
    waitpid(child, &status, 0);
    CHECK(status == 0, "%s: entered by what is held (%#x)", kind, status);
    close(held);

    // By a descriptor's link, as systemd and Podman's own library do it.
    held = open(source, O_RDONLY);
    snprintf(want, sizeof(want), "/proc/self/fd/%d", held);
    CHECK(mount(want, path, NULL, MS_BIND, NULL) == 0 && inode_of(path) == mine, "%s: bound by a descriptor", kind);
    close(held);
    umount(path);
    CHECK(mount(source, dir, NULL, MS_BIND, NULL) < 0 && errno == ENOTDIR, "%s: not over a directory", kind);
    unlink(path), unlink(other);
}

int main(void) {
    if (unshare(CLONE_NEWNS) < 0 || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0 || mkdtemp(dir) == NULL) {
        printf("ns_bind: SKIP no mount namespace (%s)\n", strerror(errno));
        return 77;
    }
    one("net", CLONE_NEWNET);
    one("uts", CLONE_NEWUTS);
    one("ipc", CLONE_NEWIPC);
    char path[64];
    snprintf(path, sizeof(path), "%s/mnt", dir);
    close(open(path, O_CREAT | O_WRONLY, 0644));
    CHECK(mount("/proc/self/ns/mnt", path, NULL, MS_BIND, NULL) < 0 && errno == EINVAL, "a mount namespace is not kept in itself (%s)", strerror(errno));
    // A thread's, after the thread is gone, and copied into a new mount namespace.
    snprintf(path, sizeof(path), "%s/copied", dir);
    close(open(path, O_CREAT | O_WRONLY, 0644));
    ino_t mine = inode_of("/proc/self/ns/net");
    CHECK(mount("/proc/thread-self/ns/net", path, NULL, MS_BIND, NULL) == 0, "a thread's");
    pid_t child = fork();
    if (child == 0)
        _exit(unshare(CLONE_NEWNS) < 0 ? 1 : inode_of(path) != mine ? 2 : umount(path) < 0 ? 3 : 0);
    int status;
    waitpid(child, &status, 0);
    CHECK(status == 0, "a new mount namespace has it too (%#x)", status);
    CHECK(inode_of(path) == mine, "and what is unmounted there is not here");
    umount(path), unlink(path);
    snprintf(path, sizeof(path), "%s/mnt", dir);
    unlink(path), rmdir(dir);
    printf("ns_bind: %s\n", fails ? "FAIL" : "PASS");
    return fails != 0;
}
