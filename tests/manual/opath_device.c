// O_PATH names a device's node and opens no device: one of /dev/ptmx makes no
// terminal (runc takes one first, and a container's terminal was then /dev/pts/1),
// and the handle still opens, stats and binds what it names, whatever has been
// mounted over the name since.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/vfs.h>
#include <termios.h>
#include <unistd.h>

static int fails;
#define CHECK(ok, ...) do { int ok_ = (ok); if (!ok_) fails++; printf(ok_ ? "ok    " : "FAIL  "); \
    printf(__VA_ARGS__); printf("\n"); fflush(stdout); } while (0)

static int number(const char *ptmx) {
    int n = -1, fd = open(ptmx, O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (fd < 0 || ioctl(fd, TIOCGPTN, &n) < 0)
        n = -errno;
    if (fd >= 0)
        close(fd);
    return n;
}
static char *link_of(int fd) {
    static char path[32];
    snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    return path;
}

int main(void) {
    struct stat st;
    char c = 'x';
    int null = open("/dev/null", O_PATH | O_CLOEXEC);
    CHECK(null >= 0 && fstat(null, &st) == 0 && S_ISCHR(st.st_mode) && st.st_rdev == makedev(1, 3), "a handle on /dev/null");
    CHECK(write(null, &c, 1) < 0 && errno == EBADF, "it is not written to (%s)", strerror(errno));
    CHECK(read(null, &c, 1) < 0 && errno == EBADF, "nor read (%s)", strerror(errno));
    CHECK(fcntl(null, F_GETFL) == O_PATH, "its flags are O_PATH's (%#o)", fcntl(null, F_GETFL));
    int again = open(link_of(null), O_RDWR);
    CHECK(again >= 0 && write(again, &c, 1) == 1 && read(again, &c, 1) == 0, "opened by its link it is /dev/null (%s)", strerror(errno));
    close(again);
    CHECK(open("/dev/null", O_PATH | O_DIRECTORY) < 0 && errno == ENOTDIR, "no directory (%s)", strerror(errno));
    char name[64] = "";
    CHECK(readlink(link_of(null), name, sizeof(name) - 1) > 0 && strcmp(name, "/dev/null") == 0, "its name (%s)", name);

    if (geteuid() != 0 && unshare(CLONE_NEWUSER | CLONE_NEWNS) < 0) {
        printf("opath_device: %s (and no mounts: %s)\n", fails ? "FAIL" : "PASS", strerror(errno));
        return fails != 0;
    }
    (void) unshare(CLONE_NEWNS);
    mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);
    char dir[] = "/tmp/opath_device.XXXXXX", ptmx[64], node[96];
    if (mkdtemp(dir) == NULL || mount("devpts", dir, "devpts", 0, "newinstance,ptmxmode=0666") < 0) {
        printf("opath_device: SKIP no devpts of its own (%s)\n", strerror(errno));
        rmdir(dir);
        return fails ? 1 : 77;
    }
    snprintf(ptmx, sizeof(ptmx), "%s/ptmx", dir);
    CHECK(number(ptmx) == 0, "the first terminal is 0");
    int held = open(ptmx, O_PATH | O_CLOEXEC | O_NOFOLLOW);
    CHECK(held >= 0 && number(ptmx) == 0, "and still, with a handle on ptmx (%d)", number(ptmx));
    struct statfs fs;
    CHECK(fstatfs(held, &fs) == 0 && fs.f_type == 0x1cd1, "the handle is on a devpts (%#lx)", (unsigned long) fs.f_type);
    CHECK(statfs(link_of(held), &fs) == 0 && fs.f_type == 0x1cd1, "and by its link (%#lx)", (unsigned long) fs.f_type);
    int master = open(link_of(held), O_RDWR | O_NOCTTY), n = -1;
    CHECK(ioctl(master, TIOCGPTN, &n) == 0 && n == 0, "the one opened by the handle has it (%d)", n);
    CHECK(number(ptmx) == 1, "and the next is 1");
    close(master);
    CHECK(number(ptmx) == 0, "closed, 0 is free");

    // What changes a file by its handle does it to the node.
    snprintf(node, sizeof(node), "%s/node", dir);
    char made[64];
    strcpy(made, "/tmp/opath_node.XXXXXX");
    if (mkdtemp(made) != NULL) {
        snprintf(node, sizeof(node), "%s/null", made);
        if (mknod(node, S_IFCHR | 0600, makedev(1, 3)) == 0) {
            int h = open(node, O_PATH | O_CLOEXEC);
            struct timespec when[2] = {{.tv_sec = 1000}, {.tv_sec = 2000}};
            CHECK(chmod(link_of(h), 0640) == 0 && stat(node, &st) == 0 && (st.st_mode & 07777) == 0640, "chmod by the handle's link (%#o)", st.st_mode);
            CHECK(fchownat(h, "", 7, 8, AT_EMPTY_PATH) == 0 && stat(node, &st) == 0 && st.st_uid == 7 && st.st_gid == 8, "chown by the handle (%s)", strerror(errno));
            CHECK(utimensat(AT_FDCWD, link_of(h), when, 0) == 0 && stat(node, &st) == 0 && st.st_mtime == 2000, "its time too (%s)", strerror(errno));
            // (musl tries again by the link.)
            CHECK(syscall(SYS_fchmod, h, 0600) < 0 && errno == EBADF, "not by fchmod (%s)", strerror(errno));
            close(h);
            unlink(node);
        }
        rmdir(made);
    }

    // Covered: the handle is on what was there.
    snprintf(node, sizeof(node), "%s", "/dev/zero");
    int zero = open(node, O_PATH | O_CLOEXEC);
    CHECK(mount("/dev/null", node, NULL, MS_BIND, NULL) == 0, "/dev/null bound over /dev/zero (%s)", strerror(errno));
    int by_name = open(node, O_RDONLY), by_handle = open(link_of(zero), O_RDONLY);
    char byte = 'x';
    CHECK(read(by_name, &byte, 1) == 0, "the name is /dev/null now");
    CHECK(by_handle >= 0 && read(by_handle, &byte, 1) == 1 && byte == 0, "the handle is /dev/zero (%s)", strerror(errno));
    CHECK(fstat(zero, &st) == 0 && st.st_rdev == makedev(1, 5), "and says so (%u, %u)", major(st.st_rdev), minor(st.st_rdev));
    close(by_name);
    umount2(node, MNT_DETACH);
    umount2(ptmx, MNT_DETACH);
    umount2(dir, MNT_DETACH);
    rmdir(dir);
    printf("opath_device: %s\n", fails ? "FAIL" : "PASS");
    return fails != 0;
}
