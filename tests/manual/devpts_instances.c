// Every devpts numbers its own terminals from 0, as a container's does, and shows no
// other's: its names, what TIOCGPTN and /proc say, its options, and TIOCGPTPEER,
// which opens the other end without a name.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
#ifndef TIOCGPTPEER
#define TIOCGPTPEER _IO('T', 0x41)
#endif

static int fails;
#define CHECK(ok, ...) do { int ok_ = (ok); if (!ok_) fails++; printf(ok_ ? "ok    " : "FAIL  "); \
    printf(__VA_ARGS__); printf("\n"); fflush(stdout); } while (0)

static int number(int master) {
    int n = -1;
    return ioctl(master, TIOCGPTN, &n) == 0 ? n : -1;
}
static int unlocked(int master) {
    int zero = 0;
    return ioctl(master, TIOCSPTLCK, &zero);
}
static int ptmx(const char *dir) {
    char path[96];
    snprintf(path, sizeof(path), "%s/ptmx", dir);
    return open(path, O_RDWR | O_NOCTTY);
}
static int slave(const char *dir, int n) {
    char path[96];
    snprintf(path, sizeof(path), "%s/%d", dir, n);
    return open(path, O_RDWR | O_NOCTTY);
}
// The names a devpts has, in order.
static const char *names(const char *dir) {
    static char all[1024];
    all[0] = '\0';
    struct dirent **list;
    int n = scandir(dir, &list, NULL, alphasort);
    for (int i = 0; i < n; i++) {
        if (list[i]->d_name[0] != '.')
            snprintf(all + strlen(all), sizeof(all) - strlen(all), "%.32s ", list[i]->d_name);
        free(list[i]);
    }
    if (n >= 0)
        free(list);
    return all;
}

int main(void) {
    char a[] = "/tmp/devpts.a.XXXXXX", b[] = "/tmp/devpts.b.XXXXXX", text[16] = "", path[96], link[128] = "";
    struct stat st;
    alarm(60);
    if (unshare(CLONE_NEWNS) < 0 || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0 ||
            mkdtemp(a) == NULL || mkdtemp(b) == NULL) {
        printf("devpts_instances: SKIP no mount namespace (%s)\n", strerror(errno));
        return 77;
    }
    int machine = open("/dev/ptmx", O_RDWR | O_NOCTTY), machines = number(machine);
    CHECK(machine >= 0 && machines >= 0, "the machine has a terminal (%d)", machines);
    // (In a user namespace with one id there is no group 5.)
    unsigned group = 5;
    int mounted = mount("p", a, "devpts", 0, "newinstance,ptmxmode=0666,mode=620,gid=5");
    if (mounted < 0 && errno == EINVAL) {
        group = 0;
        mounted = mount("p", a, "devpts", 0, "newinstance,ptmxmode=0666,mode=620,gid=0");
    }
    CHECK(mounted == 0, "one mounted (gid=%u)", group);
    CHECK(mount("p", b, "devpts", 0, "ptmxmode=0666,max=2") == 0, "and another");
    CHECK(strcmp(names(a), "ptmx ") == 0, "it shows none of the machine's (%s)", names(a));

    int a0 = ptmx(a), a1 = ptmx(a), b0 = ptmx(b), b1 = ptmx(b);
    CHECK(number(a0) == 0 && number(a1) == 1, "numbered from 0 (%d, %d)", number(a0), number(a1));
    CHECK(number(b0) == 0 && number(b1) == 1, "and so in the other (%d, %d)", number(b0), number(b1));
    CHECK(strcmp(names(a), "0 1 ptmx ") == 0, "listed (%s)", names(a));
    int more = ptmx(b);
    CHECK(more < 0 && errno == ENOSPC, "max=2: no third (%s)", strerror(errno));
    int again = open("/dev/ptmx", O_RDWR | O_NOCTTY);
    CHECK(number(again) != machines && number(again) < 64, "the machine's next is not far (%d, %d)", machines, number(again));
    snprintf(path, sizeof(path), "/dev/pts/%d", number(again));
    CHECK(access(path, F_OK) == 0, "and is in /dev/pts");

    snprintf(path, sizeof(path), "%s/1", a);
    CHECK(stat(path, &st) == 0 && st.st_rdev == makedev(136, 1) && (st.st_mode & 07777) == 0620 && st.st_gid == group &&
            st.st_uid == 0, "mode=620 and gid=: %o, %d:%d, device %d:%d", st.st_mode & 07777, (int) st.st_uid, (int) st.st_gid,
            (int) major(st.st_rdev), (int) minor(st.st_rdev));
    snprintf(path, sizeof(path), "%s/1", b);
    CHECK(stat(path, &st) == 0 && (st.st_mode & 07777) == 0600, "without, 600 (%o)", st.st_mode & 07777);

    unlocked(a1), unlocked(b1);
    int as = slave(a, 1), bs = slave(b, 1);
    CHECK(as >= 0 && bs >= 0, "opened by name");
    CHECK(write(a1, "one\n", 4) == 4 && write(b1, "two\n", 4) == 4, "typed in both");
    CHECK(read(as, text, sizeof(text)) == 4 && memcmp(text, "one\n", 4) == 0, "each its own");
    CHECK(read(bs, text, sizeof(text)) == 4 && memcmp(text, "two\n", 4) == 0, "and the other");

    // The controlling terminal, as /proc tells it.
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        setsid();
        int dev = -1;
        char line[512] = "";
        if (ioctl(as, TIOCSCTTY, 0) == 0) {
            int f = open("/proc/self/stat", O_RDONLY);
            ssize_t n = read(f, line, sizeof(line) - 1);
            char *after = n > 0 ? strrchr(line, ')') : NULL;
            if (after != NULL)
                sscanf(after + 2, "%*c %*d %*d %*d %d", &dev);
        }
        _exit(dev == (int) makedev(136, 1) ? 0 : 1);
    }
    int status = -1;
    waitpid(child, &status, 0);
    CHECK(status == 0, "and /proc/PID/stat has that number");
    close(as), close(bs);

    CHECK(ioctl(a0, TIOCGPTPEER, O_RDWR | O_NOCTTY) < 0 && errno == EIO, "the other end, but it is locked (%s)", strerror(errno));
    unlocked(a0), unlocked(machine);
    int peer = ioctl(a0, TIOCGPTPEER, O_RDWR | O_NOCTTY | O_CLOEXEC);
    CHECK(peer >= 0 && fcntl(peer, F_GETFD) == FD_CLOEXEC, "unlocked, it is given (%s)", peer < 0 ? strerror(errno) : "close on exec");
    snprintf(path, sizeof(path), "/proc/self/fd/%d", peer);
    if (readlink(path, link, sizeof(link) - 1) < 0)
        link[0] = '\0';
    snprintf(path, sizeof(path), "%s/0", a);
    CHECK(strcmp(link, path) == 0, "called %s", link);
    CHECK(write(a0, "x\n", 2) == 2 && read(peer, text, sizeof(text)) == 2 && text[0] == 'x', "what is typed arrives");
    CHECK(ioctl(peer, TIOCGPTPEER, O_RDWR | O_NOCTTY) < 0 && errno == EIO, "a slave has none (%s)", strerror(errno));
    int plain = ioctl(machine, TIOCGPTPEER, O_RDWR | O_NOCTTY);
    CHECK(plain >= 0 && fstat(plain, &st) == 0 && (int) minor(st.st_rdev) == machines, "the machine's too");
    close(plain);

    close(a0), close(peer);
    a0 = ptmx(a);
    CHECK(number(a0) == 0, "a number is used again (%d)", number(a0));
    unlocked(a0);
    CHECK(umount(a) < 0 && errno == EBUSY, "busy with a terminal open (%s)", strerror(errno));
    CHECK(umount2(a, MNT_DETACH) == 0, "but not to be let go of");
    peer = ioctl(a0, TIOCGPTPEER, O_RDWR | O_NOCTTY);
    CHECK(peer >= 0 && write(a0, "y\n", 2) == 2 && read(peer, text, sizeof(text)) == 2 && text[0] == 'y',
            "with no name left, the other end opens (%s)", peer < 0 ? strerror(errno) : "yes");

    // A root of a container's: /dev/ptmx is a device beside /dev/pts.
    snprintf(path, sizeof(path), "%s/ptmx", a);
    mkdir("/tmp/devpts.c", 0755), mkdir("/tmp/devpts.c/pts", 0755);
    if (mknod("/tmp/devpts.c/ptmx", S_IFCHR | 0666, makedev(5, 2)) == 0 || errno == EEXIST) {
        mount("p", "/tmp/devpts.c/pts", "devpts", 0, "newinstance,ptmxmode=0666");
        int c0 = ptmx("/tmp/devpts.c");
        CHECK(c0 >= 0 && number(c0) == 0 && strcmp(names("/tmp/devpts.c/pts"), "0 ptmx ") == 0,
                "a ptmx beside it makes one in it (%d; %s)", number(c0), names("/tmp/devpts.c/pts"));
        close(c0);
        umount("/tmp/devpts.c/pts");
    }
    unlink("/tmp/devpts.c/ptmx"), rmdir("/tmp/devpts.c/pts"), rmdir("/tmp/devpts.c");
    close(peer), close(a0), close(a1), close(b0), close(b1);
    umount2(b, MNT_DETACH);
    rmdir(a), rmdir(b);
    printf("devpts_instances: %s\n", fails ? "FAIL" : "PASS");
    return fails != 0;
}
