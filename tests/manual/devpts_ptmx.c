// Every devpts has a ptmx, which opens as a new terminal's master: a container's
// /dev/ptmx is a link to it. ptmxmode= is its mode, and none is 0.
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
#include <termios.h>
#include <unistd.h>

static int fails;
#define CHECK(ok, ...) do { int ok_ = (ok); if (!ok_) fails++; printf(ok_ ? "ok    " : "FAIL  "); \
    printf(__VA_ARGS__); printf("\n"); fflush(stdout); } while (0)

int main(void) {
    char dir[] = "/tmp/devpts.XXXXXX", ptmx[64], slave[64];
    if (unshare(CLONE_NEWNS) < 0 || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0 || mkdtemp(dir) == NULL) {
        printf("devpts_ptmx: SKIP no mount namespace (%s)\n", strerror(errno));
        return 77;
    }
    snprintf(ptmx, sizeof(ptmx), "%s/ptmx", dir);
    struct stat st;
    CHECK(mount("p", dir, "devpts", 0, "newinstance") == 0, "mounted");
    CHECK(stat(ptmx, &st) == 0 && S_ISCHR(st.st_mode) && st.st_rdev == makedev(5, 2), "it has a ptmx");
    CHECK((st.st_mode & 07777) == 0, "which is nobody's (%o)", st.st_mode & 07777);
    CHECK(st.st_nlink == 1 && st.st_uid == 0 && st.st_ino == 2, "one of root's (%lu links, inode %lu)",
            (unsigned long) st.st_nlink, (unsigned long) st.st_ino);
    CHECK(umount(dir) == 0, "unmounted");

    CHECK(mount("p", dir, "devpts", 0, "newinstance,ptmxmode=0666,mode=620") == 0, "mounted with ptmxmode=0666");
    CHECK(stat(ptmx, &st) == 0 && (st.st_mode & 07777) == 0666, "so it is everybody's (%o)", st.st_mode & 07777);
    int seen = 0;
    DIR *list = opendir(dir);
    for (struct dirent *e; (e = readdir(list)) != NULL; )
        if (strcmp(e->d_name, "ptmx") == 0)
            seen += e->d_ino == st.st_ino ? 1 : 100;
    closedir(list);
    CHECK(seen == 1, "listed once (%d)", seen);

    int master = open(ptmx, O_RDWR | O_NOCTTY), number = -1, zero = 0;
    CHECK(master >= 0 && ioctl(master, TIOCGPTN, &number) == 0, "opened: a terminal, %d (%s)", number, strerror(errno));
    CHECK(ioctl(master, TIOCSPTLCK, &zero) == 0, "unlocked");
    snprintf(slave, sizeof(slave), "%s/%d", dir, number);
    CHECK(stat(slave, &st) == 0 && major(st.st_rdev) == 136 && (int) minor(st.st_rdev) == number && st.st_nlink == 1, "%s is there", slave);
    int tty = open(slave, O_RDWR | O_NOCTTY);
    char text[8] = "";
    CHECK(tty >= 0 && write(master, "hello\n", 6) == 6 && read(tty, text, sizeof(text)) == 6 && memcmp(text, "hello\n", 6) == 0,
            "what is typed arrives");
    int second = open(ptmx, O_RDWR | O_NOCTTY), other = -1;
    CHECK(second >= 0 && ioctl(second, TIOCGPTN, &other) == 0 && other != number, "opened again: another (%d)", other);
    close(second), close(tty), close(master);
    CHECK(stat(slave, &st) < 0 && errno == ENOENT, "closed, it is gone");
    CHECK(chmod(ptmx, 0600) == 0 && stat(ptmx, &st) == 0 && (st.st_mode & 07777) == 0600, "its mode can be changed (%o)", st.st_mode & 07777);
    CHECK(unlink(ptmx) < 0 && errno == EPERM, "it cannot be removed (%s)", strerror(errno));
    umount(dir), rmdir(dir);
    printf("devpts_ptmx: %s\n", fails ? "FAIL" : "PASS");
    return fails != 0;
}
