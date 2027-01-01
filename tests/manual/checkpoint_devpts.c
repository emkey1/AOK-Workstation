// checkpoint_devpts.c -- a devpts with terminals of its own, across a checkpoint:
// each has the number and the name it had, and no other devpts shows it. Driven by
// checkpoint_devpts.sh. One is mounted in the machine's tree; the other in a mount
// namespace, whose master a process outside holds, as a container's monitor does.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#define HERE "/tmp/ckpt-devpts"
static int fails;
static FILE *out;
#define CHECK(ok, ...) do { int ok_ = (ok); if (!ok_) fails++; fprintf(out, ok_ ? "ok    " : "FAIL  "); \
    fprintf(out, __VA_ARGS__); fprintf(out, "\n"); fflush(out); } while (0)

static int number(int master) {
    int n = -1;
    return ioctl(master, TIOCGPTN, &n) == 0 ? n : -1;
}
static int ptmx(void) {
    int zero = 0, m = open(HERE "/ptmx", O_RDWR | O_NOCTTY);
    ioctl(m, TIOCSPTLCK, &zero);
    return m;
}
static const char *names(const char *dir) {
    static char all[1024];
    all[0] = '\0';
    struct dirent **list;
    int n = scandir(dir, &list, NULL, alphasort);
    for (int i = 0; i < n; i++)
        if (list[i]->d_name[0] != '.')
            snprintf(all + strlen(all), sizeof(all) - strlen(all), "%.32s ", list[i]->d_name);
    return all;
}

// What the process on terminal `n` of the devpts at HERE, its descriptor 0 and its
// controlling terminal, sees of it.
static void look(const char *who, int n) {
    struct stat st, named;
    char path[64], link[128] = "";
    int dev = -1;
    CHECK(fstat(0, &st) == 0 && st.st_rdev == makedev(136, (unsigned) n), "%s: its terminal is 136:%d (%d)", who, n, (int) minor(st.st_rdev));
    snprintf(path, sizeof(path), HERE "/%d", n);
    if (readlink("/proc/self/fd/0", link, sizeof(link) - 1) < 0)
        link[0] = '\0';
    CHECK(strcmp(link, path) == 0, "%s: called %s", who, link);
    CHECK(stat(path, &named) == 0 && named.st_rdev == st.st_rdev && (named.st_mode & 07777) == 0620 && named.st_gid == 5,
            "%s: which is there, 620 and group 5 (%o, %d)", who, named.st_mode & 07777, (int) named.st_gid);
    FILE *f = fopen("/proc/self/stat", "r");
    char line[512] = "";
    char *after = f != NULL && fgets(line, sizeof(line), f) != NULL ? strrchr(line, ')') : NULL;
    if (after != NULL)
        sscanf(after + 2, "%*c %*d %*d %*d %d", &dev);
    CHECK(dev == (int) st.st_rdev, "%s: its controlling one (%d)", who, dev);
    int tty = open("/dev/tty", O_RDWR);
    CHECK(tty >= 0, "%s: /dev/tty opens (%s)", who, tty < 0 ? strerror(errno) : "yes");
    char text[16] = "";
    CHECK(read(0, text, sizeof(text)) == 4 && memcmp(text, who, 3) == 0, "%s: what its master types arrives (%.3s)", who, text);
}

static void take(int n) {
    char path[64];
    snprintf(path, sizeof(path), HERE "/%d", n);
    setsid();
    int s = open(path, O_RDWR);
    ioctl(s, TIOCSCTTY, 0);
    dup2(s, 0);
    if (s != 0)
        close(s);
}

static void mounted(void) {
    if (mount("p", HERE, "devpts", 0, "newinstance,ptmxmode=0666,mode=620,gid=5") < 0) {
        fprintf(out, "FAIL  mount: %s\n", strerror(errno));
        exit(1);
    }
}

static void wait_for_restore(int seconds) {
    for (int i = 0; i < seconds * 10; i++)
        usleep(100000);
}

static int send_fd(int s, int fd) {
    char c = 'x', space[CMSG_SPACE(sizeof(int))] = {0};
    struct iovec iov = {&c, 1};
    struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = space, .msg_controllen = sizeof(space)};
    struct cmsghdr *h = CMSG_FIRSTHDR(&m);
    h->cmsg_level = SOL_SOCKET, h->cmsg_type = SCM_RIGHTS, h->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(h), &fd, sizeof(int));
    return (int) sendmsg(s, &m, 0);
}
static int get_fd(int s) {
    char c, space[CMSG_SPACE(sizeof(int))] = {0};
    struct iovec iov = {&c, 1};
    struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = space, .msg_controllen = sizeof(space)};
    int fd = -1;
    if (recvmsg(s, &m, 0) == 1 && CMSG_FIRSTHDR(&m) != NULL)
        memcpy(&fd, CMSG_DATA(CMSG_FIRSTHDR(&m)), sizeof(int));
    return fd;
}

int main(int argc, char **argv) {
    out = fopen(argc > 1 ? argv[1] : "/dev/stdout", "a");
    alarm(60);
    umount2(HERE, MNT_DETACH);
    mkdir(HERE, 0755);
    int pair[2], status = 0;
    socketpair(AF_UNIX, SOCK_STREAM, 0, pair);

    // The container: first, so that the machine's tree has nothing at HERE.
    pid_t inside = fork();
    if (inside == 0) {
        close(pair[0]);
        unshare(CLONE_NEWNS);
        mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);
        mounted();
        int m = ptmx();
        int second = ptmx();
        close(m); // leaves number 1
        take(number(second));
        send_fd(pair[1], second);
        close(second);
        wait_for_restore(5);
        look("box", 1);
        CHECK(strcmp(names(HERE), "1 ptmx ") == 0, "box: its devpts shows that alone (%s)", names(HERE));
        int next = ptmx();
        CHECK(number(next) == 0, "box: the next one is 0 (%d)", number(next));
        _exit(fails != 0);
    }
    close(pair[1]);
    int box = get_fd(pair[0]);

    mounted();
    int m0 = ptmx(), m1 = ptmx(), m2 = ptmx();
    close(m0), close(m1);
    pid_t on = fork();
    if (on == 0) {
        close(box);
        take(2);
        close(m2);
        wait_for_restore(5);
        look("own", 2);
        _exit(fails != 0);
    }
    wait_for_restore(4);
    CHECK(number(m2) == 2, "its master still says 2 (%d)", number(m2));
    CHECK(number(box) == 1, "and the box's 1 (%d)", number(box));
    CHECK(strcmp(names(HERE), "2 ptmx ") == 0, "the one here shows its own alone (%s)", names(HERE));
    CHECK(strstr(names("/dev/pts"), "40") == NULL, "the machine's shows neither (%s)", names("/dev/pts"));
    CHECK(write(m2, "own\n", 4) == 4 && write(box, "box\n", 4) == 4, "typed in both");
    waitpid(on, &status, 0);
    CHECK(status == 0, "the one on it went well (%d)", status);
    waitpid(inside, &status, 0);
    CHECK(status == 0, "and the one in the box (%d)", status);
    close(m2);
    CHECK(umount(HERE) == 0, "unmounted (%s)", strerror(errno));
    fprintf(out, "devpts-done %s\n", fails ? "FAIL" : "PASS");
    fclose(out);
    return fails != 0;
}
