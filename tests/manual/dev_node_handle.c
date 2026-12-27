// An open device node is that node to fstat, fchmod, futimens and close, whatever
// happens to its name. AOK keeps a node's file on the host only for its name and
// times, and opens a device without it; the calls that want the times open it
// then. Checked for a node that keeps its name, is renamed, and is removed with
// something else put in its place, asked first before the change and after it.
//
// Run as root on real Linux, for mknod; nothing else is needed.
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <time.h>
#include "test_common.h"

static char dir[64], node[80], other[80];

#define CHECK(what, ok) do { if (!(ok)) { \
    printf("dev_node_handle: %s: line %d: %s (errno %d %s)\n", what, __LINE__, #ok, errno, strerror(errno)); \
    failures_total++; } } while (0)

static int make(void) {
    unlink(node);
    unlink(other);
    if (mknod(node, S_IFCHR | 0600, makedev(1, 3)) != 0) {
        printf("dev_node_handle: SKIP (mknod: %s)\n", strerror(errno));
        rmdir(dir);
        exit(0);
    }
    struct timespec old[2] = {{1000000000, 0}, {1100000000, 0}};
    CHECK("make", utimensat(AT_FDCWD, node, old, 0) == 0);
    int fd = open(node, O_RDWR);
    CHECK("make", fd >= 0);
    return fd;
}

static void is_node(const char *what, int fd, ino_t ino, mode_t mode) {
    struct stat st;
    memset(&st, 0xff, sizeof(st));
    CHECK(what, fstat(fd, &st) == 0);
    CHECK(what, S_ISCHR(st.st_mode) && (st.st_mode & 07777) == mode);
    CHECK(what, st.st_rdev == makedev(1, 3));
    CHECK(what, st.st_ino == ino);
    CHECK(what, st.st_size == 0);
    char c;
    CHECK(what, write(fd, "x", 1) == 1);
    CHECK(what, read(fd, &c, 1) == 0);
}

static int shared;
static void *ask(void *arg) {
    struct stat st;
    return (void *) (long) (fstat(shared, &st) != 0 || st.st_mtime != 1100000000 || arg != NULL);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    snprintf(dir, sizeof(dir), "/tmp/dev_node.%d", (int) getpid());
    snprintf(node, sizeof(node), "%s/null", dir);
    snprintf(other, sizeof(other), "%s/other", dir);
    if (mkdir(dir, 0700) != 0) {
        perror("dev_node_handle: mkdir");
        return 1;
    }
    struct stat st, by_name;

    // The descriptor and the name say the same.
    int fd = make();
    CHECK("named", stat(node, &by_name) == 0 && fstat(fd, &st) == 0);
    CHECK("named", st.st_mtime == 1100000000 && by_name.st_mtime == 1100000000);
    CHECK("named", st.st_nlink == 1 && st.st_dev == by_name.st_dev && st.st_ctime == by_name.st_ctime);
    is_node("named", fd, by_name.st_ino, 0600);
    // What is changed through the one is seen through the other.
    struct timespec new[2] = {{1200000000, 0}, {1300000000, 0}};
    CHECK("named", futimens(fd, new) == 0);
    CHECK("named", stat(node, &st) == 0 && st.st_atime == 1200000000 && st.st_mtime == 1300000000);
    CHECK("named", fchmod(fd, 0644) == 0 && stat(node, &st) == 0 && (st.st_mode & 07777) == 0644);
    // A device has no length to cut.
    errno = 0;
    CHECK("named", ftruncate(fd, 0) == -1 && errno == EINVAL);
    errno = 0;
    CHECK("named", truncate(node, 0) == -1 && errno == EINVAL);
    CHECK("named", flock(fd, LOCK_EX | LOCK_NB) == 0 && flock(fd, LOCK_UN) == 0);
    CHECK("named", close(fd) == 0);
    // and with nothing asked of it in between, by each of the changes first
    fd = make();
    CHECK("closed", close(fd) == 0);
    fd = make();
    CHECK("first futimens", futimens(fd, new) == 0 && stat(node, &st) == 0 && st.st_mtime == 1300000000);
    CHECK("first futimens", close(fd) == 0);
    fd = make();
    CHECK("first fchmod", stat(node, &by_name) == 0);
    sleep(1);
    CHECK("first fchmod", fchmod(fd, 0640) == 0 && stat(node, &st) == 0 && (st.st_mode & 07777) == 0640);
    CHECK("first fchmod", st.st_ctime > by_name.st_ctime && st.st_mtime == 1100000000);
    CHECK("first fchmod", close(fd) == 0);
    fd = make();
    errno = 0;
    CHECK("first ftruncate", ftruncate(fd, 0) == -1 && errno == EINVAL);
    CHECK("first ftruncate", close(fd) == 0);

    // The change of name comes before the first question, and after it.
    for (int asked = 0; asked < 2; asked++) {
        const char *what = asked ? "renamed, asked" : "renamed";
        fd = make();
        CHECK(what, stat(node, &by_name) == 0);
        if (asked)
            is_node(what, fd, by_name.st_ino, 0600);
        CHECK(what, rename(node, other) == 0);
        int in_place = open(node, O_CREAT | O_EXCL | O_RDWR, 0666);
        CHECK(what, in_place >= 0 && write(in_place, "file", 4) == 4);
        is_node(what, fd, by_name.st_ino, 0600);
        CHECK(what, fstat(fd, &st) == 0 && st.st_mtime == 1100000000);
        CHECK(what, futimens(fd, new) == 0 && stat(other, &st) == 0 && st.st_mtime == 1300000000);
        CHECK(what, fstat(in_place, &st) == 0 && st.st_mtime != 1300000000 && st.st_size == 4);
        close(in_place);
        CHECK(what, close(fd) == 0);

        what = asked ? "removed, asked" : "removed";
        fd = make();
        CHECK(what, stat(node, &by_name) == 0);
        if (asked)
            is_node(what, fd, by_name.st_ino, 0600);
        CHECK(what, unlink(node) == 0);
        in_place = open(node, O_CREAT | O_EXCL | O_RDWR, 0666);
        CHECK(what, in_place >= 0 && write(in_place, "file", 4) == 4);
        is_node(what, fd, by_name.st_ino, 0600);
        CHECK(what, futimens(fd, new) == 0 && fstat(fd, &st) == 0 && st.st_mtime == 1300000000);
        CHECK(what, fchmod(fd, 0444) == 0);
        is_node(what, fd, by_name.st_ino, 0444);
        CHECK(what, fstat(in_place, &st) == 0 && st.st_mtime != 1300000000 && (st.st_mode & 07777) != 0444);
        close(in_place);
        CHECK(what, close(fd) == 0);
    }

    // Threads that ask at the same time, each for the first.
    for (int i = 0; i < 50; i++) {
        shared = make();
        pthread_t t[4];
        for (int j = 0; j < 4; j++)
            pthread_create(&t[j], NULL, ask, NULL);
        for (int j = 0; j < 4; j++) {
            void *bad;
            pthread_join(t[j], &bad);
            CHECK("threads", bad == NULL);
        }
        CHECK("threads", close(shared) == 0);
    }
    unlink(node);
    unlink(other);
    rmdir(dir);
    printf("dev_node_handle: %s\n", failures_total ? "FAIL" : "PASS");
    return failures_total != 0;
}
