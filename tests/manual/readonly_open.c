// What a read-only filesystem refuses to open. Writing a regular file and
// making a new one are EROFS; a device, a FIFO and a socket are only named by
// the filesystem, and open and take what is written; and an open that would
// change nothing, or fail for a reason of its own, says that instead.
//
// AOK refused every open for writing or with O_CREAT on the flags alone, so
// once / was read-only `echo x > /dev/null` was EROFS: Devuan's halt script
// says so on its way down. Passes on Linux 6.12.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test_common.h"

static void opens(const char *path, int flags, int want, const char *what) {
    int fd = open(path, flags | O_NONBLOCK, 0644);
    int got = fd < 0 ? errno : 0;
    test_check(got == want, "%s: %s, wanted %s", what, got ? strerror(got) : "opened", want ? strerror(want) : "opened");
    if (fd >= 0)
        close(fd);
}

static void look(const char *where) {
    test_logf("%s\n", where);
    opens("file", O_RDONLY, 0, "a file, O_RDONLY");
    opens("file", O_WRONLY, EROFS, "a file, O_WRONLY");
    opens("file", O_RDWR, EROFS, "a file, O_RDWR");
    opens("file", O_RDONLY | O_TRUNC, EROFS, "a file, O_RDONLY|O_TRUNC");
    opens("file", O_RDONLY | O_CREAT, 0, "a file, O_RDONLY|O_CREAT");
    opens("file", O_WRONLY | O_CREAT, EROFS, "a file, O_WRONLY|O_CREAT");
    opens("file", O_WRONLY | O_CREAT | O_EXCL, EEXIST, "a file, O_CREAT|O_EXCL");
    opens("file", O_PATH | O_RDWR, 0, "a file, O_PATH|O_RDWR");
    opens("missing", O_WRONLY, ENOENT, "a missing file, O_WRONLY");
    opens("missing", O_WRONLY | O_CREAT, EROFS, "a missing file, O_CREAT");
    opens("missing", O_RDONLY | O_CREAT | O_EXCL, EROFS, "a missing file, O_CREAT|O_EXCL");
    opens("dir", O_WRONLY, EISDIR, "a directory, O_WRONLY");
    opens("dir", O_RDONLY | O_CREAT, EISDIR, "a directory, O_CREAT");
    opens("dir", O_RDONLY, 0, "a directory, O_RDONLY");
    opens("null", O_WRONLY, 0, "/dev/null's twin, O_WRONLY");
    opens("null", O_WRONLY | O_CREAT | O_TRUNC, 0, "/dev/null's twin, as a shell's > opens it");
    opens("null", O_RDWR, 0, "/dev/null's twin, O_RDWR");
    opens("link", O_WRONLY, 0, "a symlink to it, O_WRONLY");
    opens("fifo", O_RDWR, 0, "a FIFO, O_RDWR");

    int fd = open("null", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    test_check(fd >= 0 && write(fd, "x\n", 2) == 2, "write to /dev/null's twin: %s", strerror(errno));
    close(fd);
    fd = open("fifo", O_RDWR | O_NONBLOCK);
    char c = 0;
    test_check(fd >= 0 && write(fd, "f", 1) == 1 && read(fd, &c, 1) == 1 && c == 'f', "write to the FIFO and read it back");
    close(fd);

    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un un = {.sun_family = AF_UNIX, .sun_path = "sock"};
    test_check(connect(s, (void *) &un, sizeof(un)) == 0, "connect to a socket: %s", strerror(errno));
    close(s);
    struct stat st;
    test_check(stat("file", &st) == 0 && st.st_size == 4, "the file is as it was");
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(30));
    if (geteuid() != 0 || unshare(CLONE_NEWNS) != 0) {
        printf("readonly_open: SKIP (needs root)\n");
        return 0;
    }
    char dir[] = "/tmp/readonlyXXXXXX", *under;
    mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL);
    umask(0);
    if (mkdtemp(dir) == NULL || asprintf(&under, "%s/fs", dir) < 0 || mkdir(under, 0755) != 0 ||
            mount("none", under, "tmpfs", 0, NULL) != 0 || chdir(under) != 0) {
        printf("FAIL setup: %s\n", strerror(errno));
        return 1;
    }
    int fd = open("file", O_CREAT | O_WRONLY, 0644), s = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un un = {.sun_family = AF_UNIX, .sun_path = "sock"};
    if (write(fd, "data", 4) != 4 || close(fd) != 0 || mkdir("dir", 0755) != 0 || mkdir("bind", 0755) != 0 ||
            mknod("null", S_IFCHR | 0666, makedev(1, 3)) != 0 || symlink("null", "link") != 0 ||
            mkfifo("fifo", 0666) != 0 || bind(s, (void *) &un, sizeof(un)) != 0 || listen(s, 8) != 0) {
        printf("FAIL setup in %s: %s\n", under, strerror(errno));
        return 1;
    }

    // One read-only view of a filesystem that is not, and then the filesystem.
    if (mount(under, "bind", NULL, MS_BIND, NULL) != 0 ||
            mount("none", "bind", NULL, MS_BIND | MS_REMOUNT | MS_RDONLY, NULL) != 0 || chdir("bind") != 0)
        test_check(0, "a read-only bind: %s", strerror(errno));
    else
        look("through a read-only bind");
    if (chdir(under) != 0 || umount("bind") != 0 || mount("none", under, NULL, MS_REMOUNT | MS_RDONLY, NULL) != 0)
        test_check(0, "remount read-only: %s", strerror(errno));
    else
        look("on a read-only filesystem");

    // The same with permissions to answer for: a device node still has them.
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        failures_total = 0;
        if (setgid(1000) != 0 || setuid(1000) != 0)
            _exit(1);
        opens("null", O_WRONLY, 0, "a user, /dev/null's twin");
        opens("missing", O_WRONLY | O_CREAT, EROFS, "a user, a missing file, O_CREAT");
        fflush(stdout);
        _exit(failures_total != 0);
    }
    int st;
    test_check(waitpid(pid, &st, 0) == pid && st == 0, "as a user");

    close(s);
    if (chdir("/") != 0 || umount(under) != 0 || rmdir(under) != 0 || rmdir(dir) != 0)
        printf("note: %s was left behind: %s\n", dir, strerror(errno));
    return finish_suite("readonly_open");
}
