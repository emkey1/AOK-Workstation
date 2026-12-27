// Only a regular file has a length to set: truncate(2) of a directory is EISDIR
// and of anything else EINVAL, before anybody asks whether the caller may write
// it, and ftruncate(2) is EINVAL for all of them. AOK said yes to a device, a
// FIFO and a socket. Every answer here was read off Linux 6.18, as root (what
// needs root is left out without it).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include "test_common.h"

static void expect(const char *what, int res, int want) {
    int got = res == 0 ? 0 : errno;
    if (got != want) {
        printf("truncate_types: %s: got %s, expected %s\n", what,
               got ? strerror(got) : "success", want ? strerror(want) : "success");
        failures_total++;
    }
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    char dir[] = "/tmp/truncate_types.XXXXXX";
    if (mkdtemp(dir) == NULL || chmod(dir, 0755) != 0 || chdir(dir) != 0) {
        perror("truncate_types: set-up");
        return 1;
    }
    umask(0);
    int fd, p[2];
    if ((fd = open("file", O_CREAT | O_RDWR, 0600)) < 0 || mkfifo("fifo", 0600) != 0 ||
            mkdir("dir", 0700) != 0 || symlink("fifo", "link") != 0 || pipe(p) != 0) {
        perror("truncate_types: set-up");
        return 1;
    }
    expect("truncate of a file", truncate("file", 5), 0);
    expect("ftruncate of a file", ftruncate(fd, 3), 0);
    char by_fd[40];
    snprintf(by_fd, sizeof(by_fd), "/proc/self/fd/%d", p[1]);
    expect("truncate of a pipe through /proc", truncate(by_fd, 0), EINVAL);
    expect("ftruncate of a pipe", ftruncate(p[1], 0), EINVAL);
    close(fd);
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    expect("ftruncate of a socket", ftruncate(fd, 0), EINVAL);
    close(fd);
    fd = open("fifo", O_RDWR);
    expect("ftruncate of a FIFO", ftruncate(fd, 0), EINVAL);
    close(fd);
    fd = open("dir", O_RDONLY);
    expect("ftruncate of a directory", ftruncate(fd, 0), EINVAL);
    close(fd);
    fd = open("/dev/zero", O_RDWR);
    expect("ftruncate of /dev/zero", ftruncate(fd, 0), EINVAL);
    close(fd);
    expect("truncate of a FIFO", truncate("fifo", 0), EINVAL);
    expect("truncate of a link to one", truncate("link", 0), EINVAL);
    expect("truncate of a directory", truncate("dir", 0), EISDIR);
    expect("truncate of /dev/null", truncate("/dev/null", 0), EINVAL);
    expect("truncate of nothing", truncate("gone", 0), ENOENT);
    if (geteuid() == 0) {
        if (mknod("node", S_IFCHR | 0600, makedev(1, 3)) == 0) {
            expect("truncate of a device", truncate("node", 5), EINVAL);
            // The type comes before the permission.
            if (seteuid(1000) == 0) {
                expect("truncate of another's device", truncate("node", 0), EINVAL);
                expect("truncate of another's directory", truncate("dir", 0), EISDIR);
                expect("truncate of another's file", truncate("file", 0), EACCES);
                seteuid(0);
            }
            unlink("node");
        }
    }
    unlink("file");
    unlink("fifo");
    unlink("link");
    rmdir("dir");
    if (chdir("/") != 0 || rmdir(dir) != 0)
        perror("truncate_types: clean-up");
    printf("truncate_types: %s\n", failures_total ? "FAIL" : "PASS");
    return failures_total != 0;
}
