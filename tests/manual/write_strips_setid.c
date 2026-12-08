// write_strips_setid.c -- which calls take the set-user-ID bit off a file.
// Linux drops it when an unprivileged process changes the file's contents,
// by whatever call does the changing -- write, pwrite, writev, pwritev,
// sendfile, copy_file_range, splice, ftruncate, fallocate, open(O_TRUNC) --
// and leaves it alone when the call changes nothing: a write or ftruncate
// that fails on a descriptor open only for reading must not cost the file
// its bit. Each row below was measured on Linux 6.12 as an ordinary user on
// its own 04755 file. As root this runs in a child that has dropped to uid
// 1000, since root (CAP_FSETID) keeps the bit whatever it does.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/uio.h>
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

static char path[128], src_path[128];

static unsigned mode_now(void) {
    struct stat st;
    if (stat(path, &st) < 0)
        return 0xffff;
    return st.st_mode & 07777;
}

static void reset(void) {
    if (chmod(path, 04755) < 0 || mode_now() != 04755)
        bad("could not make the file 04755: %s", strerror(errno));
}

// after the call: the bit is gone (strip) or still there
static void expect(const char *what, int strip) {
    unsigned m = mode_now(), want = strip ? 0755 : 04755;
    test_logf("%-40s mode %04o\n", what, m);
    if (m != want)
        bad("%s: mode %04o, want %04o", what, m, want);
}

static void run(void) {
    char dir[] = "/tmp/write_strips_setid.XXXXXX";
    if (mkdtemp(dir) == NULL) {
        bad("mkdtemp: %s", strerror(errno));
        return;
    }
    snprintf(path, sizeof(path), "%s/prog", dir);
    snprintf(src_path, sizeof(src_path), "%s/src", dir);
    static char block[8192];
    memset(block, 'a', sizeof(block));
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    int src = open(src_path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0 || src < 0 || write(fd, block, sizeof(block)) != sizeof(block) ||
            write(src, block, sizeof(block)) != sizeof(block)) {
        bad("setup: %s", strerror(errno));
        return;
    }
    close(fd);
    struct iovec iov = {block, 16};
    off_t off;
    loff_t loff;

    // calls that fail, or change nothing: the bit stays
    reset();
    fd = open(path, O_RDONLY);
    errno = 0;
    if (write(fd, "x", 1) != -1 || errno != EBADF)
        bad("write on a read-only descriptor: errno %d, want EBADF", errno);
    expect("write, descriptor read-only", 0);
    errno = 0;
    if (pwrite(fd, "x", 1, 0) != -1 || errno != EBADF)
        bad("pwrite on a read-only descriptor: errno %d, want EBADF", errno);
    expect("pwrite, descriptor read-only", 0);
    errno = 0;
    if (ftruncate(fd, 100) != -1 || errno != EINVAL)
        bad("ftruncate on a read-only descriptor: errno %d, want EINVAL", errno);
    expect("ftruncate, descriptor read-only", 0);
    errno = 0;
    if (fallocate(fd, 0, 0, 100) != -1 || errno != EBADF)
        bad("fallocate on a read-only descriptor: errno %d, want EBADF", errno);
    expect("fallocate, descriptor read-only", 0);
    char c;
    if (read(fd, &c, 1) != 1)
        bad("read: %s", strerror(errno));
    expect("read", 0);
    close(fd);
    fd = open(path, O_WRONLY);
    expect("open for writing", 0);
    close(fd);

    // calls that change the contents: the bit goes
    reset();
    fd = open(path, O_WRONLY);
    if (write(fd, "x", 1) != 1) bad("write: %s", strerror(errno));
    expect("write", 1);
    close(fd);

    reset();
    fd = open(path, O_WRONLY);
    if (pwrite(fd, "x", 1, 10) != 1) bad("pwrite: %s", strerror(errno));
    expect("pwrite", 1);
    close(fd);

    reset();
    fd = open(path, O_WRONLY);
    if (writev(fd, &iov, 1) != 16) bad("writev: %s", strerror(errno));
    expect("writev", 1);
    close(fd);

    reset();
    fd = open(path, O_WRONLY);
    if (pwritev(fd, &iov, 1, 32) != 16) bad("pwritev: %s", strerror(errno));
    expect("pwritev", 1);
    close(fd);

    reset();
    fd = open(path, O_WRONLY);
    off = 0;
    if (sendfile(fd, src, &off, 64) != 64) bad("sendfile: %s", strerror(errno));
    expect("sendfile into it", 1);
    close(fd);

    reset();
    fd = open(path, O_WRONLY);
    loff = 0;
    if (copy_file_range(src, &loff, fd, NULL, 64, 0) != 64) bad("copy_file_range: %s", strerror(errno));
    expect("copy_file_range into it", 1);
    close(fd);

    reset();
    fd = open(path, O_WRONLY);
    int p[2];
    if (pipe(p) < 0 || write(p[1], block, 64) != 64 || splice(p[0], NULL, fd, NULL, 64, 0) != 64)
        bad("splice: %s", strerror(errno));
    expect("splice into it", 1);
    close(p[0]); close(p[1]); close(fd);

    reset();
    fd = open(path, O_WRONLY);
    if (ftruncate(fd, 4096) < 0) bad("ftruncate: %s", strerror(errno));
    expect("ftruncate", 1);
    close(fd);

    reset();
    if (truncate(path, 2048) < 0) bad("truncate: %s", strerror(errno));
    expect("truncate", 1);

    reset();
    fd = open(path, O_WRONLY);
    if (fallocate(fd, 0, 0, 16384) < 0) bad("fallocate: %s", strerror(errno));
    expect("fallocate", 1);
    close(fd);

    reset();
    fd = open(path, O_WRONLY | O_TRUNC);
    expect("open O_TRUNC", 1);
    close(fd);

    close(src);
    unlink(path); unlink(src_path); rmdir(dir);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    if (geteuid() != 0) {
        run();
        return finish_suite("write_strips_setid");
    }
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        if (setgroups(0, NULL) < 0 || setgid(1000) < 0 || setuid(1000) < 0) {
            printf("FAIL dropping to uid 1000: %s\n", strerror(errno));
            _exit(100);
        }
        run();
        fflush(stdout);
        _exit(failures_total > 99 ? 99 : (int) failures_total);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    if (!WIFEXITED(st))
        bad("the child died, status %#x", st);
    else
        failures_total += (unsigned) WEXITSTATUS(st);
    return finish_suite("write_strips_setid");
}
