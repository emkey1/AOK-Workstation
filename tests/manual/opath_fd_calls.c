// opath_fd_calls.c -- what an O_PATH descriptor is good for. It names a
// place and is not an open file: Linux lets it be closed, duplicated, stat'd,
// fstatfs'd, fchdir'd to and used as the anchor of an *at call, and answers
// EBADF to everything that would use the file -- not only read and write but
// mmap, sendfile, splice, copy_file_range, ioctl, ftruncate, fallocate,
// fsync, flock, fchmod, fchown, epoll and the rest. The file here is the
// caller's own and readable, so no permission is in question; each answer
// below was measured on Linux 6.12.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/xattr.h>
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

// r is what the call returned; EBADF is wanted
#define REFUSED(what, call) do { \
    errno = 0; \
    long r_ = (long) (call); \
    int e_ = errno; \
    test_logf("%-28s %ld errno %d\n", what, r_, e_); \
    if (r_ != -1 || e_ != EBADF) \
        bad("%s on an O_PATH descriptor: returned %ld errno %d, want -1 EBADF", what, r_, e_); \
} while (0)

#define ALLOWED(what, call) do { \
    errno = 0; \
    long r_ = (long) (call); \
    int e_ = errno; \
    test_logf("%-28s %ld errno %d\n", what, r_, e_); \
    if (r_ < 0) \
        bad("%s on an O_PATH descriptor: errno %d, want success", what, e_); \
} while (0)

int main(int argc, char **argv) {
    test_init(argc, argv);
    char dir[] = "/tmp/opath_fd_calls.XXXXXX";
    if (mkdtemp(dir) == NULL) {
        bad("mkdtemp: %s", strerror(errno));
        return finish_suite("opath_fd_calls");
    }
    char path[128], out_path[128];
    snprintf(path, sizeof(path), "%s/file", dir);
    snprintf(out_path, sizeof(out_path), "%s/out", dir);
    int w = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    static char content[8192];
    memset(content, 'x', sizeof(content));
    if (w < 0 || write(w, content, sizeof(content)) != sizeof(content)) {
        bad("creating the file: %s", strerror(errno));
        return finish_suite("opath_fd_calls");
    }
    close(w);
    int out = open(out_path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    int p = open(path, O_PATH);
    int pd = open(dir, O_PATH | O_DIRECTORY);
    int pipefd[2];
    if (out < 0 || p < 0 || pd < 0 || pipe(pipefd) < 0) {
        bad("setup: %s", strerror(errno));
        return finish_suite("opath_fd_calls");
    }
    char buf[64];
    struct stat st;
    struct statfs sfs;
    off_t off = 0;
    loff_t loff = 0;
    struct iovec iov = {buf, sizeof(buf)};

    // the file's contents, by every road
    REFUSED("read", read(p, buf, sizeof(buf)));
    REFUSED("pread", pread(p, buf, sizeof(buf), 0));
    REFUSED("readv", readv(p, &iov, 1));
    REFUSED("write", write(p, "y", 1));
    REFUSED("pwrite", pwrite(p, "y", 1, 0));
    REFUSED("lseek", lseek(p, 0, SEEK_SET));
    REFUSED("sendfile from", sendfile(out, p, &off, 4096));
    REFUSED("sendfile to", sendfile(p, out, &off, 1));
    REFUSED("copy_file_range from", copy_file_range(p, &loff, out, NULL, 4096, 0));
    REFUSED("copy_file_range to", copy_file_range(out, &loff, p, NULL, 1, 0));
    REFUSED("splice from", splice(p, &loff, pipefd[1], NULL, 4096, 0));
    REFUSED("splice to", splice(pipefd[0], NULL, p, &loff, 1, 0));
    {
        errno = 0;
        void *m = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, p, 0);
        int e = errno;
        test_logf("%-28s %p errno %d\n", "mmap private", m, e);
        if (m != MAP_FAILED || e != EBADF)
            bad("mmap(MAP_PRIVATE) of an O_PATH descriptor: %p errno %d, want MAP_FAILED EBADF", m, e);
        errno = 0;
        m = mmap(NULL, 4096, PROT_READ, MAP_SHARED, p, 0);
        e = errno;
        if (m != MAP_FAILED || e != EBADF)
            bad("mmap(MAP_SHARED) of an O_PATH descriptor: %p errno %d, want MAP_FAILED EBADF", m, e);
    }
    REFUSED("getdents64 (directory)", syscall(SYS_getdents64, pd, buf, sizeof(buf)));

    // changing or flushing it
    REFUSED("ftruncate", ftruncate(p, 100));
    REFUSED("fallocate", fallocate(p, 0, 0, 16384));
    REFUSED("fsync", fsync(p));
    REFUSED("fdatasync", fdatasync(p));
    REFUSED("syncfs", syncfs(p));
    // The calls themselves: musl's fchmod and fchown, given EBADF, go round
    // by /proc/self/fd, which is the handle's proper use.
    REFUSED("fchmod", syscall(SYS_fchmod, p, 0600));
#ifdef SYS_fchown32
    REFUSED("fchown", syscall(SYS_fchown32, p, getuid(), getgid()));
#else
    REFUSED("fchown", syscall(SYS_fchown, p, getuid(), getgid()));
#endif
    REFUSED("futimens", futimens(p, NULL));
    REFUSED("flock", flock(p, LOCK_SH | LOCK_NB));
    {
        struct flock fl = {.l_type = F_RDLCK, .l_whence = SEEK_SET};
        REFUSED("fcntl F_SETLK", fcntl(p, F_SETLK, &fl));
    }
    // (posix_fadvise and readahead are EBADF on Linux too; AOK answers both
    // without looking at the descriptor, which reads and changes nothing.)
    {
        int n = 0;
        REFUSED("ioctl FIONREAD", ioctl(p, FIONREAD, &n));
    }
    REFUSED("fsetxattr", fsetxattr(p, "user.t", "v", 1, 0));
    REFUSED("fgetxattr", fgetxattr(p, "user.t", buf, sizeof(buf)));
    REFUSED("flistxattr", flistxattr(p, buf, sizeof(buf)));

    // waiting on it
    {
        int ep = epoll_create1(0);
        struct epoll_event ev = {.events = EPOLLIN};
        REFUSED("epoll_ctl add", epoll_ctl(ep, EPOLL_CTL_ADD, p, &ev));
        close(ep);
        struct pollfd pfd = {.fd = p, .events = POLLIN};
        int n = poll(&pfd, 1, 0);
        test_logf("%-28s %d revents %#x\n", "poll", n, pfd.revents);
        if (n != 1 || pfd.revents != POLLNVAL)
            bad("poll on an O_PATH descriptor: %d revents %#x, want 1 POLLNVAL", n, pfd.revents);
    }

    // what it is for
    ALLOWED("fstat", fstat(p, &st));
    ALLOWED("fstatfs", fstatfs(p, &sfs));
    ALLOWED("fcntl F_GETFL", fcntl(p, F_GETFL));
    ALLOWED("fcntl F_GETFD", fcntl(p, F_GETFD));
    {
        int d = dup(p);
        ALLOWED("dup", d);
        if (d >= 0)
            close(d);
    }
    ALLOWED("fstatat AT_EMPTY_PATH", fstatat(p, "", &st, AT_EMPTY_PATH));
    ALLOWED("fstatat by directory", fstatat(pd, "file", &st, 0));
    {
        int r = openat(pd, "file", O_RDONLY);
        ALLOWED("openat by directory", r);
        if (r >= 0)
            close(r);
        char proc[64];
        snprintf(proc, sizeof(proc), "/proc/self/fd/%d", p);
        r = open(proc, O_RDONLY);
        ALLOWED("reopen through /proc", r);
        if (r >= 0) {
            if (read(r, buf, 1) != 1 || buf[0] != 'x')
                bad("reading the reopened file");
            close(r);
        }
    }
    {
        int cwd = open(".", O_RDONLY | O_DIRECTORY);
        ALLOWED("fchdir", fchdir(pd));
        if (cwd >= 0) {
            if (fchdir(cwd) < 0)
                bad("fchdir back: %s", strerror(errno));
            close(cwd);
        }
    }

    // and nothing above changed the file
    if (stat(path, &st) < 0 || st.st_size != sizeof(content) || (st.st_mode & 07777) != 0644)
        bad("the file changed: size %lld mode %o", (long long) st.st_size, (unsigned) (st.st_mode & 07777));
    if (fstat(out, &st) < 0 || st.st_size != 0)
        bad("the output file received %lld bytes", (long long) st.st_size);

    close(p); close(pd); close(out); close(pipefd[0]); close(pipefd[1]);
    unlink(path); unlink(out_path); rmdir(dir);
    return finish_suite("opath_fd_calls");
}
