// fd_call_edges.c -- arguments a few descriptor calls must refuse, and what
// refusing leaves behind. Each answer was measured on Linux 6.12.
//
//  - A negative length is EINVAL for truncate and ftruncate in every form,
//    the 32-bit calls included, and the file keeps its size.
//  - io_submit with IOCB_FLAG_RESFD takes an eventfd and nothing else: any
//    other descriptor is EINVAL, a closed one EBADF, and nothing is written
//    to it.
//  - inotify_add_watch: a mask naming no event is EINVAL; IN_ONLYDIR refuses
//    what is not a directory; IN_DONT_FOLLOW watches a symlink itself;
//    IN_MASK_CREATE refuses a path already watched, and may not be combined
//    with IN_MASK_ADD. A read with room for a header but not for the next
//    event is EINVAL, not an empty read, and the event stays queued.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <linux/aio_abi.h>
#include "test_common.h"

#ifndef IN_MASK_CREATE
#define IN_MASK_CREATE 0x10000000
#endif

static void bad(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    printf("FAIL ");
    vprintf(fmt, ap);
    printf("\n");
    va_end(ap);
    failures_total++;
}

#define WANT(what, want_r, want_e, call) do { \
    errno = 0; \
    long long r_ = (long long) (call); \
    int e_ = errno; \
    test_logf("%-52s %lld errno %d\n", what, r_, e_); \
    if ((want_r) < 0 ? (r_ != -1 || e_ != (want_e)) : r_ < 0) \
        bad("%s: returned %lld errno %d, want %s errno %d", what, r_, e_, \
                (want_r) < 0 ? "-1" : "success", (want_r) < 0 ? (want_e) : 0); \
} while (0)

static char dir[] = "/tmp/fd_call_edges.XXXXXX";

static void truncate_part(void) {
    char path[128];
    snprintf(path, sizeof(path), "%s/file", dir);
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0 || write(fd, "hello", 5) != 5) {
        bad("truncate: setup: %s", strerror(errno));
        return;
    }
    WANT("ftruncate(-1)", -1, EINVAL, ftruncate(fd, -1));
    WANT("truncate(-1)", -1, EINVAL, truncate(path, -1));
    // the calls as the architecture has them, which on a 32-bit one take a
    // 32-bit length
    WANT("ftruncate call, length -1", -1, EINVAL, syscall(SYS_ftruncate, fd, -1L));
    WANT("truncate call, length -1", -1, EINVAL, syscall(SYS_truncate, path, -1L));
    struct stat st;
    if (fstat(fd, &st) < 0 || st.st_size != 5)
        bad("after four refused truncations the file is %lld bytes, want 5", (long long) st.st_size);
    close(fd);
    unlink(path);
}

static void aio_part(void) {
    aio_context_t ctx = 0;
    if (syscall(SYS_io_setup, 4, &ctx) < 0) {
        if (errno == ENOSYS) {
            test_logf("aio: no io_setup here\n");
            return;
        }
        bad("io_setup: %s", strerror(errno));
        return;
    }
    char path[128];
    snprintf(path, sizeof(path), "%s/aio", dir);
    int file = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    int pipefd[2];
    if (file < 0 || pipe2(pipefd, O_NONBLOCK) < 0) {
        bad("aio: setup: %s", strerror(errno));
        return;
    }
    static char data[16] = "0123456789abcdef";
    struct iocb cb;
    struct iocb *list[1] = {&cb};

    memset(&cb, 0, sizeof(cb));
    cb.aio_fildes = (uint32_t) file;
    cb.aio_lio_opcode = IOCB_CMD_PWRITE;
    cb.aio_buf = (uintptr_t) data;
    cb.aio_nbytes = sizeof(data);
    cb.aio_flags = IOCB_FLAG_RESFD;
    cb.aio_resfd = (uint32_t) pipefd[1];
    WANT("io_submit, RESFD a pipe", -1, EINVAL, syscall(SYS_io_submit, ctx, 1L, list));
    char got[16];
    ssize_t n = read(pipefd[0], got, sizeof(got));
    if (n != -1 || errno != EAGAIN)
        bad("io_submit with a pipe as its RESFD wrote %zd bytes to the pipe", n);
    struct stat st;
    if (fstat(file, &st) < 0 || st.st_size != 0)
        bad("the refused io_submit wrote %lld bytes to the file", (long long) st.st_size);

    int closed = dup(pipefd[1]);
    close(closed);
    cb.aio_resfd = (uint32_t) closed;
    WANT("io_submit, RESFD a closed descriptor", -1, EBADF, syscall(SYS_io_submit, ctx, 1L, list));

    int efd = eventfd(0, EFD_NONBLOCK);
    cb.aio_resfd = (uint32_t) efd;
    WANT("io_submit, RESFD an eventfd", 1, 0, syscall(SYS_io_submit, ctx, 1L, list));
    struct io_event ev;
    long reaped = syscall(SYS_io_getevents, ctx, 1L, 1L, &ev, NULL);
    uint64_t count = 0;
    if (reaped != 1 || ev.res != (long long) sizeof(data))
        bad("the write with an eventfd: reaped %ld, result %lld", reaped, (long long) ev.res);
    if (read(efd, &count, sizeof(count)) != sizeof(count) || count != 1)
        bad("the eventfd counts %llu completions, want 1", (unsigned long long) count);
    close(efd); close(pipefd[0]); close(pipefd[1]); close(file);
    unlink(path);
    syscall(SYS_io_destroy, ctx);
}

static void inotify_part(void) {
    char file[128], link[128], sub[128], longname[200];
    snprintf(file, sizeof(file), "%s/plain", dir);
    snprintf(link, sizeof(link), "%s/link", dir);
    snprintf(sub, sizeof(sub), "%s/sub", dir);
    close(open(file, O_WRONLY | O_CREAT, 0644));
    if (symlink("sub", link) < 0 || mkdir(sub, 0755) < 0) {
        bad("inotify: setup: %s", strerror(errno));
        return;
    }
    int in = inotify_init1(IN_NONBLOCK);
    if (in < 0) {
        bad("inotify_init1: %s", strerror(errno));
        return;
    }
    WANT("add_watch, mask 0", -1, EINVAL, inotify_add_watch(in, dir, 0));
    WANT("add_watch, IN_ONLYDIR on a file", -1, ENOTDIR, inotify_add_watch(in, file, IN_MODIFY | IN_ONLYDIR));
    WANT("add_watch, IN_ONLYDIR on a directory", 1, 0, inotify_add_watch(in, sub, IN_CREATE | IN_ONLYDIR));
    WANT("add_watch, IN_MASK_CREATE on a watched path", -1, EEXIST,
            inotify_add_watch(in, sub, IN_CREATE | IN_MASK_CREATE));
    WANT("add_watch, IN_MASK_CREATE with IN_MASK_ADD", -1, EINVAL,
            inotify_add_watch(in, file, IN_MODIFY | IN_MASK_CREATE | IN_MASK_ADD));
    WANT("add_watch, IN_MASK_CREATE on a new path", 1, 0,
            inotify_add_watch(in, file, IN_MODIFY | IN_MASK_CREATE));

    // The link, not what it points to: with IN_DONT_FOLLOW the watch is a
    // different one from the directory's, and a file made in the directory
    // is no event for it; with IN_ONLYDIR as well the link is not a directory.
    int wsub = inotify_add_watch(in, sub, IN_CREATE);
    int wlink = inotify_add_watch(in, link, IN_ATTRIB | IN_DONT_FOLLOW);
    test_logf("watch of the directory %d, of the link itself %d\n", wsub, wlink);
    if (wlink < 0 || wlink == wsub)
        bad("IN_DONT_FOLLOW on a symlink: watch %d errno %d, the directory's is %d; want one of its own",
                wlink, errno, wsub);
    WANT("add_watch, IN_DONT_FOLLOW|IN_ONLYDIR on a link", -1, ENOTDIR,
            inotify_add_watch(in, link, IN_CREATE | IN_DONT_FOLLOW | IN_ONLYDIR));
    int followed = inotify_add_watch(in, link, IN_CREATE);
    if (followed != wsub)
        bad("a watch through the link without IN_DONT_FOLLOW is %d, want the directory's %d", followed, wsub);

    // an event with a long name, and a buffer that holds a header and no more
    memset(longname, 'n', sizeof(longname) - 1);
    longname[sizeof(longname) - 1] = '\0';
    char made[400];
    snprintf(made, sizeof(made), "%s/%s", sub, longname);
    close(open(made, O_WRONLY | O_CREAT, 0644));
    char small[sizeof(struct inotify_event) + 8];
    WANT("read, room for a header only", -1, EINVAL, read(in, small, sizeof(small)));
    char big[4096];
    ssize_t n = read(in, big, sizeof(big));
    struct inotify_event *ev = (struct inotify_event *) big;
    if (n < (ssize_t) sizeof(*ev) || !(ev->mask & IN_CREATE) || strcmp(ev->name, longname) != 0)
        bad("after the short read the event is gone or wrong: read %zd errno %d", n, n < 0 ? errno : 0);
    unlink(made);
    close(in);
    unlink(file); unlink(link); rmdir(sub);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    if (mkdtemp(dir) == NULL) {
        bad("mkdtemp: %s", strerror(errno));
        return finish_suite("fd_call_edges");
    }
    truncate_part();
    aio_part();
    inotify_part();
    rmdir(dir);
    return finish_suite("fd_call_edges");
}
