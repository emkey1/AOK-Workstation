// A pipe written to through O_DIRECT, which makes packets (pipe(7), "packet mode"):
// each write is read by a read of its own, what does not fit that read is gone, and
// each takes a page of the pipe whatever it holds. splice(2) and tee(2) keep them.
//
// AOK refused the flag until 2027-01-01.
//
// Measured on Linux 6.18.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;
#define FAIL(...) (failures++, printf("FAIL " __VA_ARGS__), printf("\n"))
#define CHECK(what, got, want) do { \
        errno = 0; \
        long got_ = (long) (got), want_ = (long) (want); \
        if (got_ < 0) \
            got_ = -errno; \
        if (got_ != want_) \
            FAIL("%s: %ld, not %ld", what, got_, want_); \
    } while (0)
static char buf[200000], data[200000];

static void reads(int fd, const char *want, size_t size, const char *what) {
    ssize_t n = read(fd, buf, size);
    if (n != (ssize_t) strlen(want) || memcmp(buf, want, strlen(want)) != 0)
        FAIL("%s: read \"%.*s\" (%zd), not \"%s\"", what, n > 0 && n < 50 ? (int) n : 0, buf, n, want);
}
static void empty(int fd, const char *what) {
    CHECK(what, read(fd, buf, sizeof(buf)), -EAGAIN);
}
static void drain(int fd) {
    while (read(fd, buf, sizeof(buf)) > 0)
        continue;
}
static int writable(int fd) {
    struct pollfd p = {fd, POLLOUT, 0};
    poll(&p, 1, 0);
    return (p.revents & POLLOUT) != 0;
}
static void packets(int fd) {
    CHECK("F_SETFL O_DIRECT", fcntl(fd, F_SETFL, O_NONBLOCK | O_DIRECT), 0);
}
static void plain(int fd) {
    CHECK("F_SETFL without it", fcntl(fd, F_SETFL, O_NONBLOCK), 0);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    for (size_t i = 0; i < sizeof(data); i++)
        data[i] = (char) (i * 7 + i / 4096);
    int p[2], q[2], n;
    if (pipe2(p, O_DIRECT | O_NONBLOCK) != 0) {
        printf("FAIL pipe2(O_DIRECT): %s\n", strerror(errno));
        return 1;
    }
    // The end that writes has it, alone.
    CHECK("the read end's flags", fcntl(p[0], F_GETFL) & (O_DIRECT | O_NONBLOCK | O_ACCMODE), O_NONBLOCK);
    CHECK("the write end's flags", fcntl(p[1], F_GETFL) & (O_DIRECT | O_NONBLOCK | O_ACCMODE),
            O_DIRECT | O_NONBLOCK | O_WRONLY);

    // One write, one read.
    CHECK("write", write(p[1], "abc", 3), 3);
    CHECK("write", write(p[1], "defgh", 5), 5);
    CHECK("a write of nothing", write(p[1], "", 0), 0);
    ioctl(p[0], FIONREAD, &n);
    CHECK("FIONREAD", n, 8);
    reads(p[0], "ab", 2, "part of a packet");
    reads(p[0], "defgh", 100, "the one after it");
    empty(p[0], "a write of nothing makes none");

    // A bigger one is several.
    CHECK("write of 10000", write(p[1], data, 10000), 10000);
    CHECK("the first of it", read(p[0], buf, 9000), 4096);
    CHECK("is its start", memcmp(buf, data, 4096), 0);
    CHECK("the second", read(p[0], buf, 9000), 4096);
    CHECK("goes on from there", memcmp(buf, data + 4096, 4096), 0);
    CHECK("the rest", read(p[0], buf, 9000), 1808);
    CHECK("is the end", memcmp(buf, data + 8192, 1808), 0);

    // A page each.
    for (n = 0; write(p[1], "x", 1) == 1; n++)
        continue;
    CHECK("packets of a byte in 64 KiB", n, 16);
    CHECK("room, when full of them", writable(p[1]), 0);
    CHECK("F_SETPIPE_SZ below what they take", fcntl(p[1], F_SETPIPE_SZ, 32768), -EBUSY);
    CHECK("F_SETPIPE_SZ above it", fcntl(p[1], F_SETPIPE_SZ, 131072), 131072);
    CHECK("room then", writable(p[1]), 1);
    CHECK("a write that fits in part", write(p[1], data, 70000), 65536);
    CHECK("room, when full", writable(p[1]), 0);
    CHECK("the first", read(p[0], buf, 100), 1);
    CHECK("room, a packet less", writable(p[1]), 1);
    drain(p[0]);
    CHECK("F_SETPIPE_SZ when empty", fcntl(p[1], F_SETPIPE_SZ, 65536), 65536);

    // With plain bytes: a packet joins those before it if their page has the room,
    // and a read goes through them to the end of a packet.
    plain(p[1]);
    CHECK("write", write(p[1], "ab", 2), 2);
    packets(p[1]);
    CHECK("write", write(p[1], "cd", 2), 2);
    CHECK("write", write(p[1], "ef", 2), 2);
    reads(p[0], "abcdef", 100, "a packet after plain bytes");
    CHECK("write", write(p[1], "ab", 2), 2);
    plain(p[1]);
    CHECK("write", write(p[1], "cd", 2), 2);
    CHECK("write", write(p[1], "ef", 2), 2);
    reads(p[0], "ab", 100, "a packet before plain bytes");
    reads(p[0], "cdef", 100, "the plain bytes");
    CHECK("write", write(p[1], data, 4096), 4096);
    packets(p[1]);
    CHECK("write", write(p[1], "abc", 3), 3);
    CHECK("write", write(p[1], "de", 2), 2);
    CHECK("a plain page and a packet", read(p[0], buf, 9000), 4099);
    reads(p[0], "de", 100, "the next packet");
    CHECK("write", write(p[1], "ab", 2), 2);

    // writev makes one, and readv reads one.
    drain(p[0]);
    struct iovec v[3] = {{"ab", 2}, {"cde", 3}, {"f", 1}}, w[2] = {{buf, 2}, {buf + 2, 2}};
    CHECK("writev", writev(p[1], v, 3), 6);
    CHECK("write", write(p[1], "zz", 2), 2);
    CHECK("readv", readv(p[0], w, 2), 4);
    reads(p[0], "zz", 100, "after readv");

    // splice and tee.
    if (pipe2(q, O_NONBLOCK) != 0)
        return 1;
    CHECK("write", write(p[1], "abc", 3), 3);
    CHECK("write", write(p[1], "defgh", 5), 5);
    CHECK("tee", tee(p[0], q[1], 4, SPLICE_F_NONBLOCK), 4);
    reads(q[0], "abc", 100, "teed");
    reads(q[0], "d", 100, "teed, the second");
    CHECK("splice to a pipe", splice(p[0], NULL, q[1], NULL, 4, SPLICE_F_NONBLOCK), 4);
    reads(p[0], "efgh", 100, "what splice left");
    reads(q[0], "abc", 100, "spliced");
    reads(q[0], "d", 100, "spliced, the second");
    empty(q[0], "and no more");
    char path[100];
    snprintf(path, sizeof(path), "/tmp/pipe_packets.%d", (int) getpid());
    int f = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    CHECK("write", write(p[1], "abc", 3), 3);
    CHECK("write", write(p[1], "defgh", 5), 5);
    CHECK("splice to a file", splice(p[0], NULL, f, NULL, 5, 0), 5);
    reads(p[0], "fgh", 100, "what that left");
    CHECK("the file", pread(f, buf, 100, 0), 5);
    CHECK("what is in it", memcmp(buf, "abcde", 5), 0);
    CHECK("F_SETFL O_DIRECT of a file", fcntl(f, F_SETFL, O_DIRECT), 0);
    CHECK("its flags", fcntl(f, F_GETFL) & O_DIRECT, O_DIRECT);
    fcntl(f, F_SETFL, 0);
    struct iovec vv[2] = {{data, 10}, {data, 20}};
    CHECK("vmsplice", vmsplice(p[1], vv, 2, 0), 30);
    CHECK("which makes none", read(p[0], buf, 5), 5);
    CHECK("the rest of it", read(p[0], buf, 100), 25);
    close(f);
    unlink(path);

    // A writer that waits for room, packet by packet.
    fcntl(p[0], F_SETFL, 0);
    fcntl(p[1], F_SETFL, O_DIRECT);
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        close(p[0]);
        _exit(write(p[1], data, 150000) != 150000);
    }
    close(p[1]);
    size_t at = 0;
    for (ssize_t got; (got = read(p[0], buf, 5000)) > 0; at += (size_t) got)
        if (got != (at + 4096 <= 150000 ? 4096 : 150000 % 4096) || memcmp(buf, data + at, (size_t) got) != 0) {
            FAIL("a read at %zu of a long write gave %zd", at, got);
            break;
        }
    CHECK("bytes of a long write", at, 150000);
    int status;
    waitpid(child, &status, 0);
    CHECK("its writer", status, 0);
    close(p[0]);

    // Where it is refused.
    int s[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, s);
    CHECK("F_SETFL O_DIRECT of a socket", fcntl(s[0], F_SETFL, O_DIRECT), -EINVAL);
    f = open("/dev/null", O_RDWR);
    CHECK("of /dev/null", fcntl(f, F_SETFL, O_DIRECT), -EINVAL);
    CHECK("/dev/null opened with it", open("/dev/null", O_RDWR | O_DIRECT), -EINVAL);
    f = open("/tmp", O_RDONLY | O_DIRECTORY);
    CHECK("of a directory", fcntl(f, F_SETFL, O_DIRECT), -EINVAL);
    CHECK("pipe2 with O_APPEND", pipe2(p, O_APPEND), -EINVAL);
    snprintf(path, sizeof(path), "/proc/self/fd/%d", q[1]);
    CHECK("a pipe reopened with it", open(path, O_WRONLY | O_DIRECT), -EINVAL);
    packets(q[1]);
    f = open(path, O_WRONLY | O_NONBLOCK);
    CHECK("reopened without", fcntl(f, F_GETFL) & O_DIRECT, 0);

    // A FIFO is told once it is open.
    snprintf(path, sizeof(path), "/tmp/pipe_packets.%d.fifo", (int) getpid());
    unlink(path);
    CHECK("mkfifo", mkfifo(path, 0600), 0);
    CHECK("a FIFO opened with it", open(path, O_RDWR | O_DIRECT | O_NONBLOCK), -EINVAL);
    f = open(path, O_RDWR | O_NONBLOCK);
    packets(f);
    CHECK("write", write(f, "abc", 3), 3);
    CHECK("write", write(f, "de", 2), 2);
    reads(f, "abc", 100, "a FIFO's packet");
    reads(f, "de", 100, "its second");
    unlink(path);

    printf(failures ? "pipe_packets: %d failures\n" : "pipe_packets: PASS\n", failures);
    return failures != 0;
}
