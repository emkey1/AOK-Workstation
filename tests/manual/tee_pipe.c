// tee(2): a pipe's bytes in a second pipe, and still in the first.
//
//   It was ENOSYS, because AOK's pipes are the host's and a host pipe cannot
//   be read without taking the bytes out. Rust's coreutils, Ubuntu's since
//   25.10, do not expect that: their `tee` takes any error for a full pipe and
//   aborts, so `make | tee log` stopped at "2nd pipe should have enough spare".
//
//   What tee had looked at then waited in AOK, in front of the host pipe, and
//   since 2026-12-28 a pipe is AOK's altogether. So besides the copy, this
//   checks that everyone who asks what the pipe holds still hears the truth:
//   read, readv, splice, poll, epoll, FIONREAD, and a reader or a poller
//   already asleep.
//
// Every value here was measured on Linux 6.18 (arm64).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "test_common.h"

#define NONBLOCK_ 0x02 // SPLICE_F_NONBLOCK

static void ck(const char *label, long got, long want) {
    if (got != want)
        failf(label, (uint64_t) got, 0, 0, (uint64_t) want, 0, 0);
    test_logf("  %-60s got=%-8ld want=%ld\n", label, got, want);
}

static long do_tee(int in, int out, size_t len, unsigned flags) {
    long r = syscall(SYS_tee, in, out, len, flags);
    return r < 0 ? -errno : r;
}

static long do_read(int fd, void *buf, size_t len) {
    long r = read(fd, buf, len);
    return r < 0 ? -errno : r;
}

static int queued(int fd) {
    int n = -1;
    return ioctl(fd, FIONREAD, &n) < 0 ? -errno : n;
}

static int polled(int fd, short events) {
    struct pollfd p = {.fd = fd, .events = events};
    int r = poll(&p, 1, 0);
    return r < 0 ? -errno : p.revents;
}

static void pipes(int a[2], int b[2]) {
    ck("two pipes", pipe(a) | pipe(b), 0);
}
static void unpipes(int a[2], int b[2]) {
    close(a[0]), close(a[1]), close(b[0]), close(b[1]);
}

// The bytes, by every way of asking, in the order they were written.
static void contents(void) {
    int a[2], b[2];
    char buf[64] = {0};
    pipes(a, b);
    ck("write 10 bytes", write(a[1], "0123456789", 10), 10);
    ck("tee 4 of them", do_tee(a[0], b[1], 4, 0), 4);
    ck("  FIONREAD of the source still says 10", queued(a[0]), 10);
    ck("  and of the copy 4", queued(b[0]), 4);
    ck("  the source polls readable", polled(a[0], POLLIN), POLLIN);
    ck("tee again starts at the front again", do_tee(a[0], b[1], 6, 0), 6);
    ck("  the copy has both", do_read(b[0], buf, sizeof buf), 10);
    ck("  in order", memcmp(buf, "0123012345", 10), 0);
    ck("more is written behind what was looked at", write(a[1], "abcdef", 6), 6);
    ck("  FIONREAD counts both parts", queued(a[0]), 16);
    memset(buf, 0, sizeof buf);
    ck("a short read takes the front", do_read(a[0], buf, 3), 3);
    ck("  the right bytes", memcmp(buf, "012", 3), 0);
    ck("a long one takes all the rest at once", do_read(a[0], buf, sizeof buf), 13);
    ck("  the right bytes", memcmp(buf, "3456789abcdef", 13), 0);
    ck("  and the pipe is empty", queued(a[0]), 0);
    ck("  and polls so", polled(a[0], POLLIN), 0);

    ck("write again", write(a[1], "hello world", 11), 11);
    ck("tee more than there is gives what there is", do_tee(a[0], b[1], 1 << 20, 0), 11);
    char x[6], y[16];
    struct iovec iov[2] = {{x, 6}, {y, sizeof y}};
    ck("readv sees it", readv(a[0], iov, 2), 11);
    ck("  split where it should be", memcmp(x, "hello ", 6) | memcmp(y, "world", 5), 0);
    ck("empty the copy", do_read(b[0], buf, sizeof buf), 11);

    int c[2];
    ck("a third pipe", pipe(c), 0);
    ck("write once more", write(a[1], "splice me", 9), 9);
    ck("tee it", do_tee(a[0], b[1], 9, 0), 9);
    ck("splice takes it from the source", syscall(SYS_splice, a[0], NULL, c[1], NULL, 9L, 0), 9);
    memset(buf, 0, sizeof buf);
    ck("  whole", do_read(c[0], buf, sizeof buf), 9);
    ck("  and right", memcmp(buf, "splice me", 9), 0);
    ck("  leaving nothing", queued(a[0]), 0);
    close(c[0]), close(c[1]);
    unpipes(a, b);
}

static void ends(void) {
    int a[2], b[2];
    char buf[64];
    pipes(a, b);
    ck("write", write(a[1], "tail", 4), 4);
    close(a[1]);
    ck("tee after the last writer left", do_tee(a[0], b[1], 64, 0), 4);
    ck("  polls readable and hung up", polled(a[0], POLLIN), POLLIN | POLLHUP);
    ck("tee it again", do_tee(a[0], b[1], 64, 0), 4);
    ck("read it", do_read(a[0], buf, sizeof buf), 4);
    ck("  then only hung up", polled(a[0], POLLIN), POLLHUP);
    ck("  tee at the end", do_tee(a[0], b[1], 64, 0), 0);
    ck("  read at the end", do_read(a[0], buf, sizeof buf), 0);
    close(a[0]), close(b[0]), close(b[1]);

    pipes(a, b);
    signal(SIGPIPE, SIG_IGN);
    ck("write", write(a[1], "x", 1), 1);
    close(b[0]);
    ck("tee to a pipe nobody reads", do_tee(a[0], b[1], 1, 0), -EPIPE);
    ck("  took nothing", queued(a[0]), 1);
    close(a[0]), close(a[1]), close(b[1]);
    signal(SIGPIPE, SIG_DFL);
}

static void refusals(void) {
    int a[2], b[2];
    pipes(a, b);
    ck("write", write(a[1], "abc", 3), 3);
    ck("no length", do_tee(a[0], b[1], 0, 0), 0);
    ck("no length, and no such descriptors", do_tee(-1, -1, 0, 0), 0);
    ck("an unknown flag", do_tee(a[0], b[1], 3, 0x10), -EINVAL);
    ck("no such source", do_tee(-1, b[1], 3, 0), -EBADF);
    ck("no such destination", do_tee(a[0], -1, 3, 0), -EBADF);
    ck("the source's write end", do_tee(a[1], b[1], 3, 0), -EBADF);
    ck("the destination's read end", do_tee(a[0], b[0], 3, 0), -EBADF);
    ck("one pipe for both", do_tee(a[0], a[1], 3, 0), -EINVAL);
    int null = open("/dev/null", O_RDWR), sv[2];
    ck("a socket pair", socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
    ck("a device for the destination", do_tee(a[0], null, 3, 0), -EINVAL);
    ck("a device for the source", do_tee(null, b[1], 3, 0), -EINVAL);
    ck("a socket for the destination", do_tee(a[0], sv[0], 3, 0), -EINVAL);
    ck("  and none of them took anything", queued(a[0]), 3);
    close(null), close(sv[0]), close(sv[1]);

    char buf[16];
    ck("empty the source", do_read(a[0], buf, sizeof buf), 3);
    ck("SPLICE_F_NONBLOCK and nothing there", do_tee(a[0], b[1], 3, NONBLOCK_), -EAGAIN);
    fcntl(a[0], F_SETFL, O_NONBLOCK);
    ck("an O_NONBLOCK source and nothing there", do_tee(a[0], b[1], 3, 0), -EAGAIN);
    ck("  read says the same", do_read(a[0], buf, sizeof buf), -EAGAIN);
    fcntl(a[0], F_SETFL, 0);
    fcntl(b[1], F_SETFL, O_NONBLOCK);
    ck("an O_NONBLOCK destination, too", do_tee(a[0], b[1], 3, 0), -EAGAIN);
    // Full, with a source that has something.
    char page[4096];
    memset(page, 'f', sizeof page);
    while (write(b[1], page, sizeof page) > 0)
        ;
    ck("write", write(a[1], "abc", 3), 3);
    ck("a full O_NONBLOCK destination", do_tee(a[0], b[1], 3, 0), -EAGAIN);
    fcntl(b[1], F_SETFL, 0);
    ck("a full destination and SPLICE_F_NONBLOCK", do_tee(a[0], b[1], 3, NONBLOCK_), -EAGAIN);
    ck("  took nothing", queued(a[0]), 3);
    unpipes(a, b);
}

// Everything a pipe holds at once, which is what coreutils' tee relies on: what
// it spliced into one empty pipe must fit in another.
static void whole_pipe(void) {
    int a[2], b[2];
    static char in[65536], out[65536];
    for (size_t i = 0; i < sizeof in; i++)
        in[i] = (char) (i * 7 + (i >> 8));
    pipes(a, b);
    long filled = write(a[1], in, sizeof in);
    ck("fill a pipe", filled, 65536);
    ck("tee all of it", do_tee(a[0], b[1], 65536, 0), 65536);
    for (int which = 0; which < 2; which++) {
        long got = 0, n;
        memset(out, 0, sizeof out);
        while (got < 65536 && (n = do_read(which ? a[0] : b[0], out + got, sizeof out - (size_t) got)) > 0)
            got += n;
        ck(which ? "the source has it all" : "the copy has it all", got, 65536);
        ck("  unchanged", memcmp(in, out, sizeof in), 0);
    }
    unpipes(a, b);
}

static long ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

struct sleeper {
    int fd, epoll;
    long got, at;
    char buf[16];
};
static void *sleep_reading(void *arg) {
    struct sleeper *s = arg;
    s->got = do_read(s->fd, s->buf, sizeof s->buf);
    s->at = ms();
    return NULL;
}
static void *sleep_teeing(void *arg) {
    struct sleeper *s = arg;
    s->got = do_tee(s->fd, s->epoll, 5, 0);
    s->at = ms();
    return NULL;
}
static void *sleep_polling(void *arg) {
    struct sleeper *s = arg;
    struct epoll_event e;
    s->got = epoll_wait(s->epoll, &e, 1, 5000);
    s->at = ms();
    return NULL;
}

static void waits(void) {
    int a[2], b[2];
    char buf[16];
    pthread_t t;
    pipes(a, b);
    struct sleeper s = {.fd = a[0], .epoll = b[1]};
    pthread_create(&t, NULL, sleep_teeing, &s);
    usleep(100000);
    ck("write to a pipe a tee waits on", write(a[1], "wake!", 5), 5);
    pthread_join(t, NULL);
    ck("  the tee has it", s.got, 5);
    ck("  and so has the pipe", do_read(a[0], buf, sizeof buf), 5);
    ck("  and the copy", do_read(b[0], buf, sizeof buf), 5);

    // A tee and a poller both waiting for the same write: whichever is first,
    // the poller must hear of it, level- and edge-triggered.
    for (int edge = 0; edge < 2; edge++) {
        int missed = 0;
        for (int i = 0; i < 30; i++) {
            struct sleeper p = {.epoll = epoll_create1(0)};
            struct epoll_event e = {.events = EPOLLIN | (edge ? EPOLLET : 0)};
            epoll_ctl(p.epoll, EPOLL_CTL_ADD, a[0], &e);
            pthread_t tee, poller;
            pthread_create(&poller, NULL, sleep_polling, &p);
            pthread_create(&tee, NULL, sleep_teeing, &s);
            usleep(2000);
            long start = ms();
            if (write(a[1], "wake!", 5) != 5)
                break;
            pthread_join(tee, NULL);
            pthread_join(poller, NULL);
            missed += p.got != 1 || p.at - start > 2000;
            if (do_read(a[0], buf, sizeof buf) != 5 || do_read(b[0], buf, sizeof buf) != 5)
                missed++;
            close(p.epoll);
        }
        ck(edge ? "an edge-triggered poller always hears" : "a poller always hears", missed, 0);
    }

    // The same with a reader: the bytes are read once, by the reader.
    int wrong = 0;
    for (int i = 0; i < 30; i++) {
        struct sleeper r = {.fd = a[0]};
        pthread_t reader;
        pthread_create(&reader, NULL, sleep_reading, &r);
        usleep(1000);
        if (write(a[1], "wake!", 5) != 5)
            break;
        long teed = do_tee(a[0], b[1], 5, NONBLOCK_);
        pthread_join(reader, NULL);
        wrong += r.got != 5 || memcmp(r.buf, "wake!", 5) != 0 || queued(a[0]) != 0;
        if (teed > 0)
            wrong += do_read(b[0], buf, sizeof buf) != teed;
        else
            wrong += teed != -EAGAIN;
    }
    ck("a waiting reader always gets the bytes", wrong, 0);
    unpipes(a, b);
}

static void on_alarm(int sig) { (void) sig; }

static void interrupted(void) {
    int a[2], b[2];
    pipes(a, b);
    struct sigaction sa = {.sa_handler = on_alarm};
    sigaction(SIGUSR1, &sa, NULL);
    pid_t child = fork();
    if (child == 0) {
        long r = do_tee(a[0], b[1], 5, 0);
        _exit(r == -EINTR ? 0 : 1);
    }
    usleep(100000);
    kill(child, SIGUSR1);
    int status = -1;
    waitpid(child, &status, 0);
    ck("a signal ends a tee that waits", status, 0);
    unpipes(a, b);
}

// A stream through two readers at once: one that copies the front with tee and
// then takes exactly that, as coreutils does, against a busy writer.
static void *feed(void *arg) {
    int fd = *(int *) arg;
    unsigned char buf[3000];
    unsigned at = 0;
    while (at < 2000000) {
        size_t n = 1 + (at * 31) % sizeof buf;
        for (size_t i = 0; i < n; i++)
            buf[i] = (unsigned char) ((at + i) * 13 + ((at + i) >> 9));
        for (size_t off = 0; off < n;) {
            ssize_t w = write(fd, buf + off, n - off);
            if (w <= 0)
                return NULL;
            off += (size_t) w;
        }
        at += (unsigned) n;
    }
    close(fd);
    return NULL;
}
static void stream(void) {
    int a[2], b[2];
    static unsigned char x[65536], y[65536];
    pipes(a, b);
    pthread_t t;
    pthread_create(&t, NULL, feed, &a[1]);
    unsigned at = 0;
    long bad = 0, n;
    while ((n = do_tee(a[0], b[1], sizeof x, 0)) > 0) {
        for (long got = 0, r; got < n; got += r)
            if ((r = do_read(b[0], x + got, (size_t) (n - got))) <= 0) { bad++; break; }
        for (long got = 0, r; got < n; got += r)
            if ((r = do_read(a[0], y + got, (size_t) (n - got))) <= 0) { bad++; break; }
        for (long i = 0; i < n; i++, at++) {
            unsigned char want = (unsigned char) (at * 13 + (at >> 9));
            bad += x[i] != want || y[i] != want;
        }
        if (bad)
            break;
    }
    ck("a stream teed and read arrives whole", at >= 2000000, 1);
    ck("  every byte right, in both", bad, 0);
    close(a[0]), close(b[0]), close(b[1]);
    pthread_join(t, NULL);
}

// Named FIFOs, on whatever /tmp and /dev/shm are. Two descriptions of the read
// side, which share what is there.
static void named(const char *dir) {
    char path[128], buf[16] = {0};
    snprintf(path, sizeof path, "%s/tee-fifo-%d", dir, (int) getpid());
    if (mkfifo(path, 0600) < 0) {
        test_logf("  (no FIFO in %s: %s)\n", dir, strerror(errno));
        return;
    }
    int r1 = open(path, O_RDONLY | O_NONBLOCK), w = open(path, O_WRONLY);
    int r2 = open(path, O_RDONLY | O_NONBLOCK), b[2];
    ck("a pipe for the copy", pipe(b), 0);
    ck("write to a named FIFO", write(w, "named", 5), 5);
    ck("  tee from it", do_tee(r1, b[1], 3, 0), 3);
    ck("  its other reader polls readable", polled(r2, POLLIN), POLLIN);
    ck("  FIONREAD there", queued(r2), 5);
    ck("  and reads it from the front", do_read(r2, buf, sizeof buf), 5);
    ck("  the right bytes", memcmp(buf, "named", 5), 0);
    ck("  and the first reader finds nothing", do_read(r1, buf, sizeof buf), -EAGAIN);
    ck("  the copy", do_read(b[0], buf, sizeof buf), 3);
    ck("write to the pipe", write(b[1], "back", 4), 4);
    ck("  tee into the FIFO", do_tee(b[0], w, 4, 0), 4);
    ck("  which has it", do_read(r1, buf, sizeof buf), 4);
    ck("one FIFO for both", do_tee(r1, w, 4, 0), -EINVAL);
    close(r1), close(r2), close(w), close(b[0]), close(b[1]);
    unlink(path);
}

// A tmpfs of the test's own: whether /dev/shm is one depends on the root, and a
// FIFO on tmpfs is not the host's (FIONREAD said ENOTTY there).
static void on_tmpfs(void) {
    char dir[] = "/tmp/tee-tmpfs-XXXXXX";
    if (geteuid() != 0 || mkdtemp(dir) == NULL)
        return;
    if (mount("none", dir, "tmpfs", 0, NULL) == 0) {
        named(dir);
        umount(dir);
    } else {
        test_logf("  (no tmpfs: %s)\n", strerror(errno));
    }
    rmdir(dir);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(120));
    contents();
    ends();
    refusals();
    whole_pipe();
    waits();
    interrupted();
    stream();
    named("/tmp");
    named("/dev/shm");
    on_tmpfs();
    return finish_suite("tee_pipe");
}
