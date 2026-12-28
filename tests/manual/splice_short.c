// splice_short.c -- a pipe spliced into something that takes only part of it.
//
// Into a non-blocking socket with little room left, splice moves what fits and
// the rest stays in the pipe. AOK took a whole chunk out of the pipe first and
// lost what the socket had no room for: a program passing a stream on that way
// (pasta, for what goes over the loopback) lost pieces of it, and then waited
// for ever for a pipe it thought was full.
//
// Expectations measured on Linux 6.12 (x86-64, and -m32).
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;

static void ck(const char *kind, const char *what, long got, long want) {
    if (got != want) {
        printf("%s: %s: got %ld, want %ld\n", kind, what, got, want);
        failures++;
    }
}

static long res(long r) {
    return r < 0 ? -errno : r;
}

// The stream: byte n of it is this.
static unsigned char at(long n) {
    return (unsigned char) (n * 7 + (n >> 8) * 13 + (n >> 16));
}

static int in_pipe(int p) {
    int n = -1;
    ioctl(p, FIONREAD, &n);
    return n;
}

// f[0] sends to f[1].
static void make_pair(const char *kind, int f[2]) {
    if (kind[0] == 'u') {
        socketpair(AF_UNIX, SOCK_STREAM, 0, f);
        return;
    }
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof(a);
    int q = socket(AF_INET, SOCK_STREAM, 0);
    bind(q, (struct sockaddr *) &a, len);
    getsockname(q, (struct sockaddr *) &a, &len);
    listen(q, 1);
    f[0] = socket(AF_INET, SOCK_STREAM, 0);
    ck(kind, "connect", res(connect(f[0], (struct sockaddr *) &a, len)), 0);
    f[1] = accept(q, NULL, NULL);
    close(q);
}

struct reader {
    int fd;
    long got, wrong;
};

static void *reads(void *arg) {
    struct reader *r = arg;
    static __thread unsigned char b[30000];
    ssize_t n;
    while ((n = read(r->fd, b, sizeof(b))) > 0) {
        for (ssize_t i = 0; i < n; i++)
            if (b[i] != at(r->got + i) && r->wrong < 0)
                r->wrong = r->got + i;
        r->got += n;
        usleep(200);
    }
    return NULL;
}

// Everything put into the pipe comes out of the socket, however short the splices.
static void stream(const char *kind, int fifo) {
    enum { TOTAL = 6000000 };
    int f[2], p[2];
    make_pair(kind, f);
    if (fifo) {
        char path[] = "/tmp/splice_short.XXXXXX";
        if (mkdtemp(path) == NULL)
            return;
        char name[64];
        snprintf(name, sizeof(name), "%s/f", path);
        mkfifo(name, 0600);
        p[0] = open(name, O_RDONLY | O_NONBLOCK);
        p[1] = open(name, O_WRONLY | O_NONBLOCK);
        unlink(name);
        rmdir(path);
    } else {
        (void) !pipe2(p, O_NONBLOCK);
    }
    fcntl(f[0], F_SETFL, O_NONBLOCK);
    struct reader r = {.fd = f[1], .wrong = -1};
    pthread_t t;
    pthread_create(&t, NULL, reads, &r);
    static unsigned char b[50000];
    long put = 0, sent = 0;
    int kept = 1;
    while (sent < TOTAL) {
        if (put < TOTAL) {
            size_t n = TOTAL - put < (long) sizeof(b) ? (size_t) (TOTAL - put) : sizeof(b);
            for (size_t i = 0; i < n; i++)
                b[i] = at(put + i);
            ssize_t w = write(p[1], b, n);
            if (w > 0)
                put += w;
        }
        int before = in_pipe(p[0]);
        ssize_t n = splice(p[0], NULL, f[0], NULL, 1 << 20, SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
        if (n < 0 && errno != EAGAIN) {
            ck(kind, "splice", -errno, 0);
            break;
        }
        // What was not sent is still there.
        if (in_pipe(p[0]) != before - (n > 0 ? (int) n : 0))
            kept = 0;
        if (n > 0)
            sent += n;
        if (in_pipe(p[0]) == 0 && put >= TOTAL && sent < TOTAL)
            break;
        if (n < 0) {
            struct pollfd o = {.fd = f[0], .events = POLLOUT};
            poll(&o, 1, 1000);
        }
    }
    shutdown(f[0], SHUT_WR);
    pthread_join(t, NULL);
    ck(kind, "the pipe keeps what was not sent", kept, 1);
    ck(kind, "bytes sent", sent, TOTAL);
    ck(kind, "bytes that arrived", r.got, TOTAL);
    ck(kind, "the first wrong one", r.wrong, -1);
    close(f[0]);
    close(f[1]);
    close(p[0]);
    close(p[1]);
}

static void answers(const char *kind) {
    int f[2], p[2];
    make_pair(kind, f);
    fcntl(f[0], F_SETFL, O_NONBLOCK);
    (void) !pipe2(p, O_NONBLOCK);
    static char b[65536];
    // Full: until it says so, and has gone on saying so for a while. (TCP's
    // buffers grow when they are of no fixed size.)
    int size = 30000;
    setsockopt(f[0], SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
    setsockopt(f[1], SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
    for (int quiet = 0; quiet < 6; quiet++) {
        while (write(f[0], b, sizeof(b)) > 0)
            quiet = 0;
        while (write(f[0], b, 1) > 0)
            quiet = 0;
        usleep(20000);
    }
    (void) !write(p[1], "abcdef", 6);
    ck(kind, "into a full socket", res(splice(p[0], NULL, f[0], NULL, 100, 0)), -EAGAIN);
    ck(kind, "and the pipe still has", in_pipe(p[0]), 6);
    ck(kind, "that is", read(p[0], b, 6) == 6 && memcmp(b, "abcdef", 6) == 0, 1);
    ck(kind, "nothing to send, not waiting",
            res(splice(p[0], NULL, f[0], NULL, 100, SPLICE_F_NONBLOCK)), -EAGAIN);
    close(f[1]);
    (void) !write(p[1], "ghi", 3);
    usleep(50000);
    int e = 0;
    socklen_t len = sizeof(e);
    getsockopt(f[0], SOL_SOCKET, SO_ERROR, &e, &len);
    ck(kind, "into one whose other end is closed", res(splice(p[0], NULL, f[0], NULL, 100, 0)), -EPIPE);
    ck(kind, "and the pipe still has", in_pipe(p[0]), 3);
    close(p[1]);
    (void) !read(p[0], b, 3);
    ck(kind, "from a pipe at its end", res(splice(p[0], NULL, f[0], NULL, 100, 0)), 0);
    close(p[0]);
    close(f[0]);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    alarm(60);
    stream("unix", 0);
    stream("tcp", 0);
    stream("unix", 1);
    answers("unix");
    answers("tcp");
    printf("splice_short: %s\n", failures == 0 ? "PASS" : "FAIL");
    return failures != 0;
}
