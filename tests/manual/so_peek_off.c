// so_peek_off.c -- SO_PEEK_OFF on TCP and local stream sockets.
//
// With an offset set, each MSG_PEEK starts that far in and moves it on by what
// it copied, and each read moves it back by what it took: how pasta keeps what
// it has sent on and has yet to see acknowledged in the socket's own queue. AOK
// refused it.
//
// Expectations measured on Linux 6.12 (x86-64, and -m32), whose TCP has had it
// since 6.9: on one without it, TCP is left out.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

#ifndef SO_PEEK_OFF
#define SO_PEEK_OFF 42
#endif

static int failures;
static const char *kind;
static int in, out;

static void fail(const char *what, long got, long want) {
    printf("%s: %s: got %ld, want %ld\n", kind, what, got, want);
    failures++;
}

static int offset(void) {
    int v = -99;
    socklen_t len = sizeof(v);
    return getsockopt(in, SOL_SOCKET, SO_PEEK_OFF, &v, &len) < 0 ? -errno : v;
}

static int set(int v) {
    return setsockopt(in, SOL_SOCKET, SO_PEEK_OFF, &v, sizeof(v)) < 0 ? -errno : 0;
}

// What a receive gave: the bytes, or an error for `want` NULL; and the offset after.
static void ck(const char *what, ssize_t r, const char *got, const char *want, int error, int off) {
    if (r < 0)
        r = -errno;
    if (r != (want != NULL ? (long) strlen(want) : error))
        fail(what, r, want != NULL ? (long) strlen(want) : error);
    else if (r > 0 && got != NULL && memcmp(got, want, r) != 0) {
        printf("%s: %s: got \"%.*s\", want \"%s\"\n", kind, what, (int) r, got, want);
        failures++;
    }
    if (offset() != off)
        fail("the offset after that", offset(), off);
}

static void stream(int tcp) {
    kind = tcp ? "tcp" : "unix stream";
    const int now = MSG_DONTWAIT, peek = MSG_PEEK | MSG_DONTWAIT;
    char b[32], x[2], y[3];
    if (offset() != -1)
        fail("the offset at first", offset(), -1);
    if (tcp && set(0) == -EOPNOTSUPP) {
        printf("so_peek_off: note: this kernel's TCP has none\n");
        return;
    }
    if (set(-5) != 0 || offset() != -5)
        fail("any negative number", offset(), -5);
    set(0);
    (void) !send(out, "abcdefgh", 8, 0);
    (void) !send(out, "ijklmnop", 8, 0);
    for (int i = 0, there = 0; i < 300 && there < 16; i++) {
        set(-1);
        there = (int) recv(in, b, sizeof(b), peek);
        set(0);
        usleep(10000);
    }
    ck("a peek of 3", recv(in, b, 3, peek), b, "abc", 0, 3);
    ck("another", recv(in, b, 3, peek), b, "def", 0, 6);
    struct iovec io[2] = {{x, 2}, {y, 3}};
    struct msghdr m = {.msg_iov = io, .msg_iovlen = 2};
    ssize_t r = recvmsg(in, &m, peek);
    memcpy(b, x, 2);
    memcpy(b + 2, y, 3);
    ck("a recvmsg of 5 in two parts", r, b, "ghijk", 0, 11);
    ck("a read of 4", recv(in, b, 4, now), b, "abcd", 0, 7);
    ck("a peek of 9 at the last 5", recv(in, b, 9, peek), b, "lmnop", 0, 12);
    ck("a peek past the end", recv(in, b, 20, peek), b, NULL, -EAGAIN, 12);
    if (tcp) {
        // MSG_TRUNC on TCP: taken, and thrown away.
        ck("3 thrown away", recv(in, NULL, 3, MSG_TRUNC | now), NULL, "efg", 0, 9);
        struct iovec gone = {NULL, 2};
        m = (struct msghdr) {.msg_iov = &gone, .msg_iovlen = 1};
        ck("2 more, by recvmsg", recvmsg(in, &m, MSG_TRUNC | now), NULL, "hi", 0, 7);
    }
    set(2);
    ck("a peek of 4 from 2", recv(in, b, 4, peek), b, tcp ? "lmno" : "ghij", 0, 6);
    ck("a peek of none", recv(in, b, 0, peek), b, "", 0, 6);
    set(100);
    ck("a peek from past the end", recv(in, b, 4, peek), b, NULL, -EAGAIN, 100);
    ck("reading what is left", recv(in, b, 20, now), b, tcp ? "jklmnop" : "efghijklmnop", 0, tcp ? 93 : 88);
    set(1);
    shutdown(out, SHUT_WR);
    struct pollfd p = {.fd = in, .events = POLLIN};
    poll(&p, 1, 3000);
    ck("a peek at the end of the stream", recv(in, b, 4, peek), b, "", 0, 1);
    set(-1);
    ck("and with no offset", recv(in, b, 4, peek), b, "", 0, -1);
}

int main(void) {
    int f[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, f) < 0) {
        perror("socketpair");
        return 1;
    }
    out = f[0];
    in = f[1];
    stream(0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof(a);
    int q = socket(AF_INET, SOCK_STREAM, 0);
    bind(q, (struct sockaddr *) &a, len);
    getsockname(q, (struct sockaddr *) &a, &len);
    listen(q, 1);
    out = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(out, (struct sockaddr *) &a, len) < 0) {
        perror("connect");
        return 1;
    }
    in = accept(q, NULL, NULL);
    stream(1);
    printf("so_peek_off: %s\n", failures == 0 ? "PASS" : "FAIL");
    return failures != 0;
}
