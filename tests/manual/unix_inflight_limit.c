// unix_inflight_limit.c -- descriptors sent over an AF_UNIX socket and not
// yet received still count against the sender. A descriptor in a socket's
// queue is an open file that belongs to no descriptor table, so RLIMIT_NOFILE
// alone would not bound them: Linux counts, for each user, the descriptors
// that user has in flight, and once there are more than RLIMIT_NOFILE a
// further SCM_RIGHTS message is refused with ETOOMANYREFS until some have
// been received or dropped. CAP_SYS_RESOURCE and CAP_SYS_ADMIN are exempt,
// so the test runs as an ordinary user. Measured on Linux 6.12.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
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

#define PER_MSG 16
#define LIMIT 64

// one byte and PER_MSG copies of `fd`
static int send_fds(int s, int fd) {
    char byte = 'x';
    struct iovec iov = {&byte, 1};
    union {
        char buf[CMSG_SPACE(sizeof(int) * PER_MSG)];
        struct cmsghdr align;
    } u;
    memset(&u, 0, sizeof(u));
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1,
            .msg_control = u.buf, .msg_controllen = sizeof(u.buf)};
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int) * PER_MSG);
    int fds[PER_MSG];
    for (int i = 0; i < PER_MSG; i++)
        fds[i] = fd;
    memcpy(CMSG_DATA(c), fds, sizeof(fds));
    return (int) sendmsg(s, &msg, MSG_DONTWAIT | MSG_NOSIGNAL);
}

// take one message and close what came with it; returns how many came
static int take_fds(int s) {
    char byte;
    struct iovec iov = {&byte, 1};
    union {
        char buf[CMSG_SPACE(sizeof(int) * PER_MSG)];
        struct cmsghdr align;
    } u;
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1,
            .msg_control = u.buf, .msg_controllen = sizeof(u.buf)};
    if (recvmsg(s, &msg, MSG_DONTWAIT) < 0)
        return -1;
    int got = 0;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c != NULL; c = CMSG_NXTHDR(&msg, c)) {
        if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS)
            continue;
        int n = (int) ((c->cmsg_len - CMSG_LEN(0)) / sizeof(int));
        int fds[PER_MSG];
        memcpy(fds, CMSG_DATA(c), sizeof(int) * (size_t) n);
        for (int i = 0; i < n; i++)
            close(fds[i]);
        got += n;
    }
    return got;
}

// messages that go out before one is refused; *e is that one's errno
static int send_until_refused(int s, int fd, int *e) {
    int sent = 0;
    *e = 0;
    while (sent < 100) {
        if (send_fds(s, fd) < 0) {
            *e = errno;
            break;
        }
        sent++;
    }
    return sent;
}

static int fails;
#define CBAD(...) do { printf("FAIL "); printf(__VA_ARGS__); printf("\n"); fails++; } while (0)

static void one_type(const char *name, int type, int devnull) {
    int sv[2], e;
    if (socketpair(AF_UNIX, type, 0, sv) < 0) {
        CBAD("%s: socketpair: %s", name, strerror(errno));
        return;
    }
    // With LIMIT descriptors allowed and PER_MSG in each message, the count
    // first exceeds the limit after LIMIT / PER_MSG + 1 messages.
    int sent = send_until_refused(sv[0], devnull, &e);
    test_logf("%s: %d messages of %d descriptors went out, then errno %d\n", name, sent, PER_MSG, e);
    if (sent != LIMIT / PER_MSG + 1 || e != ETOOMANYREFS)
        CBAD("%s: %d messages went out and the next said errno %d; want %d and ETOOMANYREFS",
                name, sent, e, LIMIT / PER_MSG + 1);
    // a message without descriptors is no part of this
    if (send(sv[0], "y", 1, MSG_DONTWAIT | MSG_NOSIGNAL) != 1)
        CBAD("%s: a plain message while descriptors are refused: %s", name, strerror(errno));

    // Receiving one message brings the count back to the limit, which is
    // allowed, so exactly one more goes out.
    int got = take_fds(sv[1]);
    if (got != PER_MSG)
        CBAD("%s: receiving a message brought %d descriptors, want %d", name, got, PER_MSG);
    sent = send_until_refused(sv[0], devnull, &e);
    test_logf("%s: after receiving one, %d more went out, then errno %d\n", name, sent, e);
    if (sent != 1 || e != ETOOMANYREFS)
        CBAD("%s: after one was received, %d went out and the next said errno %d; want 1 and ETOOMANYREFS",
                name, sent, e);

    // Closing the socket drops what it held, and the count with it.
    close(sv[0]);
    close(sv[1]);
    if (socketpair(AF_UNIX, type, 0, sv) < 0) {
        CBAD("%s: second socketpair: %s", name, strerror(errno));
        return;
    }
    // (Linux releases a closed socket's queue a moment after the close.)
    int ok = -1;
    for (int tries = 0; tries < 200 && ok < 0; tries++) {
        ok = send_fds(sv[0], devnull);
        if (ok < 0)
            usleep(10000);
    }
    if (ok < 0)
        CBAD("%s: after the socket holding them was closed, sending is still refused: %s",
                name, strerror(errno));
    close(sv[0]);
    close(sv[1]);
    usleep(50000);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        if (geteuid() == 0) {
            if (setgroups(0, NULL) < 0 || setgid(1000) < 0 || setuid(1000) < 0) {
                printf("FAIL dropping privilege: %s\n", strerror(errno));
                _exit(1);
            }
            prctl(PR_SET_DUMPABLE, 1);
        }
        int devnull = open("/dev/null", O_RDONLY);
        struct rlimit rl = {LIMIT, LIMIT};
        if (devnull < 0 || setrlimit(RLIMIT_NOFILE, &rl) < 0) {
            printf("FAIL setup: %s\n", strerror(errno));
            _exit(1);
        }
        one_type("stream", SOCK_STREAM, devnull);
        one_type("datagram", SOCK_DGRAM, devnull);
        one_type("seqpacket", SOCK_SEQPACKET, devnull);
        fflush(stdout);
        _exit(fails ? 1 : 0);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
        failures_total++;
    return finish_suite("unix_inflight_limit");
}
