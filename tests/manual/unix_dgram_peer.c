// A Unix datagram socket and the one it is connected to. What is checked is Linux's
// (6.12, and 6.18 for the last).
//
//   refused   the first send after its peer closed is ECONNREFUSED and empties its queue,
//             with the descriptors in there; the next is ENOTCONN
//   let go    connecting it to another, or to nobody, empties its queue too, and a peer
//             that was connected to it has ECONNRESET to say, once. To the same peer over
//             again, or to a name nobody has, changes nothing
//   its own   connected, it takes what its peer sends and no one else's: EPERM, to send
//             and to connect
//   asleep    a reader of the peer that was let go wakes with the error
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define NAME "unix_dgram_peer"
static int failures;
#define CHECK(ok, ...) do { errno = 0; if (!(ok)) { const int err_ = errno; failures++; printf(NAME ": "); printf(__VA_ARGS__); printf(" (%s)\n", strerror(err_)); } } while (0)
#define FAILS(call, err, what) CHECK((call) == -1 && errno == (err), "%s: not %s", what, #err)

static char names[3][40];
static socklen_t address(int which, struct sockaddr_un *at) {
    *at = (struct sockaddr_un) {.sun_family = AF_UNIX};
    strcpy(at->sun_path + 1, names[which]);
    return offsetof(struct sockaddr_un, sun_path) + 1 + strlen(names[which]);
}
static int named(int which) {
    struct sockaddr_un at;
    int s = socket(AF_UNIX, SOCK_DGRAM, 0);
    socklen_t len = address(which, &at);
    CHECK(bind(s, (struct sockaddr *) &at, len) == 0, "bind");
    return s;
}
static int to(int s, int which) {
    struct sockaddr_un at;
    socklen_t len = address(which, &at);
    return connect(s, (struct sockaddr *) &at, len);
}
static int to_nobody(int s) {
    struct sockaddr at = {.sa_family = AF_UNSPEC};
    return connect(s, &at, sizeof(at));
}
static ssize_t send_to(int s, int which) {
    struct sockaddr_un at;
    socklen_t len = address(which, &at);
    return sendto(s, "t", 1, MSG_DONTWAIT, (struct sockaddr *) &at, len);
}
static ssize_t get(int s) { char b[8]; return recv(s, b, sizeof(b), MSG_DONTWAIT); }
static ssize_t put(int s) { return send(s, "x", 1, MSG_DONTWAIT); }
static int polled(int s) { struct pollfd p = {s, POLLIN | POLLOUT, 0}; poll(&p, 1, 0); return p.revents; }

static void refused(int how) {
    int p[2], r[2];
    char byte, control[CMSG_SPACE(sizeof(int))] = {0};
    struct iovec iov = {"m", 1};
    struct msghdr with = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = control, .msg_controllen = sizeof(control)}, plain = {.msg_iov = &iov, .msg_iovlen = 1};
    CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, p) == 0 && pipe2(r, O_NONBLOCK) == 0, "the sockets");
    struct cmsghdr *c = CMSG_FIRSTHDR(&with);
    *c = (struct cmsghdr) {.cmsg_level = SOL_SOCKET, .cmsg_type = SCM_RIGHTS, .cmsg_len = CMSG_LEN(sizeof(int))};
    memcpy(CMSG_DATA(c), &r[1], sizeof(int));
    CHECK(put(p[1]) == 1 && sendmsg(p[1], &with, 0) == 1, "what is queued");
    close(r[1]);
    close(p[1]);
    FAILS(read(r[0], &byte, 1), EAGAIN, "the pipe, its other end in the queue");
    CHECK(polled(p[0]) == (POLLIN | POLLOUT), "poll before: %#x", polled(p[0]));
    FAILS(how == 0 ? put(p[0]) : how == 1 ? write(p[0], "w", 1) : sendmsg(p[0], &plain, 0), ECONNREFUSED, "the first send");
    FAILS(get(p[0]), EAGAIN, "a read after it");
    CHECK(polled(p[0]) == POLLOUT, "poll after: %#x", polled(p[0]));
    ssize_t n = -1;
    for (int i = 0; i < 40 && (n = read(r[0], &byte, 1)) == -1; i++)
        usleep(50000);
    CHECK(n == 0, "the descriptor in the queue is still open");
    FAILS(put(p[0]), ENOTCONN, "the second send");
    close(p[0]);
    close(r[0]);
}

static void let_go(void) {
    for (int how = 0; how < 4; how++) {
        int a = named(0), b = named(1), c = named(2);
        CHECK(to(a, 1) == 0 && to(b, 0) == 0 && put(b) == 1, "two that are connected");
        if (how == 0)
            CHECK(to_nobody(a) == 0, "to nobody");
        else if (how == 1)
            CHECK(to(a, 2) == 0, "to another");
        else if (how == 2)
            CHECK(to(a, 1) == 0, "to the same");
        else
            close(c), ({ FAILS(to(a, 2), ECONNREFUSED, "to a name nobody has"); });
        if (how < 2) {
            FAILS(get(a), EAGAIN, "what was queued");
            CHECK(polled(b) == (POLLOUT | POLLERR), "%d: the old peer polls %#x", how, polled(b));
            FAILS(how == 0 ? put(b) : get(b), ECONNRESET, "the old peer");
            CHECK(polled(b) == POLLOUT, "%d: and then %#x", how, polled(b));
        } else {
            CHECK(get(a) == 1, "%d: what was queued is gone", how);
            CHECK(polled(b) == POLLOUT, "%d: the peer polls %#x", how, polled(b));
        }
        if (how == 1) {
            FAILS(put(b), EPERM, "the old peer sends again");
            CHECK(send_to(c, 0) == 1 && get(a) == 1, "the new one sends");
        } else {
            CHECK(put(b) == 1 && get(a) == 1, "%d: the old peer sends again", how);
        }
        close(a);
        close(b);
        if (how < 3)
            close(c);
    }
    // Nothing was queued, or only another's: nobody is told.
    int a = named(0), b = named(1), c = named(2);
    CHECK(to(a, 1) == 0 && to(b, 0) == 0 && to_nobody(a) == 0 && polled(b) == POLLOUT, "with nothing queued the old peer polls %#x", polled(b));
    CHECK(to(c, 0) == 0 && put(c) == 1 && to(a, 1) == 0 && get(a) == 1, "what came before it was connected");
    CHECK(to_nobody(c) == 0 && polled(a) == POLLOUT, "one it was not connected to");
    close(a);
    close(b);
    close(c);
}

static void its_own(void) {
    int a = named(0), b = named(1), c = named(2), d = socket(AF_UNIX, SOCK_DGRAM, 0);
    CHECK(to(c, 0) == 0, "a third, connected first");
    CHECK(to(a, 1) == 0, "connect");
    FAILS(put(c), EPERM, "the third sends");
    FAILS(write(c, "w", 1), EPERM, "the third writes");
    FAILS(send_to(c, 0), EPERM, "the third names it");
    FAILS(send_to(d, 0), EPERM, "one with no name");
    FAILS(to(d, 0), EPERM, "one with no name connects");
    CHECK(send_to(b, 0) == 1 && get(a) == 1, "its peer, not connected");
    CHECK(send_to(a, 2) == 1 && get(c) == 1, "it sends to the third");
    close(b);
    FAILS(put(c), EPERM, "the third, when its peer has closed");
    FAILS(put(a), ECONNREFUSED, "its own send then");
    CHECK(put(c) == 1 && get(a) == 1, "the third, once it has let go");
    CHECK(to(a, 0) == 0 && put(a) == 1 && get(a) == 1, "connected to itself");
    close(a);
    close(c);
    close(d);
    // One of a pair, with a name besides.
    int p[2];
    struct sockaddr_un at;
    socklen_t len = address(0, &at);
    CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, p) == 0 && bind(p[0], (struct sockaddr *) &at, len) == 0, "a pair");
    b = named(1);
    FAILS(send_to(b, 0), EPERM, "another to one of a pair");
    CHECK(put(p[1]) == 1 && get(p[0]) == 1, "the other of the pair");
    close(p[0]);
    close(p[1]);
    close(b);
}

static int slept_error;
static void *sleeper(void *arg) {
    char b[4];
    slept_error = recv(*(int *) arg, b, sizeof(b), 0) == -1 ? errno : 0;
    return NULL;
}
static void asleep(void) {
    int a = named(0), b = named(1);
    CHECK(to(a, 1) == 0 && to(b, 0) == 0 && put(b) == 1, "two that are connected");
    pthread_t t;
    pthread_create(&t, NULL, sleeper, &b);
    usleep(200000);
    CHECK(to_nobody(a) == 0, "to nobody");
    struct timespec until;
    clock_gettime(CLOCK_REALTIME, &until);
    until.tv_sec += 5;
    const bool woke = pthread_timedjoin_np(t, NULL, &until) == 0;
    CHECK(woke && slept_error == ECONNRESET, "a reader that waits: %s", woke ? strerror(slept_error) : "sleeps on");
    close(a);
    close(b);
}

int main(void) {
    alarm(40);
    setvbuf(stdout, NULL, _IONBF, 0);
    for (int i = 0; i < 3; i++)
        snprintf(names[i], sizeof(names[i]), NAME "-%d-%d", (int) getpid(), i);
    for (int how = 0; how < 3; how++)
        refused(how);
    let_go();
    its_own();
    asleep();
    printf(NAME ": %s\n", failures == 0 ? "PASS" : "FAIL");
    return failures != 0;
}
