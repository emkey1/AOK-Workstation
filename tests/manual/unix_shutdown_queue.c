// What shutdown(2) and close(2) on one end of a local socket leave both ends: what was
// queued, what is refused, with which signal, and what poll says. The expectations are
// Linux 6.18's, a line for each kind and each way.
//
//   table    both ends with a byte waiting, then one shut or closed: poll, send and
//            recv until nothing new comes, on that end and on the other
//   asleep   a reader, a writer and a poller already waiting are woken by it
//   named    a datagram socket that no longer reads refuses whoever names it
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define NAME "unix_shutdown_queue"
static int failures;
#define CHECK(ok, ...) do { if (!(ok)) { failures++; printf(NAME ": "); printf(__VA_ARGS__); printf(" (%s)\n", strerror(errno)); } } while (0)

static volatile sig_atomic_t piped;
static void on_pipe(int sig) { (void) sig; piped = 1; }

static char line[512];
static void say(const char *what) { strcat(strcat(line, line[0] ? " " : ""), what); }

static void say_poll(int fd) {
    struct pollfd p = {fd, POLLIN | POLLOUT | POLLRDHUP, 0};
    char text[16];
    poll(&p, 1, 0);
    snprintf(text, sizeof(text), "%#x", p.revents);
    say(text);
}

static void say_result(ssize_t r) {
    char text[16];
    const int err = errno;
    snprintf(text, sizeof(text), "%zd", r);
    say(r >= 0 ? text : err == EAGAIN ? "wait" : err == EPIPE ? "pipe" : err == ECONNRESET ? "reset" : err == ECONNREFUSED ? "refused" : "other");
    if (piped)
        say("signal");
    piped = 0;
}

static void table(void) {
    static const struct {int type, how; const char *want;} tried[] = {
        {SOCK_DGRAM, SHUT_RD, "0x2005 1 1 wait 0x2005 | 0x5 pipe 1 1 wait 0x4"},
        {SOCK_DGRAM, SHUT_WR, "0x5 pipe 1 wait 0x4 | 0x5 1 1 wait wait 0x4"},
        {SOCK_DGRAM, SHUT_RDWR, "0x2015 pipe 1 wait 0x2015 | 0x5 pipe 1 wait wait 0x4"},
        {SOCK_SEQPACKET, SHUT_RD, "0x2005 1 1 0 0x2005 | 0x5 pipe 1 1 wait 0x4"},
        {SOCK_SEQPACKET, SHUT_WR, "0x5 pipe 1 wait 0x4 | 0x2005 1 1 0 0 0x2005"},
        {SOCK_SEQPACKET, SHUT_RDWR, "0x2015 pipe 1 0 0x2015 | 0x2015 pipe 1 0 0 0x2015"},
        {SOCK_SEQPACKET, -1, "| 0x201d reset 1 0 0 0x2015"},
        {SOCK_STREAM, SHUT_RD, "0x2005 1 1 0 0x2005 | 0x5 pipe signal 2 wait wait 0x4"},
        {SOCK_STREAM, SHUT_WR, "0x5 pipe signal 1 wait 0x4 | 0x2005 1 1 0 0 0x2005"},
        {SOCK_STREAM, SHUT_RDWR, "0x2015 pipe signal 1 0 0x2015 | 0x2015 pipe signal 1 0 0 0x2015"},
        {SOCK_STREAM, -1, "| 0x201d pipe signal 1 reset 0 0x2015"},
    };
    for (size_t i = 0; i < sizeof(tried) / sizeof(tried[0]); i++) {
        int s[2];
        char buf[8];
        if (socketpair(AF_UNIX, tried[i].type | SOCK_NONBLOCK, 0, s) != 0)
            exit(1);
        CHECK(send(s[0], "q", 1, 0) == 1 && send(s[1], "r", 1, 0) == 1, "the first bytes");
        line[0] = '\0';
        if (tried[i].how < 0) {
            close(s[0]);
        } else {
            CHECK(shutdown(s[0], tried[i].how) == 0, "shutdown");
            say_poll(s[0]);
            say_result(send(s[0], "a", 1, 0));
            say_result(recv(s[0], buf, 8, 0));
            say_result(recv(s[0], buf, 8, 0));
            say_poll(s[0]);
        }
        say("|");
        say_poll(s[1]);
        say_result(send(s[1], "b", 1, 0));
        say_result(recv(s[1], buf, 8, 0));
        say_result(recv(s[1], buf, 8, 0));
        say_result(recv(s[1], buf, 8, 0));
        say_poll(s[1]);
        CHECK(strcmp(line, tried[i].want) == 0, "type %d, %d: %s\n    not %s", tried[i].type, tried[i].how, line, tried[i].want);
        if (tried[i].how >= 0)
            close(s[0]);
        close(s[1]);
    }
    // Closed with nothing unread, it is a plain end. By write and read, as by send.
    int s[2];
    char buf[8];
    socketpair(AF_UNIX, SOCK_STREAM, 0, s);
    CHECK(write(s[0], "q", 1) == 1, "write");
    close(s[0]);
    CHECK(read(s[1], buf, 8) == 1 && read(s[1], buf, 8) == 0, "a plain end");
    close(s[1]);
    socketpair(AF_UNIX, SOCK_STREAM, 0, s);
    CHECK(write(s[1], "q", 1) == 1, "write");
    close(s[0]);
    CHECK(read(s[1], buf, 8) < 0 && errno == ECONNRESET && read(s[1], buf, 8) == 0, "an end with something unread");
    close(s[1]);
    socketpair(AF_UNIX, SOCK_DGRAM, 0, s);
    shutdown(s[0], SHUT_RD);
    CHECK(write(s[1], "q", 1) < 0 && errno == EPIPE && !piped, "a datagram written to one that does not read");
    errno = 0;
    CHECK(read(s[0], buf, 8) == 0, "reading one that does not read, without O_NONBLOCK");
    close(s[0]), close(s[1]);
}

struct sleeper { int fd, what; ssize_t ret; int err; short revents; volatile int started, ended; };

static void *sleeps(void *arg) {
    struct sleeper *s = arg;
    char buf[4096] = "";
    struct pollfd p = {s->fd, POLLIN | POLLRDHUP, 0};
    struct epoll_event e = {.events = EPOLLIN | EPOLLRDHUP | EPOLLET};
    int ep;
    s->started = 1;
    switch (s->what) {
        case 0: s->ret = recv(s->fd, buf, sizeof(buf), 0); break;
        case 1: while ((s->ret = send(s->fd, buf, sizeof(buf), MSG_NOSIGNAL)) > 0) {} break;
        case 2: s->ret = poll(&p, 1, 5000); s->revents = p.revents; break;
        case 3:
            ep = epoll_create1(0);
            epoll_ctl(ep, EPOLL_CTL_ADD, s->fd, &e);
            s->ret = epoll_wait(ep, &e, 1, 5000);
            s->revents = (short) e.events;
            close(ep);
            break;
    }
    s->err = errno;
    s->ended = 1;
    return NULL;
}

static void asleep(void) {
    static const int types[] = {SOCK_STREAM, SOCK_SEQPACKET, SOCK_DGRAM};
    static const char *const whats[] = {"reader", "writer", "poller", "epoll"};
    for (int t = 0; t < 3; t++) {
        for (int what = 0; what < 4; what++) {
            if (what == 1 && types[t] == SOCK_DGRAM)
                continue;       // (Linux leaves it asleep)
            int p[2];
            pthread_t thread;
            if (socketpair(AF_UNIX, types[t], 0, p) != 0)
                exit(1);
            struct sleeper s = {.fd = p[what == 1], .what = what, .ret = -2};
            pthread_create(&thread, NULL, sleeps, &s);
            usleep(150000);
            CHECK(!s.ended, "type %d: the %s did not wait", types[t], whats[what]);
            shutdown(p[0], SHUT_RD);
            for (int i = 0; i < 200 && !s.ended; i++)
                usleep(10000);
            CHECK(s.ended, "type %d: the %s sleeps on", types[t], whats[what]);
            if (!s.ended) {
                printf(NAME ": FAIL\n");
                _exit(1);
            }
            pthread_join(thread, NULL);
            errno = s.err;
            if (what == 0)
                CHECK(s.ret == 0, "type %d: the reader was told %zd", types[t], s.ret);
            else if (what == 1)
                CHECK(s.ret == -1 && s.err == EPIPE, "type %d: the writer was told %zd", types[t], s.ret);
            else
                CHECK(s.ret == 1 && s.revents == (POLLIN | POLLRDHUP), "type %d: the %s was told %zd, %#x", types[t], whats[what], s.ret, s.revents);
            close(p[0]), close(p[1]);
        }
    }
}

static void named(void) {
    struct sockaddr_un at = {.sun_family = AF_UNIX};
    const socklen_t len = (socklen_t) (offsetof(struct sockaddr_un, sun_path) + 1 +
            snprintf(at.sun_path + 1, sizeof(at.sun_path) - 1, NAME ".%d", getpid()));
    int to = socket(AF_UNIX, SOCK_DGRAM, 0), from = socket(AF_UNIX, SOCK_DGRAM, 0), tied = socket(AF_UNIX, SOCK_DGRAM, 0);
    CHECK(bind(to, (struct sockaddr *) &at, len) == 0 && connect(tied, (struct sockaddr *) &at, len) == 0, "the name");
    CHECK(sendto(from, "x", 1, 0, (struct sockaddr *) &at, len) == 1 && send(tied, "x", 1, 0) == 1, "sending by name");
    shutdown(to, SHUT_RD);
    CHECK(sendto(from, "x", 1, 0, (struct sockaddr *) &at, len) < 0 && errno == EPIPE, "sending by name to one that does not read");
    CHECK(send(tied, "x", 1, 0) < 0 && errno == EPIPE, "sending to one connected to that does not read");
    char buf[8];
    CHECK(recv(to, buf, 8, 0) == 1 && recv(to, buf, 8, 0) == 1 && recv(to, buf, 8, 0) == 0, "what was there");
    shutdown(from, SHUT_WR);
    CHECK(sendto(from, "x", 1, 0, (struct sockaddr *) &at, len) < 0 && errno == EPIPE, "sending from one that does not write");
    close(to), close(from), close(tied);
}

int main(void) {
    alarm(40);
    setvbuf(stdout, NULL, _IONBF, 0);
    signal(SIGPIPE, on_pipe);
    table();
    asleep();
    named();
    printf(NAME ": %s\n", failures == 0 ? "PASS" : "FAIL");
    return failures != 0;
}
