// What poll and epoll report of each kind of file, by all its names: Linux
// says POLLRDNORM beside POLLIN and POLLWRNORM beside POLLOUT for nearly every
// file, and a program may wait for those alone. AOK knew neither, so such a
// program never woke. With it: POLLPRI is for urgent data, which the end of a
// connection is not; a TCP socket not yet connected is POLLOUT|POLLHUP; and
// epoll will not watch /dev/null.
//
// Every value measured on Linux 6.12 and 6.18.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/select.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#define IN 0x1
#define PRI 0x2
#define OUT 0x4
#define ERR 0x8
#define HUP 0x10
#define RDN 0x40
#define WRN 0x100
#define WRB 0x200
#define RDH 0x2000
#define ALL (IN | PRI | OUT | RDN | 0x80 | WRN | WRB | RDH)
#define REFUSED (-1)

static int failures;

static int polled(int fd, int events) {
    struct pollfd p = {fd, events, 0};
    if (poll(&p, 1, 0) < 0)
        return -2;
    return p.revents & 0xffff;
}

static int epolled(int fd, unsigned events) {
    int ep = epoll_create1(0);
    struct epoll_event e = {.events = events}, out = {0};
    int got = epoll_ctl(ep, EPOLL_CTL_ADD, fd, &e) < 0 ? (errno == EPERM ? REFUSED : -2) :
        epoll_wait(ep, &out, 1, 0) <= 0 ? 0 : (int) out.events;
    close(ep);
    return got;
}

static void expect(const char *what, int fd, int want, int want_epoll) {
    if (fd < 0) {
        printf("  %s: cannot be made here\n", what);
        return;
    }
    // A socket takes a moment to hear from the other one.
    int got = 0;
    for (int i = 0; i < 100 && (got = polled(fd, ALL)) != want; i++)
        usleep(5000);
    int ep = epolled(fd, ALL), et = epolled(fd, ALL | EPOLLET);
    if (got != want || ep != want_epoll || et != want_epoll) {
        printf("FAIL %s: poll %#x, epoll %#x, edge-triggered %#x; want %#x, epoll %#x\n", what, got, ep, et, want,
                want_epoll);
        failures++;
    }
    // Each asked for alone.
    int alone[] = {RDN, WRN, WRB, PRI};
    for (int i = 0; i < 4; i++) {
        int a = polled(fd, alone[i]), w = want & (alone[i] | ERR | HUP);
        if (a != w) {
            printf("FAIL %s: asked for %#x alone, %#x, want %#x\n", what, alone[i], a, w);
            failures++;
        }
    }
}

static void both(const char *what, int fd, int want) {
    expect(what, fd, want, want);
}

static void *write_soon(void *arg) {
    usleep(80000);
    if (write(*(int *) arg, "x", 1) != 1)
        failures++;
    return NULL;
}

// Waiting for the name alone, when nothing is there yet.
static void wakes(const char *what, int rd, int wr) {
    pthread_t t;
    char c;
    for (int how = 0; how < 3; how++) {
        pthread_create(&t, NULL, write_soon, &wr);
        int got;
        if (how == 0) {
            struct pollfd p = {rd, POLLRDNORM, 0};
            got = poll(&p, 1, 5000) == 1 ? p.revents : 0;
        } else {
            int ep = epoll_create1(0);
            struct epoll_event e = {.events = RDN | (how == 2 ? EPOLLET : 0)}, out = {0};
            epoll_ctl(ep, EPOLL_CTL_ADD, rd, &e);
            got = epoll_wait(ep, &out, 1, 5000) == 1 ? (int) out.events : 0;
            close(ep);
        }
        pthread_join(t, NULL);
        if (got != RDN) {
            printf("FAIL %s: waiting for POLLRDNORM (%d) woke with %#x\n", what, how, got);
            failures++;
        }
        if (read(rd, &c, 1) != 1)
            failures++;
    }
}

static void *urgent_soon(void *arg) {
    usleep(80000);
    if (send(*(int *) arg, "!", 1, MSG_OOB) != 1)
        failures++;
    return NULL;
}

// The same for urgent data, by poll, select and epoll.
static void wakes_urgent(int rd, int wr) {
    static const char *const by[] = {"poll", "select", "epoll", "edge-triggered epoll"};
    for (int how = 0; how < 4; how++) {
        pthread_t t;
        pthread_create(&t, NULL, urgent_soon, &wr);
        bool woke;
        struct timespec from, to;
        clock_gettime(CLOCK_MONOTONIC, &from);
        if (how == 0) {
            struct pollfd p = {rd, POLLPRI, 0};
            woke = poll(&p, 1, 4000) == 1 && p.revents == POLLPRI;
        } else if (how == 1) {
            fd_set ex;
            FD_ZERO(&ex);
            FD_SET(rd, &ex);
            struct timeval tv = {4, 0};
            woke = select(rd + 1, NULL, NULL, &ex, &tv) == 1;
        } else {
            int ep = epoll_create1(0);
            struct epoll_event e = {.events = PRI | (how == 3 ? EPOLLET : 0)}, out = {0};
            epoll_ctl(ep, EPOLL_CTL_ADD, rd, &e);
            woke = epoll_wait(ep, &out, 1, 4000) == 1 && out.events == PRI;
            close(ep);
        }
        clock_gettime(CLOCK_MONOTONIC, &to);
        pthread_join(t, NULL);
        char c;
        errno = 0;
        ssize_t got = recv(rd, &c, 1, MSG_OOB);
        if (!woke || got != 1) {
            printf("FAIL %s: urgent data %s it after %ld ms, and reading it gave %zd (%s)\n", by[how],
                    woke ? "woke" : "did not wake", (long) (to.tv_sec - from.tv_sec) * 1000 +
                    (to.tv_nsec - from.tv_nsec) / 1000000, got, strerror(errno));
            failures++;
        }
        // Past the mark, so the next is a new one.
        if (write(wr, "y", 1) != 1 || read(rd, &c, 1) != 1)
            failures++;
    }
}

int main(void) {
    alarm(60);
    signal(SIGPIPE, SIG_IGN);
    int p[2], s[2];
    if (pipe(p))
        return 1;
    wakes("pipe", p[0], p[1]);
    both("an empty pipe", p[0], 0);
    both("a pipe's writer", p[1], OUT | WRN);
    if (write(p[1], "x", 1) != 1)
        return 1;
    both("a pipe with data", p[0], IN | RDN);
    close(p[1]);
    both("a pipe with data and no writer", p[0], IN | RDN | HUP);
    if (pipe(p))
        return 1;
    close(p[0]);
    both("a pipe with no reader", p[1], OUT | WRN | ERR);

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, s))
        return 1;
    wakes("unix socket", s[0], s[1]);
    both("a unix socket", s[0], OUT | WRN | WRB);
    if (write(s[1], "x", 1) != 1)
        return 1;
    both("a unix socket with data", s[0], IN | RDN | OUT | WRN | WRB);
    shutdown(s[1], SHUT_WR);
    both("a unix socket at its end", s[0], IN | RDN | OUT | WRN | WRB | RDH);
    close(s[1]);
    both("a unix socket alone", s[0], IN | RDN | OUT | WRN | WRB | RDH | HUP);

    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof(a);
    both("a new TCP socket", socket(AF_INET, SOCK_STREAM, 0), OUT | WRN | HUP);
    int l = socket(AF_INET, SOCK_STREAM, 0), c = socket(AF_INET, SOCK_STREAM, 0);
    if (bind(l, (void *) &a, len) || listen(l, 5) || getsockname(l, (void *) &a, &len))
        return 1;
    both("a listener", l, 0);
    if (connect(c, (void *) &a, len))
        return 1;
    both("a listener with a caller", l, IN | RDN);
    int d = accept(l, NULL, NULL);
    both("a TCP socket", c, OUT | WRN);
    wakes("TCP socket", c, d);
    wakes_urgent(c, d);
    if (write(d, "x", 1) != 1)
        return 1;
    both("a TCP socket with data", c, IN | RDN | OUT | WRN);
    if (send(d, "!", 1, MSG_OOB) != 1)
        return 1;
    both("a TCP socket with urgent data", c, IN | PRI | RDN | OUT | WRN);
    // Told of, looked at, taken, and only once; and gone before its place in
    // the stream has been reached.
    char buf[8];
    if (recv(c, buf, 8, MSG_OOB | MSG_PEEK) != 1 || buf[0] != '!' || recv(c, buf, 8, MSG_OOB) != 1 || buf[0] != '!') {
        printf("FAIL the urgent byte: %s\n", strerror(errno));
        failures++;
    }
    if (recv(c, buf, 8, MSG_OOB) != -1 || errno != EINVAL) {
        printf("FAIL the urgent byte came twice\n");
        failures++;
    }
    both("urgent data taken", c, IN | RDN | OUT | WRN);
    if (read(c, buf, 8) != 1 || buf[0] != 'x' || write(d, "z", 1) != 1)
        failures++;
    both("and more data after it", c, IN | RDN | OUT | WRN);
    if (read(c, buf, 8) != 1 || buf[0] != 'z')
        failures++;
    // One nobody took is forgotten once the stream has been read past it.
    if (send(d, "!", 1, MSG_OOB) != 1)
        return 1;
    both("urgent data next", c, PRI | OUT | WRN);
    if (write(d, "yy", 2) != 2)
        return 1;
    both("urgent data and more", c, IN | PRI | RDN | OUT | WRN);
    if (read(c, buf, 8) != 2)
        failures++;
    both("urgent data passed by", c, OUT | WRN);
    if (recv(c, buf, 8, MSG_OOB) != -1 || errno != EINVAL) {
        printf("FAIL a forgotten urgent byte was read\n");
        failures++;
    }
    // With some on either side of it: a read stops at its place.
    if (write(d, "ab", 2) != 2 || send(d, "!", 1, MSG_OOB) != 1 || write(d, "cd", 2) != 2)
        return 1;
    both("urgent data in between", c, IN | PRI | RDN | OUT | WRN);
    ssize_t got = read(c, buf, 8);
    if (got != 2 || memcmp(buf, "ab", 2) != 0) {
        printf("FAIL a read up to the urgent byte: %zd\n", got);
        failures++;
    }
    both("urgent data reached", c, IN | PRI | RDN | OUT | WRN);
    struct iovec v = {buf, 8};
    struct msghdr h = {.msg_iov = &v, .msg_iovlen = 1};
    if (recvmsg(c, &h, MSG_OOB) != 1 || buf[0] != '!' || !(h.msg_flags & MSG_OOB)) {
        printf("FAIL recvmsg of the urgent byte: %s\n", strerror(errno));
        failures++;
    }
    got = read(c, buf, 8);
    if (got != 2 || memcmp(buf, "cd", 2) != 0) {
        printf("FAIL the read after it: %zd\n", got);
        failures++;
    }
    shutdown(d, SHUT_WR);
    both("a TCP socket at its end", c, IN | RDN | OUT | WRN | RDH);
    fd_set ex;
    FD_ZERO(&ex);
    FD_SET(c, &ex);
    struct timeval tv = {0, 0};
    if (select(c + 1, NULL, NULL, &ex, &tv) != 0) {
        printf("FAIL select: the end of a connection is no exception\n");
        failures++;
    }
    both("a UDP socket", socket(AF_INET, SOCK_DGRAM, 0), OUT | WRN | WRB);

    int fd = eventfd(0, 0);
    both("an eventfd of 0", fd, OUT);
    eventfd_write(fd, 1);
    both("an eventfd", fd, IN | OUT);
    fd = timerfd_create(CLOCK_MONOTONIC, 0);
    struct itimerspec it = {{0, 0}, {0, 1000}};
    timerfd_settime(fd, 0, &it, NULL);
    both("a timerfd", fd, IN);
    sigset_t m;
    sigemptyset(&m);
    sigaddset(&m, SIGUSR1);
    pthread_sigmask(SIG_BLOCK, &m, NULL);
    fd = signalfd(-1, &m, 0);
    raise(SIGUSR1);
    both("a signalfd", fd, IN);
    int in = inotify_init1(0);
    inotify_add_watch(in, "/tmp", IN_CREATE);
    char name[] = "/tmp/poll_names.XXXXXX";
    fd = mkstemp(name);
    both("an inotify", in, IN | RDN);
    expect("a file", fd, IN | OUT | RDN | WRN, REFUSED);
    unlink(name);
    expect("/dev/null", open("/dev/null", O_RDWR), IN | OUT | RDN | WRN, REFUSED);
    expect("/dev/zero", open("/dev/zero", O_RDWR), IN | OUT | RDN | WRN, REFUSED);
    expect("a directory", open("/", O_RDONLY), IN | OUT | RDN | WRN, REFUSED);
    both("mountinfo", open("/proc/self/mountinfo", O_RDONLY), IN | RDN);

    int pt = posix_openpt(O_RDWR | O_NOCTTY);
    if (pt >= 0 && grantpt(pt) == 0 && unlockpt(pt) == 0) {
        int ps = open(ptsname(pt), O_RDWR | O_NOCTTY);
        both("a terminal", ps, OUT | WRN);
        if (write(ps, "x", 1) == 1)
            both("a terminal's other end", pt, IN | RDN | OUT | WRN);
        close(ps);
    }

    if (failures != 0) {
        printf("poll_names: FAIL (%d)\n", failures);
        return 1;
    }
    printf("poll_names: PASS\n");
    return 0;
}
