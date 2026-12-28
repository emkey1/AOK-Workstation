// poll, select and epoll_wait with no time to wait: what a game's loop or an
// event library asks every time round.
//
// On Darwin a kqueue or a poll() that is given no time and has nothing to report
// still goes to sleep and is woken again, 6 to 12 us, and AOK asked twice: a
// look at a quiet pipe took 17 us, at one with data 1. Linux takes 0.2 us for
// either. So a quiet look may not take many times as long as one that finds
// something. And what a look says has to be so at once, before and after.
#define _GNU_SOURCE
#include <poll.h>
#include <stdio.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int failures;

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e6 + t.tv_nsec / 1e3;
}

static int look_poll(int fd, int ep) {
    (void) ep;
    struct pollfd p = {.fd = fd, .events = POLLIN};
    int n = poll(&p, 1, 0);
    return n == 1 ? p.revents : n;
}

static int look_select(int fd, int ep) {
    (void) ep;
    fd_set set;
    FD_ZERO(&set);
    FD_SET(fd, &set);
    struct timeval none = {0, 0};
    int n = select(fd + 1, &set, NULL, NULL, &none);
    return n == 1 && FD_ISSET(fd, &set) ? POLLIN : n;
}

static int look_epoll(int fd, int ep) {
    (void) fd;
    struct epoll_event e = {0};
    int n = epoll_wait(ep, &e, 1, 0);
    return n == 1 ? (int) e.events : n;
}

static double took(int (*look)(int, int), int fd, int ep) {
    double best = 1e9;
    for (int run = 0; run < 20; run++) {
        double start = now();
        for (int i = 0; i < 50; i++)
            look(fd, ep);
        double one = (now() - start) / 50;
        if (one < best)
            best = one;
    }
    return best;
}

static void check(const char *what, int rd, int wr, int size) {
    static const struct {
        const char *name;
        int (*look)(int, int);
    } calls[] = {{"poll", look_poll}, {"select", look_select}, {"epoll_wait", look_epoll}};
    int ep = epoll_create1(0);
    struct epoll_event e = {.events = EPOLLIN};
    epoll_ctl(ep, EPOLL_CTL_ADD, rd, &e);
    for (int i = 0; i < 3; i++) {
        char data[8] = {1};
        for (int round = 0; round < 200; round++) {
            int before = calls[i].look(rd, ep);
            if (write(wr, data, size) != size)
                failures++;
            int during = calls[i].look(rd, ep);
            if (read(rd, data, size) != size)
                failures++;
            int after = calls[i].look(rd, ep);
            if (before != 0 || during != POLLIN || after != 0) {
                printf("FAIL %s of %s: %#x with nothing there, %#x with data, %#x once it is read\n",
                        calls[i].name, what, before, during, after);
                failures++;
                break;
            }
        }
        // Several times over: others use the machine.
        double quiet = 0, ready = 0;
        for (int attempt = 0; attempt < 5; attempt++) {
            quiet = took(calls[i].look, rd, ep);
            if (write(wr, data, size) != size)
                failures++;
            ready = took(calls[i].look, rd, ep);
            if (read(rd, data, size) != size)
                failures++;
            if (quiet < 6 * ready)
                break;
        }
        printf("  %s of %s: %.1f us with nothing there, %.1f with data\n", calls[i].name, what, quiet, ready);
        if (quiet >= 6 * ready) {
            printf("FAIL %s of %s waits for nothing\n", calls[i].name, what);
            failures++;
        }
    }
    close(ep);
}

int main(void) {
    alarm(60);
    int p[2], s[2], ev = eventfd(0, EFD_NONBLOCK);
    if (pipe(p) != 0 || socketpair(AF_UNIX, SOCK_STREAM, 0, s) != 0 || ev < 0)
        return 2;
    check("a pipe", p[0], p[1], 1);
    check("a socket", s[0], s[1], 1);
    check("an eventfd", ev, ev, 8);

    // A closed other end is there to be seen by a look as well.
    close(p[1]);
    close(s[1]);
    int gone = look_poll(p[0], -1);
    if (gone != POLLHUP) {
        printf("FAIL poll of a pipe with no writer: %#x\n", gone);
        failures++;
    }
    gone = look_poll(s[0], -1);
    if (gone != (POLLIN | POLLHUP)) {
        printf("FAIL poll of a socket whose peer is gone: %#x\n", gone);
        failures++;
    }

    printf(failures != 0 ? "poll_look: FAIL (%d)\n" : "poll_look: PASS\n", failures);
    return failures != 0;
}
