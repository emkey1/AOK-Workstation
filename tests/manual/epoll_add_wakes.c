// A thread asleep in epoll_wait hears at once of a file another thread adds, or
// arms again, that is ready already.
//
// AOK took what the host had to say of the file as it was added, and only the
// host was waking the sleeper: when the adding thread got there first the
// sleeper found nothing, and slept until its next look, up to a second later.
// One add in three, for an edge-triggered socket or pipe. That is how Go and
// tokio watch theirs. O_ASYNC, which has no next look, never signalled at all
// (signal_driven_io.c).
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "test_common.h"

#define ROUNDS 60
// The look that hid it came within a second. Anything near that is a sleep.
#define LATE_MS 600

static int ep;
static atomic_int events;

static double now_ms(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return now.tv_sec * 1e3 + now.tv_nsec / 1e6;
}

static void *waiter(void *arg) {
    for (;;) {
        struct epoll_event got;
        int n = epoll_wait(ep, &got, 1, -1);
        if (n == 1)
            atomic_fetch_add(&events, 1);
        else if (n < 0 && errno != EINTR)
            return arg;
    }
}

static void check(const char *what, int fd, unsigned how, int again) {
    double worst = 0;
    int late = 0, round;
    struct epoll_event event = {.events = how, .data.fd = fd};
    if (again) {
        struct epoll_event nothing = {.events = EPOLLET, .data.fd = fd};
        test_check(epoll_ctl(ep, EPOLL_CTL_ADD, fd, &nothing) == 0, "%s: add: %s", what, strerror(errno));
    }
    // One that is late is the answer; the rest would only take their second.
    for (round = 0; round < ROUNDS && late == 0; round++) {
        usleep(300); // for the waiter to be asleep
        int before = atomic_load(&events);
        double start = now_ms();
        if (epoll_ctl(ep, again ? EPOLL_CTL_MOD : EPOLL_CTL_ADD, fd, &event) != 0) {
            test_check(0, "%s: epoll_ctl: %s", what, strerror(errno));
            return;
        }
        while (atomic_load(&events) == before && now_ms() - start < 5000)
            usleep(50);
        double took = now_ms() - start;
        if (took > worst)
            worst = took;
        late += took > LATE_MS;
        if (!again)
            epoll_ctl(ep, EPOLL_CTL_DEL, fd, NULL);
    }
    if (again)
        epoll_ctl(ep, EPOLL_CTL_DEL, fd, NULL);
    test_check(late == 0, "%s: heard of %.0f ms later, at the %dth", what, worst, round);
}

int main(int argc, char **argv) {
    test_verbose = argc > 1 && strcmp(argv[1], "-v") == 0;
    ep = epoll_create1(0);
    pthread_t thread;
    pthread_create(&thread, NULL, waiter, NULL);

    int sv[2], p[2];
    test_check(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0 && pipe(p) == 0, "socketpair and pipe");
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof(addr);
    int l = socket(AF_INET, SOCK_STREAM, 0), tcp = socket(AF_INET, SOCK_STREAM, 0);
    test_check(bind(l, (struct sockaddr *) &addr, len) == 0 && listen(l, 1) == 0 &&
            getsockname(l, (struct sockaddr *) &addr, &len) == 0 &&
            connect(tcp, (struct sockaddr *) &addr, len) == 0, "TCP connection: %s", strerror(errno));

    check("a socket added", sv[0], EPOLLOUT | EPOLLET, 0);
    check("a TCP socket added", tcp, EPOLLOUT | EPOLLET, 0);
    check("a pipe added", p[1], EPOLLOUT | EPOLLET, 0);
    check("a socket armed again", sv[0], EPOLLOUT | EPOLLET, 1);
    check("a TCP socket armed again, for once", tcp, EPOLLOUT | EPOLLET | EPOLLONESHOT, 1);
    test_check(write(sv[1], "x", 1) == 1, "write");
    check("a socket with data added", sv[0], EPOLLIN | EPOLLET, 0);
    check("one added level-triggered", sv[0], EPOLLIN, 0);
    return finish_suite("epoll_add_wakes");
}
