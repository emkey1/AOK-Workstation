// epoll_close_race: one process closes an epoll descriptor while another
// exits holding the last reference to files that epoll set watches.
//
// AOK bug: tearing down the set took no lock the closing file takes, so the
// set was freed while the file's own cleanup was still walking it and
// re-programming its host watch. The kernel read freed memory and the whole
// app went down, not just the program. Seen 4 runs out of 4 with a parent and
// child sharing 200 socketpairs. There is nothing for the guest to observe
// but survival, so the test is that it gets to the end, and that a set that
// lost its members this way still works.

#define _GNU_SOURCE

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/wait.h>

#include "test_common.h"

#define PAIRS 100
#define ROUNDS 30

static int fds[PAIRS][2];

static void close_race(int round) {
    int go[2];
    int ep = epoll_create1(0);
    if (ep < 0 || pipe(go) != 0) { failf("setup", (uint64_t) errno, round, 0, 0, 0, 0); return; }
    for (int i = 0; i < PAIRS; i++) {
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds[i]) != 0) {
            failf("socketpair", (uint64_t) errno, round, i, 0, 0, 0);
            return;
        }
        struct epoll_event ev = {.events = EPOLLIN, .data = {.u32 = (uint32_t) i}};
        if (epoll_ctl(ep, EPOLL_CTL_ADD, fds[i][0], &ev) != 0)
            failf("add", (uint64_t) errno, round, i, 0, 0, 0);
    }
    pid_t child = fork();
    if (child < 0) { failf("fork", (uint64_t) errno, round, 0, 0, 0, 0); return; }
    if (child == 0) {
        // The epoll descriptor goes now, so the parent's close is its last;
        // the sockets go at exit, all at once.
        char c;
        close(ep);
        close(go[1]);
        if (read(go[0], &c, 1) < 0)
            _exit(1);
        _exit(0);
    }
    close(go[0]);
    // Drop our half of the references first: the child then holds the last one
    // of every watched file, and its exit meets our close of the set.
    for (int i = 0; i < PAIRS; i++) {
        close(fds[i][0]);
        close(fds[i][1]);
    }
    close(go[1]);
    // Different rounds meet the exit at different places.
    for (volatile int spin = 0; spin < round * 2000; spin++)
        ;
    close(ep);
    int status = 0;
    if (waitpid(child, &status, 0) != child || status != 0)
        failf("child", (uint64_t) status, round, 0, 0, 0, 0);
}

// The members leave because their files closed, not by EPOLL_CTL_DEL, and the
// set goes on working.
static void still_works(void) {
    int ep = epoll_create1(0), a[2], b[2];
    if (ep < 0 || pipe(a) != 0 || pipe(b) != 0) { failf("setup", (uint64_t) errno, 0, 0, 0, 0, 0); return; }
    struct epoll_event ev = {.events = EPOLLIN, .data = {.u32 = 1}}, out[4];
    epoll_ctl(ep, EPOLL_CTL_ADD, a[0], &ev);
    ev.data.u32 = 2;
    epoll_ctl(ep, EPOLL_CTL_ADD, b[0], &ev);
    close(a[0]);
    close(a[1]);
    if (write(b[1], "x", 1) != 1)
        failf("write", (uint64_t) errno, 0, 0, 0, 0, 0);
    int n = epoll_wait(ep, out, 4, 1000);
    if (n != 1 || out[0].data.u32 != 2)
        failf("after a member closed", (uint64_t) (int64_t) n, 0, 0, 1, 0, 0);
    close(b[0]);
    close(b[1]);
    close(ep);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    for (int round = 0; round < ROUNDS; round++)
        close_race(round);
    still_works();
    return finish_suite("epoll_close_race");
}
