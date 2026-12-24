// epoll_quiet_set: an epoll set of many quiet files and one busy one, which is
// what wineserver, a web server and every event loop with idle connections is.
//
// AOK used to look at every registered file twice in every epoll_wait, a host
// poll() each: with 400 idle pipes a wait that had one event to report took
// 4.4ms. It now leaves alone the level-triggered pipes and sockets that were
// quiet when last looked at and that the host does not name. So there are two
// things to check. That the cost of a wait no longer follows the size of the
// set; and, with the set busy enough that quiet files ARE being left alone
// (busy(), below, before every check), that everything that can happen to one
// of them is still reported by the very next wait -- epoll_wait(..., 0), so a
// report that needed another look a moment later is a failure.
//
// Every expectation was checked on Linux 6.12.

#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/epoll.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>

#include "test_common.h"

#define QUIET 120
#define BUSY 0xffffffu

static int ep;
static int busy_pipe[2];
static int quiet[QUIET][2];

static void add(int fd, uint32_t events, uint32_t id) {
    struct epoll_event ev = {.events = events, .data = {.u32 = id}};
    if (epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) != 0)
        failf("add", (uint64_t) errno, id, events, 0, 0, 0);
}

static void mod(int fd, uint32_t events, uint32_t id) {
    struct epoll_event ev = {.events = events, .data = {.u32 = id}};
    if (epoll_ctl(ep, EPOLL_CTL_MOD, fd, &ev) != 0)
        failf("mod", (uint64_t) errno, id, events, 0, 0, 0);
}

// A few waits that report only the busy pipe: afterwards the rest of the set
// has been looked at, found quiet, and is being left alone.
static void busy(const char *what) {
    for (int i = 0; i < 6; i++) {
        struct epoll_event out[8];
        char c;
        if (write(busy_pipe[1], "b", 1) != 1)
            failf("busy write", (uint64_t) errno, 0, 0, 0, 0, 0);
        int n = epoll_wait(ep, out, 8, 1000);
        if (n != 1 || out[0].data.u32 != BUSY) {
            test_logf("%s: busy wait %d: n=%d id=%u events=%#x\n", what, i, n,
                    n > 0 ? out[0].data.u32 : 0, n > 0 ? out[0].events : 0);
            failf("only the busy pipe", (uint64_t) (int64_t) n, (uint64_t) i,
                    n > 0 ? out[0].data.u32 : 0, 1, 0, BUSY);
        }
        if (read(busy_pipe[0], &c, 1) != 1)
            failf("busy read", (uint64_t) errno, 0, 0, 0, 0, 0);
    }
}

// What a wait that does not block reports for `id`: 0 for nothing.
static uint32_t now_says(uint32_t id) {
    static struct epoll_event out[QUIET + 64];
    int n = epoll_wait(ep, out, QUIET + 64, 0);
    uint32_t events = 0;
    for (int i = 0; i < n; i++) {
        if (out[i].data.u32 == id)
            events |= out[i].events;
        else
            failf("another file reported", out[i].data.u32, out[i].events, 0, id, 0, 0);
    }
    return events;
}

static void expect(const char *what, uint32_t id, uint32_t want) {
    uint32_t got = now_says(id);
    test_logf("%-44s %#x (want %#x)\n", what, got, want);
    if (got != want)
        failf(what, got, 0, 0, want, 0, 0);
}

static void pipes(void) {
    char buf[8];
    int *p = quiet[QUIET / 2];
    uint32_t id = QUIET / 2;
    busy("pipe data");
    expect("pipe: quiet", id, 0);
    if (write(p[1], "ab", 2) != 2) failf("write", (uint64_t) errno, 0, 0, 0, 0, 0);
    expect("pipe: data", id, EPOLLIN);
    expect("pipe: still data, level-triggered", id, EPOLLIN);
    if (read(p[0], buf, 1) != 1) failf("read", (uint64_t) errno, 0, 0, 0, 0, 0);
    expect("pipe: one byte left", id, EPOLLIN);
    if (read(p[0], buf, 1) != 1) failf("read", (uint64_t) errno, 0, 0, 0, 0, 0);
    expect("pipe: drained", id, 0);
    busy("pipe writer leaves");
    close(p[1]);
    expect("pipe: writer gone", id, EPOLLHUP);
    expect("pipe: writer gone, again", id, EPOLLHUP);
    if (epoll_ctl(ep, EPOLL_CTL_DEL, p[0], NULL) != 0) failf("del", (uint64_t) errno, 0, 0, 0, 0, 0);
    close(p[0]);
    expect("pipe: removed", id, 0);

    // The write end, watched for nothing but its reader leaving.
    int w[2];
    if (pipe(w) != 0) { failf("pipe", (uint64_t) errno, 0, 0, 0, 0, 0); return; }
    add(w[1], 0, 1001);
    busy("write end");
    expect("pipe write end, events 0: quiet", 1001, 0);
    mod(w[1], EPOLLOUT, 1001);
    expect("pipe write end: MOD to EPOLLOUT", 1001, EPOLLOUT);
    mod(w[1], 0, 1001);
    expect("pipe write end: MOD back to 0", 1001, 0);
    busy("reader leaves");
    close(w[0]);
    expect("pipe write end: reader gone", 1001, EPOLLERR);
    epoll_ctl(ep, EPOLL_CTL_DEL, w[1], NULL);
    close(w[1]);
}

static void full_pipe(void) {
    int w[2];
    static char block[4096];
    if (pipe(w) != 0) { failf("pipe", (uint64_t) errno, 0, 0, 0, 0, 0); return; }
    fcntl(w[1], F_SETFL, O_NONBLOCK);
    fcntl(w[0], F_SETFL, O_NONBLOCK);
    while (write(w[1], block, sizeof block) > 0)
        ;
    add(w[1], EPOLLOUT, 1002);
    busy("full pipe");
    expect("full pipe: not writable", 1002, 0);
    while (read(w[0], block, sizeof block) > 0)
        ;
    expect("full pipe: emptied", 1002, EPOLLOUT);
    epoll_ctl(ep, EPOLL_CTL_DEL, w[1], NULL);
    close(w[0]);
    close(w[1]);
}

static void fifos(void) {
    char path[64], c;
    snprintf(path, sizeof path, "/tmp/epoll_quiet_set.%d", (int) getpid());
    unlink(path);
    if (mkfifo(path, 0600) != 0) { failf("mkfifo", (uint64_t) errno, 0, 0, 0, 0, 0); return; }
    int r = open(path, O_RDONLY | O_NONBLOCK), w = open(path, O_WRONLY | O_NONBLOCK);
    unlink(path);
    if (r < 0 || w < 0) { failf("open fifo", (uint64_t) errno, 0, 0, 0, 0, 0); return; }
    add(r, EPOLLIN, 1003);
    busy("fifo");
    expect("fifo: quiet", 1003, 0);
    if (write(w, "x", 1) != 1) failf("write", (uint64_t) errno, 0, 0, 0, 0, 0);
    expect("fifo: data", 1003, EPOLLIN);
    if (read(r, &c, 1) != 1) failf("read", (uint64_t) errno, 0, 0, 0, 0, 0);
    expect("fifo: drained", 1003, 0);
    busy("fifo writer leaves");
    close(w);
    expect("fifo: writer gone", 1003, EPOLLHUP);
    epoll_ctl(ep, EPOLL_CTL_DEL, r, NULL);
    close(r);
}

static void unix_sockets(void) {
    int s[2];
    char c;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, s) != 0) { failf("socketpair", (uint64_t) errno, 0, 0, 0, 0, 0); return; }
    add(s[0], EPOLLIN | EPOLLRDHUP, 1004);
    busy("unix socket");
    expect("unix: quiet", 1004, 0);
    if (write(s[1], "x", 1) != 1) failf("write", (uint64_t) errno, 0, 0, 0, 0, 0);
    expect("unix: data", 1004, EPOLLIN);
    if (read(s[0], &c, 1) != 1) failf("read", (uint64_t) errno, 0, 0, 0, 0, 0);
    expect("unix: drained", 1004, 0);
    mod(s[0], EPOLLIN | EPOLLOUT, 1004);
    expect("unix: MOD to IN|OUT", 1004, EPOLLOUT);
    mod(s[0], EPOLLIN | EPOLLRDHUP, 1004);
    expect("unix: MOD back", 1004, 0);
    busy("unix half close");
    shutdown(s[1], SHUT_WR);
    expect("unix: peer's half close", 1004, EPOLLIN | EPOLLRDHUP);
    close(s[1]);
    expect("unix: peer gone", 1004, EPOLLIN | EPOLLRDHUP | EPOLLHUP);
    epoll_ctl(ep, EPOLL_CTL_DEL, s[0], NULL);
    close(s[0]);
}

// Over the network stack a segment takes a moment, so these wait for it.
static void expect_soon(const char *what, uint32_t id, uint32_t want) {
    struct epoll_event out[8];
    int n = epoll_wait(ep, out, 8, 2000);
    uint32_t got = n == 1 && out[0].data.u32 == id ? out[0].events : 0;
    test_logf("%-44s %#x (want %#x) n=%d\n", what, got, want, n);
    if (got != want)
        failf(what, got, (uint64_t) (int64_t) n, 0, want, 1, 0);
}

static void inet_sockets(void) {
    struct sockaddr_in sin = {.sin_family = AF_INET, .sin_addr = {htonl(INADDR_LOOPBACK)}};
    socklen_t len = sizeof sin;
    char c;
    int l = socket(AF_INET, SOCK_STREAM, 0);
    if (l < 0 || bind(l, (struct sockaddr *) &sin, sizeof sin) != 0 || listen(l, 4) != 0 ||
            getsockname(l, (struct sockaddr *) &sin, &len) != 0) {
        failf("listen", (uint64_t) errno, 0, 0, 0, 0, 0);
        return;
    }
    add(l, EPOLLIN, 1005);
    busy("tcp listener");
    expect("tcp listener: quiet", 1005, 0);
    int client = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(client, (struct sockaddr *) &sin, sizeof sin) != 0)
        failf("connect", (uint64_t) errno, 0, 0, 0, 0, 0);
    expect_soon("tcp listener: a connection", 1005, EPOLLIN);
    int s = accept(l, NULL, NULL);
    if (s < 0) { failf("accept", (uint64_t) errno, 0, 0, 0, 0, 0); return; }
    expect("tcp listener: accepted", 1005, 0);
    add(s, EPOLLIN, 1006);
    busy("tcp connection");
    expect("tcp: quiet", 1006, 0);
    if (write(client, "x", 1) != 1) failf("write", (uint64_t) errno, 0, 0, 0, 0, 0);
    expect_soon("tcp: data", 1006, EPOLLIN);
    if (read(s, &c, 1) != 1) failf("read", (uint64_t) errno, 0, 0, 0, 0, 0);
    expect("tcp: drained", 1006, 0);
    busy("tcp close");
    close(client);
    expect_soon("tcp: peer closed", 1006, EPOLLIN);
    epoll_ctl(ep, EPOLL_CTL_DEL, s, NULL);
    epoll_ctl(ep, EPOLL_CTL_DEL, l, NULL);
    close(s);
    close(l);

    int u = socket(AF_INET, SOCK_DGRAM, 0), v = socket(AF_INET, SOCK_DGRAM, 0);
    sin.sin_port = 0;
    len = sizeof sin;
    if (bind(u, (struct sockaddr *) &sin, sizeof sin) != 0 ||
            getsockname(u, (struct sockaddr *) &sin, &len) != 0)
        failf("udp bind", (uint64_t) errno, 0, 0, 0, 0, 0);
    add(u, EPOLLIN, 1007);
    busy("udp");
    expect("udp: quiet", 1007, 0);
    if (sendto(v, "x", 1, 0, (struct sockaddr *) &sin, sizeof sin) != 1)
        failf("sendto", (uint64_t) errno, 0, 0, 0, 0, 0);
    expect_soon("udp: a datagram", 1007, EPOLLIN);
    if (read(u, &c, 1) != 1) failf("read", (uint64_t) errno, 0, 0, 0, 0, 0);
    expect("udp: drained", 1007, 0);
    epoll_ctl(ep, EPOLL_CTL_DEL, u, NULL);
    close(u);
    close(v);
}

static void oneshot_and_dup(void) {
    int p[2];
    char c;
    if (pipe(p) != 0) { failf("pipe", (uint64_t) errno, 0, 0, 0, 0, 0); return; }
    add(p[0], EPOLLIN | EPOLLONESHOT, 1008);
    busy("oneshot");
    if (write(p[1], "x", 1) != 1) failf("write", (uint64_t) errno, 0, 0, 0, 0, 0);
    expect("oneshot: data", 1008, EPOLLIN);
    expect("oneshot: disarmed", 1008, 0);
    busy("oneshot disarmed");
    mod(p[0], EPOLLIN | EPOLLONESHOT, 1008);
    expect("oneshot: re-armed with data waiting", 1008, EPOLLIN);
    if (read(p[0], &c, 1) != 1) failf("read", (uint64_t) errno, 0, 0, 0, 0, 0);
    mod(p[0], EPOLLIN, 1008);

    // A second descriptor of the same file, registered edge-triggered: each
    // registration still gets its own report.
    int d = dup(p[0]);
    add(d, EPOLLIN | EPOLLET, 1009);
    busy("dup");
    if (write(p[1], "x", 1) != 1) failf("write", (uint64_t) errno, 0, 0, 0, 0, 0);
    struct epoll_event out[8];
    int n = epoll_wait(ep, out, 8, 0);
    if (n != 2)
        failf("dup: both registrations", (uint64_t) (int64_t) n, 0, 0, 2, 0, 0);
    expect("dup: then only the level-triggered one", 1008, EPOLLIN);
    epoll_ctl(ep, EPOLL_CTL_DEL, d, NULL);
    epoll_ctl(ep, EPOLL_CTL_DEL, p[0], NULL);
    close(d);
    close(p[0]);
    close(p[1]);
}

// Every quiet file at once, reported by one wait; then a short output array,
// which must get round to all of them.
static void all_at_once(void) {
    static struct epoll_event out[QUIET + 64];
    static char seen[QUIET];
    int open_pipes = 0;
    char c;
    busy("all at once");
    for (int i = 0; i < QUIET; i++) {
        if (i == QUIET / 2)
            continue;       // closed by pipes()
        if (write(quiet[i][1], "x", 1) != 1)
            failf("write", (uint64_t) errno, i, 0, 0, 0, 0);
        open_pipes++;
    }
    int n = epoll_wait(ep, out, QUIET + 64, 0);
    test_logf("all at once: %d of %d\n", n, open_pipes);
    if (n != open_pipes)
        failf("all at once", (uint64_t) (int64_t) n, 0, 0, (uint64_t) open_pipes, 0, 0);
    int total = 0;
    for (int round = 0; round < QUIET * 2 && total < open_pipes; round++) {
        n = epoll_wait(ep, out, 7, 0);
        if (n <= 0)
            break;
        for (int i = 0; i < n; i++) {
            uint32_t id = out[i].data.u32;
            if (id < QUIET && !seen[id]) {
                seen[id] = 1;
                total++;
                if (read(quiet[id][0], &c, 1) != 1)
                    failf("read", (uint64_t) errno, id, 0, 0, 0, 0);
            }
        }
    }
    if (total != open_pipes)
        failf("seven at a time", (uint64_t) total, 0, 0, (uint64_t) open_pipes, 0, 0);
    busy("after all at once");
}

static double cpu_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1e6 + ts.tv_nsec / 1e3;
}

// The best of several runs of one event through a set of `n` quiet pipes.
static double round_us(int n) {
    int set = epoll_create1(0), p[2], (*idle)[2] = calloc((size_t) n + 1, sizeof *idle);
    double best = 1e18;
    if (set < 0 || idle == NULL || pipe(p) != 0) { failf("setup", (uint64_t) errno, n, 0, 0, 0, 0); return 0; }
    struct epoll_event ev = {.events = EPOLLIN}, out[4];
    epoll_ctl(set, EPOLL_CTL_ADD, p[0], &ev);
    for (int i = 0; i < n; i++) {
        if (pipe(idle[i]) != 0) { failf("pipe", (uint64_t) errno, i, 0, 0, 0, 0); return 0; }
        epoll_ctl(set, EPOLL_CTL_ADD, idle[i][0], &ev);
    }
    for (int run = 0; run < 15; run++) {
        double start = cpu_us();
        for (int i = 0; i < 20; i++) {
            char c;
            if (write(p[1], "x", 1) != 1 || epoll_wait(set, out, 4, 1000) != 1 || read(p[0], &c, 1) != 1)
                failf("cost round", (uint64_t) errno, n, i, 0, 0, 0);
        }
        double each = (cpu_us() - start) / 20;
        if (each < best)
            best = each;
    }
    for (int i = 0; i < n; i++) {
        close(idle[i][0]);
        close(idle[i][1]);
    }
    free(idle);
    close(p[0]);
    close(p[1]);
    close(set);
    return best;
}

static void cost(void) {
    double few = round_us(2), many = round_us(300);
    test_logf("one event: %.1f us with 2 quiet pipes, %.1f us with 300\n", few, many);
    // 100 to 400 times as long before; about 1.3 now, and 1 on Linux.
    if (many > few * 12)
        failf("cost follows the size of the set", (uint64_t) many, 0, 0, (uint64_t) few, 0, 0);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur < 1024) {
        rl.rlim_cur = rl.rlim_max < 1024 ? rl.rlim_max : 1024;
        setrlimit(RLIMIT_NOFILE, &rl);
    }
    ep = epoll_create1(0);
    if (ep < 0 || pipe(busy_pipe) != 0) { failf("setup", (uint64_t) errno, 0, 0, 0, 0, 0); return finish_suite("epoll_quiet_set"); }
    for (int i = 0; i < QUIET; i++) {
        if (pipe(quiet[i]) != 0) { failf("pipe", (uint64_t) errno, i, 0, 0, 0, 0); return finish_suite("epoll_quiet_set"); }
        add(quiet[i][0], EPOLLIN, (uint32_t) i);
    }
    add(busy_pipe[0], EPOLLIN, BUSY);
    pipes();
    full_pipe();
    fifos();
    unix_sockets();
    inet_sockets();
    oneshot_and_dup();
    all_at_once();
    cost();
    return finish_suite("epoll_quiet_set");
}
