// Which binds collide on one port: the whole table, against Linux.
//
// For every pair of sockets on one port -- seven addresses (0.0.0.0,
// 127.0.0.1, [::] with and without IPV6_V6ONLY, [::1] with and without it,
// and the v4-mapped ::ffff:127.0.0.1), each with and without SO_REUSEADDR and
// SO_REUSEPORT, the first one listening or only bound -- does the second
// bind() succeed, does its listen(), and can the first still listen
// afterwards? 1568 pairs for TCP, 784 for UDP. The expected answer for every
// one was measured on Linux 6.12 (x86_64, Debian 13) and is the string below.
//
// AOK has to answer this itself. Every guest user is one host user, so the
// host's own "another user may not take this port" does nothing, and Darwin's
// rules are BSD's: SO_REUSEADDR on the newcomer lets a specific address bind
// over a wildcard one, and a dual-stack [::] socket and an IPv4 one on the
// same port do not collide at all. The more specific socket then receives.
// Before this test, 233 of the 1568 TCP answers were wrong, 116 of them
// binds Linux refuses: with root listening on [::]:P, uid 1000 could bind
// 127.0.0.1:P and was handed every loopback connection to root's service.
//
// The pairs here belong to one uid. The second half of the file does what
// only root can: the same collisions between two different users, where
// SO_REUSEPORT stops being an excuse.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <grp.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/wait.h>

#include "test_common.h"

// One character per pair, in loop order:
//   E  bind: EADDRINUSE
//   b  bind ok (UDP: there is nothing further to ask)
//   l  bind ok, listen ok (the first socket was already listening)
//   x  bind ok, listen ok, and the first socket's listen is then EADDRINUSE
//   o  bind ok, listen ok, and the first socket can listen as well
static const char want_tcp[] =
    "EEEEEEEEEEEEllllllllllllEEEEEEEEEEEEEEEEooooooooooooEEEE"
    "ElElElElElElllllllllllllElElEoEoEoEoEoEoooooooooooooEoEo"
    "EEEEEEEEEEEEllllllllllllEEEEEExxEExxEExxooooooooooooEExx"
    "ElElElElElElllllllllllllElElEoxoEoxoEoxoooooooooooooEoxo"
    "EEEEEEEEEEEEllllllllllllEEEEEEEEEEEEEEEEooooooooooooEEEE"
    "ElElElElElElllllllllllllElElEoEoEoEoEoEoooooooooooooEoEo"
    "EEEEEEEEEEEEllllllllllllEEEEEExxEExxEExxooooooooooooEExx"
    "ElElElElElElllllllllllllElElEoxoEoxoEoxoooooooooooooEoxo"
    "EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE"
    "ElElElElElElElElElElElElElElEoEoEoEoEoEoEoEoEoEoEoEoEoEo"
    "EEEEEEEEEEEEEEEEEEEEEEEEEEEEEExxEExxEExxEExxEExxEExxEExx"
    "ElElElElElElElElElElElElElElEoxoEoxoEoxoEoxoEoxoEoxoEoxo"
    "llllllllEEEEEEEEEEEEEEEEllllooooooooEEEEEEEEEEEEEEEEoooo"
    "llllllllElElElElElElElElllllooooooooEoEoEoEoEoEoEoEooooo"
    "llllllllEEEEEEEEEEEEEEEEllllooooooooEExxEExxEExxEExxoooo"
    "llllllllElElElElElElElElllllooooooooEoxoEoxoEoxoEoxooooo"
    "llllllllEEEEEEEEEEEEEEEEllllooooooooEEEEEEEEEEEEEEEEoooo"
    "llllllllElElElElElElElElllllooooooooEoEoEoEoEoEoEoEooooo"
    "llllllllEEEEEEEEEEEEEEEEllllooooooooEExxEExxEExxEExxoooo"
    "llllllllElElElElElElElElllllooooooooEoxoEoxoEoxoEoxooooo"
    "llllllllEEEEEEEEEEEEEEEEllllooooooooEEEEEEEEEEEEEEEEoooo"
    "llllllllElElElElElElElElllllooooooooEoEoEoEoEoEoEoEooooo"
    "llllllllEEEEEEEEEEEEEEEEllllooooooooEExxEExxEExxEExxoooo"
    "llllllllElElElElElElElElllllooooooooEoxoEoxoEoxoEoxooooo"
    "EEEEEEEEEEEEllllllllllllEEEEEEEEEEEEEEEEooooooooooooEEEE"
    "ElElElElElElllllllllllllElElEoEoEoEoEoEoooooooooooooEoEo"
    "EEEEEEEEEEEEllllllllllllEEEEEExxEExxEExxooooooooooooEExx"
    "ElElElElElElllllllllllllElElEoxoEoxoEoxoooooooooooooEoxo";
static const char want_udp[] =
    "EEEEEEEEEEEEbbbbbbbbbbbbEEEEEbEbEbEbEbEbbbbbbbbbbbbbEbEb"
    "EEbbEEbbEEbbbbbbbbbbbbbbEEbbEbbbEbbbEbbbbbbbbbbbbbbbEbbb"
    "EEEEEEEEEEEEbbbbbbbbbbbbEEEEEbEbEbEbEbEbbbbbbbbbbbbbEbEb"
    "EEbbEEbbEEbbbbbbbbbbbbbbEEbbEbbbEbbbEbbbbbbbbbbbbbbbEbbb"
    "EEEEEEEEEEEEEEEEEEEEEEEEEEEEEbEbEbEbEbEbEbEbEbEbEbEbEbEb"
    "EEbbEEbbEEbbEEbbEEbbEEbbEEbbEbbbEbbbEbbbEbbbEbbbEbbbEbbb"
    "bbbbbbbbEEEEEEEEEEEEEEEEbbbbbbbbbbbbEbEbEbEbEbEbEbEbbbbb"
    "bbbbbbbbEEbbEEbbEEbbEEbbbbbbbbbbbbbbEbbbEbbbEbbbEbbbbbbb"
    "bbbbbbbbEEEEEEEEEEEEEEEEbbbbbbbbbbbbEbEbEbEbEbEbEbEbbbbb"
    "bbbbbbbbEEbbEEbbEEbbEEbbbbbbbbbbbbbbEbbbEbbbEbbbEbbbbbbb"
    "bbbbbbbbEEEEEEEEEEEEEEEEbbbbbbbbbbbbEbEbEbEbEbEbEbEbbbbb"
    "bbbbbbbbEEbbEEbbEEbbEEbbbbbbbbbbbbbbEbbbEbbbEbbbEbbbbbbb"
    "EEEEEEEEEEEEbbbbbbbbbbbbEEEEEbEbEbEbEbEbbbbbbbbbbbbbEbEb"
    "EEbbEEbbEEbbbbbbbbbbbbbbEEbbEbbbEbbbEbbbbbbbbbbbbbbbEbbb";

struct addr {
    const char *name;
    int family;
    const char *text;
    int v6only;         // -1: not an IPv6 socket
};
static const struct addr addrs[] = {
    {"v4any", AF_INET, "0.0.0.0", -1},
    {"v4lo", AF_INET, "127.0.0.1", -1},
    {"v6any-dual", AF_INET6, "::", 0},
    {"v6any-only", AF_INET6, "::", 1},
    {"v6lo-dual", AF_INET6, "::1", 0},
    {"v6lo-only", AF_INET6, "::1", 1},
    {"v6mapped-lo", AF_INET6, "::ffff:127.0.0.1", 0},
};
#define NADDRS ((int) (sizeof(addrs) / sizeof(addrs[0])))

static int make_socket(const struct addr *a, int type, int reuseaddr, int reuseport) {
    int s = socket(a->family, type, 0);
    if (s < 0)
        return -1;
    int one = 1;
    if (reuseaddr)
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (reuseport)
        setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
    if (a->v6only >= 0) {
        int v = a->v6only;
        setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &v, sizeof(v));
    }
    return s;
}

static int bind_to(int s, const struct addr *a, int port) {
    if (a->family == AF_INET) {
        struct sockaddr_in sin;
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_port = htons(port);
        inet_pton(AF_INET, a->text, &sin.sin_addr);
        return bind(s, (struct sockaddr *) &sin, sizeof(sin));
    }
    struct sockaddr_in6 sin6;
    memset(&sin6, 0, sizeof(sin6));
    sin6.sin6_family = AF_INET6;
    sin6.sin6_port = htons(port);
    inet_pton(AF_INET6, a->text, &sin6.sin6_addr);
    return bind(s, (struct sockaddr *) &sin6, sizeof(sin6));
}

// Why free_port last gave up: the step and its errno. One pair in a device
// suite run (575, twice) found no port in 50 tries and the test could not say
// why; it has not happened alone.
static const char *free_port_step = "-";
static int free_port_errno;

// A port nothing holds: asked of the kernel, on both families, then let go.
// Other suites run beside this one on the same host and share its ports, so
// a fixed range would collide with them.
//
// Darwin hands out ports in order, so a run of ports some other program holds
// on IPv6 is met one after another: 84 in a row on an M4 iPad, where 50 tries
// lost one pair whenever the walk went through it.
#define FREE_PORT_TRIES 2000
static int free_port(int type) {
    for (int tries = 0; tries < FREE_PORT_TRIES; tries++) {
        int s = socket(AF_INET, type, 0);
        struct sockaddr_in sin;
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        socklen_t len = sizeof(sin);
        if (s < 0 || bind(s, (struct sockaddr *) &sin, sizeof(sin)) < 0 ||
                getsockname(s, (struct sockaddr *) &sin, &len) < 0) {
            free_port_errno = errno;
            free_port_step = s < 0 ? "socket(AF_INET)" : "bind(0.0.0.0:0)";
            if (s >= 0)
                close(s);
            continue;
        }
        int port = ntohs(sin.sin_port);
        close(s);       // first: [::] collides with 0.0.0.0 while it is open
        s = -1;
        int s6 = socket(AF_INET6, type, 0);
        struct sockaddr_in6 sin6;
        memset(&sin6, 0, sizeof(sin6));
        sin6.sin6_family = AF_INET6;
        sin6.sin6_port = htons(port);
        int ok = s6 >= 0 && bind(s6, (struct sockaddr *) &sin6, sizeof(sin6)) == 0;
        if (!ok) {
            free_port_errno = errno;
            free_port_step = s6 < 0 ? "socket(AF_INET6)" : "bind([::]:port)";
        }
        if (s6 >= 0)
            close(s6);
        if (ok)
            return port;
    }
    return -1;
}

static unsigned pairs_run;

// Returns the outcome character, or '?' for anything Linux never answers.
static char run_pair(int type, const struct addr *first, int fra, int frp, int flisten,
        const struct addr *second, int sra, int srp, int *err) {
    *err = 0;
    int port = free_port(type);
    if (port < 0) {
        printf("  no free port in %d tries: last %s, %s\n", FREE_PORT_TRIES, free_port_step, strerror(free_port_errno));
        return '!';
    }
    int v = make_socket(first, type, fra, frp);
    if (v < 0 || bind_to(v, first, port) < 0 || (flisten && listen(v, 4) < 0)) {
        *err = errno;
        if (v >= 0)
            close(v);
        return '!';
    }
    char got;
    int a = make_socket(second, type, sra, srp);
    if (a < 0 || bind_to(a, second, port) < 0) {
        *err = errno;
        got = errno == EADDRINUSE ? 'E' : '?';
    } else if (type == SOCK_DGRAM) {
        got = 'b';
    } else if (listen(a, 4) < 0) {
        *err = errno;
        got = '?';
    } else if (flisten) {
        got = 'l';
    } else if (listen(v, 4) == 0) {
        got = 'o';
    } else {
        *err = errno;
        got = errno == EADDRINUSE ? 'x' : '?';
    }
    if (a >= 0)
        close(a);
    close(v);
    pairs_run++;
    return got;
}

static void run_table(int type, const char *want, const char *label) {
    unsigned n = 0, wrong = 0;
    for (int fi = 0; fi < NADDRS; fi++)
    for (int fra = 0; fra < 2; fra++)
    for (int frp = 0; frp < 2; frp++)
    for (int flisten = 1; flisten >= (type == SOCK_STREAM ? 0 : 1); flisten--)
    for (int si = 0; si < NADDRS; si++)
    for (int sra = 0; sra < 2; sra++)
    for (int srp = 0; srp < 2; srp++) {
        int listening = type == SOCK_STREAM && flisten;
        int err;
        char got = run_pair(type, &addrs[fi], fra, frp, listening, &addrs[si], sra, srp, &err);
        char exp = want[n++];
        if (got == exp)
            continue;
        wrong++;
        // The first few in full; a broken rule fails hundreds.
        if (wrong <= 12)
            printf("FAIL %s: first %s ra%d rp%d %s, second %s ra%d rp%d: got '%c' (%s) want '%c'\n",
                    label, addrs[fi].name, fra, frp, listening ? "LISTEN" : "bound",
                    addrs[si].name, sra, srp, got, err ? strerror(err) : "-", exp);
    }
    if (n != strlen(want)) {
        printf("FAIL %s: walked %u pairs, table has %zu\n", label, n, strlen(want));
        failures_total++;
    }
    if (wrong) {
        printf("FAIL %s: %u of %u pairs differ from Linux\n", label, wrong, n);
        failures_total += wrong;
    }
    test_logf("  %s: %u pairs, %u wrong\n", label, n, wrong);
}

// ---- two users -------------------------------------------------------

// In a child that has become uid 1000: bind (and for TCP listen) `second` on
// `port`. Returns 0 if it got the address, else the errno.
static int as_other_user(int type, const struct addr *second, int port, int ra, int rp) {
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        if (setgroups(0, NULL) < 0 || setgid(1000) < 0 || setuid(1000) < 0)
            _exit(250);
        int s = make_socket(second, type, ra, rp);
        if (s < 0 || bind_to(s, second, port) < 0)
            _exit(errno & 0x7f);
        if (type == SOCK_STREAM && listen(s, 4) < 0)
            _exit(errno & 0x7f);
        _exit(0);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static void check(const char *label, long got, long want) {
    if (got != want)
        failf(label, (uint64_t) got, 0, 0, (uint64_t) want, 0, 0);
    test_logf("  %-62s got=%ld want=%ld\n", label, got, want);
}

static void two_users(void) {
    const struct addr *v4any = &addrs[0], *v4lo = &addrs[1], *v6dual = &addrs[2],
          *v6only = &addrs[3], *v6lo = &addrs[5];
    int port, v;

    // The report this file exists for: root on a dual-stack [::], uid 1000
    // asking for the IPv4 loopback address of the same port.
    port = free_port(SOCK_STREAM);
    v = make_socket(v6dual, SOCK_STREAM, 1, 0);
    check("root listens on [::]:P", bind_to(v, v6dual, port) == 0 && listen(v, 4) == 0, 1);
    check("uid 1000 127.0.0.1:P SO_REUSEADDR is refused", as_other_user(SOCK_STREAM, v4lo, port, 1, 0), EADDRINUSE);
    check("uid 1000 127.0.0.1:P with both options is refused", as_other_user(SOCK_STREAM, v4lo, port, 1, 1), EADDRINUSE);
    check("uid 1000 0.0.0.0:P is refused", as_other_user(SOCK_STREAM, v4any, port, 1, 0), EADDRINUSE);
    close(v);

    // And the other way about.
    port = free_port(SOCK_STREAM);
    v = make_socket(v4any, SOCK_STREAM, 1, 0);
    check("root listens on 0.0.0.0:P", bind_to(v, v4any, port) == 0 && listen(v, 4) == 0, 1);
    check("uid 1000 [::]:P dual-stack is refused", as_other_user(SOCK_STREAM, v6dual, port, 1, 0), EADDRINUSE);
    check("uid 1000 [::]:P IPV6_V6ONLY is another address", as_other_user(SOCK_STREAM, v6only, port, 1, 0), 0);
    check("uid 1000 [::1]:P is another address", as_other_user(SOCK_STREAM, v6lo, port, 1, 0), 0);
    close(v);

    // SO_REUSEPORT shares a port between sockets of ONE user.
    port = free_port(SOCK_STREAM);
    v = make_socket(v4any, SOCK_STREAM, 0, 1);
    check("root listens on 0.0.0.0:P with SO_REUSEPORT", bind_to(v, v4any, port) == 0 && listen(v, 4) == 0, 1);
    check("uid 1000 SO_REUSEPORT on the same port is refused", as_other_user(SOCK_STREAM, v4any, port, 0, 1), EADDRINUSE);
    check("uid 1000 SO_REUSEPORT on [::]:P is refused", as_other_user(SOCK_STREAM, v6dual, port, 0, 1), EADDRINUSE);
    int same = make_socket(v4any, SOCK_STREAM, 0, 1);
    check("root's own second SO_REUSEPORT socket shares", bind_to(same, v4any, port) == 0 && listen(same, 4) == 0, 1);
    close(same);
    close(v);

    // UDP. A socket without SO_REUSEADDR shares with nobody...
    port = free_port(SOCK_DGRAM);
    v = make_socket(v4any, SOCK_DGRAM, 0, 0);
    check("root binds UDP 0.0.0.0:P", bind_to(v, v4any, port), 0);
    check("uid 1000 UDP 127.0.0.1:P SO_REUSEADDR is refused", as_other_user(SOCK_DGRAM, v4lo, port, 1, 0), EADDRINUSE);
    check("uid 1000 UDP [::]:P SO_REUSEADDR is refused", as_other_user(SOCK_DGRAM, v6dual, port, 1, 0), EADDRINUSE);
    close(v);
    // ...one with SO_REUSEPORT shares with its own user only...
    port = free_port(SOCK_DGRAM);
    v = make_socket(v4any, SOCK_DGRAM, 0, 1);
    check("root binds UDP 0.0.0.0:P with SO_REUSEPORT", bind_to(v, v4any, port), 0);
    check("uid 1000 UDP SO_REUSEPORT on the same port is refused", as_other_user(SOCK_DGRAM, v4any, port, 0, 1), EADDRINUSE);
    close(v);
    // ...and SO_REUSEADDR on both shares with anyone, which is Linux's rule
    // and what several mDNS listeners on one machine depend on.
    port = free_port(SOCK_DGRAM);
    v = make_socket(v4any, SOCK_DGRAM, 1, 0);
    check("root binds UDP 0.0.0.0:P with SO_REUSEADDR", bind_to(v, v4any, port), 0);
    check("uid 1000 UDP SO_REUSEADDR on the same port shares", as_other_user(SOCK_DGRAM, v4any, port, 1, 0), 0);
    // Sharing is done with the host's SO_REUSEPORT; the guest never set it.
    int rp = -1;
    socklen_t len = sizeof(rp);
    check("getsockopt(SO_REUSEPORT) works", getsockopt(v, SOL_SOCKET, SO_REUSEPORT, &rp, &len), 0);
    check("  and still reads 0", rp, 0);
    close(v);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(300));

    // No IPv6 loopback, no table: half the addresses do not exist.
    int s6 = socket(AF_INET6, SOCK_STREAM, 0);
    struct sockaddr_in6 lo6;
    memset(&lo6, 0, sizeof(lo6));
    lo6.sin6_family = AF_INET6;
    inet_pton(AF_INET6, "::1", &lo6.sin6_addr);
    if (s6 < 0 || bind(s6, (struct sockaddr *) &lo6, sizeof(lo6)) < 0) {
        printf("inet_bind_conflict: SKIP (no IPv6 loopback: %s)\n", strerror(errno));
        return 0;
    }
    close(s6);

    run_table(SOCK_STREAM, want_tcp, "tcp");
    run_table(SOCK_DGRAM, want_udp, "udp");
    // A table of nothing but skips would pass; it has to have run.
    if (pairs_run != sizeof(want_tcp) - 1 + sizeof(want_udp) - 1) {
        printf("FAIL only %u pairs ran\n", pairs_run);
        failures_total++;
    }

    if (geteuid() != 0)
        printf("  two users: SKIP (needs root to become a second user)\n");
    else
        two_users();

    return finish_suite("inet_bind_conflict");
}
