// bind_conflict_families.c -- two sockets asking for one TCP port on one
// address: which of them Linux refuses with EADDRINUSE, across the address
// families that can name the same endpoint (an IPv4 address and its
// v4-mapped IPv6 form, the IPv6 wildcard with and without IPV6_V6ONLY), for
// a port the kernel chose (bind to port 0), and with SO_REUSEADDR, which
// lets two unconnected sockets share until one listens. Asked in the
// namespace the test starts in and again in a network namespace of its own.
// Measured on Linux 6.12.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include "test_common.h"

static const char *where = "";

static void bad(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    printf("FAIL %s: ", where);
    vprintf(fmt, ap);
    printf("\n");
    va_end(ap);
    failures_total++;
}

enum { V4_LO, V4_ANY, V6_MAPPED_LO, V6_ANY, V6_ANY_ONLY, V6_LO };
static const char *names[] = {"127.0.0.1", "0.0.0.0", "::ffff:127.0.0.1", "[::]", "[::] V6ONLY", "::1"};

// a TCP socket bound to `kind`:`port` (0 lets the kernel choose); the
// descriptor, or -errno from bind
static int bound(int kind, int port, int reuse) {
    int v6 = kind != V4_LO && kind != V4_ANY;
    int s = socket(v6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
    if (s < 0)
        return -errno;
    int on = 1, off = 0;
    if (reuse)
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    int r;
    if (v6) {
        setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, kind == V6_ANY_ONLY ? &on : &off, sizeof(on));
        struct sockaddr_in6 a = {.sin6_family = AF_INET6, .sin6_port = htons(port)};
        if (kind == V6_MAPPED_LO)
            inet_pton(AF_INET6, "::ffff:127.0.0.1", &a.sin6_addr);
        else if (kind == V6_LO)
            inet_pton(AF_INET6, "::1", &a.sin6_addr);
        r = bind(s, (struct sockaddr *) &a, sizeof(a));
    } else {
        struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
        a.sin_addr.s_addr = kind == V4_LO ? htonl(INADDR_LOOPBACK) : htonl(INADDR_ANY);
        r = bind(s, (struct sockaddr *) &a, sizeof(a));
    }
    if (r < 0) {
        int e = errno;
        close(s);
        return -e;
    }
    return s;
}

static int port_of(int s) {
    struct sockaddr_storage ss;
    socklen_t len = sizeof(ss);
    if (getsockname(s, (struct sockaddr *) &ss, &len) < 0)
        return -1;
    return ntohs(ss.ss_family == AF_INET6 ? ((struct sockaddr_in6 *) &ss)->sin6_port : ((struct sockaddr_in *) &ss)->sin_port);
}

// the first takes a port of the kernel's choosing, the second asks for it
static void pair(int first, int second, int want) {
    int a = bound(first, 0, 0);
    if (a < 0) {
        bad("%s to port 0: %s", names[first], strerror(-a));
        return;
    }
    int port = port_of(a);
    int b = bound(second, port, 0);
    int got = b < 0 ? -b : 0;
    if (got != want)
        bad("%s holds a port, %s asks for it: errno %d, wanted %d", names[first], names[second], got, want);
    if (b >= 0)
        close(b);
    close(a);
}

// a listener on `server`, and a client that connects to the same port by
// `client`'s way of writing the address
static void reaches(int server, int client) {
    int a = bound(server, 0, 0);
    if (a < 0 || listen(a, 4) < 0) {
        bad("a listener on %s: %s", names[server], strerror(a < 0 ? -a : errno));
        return;
    }
    int port = port_of(a);
    int v6 = client != V4_LO;
    int c = socket(v6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
    int r;
    if (v6) {
        struct sockaddr_in6 to = {.sin6_family = AF_INET6, .sin6_port = htons(port)};
        inet_pton(AF_INET6, "::ffff:127.0.0.1", &to.sin6_addr);
        r = connect(c, (struct sockaddr *) &to, sizeof(to));
    } else {
        struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        r = connect(c, (struct sockaddr *) &to, sizeof(to));
    }
    if (r < 0)
        bad("a listener on %s, a connection to %s: %s", names[server], names[client], strerror(errno));
    close(c);
    close(a);
}

static void cases(void) {
    // the same address, both ways of writing it
    pair(V4_LO, V4_LO, EADDRINUSE);
    pair(V4_LO, V6_MAPPED_LO, EADDRINUSE);
    pair(V6_MAPPED_LO, V4_LO, EADDRINUSE);
    pair(V6_MAPPED_LO, V6_MAPPED_LO, EADDRINUSE);
    // a wildcard and an address under it
    pair(V4_ANY, V4_LO, EADDRINUSE);
    pair(V4_LO, V4_ANY, EADDRINUSE);
    pair(V6_ANY, V4_LO, EADDRINUSE);
    pair(V4_LO, V6_ANY, EADDRINUSE);
    pair(V6_ANY, V4_ANY, EADDRINUSE);
    pair(V4_ANY, V6_MAPPED_LO, EADDRINUSE);
    // IPv6 only: no IPv4 address is under it
    pair(V6_ANY_ONLY, V4_LO, 0);
    pair(V4_LO, V6_ANY_ONLY, 0);
    pair(V6_ANY_ONLY, V4_ANY, 0);
    pair(V6_ANY_ONLY, V6_MAPPED_LO, 0);
    // different addresses
    pair(V6_LO, V4_LO, 0);
    pair(V6_LO, V6_MAPPED_LO, 0);
    pair(V6_LO, V6_ANY, EADDRINUSE);
    pair(V6_LO, V6_ANY_ONLY, EADDRINUSE);

    // SO_REUSEADDR on the newcomer alone gets it nothing, whichever of the
    // two addresses the port was bound on and though nobody listens yet
    for (int first = V4_LO; first <= V4_ANY; first++)
        for (int second = V4_LO; second <= V4_ANY; second++) {
            int held = bound(first, 0, 0);
            if (held < 0) {
                bad("%s to port 0: %s", names[first], strerror(-held));
                continue;
            }
            int late = bound(second, port_of(held), 1);
            if (late != -EADDRINUSE)
                bad("%s holds a port and does not listen, %s with SO_REUSEADDR asks for it: %d, wanted -EADDRINUSE",
                    names[first], names[second], late);
            if (late >= 0)
                close(late);
            close(held);
        }

    reaches(V6_MAPPED_LO, V4_LO);
    reaches(V4_LO, V6_MAPPED_LO);
    reaches(V6_ANY, V4_LO);

    // SO_REUSEADDR on both: shared until one listens
    int a = bound(V4_LO, 0, 1);
    if (a < 0) {
        bad("127.0.0.1 with SO_REUSEADDR to port 0: %s", strerror(-a));
        return;
    }
    int port = port_of(a);
    // (Linux lets the second bind; AOK, whose host does not, says EADDRINUSE
    // already. What follows holds either way.)
    int b = bound(V4_LO, port, 1);
    if (b < 0 && b != -EADDRINUSE)
        bad("two unconnected SO_REUSEADDR sockets on one port: the second's bind was errno %d", -b);
    int c = bound(V4_LO, port, 0);
    if (c != -EADDRINUSE)
        bad("a third socket without SO_REUSEADDR asked for the shared port: %d, wanted -EADDRINUSE", c);
    if (c >= 0)
        close(c);
    if (listen(a, 4) < 0)
        bad("listen on the first SO_REUSEADDR socket: %s", strerror(errno));
    if (b >= 0) {
        if (listen(b, 4) == 0 || errno != EADDRINUSE)
            bad("listen on the second SO_REUSEADDR socket after the first listened: errno %d, wanted EADDRINUSE", errno);
        close(b);
    }
    int d = bound(V4_LO, port, 1);
    if (d != -EADDRINUSE)
        bad("a SO_REUSEADDR bind to a port a socket listens on: %d, wanted -EADDRINUSE", d);
    if (d >= 0)
        close(d);
    int e = bound(V6_MAPPED_LO, port, 1);
    if (e != -EADDRINUSE)
        bad("a SO_REUSEADDR bind of the v4-mapped address to a port a socket listens on: %d, wanted -EADDRINUSE", e);
    if (e >= 0)
        close(e);
    close(a);
}

static int write_file(const char *path, const char *text) {
    int fd = open(path, O_WRONLY);
    if (fd < 0)
        return -1;
    ssize_t n = write(fd, text, strlen(text));
    close(fd);
    return n == (ssize_t) strlen(text) ? 0 : -1;
}

static int own_namespace(void) {
    uid_t uid = getuid();
    gid_t gid = getgid();
    if (unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0) {
        printf("FAIL unshare(CLONE_NEWUSER|CLONE_NEWNET): %s\n", strerror(errno));
        return 1;
    }
    char map[64];
    snprintf(map, sizeof(map), "0 %u 1", (unsigned) uid);
    write_file("/proc/self/setgroups", "deny");
    write_file("/proc/self/uid_map", map);
    snprintf(map, sizeof(map), "0 %u 1", (unsigned) gid);
    write_file("/proc/self/gid_map", map);
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq r = {0};
    strcpy(r.ifr_name, "lo");
    r.ifr_flags = IFF_UP;
    if (ioctl(s, SIOCSIFFLAGS, &r) < 0) {
        printf("FAIL lo up in the new namespace: %s\n", strerror(errno));
        return 1;
    }
    close(s);
    where = "own network namespace";
    cases();
    return failures_total ? 1 : 0;
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    where = "starting namespace";
    cases();
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        failures_total = 0;
        int r = own_namespace();
        fflush(stdout);
        _exit(r);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
        failures_total++;
    return finish_suite("bind_conflict_families");
}
