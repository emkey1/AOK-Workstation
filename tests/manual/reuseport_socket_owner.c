// reuseport_socket_owner.c -- whose port a SO_REUSEPORT group is. Sockets
// that all set SO_REUSEPORT may share an address and port only when they
// belong to one user, so that nobody joins another user's port and takes a
// share of its traffic. The user Linux compares is the socket's owner: the
// one that CREATED it (sock_i_uid, the filesystem uid at socket()), not the
// one that happens to call bind(). A socket made under one id and bound
// under another, as a server that drops or regains privilege between the
// two calls does, joins its creator's group.
//
// Needs two ids, so it runs as root and passes with a note when it is not.
// Measured on Linux 6.14 as root.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include "test_common.h"

#define ALICE 1001
#define BOB 2001

static void bad(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    printf("FAIL ");
    vprintf(fmt, ap);
    printf("\n");
    va_end(ap);
    failures_total++;
}

// a socket made as `maker` and bound to 127.0.0.1:`port` as `binder`, with
// SO_REUSEPORT; the descriptor, or -errno from bind
static int made_and_bound(int type, uid_t maker, uid_t binder, int port) {
    if (seteuid(maker) < 0)
        return -1000;
    int s = socket(AF_INET, type, 0);
    int on = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on));
    if (seteuid(0) < 0 || seteuid(binder) < 0)
        return -1000;
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    int r = bind(s, (struct sockaddr *) &a, sizeof(a));
    int e = errno;
    if (seteuid(0) < 0)
        return -1000;
    if (r < 0) {
        close(s);
        return -e;
    }
    return s;
}

static int port_of(int s) {
    struct sockaddr_in a;
    socklen_t len = sizeof(a);
    if (getsockname(s, (struct sockaddr *) &a, &len) < 0)
        return -1;
    return ntohs(a.sin_port);
}

static const char *who(uid_t uid) {
    return uid == ALICE ? "alice" : uid == BOB ? "bob" : "root";
}

static void rows(int type, const char *name) {
    static const struct {
        uid_t maker, binder;
        int want;
    } second[] = {
        {ALICE, ALICE, 0},              // the control: one user throughout
        {BOB, BOB, EADDRINUSE},         // the control: another user throughout
        {ALICE, BOB, 0},                // alice's socket, whoever binds it
        {BOB, ALICE, EADDRINUSE},       // bob's socket, whoever binds it
        {0, 0, EADDRINUSE},             // root is another user too
        {ALICE, 0, 0},
        {0, ALICE, EADDRINUSE},
    };
    for (unsigned i = 0; i < sizeof(second) / sizeof(second[0]); i++) {
        int first = made_and_bound(type, ALICE, ALICE, 0);
        if (first < 0) {
            bad("%s: alice's first socket: %d", name, first);
            return;
        }
        int s = made_and_bound(type, second[i].maker, second[i].binder, port_of(first));
        int got = s < 0 ? -s : 0;
        if (got != second[i].want)
            bad("%s: alice holds a port with SO_REUSEPORT; a socket made by %s and bound by %s asks for it: errno %d, wanted %d",
                name, who(second[i].maker), who(second[i].binder), got, second[i].want);
        if (s >= 0)
            close(s);
        close(first);
    }
    // and the first socket's owner is its maker too
    int first = made_and_bound(type, ALICE, BOB, 0);
    if (first < 0) {
        bad("%s: a first socket made by alice and bound by bob: %d", name, first);
        return;
    }
    int a = made_and_bound(type, ALICE, ALICE, port_of(first));
    if (a < 0)
        bad("%s: the port is held by a socket alice made and bob bound; alice asks for it: errno %d, wanted 0", name, -a);
    int b = made_and_bound(type, BOB, BOB, port_of(first));
    if (b != -EADDRINUSE)
        bad("%s: the port is held by a socket alice made and bob bound; bob asks for it: %d, wanted -EADDRINUSE", name, b);
    if (a >= 0)
        close(a);
    if (b >= 0)
        close(b);
    close(first);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    if (geteuid() != 0) {
        printf("reuseport_socket_owner: not root, nothing asked\n");
        return finish_suite("reuseport_socket_owner");
    }
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        rows(SOCK_STREAM, "TCP");
        rows(SOCK_DGRAM, "UDP");
        fflush(stdout);
        _exit(failures_total ? 1 : 0);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
        failures_total++;
    return finish_suite("reuseport_socket_owner");
}
