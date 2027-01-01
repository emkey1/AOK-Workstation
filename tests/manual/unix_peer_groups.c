// Who is at the other end of a local connection: SO_PEERCRED and SO_PEERGROUPS
// are of the moment the connection was made.
//
// A client that connected and was gone before the server accepted it had no
// credentials here (pid 0, uid -1), and the groups were those the process had
// when asked, or none at all once it had ended. D-Bus decides by both who may
// do what. And a client saw whoever accepted, where Linux names the listener.
//
// Every answer was taken from Linux 6.18. Needs root, for setgroups.
#define _GNU_SOURCE
#include <errno.h>
#include <grp.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SO_PEERGROUPS
#define SO_PEERGROUPS 59
#endif

static int failures;
static struct sockaddr_un addr = {.sun_family = AF_UNIX};

static void fail(const char *what, const char *got, const char *want) {
    printf("unix_peer_groups: %s: got \"%s\", expected \"%s\"\n", what, got, want);
    failures++;
}

static void groups_are(const char *what, int s, const char *want) {
    gid_t g[32];
    socklen_t len = sizeof(g);
    char got[256] = "";
    if (getsockopt(s, SOL_SOCKET, SO_PEERGROUPS, g, &len) != 0)
        snprintf(got, sizeof(got), "%s", strerror(errno));
    else
        for (unsigned i = 0; i < len / sizeof(g[0]); i++)
            snprintf(got + strlen(got), sizeof(got) - strlen(got), "%s%u", i ? " " : "", (unsigned) g[i]);
    if (strcmp(got, want) != 0)
        fail(what, got, want);
}

static void peer_is(const char *what, int s, pid_t want) {
    struct ucred cred = {};
    socklen_t len = sizeof(cred);
    if (getsockopt(s, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0 || cred.pid != want || cred.uid != geteuid()) {
        char got[64], wanted[64];
        snprintf(got, sizeof(got), "pid %d uid %d", (int) cred.pid, (int) cred.uid);
        snprintf(wanted, sizeof(wanted), "pid %d uid %d", (int) want, (int) geteuid());
        fail(what, got, wanted);
    }
}

static int client(int type) {
    int s = socket(AF_UNIX, type, 0);
    if (connect(s, (struct sockaddr *) &addr, sizeof(addr)) != 0) {
        printf("unix_peer_groups: connect: %s\n", strerror(errno));
        failures++;
    }
    return s;
}

static void run(int type) {
    static const gid_t three[] = {10, 20, 30}, one[] = {40};
    unlink(addr.sun_path);
    setgroups(3, three);
    int l = socket(AF_UNIX, type, 0);
    if (bind(l, (struct sockaddr *) &addr, sizeof(addr)) != 0 || listen(l, 8) != 0) {
        printf("unix_peer_groups: listener: %s\n", strerror(errno));
        failures++;
        return;
    }
    setgroups(1, one);
    int c = client(type);
    groups_are("the listener's, which has changed its own since", c, "10 20 30");
    int s = accept(l, NULL, NULL);
    setgroups(3, three);
    groups_are("the client's, which has too", s, "40");
    groups_are("the listener's, after the accept", c, "10 20 30");
    close(s);
    close(c);

    // A client that is gone by the accept, with something said.
    pid_t pid = fork();
    if (pid == 0) {
        setgroups(2, three);
        c = client(type);
        _exit(write(c, "hello", 5) == 5 ? 0 : 1);
    }
    waitpid(pid, NULL, 0);
    s = accept(l, NULL, NULL);
    peer_is("a client that ended before the accept", s, pid);
    groups_are("and its groups", s, "10 20");
    char said[16];
    if (read(s, said, sizeof(said)) != 5 || memcmp(said, "hello", 5) != 0)
        fail("what it said", "something else", "hello");
    close(s);

    // Accepted by another process than the one that listened.
    pid = fork();
    if (pid == 0) {
        setgroups(1, one);
        s = accept(l, NULL, NULL);
        char byte;
        if (write(s, "x", 1) != 1 || read(s, &byte, 1) != 0)
            _exit(1);
        _exit(0);
    }
    c = client(type);
    if (read(c, said, 1) != 1)
        fail("the child's byte", "nothing", "x");
    peer_is("a server whose child accepts", c, getpid());
    groups_are("and its groups", c, "10 20 30");
    close(c);
    waitpid(pid, NULL, 0);

    // A second listen() is by whoever calls it.
    setgroups(0, NULL);
    listen(l, 8);
    c = client(type);
    groups_are("no groups", c, "");
    close(c);
    close(l);
    unlink(addr.sun_path);
}

int main(void) {
    if (geteuid() != 0) {
        printf("unix_peer_groups: SKIP (needs root)\n");
        return 0;
    }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "/tmp/unix_peer_groups.%d", (int) getpid());
    run(SOCK_STREAM);
    run(SOCK_SEQPACKET);

    static const gid_t three[] = {10, 20, 30};
    int pair[2];
    setgroups(3, three);
    socketpair(AF_UNIX, SOCK_DGRAM, 0, pair);
    setgroups(0, NULL);
    groups_are("a pair", pair[0], "10 20 30");
    char name[] = "a socket with no peer";
    groups_are(name, socket(AF_UNIX, SOCK_STREAM, 0), strerror(ENODATA));
    gid_t small;
    socklen_t len = sizeof(small);
    if (getsockopt(pair[0], SOL_SOCKET, SO_PEERGROUPS, &small, &len) != -1 || errno != ERANGE || len != 12)
        fail("too little room", "something else", "ERANGE and the length");

    if (failures != 0) {
        printf("unix_peer_groups: FAIL failures=%d\n", failures);
        return 1;
    }
    printf("unix_peer_groups: PASS\n");
    return 0;
}
