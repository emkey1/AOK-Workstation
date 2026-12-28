// The name of whoever sent a message on a unix socket, as recvfrom, recvmsg and
// accept give it, and a server that answers its clients there.
//
// AOK gave an address of the right size and no name in it, so a server on a unix
// datagram socket (chronyd, wpa_supplicant's control socket) had nowhere to send its
// answers. Nor did a bind to no name take one, and a name was as long as the
// sockaddr_un it came in.
//
// Build: gcc -O2 -o unix_sender_name unix_sender_name.c
#define _GNU_SOURCE
#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define PATH_AT offsetof(struct sockaddr_un, sun_path)

static int failures;
#define CHECK(cond) do { if (!(cond)) { printf("  FAIL: line %d: %s (errno %d)\n", __LINE__, #cond, errno); failures++; } } while (0)

// '@' first for an abstract name.
static socklen_t named(struct sockaddr_un *un, const char *name) {
    memset(un, 0, sizeof(*un));
    un->sun_family = AF_UNIX;
    strcpy(un->sun_path, name);
    if (name[0] != '@')
        return PATH_AT + strlen(name) + 1;
    un->sun_path[0] = '\0';
    return PATH_AT + strlen(name);
}

static int bound(int type, const char *name) {
    struct sockaddr_un un;
    socklen_t len = named(&un, name);
    int sock = socket(AF_UNIX, type, 0);
    if (name[0] != '@')
        unlink(name);
    return bind(sock, (struct sockaddr *) &un, len) == 0 ? sock : -1;
}

// Whether that is the whole of the name `want` (NULL: an address 0 long).
static int is(const struct sockaddr_un *un, socklen_t len, const char *want) {
    struct sockaddr_un right;
    if (want == NULL)
        return len == 0;
    return len == named(&right, want) && memcmp(un, &right, len) == 0;
}

static int from_is(int sock, const char *want) {
    char byte;
    struct sockaddr_un un;
    memset(&un, 'z', sizeof(un));
    socklen_t len = sizeof(un);
    if (recvfrom(sock, &byte, 1, MSG_DONTWAIT, (struct sockaddr *) &un, &len) < 0 || !is(&un, len, want)) {
        printf("  recvfrom: %d long, [%s]\n", (int) len, un.sun_path);
        return 0;
    }
    return 1;
}

static int msg_is(int sock, const char *want) {
    char byte;
    struct sockaddr_un un;
    memset(&un, 'z', sizeof(un));
    struct iovec one = {&byte, 1};
    struct msghdr message = {.msg_name = &un, .msg_namelen = sizeof(un), .msg_iov = &one, .msg_iovlen = 1};
    if (recvmsg(sock, &message, MSG_DONTWAIT) < 0 || !is(&un, message.msg_namelen, want)) {
        printf("  recvmsg: %d long, [%s]\n", (int) message.msg_namelen, un.sun_path);
        return 0;
    }
    return 1;
}

static void datagrams(const char *client) {
    struct sockaddr_un un, small;
    socklen_t len = named(&un, "server");
    int server = bound(SOCK_DGRAM, "server"), one = bound(SOCK_DGRAM, client), none = socket(AF_UNIX, SOCK_DGRAM, 0);
    CHECK(server >= 0 && one >= 0);
    for (int i = 0; i < 4; i++)
        CHECK(sendto(one, "x", 1, 0, (struct sockaddr *) &un, len) == 1);
    CHECK(sendto(none, "x", 1, 0, (struct sockaddr *) &un, len) == 1);
    CHECK(connect(one, (struct sockaddr *) &un, len) == 0);
    CHECK(write(one, "", 0) == 0);
    CHECK(write(one, "x", 1) == 1);

    // Cut to the room there is for it, and the length what it was.
    char byte;
    memset(&small, 'z', sizeof(small));
    len = 4;
    CHECK(recvfrom(server, &byte, 1, MSG_PEEK, (struct sockaddr *) &small, &len) == 1);
    named(&un, client);
    CHECK(len == PATH_AT + strlen(client) + (client[0] != '@'));
    CHECK(memcmp(&small, &un, 4) == 0 && small.sun_path[2] == 'z');
    CHECK(from_is(server, client));
    CHECK(msg_is(server, client));

    // The answer.
    len = sizeof(un);
    memset(&un, 0, sizeof(un));
    CHECK(recvfrom(server, &byte, 1, 0, (struct sockaddr *) &un, &len) == 1);
    CHECK(sendto(server, "y", 1, 0, (struct sockaddr *) &un, len) == 1);
    CHECK(from_is(one, "server"));

    // One that has gone, and whose path is another's.
    close(one);
    if (client[0] != '@')
        rename(client, "moved");
    CHECK(from_is(server, client));
    CHECK(from_is(server, NULL));
    CHECK(from_is(server, client)); // (the empty one)
    CHECK(msg_is(server, client));
    unlink("moved");
    close(none);
    close(server);
}

static void connections(int type, const char *client) {
    struct sockaddr_un un;
    socklen_t len = named(&un, "server");
    int server = bound(type, "server"), one = client != NULL ? bound(type, client) : socket(AF_UNIX, type, 0);
    CHECK(listen(server, 1) == 0);
    CHECK(connect(one, (struct sockaddr *) &un, len) == 0);
    len = sizeof(un);
    int side = accept(server, (struct sockaddr *) &un, &len);
    CHECK(side >= 0);
    // (accept says of one with no name what getpeername does: its family.)
    CHECK(client != NULL ? is(&un, len, client) : len == sizeof(sa_family_t) && un.sun_family == AF_UNIX);
    CHECK(write(one, "x", 1) == 1);
    CHECK(from_is(side, client));
    CHECK(write(one, "x", 1) == 1);
    CHECK(msg_is(side, client));
    CHECK(write(side, "x", 1) == 1);
    CHECK(from_is(one, "server"));
    CHECK(write(side, "x", 1) == 1);
    CHECK(msg_is(one, "server"));
    close(side);
    CHECK(from_is(one, NULL));
    CHECK(msg_is(one, NULL));
    close(one);
    close(server);
}

static socklen_t name_of(int sock, struct sockaddr_un *un) {
    // (A path that fills it has its NUL past the end.)
    char room[sizeof(*un) + 8];
    socklen_t len = sizeof(room);
    memset(room, 'z', sizeof(room));
    if (getsockname(sock, (struct sockaddr *) room, &len) != 0)
        return 0;
    memcpy(un, room, sizeof(*un));
    return len;
}

int main(void) {
    alarm(60);
    char dir[] = "/tmp/usnXXXXXX";
    if (mkdtemp(dir) == NULL || chdir(dir) != 0)
        return 1;
    datagrams("client");
    datagrams("@usn-client");
    for (int i = 0; i < 2; i++) {
        int type = i == 0 ? SOCK_STREAM : SOCK_SEQPACKET;
        connections(type, "client");
        connections(type, "@usn-client");
        connections(type, NULL);
    }
    int pair[2];
    CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) == 0);
    CHECK(write(pair[0], "xx", 2) == 2 && write(pair[0], "x", 1) == 1);
    CHECK(from_is(pair[1], NULL));
    CHECK(msg_is(pair[1], NULL));

    // How long a name is.
    struct sockaddr_un un, got;
    int sock = socket(AF_UNIX, SOCK_DGRAM, 0);
    named(&un, "path");
    CHECK(bind(sock, (struct sockaddr *) &un, sizeof(un)) == 0);
    CHECK(name_of(sock, &got) == PATH_AT + 5);
    sock = socket(AF_UNIX, SOCK_DGRAM, 0);
    memset(un.sun_path, 'q', sizeof(un.sun_path));
    CHECK(bind(sock, (struct sockaddr *) &un, sizeof(un)) == 0);
    CHECK(name_of(sock, &got) == sizeof(un) + 1);
    CHECK(memcmp(un.sun_path, got.sun_path, sizeof(un.sun_path)) == 0);

    // All the bytes of an abstract one are the name.
    int a = socket(AF_UNIX, SOCK_DGRAM, 0), b = socket(AF_UNIX, SOCK_DGRAM, 0);
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    memcpy(un.sun_path, "\0usn\0one", 8);
    CHECK(bind(a, (struct sockaddr *) &un, PATH_AT + 8) == 0);
    CHECK(connect(b, (struct sockaddr *) &un, PATH_AT + 4) == -1 && errno == ECONNREFUSED);
    CHECK(bind(b, (struct sockaddr *) &un, PATH_AT + 9) == 0);
    CHECK(connect(b, (struct sockaddr *) &un, PATH_AT + 8) == 0);

    // A bind to none takes one made up for it.
    sock = socket(AF_UNIX, SOCK_DGRAM, 0);
    CHECK(connect(sock, (struct sockaddr *) &un, sizeof(sa_family_t)) == -1 && errno == EINVAL);
    CHECK(bind(sock, (struct sockaddr *) &un, sizeof(sa_family_t)) == 0);
    CHECK(name_of(sock, &got) == PATH_AT + 6);
    CHECK(got.sun_path[0] == '\0' && strspn(got.sun_path + 1, "0123456789abcdef") >= 5);
    CHECK(bind(sock, (struct sockaddr *) &un, sizeof(sa_family_t)) == 0);
    CHECK(connect(b, (struct sockaddr *) &got, PATH_AT + 6) == 0);
    CHECK(write(b, "x", 1) == 1);
    char byte;
    CHECK(recv(sock, &byte, 1, MSG_DONTWAIT) == 1);

    if (chdir("/") == 0) {
        char command[64];
        snprintf(command, sizeof(command), "rm -r %s", dir);
        CHECK(system(command) == 0);
    }
    printf("unix_sender_name: %s\n", failures ? "FAIL" : "PASS");
    return failures != 0;
}
