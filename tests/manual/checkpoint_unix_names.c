// checkpoint_unix_names.c -- local sockets that know each other by name, across a saved
// session: a datagram socket connected to one with a name, with and without a name of its
// own; two that are connected to each other, and take nobody else's; one that is connected
// to nobody and sends by name, as sd_journal_send does; what was waiting to be read, and
// who sent it; a stream socket that was yet to connect; and whose a listener is, asked by
// one that connects before anybody accepts. Driven by checkpoint_unix_names.sh, and with
// "now" for an argument it saves nothing, for a real Linux.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#define DIR_ "/tmp/ckun"

static void check(const char *what, long got, long want) {
    printf("%s %s: %ld, want %ld\n", got == want ? "OK" : "FAIL", what, got, want);
    fflush(stdout);
}

static socklen_t name(struct sockaddr_un *un, const char *at) {
    memset(un, 0, sizeof(*un));
    un->sun_family = AF_UNIX;
    if (at[0] == '@') {
        memcpy(un->sun_path + 1, at + 1, strlen(at) - 1);
        return (socklen_t) (offsetof(struct sockaddr_un, sun_path) + strlen(at));
    }
    snprintf(un->sun_path, sizeof(un->sun_path), "%s", at);
    return (socklen_t) (offsetof(struct sockaddr_un, sun_path) + strlen(at) + 1);
}

static int sock(int type, const char *own, const char *peer) {
    struct sockaddr_un un;
    int s = socket(AF_UNIX, type, 0);
    if (own != NULL) {
        if (own[0] != '@')
            unlink(own);
        socklen_t len = name(&un, own);
        if (bind(s, (void *) &un, len) < 0)
            perror(own);
    }
    if (peer != NULL) {
        socklen_t len = name(&un, peer);
        if (connect(s, (void *) &un, len) < 0)
            perror(peer);
    }
    return s;
}

static long send_to(int s, const char *to, const char *what) {
    struct sockaddr_un un;
    socklen_t len = to != NULL ? name(&un, to) : 0;
    ssize_t n = sendto(s, what, strlen(what), MSG_NOSIGNAL | MSG_DONTWAIT, to != NULL ? (void *) &un : NULL, len);
    return n < 0 ? -errno : n;
}

// That `s` has `what` to read next, from `from` ("" for one with no name, which has no address at all).
static void gets_(const char *label, int s, const char *what, const char *from) {
    char buf[64] = "", line[128];
    struct sockaddr_un un = {0}, want;
    socklen_t len = sizeof(un), want_len = from[0] != 0 ? name(&want, from) : 0;
    struct pollfd p = {s, POLLIN, 0};
    poll(&p, 1, 2000);
    ssize_t n = recvfrom(s, buf, sizeof(buf) - 1, MSG_DONTWAIT, (void *) &un, &len);
    snprintf(line, sizeof(line), "%s, its text", label);
    check(line, n < 0 ? -errno : strcmp(buf, what), 0);
    snprintf(line, sizeof(line), "%s, who from", label);
    check(line, n < 0 ? -1 : len == want_len && (from[0] == 0 || memcmp(un.sun_path, want.sun_path, len - sizeof(sa_family_t)) == 0), 1);
}

static long peer_is(int s, const char *who) {
    struct sockaddr_un un = {0}, want;
    socklen_t len = sizeof(un), want_len = name(&want, who);
    if (getpeername(s, (void *) &un, &len) < 0)
        return -errno;
    return len == want_len && memcmp(un.sun_path, want.sun_path, len - sizeof(sa_family_t)) == 0;
}

static long so_error(int s) {
    int e = -1;
    socklen_t len = sizeof(e);
    getsockopt(s, SOL_SOCKET, SO_ERROR, &e, &len);
    return e;
}

int main(int argc, char **argv) {
    alarm(40);
    mkdir(DIR_, 0755);
    struct ucred cred = {0};
    socklen_t len = sizeof(cred);
    int server = sock(SOCK_DGRAM, DIR_ "/server", NULL), abstract = sock(SOCK_DGRAM, "@ckun-server", NULL);
    int named = sock(SOCK_DGRAM, DIR_ "/named", DIR_ "/server"), plain = sock(SOCK_DGRAM, NULL, DIR_ "/server");
    int to_abstract = sock(SOCK_DGRAM, "@ckun-client", "@ckun-server"), by_name = sock(SOCK_DGRAM, NULL, NULL);
    int one = sock(SOCK_DGRAM, DIR_ "/one", NULL), two = sock(SOCK_DGRAM, DIR_ "/two", DIR_ "/one");
    struct sockaddr_un un;
    socklen_t un_len = name(&un, DIR_ "/two");
    connect(one, (void *) &un, un_len);
    int gone = sock(SOCK_DGRAM, DIR_ "/gone", NULL), orphan = sock(SOCK_DGRAM, NULL, DIR_ "/gone");
    close(gone);
    int listener = sock(SOCK_STREAM, DIR_ "/listener", NULL), fresh = sock(SOCK_STREAM, NULL, NULL);
    listen(listener, 4);

    send_to(named, NULL, "first"), send_to(plain, NULL, "second"), send_to(by_name, DIR_ "/server", "");
    send_to(two, NULL, "waiting");

    if (argc < 2)
        for (int i = 0; i < 6; i++)
            sleep(1);               // saved in here
    printf("ON\n");

    gets_("waiting, of one with a name", server, "first", DIR_ "/named");
    gets_("waiting, of one without", server, "second", "");
    gets_("waiting, and empty", server, "", "");
    gets_("waiting, of its peer", one, "waiting", DIR_ "/two");

    check("named: its peer", peer_is(named, DIR_ "/server"), 1);
    check("named: sends", send_to(named, NULL, "again"), 5);
    gets_("named", server, "again", DIR_ "/named");
    check("plain: its peer", peer_is(plain, DIR_ "/server"), 1);
    check("plain: sends", send_to(plain, NULL, "more"), 4);
    gets_("plain", server, "more", "");
    check("abstract: its peer", peer_is(to_abstract, "@ckun-server"), 1);
    check("abstract: sends", send_to(to_abstract, NULL, "there"), 5);
    gets_("abstract", abstract, "there", "@ckun-client");
    check("by name: no peer", peer_is(by_name, DIR_ "/server"), -ENOTCONN);
    check("by name: sends", send_to(by_name, DIR_ "/server", "named"), 5);
    gets_("by name", server, "named", "");
    check("by name: to nobody", send_to(by_name, NULL, "x"), -ENOTCONN);
    check("server: answers", send_to(server, DIR_ "/named", "answer"), 6);
    gets_("server", named, "answer", DIR_ "/server");

    check("two: sends", send_to(two, NULL, "hello"), 5);
    gets_("two", one, "hello", DIR_ "/two");
    check("one: sends", send_to(one, NULL, "hi"), 2);
    gets_("one", two, "hi", DIR_ "/one");
    check("one: takes nobody else's", send_to(by_name, DIR_ "/one", "x"), -EPERM);

    check("orphan: sends", send_to(orphan, NULL, "x"), -ECONNREFUSED);
    close(server);
    check("plain: its peer closed", send_to(plain, NULL, "x"), -ECONNREFUSED);
    check("plain: and has none", send_to(plain, NULL, "x"), -ENOTCONN);
    check("plain: with no error", so_error(plain), 0);

    un_len = name(&un, DIR_ "/listener");
    check("stream: connects", connect(fresh, (void *) &un, un_len) < 0 ? -errno : 0, 0);
    getsockopt(fresh, SOL_SOCKET, SO_PEERCRED, &cred, &len);
    check("stream: whose the listener is", cred.pid, getpid());
    int s = accept(listener, NULL, NULL);
    check("stream: accepted", s >= 0 && write(fresh, "abc", 3) == 3 && read(s, (char[8]) {0}, 8) == 3, 1);
    printf("END\n");
    return 0;
}
