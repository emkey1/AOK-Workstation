// shutdown(2) on a local socket always succeeds: a second time, with the other
// end closed, or before there was one. runc shuts down its end of a pair the
// container's first process may have closed, and gave up when that was ENOTCONN.
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <unistd.h>

static int fails;
#define CHECK(ok, ...) do { int ok_ = (ok); if (!ok_) fails++; printf(ok_ ? "ok    " : "FAIL  "); \
    printf(__VA_ARGS__); printf("\n"); fflush(stdout); } while (0)

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    const struct { int type; const char *name; } kinds[] =
        {{SOCK_STREAM, "stream"}, {SOCK_SEQPACKET, "seqpacket"}, {SOCK_DGRAM, "datagram"}};
    for (int k = 0; k < 3; k++) {
        const char *name = kinds[k].name;
        for (int how = SHUT_RD; how <= SHUT_RDWR; how++) {
            int s[2];
            char buf[8];
            if (socketpair(AF_UNIX, kinds[k].type, 0, s) < 0)
                return 1;
            CHECK(shutdown(s[0], how) == 0, "%s %d: once", name, how);
            CHECK(shutdown(s[0], how) == 0, "%s %d: twice", name, how);
            close(s[1]);
            CHECK(shutdown(s[0], how) == 0, "%s %d: with the other end gone", name, how);
            close(s[0]);

            socketpair(AF_UNIX, kinds[k].type, 0, s);
            if (write(s[1], "abc", 3) != 3)
                fails++;
            close(s[1]);
            CHECK(shutdown(s[0], how) == 0, "%s %d: the first time after it has gone", name, how);
            CHECK(recv(s[0], buf, sizeof(buf), MSG_DONTWAIT) == 3, "%s %d: what it sent is still there", name, how);
            CHECK(send(s[0], "x", 1, 0) < 0, "%s %d: and nothing goes to it", name, how);
            close(s[0]);

            int one = socket(AF_UNIX, kinds[k].type, 0);
            CHECK(shutdown(one, how) == 0, "%s %d: with none yet", name, how);
            close(one);
        }
        int s[2];
        socketpair(AF_UNIX, kinds[k].type, 0, s);
        CHECK(shutdown(s[0], 3) < 0 && errno == EINVAL, "%s: a fourth way is EINVAL", name);
        close(s[0]), close(s[1]);
    }
    int tcp = socket(AF_INET, SOCK_STREAM, 0);
    if (tcp >= 0)
        CHECK(shutdown(tcp, SHUT_WR) < 0 && errno == ENOTCONN, "TCP still says there is no other end");
    printf("unix_shutdown_gone: %s\n", fails ? "FAIL" : "PASS");
    return fails != 0;
}
