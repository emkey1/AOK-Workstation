// tcp_cork.c -- what TCP holds back goes out when TCP_CORK is taken off, or
// TCP_NODELAY is set.
//
// Darwin's TCP_NOPUSH holds back as TCP_CORK does, and keeps holding after it is
// taken off, for five seconds. nginx with `sendfile on; tcp_nopush on;` (its usual
// configuration) corks each answer: every file came five seconds late.
//
// Passes on Linux 6.12, 64 and 32 bit.
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define HEAD 200
#define BODY 30000

static int failures, q;
static struct sockaddr_in at = {.sin_family = AF_INET};

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double) t.tv_sec + (double) t.tv_nsec / 1e9;
}

static int set(int s, int option, int value) {
    return setsockopt(s, IPPROTO_TCP, option, &value, sizeof(value));
}

static int get(int s, int option) {
    int value = -1;
    socklen_t len = sizeof(value);
    getsockopt(s, IPPROTO_TCP, option, &value, &len);
    return value;
}

enum { UNCORK, NODELAY, UNCORK_AFTER_FILE, CLOSE };

// All of an answer, sent corked, has to have come well before five seconds.
static void answer(const char *what, int how) {
    static char b[HEAD + BODY];
    int c = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(c, (struct sockaddr *) &at, sizeof(at)) < 0)
        perror("connect");
    int s = accept(q, NULL, NULL);
    if (set(s, TCP_CORK, 1) < 0)
        perror("TCP_CORK");
    memset(b, 'h', HEAD);
    ssize_t sent = write(s, b, HEAD);
    memset(b, 'b', BODY);
    if (how == UNCORK_AFTER_FILE) {
        FILE *f = tmpfile();
        fwrite(b, 1, BODY, f);
        fflush(f);
        off_t from = 0;
        sent += sendfile(s, fileno(f), &from, BODY);
        fclose(f);
    } else {
        sent += write(s, b, BODY);
    }
    double t = now();
    if (how == NODELAY) {
        set(s, TCP_NODELAY, 1);
        if (get(s, TCP_CORK) != 1) {
            printf("%s: the cork is still in: got %d, want 1\n", what, get(s, TCP_CORK));
            failures++;
        }
    } else if (how != CLOSE) {
        set(s, TCP_CORK, 0);
        if (get(s, TCP_CORK) != 0) {
            printf("%s: the cork is out: got %d, want 0\n", what, get(s, TCP_CORK));
            failures++;
        }
    } else {
        close(s);
    }
    ssize_t got = 0, n;
    int wrong = 0;
    struct pollfd p = {.fd = c, .events = POLLIN};
    while (got < HEAD + BODY && poll(&p, 1, 7000) > 0 && (n = read(c, b, sizeof(b))) > 0) {
        for (ssize_t i = 0; i < n; i++)
            wrong += b[i] != (got + i < HEAD ? 'h' : 'b');
        got += n;
    }
    t = now() - t;
    if (sent != HEAD + BODY || got != sent || wrong != 0 || t > 2.5) {
        printf("%s: sent %zd, got %zd (%d wrong) after %.2f s, want all of %d within 2.5\n",
               what, sent, got, wrong, t, HEAD + BODY);
        failures++;
    }
    if (how != CLOSE)
        close(s);
    close(c);
}

int main(void) {
    alarm(60);
    socklen_t len = sizeof(at);
    at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    q = socket(AF_INET, SOCK_STREAM, 0);
    bind(q, (struct sockaddr *) &at, len);
    getsockname(q, (struct sockaddr *) &at, &len);
    listen(q, 5);
    answer("TCP_CORK taken off", UNCORK);
    answer("TCP_CORK taken off after sendfile", UNCORK_AFTER_FILE);
    answer("TCP_NODELAY set while corked", NODELAY);
    answer("closed while corked", CLOSE);

    // Neither has anything to send on a socket with no connection, or one that
    // is over, and neither is an error there.
    int s = socket(AF_INET, SOCK_STREAM, 0);
    for (int i = 0; i < 2; i++) {
        errno = 0;
        if (set(i ? q : s, TCP_CORK, 1) < 0 || set(i ? q : s, TCP_CORK, 0) < 0 || set(i ? q : s, TCP_NODELAY, 1) < 0) {
            printf("%s: %s\n", i ? "on a listening socket" : "on an unconnected socket", strerror(errno));
            failures++;
        }
        int error = -1;
        len = sizeof(error);
        getsockopt(i ? q : s, SOL_SOCKET, SO_ERROR, &error, &len);
        if (error != 0) {
            printf("SO_ERROR after it: got %d, want 0\n", error);
            failures++;
        }
    }
    close(s);
    printf("tcp_cork: %s\n", failures == 0 ? "PASS" : "FAIL");
    return failures != 0;
}
