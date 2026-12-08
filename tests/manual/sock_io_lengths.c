// sock_io_lengths.c -- the lengths a program hands the socket calls are only
// lengths: an address length bounds what is copied back and nothing else, a
// negative one is EINVAL, and a data length far past what a socket can carry
// gets the answer Linux gives (EMSGSIZE for a message, the bytes that were
// there for a receive, all of a long stream write in however many calls).
// Every expectation here was measured on Linux 6.12 (x86_64).
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <unistd.h>
#include "test_common.h"

// far more than any socket carries, and still a range inside the address
// space (Linux refuses one that is not with EFAULT, before it looks further)
#define HUGE_LEN (sizeof(size_t) > 4 ? (size_t) 1 << 40 : (size_t) 1 << 30)

static void bad(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    printf("FAIL ");
    vprintf(fmt, ap);
    printf("\n");
    va_end(ap);
    failures_total++;
}

static int listener(struct sockaddr_in *sin) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    memset(sin, 0, sizeof(*sin));
    sin->sin_family = AF_INET;
    sin->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof(*sin);
    if (fd < 0 || bind(fd, (void *) sin, len) < 0 || listen(fd, 8) < 0 || getsockname(fd, (void *) sin, &len) < 0) {
        bad("listener setup: %s", strerror(errno));
        return -1;
    }
    return fd;
}

static int dial(const struct sockaddr_in *sin) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0 || connect(fd, (const void *) sin, sizeof(*sin)) < 0) {
        bad("connect: %s", strerror(errno));
        return -1;
    }
    return fd;
}

static void accept_lengths(void) {
    struct sockaddr_in sin;
    int ls = listener(&sin);
    if (ls < 0)
        return;

    // a short length: the family is all that fits, the rest of the buffer
    // is left alone, and the length that comes back is the address's own
    int c = dial(&sin);
    unsigned char buf[64];
    memset(buf, 0xa5, sizeof(buf));
    socklen_t len = 2;
    int a = accept(ls, (void *) buf, &len);
    sa_family_t fam;
    memcpy(&fam, buf, sizeof(fam));
    if (a < 0 || len != sizeof(struct sockaddr_in) || fam != AF_INET || buf[2] != 0xa5 || buf[15] != 0xa5)
        bad("accept with length 2: fd %d errno %d len %u family %d byte2 %#x", a, errno, (unsigned) len, fam, buf[2]);
    close(a); close(c);

    // length 0: nothing is written, the length is reported
    c = dial(&sin);
    memset(buf, 0xa5, sizeof(buf));
    len = 0;
    a = accept(ls, (void *) buf, &len);
    if (a < 0 || len != sizeof(struct sockaddr_in) || buf[0] != 0xa5)
        bad("accept with length 0: fd %d errno %d len %u byte0 %#x", a, errno, (unsigned) len, buf[0]);
    close(a); close(c);

    // a length far larger than any address: the address, and its length
    c = dial(&sin);
    static unsigned char big[1 << 16];
    len = sizeof(big);
    a = accept(ls, (void *) big, &len);
    struct sockaddr_in peer;
    memcpy(&peer, big, sizeof(peer));
    if (a < 0 || len != sizeof(struct sockaddr_in) || peer.sin_family != AF_INET ||
            peer.sin_addr.s_addr != htonl(INADDR_LOOPBACK))
        bad("accept with length 65536: fd %d errno %d len %u family %d", a, errno, (unsigned) len, peer.sin_family);
    close(a); close(c);

    // a negative length is EINVAL
    c = dial(&sin);
    len = (socklen_t) -1;
    errno = 0;
    a = accept(ls, (void *) buf, &len);
    if (a >= 0 || errno != EINVAL)
        bad("accept with length -1: fd %d errno %d, want EINVAL", a, errno);
    if (a >= 0)
        close(a);
    close(c);
    close(ls);
}

static int udp_pair(int *rx, struct sockaddr_in *to) {
    *rx = socket(AF_INET, SOCK_DGRAM, 0);
    int tx = socket(AF_INET, SOCK_DGRAM, 0);
    memset(to, 0, sizeof(*to));
    to->sin_family = AF_INET;
    to->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof(*to);
    if (*rx < 0 || tx < 0 || bind(*rx, (void *) to, len) < 0 || getsockname(*rx, (void *) to, &len) < 0) {
        bad("udp setup: %s", strerror(errno));
        return -1;
    }
    struct timeval tv = {.tv_sec = 5};
    setsockopt(*rx, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    return tx;
}

static void recvfrom_lengths(void) {
    int rx;
    struct sockaddr_in to;
    int tx = udp_pair(&rx, &to);
    if (tx < 0)
        return;
    char data[16];
    unsigned char buf[64];

    // short address length: truncated copy, true length reported
    sendto(tx, "hello", 5, 0, (void *) &to, sizeof(to));
    memset(buf, 0xa5, sizeof(buf));
    socklen_t len = 4;
    ssize_t n = recvfrom(rx, data, sizeof(data), 0, (void *) buf, &len);
    sa_family_t fam;
    memcpy(&fam, buf, sizeof(fam));
    if (n != 5 || len != sizeof(struct sockaddr_in) || fam != AF_INET || buf[4] != 0xa5)
        bad("recvfrom with length 4: n %zd errno %d len %u family %d byte4 %#x", n, errno, (unsigned) len, fam, buf[4]);

    // none at all: nothing written, the length reported
    sendto(tx, "hello", 5, 0, (void *) &to, sizeof(to));
    memset(buf, 0xa5, sizeof(buf));
    len = 0;
    n = recvfrom(rx, data, sizeof(data), 0, (void *) buf, &len);
    if (n != 5 || len != sizeof(struct sockaddr_in) || buf[0] != 0xa5)
        bad("recvfrom with length 0: n %zd errno %d len %u byte0 %#x", n, errno, (unsigned) len, buf[0]);

    // a large one
    sendto(tx, "hello", 5, 0, (void *) &to, sizeof(to));
    static unsigned char big[1 << 16];
    len = sizeof(big);
    n = recvfrom(rx, data, sizeof(data), 0, (void *) big, &len);
    if (n != 5 || len != sizeof(struct sockaddr_in))
        bad("recvfrom with length 65536: n %zd errno %d len %u", n, errno, (unsigned) len);

    // negative: EINVAL
    sendto(tx, "hello", 5, 0, (void *) &to, sizeof(to));
    len = (socklen_t) -1;
    errno = 0;
    n = recvfrom(rx, data, sizeof(data), 0, (void *) buf, &len);
    if (n >= 0 || errno != EINVAL)
        bad("recvfrom with length -1: n %zd errno %d, want EINVAL", n, errno);
    // (Linux has taken the datagram by then; drain whatever is left.)
    while (recv(rx, data, sizeof(data), MSG_DONTWAIT) >= 0)
        ;

    // no address wanted: the length is not looked at
    sendto(tx, "hello", 5, 0, (void *) &to, sizeof(to));
    len = (socklen_t) -1;
    n = recvfrom(rx, data, sizeof(data), 0, NULL, &len);
    if (n != 5)
        bad("recvfrom with no address and length -1: n %zd errno %d", n, errno);

    // a data length far past the datagram: the datagram. The raw call, so
    // the C library has no say about the size.
    sendto(tx, "hello", 5, 0, (void *) &to, sizeof(to));
    static char room[4096];
    n = syscall(SYS_recvfrom, rx, room, 0xffffffffUL, 0, NULL, NULL);
    if (n != 5 || memcmp(room, "hello", 5) != 0)
        bad("recvfrom with data length 0xffffffff: n %zd errno %d", n, errno);

    sendto(tx, "hello", 5, 0, (void *) &to, sizeof(to));
    struct iovec iov[2] = {{room, 3}, {room + 3, HUGE_LEN}};
    struct msghdr mh = {.msg_iov = iov, .msg_iovlen = 2};
    n = recvmsg(rx, &mh, 0);
    if (n != 5 || memcmp(room, "hello", 5) != 0)
        bad("recvmsg with a huge iovec: n %zd errno %d", n, errno);

    close(tx); close(rx);
}

static void message_too_long(void) {
    int rx;
    struct sockaddr_in to;
    int tx = udp_pair(&rx, &to);
    if (tx < 0)
        return;
    static char room[70000];

    errno = 0;
    ssize_t n = sendto(tx, room, sizeof(room), 0, (void *) &to, sizeof(to));
    if (n >= 0 || errno != EMSGSIZE)
        bad("UDP sendto of 70000: n %zd errno %d, want EMSGSIZE", n, errno);

    errno = 0;
    n = syscall(SYS_sendto, tx, room, 0xffffffffUL, 0, &to, (unsigned long) sizeof(to));
    if (n >= 0 || errno != EMSGSIZE)
        bad("UDP sendto of 0xffffffff: n %zd errno %d, want EMSGSIZE", n, errno);

    struct iovec iov[2] = {{room, 8}, {room, HUGE_LEN}};
    struct msghdr mh = {.msg_name = &to, .msg_namelen = sizeof(to), .msg_iov = iov, .msg_iovlen = 2};
    errno = 0;
    n = sendmsg(tx, &mh, 0);
    if (n >= 0 || errno != EMSGSIZE)
        bad("UDP sendmsg with a huge iovec: n %zd errno %d, want EMSGSIZE", n, errno);

    // and the socket still works
    char data[16];
    if (sendto(tx, "after", 5, 0, (void *) &to, sizeof(to)) != 5 || recv(rx, data, sizeof(data), 0) != 5)
        bad("UDP after the refusals: errno %d", errno);
    close(tx); close(rx);
}

// A long stream write arrives whole, in as many calls as it takes.
#define LONG_BYTES ((size_t) 40 << 20)
struct drain { int fd; size_t got; uint64_t sum; };
static void *drain_thread(void *arg) {
    struct drain *d = arg;
    static unsigned char buf[1 << 16];
    ssize_t n;
    while ((n = read(d->fd, buf, sizeof(buf))) > 0) {
        for (ssize_t i = 0; i < n; i++)
            d->sum += buf[i];
        d->got += (size_t) n;
    }
    return NULL;
}

static void long_stream(int use_sendmsg) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0) {
        bad("socketpair: %s", strerror(errno));
        return;
    }
    unsigned char *src = malloc(LONG_BYTES);
    if (src == NULL) {
        bad("no memory for the stream source");
        return;
    }
    uint64_t want = 0;
    for (size_t i = 0; i < LONG_BYTES; i++) {
        src[i] = (unsigned char) (i * 2654435761u >> 24);
        want += src[i];
    }
    struct drain d = {.fd = sv[1]};
    pthread_t t;
    pthread_create(&t, NULL, drain_thread, &d);
    size_t sent = 0;
    int calls = 0;
    while (sent < LONG_BYTES) {
        ssize_t n;
        if (use_sendmsg) {
            size_t left = LONG_BYTES - sent, half = left / 2;
            struct iovec iov[2] = {{src + sent, half}, {src + sent + half, left - half}};
            struct msghdr mh = {.msg_iov = iov, .msg_iovlen = 2};
            n = sendmsg(sv[0], &mh, 0);
        } else {
            n = send(sv[0], src + sent, LONG_BYTES - sent, 0);
        }
        if (n <= 0) {
            bad("long %s: returned %zd after %zu bytes, errno %d", use_sendmsg ? "sendmsg" : "send", n, sent, errno);
            break;
        }
        sent += (size_t) n;
        calls++;
    }
    close(sv[0]);
    pthread_join(t, NULL);
    close(sv[1]);
    if (d.got != LONG_BYTES || d.sum != want)
        bad("long %s: %zu of %zu bytes arrived in %d calls, sum %s", use_sendmsg ? "sendmsg" : "send",
              d.got, LONG_BYTES, calls, d.sum == want ? "right" : "wrong");
    test_logf("long %s: %d calls\n", use_sendmsg ? "sendmsg" : "send", calls);
    free(src);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    test_watchdog_secs(120);
    accept_lengths();
    recvfrom_lengths();
    message_too_long();
    long_stream(0);
    long_stream(1);
    return finish_suite("sock_io_lengths");
}
