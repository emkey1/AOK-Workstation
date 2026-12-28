// MSG_ERRQUEUE reads the errors a socket was sent and nothing else, and does not wait.
//
// With no error there it is EAGAIN, on a blocking socket too, whatever else could be
// read. AOK ignored the flag: it handed out the socket's data, which was then gone
// from the stream, or waited for some.
//
// Build: gcc -O2 -o socket_error_queue socket_error_queue.c
#define _GNU_SOURCE
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int failures;

static void empty(const char *family, const char *what, int fd, int flags) {
    char b[8];
    errno = 0;
    long r = recv(fd, b, sizeof(b), MSG_ERRQUEUE | flags);
    if (r != -1 || errno != EAGAIN) {
        printf("  FAIL: %s %s: recv: %ld %s\n", family, what, r, r < 0 ? strerror(errno) : "");
        failures++;
    }
    struct iovec v = {b, sizeof(b)};
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1};
    errno = 0;
    r = recvmsg(fd, &m, MSG_ERRQUEUE | flags);
    if (r != -1 || errno != EAGAIN) {
        printf("  FAIL: %s %s: recvmsg: %ld %s\n", family, what, r, r < 0 ? strerror(errno) : "");
        failures++;
    }
    m.msg_iov = (struct iovec *) 16;
    errno = 0;
    if (recvmsg(fd, &m, MSG_ERRQUEUE | flags) != -1 || errno != EFAULT) {
        printf("  FAIL: %s %s: recvmsg with a bad vector: %s\n", family, what, strerror(errno));
        failures++;
    }
}

static void check(int domain, const char *family) {
    int udp = socket(domain, SOCK_DGRAM, 0), listener = socket(domain, SOCK_STREAM, 0);
    if (udp < 0 || listener < 0)
        return;
    empty(family, "udp", udp, 0);
    empty(family, "udp, not to wait", udp, MSG_DONTWAIT);
    int on = 1;
    setsockopt(udp, domain == AF_INET ? IPPROTO_IP : IPPROTO_IPV6,
            domain == AF_INET ? IP_RECVERR : IPV6_RECVERR, &on, sizeof(on));
    empty(family, "udp that asked for errors", udp, 0);
    empty(family, "tcp, not connected", listener, 0);

    struct sockaddr_storage a = {.ss_family = domain};
    socklen_t len = domain == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
    if (domain == AF_INET)
        ((struct sockaddr_in *) &a)->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    else
        ((struct sockaddr_in6 *) &a)->sin6_addr = in6addr_loopback;
    if (bind(listener, (struct sockaddr *) &a, len) != 0 || listen(listener, 1) != 0 ||
            getsockname(listener, (struct sockaddr *) &a, &len) != 0)
        return;     // no such address here
    int client = socket(domain, SOCK_STREAM, 0);
    if (connect(client, (struct sockaddr *) &a, len) != 0)
        return;
    int server = accept(listener, NULL, NULL);
    empty(family, "tcp with nothing to read", client, 0);
    char b[8] = "";
    if (send(server, "abc", 3, 0) != 3 || poll(&(struct pollfd) {client, POLLIN, 0}, 1, 5000) != 1)
        failures++;
    empty(family, "tcp with data", client, 0);
    if (recv(client, b, sizeof(b), 0) != 3 || memcmp(b, "abc", 3) != 0) {
        printf("  FAIL: %s: the data is not there any more\n", family);
        failures++;
    }
    close(server);
    poll(&(struct pollfd) {client, POLLIN, 0}, 1, 5000);
    empty(family, "tcp at its end", client, 0);
    close(client);
    close(listener);
    close(udp);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    alarm(30);
    check(AF_INET, "IPv4");
    check(AF_INET6, "IPv6");
    // A Unix socket has no such queue, and takes no notice.
    int ends[2];
    char b[8];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, ends) != 0 || write(ends[1], "xyz", 3) != 3 ||
            recv(ends[0], b, sizeof(b), MSG_ERRQUEUE) != 3) {
        printf("  FAIL: a Unix socket's data was not read\n");
        failures++;
    }
    printf("socket_error_queue: %s\n", failures ? "FAIL" : "PASS");
    return failures != 0;
}
