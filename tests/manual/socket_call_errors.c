// What the socket calls say of a bad argument, and which of two errors comes first.
//
// Build: gcc -O2 -o socket_call_errors socket_call_errors.c
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>

static int failures;

static void expect(int line, const char *what, long got, int err, long want) {
    if (got < 0)
        got = -err;
    if (got == want)
        return;
    printf("  FAIL: line %d: %s: %ld (%s), not %ld\n", line, what, got, got < 0 ? strerror((int) -got) : "", want);
    failures++;
}
#define E(call, want) do { errno = 0; long r_ = (long) (call); int e_ = errno; expect(__LINE__, #call, r_, e_, want); } while (0)

int main(void) {
    alarm(60);
    signal(SIGPIPE, SIG_IGN);
    struct sockaddr_in any = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)}, name, odd;
    struct sockaddr_in6 any6 = {.sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
    struct sockaddr_un local = {.sun_family = AF_UNIX, .sun_path = "/tmp/sce.none"};
    struct sockaddr *to = (struct sockaddr *) &name, *in = (struct sockaddr *) &any,
                    *in6 = (struct sockaddr *) &any6, *un = (struct sockaddr *) &local, *strange = (struct sockaddr *) &odd;
    void *nowhere = (void *) 16;
    socklen_t len = sizeof(name), negative = (socklen_t) -1;
    char buf[32];

    unlink(local.sun_path);
    int lis = socket(AF_INET, SOCK_STREAM, 0), con = socket(AF_INET, SOCK_STREAM, 0),
        tcp = socket(AF_INET, SOCK_STREAM, 0), udp = socket(AF_INET, SOCK_DGRAM, 0),
        udp2 = socket(AF_INET, SOCK_DGRAM, 0), path = open("/tmp", O_PATH), pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0)
        return 1;
    E(bind(lis, in, sizeof(any)), 0);
    E(listen(lis, 1), 0);
    E(getsockname(lis, to, &len), 0);
    E(connect(con, to, len), 0);
    E(bind(udp2, in, sizeof(any)), 0);

    // A length is an int.
    E(getsockname(lis, (struct sockaddr *) buf, &negative), -EINVAL);
    E(getpeername(con, (struct sockaddr *) buf, &negative), -EINVAL);
    E(getsockname(pair[0], (struct sockaddr *) buf, &negative), -EINVAL);
    E(getpeername(pair[0], (struct sockaddr *) buf, &negative), -EINVAL);
    E(getpeername(tcp, (struct sockaddr *) buf, &negative), -ENOTCONN);
    E(sendto(udp, "x", 1, 0, to, negative), -EINVAL);
    E(sendto(con, "x", 1, 0, to, negative), -EINVAL);
    E(bind(tcp, in, negative), -EINVAL);
    E(connect(tcp, in, negative), -EINVAL);

    // A connected stream's address is read, though it is no use.
    E(sendto(con, "x", 1, 0, to, len), 1);
    E(sendto(con, "x", 1, 0, nowhere, len), -EFAULT);
    E(sendto(con, "x", 1, 0, to, 3), 1);
    E(sendto(con, "x", 1, 0, un, sizeof(local)), 1);
    // One that never was connected is EPIPE, and not a missing destination's error.
    E(sendto(tcp, "x", 1, 0, NULL, 0), -EPIPE);
    E(sendto(tcp, "x", 1, 0, to, len), -EPIPE);
    E(sendto(tcp, "x", 1, MSG_NOSIGNAL, to, len), -EPIPE);
    E(send(tcp, "x", 1, 0), -EPIPE);
    E(write(tcp, "x", 1), -EPIPE);

    // Another family's address.
    odd = any;
    odd.sin_family = 47;
    E(bind(tcp, strange, sizeof(odd)), -EAFNOSUPPORT);
    E(bind(tcp, un, sizeof(local)), -EAFNOSUPPORT);
    E(bind(tcp, in6, sizeof(any6)), -EAFNOSUPPORT);
    E(bind(udp, un, sizeof(local)), -EAFNOSUPPORT);
    E(connect(tcp, strange, sizeof(odd)), -EAFNOSUPPORT);
    E(connect(tcp, un, sizeof(local)), -EAFNOSUPPORT);
    E(connect(tcp, in6, sizeof(any6)), -EAFNOSUPPORT);
    E(connect(udp, strange, sizeof(odd)), -EAFNOSUPPORT);
    E(connect(udp, un, sizeof(local)), -EAFNOSUPPORT);
    E(connect(udp, in6, sizeof(any6)), -EAFNOSUPPORT);
    E(sendto(udp, "x", 1, 0, strange, sizeof(odd)), -EAFNOSUPPORT);
    E(sendto(udp, "x", 1, 0, un, sizeof(local)), -EAFNOSUPPORT);
    E(sendto(udp, "x", 1, 0, in6, sizeof(any6)), -EAFNOSUPPORT);
    E(bind(tcp, un, 3), -EINVAL);
    E(connect(tcp, strange, 3), -EINVAL);
    E(access(local.sun_path, F_OK), -ENOENT);

    // Reading from a unix socket nothing is connected to.
    char byte;
    int stream = socket(AF_UNIX, SOCK_STREAM, 0), packets = socket(AF_UNIX, SOCK_SEQPACKET, 0);
    struct iovec one = {&byte, 1};
    struct msghdr message = {.msg_iov = &one, .msg_iovlen = 1};
    E(read(stream, &byte, 1), -EINVAL);
    E(recv(stream, &byte, 1, 0), -EINVAL);
    E(recvmsg(stream, &message, 0), -EINVAL);
    E(send(stream, "x", 1, 0), -ENOTCONN);
    E(read(packets, &byte, 1), -ENOTCONN);
    E(recv(packets, &byte, 1, 0), -ENOTCONN);

    // O_PATH is not an open file, of a socket or of anything.
    E(accept(path, NULL, NULL), -EBADF);
    E(bind(path, in, sizeof(any)), -EBADF);
    E(connect(path, in, sizeof(any)), -EBADF);
    E(listen(path, 1), -EBADF);
    E(getsockname(path, to, &len), -EBADF);
    E(send(path, "x", 1, 0), -EBADF);
    E(shutdown(path, SHUT_RD), -EBADF);
    E(accept(0, NULL, NULL), -ENOTSOCK);

    printf("socket_call_errors: %s\n", failures ? "FAIL" : "PASS");
    return failures != 0;
}
