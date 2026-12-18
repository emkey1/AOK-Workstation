// A connected ping socket gets its echo reply.
//
// A ping socket is SOCK_DGRAM with IPPROTO_ICMP (or IPPROTO_ICMPV6), and its
// address has port 0 because ICMP has no ports. connect() on a UDP socket to
// port 0 is something the host refuses and AOK stands in for, sending
// nothing afterwards (Linux sends to port 0, where nothing listens). That was
// applied to ping sockets too, so every echo request a connected one sent was
// dropped while send() said it had gone. SmallCLUE's ping connects: it lost
// every reply, to 127.0.0.1 as well.
//
// Checked, for 127.0.0.1 and for ::1:
//
//  - sendto() on an unconnected ping socket gets the echo reply (the control:
//    ping sockets work here at all);
//  - send() on a connected one gets it too, an echo reply with our sequence
//    number (Linux rewrites the id to the socket's port, so that is not
//    compared);
//  - a UDP socket connected to port 0 still says ENOTCONN to getpeername and
//    takes a send without complaint, as it did (the stand-in is kept there).
//
// SKIPs the ICMPv6 half where the host has no ::1.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netinet/icmp6.h>
#include <netinet/in.h>
#include <netinet/ip_icmp.h>
#include <stdbool.h>
#include <sys/socket.h>
#include <sys/time.h>
#include "test_common.h"

static unsigned short checksum(const void *data, size_t len) {
    const unsigned char *p = data;
    unsigned long sum = 0;
    for (; len > 1; len -= 2, p += 2)
        sum += (unsigned) (p[0] << 8 | p[1]);
    if (len)
        sum += (unsigned) (p[0] << 8);
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return htons((unsigned short) ~sum);
}

// One echo request with sequence `seq`, by sendto() or (connected) send();
// true if an echo reply with that sequence came back within two seconds.
static bool echo(int family, bool connected, unsigned short seq, char *why, size_t why_len) {
    int proto = family == AF_INET6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP;
    int fd = socket(family, SOCK_DGRAM, proto);
    if (fd < 0) {
        snprintf(why, why_len, "socket: %s", strerror(errno));
        return false;
    }
    struct timeval tv = {2, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_storage to = {0};
    socklen_t to_len;
    if (family == AF_INET6) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *) &to;
        sin6->sin6_family = AF_INET6;
        sin6->sin6_addr = in6addr_loopback;
        to_len = sizeof(*sin6);
    } else {
        struct sockaddr_in *sin = (struct sockaddr_in *) &to;
        sin->sin_family = AF_INET;
        sin->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        to_len = sizeof(*sin);
    }
    if (connected && connect(fd, (struct sockaddr *) &to, to_len) != 0) {
        snprintf(why, why_len, "connect: %s", strerror(errno));
        close(fd);
        return false;
    }

    unsigned char packet[64] = {0};
    for (size_t i = 8; i < sizeof(packet); i++)
        packet[i] = (unsigned char) i;
    if (family == AF_INET6) {
        struct icmp6_hdr *h = (struct icmp6_hdr *) packet;
        h->icmp6_type = ICMP6_ECHO_REQUEST;
        h->icmp6_id = htons(0x4153);
        h->icmp6_seq = htons(seq);
        // (The kernel fills an ICMPv6 checksum.)
    } else {
        struct icmphdr *h = (struct icmphdr *) packet;
        h->type = ICMP_ECHO;
        h->un.echo.id = htons(0x4153);
        h->un.echo.sequence = htons(seq);
        h->checksum = checksum(packet, sizeof(packet));
    }
    ssize_t n = connected ? send(fd, packet, sizeof(packet), 0)
                          : sendto(fd, packet, sizeof(packet), 0, (struct sockaddr *) &to, to_len);
    if (n != (ssize_t) sizeof(packet)) {
        snprintf(why, why_len, "send: %zd (%s)", n, n < 0 ? strerror(errno) : "short");
        close(fd);
        return false;
    }
    for (;;) {
        unsigned char reply[256];
        n = recv(fd, reply, sizeof(reply), 0);
        if (n < 0) {
            snprintf(why, why_len, "no reply: %s", strerror(errno));
            close(fd);
            return false;
        }
        // A Linux ping socket gives the ICMP message alone, with no IP header.
        if (family == AF_INET6) {
            struct icmp6_hdr *h = (struct icmp6_hdr *) reply;
            if (n >= (ssize_t) sizeof(*h) && h->icmp6_type == ICMP6_ECHO_REPLY && ntohs(h->icmp6_seq) == seq)
                break;
        } else {
            struct icmphdr *h = (struct icmphdr *) reply;
            if (n >= 8 && h->type == ICMP_ECHOREPLY && ntohs(h->un.echo.sequence) == seq)
                break;
        }
    }
    close(fd);
    return true;
}

static void check_family(int family, const char *name) {
    char why[128] = "";
    if (!echo(family, false, 1, why, sizeof(why))) {
        if (family == AF_INET6) {
            printf("  (%s: unconnected ping gets no reply here, %s: the ICMPv6 half is skipped)\n", name, why);
            return;
        }
        test_check(0, "%s: sendto on an unconnected ping socket: %s", name, why);
        return;
    }
    why[0] = '\0';
    test_check(echo(family, true, 2, why, sizeof(why)),
               "%s: send on a connected ping socket gets the echo reply (%s)", name, why);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    check_family(AF_INET, "127.0.0.1");
    check_family(AF_INET6, "::1");

    // UDP connected to port 0 keeps the stand-in's behaviour.
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    test_check(connect(u, (struct sockaddr *) &to, sizeof(to)) == 0,
               "UDP connect to 127.0.0.1 port 0");
    struct sockaddr_in peer;
    socklen_t peer_len = sizeof(peer);
    test_check_errno("getpeername of UDP connected to port 0",
                     getpeername(u, (struct sockaddr *) &peer, &peer_len), ENOTCONN);
    test_check_eq("send on UDP connected to port 0", send(u, "x", 1, 0), 1);
    close(u);
    return finish_suite("ping_socket_connect");
}
