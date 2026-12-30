// A packet from a machine that has no address yet, as a DHCP client's first are.
//
// What a UDP socket hears on a tap and a tun of packets from 0.0.0.0 and from an
// address, to each kind of address, on the machine's own network and in a private
// one; and the answers of a DHCP server, which reach a client that cannot be asked
// for its hardware address yet. Every answer is Linux 6.12's.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_tun.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <poll.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <unistd.h>

static int failures, tun, tap, sock;
static const char *where;
static struct ifreq ifr;
static char told[16] = "10.79.0.50";     // the address the client is to have
static uint8_t mac[6];
static const uint8_t client[6] = {2, 0, 0, 0x12, 0x34, 0x56};

// (Two of these at once on one Mac have the host's ports between them.)
static uint16_t port;

static void check(int ok, const char *what, const char *got) {
    if (!ok || getenv("VERBOSE") != NULL)
        printf("%s %s: %s: %s\n", ok ? "ok  " : "FAIL", where, what, got);
    failures += !ok;
}

static uint32_t addr(const char *text) {
    return inet_addr(text);
}

static uint16_t sum(const uint8_t *p, int n) {
    uint32_t s = 0;
    for (; n > 1; n -= 2, p += 2)
        s += (uint32_t) (p[0] << 8 | p[1]);
    while (s >> 16)
        s = (s & 0xffff) + (s >> 16);
    return (uint16_t) ~s;
}

static void put(uint32_t src, uint32_t dst, int sport, int dport, const void *data, int len) {
    uint8_t f[1500] = {0}, *ip = f + (tap ? 14 : 0), *u = ip + 20;
    if (tap) {
        const uint8_t *d = (const uint8_t *) &dst;
        if (d[0] == 255 || d[0] == 0 || d[3] == 255)
            memset(f, 255, 6);
        else if (d[0] == 224)
            memcpy(f, (uint8_t[]) {1, 0, 0x5e, d[1], d[2], d[3]}, 6);
        else
            memcpy(f, mac, 6);
        memcpy(f + 6, client, 6);
        f[12] = 8;
    }
    ip[0] = 0x45, ip[2] = (uint8_t) ((28 + len) >> 8), ip[3] = (uint8_t) (28 + len), ip[8] = 64, ip[9] = 17;
    memcpy(ip + 12, &src, 4), memcpy(ip + 16, &dst, 4);
    const uint16_t c = sum(ip, 20);
    ip[10] = (uint8_t) (c >> 8), ip[11] = (uint8_t) c;
    u[0] = (uint8_t) (sport >> 8), u[1] = (uint8_t) sport, u[2] = (uint8_t) (dport >> 8), u[3] = (uint8_t) dport;
    u[4] = (uint8_t) ((8 + len) >> 8), u[5] = (uint8_t) (8 + len);
    memcpy(u + 8, data, (size_t) len);
    len += 28 + (tap ? 14 : 0);
    if (write(tun, f, (size_t) len) != len)
        check(0, "write", strerror(errno));
}

// What the socket has within `ms`, as text, and who sent it.
static struct sockaddr_in from;
static char *heard(char *text, size_t size, int ms) {
    struct pollfd p = {.fd = sock, .events = POLLIN};
    char data[600], control[200], src[20], dst[20];
    struct iovec iov = {data, sizeof(data)};
    struct msghdr msg = {.msg_name = &from, .msg_namelen = sizeof(from), .msg_iov = &iov, .msg_iovlen = 1, .msg_control = control, .msg_controllen = sizeof(control)};
    if (poll(&p, 1, ms) != 1 || recvmsg(sock, &msg, 0) < 0)
        return strcpy(text, "-");
    struct in_pktinfo info = {0};
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c != NULL; c = CMSG_NXTHDR(&msg, c))
        if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_PKTINFO)
            memcpy(&info, CMSG_DATA(c), sizeof(info));
    char spec[20];
    inet_ntop(AF_INET, &from.sin_addr, src, sizeof(src));
    inet_ntop(AF_INET, &info.ipi_addr, dst, sizeof(dst));
    inet_ntop(AF_INET, &info.ipi_spec_dst, spec, sizeof(spec));
    snprintf(text, size, "%s:%d to %s, here %s%s", src, ntohs(from.sin_port), dst, spec,
            info.ipi_ifindex == (int) if_nametoindex(ifr.ifr_name) ? "" : ", another interface");
    return text;
}

static void device(int kind, const char *address) {
    tap = kind == IFF_TAP;
    tun = open("/dev/net/tun", O_RDWR | O_NONBLOCK);
    memset(&ifr, 0, sizeof(ifr));
    strcpy(ifr.ifr_name, tap ? "bc_tap%d" : "bc_tun%d");
    ifr.ifr_flags = (short) (kind | IFF_NO_PI);
    if (tun < 0 || ioctl(tun, TUNSETIFF, &ifr) < 0) {
        printf("tap_broadcast: SKIP: no tun here: %s\n", strerror(errno));
        exit(failures ? 1 : 77);
    }
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq r = ifr;
    struct sockaddr_in *in = (struct sockaddr_in *) &r.ifr_addr;
    if (address != NULL) {
        memset(in, 0, sizeof(*in));
        in->sin_family = AF_INET, in->sin_addr.s_addr = addr(address);
        ioctl(s, SIOCSIFADDR, &r);
        in->sin_addr.s_addr = addr("255.255.255.0");
        ioctl(s, SIOCSIFNETMASK, &r);
        in->sin_addr.s_addr = addr("10.79.0.255");
        ioctl(s, SIOCSIFBRDADDR, &r);
    }
    ioctl(s, SIOCGIFFLAGS, &r);
    r.ifr_flags |= IFF_UP;
    if (ioctl(s, SIOCSIFFLAGS, &r) < 0)
        check(0, "up", strerror(errno));
    if (tap && ioctl(s, SIOCGIFHWADDR, &r) == 0)
        memcpy(mac, r.ifr_hwaddr.sa_data, 6);
    close(s);
}

static void open_sock(const char *bound, int to_device) {
    const int one = 1;
    sock = socket(AF_INET, SOCK_DGRAM, 0);
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    setsockopt(sock, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one));
    setsockopt(sock, IPPROTO_IP, IP_PKTINFO, &one, sizeof(one));
    if (to_device && setsockopt(sock, SOL_SOCKET, SO_BINDTODEVICE, ifr.ifr_name, IFNAMSIZ) < 0)
        check(0, "SO_BINDTODEVICE", strerror(errno));
    struct sockaddr_in in = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = addr(bound)};
    if (bind(sock, (struct sockaddr *) &in, sizeof(in)) < 0)
        check(0, "bind", strerror(errno));
}

// What is for everybody may be from 0.0.0.0, and nothing else; an address is needed to
// hear of anybody who has one.
static void table(const char *bound, int to_device, int address) {
    static const char *const srcs[] = {"0.0.0.0", "10.79.0.2", "0.1.2.3", "255.255.255.255", "10.79.0.255", "224.0.0.9"};
    static const char *const dsts[] = {"255.255.255.255", "224.0.0.1", "0.0.0.0", "10.79.0.255", "10.79.0.1"};
    const int any = addr(bound) == 0;
    open_sock(bound, to_device);
    for (unsigned s = 0; s < 6; s++) {
        for (unsigned d = 0; d < 5; d++) {
            const int hears = (s == 0 ? d <= 2 : s == 1 && address && d != 2) && (any || strcmp(bound, dsts[d]) == 0);
            char what[200], got[120], want[120] = "-";
            if (hears)
                snprintf(want, sizeof(want), "%s:10068 to %s, here %s", srcs[s], dsts[d], address ? "10.79.0.1" : "0.0.0.0");
            put(addr(srcs[s]), addr(dsts[d]), 10068, port, "hello", 5);
            // (What it hears of comes at once, and what it does not, not at all.)
            heard(got, sizeof(got), hears ? 2000 : 15);
            snprintf(what, sizeof(what), "bound to %s%s, %s to %s: expected %s", bound, to_device ? " and the link" : "", srcs[s], dsts[d], want);
            check(strcmp(got, want) == 0, what, got);
        }
    }
    close(sock);
}

// The next UDP packet that leaves by the tap: whose hardware address it has, and from where to where.
static char *sent(char *text, size_t size) {
    struct pollfd p = {.fd = tun, .events = POLLIN};
    uint8_t f[2000];
    while (poll(&p, 1, 1000) == 1 && read(tun, f, sizeof(f)) >= 42) {
        // (Who has 10.79.0.2 is asked for a while yet, for the table before this.)
        if (f[12] == 8 && f[13] == 6 && f[41] == ntohl(addr(told)) % 256)
            return strcpy(text, "it asks who has the address");
        if (f[12] != 8 || f[13] != 0 || f[23] != 17)
            continue;
        snprintf(text, size, "%s, %d.%d.%d.%d to %d.%d.%d.%d", memcmp(f, client, 6) == 0 ? "the client" : (f[0] & 1) ? "everybody" : "another",
                f[26], f[27], f[28], f[29], f[30], f[31], f[32], f[33]);
        return text;
    }
    return strcpy(text, "-");
}

static long arp(unsigned long call, int flags, struct arpreq *req) {
    memset(req, 0, sizeof(*req));
    struct sockaddr_in *in = (struct sockaddr_in *) &req->arp_pa;
    in->sin_family = AF_INET, in->sin_addr.s_addr = addr(told);
    req->arp_flags = flags;
    memcpy(req->arp_ha.sa_data, client, 6);
    strcpy(req->arp_dev, ifr.ifr_name);
    errno = 0;
    return ioctl(sock, call, req) < 0 ? -errno : 0;
}

static void number(const char *what, long got, long want) {
    char text[100], both[160];
    snprintf(text, sizeof(text), "%ld", got);
    snprintf(both, sizeof(both), "%s (expected %ld)", what, want);
    check(got == want, both, text);
}

static void answers(void) {
    char got[120];
    struct arpreq req;
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(10068), .sin_addr.s_addr = addr("255.255.255.255")};
    open_sock("0.0.0.0", 1);
    char name[IFNAMSIZ] = "";
    socklen_t len = sizeof(name);
    getsockopt(sock, SOL_SOCKET, SO_BINDTODEVICE, name, &len);
    check(strcmp(name, ifr.ifr_name) == 0, "the link it is bound to", name);
    number("bound to no such link", setsockopt(sock, SOL_SOCKET, SO_BINDTODEVICE, "bc_none", 8) < 0 ? -errno : 0, -ENODEV);
    sendto(sock, "offer", 5, 0, (struct sockaddr *) &to, sizeof(to));
    check(strcmp(sent(got, sizeof(got)), "everybody, 10.79.0.1 to 255.255.255.255") == 0, "an answer to everybody", got);
    number("reading an address nobody told", arp(SIOCGARP, 0, &req), -ENXIO);
    number("forgetting one", arp(SIOCDARP, 0, &req), -ENXIO);
    number("telling it", arp(SIOCSARP, ATF_COM, &req), 0);
    number("reading it", arp(SIOCGARP, 0, &req), 0);
    number("what it is", memcmp(req.arp_ha.sa_data, client, 6), 0);
    number("its flags", req.arp_flags, ATF_COM);
    char want[80];
    snprintf(want, sizeof(want), "the client, 10.79.0.1 to %s", told);
    to.sin_addr.s_addr = addr(told);
    sendto(sock, "offer", 5, 0, (struct sockaddr *) &to, sizeof(to));
    check(strcmp(sent(got, sizeof(got)), want) == 0, "an answer to the address it is to have", got);
    number("telling it for good", arp(SIOCSARP, ATF_PERM | ATF_COM, &req), 0);
    arp(SIOCGARP, 0, &req);
    number("its flags then", req.arp_flags, ATF_COM | ATF_PERM);
    number("forgetting it", arp(SIOCDARP, 0, &req), 0);
    sendto(sock, "offer", 5, 0, (struct sockaddr *) &to, sizeof(to));
    check(strcmp(sent(got, sizeof(got)), "it asks who has the address") == 0, "one it does not know", got);
    close(sock);
}

// Two servers of one port, each with a link of its own.
static void beside(void) {
    char got[120];
    const int first = tun;
    open_sock("0.0.0.0", 1);
    const int here = sock, one = 1;
    int other = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in in = {.sin_family = AF_INET, .sin_port = htons(port)};
    setsockopt(other, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    number("the loopback for the other", setsockopt(other, SOL_SOCKET, SO_BINDTODEVICE, "lo", 3) < 0 ? -errno : 0, 0);
    number("and the same port", bind(other, (struct sockaddr *) &in, sizeof(in)) < 0 ? -errno : 0, 0);
    put(addr("0.0.0.0"), addr("255.255.255.255"), 10068, port, "hello", 5);
    check(strncmp(heard(got, sizeof(got), 2000), "0.0.0.0:10068", 13) == 0, "the one whose link it is hears it", got);
    sock = other;
    check(strcmp(heard(got, sizeof(got), 15), "-") == 0, "and the other does not", got);
    close(here), close(other);
    tun = first;
}

// With another link of the same subnet beside it, made after it: a hardware address was
// told to that one, and a tun has none to tell, which ended AOK.
static void twins(const char *own) {
    static char name[60];
    const char *was = where;
    const int first = tun, first_tap = tap;
    const struct ifreq first_ifr = ifr;
    uint8_t first_mac[6];
    memcpy(first_mac, mac, 6);
    for (int kind = 0; kind < 2; kind++) {
        device(kind == 0 ? IFF_TUN : IFF_TAP, "10.79.0.2");
        const int second = tun;
        tun = first, tap = first_tap, ifr = first_ifr;
        memcpy(mac, first_mac, 6);
        snprintf(name, sizeof(name), "%s tap beside a %s", own, kind == 0 ? "tun" : "tap");
        where = name;
        // (Linux remembers for a while that it has asked for the last.)
        snprintf(told, sizeof(told), "10.79.0.%d", 51 + kind);
        answers();
        close(second);
    }
    where = was;
    strcpy(told, "10.79.0.50");
}

// What comes by the loopback is from there, whoever a port stood for a moment before.
// (AOK has a port of the host's for each far end that it hears of, 64 at most, and took
// what a program sent from one that was given back for that far end's.)
static void strangers(void) {
    char got[120], want[60];
    open_sock("0.0.0.0", 0);
    for (int i = 0; i < 100; i++) {
        put(addr("10.79.0.2"), addr("10.79.0.1"), 11000 + i, port, "far", 3);
        snprintf(want, sizeof(want), "10.79.0.2:%d to 10.79.0.1, here 10.79.0.1", 11000 + i);
        heard(got, sizeof(got), 2000);
        check(strcmp(got, want) == 0, want, got);
    }
    int wrong = 0, tried = 0;
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    for (int p = 49152; p < 65536; p++) {
        struct sockaddr_in own = {.sin_family = AF_INET, .sin_port = htons((uint16_t) p), .sin_addr = to.sin_addr};
        int near = socket(AF_INET, SOCK_DGRAM, 0);
        if (bind(near, (struct sockaddr *) &own, sizeof(own)) == 0 && sendto(near, "near", 4, 0, (struct sockaddr *) &to, sizeof(to)) == 4) {
            tried++;
            heard(got, sizeof(got), 2000);
            wrong += from.sin_addr.s_addr != to.sin_addr.s_addr || from.sin_port != own.sin_port;
        }
        close(near);
    }
    close(sock);
    number("near ones taken for a far one", wrong, 0);
    check(tried > 1000, "near ones", "too few");
}

static void all(int own) {
    static char name[40];
    where = name;
    device(IFF_TAP, "10.79.0.1");
    snprintf(name, sizeof(name), "%s tap", own ? "own" : "private");
    table("0.0.0.0", 0, 1);
    table("0.0.0.0", 1, 1);
    table("10.79.0.1", 0, 1);
    table("255.255.255.255", 1, 1);
    table("10.79.0.255", 0, 1);
    answers();
    twins(own ? "own" : "private");
    beside();
    if (own)
        strangers();
    close(tun);
    device(IFF_TUN, "10.79.0.1");
    snprintf(name, sizeof(name), "%s tun", own ? "own" : "private");
    table("0.0.0.0", 0, 1);
    close(tun);
    device(IFF_TAP, NULL);
    snprintf(name, sizeof(name), "%s tap, no address", own ? "own" : "private");
    table("0.0.0.0", 0, 0);
    close(tun);
}

int main(void) {
    alarm(100);
    port = (uint16_t) (20000 + (getrandom(&port, sizeof(port), 0) == sizeof(port) ? port : getpid()) % 25000);
    setvbuf(stdout, NULL, _IOLBF, 0);
    all(1);
    if (unshare(CLONE_NEWNET) == 0)
        all(0);
    else
        printf("(no private network here: %s)\n", strerror(errno));
    printf(failures ? "tap_broadcast: FAIL failures=%d\n" : "tap_broadcast: PASS\n", failures);
    return failures != 0;
}
