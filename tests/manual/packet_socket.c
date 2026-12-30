// Packet sockets (AF_PACKET), and datagrams to everybody on a link.
//
// What a DHCP client, arping and a capture do: hear and send whole frames on a tap, on
// the loopback, and across a bridge that joins two network namespaces; who hears a UDP
// broadcast there; and sockets that share a port. Every answer is Linux 6.12's.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_link.h>
#include <linux/if_packet.h>
#include <linux/if_tun.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define PROTO 0x88b5
#define STAMP 0x8906            // SIOCGSTAMP

static int failures;

static void is(const char *what, long got, long want) {
    if (got != want || getenv("VERBOSE") != NULL)
        printf("%s %s: %ld%s%ld\n", got == want ? "ok  " : "FAIL", what, got, got == want ? " = " : ", not ", want);
    failures += got != want;
}

static void same(const char *what, const char *got, const char *want) {
    const int ok = strcmp(got, want) == 0;
    if (!ok || getenv("VERBOSE") != NULL)
        printf("%s %s: \"%s\"%s%s%s\n", ok ? "ok  " : "FAIL", what, got, ok ? "" : ", not \"", ok ? "" : want, ok ? "" : "\"");
    failures += !ok;
}

static int result(long r) {
    return r < 0 ? -errno : (int) r;
}

// ---- a little rtnetlink ----

static struct { struct nlmsghdr head; char body[1000]; } req;

static void *req_start(int type, int flags, size_t body) {
    memset(&req, 0, sizeof(req));
    req.head = (struct nlmsghdr) {.nlmsg_len = NLMSG_LENGTH(body), .nlmsg_type = (uint16_t) type,
        .nlmsg_flags = (uint16_t) (NLM_F_REQUEST | NLM_F_ACK | flags), .nlmsg_seq = 1};
    return req.body;
}

static struct rtattr *attr(int type, const void *data, size_t len) {
    struct rtattr *a = (struct rtattr *) (void *) ((char *) &req + NLMSG_ALIGN(req.head.nlmsg_len));
    a->rta_type = (uint16_t) type;
    a->rta_len = (uint16_t) RTA_LENGTH(len);
    if (len != 0)
        memcpy(RTA_DATA(a), data, len);
    req.head.nlmsg_len = (uint32_t) (NLMSG_ALIGN(req.head.nlmsg_len) + RTA_ALIGN(a->rta_len));
    return a;
}

static void attr_end(struct rtattr *a) {
    a->rta_len = (uint16_t) ((char *) &req + req.head.nlmsg_len - (char *) a);
}

static void ask(const char *what) {
    char reply[4096];
    int s = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    if (send(s, &req, req.head.nlmsg_len, 0) < 0 || recv(s, reply, sizeof(reply), 0) < (ssize_t) sizeof(struct nlmsghdr))
        perror(what);
    const int err = ((struct nlmsgerr *) NLMSG_DATA(reply))->error;
    close(s);
    if (err != 0) {
        printf("FAIL %s: %s\n", what, strerror(-err));
        exit(1);
    }
}

static void link_new(const char *name, const char *kind, const char *peer, int peer_ns) {
    req_start(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, sizeof(struct ifinfomsg));
    attr(IFLA_IFNAME, name, strlen(name) + 1);
    struct rtattr *info = attr(IFLA_LINKINFO, NULL, 0);
    attr(IFLA_INFO_KIND, kind, strlen(kind) + 1);
    if (peer != NULL) {
        struct rtattr *data = attr(IFLA_INFO_DATA, NULL, 0), *other = attr(1 /* VETH_INFO_PEER */, NULL, 0);
        req.head.nlmsg_len += (uint32_t) NLMSG_ALIGN(sizeof(struct ifinfomsg));
        attr(IFLA_IFNAME, peer, strlen(peer) + 1);
        attr(IFLA_NET_NS_FD, &peer_ns, sizeof(peer_ns));
        attr_end(other);
        attr_end(data);
    }
    attr_end(info);
    ask(name);
}

static void link_set(const char *name, const char *master, const uint8_t *mac, const char *address) {
    if (address != NULL) {
        struct ifaddrmsg *a = req_start(RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL, sizeof(*a));
        struct in_addr in, all;
        inet_pton(AF_INET, address, &in);
        all.s_addr = in.s_addr | htonl(255);
        *a = (struct ifaddrmsg) {.ifa_family = AF_INET, .ifa_prefixlen = 24, .ifa_index = if_nametoindex(name)};
        attr(IFA_LOCAL, &in, sizeof(in));
        attr(IFA_ADDRESS, &in, sizeof(in));
        attr(IFA_BROADCAST, &all, sizeof(all));
        ask("address");
    }
    struct ifinfomsg *i = req_start(RTM_NEWLINK, 0, sizeof(*i));
    *i = (struct ifinfomsg) {.ifi_index = (int) if_nametoindex(name), .ifi_flags = IFF_UP, .ifi_change = IFF_UP};
    if (master != NULL)
        attr(IFLA_MASTER, &(uint32_t) {if_nametoindex(master)}, sizeof(uint32_t));
    if (mac != NULL)
        attr(IFLA_ADDRESS, mac, 6);
    ask("up");
}

// ---- sockets ----

static int packet(const char *dev, int type, int proto) {
    int s = socket(AF_PACKET, type, htons((uint16_t) proto));
    struct sockaddr_ll at = {.sll_family = AF_PACKET, .sll_protocol = htons((uint16_t) proto), .sll_ifindex = dev != NULL ? (int) if_nametoindex(dev) : 0};
    is("bound to a link", result(bind(s, (void *) &at, sizeof(at))), 0);
    return s;
}

static int udp(const char *at, int port, const char *dev, int reuse) {
    int s = socket(AF_INET, SOCK_DGRAM, 0), one = 1;
    if (reuse)
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    setsockopt(s, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one));
    if (dev != NULL)
        is("kept to a link", result(setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, dev, (socklen_t) strlen(dev))), 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons((uint16_t) port)};
    inet_pton(AF_INET, at, &a.sin_addr);
    is(at, result(bind(s, (void *) &a, sizeof(a))), 0);
    return s;
}

static int udp_to(int s, const char *to, int port, const char *text) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons((uint16_t) port)};
    inet_pton(AF_INET, to, &a.sin_addr);
    return result(sendto(s, text, strlen(text), 0, (void *) &a, sizeof(a)));
}

static int ready(int s, int ms) {
    struct pollfd p = {.fd = s, .events = POLLIN};
    return poll(&p, 1, ms) > 0 ? p.revents : 0;
}

// Each packet there is, as its length, protocol and type; without what the system itself
// says on a link (ARP, IGMP and IPv6), unless it is ARP that is asked for.
static const char *heard(int s, int wait, int arp) {
    static char text[400];
    uint8_t b[2000];
    struct sockaddr_ll from = {0};
    size_t at = 0;
    text[0] = '\0';
    while (at < sizeof(text) - 40 && ready(s, at == 0 ? wait : 0) != 0) {
        socklen_t n = sizeof(from);
        const ssize_t got = recvfrom(s, b, sizeof(b), MSG_DONTWAIT, (void *) &from, &n);
        const int proto = ntohs(from.sll_protocol);
        if (got < 0)
            break;
        if (got > 23 && b[12] == 8 && b[13] == 0 && b[23] == IPPROTO_IGMP)
            continue;
        if (proto != 0x86dd && (proto == 0x0806) == arp)
            at += (size_t) snprintf(text + at, sizeof(text) - at, "%s%zd %04x %d", at == 0 ? "" : ", ", got, proto, from.sll_pkttype);
    }
    return text;
}

static const char *datagrams(int s) {
    static char text[200];
    size_t at = 0;
    ssize_t n;
    text[0] = '\0';
    while (at < 100 && (n = recv(s, text + at, 50, MSG_DONTWAIT)) >= 0) {
        at += (size_t) n;
        text[at++] = ' ';
        text[at] = '\0';
    }
    return text;
}

// ---- alone ----

static void calls(void) {
    is("stream", result(socket(AF_PACKET, SOCK_STREAM, 0)), -ESOCKTNOSUPPORT);
    is("seqpacket", result(socket(AF_PACKET, SOCK_SEQPACKET, 0)), -ESOCKTNOSUPPORT);
    is("no type", result(socket(AF_PACKET, 99, 0)), -EINVAL);
    int s = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL)), v;
    struct sockaddr_ll a = {.sll_family = AF_INET};
    socklen_t n = sizeof(a);
    is("getpeername", result(getpeername(s, (void *) &a, &n)), -EOPNOTSUPP);
    is("connect", result(connect(s, (void *) &a, sizeof(a))), -EOPNOTSUPP);
    is("listen", result(listen(s, 1)), -EOPNOTSUPP);
    is("accept", result(accept(s, NULL, NULL)), -EOPNOTSUPP);
    is("shutdown", result(shutdown(s, SHUT_RDWR)), -EOPNOTSUPP);
    is("bind, another family", result(bind(s, (void *) &a, sizeof(a))), -EINVAL);
    a.sll_family = AF_PACKET;
    is("bind, short", result(bind(s, (void *) &a, 11)), -EINVAL);
    a.sll_ifindex = 999;
    is("bind, no link", result(bind(s, (void *) &a, sizeof(a))), -ENODEV);
    n = sizeof(v);
    getsockopt(s, SOL_SOCKET, SO_RCVBUF, &v, &n);
    is("SO_RCVBUF", v, 212992);
    is("no stamp", result(ioctl(s, STAMP, &(long[2]) {0})), -ENOENT);
    // One bound to a link that is down is told so.
    link_new("down0", "veth", "down1", open("/proc/self/ns/net", O_RDONLY));
    a.sll_ifindex = (int) if_nametoindex("down0");
    is("bind, down", result(bind(s, (void *) &a, sizeof(a))), 0);
    is("down, poll", ready(s, 0) & POLLERR, POLLERR);
    getsockopt(s, SOL_SOCKET, SO_ERROR, &v, &n);
    is("down, SO_ERROR", v, ENETDOWN);
    is("down, sent", result(sendto(s, &a, 20, 0, (void *) &a, sizeof(a))), -ENETDOWN);
    close(s);
}

static void on_tap(void) {
    static const uint8_t mac[6] = {2, 0, 0, 0, 0, 1};
    int tap = open("/dev/net/tun", O_RDWR | O_NONBLOCK), one = 1;
    struct ifreq r = {.ifr_name = "pk0", .ifr_flags = IFF_TAP | IFF_NO_PI};
    if (tap < 0 || ioctl(tap, TUNSETIFF, &r) < 0) {
        perror("/dev/net/tun");
        exit(1);
    }
    link_set("pk0", NULL, mac, NULL);
    int raw = packet("pk0", SOCK_RAW, PROTO), dgram = packet("pk0", SOCK_DGRAM, PROTO), all = packet("pk0", SOCK_RAW, ETH_P_ALL);
    int none = packet("pk0", SOCK_RAW, 0);
    struct sockaddr_ll a;
    socklen_t n = sizeof(a);
    getsockname(raw, (void *) &a, &n);
    is("name, length", n, 18);
    is("name, kind", a.sll_hatype, 1);
    is("name, address", a.sll_addr[5], 1);

    // From outside: for everybody, for another, for a group, for this one.
    uint8_t f[60] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 0, 0, 0, 0, 9, PROTO >> 8, PROTO & 255, 'm'}, b[2000];
    is("written", write(tap, f, 60), 60);
    memcpy(f, (uint8_t[]) {2, 0, 0, 0, 0, 7}, 6);
    is("written", write(tap, f, 60), 60);
    f[0] = 1;
    is("written", write(tap, f, 60), 60);
    memcpy(f, mac, 6);
    is("written", write(tap, f, 60), 60);
    ready(raw, 1000);
    ioctl(raw, FIONREAD, &one);
    is("FIONREAD", one, 60);
    same("raw", heard(raw, 0, 0), "60 88b5 1, 60 88b5 3, 60 88b5 2, 60 88b5 0");
    same("dgram", heard(dgram, 0, 0), "46 88b5 1, 46 88b5 3, 46 88b5 2, 46 88b5 0");
    same("all", heard(all, 0, 0), "60 88b5 1, 60 88b5 3, 60 88b5 2, 60 88b5 0");
    same("protocol 0", heard(none, 0, 0), "");
    struct timeval when = {0};
    is("stamp", result(ioctl(raw, STAMP, &when)), 0);
    is("stamp is now", labs((long) (when.tv_sec - time(NULL))) < 5, 1);

    // Sent: seen by the others that hear everything, as leaving.
    is("send", result(send(raw, f, 60, 0)), 60);
    is("send, no head", result(send(raw, f, 13, 0)), -EINVAL);
    is("send, a head alone", result(send(raw, f, 14, 0)), 14);
    is("send, too long", result(send(raw, b, 1515, 0)), -EMSGSIZE);
    struct sockaddr_ll to = {.sll_family = AF_PACKET, .sll_protocol = htons(PROTO), .sll_ifindex = (int) if_nametoindex("pk0"),
        .sll_halen = 6, .sll_addr = {2, 0, 0, 0, 0, 9}};
    is("sendto", result(sendto(dgram, "hello", 5, 0, (void *) &to, sizeof(to))), 5);
    is("sendto, short", result(sendto(dgram, "hello", 5, 0, (void *) &to, 12)), -EINVAL);
    to.sll_ifindex = 999;
    is("sendto, no link", result(sendto(dgram, "hello", 5, 0, (void *) &to, sizeof(to))), -ENXIO);
    same("what the others see", heard(all, 0, 0), "60 88b5 4, 14 88b5 4, 19 88b5 4");
    same("one protocol alone hears no sending", heard(raw, 0, 0), "");
    int got = 0;
    for (long len; ready(tap, 200) != 0 && (len = read(tap, b, sizeof(b))) > 0; )
        if (b[12] == PROTO >> 8 && b[13] == (PROTO & 255)) {
            got++;
            if (len == 19)
                is("the head it is given", b[5] == 9 && b[11] == 1 && memcmp(b + 14, "hello", 5) == 0, 1);
        }
    is("on the wire", got, 3);
    one = 1;
    is("ignore outgoing", result(setsockopt(all, SOL_PACKET, 23, &one, sizeof(one))), 0);
    send(raw, f, 60, 0);
    same("ignored", heard(all, 0, 0), "");

    // A filter that takes 20 bytes of those that have an 'x', and what else is told.
    struct sock_filter ops[] = {
        BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 14), BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 'x', 0, 1), BPF_STMT(BPF_RET | BPF_K, 20), BPF_STMT(BPF_RET | BPF_K, 0),
    };
    struct sock_fprog program = {.len = 4, .filter = ops};
    struct tpacket_stats st;
    n = sizeof(st);
    getsockopt(raw, SOL_PACKET, PACKET_STATISTICS, &st, &n);
    is("packets", st.tp_packets, 4);
    is("filter", result(setsockopt(raw, SOL_SOCKET, SO_ATTACH_FILTER, &program, sizeof(program))), 0);
    is("auxdata", result(setsockopt(raw, SOL_PACKET, PACKET_AUXDATA, &one, sizeof(one))), 0);
    is("written", write(tap, f, 60), 60);
    f[14] = 'x';
    is("written", write(tap, f, 60), 60);
    ready(raw, 1000);
    union { struct cmsghdr head; char room[200]; } control;
    struct iovec iov = {b, 10};
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = &control, .msg_controllen = sizeof(control)};
    is("cut", result(recvmsg(raw, &msg, MSG_DONTWAIT | MSG_TRUNC)), 20);
    is("cut, told", msg.msg_flags & MSG_TRUNC, MSG_TRUNC);
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    is("aux", c != NULL && c->cmsg_level == SOL_PACKET && c->cmsg_type == PACKET_AUXDATA, 1);
    if (c != NULL) {
        struct tpacket_auxdata aux;
        memcpy(&aux, CMSG_DATA(c), sizeof(aux));
        is("aux, whole", aux.tp_len, 60);
        is("aux, kept", aux.tp_snaplen, 20);
        is("aux, net", aux.tp_net, 14);
    }
    is("the other passed over", result(recv(raw, b, 10, MSG_DONTWAIT)), -EAGAIN);
    program.len = 0;
    is("no filter at all", result(setsockopt(raw, SOL_SOCKET, SO_ATTACH_FILTER, &program, sizeof(program))), -EINVAL);
    is("filter off", result(setsockopt(raw, SOL_SOCKET, SO_DETACH_FILTER, &one, sizeof(one))), 0);
    is("filter off again", result(setsockopt(raw, SOL_SOCKET, SO_DETACH_FILTER, &one, sizeof(one))), -ENOENT);

    // /proc/net/packet has each of them.
    FILE *file = fopen("/proc/self/net/packet", "r");
    char line[200];
    int lines = 0, protocols = 0;
    while (file != NULL && fgets(line, sizeof(line), file) != NULL) {
        unsigned refs, type, protocol;
        lines++;
        if (sscanf(line, "%*s %u %u %x", &refs, &type, &protocol) == 3)
            protocols += protocol == PROTO;
    }
    is("/proc/net/packet", lines, 5);
    is("/proc/net/packet, protocols", protocols, 2);
    if (file != NULL)
        fclose(file);
    close(raw);
    close(dgram);
    close(all);
    close(none);
    close(tap);
}

static void on_loopback(void) {
    link_set("lo", NULL, NULL, NULL);
    int all = packet("lo", SOCK_RAW, ETH_P_ALL), s = udp("127.0.0.1", 6700, NULL, 0), u = udp("127.0.0.1", 0, NULL, 0);
    is("on lo", udp_to(u, "127.0.0.1", 6700, "abc"), 3);
    same("lo, seen", heard(all, 1000, 0), "45 0800 4, 45 0800 0");
    same("lo, there", datagrams(s), "abc ");
    is("on lo, by sendmsg", result(sendmsg(u, &(struct msghdr) {
        .msg_name = &(struct sockaddr_in) {.sin_family = AF_INET, .sin_port = htons(6700), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)},
        .msg_namelen = sizeof(struct sockaddr_in), .msg_iov = &(struct iovec) {(char[]) {"abcd"}, 4}, .msg_iovlen = 1}, 0)), 4);
    same("lo, seen", heard(all, 1000, 0), "46 0800 4, 46 0800 0");
    same("lo, there", datagrams(s), "abcd ");
    // To nobody: that is said by ICMP.
    is("on lo, to nobody", udp_to(u, "127.0.0.1", 6701, "abc"), 3);
    same("lo, refused", heard(all, 1000, 0), "45 0800 4, 45 0800 0, 73 0800 4, 73 0800 0");
    close(all);
    close(s);
    close(u);
}

// ---- across a bridge ----

// The three namespaces: A has the bridge pkbr (10.9.0.1) and its ports pka1 and pka2, whose
// far ends are eth0 in B (10.9.0.2) and in C (10.9.0.3). A is one of its own, or the one
// that the test was started in, where the bridge is the machine's: then it is 10.79.61.1.
static int ns[3], machine = -1;
enum { ANY, ANY_TOO, OWN, LIMITED, DIRECTED, DEVICE, ALL, SOCKETS };
static int socks[3][SOCKETS];
// (Two of these at once on one Mac have the host's ports between them.)
static int port;

static void enter(int w) {
    if (setns(ns[w], CLONE_NEWNET) < 0) {
        perror("setns");
        exit(1);
    }
}

static void hear_all(const char *what, const char *text, const int *who, const char *const *frames) {
    char name[100];
    for (int w = 0; w < 3; w++) {
        for (int i = 0; i < ALL; i++) {
            snprintf(name, sizeof(name), "%s: %c socket %d", what, 'A' + w, i);
            // (By the host's loopback, on the machine's own network: a moment later.)
            if (who[w] >> i & 1)
                ready(socks[w][i], 2000);
            same(name, datagrams(socks[w][i]), who[w] >> i & 1 ? text : "");
        }
        snprintf(name, sizeof(name), "%s: %c frames", what, 'A' + w);
        same(name, heard(socks[w][ALL], 0, 0), frames[w]);
    }
}

static void on_bridge(int here) {
    const char *const own[3] = {here ? "10.79.61.1" : "10.9.0.1", here ? "10.79.61.2" : "10.9.0.2", here ? "10.79.61.3" : "10.9.0.3"};
    const char *const to_all = here ? "10.79.61.255" : "10.9.0.255", *const nobody = here ? "10.79.61.77" : "10.9.0.77";
    ns[0] = machine;
    for (int w = here; w < 3; w++) {
        if (unshare(CLONE_NEWNET) < 0 || (ns[w] = open("/proc/self/ns/net", O_RDONLY)) < 0) {
            perror("unshare");
            exit(1);
        }
    }
    enter(0);
    link_new("pkbr", "bridge", NULL, 0);
    // (Of its own: it would have the lowest of its ports' addresses.)
    link_set("pkbr", NULL, (const uint8_t[]) {2, 0, 0, 0, 9, 1}, own[0]);
    link_new("pka1", "veth", "eth0", ns[1]);
    link_new("pka2", "veth", "eth0", ns[2]);
    link_set("pka1", "pkbr", NULL, NULL);
    link_set("pka2", "pkbr", NULL, NULL);
    for (int w = 1; w < 3; w++) {
        enter(w);
        link_set("eth0", NULL, NULL, own[w]);
    }
    for (int w = 0; w < 3; w++) {
        const char *dev = w == 0 ? "pkbr" : "eth0";
        enter(w);
        socks[w][ANY] = udp("0.0.0.0", port, NULL, 1);
        // (On the machine's own network those that share a port are one to the host.)
        socks[w][ANY_TOO] = udp("0.0.0.0", w == 0 && here ? 0 : port, NULL, 1);
        socks[w][OWN] = udp(own[w], port, NULL, 1);
        socks[w][LIMITED] = udp("255.255.255.255", port, NULL, 1);
        socks[w][DIRECTED] = udp(to_all, port, NULL, 1);
        socks[w][DEVICE] = udp("0.0.0.0", w == 0 && here ? 0 : port, dev, 1);
        socks[w][ALL] = packet(dev, SOCK_RAW, ETH_P_ALL);
        int s = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons((uint16_t) port)};
        if (w != 0 || !here)
            is("a port that is shared by others", result(bind(s, (void *) &a, sizeof(a))), -EADDRINUSE);
        close(s);
    }
    enter(0);
    int a1 = packet("pka1", SOCK_RAW, ETH_P_ALL), a2 = packet("pka2", SOCK_RAW, ETH_P_ALL), port_ip = packet("pka1", SOCK_RAW, ETH_P_IP);
    enter(1);
    int s = udp("0.0.0.0", 0, NULL, 0), d = udp("0.0.0.0", 0, "eth0", 0), arp = packet("eth0", SOCK_DGRAM, ETH_P_ARP);

    is("255.255.255.255 with no way", udp_to(s, "255.255.255.255", port, "no"), -ENETUNREACH);
    int shy = socket(AF_INET, SOCK_DGRAM, 0);
    is("a broadcast that was not asked for", udp_to(shy, to_all, port, "no"), -EACCES);
    struct sockaddr_in all = {.sin_family = AF_INET, .sin_port = htons((uint16_t) port), .sin_addr.s_addr = inet_addr(to_all)};
    is("...nor connected to", result(connect(shy, (void *) &all, sizeof(all))), -EACCES);
    close(shy);
    is("to 255.255.255.255", udp_to(d, "255.255.255.255", port, "limited"), 7);
    const int apart = here ? 1 << ANY_TOO | 1 << DEVICE : 0;
    const int limited = 1 << ANY | 1 << ANY_TOO | 1 << LIMITED | 1 << DEVICE;
    ready(socks[2][ANY], 1000);
    hear_all("limited", "limited ", (int[]) {limited & ~apart, limited, limited}, (const char *[]) {"49 0800 1", "49 0800 4", "49 0800 1"});
    same("limited, the port in", heard(a1, 0, 0), "49 0800 1");
    same("limited, the port out", heard(a2, 0, 0), "49 0800 4");
    same("limited, a protocol at a port", heard(port_ip, 0, 0), "");
    is("to the subnet", udp_to(s, to_all, port, "directed"), 8);
    const int directed = 1 << ANY | 1 << ANY_TOO | 1 << DIRECTED | 1 << DEVICE;
    ready(socks[2][ANY], 1000);
    hear_all("directed", "directed ", (int[]) {directed & ~apart, directed, directed}, (const char *[]) {"50 0800 1", "50 0800 4", "50 0800 1"});
    is("to one", udp_to(s, own[0], port, "one"), 3);
    ready(socks[0][OWN], 1000);
    hear_all("one", "one ", (int[]) {1 << OWN, 0, 0}, (const char *[]) {"45 0800 0", "45 0800 4", ""});
    same("one, the port in", heard(a1, 0, 0), "50 0800 1, 45 0800 3");

    // Who has an address: the one that has it answers, across the bridge too.
    struct ifreq r = {.ifr_name = "eth0"};
    ioctl(s, SIOCGIFHWADDR, &r);
    struct sockaddr_ll to = {.sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_ARP), .sll_ifindex = (int) if_nametoindex("eth0"),
        .sll_halen = 6, .sll_addr = {255, 255, 255, 255, 255, 255}};
    heard(arp, 0, 1);
    const struct { const char *from, *asks; int answers; } asked[] = {
        {own[1], own[0], 1}, {"0.0.0.0", own[2], 1}, {own[1], nobody, 0},
    };
    for (int i = 0; i < 3; i++) {
        uint8_t m[28] = {0, 1, 8, 0, 6, 4, 0, 1};
        memcpy(m + 8, r.ifr_hwaddr.sa_data, 6);
        inet_pton(AF_INET, asked[i].from, m + 14);
        inet_pton(AF_INET, asked[i].asks, m + 24);
        is("asked", result(sendto(arp, m, sizeof(m), 0, (void *) &to, sizeof(to))), 28);
        is(asked[i].asks, ready(arp, asked[i].answers ? 1000 : 100), asked[i].answers ? POLLIN : 0);
        if (!asked[i].answers)
            continue;
        uint8_t reply[100] = {0};
        is("answered", result(recv(arp, reply, sizeof(reply), MSG_DONTWAIT)), 28);
        is("answered, a reply", reply[7], 2);
        is("answered, by whom", memcmp(reply + 14, m + 24, 4), 0);
        is("answered, to whom", memcmp(reply + 18, m + 8, 6), 0);
    }

    // A datagram that a packet socket sends, as a DHCP client's are: from no address.
    uint8_t ip[31] = {0x45, 0, 0, 31, 0, 0, 0, 0, 64, 17, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255, 0, 68, (uint8_t) (port >> 8), (uint8_t) port, 0, 11, 0, 0, 'b', 'o', 'o'};
    unsigned sum = 0;
    for (int i = 0; i < 20; i += 2)
        sum += (unsigned) ip[i] << 8 | ip[i + 1];
    sum = 0xffff & ~((sum & 0xffff) + (sum >> 16));
    ip[10] = (uint8_t) (sum >> 8), ip[11] = (uint8_t) sum;
    to.sll_protocol = htons(ETH_P_IP);
    is("sent as a packet", result(sendto(arp, ip, sizeof(ip), 0, (void *) &to, sizeof(to))), 31);
    ready(socks[2][ANY], 1000);
    hear_all("packet", "boo ", (int[]) {limited & ~apart, 0, limited}, (const char *[]) {"45 0800 1", "45 0800 4", "45 0800 1"});

    // And from the bridge's side, as a DHCP server on it answers.
    enter(0);
    int server = udp("0.0.0.0", 0, "pkbr", 0);
    is("from the bridge", udp_to(server, "255.255.255.255", port, "offer"), 5);
    ready(socks[2][ANY], 1000);
    hear_all("offer", "offer ", (int[]) {limited & ~apart, limited, limited}, (const char *[]) {"47 0800 4", "47 0800 1", "47 0800 1"});
    is("from the bridge to one", udp_to(server, own[1], port, "back"), 4);
    ready(socks[1][OWN], 1000);
    hear_all("back", "back ", (int[]) {0, 1 << OWN, 0}, (const char *[]) {"46 0800 4", "46 0800 0", ""});
    // A ping each way.
    for (int w = 0; w < 2; w++) {
        enter(w);
        int ping = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
        struct sockaddr_in a = {.sin_family = AF_INET};
        inet_pton(AF_INET, own[!w], &a.sin_addr);
        const uint8_t echo[8] = {8, 0, 0xf7, 0xfd, 0, 1, 0, 1};
        is("ping", result(sendto(ping, echo, sizeof(echo), 0, (void *) &a, sizeof(a))), 8);
        is("ping, its answer", ready(ping, 1000), POLLIN);
        same("ping, from here", heard(socks[w][ALL], 100, 0), "42 0800 4, 42 0800 0");
        same("ping, there", heard(socks[!w][ALL], 100, 0), "42 0800 0, 42 0800 4");
        close(ping);
    }

    for (int w = 0; w < 3; w++)
        for (int i = 0; i < SOCKETS; i++)
            close(socks[w][i]);
    int others[] = {a1, a2, port_ip, s, d, arp, server};
    for (unsigned i = 0; i < sizeof(others) / sizeof(*others); i++)
        close(others[i]);
    enter(0);
    static const char *const links[] = {"pka1", "pka2", "pkbr"};
    for (int i = 0; i < 3; i++) {
        struct ifinfomsg *l = req_start(RTM_DELLINK, 0, sizeof(*l));
        *l = (struct ifinfomsg) {.ifi_index = (int) if_nametoindex(links[i])};
        ask("taken away");
    }
    close(ns[1]);
    close(ns[2]);
}

int main(void) {
    int s = socket(AF_PACKET, SOCK_RAW, 0);
    if (s < 0) {
        printf("SKIP: packet_socket: %s\n", strerror(errno));
        return errno == EPERM ? 0 : 1;
    }
    close(s);
    machine = open("/proc/self/ns/net", O_RDONLY);
    if (unshare(CLONE_NEWNET) < 0) {
        printf("SKIP: unshare: %s\n", strerror(errno));
        return 0;
    }
    port = (int) (20000 + (getrandom(&port, sizeof(port), 0) == sizeof(port) ? (unsigned) port : (unsigned) getpid()) % 25000);
    calls();
    on_tap();
    on_loopback();
    on_bridge(0);
    on_bridge(1);
    printf("packet_socket: %s\n", failures == 0 ? "PASS" : "FAIL");
    return failures != 0;
}
