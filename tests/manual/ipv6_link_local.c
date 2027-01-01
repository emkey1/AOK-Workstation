// A link's own IPv6 address, fe80::/10, and what a socket does with one: it means
// something on that link alone, so the link's number goes with it everywhere. The
// expectations are Linux 6.12's. As an ordinary user it runs in a user namespace;
// net_multicast.c has the namespaces and the rtnetlink.
//
//   there      made of the hardware address once both ends of a veth are up, or a bridge
//              is up; kept when the far end goes down, gone when this one does; one that was
//              taken away stays away; disable_ipv6 takes it and gives it back
//   order      listed after the addresses that reach further
//   bind       needs the link, and the link has to have it
//   connect    needs the link, which the socket is bound to from then on
//   sendto     says the link or not; who it came from is told with the link it came by
//   source     a link-local one for the link alone, and another for the rest
//   container  TCP and UDP both ways between a container and its bridge, by those names
#define main net_multicast_main
#include "net_multicast.c"
#undef main
#undef NAME
#define NAME "ipv6_link_local"
#include <netinet/tcp.h>

static int link_set(const char *name, bool up, int last) {
    struct req r;
    const uint8_t mac[6] = {2, 0, 0, 0, 0, (uint8_t) last};
    req_init(&r, RTM_NEWLINK, 0, sizeof(struct ifinfomsg));
    struct ifinfomsg *link = req_body(&r);
    link->ifi_index = (int) if_nametoindex(name);
    link->ifi_flags = up ? IFF_UP : 0;
    link->ifi_change = IFF_UP;
    if (last != 0)
        attr_add(&r, IFLA_ADDRESS, mac, 6);
    return nl_call(&r);
}

static int addr_gone(const char *name, const char *ip) {
    struct req r;
    struct in6_addr a;
    inet_pton(AF_INET6, ip, &a);
    req_init(&r, RTM_DELADDR, 0, sizeof(struct ifaddrmsg));
    *(struct ifaddrmsg *) req_body(&r) = (struct ifaddrmsg) {.ifa_family = AF_INET6, .ifa_prefixlen = 64, .ifa_index = if_nametoindex(name)};
    attr_add(&r, IFA_LOCAL, &a, 16);
    attr_add(&r, IFA_ADDRESS, &a, 16);
    return nl_call(&r);
}

// The IPv6 addresses of a link, in the order they are listed, when none is still being
// tried out (IFA_F_TENTATIVE).
static const char *addresses(const char *name) {
    static char all[4][256];
    static int at;
    char *out = all[at++ % 4];
    for (int i = 0; i < 100; i++) {
        bool trying = false;
        struct req r;
        char reply[8192];
        out[0] = '\0';
        req_init(&r, RTM_GETADDR, NLM_F_DUMP, sizeof(struct ifaddrmsg));
        ((struct ifaddrmsg *) req_body(&r))->ifa_family = AF_INET6;
        int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
        MUST(fd >= 0 && send(fd, r.buf, r.hdr->nlmsg_len, 0) > 0, "ask for the addresses");
        for (bool more = true; more;) {
            ssize_t n = recv(fd, reply, sizeof(reply), 0);
            MUST(n > 0, "the addresses");
            for (struct nlmsghdr *h = (struct nlmsghdr *) reply; NLMSG_OK(h, (size_t) n); h = NLMSG_NEXT(h, n)) {
                more = h->nlmsg_type != NLMSG_DONE && h->nlmsg_type != NLMSG_ERROR;
                struct ifaddrmsg *m = NLMSG_DATA(h);
                if (!more || m->ifa_index != if_nametoindex(name))
                    continue;
                int len = (int) IFA_PAYLOAD(h);
                for (struct rtattr *a = IFA_RTA(m); RTA_OK(a, len); a = RTA_NEXT(a, len))
                    if (a->rta_type == IFA_ADDRESS) {
                        size_t used = strlen(out);
                        if (used != 0)
                            out[used++] = ' ';
                        inet_ntop(AF_INET6, RTA_DATA(a), out + used, (socklen_t) (256 - used));
                        snprintf(out + strlen(out), 256 - strlen(out), "/%d%s", m->ifa_prefixlen, m->ifa_scope == RT_SCOPE_LINK ? " link" : "");
                    }
                trying |= (m->ifa_flags & IFA_F_TENTATIVE) != 0;
            }
        }
        close(fd);
        if (!trying)
            break;
        usleep(50000);
    }
    return out;
}
// (Linux has a carrier, and then the address, a moment after both ends are up.)
#define HAS(name, should, what) do { const char *has_ = addresses(name), *want = should; \
    for (int i_ = 0; i_ < 60 && want[0] != '\0' && strcmp(has_, want) != 0; i_++, has_ = addresses(name)) usleep(50000); \
     CHECK(strcmp(has_, want) == 0, "%s: %s has \"%s\", not \"%s\"", what, name, has_, want); } while (0)
#define OWN_A "fe80::ff:fe00:a"
#define OWN_B "fe80::ff:fe00:b"

static int ia, ib;

static void there(void) {
    MUST(veth_add("va", "vb", getpid()) == 0 && link_set("va", false, 0xa) == 0 && link_set("vb", false, 0xb) == 0, "a pair");
    ia = (int) if_nametoindex("va"), ib = (int) if_nametoindex("vb");
    HAS("va", "", "down");
    MUST(link_set("va", true, 0) == 0, "up");
    HAS("va", "", "one end up");
    MUST(link_set("vb", true, 0) == 0, "up");
    HAS("va", OWN_A "/64 link", "both up");
    HAS("vb", OWN_B "/64 link", "both up");
    MUST(link_set("vb", false, 0) == 0, "down");
    HAS("va", OWN_A "/64 link", "the far end down");
    HAS("vb", "", "down again");
    MUST(addr_gone("va", OWN_A) == 0, "taken away");
    MUST(link_set("vb", true, 0) == 0, "up");
    HAS("va", "", "taken away");
    HAS("vb", OWN_B "/64 link", "up again");
    char path[128];
    for (int on = 1; on >= 0; on--) {
        snprintf(path, sizeof(path), "/proc/sys/net/ipv6/conf/va/disable_ipv6");
        int fd = open(path, O_WRONLY);
        CHECK(fd >= 0 && write(fd, on ? "1" : "0", 1) == 1, "disable_ipv6: %s", strerror(errno));
        close(fd);
        HAS("va", on ? (const char *) "" : OWN_A "/64 link", on ? "switched off" : "and on");
    }
    MUST(addr_add6("va", "fd00::1") == 0, "another");
    HAS("va", "fd00::1/64 " OWN_A "/64 link", "in order");
    MUST(link_add_kind("bx", "bridge") == 0 && link_set("bx", true, 0xc) == 0, "a bridge");
    HAS("bx", "", "a bridge alone, with an address");
    MUST(link_add_kind("by", "bridge") == 0 && link_set("by", true, 0) == 0, "a bridge");
    usleep(300000);
    const char *own = addresses("by");
    CHECK(strncmp(own, "fe80::", 6) == 0 && strchr(own, ' ') == strrchr(own, ' '), "a bridge alone has \"%s\"", own);
}

static struct sockaddr_in6 six(const char *ip, int port, int scope) {
    struct sockaddr_in6 a = {.sin6_family = AF_INET6, .sin6_port = htons((uint16_t) port), .sin6_scope_id = (uint32_t) scope};
    inet_pton(AF_INET6, ip, &a.sin6_addr);
    return a;
}

static const char *name_of(const struct sockaddr_in6 *a) {
    static char all[6][80];
    static int at;
    char ip[64], *out = all[at++ % 6];
    inet_ntop(AF_INET6, &a->sin6_addr, ip, sizeof(ip));
    const int s = (int) a->sin6_scope_id;
    snprintf(out, 80, "%s%%%s", ip, s == 0 ? "0" : s == ia ? "va" : s == ib ? "vb" : "?");
    return out;
}

static const char *named(int fd, bool peer) {
    struct sockaddr_in6 a = {0};
    socklen_t len = sizeof(a);
    return (peer ? getpeername(fd, (void *) &a, &len) : getsockname(fd, (void *) &a, &len)) == 0 ? name_of(&a) : strerror(errno);
}

static const char *kept_to(int fd) {
    static char all[4][IFNAMSIZ];
    static int at;
    char *name = all[at++ % 4];
    socklen_t len = IFNAMSIZ;
    memset(name, 0, IFNAMSIZ);
    getsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, name, &len);
    return name;
}
#define IS(got, want, ...) do { const char *got_ = (got); char what_[160]; snprintf(what_, sizeof(what_), __VA_ARGS__); \
    CHECK(strcmp(got_, want) == 0, "%s: %s, not %s", what_, got_, want); } while (0)

static void sockets(void) {
    int listener = socket(AF_INET6, SOCK_STREAM, 0);
    struct sockaddr_in6 any = six("::", 7001, 0);
    MUST(bind(listener, (void *) &any, sizeof(any)) == 0 && listen(listener, 8) == 0, "listen");
    for (int type = SOCK_STREAM; type <= SOCK_DGRAM; type++) {
        const char *kind = type == SOCK_STREAM ? "TCP" : "UDP";
        const struct { int scope, err; } binds[] = {{0, EINVAL}, {ia, 0}, {ib, EADDRNOTAVAIL}, {9999, ENODEV}};
        for (unsigned i = 0; i < 4; i++) {
            int s = socket(AF_INET6, type, 0);
            struct sockaddr_in6 a = six(OWN_A, 0, binds[i].scope);
            int err = bind(s, (void *) &a, sizeof(a)) == 0 ? 0 : errno;
            CHECK(err == binds[i].err, "%s bind, link %d: %s", kind, binds[i].scope, strerror(err));
            if (err == 0) {
                IS(named(s, false), OWN_A "%va", "%s bound", kind);
                IS(kept_to(s), "va", "%s bound is kept to", kind);
            }
            close(s);
        }
        const struct { const char *to; int scope, err; const char *own, *peer, *link; } to[] = {
            {OWN_B, 0, EINVAL, "", "", ""},
            {OWN_B, 9999, ENETUNREACH, "", "", ""},
            {OWN_B, ia, 0, OWN_A "%va", OWN_B "%va", "va"},
            {OWN_B, ib, 0, OWN_B "%vb", OWN_B "%vb", "vb"},
            {OWN_A, ia, 0, OWN_A "%va", OWN_A "%va", "va"},
            {"ff02::1", 0, type == SOCK_STREAM ? ENETUNREACH : EINVAL, "", "", ""},
            {"ff02::1", ia, type == SOCK_STREAM ? ENETUNREACH : 0, OWN_A "%va", "ff02::1%va", "va"},
        };
        for (unsigned i = 0; i < sizeof(to) / sizeof(to[0]); i++) {
            int s = socket(AF_INET6, type, 0);
            struct sockaddr_in6 a = six(to[i].to, 7001, to[i].scope);
            int err = connect(s, (void *) &a, sizeof(a)) == 0 ? 0 : errno;
            CHECK(err == to[i].err, "%s connect %s, link %d: %s", kind, to[i].to, to[i].scope, strerror(err));
            if (err == 0) {
                IS(named(s, false), to[i].own, "%s to %s, its own name", kind, to[i].to);
                IS(named(s, true), to[i].peer, "%s to %s, its peer", kind, to[i].to);
                IS(kept_to(s), to[i].link, "%s to %s is kept to", kind, to[i].to);
            }
            if (err == 0 && type == SOCK_STREAM) {
                struct sockaddr_in6 who = {0};
                socklen_t len = sizeof(who);
                int c = accept(listener, (void *) &who, &len);
                const char *link = to[i].to[strlen(to[i].to) - 1] == 'a' ? "va" : "vb";
                char own[80], peer[80];
                snprintf(own, sizeof(own), "%s%%%s", to[i].to, link);
                snprintf(peer, sizeof(peer), "%.*s%s", (int) (strchr(to[i].own, '%') - to[i].own + 1), to[i].own, link);
                IS(name_of(&who), peer, "accept says");
                IS(named(c, true), peer, "the accepted one's peer");
                IS(named(c, false), own, "the accepted one's name");
                IS(kept_to(c), link, "the accepted one is kept to");
                close(c);
            }
            if (err == 0 && type == SOCK_DGRAM) {
                // Let go of again, it is kept to nothing.
                struct sockaddr none = {.sa_family = AF_UNSPEC};
                CHECK(connect(s, &none, sizeof(none)) == 0, "AF_UNSPEC: %s", strerror(errno));
                IS(kept_to(s), "", "UDP let go of is kept to");
            }
            close(s);
        }
    }
    close(listener);

    int r = socket(AF_INET6, SOCK_DGRAM, 0), on = 1;
    any = six("::", 7002, 0);
    MUST(bind(r, (void *) &any, sizeof(any)) == 0 && setsockopt(r, IPPROTO_IPV6, IPV6_RECVPKTINFO, &on, sizeof(on)) == 0, "a receiver");
    const struct { const char *to; int scope, err; const char *from; int by; } sends[] = {
        {OWN_B, ia, 0, OWN_A "%vb", ib}, {OWN_B, ib, 0, OWN_B "%vb", ib}, {OWN_A, ia, 0, OWN_A "%va", ia},
        {OWN_B, 0, 0, OWN_B "%vb", ib}, {OWN_B, 9999, ENETUNREACH, "", 0}, {"fd00::1", 9999, 0, "fd00::1%0", 1},
    };
    for (unsigned i = 0; i < sizeof(sends) / sizeof(sends[0]); i++) {
        int s = socket(AF_INET6, SOCK_DGRAM, 0);
        struct sockaddr_in6 a = six(sends[i].to, 7002, sends[i].scope), from = {0};
        int err = sendto(s, "x", 1, 0, (void *) &a, sizeof(a)) == 1 ? 0 : errno;
        CHECK(err == sends[i].err, "sendto %s, link %d: %s", sends[i].to, sends[i].scope, strerror(err));
        close(s);
        if (err != 0)
            continue;
        char byte, control[128];
        struct iovec iov = {&byte, 1};
        struct msghdr msg = {.msg_name = &from, .msg_namelen = sizeof(from), .msg_iov = &iov, .msg_iovlen = 1, .msg_control = control, .msg_controllen = sizeof(control)};
        struct pollfd p = {.fd = r, .events = POLLIN};
        if (poll(&p, 1, 1000) != 1 || recvmsg(r, &msg, 0) != 1) {
            CHECK(false, "sendto %s, link %d: nothing came", sends[i].to, sends[i].scope);
            continue;
        }
        struct in6_pktinfo info = {0};
        for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c != NULL; c = CMSG_NXTHDR(&msg, c))
            if (c->cmsg_type == IPV6_PKTINFO)
                memcpy(&info, CMSG_DATA(c), sizeof(info));
        IS(name_of(&from), sends[i].from, "sendto %s, link %d: it came from", sends[i].to, sends[i].scope);
        if (sends[i].scope != 9999)
            CHECK((int) info.ipi6_ifindex == sends[i].by, "sendto %s, link %d: by %d", sends[i].to, sends[i].scope, (int) info.ipi6_ifindex);
    }
    close(r);

    const struct { const char *to; int scope; const char *from; } sources[] = {
        {"fd00::2", 0, "fd00::1%0"}, {"ff02::2", ia, OWN_A "%va"}, {"fe80::9", ib, OWN_B "%vb"},
    };
    for (unsigned i = 0; i < 3; i++) {
        int s = socket(AF_INET6, SOCK_DGRAM, 0);
        struct sockaddr_in6 a = six(sources[i].to, 9, sources[i].scope);
        CHECK(connect(s, (void *) &a, sizeof(a)) == 0, "connect %s: %s", sources[i].to, strerror(errno));
        IS(named(s, false), sources[i].from, "the source for %s", sources[i].to);
        close(s);
    }
}

// Between a container, whose link is eth0, and the bridge here.
static void container(void) {
    ns_make(A);
    MUST(link_add_kind("br0", "bridge") == 0 && link_set("br0", true, 0x10) == 0 && veth_add("vc", "eth0", ns_pid[A]) == 0 &&
        link_master("vc", "br0") == 0 && link_set("vc", true, 0) == 0, "a bridge with a port");
    enter(A);
    MUST(link_up("lo") == 0 && link_set("eth0", true, 0x20) == 0, "the container's end");
    HAS("eth0", "fe80::ff:fe00:20/64 link", "in the container");
    const int there = (int) if_nametoindex("eth0");
    enter(R);
    HAS("br0", "fe80::ff:fe00:10/64 link", "its bridge");
    const int here = (int) if_nametoindex("br0");
    for (int out = 0; out < 2; out++) {
        const int server = out ? A : R, client = out ? R : A;
        const char *ip = out ? "fe80::ff:fe00:20" : "fe80::ff:fe00:10", *from = out ? "fe80::ff:fe00:10" : "fe80::ff:fe00:20";
        struct sockaddr_in6 any = six("::", 7003, 0), to = six(ip, 7003, out ? here : there), who = {0};
        socklen_t len = sizeof(who);
        char text[8] = "", seen[64] = "";
        int l = sock_in(server, AF_INET6), c = sock_in(client, AF_INET6);
        MUST(bind(l, (void *) &any, sizeof(any)) == 0, "bind");
        CHECK(sendto(c, "ask", 4, 0, (void *) &to, sizeof(to)) == 4, "UDP to %s: %s", ip, strerror(errno));
        struct pollfd p = {.fd = l, .events = POLLIN};
        CHECK(poll(&p, 1, 2000) == 1 && recvfrom(l, text, 8, MSG_DONTWAIT, (void *) &who, &len) == 4, "UDP arrives at %s", ip);
        inet_ntop(AF_INET6, &who.sin6_addr, seen, sizeof(seen));
        CHECK(strcmp(seen, from) == 0 && (int) who.sin6_scope_id == (out ? there : here), "UDP from %s, link %d", seen, (int) who.sin6_scope_id);
        CHECK(sendto(l, "yes", 4, 0, (void *) &who, len) == 4, "an answer: %s", strerror(errno));
        p.fd = c;
        CHECK(poll(&p, 1, 2000) == 1 && recv(c, text, 8, MSG_DONTWAIT) == 4 && strcmp(text, "yes") == 0, "the answer arrives");
        close(l), close(c);

        enter(server);
        l = socket(AF_INET6, SOCK_STREAM, 0);
        MUST(bind(l, (void *) &any, sizeof(any)) == 0 && listen(l, 4) == 0, "listen");
        enter(client);
        c = socket(AF_INET6, SOCK_STREAM, 0);
        enter(R);
        CHECK(connect(c, (void *) &to, sizeof(to)) == 0, "TCP to %s: %s", ip, strerror(errno));
        p.fd = l;
        len = sizeof(who);
        int took = poll(&p, 1, 2000) == 1 ? accept(l, (void *) &who, &len) : -1;
        inet_ntop(AF_INET6, &who.sin6_addr, seen, sizeof(seen));
        CHECK(took >= 0 && strcmp(seen, from) == 0 && (int) who.sin6_scope_id == (out ? there : here), "TCP from %s, link %d", seen, (int) who.sin6_scope_id);
        CHECK(write(c, "hello", 6) == 6 && read(took, text, 8) == 6 && strcmp(text, "hello") == 0, "TCP says %s", text);
        close(took), close(l), close(c);
    }
}

int main(void) {
    alarm(60);
    if (geteuid() != 0 ? unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0 : unshare(CLONE_NEWNET) != 0) {
        printf(NAME ": SKIP no network namespace (%s)\n", strerror(errno));
        return 77;
    }
    MUST((ns_fd[R] = open("/proc/thread-self/ns/net", O_RDONLY | O_CLOEXEC)) >= 0 && link_up("lo") == 0, "this one");
    there();
    sockets();
    container();
    printf(NAME ": %s\n", failures == 0 ? "PASS" : "FAIL");
    return failures != 0;
}
