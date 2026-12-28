// The addresses and routes of a private network namespace, as iproute2, ifconfig
// and a VPN's client set them: a far end, a broadcast address and a second one in
// the same subnet; metrics, replacement and the routes that go nowhere; which way
// one address goes; and what goes with a link that is taken down.
//
// Every answer here was taken from Linux 6.12.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static int failures, nl, seq;

static void check(const char *what, long got, long want) {
    if (got == want)
        return;
    printf("netns_routes: %s: got %ld, expected %ld\n", what, got, want);
    failures++;
}

static struct {
    struct nlmsghdr h;
    char body[1024];
} req;
static char reply[16384];
static int reply_len;

static void begin(int type, int flags, const void *header, size_t size) {
    memset(&req, 0, sizeof(req));
    req.h.nlmsg_type = type;
    req.h.nlmsg_flags = NLM_F_REQUEST | flags;
    req.h.nlmsg_seq = ++seq;
    req.h.nlmsg_len = NLMSG_LENGTH(size);
    memcpy(NLMSG_DATA(&req.h), header, size);
}

static struct rtattr *put(int type, const void *data, size_t size) {
    struct rtattr *a = (struct rtattr *) ((char *) &req + NLMSG_ALIGN(req.h.nlmsg_len));
    a->rta_type = type;
    a->rta_len = RTA_LENGTH(size);
    if (size)
        memcpy(RTA_DATA(a), data, size);
    req.h.nlmsg_len = NLMSG_ALIGN(req.h.nlmsg_len) + RTA_ALIGN(a->rta_len);
    return a;
}

static void put_addr(int type, const char *text) {
    unsigned char bytes[16];
    int v6 = strchr(text, ':') != NULL;
    inet_pton(v6 ? AF_INET6 : AF_INET, text, bytes);
    put(type, bytes, v6 ? 16 : 4);
}

// Send, and the errno it is answered with (0 for an ack or a message).
static int answer(void) {
    if (send(nl, &req, req.h.nlmsg_len, 0) < 0)
        return errno;
    reply_len = recv(nl, reply, sizeof(reply), 0);
    struct nlmsghdr *h = (struct nlmsghdr *) reply;
    if (reply_len < 0)
        return errno;
    return h->nlmsg_type == NLMSG_ERROR ? -((struct nlmsgerr *) NLMSG_DATA(h))->error : 0;
}

static int addr(int type, int flags, int index, const char *local, int prefix, const char *peer, const char *broadcast) {
    struct ifaddrmsg m = {.ifa_family = strchr(local, ':') ? AF_INET6 : AF_INET, .ifa_prefixlen = prefix, .ifa_index = index};
    begin(type, flags | NLM_F_ACK, &m, sizeof(m));
    put_addr(IFA_LOCAL, local);
    if (peer != NULL)
        put_addr(IFA_ADDRESS, peer);
    if (broadcast != NULL)
        put_addr(IFA_BROADCAST, broadcast);
    return answer();
}

#define ADD (NLM_F_CREATE | NLM_F_EXCL)
struct way {
    const char *dst;
    int prefix;
    const char *via;
    int oif;
    unsigned metric;
    const char *src;
    int type;
};
static int route(int type, int flags, struct way w) {
    struct rtmsg m = {.rtm_family = strchr(w.dst, ':') ? AF_INET6 : AF_INET, .rtm_dst_len = w.prefix, .rtm_table = RT_TABLE_MAIN};
    if (type == RTM_NEWROUTE) {
        m.rtm_protocol = RTPROT_BOOT;
        m.rtm_type = w.type ? w.type : RTN_UNICAST;
        m.rtm_scope = w.via || w.type ? RT_SCOPE_UNIVERSE : RT_SCOPE_LINK;
    } else {
        m.rtm_scope = RT_SCOPE_NOWHERE;
    }
    begin(type, flags | NLM_F_ACK, &m, sizeof(m));
    if (w.prefix)
        put_addr(RTA_DST, w.dst);
    if (w.via)
        put_addr(RTA_GATEWAY, w.via);
    if (w.src)
        put_addr(RTA_PREFSRC, w.src);
    if (w.oif)
        put(RTA_OIF, &w.oif, 4);
    if (w.metric)
        put(RTA_PRIORITY, &w.metric, 4);
    return answer();
}
#define ROUTE(type, flags, ...) route(type, flags, (struct way) {__VA_ARGS__})

static void attr_text(struct rtattr *a, char *out) {
    inet_ntop(RTA_PAYLOAD(a) == 16 ? AF_INET6 : AF_INET, RTA_DATA(a), out, INET6_ADDRSTRLEN);
}

// Which way to `dst`: "gateway source oif type", or its errno.
static const char *way_to(const char *dst) {
    static char out[160];
    struct rtmsg m = {.rtm_family = strchr(dst, ':') ? AF_INET6 : AF_INET, .rtm_dst_len = strchr(dst, ':') ? 128 : 32};
    begin(RTM_GETROUTE, 0, &m, sizeof(m));
    put_addr(RTA_DST, dst);
    int err = answer();
    if (err) {
        snprintf(out, sizeof(out), "errno %d", err);
        return out;
    }
    struct nlmsghdr *h = (struct nlmsghdr *) reply;
    struct rtmsg *r = NLMSG_DATA(h);
    char via[INET6_ADDRSTRLEN] = "-", src[INET6_ADDRSTRLEN] = "-";
    int oif = 0, len = RTM_PAYLOAD(h);
    for (struct rtattr *a = RTM_RTA(r); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
        if (a->rta_type == RTA_GATEWAY)
            attr_text(a, via);
        else if (a->rta_type == RTA_PREFSRC)
            attr_text(a, src);
        else if (a->rta_type == RTA_OIF)
            memcpy(&oif, RTA_DATA(a), 4);
    }
    snprintf(out, sizeof(out), "%s %s %d %d", via, src, oif, r->rtm_type);
    return out;
}

static void way_is(const char *dst, const char *want) {
    const char *got = way_to(dst);
    if (strcmp(got, want) == 0)
        return;
    printf("netns_routes: the way to %s: got \"%s\", expected \"%s\"\n", dst, got, want);
    failures++;
}

// The main table's IPv4 routes, or the IPv4 addresses, on one line. A dump is
// asked for as iproute2 does it, with zeroes behind the message.
static const char *list(int type) {
    static char out[2048];
    out[0] = '\0';
    struct {
        struct nlmsghdr h;
        struct rtmsg m;
        char zeroes[128];
    } ask = {.h = {.nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg)), .nlmsg_type = type, .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP, .nlmsg_seq = ++seq},
             .m = {.rtm_family = AF_INET}};
    if (type == RTM_GETADDR)
        ask.h.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifaddrmsg));
    send(nl, &ask, sizeof(ask), 0);
    for (int done = 0; !done;) {
        int len = recv(nl, reply, sizeof(reply), 0);
        if (len <= 0)
            break;
        for (struct nlmsghdr *h = (struct nlmsghdr *) reply; NLMSG_OK(h, len); h = NLMSG_NEXT(h, len)) {
            if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR) {
                done = 1;
                break;
            }
            char a1[INET6_ADDRSTRLEN] = "-", a2[INET6_ADDRSTRLEN] = "-", a3[INET6_ADDRSTRLEN] = "-", line[200];
            unsigned metric = 0;
            int prefix, flag, left;
            struct rtattr *a;
            if (type == RTM_GETROUTE) {
                struct rtmsg *r = NLMSG_DATA(h);
                if (r->rtm_table != RT_TABLE_MAIN)
                    continue;
                prefix = r->rtm_dst_len, flag = r->rtm_protocol, a = RTM_RTA(r), left = RTM_PAYLOAD(h);
            } else {
                struct ifaddrmsg *m = NLMSG_DATA(h);
                prefix = m->ifa_prefixlen, flag = (m->ifa_flags & IFA_F_SECONDARY) != 0, a = IFA_RTA(m), left = IFA_PAYLOAD(h);
            }
            for (; RTA_OK(a, left); a = RTA_NEXT(a, left)) {
                if (a->rta_type == (type == RTM_GETROUTE ? RTA_DST : IFA_LOCAL))
                    attr_text(a, a1);
                else if (a->rta_type == (type == RTM_GETROUTE ? RTA_GATEWAY : IFA_ADDRESS))
                    attr_text(a, a2);
                else if (a->rta_type == (type == RTM_GETROUTE ? RTA_PREFSRC : IFA_BROADCAST))
                    attr_text(a, a3);
                else if (type == RTM_GETROUTE && a->rta_type == RTA_PRIORITY)
                    memcpy(&metric, RTA_DATA(a), 4);
            }
            snprintf(line, sizeof(line), "%s/%d,%s,%s,%d,%u ", a1, prefix, a2, a3, flag, metric);
            if (strlen(out) + strlen(line) < sizeof(out))
                strcat(out, line);
        }
    }
    return out;
}

static void list_is(const char *what, int type, const char *want) {
    const char *got = list(type);
    if (strcmp(got, want) == 0)
        return;
    printf("netns_routes: %s:\n  got      \"%s\"\n  expected \"%s\"\n", what, got, want);
    failures++;
}

static int link_up(const char *name, int up) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq r = {0};
    strcpy(r.ifr_name, name);
    ioctl(s, SIOCGIFFLAGS, &r);
    r.ifr_flags = up ? r.ifr_flags | IFF_UP : r.ifr_flags & ~IFF_UP;
    int err = ioctl(s, SIOCSIFFLAGS, &r) ? errno : 0;
    close(s);
    return err;
}

static int set(const char *name, unsigned long cmd, const char *value) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq r = {0};
    strcpy(r.ifr_name, name);
    struct sockaddr_in *in = (struct sockaddr_in *) &r.ifr_addr;
    in->sin_family = AF_INET;
    inet_pton(AF_INET, value, &in->sin_addr);
    int err = ioctl(s, cmd, &r) ? errno : 0;
    close(s);
    return err;
}

static int rename_link(const char *name, const char *to) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq r = {0};
    strcpy(r.ifr_name, name);
    strcpy(r.ifr_newname, to);
    int err = ioctl(s, SIOCSIFNAME, &r) ? errno : 0;
    close(s);
    return err;
}

static int make_veth(const char *name, const char *peer) {
    struct ifinfomsg m = {0};
    begin(RTM_NEWLINK, ADD | NLM_F_ACK, &m, sizeof(m));
    put(IFLA_IFNAME, name, strlen(name) + 1);
    struct rtattr *info = put(IFLA_LINKINFO, NULL, 0);
    put(1, "veth", 4);                      // IFLA_INFO_KIND
    struct rtattr *data = put(2, NULL, 0);  // IFLA_INFO_DATA
    struct rtattr *far = put(1, &m, sizeof(m)); // VETH_INFO_PEER
    put(IFLA_IFNAME, peer, strlen(peer) + 1);
    char *end = (char *) &req + req.h.nlmsg_len;
    far->rta_len = end - (char *) far;
    data->rta_len = end - (char *) data;
    info->rta_len = end - (char *) info;
    return answer();
}

int main(void) {
    uid_t uid = getuid();
    if (unshare(uid ? CLONE_NEWUSER | CLONE_NEWNET : CLONE_NEWNET) != 0) {
        printf("netns_routes: SKIP (no private network: %s)\n", strerror(errno));
        return 77;
    }
    nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    check("make a veth pair", make_veth("v0", "v1"), 0);
    int v0 = if_nametoindex("v0"), v1 = if_nametoindex("v1");
    check("v0 up", link_up("v0", 1), 0);
    check("v1 up", link_up("v1", 1), 0);

    // Addresses: a far end, whose subnet it is that is connected; a broadcast
    // address; a second one in the first's subnet.
    check("a far end", addr(RTM_NEWADDR, ADD, v0, "10.8.0.1", 32, "10.8.0.2", NULL), 0);
    check("another far end", addr(RTM_NEWADDR, ADD, v0, "10.8.0.1", 32, "10.8.0.3", NULL), 0);
    check("one of its own", addr(RTM_NEWADDR, ADD, v0, "10.8.0.9", 32, "10.8.0.9", NULL), 0);
    check("with a broadcast", addr(RTM_NEWADDR, ADD, v0, "10.1.0.1", 24, "10.1.0.1", "10.1.0.99"), 0);
    check("the same again", addr(RTM_NEWADDR, ADD, v0, "10.1.0.1", 24, "10.1.0.1", NULL), EEXIST);
    check("a second in the subnet", addr(RTM_NEWADDR, ADD, v0, "10.1.0.5", 24, "10.1.0.5", NULL), 0);
    list_is("addresses", RTM_GETADDR,
            "10.8.0.1/32,10.8.0.2,-,0,0 10.8.0.1/32,10.8.0.3,-,0,0 10.8.0.9/32,10.8.0.9,-,0,0 "
            "10.1.0.1/24,10.1.0.1,10.1.0.99,0,0 10.1.0.5/24,10.1.0.5,-,1,0 ");
    char want[80];
    snprintf(want, sizeof(want), "- 10.8.0.1 %d 1", v0);
    way_is("10.8.0.2", want);
    check("no such far end", addr(RTM_DELADDR, 0, v0, "10.8.0.1", 32, "10.8.0.4", NULL), EADDRNOTAVAIL);
    check("delete one", addr(RTM_DELADDR, 0, v0, "10.8.0.1", 32, "10.8.0.3", NULL), 0);
    check("delete by the address alone", addr(RTM_DELADDR, 0, v0, "10.8.0.1", 32, NULL, NULL), 0);
    check("delete its own", addr(RTM_DELADDR, 0, v0, "10.8.0.9", 32, "10.8.0.9", NULL), 0);
    check("v1's address", addr(RTM_NEWADDR, ADD, v1, "10.2.0.1", 24, "10.2.0.1", NULL), 0);

    // Routes to one place: by metric, replaced, before and behind.
    check("add", ROUTE(RTM_NEWROUTE, ADD, "10.5.0.0", 16, .oif = v0), 0);
    check("add another", ROUTE(RTM_NEWROUTE, ADD, "10.5.0.0", 16, .oif = v1), EEXIST);
    check("with a metric", ROUTE(RTM_NEWROUTE, ADD, "10.5.0.0", 16, .oif = v1, .metric = 9), 0);
    check("with a lower one", ROUTE(RTM_NEWROUTE, ADD, "10.5.0.0", 16, .via = "10.1.0.7", .metric = 5), 0);
    check("replace", ROUTE(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE, "10.5.0.0", 16, .oif = v1), 0);
    check("before", ROUTE(RTM_NEWROUTE, NLM_F_CREATE, "10.5.0.0", 16, .oif = v0, .src = "10.1.0.5"), 0);
    check("behind", ROUTE(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_APPEND, "10.5.0.0", 16, .via = "10.1.0.8"), 0);
    check("behind, again", ROUTE(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_APPEND, "10.5.0.0", 16, .via = "10.1.0.8"), EEXIST);
    list_is("routes", RTM_GETROUTE,
            "10.1.0.0/24,-,10.1.0.1,2,0 10.2.0.0/24,-,10.2.0.1,2,0 10.5.0.0/16,-,10.1.0.5,3,0 10.5.0.0/16,-,-,3,0 "
            "10.5.0.0/16,10.1.0.8,-,3,0 10.5.0.0/16,10.1.0.7,-,3,5 10.5.0.0/16,-,-,3,9 ");
    check("delete by metric", ROUTE(RTM_DELROUTE, 0, "10.5.0.0", 16, .metric = 9), 0);
    check("not there", ROUTE(RTM_DELROUTE, 0, "10.5.0.0", 16, .metric = 9), ESRCH);
    for (int i = 0; i < 4; i++)
        check("delete the first", ROUTE(RTM_DELROUTE, 0, "10.5.0.0", 16), 0);
    check("none left", ROUTE(RTM_DELROUTE, 0, "10.5.0.0", 16), ESRCH);

    // What is no route.
    check("bits below the prefix", ROUTE(RTM_NEWROUTE, ADD, "10.6.0.1", 16, .oif = v0), EINVAL);
    check("a gateway nobody reaches", ROUTE(RTM_NEWROUTE, ADD, "10.6.0.0", 16, .via = "10.9.0.1"), ENETUNREACH);
    check("one not on that link", ROUTE(RTM_NEWROUTE, ADD, "10.6.0.0", 16, .via = "10.9.0.1", .oif = v0), ENETUNREACH);
    check("a source of nobody's", ROUTE(RTM_NEWROUTE, ADD, "10.6.0.0", 16, .oif = v0, .src = "10.7.7.7"), EINVAL);
    check("to nowhere", ROUTE(RTM_NEWROUTE, ADD, "10.6.0.0", 16), ENODEV);
    check("change what is not there", ROUTE(RTM_NEWROUTE, NLM_F_REPLACE, "10.6.0.0", 16, .oif = v0), ENOENT);

    // Which way one address goes.
    snprintf(want, sizeof(want), "- 10.1.0.1 %d 1", v0);
    way_is("10.1.0.2", want);
    snprintf(want, sizeof(want), "- 10.1.0.1 %d 3", v0);
    way_is("10.1.0.255", want);
    way_is("10.1.0.1", "- 10.1.0.1 1 2");
    way_is("9.9.9.9", "errno 101");
    check("a default route", ROUTE(RTM_NEWROUTE, ADD, "0.0.0.0", 0, .via = "10.1.0.2", .metric = 100), 0);
    snprintf(want, sizeof(want), "10.1.0.2 10.1.0.1 %d 1", v0);
    way_is("9.9.9.9", want);
    check("a better one", ROUTE(RTM_NEWROUTE, ADD, "0.0.0.0", 0, .via = "10.2.0.2", .metric = 50), 0);
    snprintf(want, sizeof(want), "10.2.0.2 10.2.0.1 %d 1", v1);
    way_is("9.9.9.9", want);
    check("a source for one", ROUTE(RTM_NEWROUTE, ADD, "10.7.0.0", 16, .via = "10.1.0.2", .src = "10.1.0.5"), 0);
    snprintf(want, sizeof(want), "10.1.0.2 10.1.0.5 %d 1", v0);
    way_is("10.7.1.1", want);
    check("unreachable", ROUTE(RTM_NEWROUTE, ADD, "10.20.0.0", 16, .type = RTN_UNREACHABLE), 0);
    check("blackhole", ROUTE(RTM_NEWROUTE, ADD, "10.21.0.0", 16, .type = RTN_BLACKHOLE), 0);
    check("prohibit", ROUTE(RTM_NEWROUTE, ADD, "10.22.0.0", 16, .type = RTN_PROHIBIT), 0);
    way_is("10.20.1.1", "errno 113");
    way_is("10.21.1.1", "errno 22");
    way_is("10.22.1.1", "errno 13");

    // The routes from an address go with it, and all of a link's when it is down.
    check("delete the second", addr(RTM_DELADDR, 0, v0, "10.1.0.5", 24, "10.1.0.5", NULL), 0);
    snprintf(want, sizeof(want), "10.2.0.2 10.2.0.1 %d 1", v1);
    way_is("10.7.1.1", want);
    check("down", link_up("v1", 0), 0);
    check("up again", link_up("v1", 1), 0);
    snprintf(want, sizeof(want), "10.1.0.2 10.1.0.1 %d 1", v0);
    // (v0 lost its carrier too, and Linux gives it back a moment later.)
    for (int i = 0; i < 200 && strcmp(way_to("9.9.9.9"), want) != 0; i++)
        usleep(10000);
    way_is("9.9.9.9", want);
    check("the last address", addr(RTM_DELADDR, 0, v0, "10.1.0.1", 24, "10.1.0.1", NULL), 0);
    way_is("9.9.9.9", "errno 101");

    // The same by ioctl, which begins with the address's class.
    check("SIOCSIFADDR", set("v0", SIOCSIFADDR, "172.16.1.1"), 0);
    list_is("its class", RTM_GETADDR, "10.2.0.1/24,10.2.0.1,-,0,0 172.16.1.1/16,172.16.1.1,172.16.255.255,0,0 ");
    check("SIOCSIFNETMASK", set("v0", SIOCSIFNETMASK, "255.255.255.0"), 0);
    check("a mask with a hole", set("v0", SIOCSIFNETMASK, "255.0.255.0"), EINVAL);
    check("SIOCSIFDSTADDR", set("v0", SIOCSIFDSTADDR, "172.16.4.4"), 0);
    list_is("as told", RTM_GETADDR, "10.2.0.1/24,10.2.0.1,-,0,0 172.16.1.1/24,172.16.4.4,172.16.1.255,0,0 ");
    check("no address but a group's", set("v0", SIOCSIFADDR, "224.1.1.1"), EINVAL);
    check("none", set("v0", SIOCSIFADDR, "0.0.0.0"), 0);
    check("then no mask", set("v0", SIOCSIFNETMASK, "255.0.0.0"), EADDRNOTAVAIL);
    check("a name that is taken", rename_link("v0", "v1"), EEXIST);
    check("a name with a number", rename_link("v0", "w%d"), 0);
    check("which is the first free", (long) if_nametoindex("w0"), v0);

    printf("netns_routes: %s\n", failures ? "FAIL" : "PASS");
    return failures != 0;
}
