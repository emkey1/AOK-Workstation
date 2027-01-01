// What a route says of the connections that take it (RTA_METRICS): kept, told by
// a dump and by `ip route get`, replaced and deleted by, and the MTU is what
// IP_MTU says. AOK took them and forgot them.
//
// Every answer here was taken from Linux 6.12. Needs a network namespace of its
// own: root, or CAP_NET_ADMIN where that is.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef IP_MTU
#define IP_MTU 14
#endif

static int failures, nl, seq, link_index;
static struct {
    struct nlmsghdr h;
    char body[1024];
} req;
static char reply[32768];
static int reply_len;

static void number_is(const char *what, long got, long want) {
    if (got == want)
        return;
    printf("route_metrics: %s: got %ld, expected %ld\n", what, got, want);
    failures++;
}

static void begin(int type, int flags, const void *header, size_t size) {
    memset(&req, 0, sizeof(req));
    req.h.nlmsg_type = type;
    req.h.nlmsg_flags = NLM_F_REQUEST | flags;
    req.h.nlmsg_seq = ++seq;
    memcpy(req.body, header, size);
    req.h.nlmsg_len = NLMSG_LENGTH(size);
}

static struct rtattr *put(int type, const void *data, size_t size) {
    struct rtattr *a = (struct rtattr *) ((char *) &req + NLMSG_ALIGN(req.h.nlmsg_len));
    a->rta_type = type;
    a->rta_len = RTA_LENGTH(size);
    if (size != 0)
        memcpy(RTA_DATA(a), data, size);
    req.h.nlmsg_len = NLMSG_ALIGN(req.h.nlmsg_len) + RTA_ALIGN(a->rta_len);
    return a;
}

static void end_nest(struct rtattr *a) {
    a->rta_len = (char *) &req + req.h.nlmsg_len - (char *) a;
}

// 0, or the error the kernel says, for anything that is not a question.
static int answer(void) {
    send(nl, &req, req.h.nlmsg_len, 0);
    reply_len = recv(nl, reply, sizeof(reply), 0);
    const struct nlmsghdr *h = (const struct nlmsghdr *) reply;
    return h->nlmsg_type == NLMSG_ERROR ? -((const struct nlmsgerr *) NLMSG_DATA(h))->error : 0;
}

struct metric {
    int number;
    unsigned value;
    const char *text;
};

static int route(int type, int flags, const char *dst, int prefix, const struct metric *metrics) {
    const int v6 = strchr(dst, ':') != NULL;
    struct rtmsg m = {.rtm_family = v6 ? AF_INET6 : AF_INET, .rtm_dst_len = prefix, .rtm_table = RT_TABLE_MAIN,
        .rtm_protocol = type == RTM_NEWROUTE ? RTPROT_BOOT : 0, .rtm_scope = type == RTM_NEWROUTE ? 0 : RT_SCOPE_NOWHERE,
        .rtm_type = type == RTM_NEWROUTE ? RTN_UNICAST : 0};
    unsigned char a[16];
    begin(type, NLM_F_ACK | flags, &m, sizeof(m));
    inet_pton(m.rtm_family, dst, a);
    put(RTA_DST, a, v6 ? 16 : 4);
    inet_pton(m.rtm_family, v6 ? "fd09::2" : "10.9.0.2", a);
    put(RTA_GATEWAY, a, v6 ? 16 : 4);
    if (metrics != NULL) {
        struct rtattr *nest = put(RTA_METRICS, NULL, 0);
        for (; metrics->number != 0; metrics++)
            put(metrics->number, metrics->text != NULL ? (const void *) metrics->text : &metrics->value,
                    metrics->text != NULL ? strlen(metrics->text) + 1 : 4);
        end_nest(nest);
    }
    return answer();
}

// The metrics of a message's route, as "2=1300 10=5".
static const char *told(const struct nlmsghdr *h) {
    static char out[256];
    out[0] = '\0';
    const struct rtmsg *m = NLMSG_DATA(h);
    int len = RTM_PAYLOAD(h);
    for (const struct rtattr *a = RTM_RTA(m); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
        if (a->rta_type != RTA_METRICS)
            continue;
        int left = RTA_PAYLOAD(a);
        for (const struct rtattr *b = RTA_DATA(a); RTA_OK(b, left); b = RTA_NEXT(b, left)) {
            size_t at = strlen(out);
            if (b->rta_type == RTAX_CC_ALGO)
                snprintf(out + at, sizeof(out) - at, "%s%d=%s", at ? " " : "", b->rta_type, (const char *) RTA_DATA(b));
            else
                snprintf(out + at, sizeof(out) - at, "%s%d=%u", at ? " " : "", b->rta_type, *(const unsigned *) RTA_DATA(b));
        }
    }
    return out;
}

static void listed_as(const char *dst, int prefix, const char *want) {
    const int family = strchr(dst, ':') != NULL ? AF_INET6 : AF_INET;
    struct rtmsg m = {.rtm_family = family};
    unsigned char a[16];
    char got[256] = "no route";
    inet_pton(family, dst, a);
    begin(RTM_GETROUTE, NLM_F_DUMP, &m, sizeof(m));
    send(nl, &req, req.h.nlmsg_len, 0);
    for (int done = 0; !done;) {
        reply_len = recv(nl, reply, sizeof(reply), 0);
        if (reply_len <= 0)
            break;
        int len = reply_len;
        for (const struct nlmsghdr *h = (const struct nlmsghdr *) reply; NLMSG_OK(h, len); h = NLMSG_NEXT(h, len)) {
            if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR) {
                done = 1;
                break;
            }
            const struct rtmsg *r = NLMSG_DATA(h);
            int left = RTM_PAYLOAD(h);
            if (r->rtm_dst_len != prefix || r->rtm_table != RT_TABLE_MAIN)
                continue;
            for (const struct rtattr *b = RTM_RTA(r); RTA_OK(b, left); b = RTA_NEXT(b, left))
                if (b->rta_type == RTA_DST && memcmp(RTA_DATA(b), a, family == AF_INET ? 4 : 16) == 0)
                    snprintf(got, sizeof(got), "%s", told(h));
        }
    }
    if (strcmp(got, want) != 0) {
        printf("route_metrics: %s in the list: got \"%s\", expected \"%s\"\n", dst, got, want);
        failures++;
    }
}

static void way_told_as(const char *dst, const char *want) {
    struct rtmsg m = {.rtm_family = AF_INET, .rtm_dst_len = 32};
    unsigned char a[4];
    begin(RTM_GETROUTE, 0, &m, sizeof(m));
    inet_pton(AF_INET, dst, a);
    put(RTA_DST, a, 4);
    int err = answer();
    const char *got = err != 0 ? strerror(err) : told((const struct nlmsghdr *) reply);
    if (strcmp(got, want) != 0) {
        printf("route_metrics: the way to %s: got \"%s\", expected \"%s\"\n", dst, got, want);
        failures++;
    }
}

static int mtu_to(const char *dst) {
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(9)};
    inet_pton(AF_INET, dst, &to.sin_addr);
    int s = socket(AF_INET, SOCK_DGRAM, 0), mtu = -1;
    socklen_t len = sizeof(mtu);
    if (connect(s, (struct sockaddr *) &to, sizeof(to)) != 0 || getsockopt(s, IPPROTO_IP, IP_MTU, &mtu, &len) != 0)
        mtu = -errno;
    close(s);
    return mtu;
}

static void link_make(void) {
    struct ifinfomsg m = {.ifi_family = AF_UNSPEC};
    begin(RTM_NEWLINK, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, &m, sizeof(m));
    put(IFLA_IFNAME, "d0", 3);
    struct rtattr *info = put(IFLA_LINKINFO, NULL, 0);
    put(IFLA_INFO_KIND, "dummy", 5);
    end_nest(info);
    number_is("a dummy link", answer(), 0);
    link_index = if_nametoindex("d0");
    m.ifi_index = link_index;
    m.ifi_flags = m.ifi_change = IFF_UP;
    begin(RTM_NEWLINK, NLM_F_ACK, &m, sizeof(m));
    number_is("the link up", answer(), 0);
}

static void address(const char *text, int prefix) {
    const int v6 = strchr(text, ':') != NULL;
    struct ifaddrmsg m = {.ifa_family = v6 ? AF_INET6 : AF_INET, .ifa_prefixlen = prefix, .ifa_index = link_index,
        .ifa_flags = v6 ? IFA_F_NODAD : 0};
    unsigned char a[16];
    begin(RTM_NEWADDR, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, &m, sizeof(m));
    inet_pton(m.ifa_family, text, a);
    put(IFA_LOCAL, a, v6 ? 16 : 4);
    put(IFA_ADDRESS, a, v6 ? 16 : 4);
    number_is("an address", answer(), 0);
}

int main(void) {
    if (unshare(CLONE_NEWNET) != 0) {
        printf("route_metrics: SKIP (no network namespace: %s)\n", strerror(errno));
        return 0;
    }
    nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    link_make();
    address("10.9.0.1", 24);
    address("fd09::1", 64);
    const int add = NLM_F_CREATE | NLM_F_EXCL, change = NLM_F_REPLACE, replace = NLM_F_CREATE | NLM_F_REPLACE;

    number_is("a route with an MTU", route(RTM_NEWROUTE, add, "10.10.0.0", 16, (struct metric[]) {{RTAX_MTU, 1300, 0}, {0}}), 0);
    listed_as("10.10.0.0", 16, "2=1300");
    way_told_as("10.10.1.1", "2=1300");
    number_is("IP_MTU by it", mtu_to("10.10.1.1"), 1300);
    number_is("IP_MTU beside it", mtu_to("10.9.0.2"), 1500);

    const struct metric many[] = {{RTAX_LOCK, 1 << RTAX_MTU, 0}, {RTAX_MTU, 1200, 0}, {RTAX_WINDOW, 5000, 0}, {RTAX_RTT, 240, 0},
        {RTAX_ADVMSS, 1000, 0}, {RTAX_HOPLIMIT, 5, 0}, {RTAX_INITCWND, 20, 0}, {RTAX_INITRWND, 30, 0}, {RTAX_QUICKACK, 1, 0},
        {RTAX_CC_ALGO, 0, "cubic"}, {0}};
    number_is("a route with many", route(RTM_NEWROUTE, add, "10.11.0.0", 16, many), 0);
    listed_as("10.11.0.0", 16, "1=4 2=1200 3=5000 4=240 8=1000 10=5 11=20 14=30 15=1 16=cubic");
    way_told_as("10.11.1.1", "1=4 2=1200 3=5000 4=240 8=1000 10=5 11=20 14=30 15=1 16=cubic");

    number_is("a change", route(RTM_NEWROUTE, change, "10.10.0.0", 16, (struct metric[]) {{RTAX_MTU, 1250, 0}, {0}}), 0);
    listed_as("10.10.0.0", 16, "2=1250");
    number_is("a replacement with none", route(RTM_NEWROUTE, replace, "10.10.0.0", 16, NULL), 0);
    listed_as("10.10.0.0", 16, "");
    number_is("IP_MTU then", mtu_to("10.10.1.1"), 1500);

    number_is("too large an MTU", route(RTM_NEWROUTE, replace, "10.10.0.0", 16, (struct metric[]) {{RTAX_MTU, 90000, 0},
                {RTAX_HOPLIMIT, 300, 0}, {RTAX_ADVMSS, 90000, 0}, {0}}), 0);
    listed_as("10.10.0.0", 16, "2=65520 8=65495 10=255");
    number_is("a number nobody has", route(RTM_NEWROUTE, add, "10.12.0.0", 16, (struct metric[]) {{30, 1, 0}, {0}}), EINVAL);
    number_is("an algorithm nobody has", route(RTM_NEWROUTE, add, "10.12.0.0", 16, (struct metric[]) {{RTAX_CC_ALGO, 0, "aoknone"}, {0}}), EINVAL);
    number_is("a word where a number goes", route(RTM_NEWROUTE, add, "10.12.0.0", 16, (struct metric[]) {{RTAX_MTU, 0, "x"}, {0}}), EINVAL);
    listed_as("10.12.0.0", 16, "no route");

    number_is("a deletion by another MTU", route(RTM_DELROUTE, 0, "10.11.0.0", 16, (struct metric[]) {{RTAX_MTU, 1201, 0}, {0}}), ESRCH);
    number_is("by another algorithm", route(RTM_DELROUTE, 0, "10.11.0.0", 16, (struct metric[]) {{RTAX_CC_ALGO, 0, "reno"}, {0}}), ESRCH);
    number_is("by its own MTU", route(RTM_DELROUTE, 0, "10.11.0.0", 16, (struct metric[]) {{RTAX_MTU, 1200, 0}, {0}}), 0);
    listed_as("10.11.0.0", 16, "no route");

    number_is("one of IPv6", route(RTM_NEWROUTE, add, "fd10::", 64, (struct metric[]) {{RTAX_MTU, 1400, 0}, {RTAX_HOPLIMIT, 9, 0}, {0}}), 0);
    listed_as("fd10::", 64, "2=1400 10=9");

    if (failures != 0) {
        printf("route_metrics: FAIL failures=%d\n", failures);
        return 1;
    }
    printf("route_metrics: PASS\n");
    return 0;
}
