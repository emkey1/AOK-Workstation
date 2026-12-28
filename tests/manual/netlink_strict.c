// What a dump of routes, addresses or links is of. A netlink socket that asked for
// strict checks can name a table, an interface, a protocol or a kind of route, and
// is refused what it gets wrong; any other is sent everything, whatever it wrote.
// pasta and iproute2 ask strictly.
//
// Every answer here was taken from Linux 6.12.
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

#ifndef NETLINK_GET_STRICT_CHK
#define NETLINK_GET_STRICT_CHK 12
#endif
#define FILTERED 0x20   // NLM_F_DUMP_FILTERED

static int failures, nl, strict, seq;
static struct {
    struct nlmsghdr h;
    char body[512];
} req;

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

static void done(const char *what) {
    char reply[4096];
    req.h.nlmsg_flags |= NLM_F_ACK;
    send(nl, &req, req.h.nlmsg_len, 0);
    int n = recv(nl, reply, sizeof(reply), 0), err = -1;
    if (n >= (int) NLMSG_LENGTH(4) && ((struct nlmsghdr *) reply)->nlmsg_type == NLMSG_ERROR)
        err = ((struct nlmsgerr *) NLMSG_DATA(reply))->error;
    if (err != 0) {
        printf("netlink_strict: %s: %s\n", what, strerror(-err));
        failures++;
    }
}
static void dummy(const char *name) {
    struct ifinfomsg m = {.ifi_flags = IFF_UP, .ifi_change = IFF_UP};
    begin(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, &m, sizeof(m));
    put(IFLA_IFNAME, name, strlen(name) + 1);
    struct rtattr *info = put(IFLA_LINKINFO, NULL, 0);
    put(IFLA_INFO_KIND, "dummy", 5);
    info->rta_len = (char *) &req + req.h.nlmsg_len - (char *) info;
    done(name);
}
static void addr(int index, const char *text, int prefix) {
    int v6 = strchr(text, ':') != NULL;
    unsigned char b[16];
    inet_pton(v6 ? AF_INET6 : AF_INET, text, b);
    struct ifaddrmsg m = {.ifa_family = v6 ? AF_INET6 : AF_INET, .ifa_prefixlen = prefix, .ifa_index = index};
    begin(RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL, &m, sizeof(m));
    put(IFA_LOCAL, b, v6 ? 16 : 4);
    done(text);
}

// Send the dump. What came is "4: one letter an interface, 6: the same", with a
// star when each message says it is filtered, then how it ended. Only the main
// table's routes are looked at, and no link-local ones.
static void is(const char *what, const char *want) {
    char got[256] = "", four[64] = "", six[64] = "", reply[32768];
    int filtered = 0, plain = 0, links = 0, ended = 0;
    int fd = strict;
    send(fd, &req, req.h.nlmsg_len, 0);
    while (!ended) {
        int n = recv(fd, reply, sizeof(reply), 0);
        if (n <= 0) {
            strcpy(got, "no end");
            break;
        }
        for (struct nlmsghdr *h = (void *) reply; NLMSG_OK(h, n); h = NLMSG_NEXT(h, n)) {
            if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR) {
                ended = 1;
                snprintf(got, sizeof(got), "4:%s 6:%s links:%d%s end:%d%s%s", four, six, links, filtered && !plain ? " each" : filtered ? " some" : "",
                        *(int *) NLMSG_DATA(h), h->nlmsg_flags & FILTERED ? " filtered" : "", h->nlmsg_type == NLMSG_ERROR ? " (an error)" : "");
                break;
            }
            char name[IF_NAMESIZE] = "?", *to = NULL;
            int index = 0;
            if (h->nlmsg_type == RTM_NEWLINK) {
                links++;
            } else if (h->nlmsg_type == RTM_NEWADDR) {
                struct ifaddrmsg *m = NLMSG_DATA(h);
                to = m->ifa_family == AF_INET6 ? six : four;
                if (m->ifa_scope == RT_SCOPE_LINK)
                    continue;
                index = m->ifa_index;
            } else if (h->nlmsg_type == RTM_NEWROUTE) {
                struct rtmsg *m = NLMSG_DATA(h);
                int len = RTM_PAYLOAD(h), local = 0;
                for (struct rtattr *a = RTM_RTA(m); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
                    if (a->rta_type == RTA_OIF)
                        index = *(int *) RTA_DATA(a);
                    if (a->rta_type == RTA_DST && m->rtm_family == AF_INET6 && *(unsigned char *) RTA_DATA(a) >= 0xfe)
                        local = 1;
                }
                if (m->rtm_table != RT_TABLE_MAIN || local)
                    continue;
                to = m->rtm_family == AF_INET6 ? six : four;
            }
            if (h->nlmsg_flags & FILTERED)
                filtered++;
            else
                plain++;
            if (to != NULL && strlen(to) < 60) {
                if_indextoname(index, name);
                strncat(to, name, 1);
            }
        }
    }
    if (strcmp(got, want) != 0) {
        printf("netlink_strict: %s: got \"%s\", expected \"%s\"\n", what, got, want);
        failures++;
    }
}

struct ask { int family, table, protocol, type, scope, dst_len, tos, flags, attr, value; };
static void routes(const char *what, struct ask w, const char *want) {
    struct rtmsg m = {.rtm_family = w.family, .rtm_table = w.table, .rtm_protocol = w.protocol, .rtm_type = w.type, .rtm_scope = w.scope,
        .rtm_dst_len = w.dst_len, .rtm_tos = w.tos, .rtm_flags = w.flags};
    begin(RTM_GETROUTE, NLM_F_DUMP, &m, sizeof(m));
    if (w.attr)
        put(w.attr, &w.value, 4);
    is(what, want);
}
#define ROUTES(what, want, ...) routes(what, (struct ask) {__VA_ARGS__}, want)
static void addrs(const char *what, struct ifaddrmsg m, const char *want) {
    begin(RTM_GETADDR, NLM_F_DUMP, &m, sizeof(m));
    is(what, want);
}
#define ADDRS(what, want, ...) addrs(what, (struct ifaddrmsg) {__VA_ARGS__}, want)

int main(void) {
    alarm(30);
    if (unshare(CLONE_NEWNET) < 0) {
        printf("netlink_strict: SKIP: no network namespace: %s\n", strerror(errno));
        return 77;
    }
    nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    dummy("a0");
    dummy("b0");
    int a = if_nametoindex("a0"), b = if_nametoindex("b0"), one = 1;
    addr(a, "10.1.0.1", 24);
    addr(a, "fd01::1", 64);
    addr(b, "10.2.0.1", 24);
    addr(b, "fd02::1", 64);
    struct rtmsg via = {.rtm_family = AF_INET, .rtm_table = RT_TABLE_MAIN, .rtm_protocol = RTPROT_STATIC, .rtm_type = RTN_UNICAST};
    unsigned gateway = inet_addr("10.1.0.254");
    begin(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, &via, sizeof(via));
    put(RTA_GATEWAY, &gateway, 4);
    done("a default route");

    // Not strict: everything, whatever the request says.
    strict = nl;
    ROUTES("any", "4:aab 6:ab links:0 end:0", 0);
    ROUTES("any, one interface", "4:aab 6:ab links:0 end:0", .attr = RTA_OIF, .value = b);
    ROUTES("any, nonsense", "4:aab 6:ab links:0 end:0", .dst_len = 8, .scope = 1);
    ROUTES("any, IPv4", "4:aab 6: links:0 end:0", .family = AF_INET, .table = 99);
    ADDRS("any addresses", "4:ab 6:ab links:0 end:0", .ifa_index = b);

    strict = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    if (setsockopt(strict, 270, NETLINK_GET_STRICT_CHK, &one, sizeof(one)) < 0)
        printf("netlink_strict: NETLINK_GET_STRICT_CHK: %s\n", strerror(errno)), failures++;
    ROUTES("strict", "4:aab 6:ab links:0 each end:0", 0);
    ROUTES("main table", "4:aab 6:ab links:0 each end:0 filtered", .table = RT_TABLE_MAIN);
    ROUTES("main table, by attribute", "4: 6:ab links:0 each end:0 filtered", .family = AF_INET6, .attr = RTA_TABLE, .value = RT_TABLE_MAIN);
    ROUTES("one interface", "4:aa 6:a links:0 each end:0 filtered", .attr = RTA_OIF, .value = a);
    ROUTES("the other", "4:b 6: links:0 each end:0 filtered", .family = AF_INET, .attr = RTA_OIF, .value = b);
    ROUTES("as pasta asks", "4: 6:a links:0 each end:0 filtered", .family = AF_INET6, .table = RT_TABLE_MAIN, .type = RTN_UNICAST, .attr = RTA_OIF, .value = a);
    ROUTES("static ones", "4:a 6: links:0 each end:0 filtered", .protocol = RTPROT_STATIC);
    ROUTES("no such protocol", "4: 6: links:0 end:0 filtered", .protocol = 99);
    ROUTES("unreachable ones", "4: 6: links:0 end:0 filtered", .type = RTN_UNREACHABLE, .table = RT_TABLE_MAIN);
    ROUTES("no such table", "4: 6: links:0 end:0 filtered", .table = 99);
    ROUTES("no such table, IPv4", "4: 6: links:0 end:-2 filtered", .family = AF_INET, .table = 99);
    ROUTES("no such table, IPv6", "4: 6: links:0 end:-2 filtered", .family = AF_INET6, .attr = RTA_TABLE, .value = 9999);
    ROUTES("no such interface", "4: 6: links:0 end:-19", .attr = RTA_OIF, .value = 9999);
    ROUTES("the cache", "4: 6: links:0 end:0 filtered", .flags = RTM_F_CLONED);
    ROUTES("a flag", "4: 6: links:0 end:-22", .flags = 1);
    ROUTES("a length", "4: 6: links:0 end:-22", .dst_len = 8);
    ROUTES("a scope", "4: 6: links:0 end:-22", .scope = 1);
    ROUTES("a service", "4: 6: links:0 end:-22", .tos = 1);
    ROUTES("another attribute", "4: 6: links:0 end:-22", .attr = RTA_GATEWAY, .value = 1);
    ADDRS("addresses", "4:ab 6:ab links:0 end:0", 0);
    ADDRS("one interface's", "4:b 6:b links:0 each end:0 filtered", .ifa_index = b);
    ADDRS("and IPv6", "4: 6:a links:0 each end:0 filtered", .ifa_family = AF_INET6, .ifa_index = a);
    ADDRS("nobody's", "4: 6: links:0 end:-19 filtered", .ifa_index = 9999);
    ADDRS("a prefix", "4: 6: links:0 end:-22", .ifa_prefixlen = 8);
    struct ifinfomsg m = {0};
    begin(RTM_GETLINK, NLM_F_DUMP, &m, sizeof(m));
    is("links", "4: 6: links:3 end:0");
    m.ifi_index = a;
    begin(RTM_GETLINK, NLM_F_DUMP, &m, sizeof(m));
    is("one link", "4: 6: links:0 end:-22");
    begin(RTM_GETROUTE, NLM_F_DUMP, "\0\0\0", 4);
    is("a short request", "4: 6: links:0 end:-22");

    if (failures == 0)
        printf("netlink_strict: PASS\n");
    return failures != 0;
}
