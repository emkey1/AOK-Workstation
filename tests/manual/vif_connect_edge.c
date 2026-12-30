// A connection by a veth, watched with an edge-triggered epoll, which is how Go,
// nginx and Node wait: Docker's port proxy waited for ever for one to a container
// to be made. On the machine's own network and in a private one.
//
//   name      a link is found by a name of 15 characters, the longest there is
//             (Docker's bridges have such names), and a longer one is refused
//   made      connect() without waiting, the socket added to the epoll before it
//             and after it: EPOLLOUT once it is made, and no hangup
//   once      and nothing more until something happens
//   data      what the other end then writes is told of
//   refused   a port nobody listens on: EPOLLERR and EPOLLHUP, unless connect()
//             said so itself (Linux's is always still under way when it returns)
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_link.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#define NAME "vif_connect_edge"
#define LINK "aok-vif-connect"      // 15 characters
#define PORT 8097
static int failures;

#define CHECK(cond, ...) do { if (!(cond)) { printf(NAME ": " __VA_ARGS__); printf("\n"); failures++; } } while (0)
#define MUST(cond, ...) do { if (!(cond)) { printf(NAME ": " __VA_ARGS__); printf(" (errno %d: %s)\n", errno, strerror(errno)); fflush(stdout); exit(1); } } while (0)

#ifndef VETH_INFO_PEER
#define VETH_INFO_PEER 1
#endif

// ---- a little rtnetlink ----------------------------------------------------

struct req {
    char buf[1024];
    struct nlmsghdr *hdr;
};

static void req_init(struct req *r, int type, int flags, size_t body) {
    memset(r->buf, 0, sizeof(r->buf));
    r->hdr = (struct nlmsghdr *) r->buf;
    r->hdr->nlmsg_len = NLMSG_LENGTH(body);
    r->hdr->nlmsg_type = (uint16_t) type;
    r->hdr->nlmsg_flags = (uint16_t) (NLM_F_REQUEST | flags);
    r->hdr->nlmsg_seq = 1;
}

static void *req_body(struct req *r) { return NLMSG_DATA(r->hdr); }

static struct rtattr *attr_add(struct req *r, int type, const void *data, size_t len) {
    struct rtattr *a = (struct rtattr *) (r->buf + NLMSG_ALIGN(r->hdr->nlmsg_len));
    a->rta_type = (uint16_t) type;
    a->rta_len = (uint16_t) RTA_LENGTH(len);
    if (len != 0)
        memcpy(RTA_DATA(a), data, len);
    r->hdr->nlmsg_len = NLMSG_ALIGN(r->hdr->nlmsg_len) + RTA_ALIGN(a->rta_len);
    return a;
}

static void attr_end(struct req *r, struct rtattr *nest) {
    nest->rta_len = (uint16_t) (r->buf + r->hdr->nlmsg_len - (char *) nest);
}

// The request's ack: 0 or -errno.
static int nl_call(struct req *r) {
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0)
        return -errno;
    r->hdr->nlmsg_flags |= NLM_F_ACK;
    if (send(fd, r->buf, r->hdr->nlmsg_len, 0) < 0) {
        int e = errno;
        close(fd);
        return -e;
    }
    char reply[4096];
    ssize_t n = recv(fd, reply, sizeof(reply), 0);
    close(fd);
    if (n < (ssize_t) sizeof(struct nlmsghdr))
        return -EIO;
    struct nlmsghdr *h = (struct nlmsghdr *) reply;
    if (h->nlmsg_type != NLMSG_ERROR)
        return -EIO;
    return ((struct nlmsgerr *) NLMSG_DATA(h))->error;
}

static int veth_add(const char *name, const char *peer, pid_t peer_ns_pid) {
    struct req r;
    req_init(&r, RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, sizeof(struct ifinfomsg));
    attr_add(&r, IFLA_IFNAME, name, strlen(name) + 1);
    struct rtattr *info = attr_add(&r, IFLA_LINKINFO, NULL, 0);
    attr_add(&r, IFLA_INFO_KIND, "veth", 5);
    struct rtattr *data = attr_add(&r, IFLA_INFO_DATA, NULL, 0);
    struct rtattr *peer_attr = attr_add(&r, VETH_INFO_PEER, NULL, 0);
    // The peer's own ifinfomsg, then its attributes.
    struct ifinfomsg empty = {0};
    memcpy(r.buf + r.hdr->nlmsg_len, &empty, sizeof(empty));
    r.hdr->nlmsg_len += NLMSG_ALIGN(sizeof(empty));
    attr_add(&r, IFLA_IFNAME, peer, strlen(peer) + 1);
    if (peer_ns_pid > 0) {
        uint32_t pid = (uint32_t) peer_ns_pid;
        attr_add(&r, IFLA_NET_NS_PID, &pid, sizeof(pid));
    }
    attr_end(&r, peer_attr);
    attr_end(&r, data);
    attr_end(&r, info);
    return nl_call(&r);
}

static int link_up(const char *name) {
    struct req r;
    req_init(&r, RTM_NEWLINK, 0, sizeof(struct ifinfomsg));
    struct ifinfomsg *msg = req_body(&r);
    msg->ifi_index = (int) if_nametoindex(name);
    msg->ifi_flags = IFF_UP;
    msg->ifi_change = IFF_UP;
    return msg->ifi_index == 0 ? -ENODEV : nl_call(&r);
}

static int addr_add(const char *name, const char *ip, int prefix) {
    struct req r;
    req_init(&r, RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL, sizeof(struct ifaddrmsg));
    struct ifaddrmsg *msg = req_body(&r);
    msg->ifa_family = AF_INET;
    msg->ifa_prefixlen = (uint8_t) prefix;
    msg->ifa_index = if_nametoindex(name);
    struct in_addr a;
    inet_pton(AF_INET, ip, &a);
    attr_add(&r, IFA_LOCAL, &a, sizeof(a));
    attr_add(&r, IFA_ADDRESS, &a, sizeof(a));
    return msg->ifa_index == 0 ? -ENODEV : nl_call(&r);
}



// RTM_GETLINK by name: the link's index, or -errno.
static int link_find(const char *name) {
    struct req r;
    req_init(&r, RTM_GETLINK, 0, sizeof(struct ifinfomsg));
    attr_add(&r, IFLA_IFNAME, name, strlen(name) + 1);
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    MUST(fd >= 0 && send(fd, r.buf, r.hdr->nlmsg_len, 0) > 0, "RTM_GETLINK");
    static _Alignas(8) char reply[16384];
    ssize_t n = recv(fd, reply, sizeof(reply), 0);
    close(fd);
    MUST(n >= (ssize_t) sizeof(struct nlmsghdr), "no answer to RTM_GETLINK");
    struct nlmsghdr *h = (struct nlmsghdr *) reply;
    if (h->nlmsg_type == NLMSG_ERROR)
        return ((struct nlmsgerr *) NLMSG_DATA(h))->error;
    return ((struct ifinfomsg *) NLMSG_DATA(h))->ifi_index;
}

// The far end: takes each connection, and writes a byte to it when it is sent one.
static void far_end(int ready, int go) {
    char c;
    MUST(unshare(CLONE_NEWNET) == 0, "unshare");
    MUST(write(ready, "n", 1) == 1 && read(go, &c, 1) == 1, "the other process");
    MUST(link_up("far0") == 0 && addr_add("far0", "10.97.0.2", 24) == 0, "the far end's link");
    int l = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in at = {.sin_family = AF_INET, .sin_port = htons(PORT)};
    MUST(bind(l, (struct sockaddr *) &at, sizeof(at)) == 0 && listen(l, 8) == 0, "listen");
    MUST(write(ready, "l", 1) == 1, "the other process");
    for (;;) {
        int s = accept(l, NULL, NULL);
        if (s < 0)
            continue;
        if (read(s, &c, 1) == 1)
            (void) !write(s, &c, 1);
        while (read(s, &c, 1) > 0)
            ;
        close(s);
    }
}

static uint32_t wait_for(int ep, int ms) {
    struct epoll_event got = {0};
    int n = epoll_wait(ep, &got, 1, ms);
    return n == 1 ? got.events : 0;
}

static void one(const char *where, bool before, int port) {
    const char *when = before ? "before" : "after";
    int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0), ep = epoll_create1(0);
    struct epoll_event ev = {.events = EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET};
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons((uint16_t) port)};
    inet_pton(AF_INET, "10.97.0.2", &to.sin_addr);
    MUST(s >= 0 && ep >= 0, "socket");
    if (before) {
        MUST(epoll_ctl(ep, EPOLL_CTL_ADD, s, &ev) == 0, "epoll_ctl");
        (void) wait_for(ep, 0);     // the hangup of one that is not connected
    }
    int r = connect(s, (struct sockaddr *) &to, sizeof(to));
    CHECK(r == 0 || errno == EINPROGRESS || (port != PORT && errno == ECONNREFUSED), "%s: connect: %s", where, strerror(errno));
    if (r < 0 && errno == ECONNREFUSED) {
        close(s);
        close(ep);
        return;
    }
    if (!before)
        MUST(epoll_ctl(ep, EPOLL_CTL_ADD, s, &ev) == 0, "epoll_ctl");
    uint32_t got = wait_for(ep, 3000);
    int error = -1;
    socklen_t len = sizeof(error);
    if (port != PORT) {
        CHECK((got & (EPOLLERR | EPOLLHUP)) == (EPOLLERR | EPOLLHUP), "%s, added %s: refused: events %#x", where, when, got);
        getsockopt(s, SOL_SOCKET, SO_ERROR, &error, &len);
        CHECK(error == ECONNREFUSED, "%s, added %s: refused: SO_ERROR %d", where, when, error);
    } else {
        CHECK(got == EPOLLOUT, "%s, added %s: made: events %#x, not EPOLLOUT", where, when, got);
        getsockopt(s, SOL_SOCKET, SO_ERROR, &error, &len);
        CHECK(error == 0, "%s, added %s: made: SO_ERROR %d", where, when, error);
        got = wait_for(ep, 100);
        CHECK(got == 0, "%s, added %s: once: events %#x again", where, when, got);
        CHECK(send(s, "x", 1, MSG_NOSIGNAL) == 1, "%s: send: %s", where, strerror(errno));
        for (int i = 0; i < 5 && !(got & EPOLLIN); i++)
            got = wait_for(ep, 1000);
        CHECK(got & EPOLLIN, "%s, added %s: data: events %#x", where, when, got);
    }
    close(s);
    close(ep);
}

static void network(const char *where) {
    int ready[2], go[2];
    char c;
    MUST(pipe(ready) == 0 && pipe(go) == 0, "pipe");
    pid_t far = fork();
    MUST(far >= 0, "fork");
    if (far == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        far_end(ready[1], go[0]);
        _exit(1);
    }
    MUST(read(ready[0], &c, 1) == 1, "the far end");
    int err = veth_add(LINK, "far0", far);
    MUST(err == 0, "%s: a veth: %s", where, strerror(-err));
    int index = link_find(LINK);
    CHECK(index > 0 && index == (int) if_nametoindex(LINK), "%s: name: %s is %d, not %u", where, LINK, index, if_nametoindex(LINK));
    err = link_find(LINK "2");
    CHECK(err < 0, "%s: name: a name of 16 characters finds link %d", where, err);
    MUST(link_up(LINK) == 0 && addr_add(LINK, "10.97.0.1", 24) == 0, "%s: the near end's link", where);
    MUST(write(go[1], "g", 1) == 1 && read(ready[0], &c, 1) == 1, "the far end");
    for (int i = 0; i < 4; i++) {
        one(where, i & 1, PORT);
        one(where, i & 1, PORT + 1);
    }
    kill(far, SIGKILL);     // and the veth goes with its network
    waitpid(far, NULL, 0);
    for (int i = 0; i < 100 && if_nametoindex(LINK) != 0; i++)
        usleep(20000);
    CHECK(if_nametoindex(LINK) == 0, "%s: the veth outlives its other end", where);
}

int main(void) {
    alarm(60);
    network("the machine's network");
    MUST(unshare(CLONE_NEWNET) == 0, "unshare");
    network("a private network");
    if (failures == 0)
        printf(NAME ": PASS\n");
    return failures != 0;
}
