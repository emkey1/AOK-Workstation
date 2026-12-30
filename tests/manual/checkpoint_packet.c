// checkpoint_packet.c -- a packet socket across a checkpoint. Driven by
// checkpoint_packet.sh.
//
// The links of the run that ended are not there in the next one, so a program that was
// listening is told what Linux tells one whose link went away: that the network is down,
// once. The memory it shared with the socket (PACKET_RX_RING) stays its own, and it can
// begin again.
//
// Two more are in a private network, as in a container: that is saved with its links, so
// the one bound to a link hears what the other sends from its far end once it was told.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_ether.h>
#include <linux/if_link.h>
#include <linux/if_packet.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

static void report(const char *what, int ok, long got) {
    printf("%s %s (%ld, errno %d)\n", ok ? "OK" : "BAD", what, got, errno);
}

#define PROTO 0x88b5

static struct { struct nlmsghdr head; struct ifinfomsg link; char body[400]; } req;

static struct rtattr *attr(int type, const void *data, size_t len) {
    struct rtattr *a = (struct rtattr *) (void *) ((char *) &req + NLMSG_ALIGN(req.head.nlmsg_len));
    a->rta_type = (unsigned short) type;
    a->rta_len = (unsigned short) RTA_LENGTH(len);
    memcpy(RTA_DATA(a), data, len);
    req.head.nlmsg_len = (unsigned) (NLMSG_ALIGN(req.head.nlmsg_len) + RTA_ALIGN(a->rta_len));
    return a;
}

static void ends(struct rtattr *a) {
    a->rta_len = (unsigned short) ((char *) &req + req.head.nlmsg_len - (char *) a);
}

static int ask(void) {
    char reply[4096];
    int s = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    if (send(s, &req, req.head.nlmsg_len, 0) < 0 || recv(s, reply, sizeof(reply), 0) < (ssize_t) sizeof(struct nlmsghdr))
        return -1;
    close(s);
    return ((struct nlmsgerr *) NLMSG_DATA(reply))->error;
}

static void begin(int flags) {
    memset(&req, 0, sizeof(req));
    req.head = (struct nlmsghdr) {.nlmsg_len = NLMSG_LENGTH(sizeof(req.link)), .nlmsg_type = RTM_NEWLINK,
        .nlmsg_flags = (unsigned short) (NLM_F_REQUEST | NLM_F_ACK | flags), .nlmsg_seq = 1};
}

// A veth pair, both ends here and up.
static int pair_of_links(void) {
    begin(NLM_F_CREATE | NLM_F_EXCL);
    attr(IFLA_IFNAME, "pka", 4);
    struct rtattr *info = attr(IFLA_LINKINFO, "", 0);
    attr(IFLA_INFO_KIND, "veth", 5);
    struct rtattr *data = attr(IFLA_INFO_DATA, "", 0), *peer = attr(1 /* VETH_INFO_PEER */, "", 0);
    req.head.nlmsg_len += (unsigned) NLMSG_ALIGN(sizeof(struct ifinfomsg));
    attr(IFLA_IFNAME, "pkb", 4);
    ends(peer), ends(data), ends(info);
    int err = ask();
    for (int i = 0; err == 0 && i < 2; i++) {
        begin(0);
        req.link = (struct ifinfomsg) {.ifi_index = (int) if_nametoindex(i ? "pkb" : "pka"), .ifi_flags = IFF_UP, .ifi_change = IFF_UP};
        err = ask();
    }
    return err;
}

static int on_link(const char *name) {
    int s = socket(AF_PACKET, SOCK_DGRAM, htons(PROTO));
    struct sockaddr_ll at = {.sll_family = AF_PACKET, .sll_protocol = htons(PROTO), .sll_ifindex = (int) if_nametoindex(name)};
    return s < 0 || bind(s, (void *) &at, sizeof(at)) < 0 ? -1 : s;
}

// What `near` hears of a frame sent on the other link.
static int crosses(int near, int far) {
    char got[60] = "";
    struct sockaddr_ll all = {.sll_family = AF_PACKET, .sll_protocol = htons(PROTO),
        .sll_ifindex = (int) if_nametoindex("pkb"), .sll_halen = 6, .sll_addr = {255, 255, 255, 255, 255, 255}};
    if (sendto(far, "frame", 6, 0, (void *) &all, sizeof(all)) != 6)
        return -1;
    struct pollfd p = {.fd = near, .events = POLLIN};
    return poll(&p, 1, 1000) == 1 && recv(near, got, sizeof(got), MSG_DONTWAIT) >= 6 && strcmp(got, "frame") == 0;
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    int plain = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_ARP)), ring = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    struct tpacket_req req = {.tp_block_size = 16384, .tp_block_nr = 2, .tp_frame_size = 2048, .tp_frame_nr = 16};
    char *m = MAP_FAILED;
    if (plain < 0 || ring < 0 || setsockopt(ring, SOL_PACKET, PACKET_RX_RING, &req, sizeof(req)) < 0 ||
            (m = mmap(NULL, 32768, PROT_READ | PROT_WRITE, MAP_SHARED, ring, 0)) == MAP_FAILED) {
        perror("packet sockets");
        return 1;
    }
    strcpy(m + 20000, "kept");
    if (unshare(CLONE_NEWNET) < 0 || pair_of_links() != 0) {
        perror("a private network");
        return 1;
    }
    const int near = on_link("pka"), far = on_link("pkb");
    if (crosses(near, far) != 1) {
        perror("a frame before the save");
        return 1;
    }
    int fd = open("/realmnt/ready", O_WRONLY | O_CREAT, 0644);
    if (write(fd, "x", 1) != 1)
        return 1;
    close(fd);
    for (int i = 0; i < 600 && access("/realmnt/img", F_OK) != 0; i++)
        usleep(20000);
    usleep(300000);

    struct sockaddr_ll at = {0};
    socklen_t n = sizeof(at);
    int r = getsockname(plain, (void *) &at, &n);
    report("name", r == 0 && at.sll_family == AF_PACKET && ntohs(at.sll_protocol) == ETH_P_ARP, r);
    struct pollfd p[2] = {{.fd = plain, .events = POLLIN}, {.fd = ring, .events = POLLIN}};
    r = poll(p, 2, 1000);
    report("poll", r == 2 && (p[0].revents & POLLERR) && (p[1].revents & POLLERR), r);
    char byte[4];
    const int first = (int) recv(plain, byte, 4, MSG_DONTWAIT), why = errno, second = (int) recv(plain, byte, 4, MSG_DONTWAIT);
    report("told-once", first < 0 && why == ENETDOWN && second < 0 && errno == EAGAIN, why);
    errno = 0;
    int told[2] = {0};
    for (int i = 0; i < 2; i++) {
        socklen_t size = sizeof(told[i]);
        getsockopt(i ? far : near, SOL_SOCKET, SO_ERROR, &told[i], &size);
    }
    report("private-told", told[0] == ENETDOWN && told[1] == ENETDOWN, told[0]);
    r = crosses(near, far);
    report("private-hears", r == 1, r);
    report("memory", strcmp(m + 20000, "kept") == 0, m[20000]);
    munmap(m, 32768);
    r = setsockopt(ring, SOL_PACKET, PACKET_RX_RING, &req, sizeof(req));
    m = mmap(NULL, 32768, PROT_READ | PROT_WRITE, MAP_SHARED, ring, 0);
    report("again", r == 0 && m != MAP_FAILED && m[20000] == 0, r);
    return 0;
}
