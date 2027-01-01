// The links and the packet-filter rules of the machine's own network come back
// from a checkpoint: a bridge with a veth in it, the veth's other end, a dummy,
// and tables with address translation. What the kernel says of them over
// netlink has to be the same before and after, byte for byte.
//
// Run by checkpoint_links.sh, which saves the machine once `ready` exists and
// makes `go` before it restores it. As root, in the initial network namespace.
#define main net_bridge_nat_main
#include "net_bridge_nat.c"
#undef main

// Everything a dump of `type` answers, but the numbers that count traffic.
static size_t dump_raw(int family, int type, size_t body, char *out, size_t size) {
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, family);
    struct req r;
    req_init(&r, type, NLM_F_DUMP, body);
    if (fd < 0 || send(fd, r.buf, r.hdr->nlmsg_len, 0) < 0)
        return 0;
    size_t len = 0;
    char buf[16384];
    ssize_t n;
    while ((n = recv(fd, buf, sizeof(buf), 0)) > 0)
        for (struct nlmsghdr *h = (struct nlmsghdr *) buf; NLMSG_OK(h, (unsigned) n); h = NLMSG_NEXT(h, n)) {
            if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR) {
                close(fd);
                return len;
            }
            // The links here only: the host's interfaces come and go.
            if (type == RTM_GETLINK) {
                char name[IF_NAMESIZE] = "";
                if_indextoname((unsigned) ((struct ifinfomsg *) NLMSG_DATA(h))->ifi_index, name);
                if (strncmp(name, "ckl", 3) != 0)
                    continue;
            }
            h->nlmsg_pid = 0;
            if (len + h->nlmsg_len <= size)
                memcpy(out + len, h, h->nlmsg_len), len += h->nlmsg_len;
        }
    close(fd);
    return len;
}

static size_t everything(char *out, size_t size) {
    size_t len = dump_raw(NETLINK_ROUTE, RTM_GETLINK, sizeof(struct ifinfomsg), out, size);
    static const int types[] = {NFT_MSG_GETTABLE, NFT_MSG_GETCHAIN, NFT_MSG_GETRULE};
    for (int i = 0; i < 3; i++)
        len += dump_raw(NETLINK_NETFILTER, types[i] | NFNL_SUBSYS_NFTABLES << 8, sizeof(struct nfgenmsg), out + len, size - len);
    return len;
}

int main(void) {
    static char before[65536], after[65536];
    alarm(60);
    MUST((ns_fd[R] = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC)) >= 0, "open the network namespace");
    MUST(link_add_kind("cklbr", "bridge") == 0 && addr_add("cklbr", "10.99.0.1", 24) == 0 && link_up("cklbr") == 0, "a bridge");
    MUST(veth_add("ckla", "cklb", 0) == 0 && link_master("ckla", "cklbr") == 0 && link_up("ckla") == 0 &&
            addr_add("cklb", "10.98.0.1", 24) == 0 && link_up("cklb") == 0, "a veth pair");
    // (Settings of the bridge's and the port's are part of the dump too.)
    CHECK(write_file("/sys/class/net/cklbr/bridge/priority", "77") == 0 && write_file("/sys/class/net/cklbr/bridge/vlan_filtering", "1") == 0 &&
            write_file("/sys/class/net/ckla/brport/path_cost", "9") == 0 && write_file("/sys/class/net/ckla/brport/isolated", "1") == 0, "settings");
    MUST(link_add_kind("ckld", "dummy") == 0 && addr_add("ckld", "10.97.0.1", 32) == 0, "a dummy");
    int err = rules_add();
    MUST(err == 0, "the rules: %s", strerror(-err));
    size_t len = everything(before, sizeof(before));
    MUST(len > 1000, "the dumps have %zu bytes", len);
    printf("OK %zu bytes before\n", len);
    fflush(stdout);
    close(open("/realmnt/ready", O_CREAT | O_WRONLY, 0666));
    while (access("/realmnt/go", F_OK) != 0)
        usleep(100000);
    size_t now = everything(after, sizeof(after));
    CHECK(now == len && memcmp(before, after, len) == 0, "the dumps differ: %zu bytes, now %zu", len, now);
    // And they are links and rules, not only a description.
    // (Any port: the machine's own network is the host's.)
    int listener = server(R, SOCK_STREAM, 0);
    struct sockaddr_in name;
    socklen_t name_len = sizeof(name);
    MUST(getsockname(listener, (struct sockaddr *) &name, &name_len) == 0, "getsockname");
    tcp_case("the bridge's address", R, "10.99.0.1", ntohs(name.sin_port), listener, "10.99.0.1");
    CHECK(rules_remove() == 0, "removing the tables");
    CHECK(link_add_kind("ckld", "dummy") == -EEXIST, "the dummy is not there");
    printf("%s\n", failures == 0 ? "DONE" : "BAD");
    return failures != 0;
}
