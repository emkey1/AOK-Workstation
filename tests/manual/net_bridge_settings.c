// What a bridge and its ports are set to, by each way there is to see it and to set
// it: rtnetlink, /sys/class/net/NAME/{bridge,brport,brif,master,brforward} and brctl's
// ioctls. The expectations are Linux 6.12's. As an ordinary user it runs in a user
// namespace; net_bridge_nat.c has the namespaces and the rtnetlink.
//
//   address    a bridge nobody gave an address has the lowest of its ports', and none
//              with the last gone; one that was given one keeps it
//   defaults   the settings a new bridge and a new port have, in both places
//   set        what is taken, what is made of it, and what is refused and how
//   links      master, brif/ and brport/bridge lead where they say
//   ioctl      a bridge made, filled, emptied and taken away as brctl does
//   lists      `bridge link` and `bridge fdb`: the ports, and who is behind them
//   forwards   two isolated ports do not hear of each other but do of the bridge; a
//              port that is not forwarding hears nobody
#define main net_bridge_nat_main
#include "net_bridge_nat.c"
#undef main
#undef NAME
#define NAME "net_bridge_settings"
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>

static char sys[64];

static const char *path_of(const char *name) {
    static char path[256];
    snprintf(path, sizeof(path), "%s/class/net/%s", sys, name);
    return path;
}

static const char *text_of(const char *name) {
    static char text[256];
    int fd = open(path_of(name), O_RDONLY);
    ssize_t n = fd < 0 ? -1 : read(fd, text, sizeof(text) - 1);
    if (n < 0)
        snprintf(text, sizeof(text), "(%s)", strerror(errno));
    else
        text[n] = '\0';
    if (n > 0 && text[n - 1] == '\n')
        text[n - 1] = '\0';
    if (fd >= 0)
        close(fd);
    return text;
}

static void file_says(const char *name, const char *want) {
    const char *text = text_of(name);
    if (strcmp(text, want) != 0) {
        printf(NAME ": %s says \"%s\", not \"%s\"\n", name, text, want);
        failures++;
    }
}

// The same in a moment: Linux tells of a carrier a little after there is one.
static void file_comes_to_say(const char *name, const char *want) {
    for (int i = 0; i < 150 && strcmp(text_of(name), want) != 0; i++)
        usleep(20000);
    file_says(name, want);
}

static void leads(const char *name, const char *want) {
    char to[128];
    ssize_t n = readlink(path_of(name), to, sizeof(to) - 1);
    to[n < 0 ? 0 : n] = '\0';
    struct stat st;
    CHECK(strcmp(to, want) == 0 && stat(path_of(name), &st) == 0, "%s leads to \"%s\", not \"%s\"", name, to, want);
}

// Written to its file: what came of it, and what the file says then.
static void wrote(const char *name, const char *text, int want, const char *then) {
    int err = write_file(path_of(name), text);
    if (err != want) {
        printf(NAME ": \"%s\" to %s: %s, not %s\n", text, name, strerror(err), strerror(want));
        failures++;
    }
    file_says(name, then);
}

// ---- rtnetlink ---------------------------------------------------------------

#define DATA 2
#define SLAVE_DATA 5

static int set_value(const char *name, int which, int number, uint64_t value, size_t size) {
    struct req r;
    req_init(&r, RTM_NEWLINK, 0, sizeof(struct ifinfomsg));
    ((struct ifinfomsg *) req_body(&r))->ifi_index = (int) if_nametoindex(name);
    struct rtattr *info = attr_add(&r, IFLA_LINKINFO, NULL, 0);
    if (which == DATA)
        attr_add(&r, IFLA_INFO_KIND, "bridge", 7);
    else
        attr_add(&r, 4, "bridge", 7);       // IFLA_INFO_SLAVE_KIND
    struct rtattr *data = attr_add(&r, which, NULL, 0);
    attr_add(&r, number, &value, size);
    attr_end(&r, data);
    attr_end(&r, info);
    return nl_call(&r);
}

static int set_mac(const char *name, int last) {
    struct req r;
    const uint8_t mac[6] = {2, 0, 0, 0, 0, (uint8_t) last};
    req_init(&r, RTM_NEWLINK, 0, sizeof(struct ifinfomsg));
    ((struct ifinfomsg *) req_body(&r))->ifi_index = (int) if_nametoindex(name);
    attr_add(&r, IFLA_ADDRESS, mac, 6);
    return nl_call(&r);
}

static int no_master(const char *name) {
    struct req r;
    const uint32_t none = 0;
    req_init(&r, RTM_NEWLINK, 0, sizeof(struct ifinfomsg));
    ((struct ifinfomsg *) req_body(&r))->ifi_index = (int) if_nametoindex(name);
    attr_add(&r, IFLA_MASTER, &none, 4);
    return nl_call(&r);
}

// A dump, or the answer to one question: the length of it all.
static ssize_t ask(struct req *r, char *out, size_t size) {
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    size_t len = 0;
    bool more = true;
    MUST(fd >= 0 && send(fd, r->buf, r->hdr->nlmsg_len, 0) > 0, "a request");
    while (more) {
        ssize_t n = recv(fd, out + len, size - len, 0);
        const ssize_t got = n;
        MUST(n > 0, "an answer");
        for (struct nlmsghdr *h = (struct nlmsghdr *) (out + len); NLMSG_OK(h, (size_t) n); h = NLMSG_NEXT(h, n))
            more = (h->nlmsg_flags & NLM_F_MULTI) && h->nlmsg_type != NLMSG_DONE && h->nlmsg_type != NLMSG_ERROR;
        len += (size_t) got;
        if (!(r->hdr->nlmsg_flags & NLM_F_DUMP))
            more = false;
    }
    close(fd);
    return (ssize_t) len;
}

static struct rtattr *attr_in(void *first, int len, int type) {
    for (struct rtattr *a = first; RTA_OK(a, len); a = RTA_NEXT(a, len))
        if ((a->rta_type & 0x3fff) == type)
            return a;
    return NULL;
}

// One setting, as the link's own listing has it; -1 when it has none.
static int64_t value_of(const char *name, int which, int number) {
    static char out[16384];
    struct req r;
    uint64_t value = 0;
    req_init(&r, RTM_GETLINK, 0, sizeof(struct ifinfomsg));
    ((struct ifinfomsg *) req_body(&r))->ifi_index = (int) if_nametoindex(name);
    ask(&r, out, sizeof(out));
    struct nlmsghdr *h = (struct nlmsghdr *) out;
    if (h->nlmsg_type != RTM_NEWLINK)
        return -1;
    struct rtattr *a = attr_in(IFLA_RTA(NLMSG_DATA(h)), (int) IFLA_PAYLOAD(h), IFLA_LINKINFO);
    a = a != NULL ? attr_in(RTA_DATA(a), (int) RTA_PAYLOAD(a), which) : NULL;
    a = a != NULL ? attr_in(RTA_DATA(a), (int) RTA_PAYLOAD(a), number) : NULL;
    if (a == NULL || RTA_PAYLOAD(a) > 8)
        return -1;
    memcpy(&value, RTA_DATA(a), RTA_PAYLOAD(a));
    return (int64_t) value;
}

static void has(const char *name, int which, int number, int64_t want) {
    int64_t value = value_of(name, which, number);
    if (value != want) {
        printf(NAME ": %s's %s %d is %lld, not %lld\n", name, which == DATA ? "setting" : "port setting", number,
                (long long) value, (long long) want);
        failures++;
    }
}

static void address(void) {
    MUST(link_add_kind("br0", "bridge") == 0 && veth_add("v0", "w0", 0) == 0 && veth_add("v1", "w1", 0) == 0, "the links");
    MUST(set_mac("v0", 5) == 0 && set_mac("v1", 3) == 0, "their addresses");
    file_says("br0/bridge/bridge_id", "8000.000000000000");
    CHECK(link_master("v0", "br0") == 0, "v0 into br0");
    file_says("br0/address", "02:00:00:00:00:05");
    CHECK(link_master("v1", "br0") == 0, "v1 into br0");
    file_says("br0/address", "02:00:00:00:00:03");
    file_says("br0/bridge/bridge_id", "8000.020000000003");
    file_says("v1/brport/designated_root", "8000.020000000003");
    CHECK(set_mac("v1", 9) == 0, "v1's address");
    file_says("br0/address", "02:00:00:00:00:05");
    CHECK(no_master("v0") == 0, "v0 out of br0");
    file_says("br0/address", "02:00:00:00:00:09");
    CHECK(no_master("v1") == 0, "v1 out of br0");
    file_says("br0/address", "00:00:00:00:00:00");
    CHECK(set_mac("br0", 0xaa) == 0 && link_master("v0", "br0") == 0 && link_master("v1", "br0") == 0, "br0's own address");
    file_says("br0/address", "02:00:00:00:00:aa");
    file_says("br0/bridge/root_id", "8000.0200000000aa");
}

static void defaults(void) {
    static const struct {const char *file, *text;} bridge[] = {
        {"ageing_time", "30000"}, {"default_pvid", "1"}, {"forward_delay", "1500"}, {"group_addr", "01:80:c2:00:00:00"},
        {"group_fwd_mask", "0x0"}, {"hash_elasticity", "16"}, {"hash_max", "4096"}, {"hello_time", "200"},
        {"max_age", "2000"}, {"multicast_igmp_version", "2"}, {"multicast_router", "1"}, {"multicast_snooping", "1"},
        {"multicast_startup_query_interval", "3124"}, {"nf_call_iptables", "0"}, {"no_linklocal_learn", "0"},
        {"priority", "32768"}, {"root_port", "0"}, {"stp_state", "0"}, {"vlan_filtering", "0"}, {"vlan_protocol", "0x8100"},
    }, port[] = {
        {"backup_port", ""}, {"broadcast_flood", "1"}, {"designated_port", "32769"}, {"group_fwd_mask", "0x0"},
        {"hairpin_mode", "0"}, {"isolated", "0"}, {"learning", "1"}, {"multicast_router", "1"}, {"path_cost", "2"},
        {"port_id", "0x8001"}, {"port_no", "0x1"}, {"priority", "32"}, {"state", "0"}, {"unicast_flood", "1"},
    };
    char name[64];
    for (size_t i = 0; i < sizeof(bridge) / sizeof(bridge[0]); i++) {
        snprintf(name, sizeof(name), "br0/bridge/%s", bridge[i].file);
        file_says(name, bridge[i].text);
    }
    for (size_t i = 0; i < sizeof(port) / sizeof(port[0]); i++) {
        snprintf(name, sizeof(name), "v0/brport/%s", port[i].file);
        file_says(name, port[i].text);
    }
    file_says("v1/brport/port_no", "0x2");
    has("br0", DATA, 1, 1500);
    has("br0", DATA, 6, 32768);
    has("br0", DATA, 8, 0x0081);            // (the other way round)
    has("br0", DATA, 27, 4096);
    has("br0", DATA, 46, 7ll << 32);
    has("v0", SLAVE_DATA, 2, 32);
    has("v0", SLAVE_DATA, 3, 2);
    has("v0", SLAVE_DATA, 17, 0x8001);
    has("v0", DATA, 1, -1);
    MUST(link_up("v0") == 0 && link_up("v1") == 0 && link_up("w0") == 0 && link_up("w1") == 0, "up");
    file_says("v0/brport/state", "0");           // (its bridge is not)
    MUST(link_up("br0") == 0, "br0 up");
    file_comes_to_say("v0/brport/state", "3");
    file_says("br0/uevent", "DEVTYPE=bridge\nINTERFACE=br0\nIFINDEX=2");
    struct stat st;
    CHECK(stat(path_of("v0/bridge"), &st) < 0 && errno == ENOENT, "a port is no bridge");
    CHECK(stat(path_of("w0/brport"), &st) < 0 && errno == ENOENT, "w0 is no port");
    CHECK(lstat(path_of("w0/master"), &st) < 0 && errno == ENOENT, "w0 has no master");
    CHECK(stat(path_of("br0/bridge/priority"), &st) == 0 && (st.st_mode & 07777) == 0644 && st.st_uid == 0, "priority: mode %o", st.st_mode);
    CHECK(stat(path_of("br0/bridge/flush"), &st) == 0 && (st.st_mode & 07777) == 0200, "flush: mode %o", st.st_mode);
}

static void set(void) {
    wrote("br0/bridge/ageing_time", "0x10", 0, "16");
    wrote("br0/bridge/ageing_time", "x", EINVAL, "16");
    wrote("br0/bridge/forward_delay", "100\n", 0, "100");       // (there is no spanning tree)
    wrote("br0/bridge/stp_state", "2", 0, "1");
    file_says("br0/bridge/forward_delay", "200");
    wrote("br0/bridge/forward_delay", "100", ERANGE, "200");
    CHECK(set_value("v0", SLAVE_DATA, 1, 1, 1) == -EBUSY, "a port's state is the spanning tree's");
    wrote("br0/bridge/stp_state", "0", 0, "0");
    wrote("br0/bridge/hello_time", "50", ERANGE, "200");
    wrote("br0/bridge/priority", "70000", 0, "4464");
    file_says("br0/bridge/bridge_id", "1170.0200000000aa");
    wrote("br0/bridge/group_fwd_mask", "1", EINVAL, "0x0");
    wrote("br0/bridge/group_fwd_mask", "8", 0, "0x8");
    wrote("br0/bridge/group_addr", "01:80:c2:00:00:05", 0, "01:80:c2:00:00:05");
    wrote("br0/bridge/group_addr", "01:80:c2:00:00:01", EINVAL, "01:80:c2:00:00:05");
    wrote("br0/bridge/hash_elasticity", "9", 0, "16");
    wrote("br0/bridge/vlan_protocol", "1", EPROTONOSUPPORT, "0x8100");
    wrote("br0/bridge/default_pvid", "9", 0, "9");
    wrote("br0/bridge/vlan_filtering", "3", 0, "1");
    wrote("br0/bridge/default_pvid", "7", EPERM, "9");
    wrote("br0/bridge/vlan_stats_per_port", "1", EBUSY, "0");
    wrote("br0/bridge/no_linklocal_learn", "1", 0, "1");
    wrote("br0/bridge/root_port", "1", EACCES, "0");
    CHECK(write_file(path_of("br0/bridge/flush"), "1") == 0, "flush");
    wrote("v0/brport/path_cost", "0", ERANGE, "2");
    wrote("v0/brport/path_cost", "9", 0, "9");
    wrote("v0/brport/priority", "64", ERANGE, "32");
    wrote("v0/brport/priority", "63", 0, "63");
    file_says("v0/brport/port_id", "0xfc01");
    wrote("v0/brport/hairpin_mode", "5", 0, "1");
    wrote("v0/brport/hairpin_mode", "0", 0, "0");
    wrote("v0/brport/state", "1", EACCES, "3");
    has("br0", DATA, 46, 7ll << 32 | 1);
    has("br0", DATA, 7, 1);
    has("v0", SLAVE_DATA, 3, 9);

    CHECK(set_value("br0", DATA, 2, 5, 4) == -ERANGE, "a hello time of 50 ms");
    CHECK(set_value("br0", DATA, 39, 4095, 2) == -EINVAL, "VLAN 4095");
    CHECK(set_value("br0", DATA, 22, 3, 1) == -EINVAL, "a multicast router of kind 3");
    CHECK(set_value("br0", DATA, 43, 4, 1) == -EINVAL, "IGMP 4");
    CHECK(set_value("br0", DATA, 33, 1, 8) == 0, "a short query interval");
    file_says("br0/bridge/multicast_query_interval", "100");
    CHECK(set_value("br0", DATA, 46, 1ll << 32, 8) == 0, "no_linklocal_learn off");
    file_says("br0/bridge/no_linklocal_learn", "0");
    CHECK(set_value("v0", SLAVE_DATA, 1, 5, 1) == -EINVAL, "state 5");
    CHECK(set_value("v0", SLAVE_DATA, 25, 3, 1) == 0, "multicast router 3");
    CHECK(set_value("v0", SLAVE_DATA, 31, 2, 2) == -EINVAL, "a port that passes pauses on");
    CHECK(set_value("w0", SLAVE_DATA, 3, 3, 4) == -EOPNOTSUPP, "w0 is no port to set");
    // The same master again is no news, and out and in makes it a new one.
    CHECK(link_master("v0", "br0") == 0, "v0 into br0 again");
    file_says("v0/brport/path_cost", "9");
    CHECK(no_master("v0") == 0 && link_master("v0", "br0") == 0, "v0 out and in");
    file_says("v0/brport/path_cost", "2");

    // Made with its settings, or not at all.
    for (int good = 0; good < 2; good++) {
        struct req r;
        const uint32_t hello = good ? 300 : 5;
        req_init(&r, RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, sizeof(struct ifinfomsg));
        attr_add(&r, IFLA_IFNAME, "br1", 4);
        struct rtattr *info = attr_add(&r, IFLA_LINKINFO, NULL, 0);
        attr_add(&r, IFLA_INFO_KIND, "bridge", 7);
        struct rtattr *data = attr_add(&r, DATA, NULL, 0);
        attr_add(&r, 2, &hello, 4);
        attr_end(&r, data);
        attr_end(&r, info);
        int err = nl_call(&r);
        CHECK(err == (good ? 0 : -ERANGE), "a bridge with a hello time of %u: %s", hello, strerror(-err));
        CHECK((if_nametoindex("br1") != 0) == good, "br1 is %s", good ? "not there" : "there");
    }
    file_says("br1/bridge/hello_time", "300");
}

static void links(void) {
    leads("v0/master", "../br0");
    leads("v0/brport/bridge", "../../br0");
    leads("br0/brif/v0", "../../v0/brport");
    leads("br0/brif/v1", "../../v1/brport");
    file_says("v0/master/bridge/stp_state", "0");
    struct stat st;
    CHECK(lstat(path_of("br0/brif/w0"), &st) < 0 && errno == ENOENT, "w0 is among br0's ports");
}

static int brctl(unsigned long cmd, const char *name, const char *port) {
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", name);
    if (port != NULL)
        ifr.ifr_ifindex = port[0] == '\0' ? 99 : (int) if_nametoindex(port);
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    int err = ioctl(fd, cmd, &ifr) < 0 ? errno : 0;
    close(fd);
    return err;
}

static void ioctls(void) {
    enum {ADD = 0x89a0, DELETE, ADD_PORT, DELETE_PORT};
    static const struct {int cmd; const char *name, *port; int want;} tried[] = {
        {ADD, "bx", NULL, 0}, {ADD, "bx", NULL, EEXIST}, {ADD, "lo", NULL, EEXIST}, {ADD, "a/b", NULL, EINVAL}, {ADD, "", NULL, EINVAL},
        {ADD_PORT, "bx", "w1", 0}, {ADD_PORT, "bx", "w1", EBUSY}, {ADD_PORT, "br0", "w1", EBUSY}, {ADD_PORT, "bx", "lo", EINVAL},
        {ADD_PORT, "bx", "", EINVAL}, {ADD_PORT, "bx", "br0", ELOOP}, {ADD_PORT, "v0", "w0", EOPNOTSUPP}, {ADD_PORT, "zz", "w0", ENODEV},
        {DELETE_PORT, "bx", "w1", 0}, {DELETE_PORT, "bx", "w1", EINVAL}, {DELETE, "br0", NULL, EBUSY}, {DELETE, "bx", NULL, 0},
        {DELETE, "bx", NULL, ENXIO}, {DELETE, "v0", NULL, EPERM}, {DELETE, "br1", NULL, 0},
    };
    for (size_t i = 0; i < sizeof(tried) / sizeof(tried[0]); i++) {
        int err = brctl((unsigned long) tried[i].cmd, tried[i].name, tried[i].port);
        if (err != tried[i].want) {
            printf(NAME ": request %#x of \"%s\" (%s): %s, not %s\n", tried[i].cmd, tried[i].name,
                    tried[i].port != NULL ? tried[i].port : "", strerror(err), strerror(tried[i].want));
            failures++;
        }
    }
    // (w1 was br0's port's far end all along.)
    file_comes_to_say("v1/brport/state", "3");
}

static void lists(void) {
    static char out[32768];
    struct req r;
    int ports = 0, behind = 0, own = 0;
    req_init(&r, RTM_GETLINK, NLM_F_DUMP, sizeof(struct ifinfomsg));
    ((struct ifinfomsg *) req_body(&r))->ifi_family = AF_BRIDGE;
    ssize_t len = ask(&r, out, sizeof(out));
    for (struct nlmsghdr *h = (struct nlmsghdr *) out; NLMSG_OK(h, (size_t) len); h = NLMSG_NEXT(h, len)) {
        if (h->nlmsg_type != RTM_NEWLINK)
            continue;
        struct ifinfomsg *msg = NLMSG_DATA(h);
        struct rtattr *settings = attr_in(IFLA_RTA(msg), (int) IFLA_PAYLOAD(h), IFLA_PROTINFO);
        struct rtattr *state = settings != NULL ? attr_in(RTA_DATA(settings), (int) RTA_PAYLOAD(settings), 1) : NULL;
        ports++;
        CHECK(msg->ifi_family == AF_BRIDGE && (msg->ifi_index == (int) if_nametoindex("v0") || msg->ifi_index == (int) if_nametoindex("v1")),
                "link %d is among the ports", msg->ifi_index);
        CHECK(state != NULL && *(uint8_t *) RTA_DATA(state) == 3, "port %d does not say it forwards", msg->ifi_index);
    }
    CHECK(ports == 2, "%d ports are listed", ports);

    struct {
        uint8_t family, pad[3];
        int32_t ifindex;
        uint16_t state;
        uint8_t flags, type;
    } *entry;
    req_init(&r, RTM_GETNEIGH, NLM_F_DUMP, sizeof(*entry));
    *(uint8_t *) req_body(&r) = AF_BRIDGE;
    // (Who has said nothing yet is not known to Linux.)
    uint8_t mac[6];
    struct ifreq ifr = {0};
    strcpy(ifr.ifr_name, "w0");
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    MUST(ioctl(fd, SIOCGIFHWADDR, &ifr) == 0, "w0's address");
    close(fd);
    memcpy(mac, ifr.ifr_hwaddr.sa_data, 6);
    for (int i = 0; i < 150; i++) {
        uint8_t table[1024];
        bool known = false;
        fd = open(path_of("br0/brforward"), O_RDONLY | O_CLOEXEC);
        len = read(fd, table, sizeof(table));
        close(fd);
        for (ssize_t at = 0; at + 16 <= len; at += 16)
            known |= memcmp(table + at, mac, 6) == 0;
        if (known)
            break;
        usleep(20000);
    }
    len = ask(&r, out, sizeof(out));
    for (struct nlmsghdr *h = (struct nlmsghdr *) out; NLMSG_OK(h, (size_t) len); h = NLMSG_NEXT(h, len)) {
        if (h->nlmsg_type != RTM_NEWNEIGH)
            continue;
        entry = NLMSG_DATA(h);
        struct rtattr *a = attr_in((char *) entry + sizeof(*entry), (int) (h->nlmsg_len - NLMSG_LENGTH(sizeof(*entry))), NDA_LLADDR);
        struct rtattr *master = attr_in((char *) entry + sizeof(*entry), (int) (h->nlmsg_len - NLMSG_LENGTH(sizeof(*entry))), NDA_MASTER);
        if (a == NULL || master == NULL || entry->ifindex != (int) if_nametoindex("v0"))
            continue;
        behind += memcmp(RTA_DATA(a), mac, 6) == 0 && !(entry->state & NUD_PERMANENT);
        own += memcmp(RTA_DATA(a), "\2\0\0\0\0\5", 6) == 0 && (entry->state & NUD_PERMANENT);
    }
    CHECK(behind >= 1, "w0 is not behind v0");
    CHECK(own >= 1, "v0's own address is not there");

    uint8_t table[1024];
    fd = open(path_of("br0/brforward"), O_RDONLY | O_CLOEXEC);
    len = read(fd, table, sizeof(table));
    close(fd);
    behind = own = 0;
    for (ssize_t i = 0; i + 16 <= len; i += 16) {
        behind += memcmp(table + i, mac, 6) == 0 && table[i + 6] == 1 && !table[i + 7];
        own += memcmp(table + i, "\2\0\0\0\0\5", 6) == 0 && table[i + 7] == 1;
    }
    CHECK(len > 0 && len % 16 == 0 && behind >= 1 && own >= 1, "brforward: %zd bytes, %d, %d", len, behind, own);
}

// Does a datagram from `from` reach `to` (in `ns`, where it has the address `ip`)?
static bool hears(int from, int ns, const char *ip) {
    int to = server(ns, SOCK_DGRAM, 7000), fd = sock_in(from, SOCK_DGRAM);
    struct sockaddr_in s = at(ip, 7000);
    struct pollfd p = {.fd = to, .events = POLLIN};
    enter(from);
    (void) sendto(fd, "?", 1, 0, (struct sockaddr *) &s, sizeof(s));
    enter(R);
    bool heard = poll(&p, 1, 700) == 1;
    close(to);
    close(fd);
    return heard;
}

static void forwards(void) {
    MUST(addr_add("br0", "10.99.0.1", 24) == 0, "br0's address");
    ns_make(A);
    ns_make(C);
    MUST(link_move("w0", ns_pid[A]) == 0 && link_move("w1", ns_pid[C]) == 0, "moving the far ends");
    enter(A);
    MUST(addr_add("w0", "10.99.0.2", 24) == 0 && link_up("w0") == 0, "A's end");
    enter(C);
    MUST(addr_add("w1", "10.99.0.3", 24) == 0 && link_up("w1") == 0, "C's end");
    enter(R);
    file_comes_to_say("v0/brport/state", "3");
    file_comes_to_say("v1/brport/state", "3");
    CHECK(hears(A, C, "10.99.0.3"), "C does not hear A");
    wrote("v0/brport/isolated", "1", 0, "1");
    CHECK(hears(A, C, "10.99.0.3"), "C does not hear A, which alone is isolated");
    wrote("v1/brport/isolated", "1", 0, "1");
    CHECK(!hears(A, C, "10.99.0.3"), "C hears A, and both are isolated");
    CHECK(hears(A, R, "10.99.0.1"), "the bridge does not hear A, which is isolated");
    wrote("v1/brport/isolated", "0", 0, "0");
    CHECK(hears(A, C, "10.99.0.3"), "C does not hear A, which alone is isolated again");
    CHECK(set_value("v0", SLAVE_DATA, 1, 4, 1) == 0, "v0 blocked");
    file_says("v0/brport/state", "3");      // (nothing blocks without a spanning tree)
    CHECK(set_value("v0", SLAVE_DATA, 1, 1, 1) == 0, "v0 listening");
    file_says("v0/brport/state", "1");
    CHECK(!hears(A, C, "10.99.0.3"), "C hears A, whose port only listens");
    CHECK(!hears(A, R, "10.99.0.1"), "the bridge hears A, whose port only listens");
    CHECK(set_value("v0", SLAVE_DATA, 1, 3, 1) == 0, "v0 forwarding");
    CHECK(hears(A, C, "10.99.0.3"), "C does not hear A, whose port forwards again");
}

int main(void) {
    alarm(60);
    setvbuf(stdout, NULL, _IONBF, 0);
    const uid_t uid = getuid();
    const gid_t gid = getgid();
    if (unshare(CLONE_NEWNET | CLONE_NEWNS) != 0) {
        char map[64];
        MUST(unshare(CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWNS) == 0, "namespaces");
        snprintf(map, sizeof(map), "0 %u 1", uid);
        MUST(write_file("/proc/self/uid_map", map) == 0, "uid_map");
        (void) write_file("/proc/self/setgroups", "deny");
        snprintf(map, sizeof(map), "0 %u 1", gid);
        MUST(write_file("/proc/self/gid_map", map) == 0, "gid_map");
    }
    MUST((ns_fd[R] = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC)) >= 0, "the network namespace");
    snprintf(sys, sizeof(sys), "/tmp/net_bridge_settings.XXXXXX");
    MUST(mkdtemp(sys) != NULL && mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) == 0 &&
            mount("sysfs", sys, "sysfs", 0, NULL) == 0, "a sysfs of it");
    address();
    defaults();
    set();
    links();
    ioctls();
    lists();
    forwards();
    umount2(sys, MNT_DETACH);
    rmdir(sys);
    printf(NAME ": %s\n", failures == 0 ? "PASS" : "FAIL");
    return failures != 0;
}
