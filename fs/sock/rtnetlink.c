#include "fs/sock/sock_internal.h"

int netlink_append_attr_raw(char *buf, size_t cap, size_t *len_io, uint16_t type,
        const void *data, size_t data_len) {
    size_t attr_len = sizeof(struct nlattr_) + data_len;
    size_t aligned_len = NLA_ALIGN(attr_len);
    if (*len_io + aligned_len > cap)
        return _ENOBUFS;
    struct nlattr_ *attr = (struct nlattr_ *) (buf + *len_io);
    attr->nla_len = (uint16_t) attr_len;
    attr->nla_type = type;
    memcpy(attr + 1, data, data_len);
    memset((char *) attr + attr_len, 0, aligned_len - attr_len);
    *len_io += aligned_len;
    return 0;
}

struct netlink_link_info {
    uint32_t index;     // 0: ask host_ifindex_by_name
    uint32_t mtu;
    uint32_t txqlen;
    uint8_t operstate;
    uint8_t carrier;
    uint8_t address[16];
    uint8_t broadcast[16];
    size_t address_len;
    size_t broadcast_len;
};

// An interface's index, from the AF_LINK entry the same getifaddrs list holds
// for it. if_nametoindex gives the same number, but on Darwin it is a whole
// getifaddrs of its own, and a dump asked it once per entry: ~80 host
// getifaddrs for one `ip addr`, or one musl getifaddrs -- which btop makes
// every second its net box is shown. Linux's is one ioctl.
static uint32_t netlink_ifindex_in(const struct ifaddrs *addrs, const char *name) {
#if defined(__APPLE__)
    for (const struct ifaddrs *entry = addrs; entry != NULL; entry = entry->ifa_next) {
        if (entry->ifa_name == NULL || entry->ifa_addr == NULL ||
                entry->ifa_addr->sa_family != AF_LINK || strcmp(entry->ifa_name, name) != 0)
            continue;
        uint32_t index = ((const struct sockaddr_dl *) entry->ifa_addr)->sdl_index;
        if (index != 0)
            return index;
        break;
    }
#else
    (void) addrs;
#endif
    return host_ifindex_by_name(name);
}

static void netlink_fill_link_info(const struct ifaddrs *addrs, const struct ifaddrs *cursor,
        struct netlink_link_info *info) {
    info->index = netlink_ifindex_in(addrs, cursor->ifa_name);
    info->mtu = 1500;
    info->txqlen = 1000;
    info->operstate = (cursor->ifa_flags & IFF_RUNNING) ? IF_OPER_UP_ : IF_OPER_UNKNOWN_;
    // Carrier is what IFF_LOWER_UP reports for a link that is up, and Darwin's
    // IFF_RUNNING is where both come from (netlink_linux_if_flags).
    info->carrier = (cursor->ifa_flags & IFF_RUNNING) ? 1 : 0;
#if defined(__APPLE__)
    if (cursor->ifa_data != NULL) {
        const struct if_data *stats = (const struct if_data *) cursor->ifa_data;
        if (stats->ifi_mtu != 0)
            info->mtu = (uint32_t) stats->ifi_mtu;
    }
    for (const struct ifaddrs *entry = addrs; entry != NULL; entry = entry->ifa_next) {
        if (entry->ifa_name == NULL || entry->ifa_addr == NULL)
            continue;
        if (strcmp(entry->ifa_name, cursor->ifa_name) != 0)
            continue;
        if (entry->ifa_addr->sa_family != AF_LINK)
            continue;
        const struct sockaddr_dl *sdl = (const struct sockaddr_dl *) entry->ifa_addr;
        if (sdl->sdl_alen == 0)
            continue;
        size_t addr_len = sdl->sdl_alen;
        if (addr_len > sizeof(info->address))
            addr_len = sizeof(info->address);
        memcpy(info->address, LLADDR(sdl), addr_len);
        info->address_len = addr_len;
        if ((cursor->ifa_flags & IFF_BROADCAST) && addr_len == 6) {
            memset(info->broadcast, 0xff, addr_len);
            info->broadcast_len = addr_len;
        }
        break;
    }
#endif
}

static bool netlink_addr_is_link_local(const struct sockaddr *sa) {
    if (sa == NULL)
        return false;
    if (sa->sa_family == AF_INET) {
        const uint8_t *bytes = (const uint8_t *) &((const struct sockaddr_in *) sa)->sin_addr;
        return bytes[0] == 169 && bytes[1] == 254;
    }
    if (sa->sa_family == AF_INET6) {
        const uint8_t *bytes = (const uint8_t *) &((const struct sockaddr_in6 *) sa)->sin6_addr;
        return bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80;
    }
    return false;
}

static uint8_t netlink_addr_scope(const struct ifaddrs *ifa) {
    if (ifa->ifa_flags & IFF_LOOPBACK)
        return RT_SCOPE_HOST_;
    if (netlink_addr_is_link_local(ifa->ifa_addr))
        return RT_SCOPE_LINK_;
    return RT_SCOPE_UNIVERSE_;
}

static uint8_t netlink_route_request_family(const void *payload, size_t payload_len) {
    if (payload == NULL || payload_len < sizeof(struct rtgenmsg_))
        return 0;
    return ((const struct rtgenmsg_ *) payload)->rtgen_family;
}

// What a dump is to be of. A socket that has asked for strict checks
// (NETLINK_GET_STRICT_CHK) has its whole request read, and can name a table, an
// interface, a protocol or a kind; any other has its family read, and is sent
// everything. pasta copies one interface's routes into its sandbox so.
struct route_dump {
    uint8_t family, protocol, type;
    uint32_t table;
    int oif;
    uint16_t flags;         // what each message says of it
    uint16_t done_flags;    // and the last one
};
#define NLM_F_DUMP_FILTERED_ 0x20
#define RTM_F_CLONED_DUMP_ 0x200
#define RTM_F_PREFIX_DUMP_ 0x800

static bool link_index_exists(struct net_namespace *ns, int index) {
    if (ns != NULL) {
        struct net_vif_info vif;
        return index == NET_NS_LO_INDEX || net_vif_get(ns, index, NULL, &vif) == 0;
    }
    char name[NET_VIF_NAME_MAX];
    return index > 0 && net_vif_main_name((unsigned) index, name);
}

// (ip_valid_fib_dump_req) An error is the dump's own, for its last message. *none
// is set when there is nothing to list: AOK has no route cache.
static int route_dump_read(struct fd *sock, struct net_namespace *ns, const void *payload, size_t payload_len,
        struct route_dump *dump, bool *none) {
    memset(dump, 0, sizeof(*dump));
    *none = false;
    dump->family = netlink_route_request_family(payload, payload_len);
    struct rtmsg_ req = {0};
    if (payload_len >= sizeof(req))
        memcpy(&req, payload, sizeof(req));
    if (!sock->socket.netlink_get_strict_chk)
        return 0;
    if (payload_len < sizeof(req) || req.rtm_dst_len != 0 || req.rtm_src_len != 0 || req.rtm_tos != 0 || req.rtm_scope != 0 ||
            (req.rtm_flags & ~(RTM_F_CLONED_DUMP_ | RTM_F_PREFIX_DUMP_)) != 0)
        return _EINVAL;
    dump->protocol = req.rtm_protocol;
    dump->type = req.rtm_type;
    dump->table = req.rtm_table;
    const char *attrs = (const char *) payload + NLMSG_ALIGN(sizeof(req));
    size_t attrs_len = payload_len > NLMSG_ALIGN(sizeof(req)) ? payload_len - NLMSG_ALIGN(sizeof(req)) : 0;
    for (size_t off = 0; off + sizeof(struct nlattr_) <= attrs_len;) {
        const struct nlattr_ *attr = (const struct nlattr_ *) (attrs + off);
        uint32_t value;
        if (attr->nla_len < sizeof(*attr) + sizeof(value) || off + attr->nla_len > attrs_len)
            return _EINVAL;
        memcpy(&value, attr + 1, sizeof(value));
        if ((attr->nla_type & 0x3fff) == RTA_TABLE_)
            dump->table = value;
        else if ((attr->nla_type & 0x3fff) == RTA_OIF_)
            dump->oif = (int) value;
        else
            return _EINVAL;
        off += NLA_ALIGN(attr->nla_len);
    }
    if (dump->oif != 0 && !link_index_exists(ns, dump->oif))
        return _ENODEV;
    dump->flags = NLM_F_DUMP_FILTERED_;
    if (req.rtm_flags != 0 || dump->protocol != 0 || dump->type != 0 || dump->table != 0 || dump->oif != 0)
        dump->done_flags = NLM_F_DUMP_FILTERED_;
    if (req.rtm_flags != 0) {
        *none = true;
        return 0;
    }
    if (dump->table != 0 && dump->table != RT_TABLE_MAIN_ && dump->table != RT_TABLE_LOCAL_) {
        // A table is there once a route or a rule has named it.
        int count;
        struct net_vif_route *routes = net_vif_routes(ns, &count);
        bool there = false;
        for (int i = 0; i < count && !there; i++)
            there = routes[i].table == dump->table && (dump->family == AF_UNSPEC || routes[i].v6 == (dump->family == AF_INET6_));
        free(routes);
        *none = !there;
        return there || dump->family == AF_UNSPEC ? 0 : _ENOENT;
    }
    return 0;
}

static bool route_dump_wants(const struct route_dump *dump, const struct rtmsg_ *msg, uint32_t table, int oif) {
    return (dump->table == 0 || dump->table == table) &&
        (dump->protocol == 0 || dump->protocol == msg->rtm_protocol) &&
        (dump->type == 0 || dump->type == msg->rtm_type) &&
        (dump->oif == 0 || dump->oif == oif);
}

// The same of a dump of addresses, which can be one interface's.
// (inet_valid_dump_ifaddr_req)
static int addr_dump_read(struct fd *sock, struct net_namespace *ns, const void *payload, size_t payload_len,
        struct route_dump *dump) {
    memset(dump, 0, sizeof(*dump));
    dump->family = netlink_route_request_family(payload, payload_len);
    if (!sock->socket.netlink_get_strict_chk)
        return 0;
    struct ifaddrmsg_ req;
    if (payload_len < sizeof(req))
        return _EINVAL;
    memcpy(&req, payload, sizeof(req));
    // (IFA_TARGET_NETNSID is the one attribute Linux takes.)
    if (req.ifa_prefixlen != 0 || req.ifa_flags != 0 || req.ifa_scope != 0 || payload_len >= NLMSG_ALIGN(sizeof(req)) + sizeof(struct nlattr_))
        return _EINVAL;
    dump->oif = (int) req.ifa_index;
    if (dump->oif != 0)
        dump->flags = dump->done_flags = NLM_F_DUMP_FILTERED_;
    return dump->oif == 0 || link_index_exists(ns, dump->oif) ? 0 : _ENODEV;
}

// And of links, which cannot be told apart by number here.
static int link_dump_check(struct fd *sock, const void *payload, size_t payload_len) {
    struct ifinfomsg_ req;
    if (!sock->socket.netlink_get_strict_chk)
        return 0;
    if (payload_len < sizeof(req))
        return _EINVAL;
    memcpy(&req, payload, sizeof(req));
    return req.ifi_type != 0 || req.ifi_index != 0 || req.ifi_flags != 0 || req.ifi_change != 0 ? _EINVAL : 0;
}

uint32_t netlink_linux_if_flags(unsigned host_flags) {
    uint32_t linux_flags = 0;
    if (host_flags & IFF_UP)
        linux_flags |= IFF_UP_LINUX_;
    if (host_flags & IFF_BROADCAST)
        linux_flags |= IFF_BROADCAST_LINUX_;
    if (host_flags & IFF_LOOPBACK)
        linux_flags |= IFF_LOOPBACK_LINUX_;
    if (host_flags & IFF_POINTOPOINT)
        linux_flags |= IFF_POINTOPOINT_LINUX_;
    if (host_flags & IFF_RUNNING) {
        // Linux splits "administratively up" (IFF_UP) from "carrier present"
        // (IFF_LOWER_UP, netdevice-level L1 state); Darwin folds both into
        // IFF_RUNNING. systemd-resolved's link_relevant() demands
        // IFF_UP|IFF_LOWER_UP before it will consider a link usable --
        // without LOWER_UP it sees no relevant links, declares
        // io.systemd.Resolve.NetworkDown, and refuses EVERY DNS query (the
        // upstream servers and UDP path never even get tried), which turned
        // all hostname resolution off for the whole Arch guest via
        // nsswitch's "resolve [!UNAVAIL=return]" hard stop.
        //
        // Only when the link is administratively UP, though. Darwin sets
        // IFF_RUNNING on a utun device that is not IFF_UP, and carrier without
        // "up" is not a state Linux produces: every interface on a Linux 6.12
        // box reports UP and LOWER_UP together, never one without the other.
        // wicked rejects the combination outright -- "utun5: unexpected
        // combination of interface flags 0x10040", once per link per scan, in
        // an openSUSE guest. A link left with no flags by this falls through
        // to the IFF_NOARP default below, which is what Linux reports for its
        // own flagless device (sit0), so it stays a link systemd-networkd will
        // accept.
        if (host_flags & IFF_UP)
            linux_flags |= IFF_RUNNING_LINUX_ | IFF_LOWER_UP_LINUX_;
    }
#ifdef IFF_NOARP
    if (host_flags & IFF_NOARP)
        linux_flags |= IFF_NOARP_LINUX_;
#endif
#ifdef IFF_PROMISC
    if (host_flags & IFF_PROMISC)
        linux_flags |= IFF_PROMISC_LINUX_;
#endif
#ifdef IFF_MULTICAST
    if (host_flags & IFF_MULTICAST)
        linux_flags |= IFF_MULTICAST_LINUX_;
#endif
    // A Linux netdev never has an empty flag word: every device type's setup
    // routine sets something, so even a fully-down device carries at least
    // BROADCAST|MULTICAST (ethernet) or NOARP (tunnels). Darwin does have
    // flagless interfaces -- `ifconfig stf0` (the 6to4 tunnel, present on
    // macOS AND iOS) prints literally "flags=0<>" -- and passing that zero
    // through synthesizes a link that cannot exist on Linux.
    //
    // systemd-networkd then SIGABRTs the moment it sees one. link_update_flags()
    // (networkd-link.c) early-returns when the incoming flags and operstate both
    // match what the Link already holds; a freshly allocated Link is zeroed, so
    // flags==0 plus operstate==IF_OPER_UNKNOWN(0) compares equal on the very
    // first RTM_NEWLINK and the function returns BEFORE calling
    // link_update_operstate(). link->carrier_state is left at 0
    // (LINK_OPERSTATE_MISSING), which is one of the two holes in
    // link_carrier_state_table[], so link_carrier_state_to_string() returns NULL
    // and link_save()'s assert(carrier_state) aborts -- taking down networkd on
    // every restart ("Failed to start Network Configuration" in a tight loop).
    //
    // NOARP is the honest floor: it asserts only that the link does no ARP,
    // which is trivially true of one advertising neither broadcast nor
    // multicast, and it is exactly what Linux reports for its own counterpart
    // of this device (`sit0` is "<NOARP>").
    if (linux_flags == 0)
        linux_flags = IFF_NOARP_LINUX_;
    return linux_flags;
}

static uint8_t netlink_guest_family_from_host(sa_family_t family) {
    switch (family) {
        case AF_INET:
            return AF_INET_;
        case AF_INET6:
            return AF_INET6_;
        default:
            return 0;
    }
}

static uint8_t netlink_prefixlen_from_sockaddr(const struct sockaddr *sa) {
    if (sa == NULL)
        return 0;
    const uint8_t *bytes = NULL;
    size_t len = 0;
    if (sa->sa_family == AF_INET) {
        bytes = (const uint8_t *) &((const struct sockaddr_in *) sa)->sin_addr;
        len = sizeof(((const struct sockaddr_in *) sa)->sin_addr);
    } else if (sa->sa_family == AF_INET6) {
        bytes = (const uint8_t *) &((const struct sockaddr_in6 *) sa)->sin6_addr;
        len = sizeof(((const struct sockaddr_in6 *) sa)->sin6_addr);
    } else {
        return 0;
    }
    uint8_t prefix = 0;
    for (size_t i = 0; i < len; i++)
        prefix += (uint8_t) __builtin_popcount(bytes[i]);
    return prefix;
}

// Fills payload/payload_len with one RTM_NEWLINK-shaped ifinfomsg_+attrs
// record for ifname. Shared by the dump path (netlink_append_route_link,
// tagged with the requesting socket's seq and NLM_F_MULTI) and the
// multicast-notification path (netlink_notify_route_link, untagged and
// unflagged like a real spontaneous kernel notification) -- see
// netlink_notify_link_change.
static int netlink_build_link_payload(char *payload, size_t cap, size_t *payload_len_out,
        const char *ifname, unsigned ifflags, const struct netlink_link_info *info) {
    size_t payload_len = sizeof(struct ifinfomsg_);
    memset(payload, 0, cap);
    struct ifinfomsg_ *msg = (struct ifinfomsg_ *) payload;
    msg->ifi_family = AF_UNSPEC;
    msg->ifi_type = (ifflags & IFF_LOOPBACK) ? ARPHRD_LOOPBACK_ : ARPHRD_ETHER_;
    msg->ifi_index = (int32_t) (info->index != 0 ? info->index : host_ifindex_by_name(ifname));
    msg->ifi_flags = netlink_linux_if_flags(ifflags);
    msg->ifi_change = 0xffffffffu;

    int err = netlink_append_attr_raw(payload, cap, &payload_len,
            IFLA_IFNAME_, ifname, strlen(ifname) + 1);
    if (err < 0)
        return err;
    err = netlink_append_attr_raw(payload, cap, &payload_len,
            IFLA_MTU_, &info->mtu, sizeof(info->mtu));
    if (err < 0)
        return err;
    if (info->address_len != 0) {
        err = netlink_append_attr_raw(payload, cap, &payload_len,
                IFLA_ADDRESS_, info->address, info->address_len);
        if (err < 0)
            return err;
    }
    if (info->broadcast_len != 0) {
        err = netlink_append_attr_raw(payload, cap, &payload_len,
                IFLA_BROADCAST_, info->broadcast, info->broadcast_len);
        if (err < 0)
            return err;
    }
    err = netlink_append_attr_raw(payload, cap, &payload_len,
            IFLA_TXQLEN_, &info->txqlen, sizeof(info->txqlen));
    if (err < 0)
        return err;
    err = netlink_append_attr_raw(payload, cap, &payload_len,
            IFLA_OPERSTATE_, &info->operstate, sizeof(info->operstate));
    if (err < 0)
        return err;
    // Linux puts IFLA_CARRIER in every link message (rtnl_fill_ifinfo), so a
    // reader may take its absence as no carrier. waybar's network module does:
    // it starts a link at carrier=false and only this attribute raises it, so
    // without it a working interface showed "Disconnected".
    err = netlink_append_attr_raw(payload, cap, &payload_len,
            IFLA_CARRIER_, &info->carrier, sizeof(info->carrier));
    if (err < 0)
        return err;
    *payload_len_out = payload_len;
    return 0;
}

static int netlink_append_route_link(struct fd *sock, const struct nlmsghdr_ *req_hdr,
        const char *ifname, unsigned ifflags, const struct netlink_link_info *info) {
    char payload[256];
    size_t payload_len;
    int err = netlink_build_link_payload(payload, sizeof(payload), &payload_len,
            ifname, ifflags, info);
    if (err < 0)
        return err;
    return netlink_append_nlmsg(sock, RTM_NEWLINK_, NLM_F_MULTI_,
            req_hdr->nlmsg_seq, payload, payload_len);
}

// The links of a namespace, and what they have, for the end of a listing.
static int netlink_append_vif_links(struct fd *sock, struct net_namespace *ns, const struct nlmsghdr_ *hdr,
        const void *payload, size_t payload_len);
static int net_ns_append_bridge_links(struct fd *sock, struct net_namespace *ns, const struct nlmsghdr_ *hdr,
        const void *payload, size_t payload_len);
static bool link_dump_narrowed(const void *payload, size_t payload_len, int32_t *master, char kind[32]);
static int netlink_append_vif_addrs(struct fd *sock, struct net_namespace *ns, const struct nlmsghdr_ *hdr,
        const struct route_dump *dump);
static int netlink_append_vif_routes(struct fd *sock, struct net_namespace *ns, const struct nlmsghdr_ *hdr,
        const struct route_dump *dump);

static int netlink_append_route_links(struct fd *sock, const struct nlmsghdr_ *req_hdr,
        const void *payload, size_t payload_len) {
    int refused = link_dump_check(sock, payload, payload_len);
    if (refused < 0)
        return netlink_append_done_ex(sock, req_hdr->nlmsg_seq, 0, refused);
    struct ifaddrs *addrs = NULL;
    if (host_ifaddrs_get(&addrs) != 0)
        return _EIO;

    // Linux does NOT filter a link dump by the request's ifi_family: the
    // RTM_GETLINK dump handler is registered under PF_UNSPEC and every other
    // family falls back to it, so AF_INET/AF_INET6/AF_PACKET/AF_NETLINK all
    // return the complete link list. Only PF_BRIDGE has its own handler
    // (rtnl_bridge_getlink), which emits bridge ports only -- none here.
    //
    // We used to drop every link for any family other than AF_UNSPEC/AF_PACKET,
    // which made `ip -4 addr` and `ip -6 addr` print NOTHING: iproute2 asks for
    // the links first (with ifi_family set to the -4/-6 family), builds its
    // ifindex->name map from the reply, then asks for the addresses. The
    // address dump was already correct and filtered properly, but with an empty
    // link map iproute2 has no name to attach an address to and silently drops
    // every one of them. Plain `ip addr` sends AF_UNSPEC and was unaffected,
    // which is why this hid: the family-qualified forms are the only casualties.
    uint8_t family = netlink_route_request_family(payload, payload_len);
    int err = 0;
    int32_t master;
    char kind[32];
    const bool narrowed = link_dump_narrowed(payload, payload_len, &master, kind);
    for (const struct ifaddrs *cursor = addrs; cursor != NULL; cursor = cursor->ifa_next) {
        if (cursor->ifa_name == NULL)
            continue;
        if (family == AF_BRIDGE_ || narrowed)
            continue;
        bool seen = false;
        for (const struct ifaddrs *prev = addrs; prev != cursor; prev = prev->ifa_next) {
            if (prev->ifa_name != NULL && strcmp(prev->ifa_name, cursor->ifa_name) == 0) {
                seen = true;
                break;
            }
        }
        if (seen)
            continue;
        struct netlink_link_info info = {};
        netlink_fill_link_info(addrs, cursor, &info);
        err = netlink_append_route_link(sock, req_hdr, cursor->ifa_name, cursor->ifa_flags, &info);
        if (err < 0)
            break;
    }
    freeifaddrs(addrs);
    if (err >= 0)
        err = family == AF_BRIDGE_ ? net_ns_append_bridge_links(sock, NULL, req_hdr, payload, payload_len) :
            netlink_append_vif_links(sock, NULL, req_hdr, payload, payload_len);
    if (err >= 0)
        err = netlink_append_done(sock, req_hdr->nlmsg_seq);
    return err;
}

// RTM_GETLINK without NLM_F_DUMP asks for one link: by ifi_index, or when that
// is not positive, by IFLA_IFNAME or IFLA_ALT_IFNAME (rtnl_getlink). Linux
// answers with that link alone -- no NLM_F_MULTI, no NLMSG_DONE -- and then the
// ACK if the request asked for one; ENODEV when nothing matches, EINVAL when
// the request names no link. waybar's network module asks this way for the
// link its default route leaves by, and `ip link show dev X` does too. This
// used to answer with the whole link dump, so iproute2 printed the first link,
// lo0, for any name, including one that does not exist.
static int netlink_append_route_link_get(struct fd *sock, const struct nlmsghdr_ *req_hdr,
        const void *payload, size_t payload_len) {
    if (payload_len < sizeof(struct ifinfomsg_))
        return netlink_append_error(sock, req_hdr->nlmsg_seq, req_hdr, _EINVAL);
    const struct ifinfomsg_ *req = (const struct ifinfomsg_ *) payload;
    const void *attrs = (const char *) payload + NLMSG_ALIGN(sizeof(*req));
    size_t attrs_len = payload_len > NLMSG_ALIGN(sizeof(*req))
        ? payload_len - NLMSG_ALIGN(sizeof(*req)) : 0;
    const struct nlattr_ *name = NULL;
    if (req->ifi_index <= 0) {
        name = netlink_attr_find(attrs, attrs_len, IFLA_IFNAME_);
        if (name == NULL)
            name = netlink_attr_find(attrs, attrs_len, IFLA_ALT_IFNAME_);
        if (name == NULL)
            return netlink_append_error(sock, req_hdr->nlmsg_seq, req_hdr, _EINVAL);
    }

    struct ifaddrs *addrs = NULL;
    if (host_ifaddrs_get(&addrs) != 0)
        return _EIO;
    // The first entry for a name, as the dump uses.
    const struct ifaddrs *match = NULL;
    for (const struct ifaddrs *cursor = addrs; cursor != NULL; cursor = cursor->ifa_next) {
        if (cursor->ifa_name == NULL)
            continue;
        if (name != NULL ? netlink_attr_streq(name, cursor->ifa_name)
                : (int32_t) host_ifindex_by_name(cursor->ifa_name) == req->ifi_index) {
            match = cursor;
            break;
        }
    }

    int err;
    if (match == NULL) {
        err = netlink_append_error(sock, req_hdr->nlmsg_seq, req_hdr, _ENODEV);
    } else {
        struct netlink_link_info info = {};
        netlink_fill_link_info(addrs, match, &info);
        char reply[256];
        size_t reply_len;
        err = netlink_build_link_payload(reply, sizeof(reply), &reply_len,
                match->ifa_name, match->ifa_flags, &info);
        if (err >= 0)
            err = netlink_append_nlmsg(sock, RTM_NEWLINK_, 0, req_hdr->nlmsg_seq, reply, reply_len);
        if (err >= 0 && (req_hdr->nlmsg_flags & NLM_F_ACK_))
            err = netlink_append_error(sock, req_hdr->nlmsg_seq, req_hdr, 0);
    }
    freeifaddrs(addrs);
    return err;
}

// Fills payload/payload_len with one RTM_NEWADDR-shaped ifaddrmsg_+attrs
// record for ifa. *payload_len_out == 0 on return with err == 0 means
// "nothing to send" (an address family this emulation doesn't represent),
// not an error -- mirrors netlink_append_route_addr's pre-existing
// "return 0" no-op for that case. Shared by the dump path
// (netlink_append_route_addr) and the notification path
// (netlink_notify_route_addr) -- see netlink_build_link_payload's comment.
static int netlink_build_addr_payload(char *payload, size_t cap, size_t *payload_len_out,
        const struct ifaddrs *addrs, const struct ifaddrs *ifa) {
    size_t payload_len = sizeof(struct ifaddrmsg_);
    memset(payload, 0, cap);
    struct ifaddrmsg_ *msg = (struct ifaddrmsg_ *) payload;
    msg->ifa_family = netlink_guest_family_from_host(ifa->ifa_addr->sa_family);
    msg->ifa_prefixlen = netlink_prefixlen_from_sockaddr(ifa->ifa_netmask);
    msg->ifa_flags = 0;
    msg->ifa_scope = netlink_addr_scope(ifa);
    msg->ifa_index = netlink_ifindex_in(addrs, ifa->ifa_name);

    if (ifa->ifa_addr->sa_family == AF_INET) {
        const struct in_addr *addr = &((const struct sockaddr_in *) ifa->ifa_addr)->sin_addr;
        int err = netlink_append_attr_raw(payload, cap, &payload_len,
                IFA_LOCAL_, addr, sizeof(*addr));
        if (err < 0)
            return err;
        err = netlink_append_attr_raw(payload, cap, &payload_len,
                IFA_ADDRESS_, addr, sizeof(*addr));
        if (err < 0)
            return err;
        if (ifa->ifa_dstaddr != NULL && (ifa->ifa_flags & IFF_POINTOPOINT)) {
            const struct in_addr *dst = &((const struct sockaddr_in *) ifa->ifa_dstaddr)->sin_addr;
            err = netlink_append_attr_raw(payload, cap, &payload_len,
                    IFA_BROADCAST_, dst, sizeof(*dst));
            if (err < 0)
                return err;
        } else if (ifa->ifa_broadaddr != NULL && (ifa->ifa_flags & IFF_BROADCAST)) {
            const struct in_addr *bcast = &((const struct sockaddr_in *) ifa->ifa_broadaddr)->sin_addr;
            err = netlink_append_attr_raw(payload, cap, &payload_len,
                    IFA_BROADCAST_, bcast, sizeof(*bcast));
            if (err < 0)
                return err;
        }
    } else if (ifa->ifa_addr->sa_family == AF_INET6) {
        const struct in6_addr *addr6 = &((const struct sockaddr_in6 *) ifa->ifa_addr)->sin6_addr;
        int err = netlink_append_attr_raw(payload, cap, &payload_len,
                IFA_LOCAL_, addr6, sizeof(*addr6));
        if (err < 0)
            return err;
        err = netlink_append_attr_raw(payload, cap, &payload_len,
                IFA_ADDRESS_, addr6, sizeof(*addr6));
        if (err < 0)
            return err;
    } else {
        *payload_len_out = 0;
        return 0;
    }

    int err = netlink_append_attr_raw(payload, cap, &payload_len,
            IFA_LABEL_, ifa->ifa_name, strlen(ifa->ifa_name) + 1);
    if (err < 0)
        return err;
    // IFA_FLAGS is the u32 extension of ifaddrmsg's u8 ifa_flags field
    // (Linux 3.14+) and modern userspace treats it as mandatory:
    // systemd-resolved's link_address_update_rtnl() does a REQUIRED
    // sd_netlink_message_read_u32(m, IFA_FLAGS, ...) and propagates the
    // -ENODATA on miss all the way out of address coldplug, killing the
    // whole daemon at startup ("Could not create manager: No data
    // available"). All our addresses are host-configured and static, so
    // IFA_F_PERMANENT is the honest value (and carries none of the
    // DEPRECATED/TENTATIVE bits that would make resolved ignore the
    // address).
    uint32_t ifa_flags32 = IFA_F_PERMANENT_;
    err = netlink_append_attr_raw(payload, cap, &payload_len,
            IFA_FLAGS_, &ifa_flags32, sizeof(ifa_flags32));
    if (err < 0)
        return err;
    msg->ifa_flags = (uint8_t) ifa_flags32;
    *payload_len_out = payload_len;
    return 0;
}

static int netlink_append_route_addr(struct fd *sock, const struct nlmsghdr_ *req_hdr, const struct route_dump *dump,
        const struct ifaddrs *addrs, const struct ifaddrs *ifa) {
    char payload[256];
    size_t payload_len = 0;
    int err = netlink_build_addr_payload(payload, sizeof(payload), &payload_len, addrs, ifa);
    if (err < 0)
        return err;
    if (payload_len == 0 || (dump->oif != 0 && (int) ((struct ifaddrmsg_ *) payload)->ifa_index != dump->oif))
        return 0;
    return netlink_append_nlmsg(sock, RTM_NEWADDR_, NLM_F_MULTI_ | dump->flags,
            req_hdr->nlmsg_seq, payload, payload_len);
}

static int netlink_append_route_addrs(struct fd *sock, const struct nlmsghdr_ *req_hdr,
        const void *payload, size_t payload_len) {
    struct route_dump dump;
    int refused = addr_dump_read(sock, NULL, payload, payload_len, &dump);
    if (refused < 0)
        return netlink_append_done_ex(sock, req_hdr->nlmsg_seq, dump.done_flags, refused);
    struct ifaddrs *addrs = NULL;
    if (host_ifaddrs_get(&addrs) != 0)
        return _EIO;

    uint8_t family = dump.family;
    int err = 0;
    for (const struct ifaddrs *cursor = addrs; cursor != NULL; cursor = cursor->ifa_next) {
        if (cursor->ifa_name == NULL || cursor->ifa_addr == NULL)
            continue;
        if (cursor->ifa_addr->sa_family != AF_INET && cursor->ifa_addr->sa_family != AF_INET6)
            continue;
        if (family != AF_UNSPEC && family != 0 &&
                netlink_guest_family_from_host(cursor->ifa_addr->sa_family) != family)
            continue;
        err = netlink_append_route_addr(sock, req_hdr, &dump, addrs, cursor);
        if (err < 0)
            break;
    }
    freeifaddrs(addrs);
    if (err >= 0)
        err = netlink_append_vif_addrs(sock, NULL, req_hdr, &dump);
    if (err >= 0)
        err = netlink_append_done_ex(sock, req_hdr->nlmsg_seq, dump.done_flags, 0);
    return err;
}

// ---------------------------------------------------------------------
// Multicast link/address-change notifications for RTNLGRP_LINK/
// RTNLGRP_IPV4_IFADDR/RTNLGRP_IPV6_IFADDR subscribers.
//
// iSH has no real kernel to generate these spontaneously, so a dedicated
// background thread (netlink_link_watch_thread, started once from main.c)
// polls getifaddrs() periodically, diffs against the previous snapshot,
// and for each interface/address that appeared or disappeared, appends an
// RTM_NEWLINK/RTM_DELLINK/RTM_NEWADDR/RTM_DELADDR message (seq=0, no
// NLM_F_MULTI -- exactly what a real spontaneous kernel notification looks
// like, as opposed to a dump reply) to every currently-open netlink socket
// whose subscribed groups match, then wakes any poller blocked on it.
//
// This exists specifically because subscribing to these groups and then
// waiting for a notification that never arrives is what makes sd-netlink
// managers (systemd-resolved, systemd's own PID 1 netlink setup) hang
// forever once NETLINK_PKTINFO/SO_BINDTOIFINDEX are accepted -- see the
// comments on those two option handlers in sys_setsockopt_guest_abi.
// ---------------------------------------------------------------------

static int netlink_notify_route_link(struct fd *sock, const char *ifname, unsigned ifflags,
        const struct netlink_link_info *info, bool is_new) {
    char payload[256];
    size_t payload_len;
    int err = netlink_build_link_payload(payload, sizeof(payload), &payload_len,
            ifname, ifflags, info);
    if (err < 0)
        return err;
    return netlink_append_nlmsg(sock, is_new ? RTM_NEWLINK_ : RTM_DELLINK_, 0, 0, payload, payload_len);
}

static int netlink_notify_route_addr(struct fd *sock, const struct ifaddrs *ifa, bool is_new) {
    char payload[256];
    size_t payload_len = 0;
    int err = netlink_build_addr_payload(payload, sizeof(payload), &payload_len, NULL, ifa);
    if (err < 0)
        return err;
    if (payload_len == 0)
        return 0;
    return netlink_append_nlmsg(sock, is_new ? RTM_NEWADDR_ : RTM_DELADDR_, 0, 0, payload, payload_len);
}

// Process-wide registry of every currently-open AF_NETLINK socket, so the
// watcher thread has something to fan notifications out to. Membership is
// unconditional (every netlink socket is registered at creation and
// unregistered at close, regardless of its current subscribed groups) --
// the group-match filter is applied per-notification at delivery time
// instead, which keeps registration/deregistration free of any need to
// track group-membership transitions in setsockopt/bind.
lock_t netlink_notify_registry_lock = LOCK_INITIALIZER;
struct list netlink_notify_registry = LIST_INITIALIZER(netlink_notify_registry);

void netlink_notify_register(struct fd *sock) {
    lock(&netlink_notify_registry_lock, 0);
    if (!sock->socket.netlink_notify_registered) {
        list_add(&netlink_notify_registry, &sock->socket.netlink_notify_link);
        sock->socket.netlink_notify_registered = true;
    }
    unlock(&netlink_notify_registry_lock);
}

void netlink_notify_unregister(struct fd *sock) {
    lock(&netlink_notify_registry_lock, 0);
    if (sock->socket.netlink_notify_registered) {
        list_remove(&sock->socket.netlink_notify_link);
        sock->socket.netlink_notify_registered = false;
    }
    unlock(&netlink_notify_registry_lock);
}

// Snapshots every registered fd subscribed to `group` into `candidates`,
// each held with a temporary fd_retain_if_live() reference (so a
// concurrent sock_close() can't free it out from under the caller), and
// returns how many. The registry lock's critical section stays short --
// callers deliver outside it and release each reference with fd_close()
// when done. Silently drops candidates past NETLINK_NOTIFY_MAX_CANDIDATES
// (no real deployment should ever have anywhere near that many concurrent
// netlink subscribers; dropping the excess is far better than an unbounded
// stack array or blocking allocation from this thread).
static size_t netlink_notify_snapshot_candidates(const struct net_namespace *ns, uint32_t group,
        struct fd *candidates[NETLINK_NOTIFY_MAX_CANDIDATES]) {
    uint32_t bit = 1u << (group - 1);
    size_t candidate_count = 0;
    lock(&netlink_notify_registry_lock, 0);
    struct fd *sock;
    list_for_each_entry(&netlink_notify_registry, sock, socket.netlink_notify_link) {
        if (!(sock->socket.netlink_groups & bit) || sock->socket.net_ns != ns)
            continue;
        struct fd *retained = fd_retain_if_live(sock);
        if (retained == NULL)
            continue;
        if (candidate_count < NETLINK_NOTIFY_MAX_CANDIDATES)
            candidates[candidate_count++] = retained;
        else
            fd_close(retained);
    }
    unlock(&netlink_notify_registry_lock);
    return candidate_count;
}

// poll_wakeup() is called with no lock of ours held -- netlink_append_nlmsg
// (called from the two *_route_link/_route_addr builders below) takes and
// releases netlink_reply_lock internally, so by the time poll_wakeup() runs
// here this thread holds nothing that fd's own sock_poll could need,
// avoiding the lock-order hazard documented on poll_wakeup itself (fs/poll.c).
static void netlink_notify_deliver_link(uint32_t group, const char *ifname, unsigned ifflags,
        const struct netlink_link_info *info, bool is_new) {
    struct fd *candidates[NETLINK_NOTIFY_MAX_CANDIDATES];
    size_t count = netlink_notify_snapshot_candidates(NULL, group, candidates);
    for (size_t i = 0; i < count; i++) {
        netlink_notify_route_link(candidates[i], ifname, ifflags, info, is_new);
        poll_wakeup(candidates[i], POLL_READ);
        fd_close(candidates[i]);
    }
}

static void netlink_notify_deliver_addr(uint32_t group, const struct ifaddrs *ifa, bool is_new) {
    struct fd *candidates[NETLINK_NOTIFY_MAX_CANDIDATES];
    size_t count = netlink_notify_snapshot_candidates(NULL, group, candidates);
    for (size_t i = 0; i < count; i++) {
        netlink_notify_route_addr(candidates[i], ifa, is_new);
        poll_wakeup(candidates[i], POLL_READ);
        fd_close(candidates[i]);
    }
}

// ---------------------------------------------------------------------
// Host network-state polling: periodically snapshots getifaddrs(), diffs
// against the previous snapshot, and delivers a notification for each
// interface/address that appeared or disappeared. Bounded arrays (no
// dynamic allocation per interface/address) sized generously past any
// real iSH deployment's interface count; entries past the bound are
// silently dropped from watching, same tradeoff as
// NETLINK_NOTIFY_MAX_CANDIDATES above.
// ---------------------------------------------------------------------

#define NETLINK_WATCH_MAX_LINKS 32
#define NETLINK_WATCH_MAX_ADDRS 64

struct netlink_watch_link {
    char name[IFNAMSIZ_];
    unsigned flags;
    struct netlink_link_info info;
};

struct netlink_watch_addr {
    char ifname[IFNAMSIZ_];
    unsigned ifflags;
    struct sockaddr_storage addr;
    struct sockaddr_storage netmask;
    struct sockaddr_storage dstaddr;
    struct sockaddr_storage broadaddr;
    bool has_dstaddr;
    bool has_broadaddr;
};

struct netlink_watch_snapshot {
    struct netlink_watch_link links[NETLINK_WATCH_MAX_LINKS];
    size_t link_count;
    struct netlink_watch_addr addrs[NETLINK_WATCH_MAX_ADDRS];
    size_t addr_count;
};

static void netlink_watch_capture(struct netlink_watch_snapshot *snap) {
    memset(snap, 0, sizeof(*snap));
    struct ifaddrs *addrs = NULL;
    if (host_ifaddrs_get(&addrs) != 0)
        return;
    for (const struct ifaddrs *cursor = addrs; cursor != NULL; cursor = cursor->ifa_next) {
        if (cursor->ifa_name == NULL)
            continue;
        bool seen_link = false;
        for (size_t i = 0; i < snap->link_count; i++) {
            if (strcmp(snap->links[i].name, cursor->ifa_name) == 0) {
                seen_link = true;
                break;
            }
        }
        if (!seen_link && snap->link_count < NETLINK_WATCH_MAX_LINKS) {
            struct netlink_watch_link *link = &snap->links[snap->link_count++];
            strncpy(link->name, cursor->ifa_name, sizeof(link->name) - 1);
            link->flags = cursor->ifa_flags;
            netlink_fill_link_info(addrs, cursor, &link->info);
        }

        if (cursor->ifa_addr == NULL ||
                (cursor->ifa_addr->sa_family != AF_INET && cursor->ifa_addr->sa_family != AF_INET6) ||
                snap->addr_count >= NETLINK_WATCH_MAX_ADDRS)
            continue;
        struct netlink_watch_addr *a = &snap->addrs[snap->addr_count++];
        strncpy(a->ifname, cursor->ifa_name, sizeof(a->ifname) - 1);
        a->ifflags = cursor->ifa_flags;
        size_t slen = cursor->ifa_addr->sa_family == AF_INET
            ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
        memcpy(&a->addr, cursor->ifa_addr, slen);
        if (cursor->ifa_netmask != NULL)
            memcpy(&a->netmask, cursor->ifa_netmask, slen);
        if ((cursor->ifa_flags & IFF_POINTOPOINT) && cursor->ifa_dstaddr != NULL) {
            memcpy(&a->dstaddr, cursor->ifa_dstaddr, slen);
            a->has_dstaddr = true;
        } else if ((cursor->ifa_flags & IFF_BROADCAST) && cursor->ifa_broadaddr != NULL) {
            memcpy(&a->broadaddr, cursor->ifa_broadaddr, slen);
            a->has_broadaddr = true;
        }
    }
    freeifaddrs(addrs);
}

static bool netlink_watch_link_eq(const struct netlink_watch_link *a, const struct netlink_watch_link *b) {
    return strcmp(a->name, b->name) == 0 && a->flags == b->flags &&
        memcmp(&a->info, &b->info, sizeof(a->info)) == 0;
}

static bool netlink_watch_addr_eq(const struct netlink_watch_addr *a, const struct netlink_watch_addr *b) {
    return strcmp(a->ifname, b->ifname) == 0 && memcmp(&a->addr, &b->addr, sizeof(a->addr)) == 0;
}

// Reconstructs a self-contained struct ifaddrs from a captured snapshot
// entry, so the same netlink_notify_route_addr/netlink_build_addr_payload
// path used for dumps also serves DEL notifications, whose real interface
// state (needed to build the payload) is already gone from the host by the
// time we notice it's missing.
static void netlink_watch_addr_to_ifaddrs(const struct netlink_watch_addr *a, struct ifaddrs *out) {
    memset(out, 0, sizeof(*out));
    out->ifa_name = (char *) a->ifname;
    out->ifa_flags = a->ifflags;
    out->ifa_addr = (struct sockaddr *) &a->addr;
    out->ifa_netmask = (struct sockaddr *) &a->netmask;
    if (a->has_dstaddr)
        out->ifa_dstaddr = (struct sockaddr *) &a->dstaddr;
    if (a->has_broadaddr)
        out->ifa_broadaddr = (struct sockaddr *) &a->broadaddr;
}

static void netlink_watch_diff_and_notify(const struct netlink_watch_snapshot *old,
        const struct netlink_watch_snapshot *cur) {
    for (size_t i = 0; i < old->link_count; i++) {
        bool still_present = false;
        for (size_t j = 0; j < cur->link_count; j++) {
            if (netlink_watch_link_eq(&old->links[i], &cur->links[j])) {
                still_present = true;
                break;
            }
        }
        if (!still_present)
            netlink_notify_deliver_link(RTNLGRP_LINK_, old->links[i].name,
                    old->links[i].flags, &old->links[i].info, false);
    }
    for (size_t j = 0; j < cur->link_count; j++) {
        bool existed_before = false;
        for (size_t i = 0; i < old->link_count; i++) {
            if (netlink_watch_link_eq(&old->links[i], &cur->links[j])) {
                existed_before = true;
                break;
            }
        }
        if (!existed_before)
            netlink_notify_deliver_link(RTNLGRP_LINK_, cur->links[j].name,
                    cur->links[j].flags, &cur->links[j].info, true);
    }

    for (size_t i = 0; i < old->addr_count; i++) {
        bool still_present = false;
        for (size_t j = 0; j < cur->addr_count; j++) {
            if (netlink_watch_addr_eq(&old->addrs[i], &cur->addrs[j])) {
                still_present = true;
                break;
            }
        }
        if (!still_present) {
            struct ifaddrs fake;
            netlink_watch_addr_to_ifaddrs(&old->addrs[i], &fake);
            uint32_t group = old->addrs[i].addr.ss_family == AF_INET6
                ? RTNLGRP_IPV6_IFADDR_ : RTNLGRP_IPV4_IFADDR_;
            netlink_notify_deliver_addr(group, &fake, false);
        }
    }
    for (size_t j = 0; j < cur->addr_count; j++) {
        bool existed_before = false;
        for (size_t i = 0; i < old->addr_count; i++) {
            if (netlink_watch_addr_eq(&old->addrs[i], &cur->addrs[j])) {
                existed_before = true;
                break;
            }
        }
        if (!existed_before) {
            struct ifaddrs fake;
            netlink_watch_addr_to_ifaddrs(&cur->addrs[j], &fake);
            uint32_t group = cur->addrs[j].addr.ss_family == AF_INET6
                ? RTNLGRP_IPV6_IFADDR_ : RTNLGRP_IPV4_IFADDR_;
            netlink_notify_deliver_addr(group, &fake, true);
        }
    }
}

// One dedicated thread for the whole process (started once from
// xX_main_Xx, see fs/sock.h). Heap-allocated snapshots: each is tens of KB
// (32 links + 64 addrs, mostly sockaddr_storage), too large to keep on a
// thread stack twice over comfortably. Sleeps in a single bounded interval
// (not the multi-chunk pattern util/timer.c uses for arbitrary/huge
// durations) since this interval is a small fixed constant, not
// guest-controlled.
static void *netlink_link_watch_thread(void *unused) {
    (void) unused;
    struct netlink_watch_snapshot *prev = malloc(sizeof(*prev));
    struct netlink_watch_snapshot *cur = malloc(sizeof(*cur));
    if (prev == NULL || cur == NULL) {
        free(prev);
        free(cur);
        return NULL;
    }
    netlink_watch_capture(prev);
    while (true) {
        struct timespec interval = {.tv_sec = 5, .tv_nsec = 0};
        nanosleep(&interval, NULL);
        netlink_watch_capture(cur);
        netlink_watch_diff_and_notify(prev, cur);
        struct netlink_watch_snapshot *tmp = prev;
        prev = cur;
        cur = tmp;
    }
    return NULL;
}

void netlink_link_watch_start(void) {
    pthread_t thread;
    if (pthread_create(&thread, NULL, netlink_link_watch_thread, NULL) == 0)
        pthread_detach(thread);
}

static int netlink_append_route_route(struct fd *sock, const struct nlmsghdr_ *req_hdr, const struct route_dump *dump,
        const struct host_route_entry *route) {
    char payload[256] = {};
    size_t payload_len = sizeof(struct rtmsg_);
    struct rtmsg_ *msg = (struct rtmsg_ *) payload;
    msg->rtm_family = AF_INET_;
    msg->rtm_dst_len = route->prefix_len;
    msg->rtm_src_len = 0;
    msg->rtm_tos = 0;
    msg->rtm_table = RT_TABLE_MAIN_;
    msg->rtm_protocol = route->protocol == HOST_ROUTE_PROTOCOL_BOOT ? RTPROT_BOOT_ : RTPROT_KERNEL_;
    msg->rtm_scope = route->scope == HOST_ROUTE_SCOPE_HOST ? RT_SCOPE_HOST_ :
        route->scope == HOST_ROUTE_SCOPE_LINK ? RT_SCOPE_LINK_ : RT_SCOPE_UNIVERSE_;
    msg->rtm_type = RTN_UNICAST_;
    msg->rtm_flags = 0;
    if (!route_dump_wants(dump, msg, msg->rtm_table, (int) route->ifindex))
        return 0;

    // Attributes in fib_dump_info's order. RTA_TABLE is in every route Linux
    // reports (rtm_table alone cannot name a table above 255), and a route
    // through a router carries RTA_GATEWAY: waybar's network module takes the
    // default route to be the one with a gateway.
    uint32_t table = RT_TABLE_MAIN_;
    int err = netlink_append_attr_raw(payload, sizeof(payload), &payload_len,
            RTA_TABLE_, &table, sizeof(table));
    if (err < 0)
        return err;
    if (route->prefix_len != 0) {
        err = netlink_append_attr_raw(payload, sizeof(payload), &payload_len,
                RTA_DST_, &route->destination_be, sizeof(route->destination_be));
        if (err < 0)
            return err;
    }
    if (route->prefsrc_be != 0) {
        err = netlink_append_attr_raw(payload, sizeof(payload), &payload_len,
                RTA_PREFSRC_, &route->prefsrc_be, sizeof(route->prefsrc_be));
        if (err < 0)
            return err;
    }
    if (route->gateway_be != 0) {
        err = netlink_append_attr_raw(payload, sizeof(payload), &payload_len,
                RTA_GATEWAY_, &route->gateway_be, sizeof(route->gateway_be));
        if (err < 0)
            return err;
    }
    err = netlink_append_attr_raw(payload, sizeof(payload), &payload_len,
            RTA_OIF_, &route->ifindex, sizeof(route->ifindex));
    if (err < 0)
        return err;

    return netlink_append_nlmsg(sock, RTM_NEWROUTE_, NLM_F_MULTI_ | dump->flags,
            req_hdr->nlmsg_seq, payload, payload_len);
}

// An IPv6 one, as rt6_fill_node puts it: the metrics are Linux's for a route an
// address makes, a router's advertisement makes, and one to the host itself.
static int netlink_append_route6_route(struct fd *sock, const struct nlmsghdr_ *req_hdr, const struct route_dump *dump,
        const struct host_route6 *route) {
    char payload[256] = {};
    size_t payload_len = sizeof(struct rtmsg_);
    struct rtmsg_ *msg = (struct rtmsg_ *) payload;
    uint32_t table = route->local ? RT_TABLE_LOCAL_ : RT_TABLE_MAIN_;
    uint32_t metric = route->local ? 0 : route->has_gateway ? 1024 : 256;
    msg->rtm_family = AF_INET6_;
    msg->rtm_dst_len = route->prefix_len;
    msg->rtm_table = (uint8_t) table;
    msg->rtm_protocol = route->has_gateway ? RTPROT_RA_ : RTPROT_KERNEL_;
    msg->rtm_scope = RT_SCOPE_UNIVERSE_;
    msg->rtm_type = route->local ? RTN_LOCAL_ : RTN_UNICAST_;
    if (!route_dump_wants(dump, msg, msg->rtm_table, (int) route->ifindex))
        return 0;
    int err = netlink_append_attr_raw(payload, sizeof(payload), &payload_len, RTA_TABLE_, &table, sizeof(table));
    if (err >= 0 && route->prefix_len != 0)
        err = netlink_append_attr_raw(payload, sizeof(payload), &payload_len, RTA_DST_, route->destination, 16);
    if (err >= 0)
        err = netlink_append_attr_raw(payload, sizeof(payload), &payload_len, RTA_PRIORITY_, &metric, sizeof(metric));
    if (err >= 0 && route->has_gateway)
        err = netlink_append_attr_raw(payload, sizeof(payload), &payload_len, RTA_GATEWAY_, route->gateway, 16);
    if (err >= 0)
        err = netlink_append_attr_raw(payload, sizeof(payload), &payload_len, RTA_OIF_, &route->ifindex, sizeof(route->ifindex));
    if (err < 0)
        return err;
    return netlink_append_nlmsg(sock, RTM_NEWROUTE_, NLM_F_MULTI_ | dump->flags, req_hdr->nlmsg_seq, payload, payload_len);
}

static int netlink_append_route6_routes(struct fd *sock, const struct nlmsghdr_ *req_hdr, const struct route_dump *dump) {
    struct host_route6 *routes = NULL;
    size_t count = 0;
    if (host_route6_collect(&routes, &count) != 0)
        return _EIO;
    int err = 0;
    for (size_t i = 0; err >= 0 && i < count; i++)
        err = netlink_append_route6_route(sock, req_hdr, dump, &routes[i]);
    free(routes);
    return err;
}

static int netlink_append_route_routes(struct fd *sock, const struct nlmsghdr_ *req_hdr,
        const void *payload, size_t payload_len) {
    struct route_dump dump;
    bool none;
    int err = 0, refused = route_dump_read(sock, NULL, payload, payload_len, &dump, &none);
    if (refused < 0 || none)
        return netlink_append_done_ex(sock, req_hdr->nlmsg_seq, dump.done_flags, refused);
    if (dump.family == AF_UNSPEC || dump.family == AF_INET_) {
        struct host_route_table routes = {};
        if (host_route_table_collect(&routes) != 0)
            return _EIO;
        for (size_t i = 0; err >= 0 && i < routes.count; i++)
            err = netlink_append_route_route(sock, req_hdr, &dump, &routes.entries[i]);
        host_route_table_free(&routes);
    }
    if (err >= 0 && (dump.family == AF_UNSPEC || dump.family == AF_INET6_))
        err = netlink_append_route6_routes(sock, req_hdr, &dump);
    if (err >= 0)
        err = netlink_append_vif_routes(sock, NULL, req_hdr, &dump);
    return err < 0 ? err : netlink_append_done_ex(sock, req_hdr->nlmsg_seq, dump.done_flags, 0);
}

// ---- rtnetlink in a private network namespace (kernel/net_ns.h) -------------
//
// "lo", index 1: down and without an address until it is told otherwise,
// which is the whole of what a sandbox does to its network before it runs
// anything (bubblewrap: RTM_NEWADDR 127.0.0.1/8, then RTM_NEWLINK IFF_UP;
// systemd for a PrivateNetwork= service: RTM_SETLINK up, and reads it back).
// Then whatever veth and dummy links it is given (fs/net_vif.h): made,
// changed, moved, deleted and addressed here, and listed with "lo".

#define RTM_SETLINK_NET_NS_ 19
#define RTM_DELROUTE_NET_NS_ 25
#define IFLA_LINK_NET_NS_ 5
#define IFLA_LINKINFO_NET_NS_ 18
#define IFLA_LINK_NETNSID_ 37
#define NLM_F_DUMP_FILTERED_ 0x20
#define IFLA_NET_NS_PID_NET_NS_ 19
#define IFLA_NET_NS_FD_NET_NS_ 28
#define IFLA_INFO_KIND_NET_NS_ 1
#define IFLA_INFO_DATA_NET_NS_ 2
#define IFLA_INFO_SLAVE_DATA_ 5
#define IFLA_PROTINFO_ 12
#define IFLA_AF_SPEC_ 26
#define IFLA_BRIDGE_VLAN_INFO_ 2
#define RTEXT_FILTER_BRVLAN_ 2
#define RTEXT_FILTER_BRVLAN_COMPRESSED_ 4
#define IFLA_EXT_MASK_ 29
#define NLA_F_NESTED_ 0x8000
#define RTM_NEWNEIGH_ 28
#define RTM_GETNEIGH_ 30
#define NDA_LLADDR_ 2
#define NDA_CACHEINFO_ 3
#define NDA_MASTER_ 9
#define NDA_FLAGS_EXT_ 15
#define NUD_REACHABLE_ 2
#define NUD_PERMANENT_ 0x80
#define BRIDGE_FDB_MAX 1024
#define IFLA_INFO_SLAVE_KIND_ 4
#define VETH_INFO_PEER_NET_NS_ 1
#define RTPROT_STATIC_NET_NS_ 4
#define RT_TABLE_UNSPEC_NET_NS_ 0
#define NLM_F_EXCL_NET_NS_ 0x200
#define NLM_F_CREATE_NET_NS_ 0x400
#define IF_OPER_DOWN_NET_NS_ 2
#define IF_OPER_LOWERLAYERDOWN_NET_NS_ 3
#define RTNH_F_DEAD_NET_NS_ 1
#define RTNH_F_LINKDOWN_NET_NS_ 16
#define RTNH_F_ONLINK_NET_NS_ 4
#define NLM_F_APPEND_NET_NS_ 0x800
#define RTM_F_CLONED_NET_NS_ 0x200
#define RTN_BROADCAST_NET_NS_ 3
#define RTA_SRC_NET_NS_ 2
#define RTA_MARK_NET_NS_ 16
#define RTA_PREF_NET_NS_ 20
#define RTA_METRICS_NET_NS_ 8
#define RTA_UID_NET_NS_ 25
#define NLM_F_REPLACE_NET_NS_ 0x100
#define CLONE_NEWNET_SOCK_ 0x40000000

unsigned net_ns_lo_flags(struct net_namespace *ns) {
    unsigned flags = IFF_LOOPBACK_LINUX_;
    if (atomic_load(&ns->lo_up))
        flags |= IFF_UP_LINUX_ | IFF_RUNNING_LINUX_ | IFF_LOWER_UP_LINUX_;
    return flags;
}

static int net_ns_append_lo_link(struct fd *sock, struct net_namespace *ns, uint32_t seq, uint16_t msg_flags) {
    char payload[256];
    memset(payload, 0, sizeof(payload));
    size_t len = sizeof(struct ifinfomsg_);
    struct ifinfomsg_ *msg = (struct ifinfomsg_ *) payload;
    msg->ifi_family = AF_UNSPEC;
    msg->ifi_type = ARPHRD_LOOPBACK_;
    msg->ifi_index = NET_NS_LO_INDEX;
    msg->ifi_flags = net_ns_lo_flags(ns);
    msg->ifi_change = 0xffffffffu;
    uint32_t mtu = 65536, txqlen = 1000;
    uint8_t operstate = atomic_load(&ns->lo_up) ? IF_OPER_UNKNOWN_ : IF_OPER_DOWN_NET_NS_;
    uint8_t carrier = atomic_load(&ns->lo_up) ? 1 : 0;
    uint8_t hw[6] = {0};
    int err = netlink_append_attr_raw(payload, sizeof(payload), &len, IFLA_IFNAME_, "lo", 3);
    if (err >= 0)
        err = netlink_append_attr_raw(payload, sizeof(payload), &len, IFLA_MTU_, &mtu, sizeof(mtu));
    if (err >= 0)
        err = netlink_append_attr_raw(payload, sizeof(payload), &len, IFLA_ADDRESS_, hw, sizeof(hw));
    if (err >= 0)
        err = netlink_append_attr_raw(payload, sizeof(payload), &len, IFLA_BROADCAST_, hw, sizeof(hw));
    if (err >= 0)
        err = netlink_append_attr_raw(payload, sizeof(payload), &len, IFLA_TXQLEN_, &txqlen, sizeof(txqlen));
    if (err >= 0)
        err = netlink_append_attr_raw(payload, sizeof(payload), &len, IFLA_OPERSTATE_, &operstate, sizeof(operstate));
    if (err >= 0)
        err = netlink_append_attr_raw(payload, sizeof(payload), &len, IFLA_CARRIER_, &carrier, sizeof(carrier));
    if (err < 0)
        return err;
    return netlink_append_nlmsg(sock, RTM_NEWLINK_, msg_flags, seq, payload, len);
}

// A veth or dummy link, as rtnl_fill_ifinfo puts one: the flags Linux's
// drivers give them (ether_setup's BROADCAST|MULTICAST; a dummy's NOARP), the
// carrier the far end gives a veth, and IFLA_LINKINFO naming the kind, which
// is how `ip -d link` and networkd tell one from the other.
// What a link is, whether it is up or not.
unsigned net_vif_linux_flags(const struct net_vif_info *vif) {
    return (vif->broadcast ? IFF_BROADCAST_LINUX_ : IFF_POINTOPOINT_LINUX_) |
        (vif->multicast ? IFF_MULTICAST_LINUX_ : 0) | (vif->noarp ? IFF_NOARP_LINUX_ : 0);
}

// A tun's IFLA_INFO_DATA: its owner and group in the reader's numbers, if it has
// any, then its type and what its program chose.
static int net_ns_tun_attrs(const struct net_vif_info *vif, char *data, size_t size, size_t *len) {
    int err = 0;
    if (vif->tun.owner != (uint32_t) -1) {
        uint32_t owner = user_ns_from_kuid_munged(current_user_ns(), vif->tun.owner);
        err = netlink_append_attr_raw(data, size, len, 1, &owner, sizeof(owner));
    }
    if (err >= 0 && vif->tun.group != (uint32_t) -1) {
        uint32_t group = user_ns_from_kgid_munged(current_user_ns(), vif->tun.group);
        err = netlink_append_attr_raw(data, size, len, 2, &group, sizeof(group));
    }
    const uint8_t values[] = { // IFLA_TUN_TYPE, PI, VNET_HDR, PERSIST, MULTI_QUEUE
        (uint8_t) (vif->tun.flags & (IFF_TUN_ | IFF_TAP_)), !(vif->tun.flags & IFF_NO_PI_),
        (vif->tun.flags & IFF_VNET_HDR_) != 0, (vif->tun.flags & IFF_TUN_PERSIST_) != 0, 0,
    };
    for (unsigned i = 0; i < sizeof(values) && err >= 0; i++)
        err = netlink_append_attr_raw(data, size, len, (uint16_t) (3 + i), &values[i], 1);
    return err;
}

// What a bridge, or a port of one, is set to: IFLA_BR_* or IFLA_BRPORT_*.
static int bridge_attrs(const struct net_bridge_state *state, bool port, char *data, size_t size, size_t *len) {
    const uint64_t *of = port ? state->port.of : state->conf.of;
    int count, err = 0;
    const struct net_bridge_option *option = net_bridge_options(port, &count);
    for (int i = 0; i < count && err >= 0; i++, option++) {
        uint64_t value = of[option->number];
        uint8_t bytes[8];
        if (option->size == 0)
            continue;
        // (Numbers as the machine has them; an address, an ID and a protocol first byte first.)
        if (option->as == NET_BRIDGE_MAC || option->as == NET_BRIDGE_ID || option->as == NET_BRIDGE_BE16) {
            for (int at = option->size - 1; at >= 0; at--, value >>= 8)
                bytes[at] = (uint8_t) value;
        } else {
            if (!port && option->number == NET_BR_MULTI_BOOLOPT)
                value |= 7ull << 32;        // which of them there are
            memcpy(bytes, &value, sizeof(bytes));
        }
        err = netlink_append_attr_raw(data, size, len, option->number, bytes, option->size);
    }
    return err;
}

// What of them a request sets, in the order Linux takes them: into `set`, or EINVAL.
static int bridge_settings_read(const struct nlattr_ *data, bool port, struct net_bridge_setting *set) {
    const void *attrs = data + 1;
    const size_t attrs_len = data->nla_len - sizeof(*data);
    int count, sets = 0;
    const struct net_bridge_option *options = net_bridge_options(port, &count);
    for (int number = 1; number < (port ? NET_BRPORT_OPTIONS : NET_BR_OPTIONS); number++) {
        const struct nlattr_ *attr = netlink_attr_find(attrs, attrs_len, (uint16_t) number);
        const struct net_bridge_option *option = options;
        while (option < options + count && option->number != number)
            option++;
        if (attr == NULL || option == options + count || !option->set)
            continue;
        const size_t len = attr->nla_len - sizeof(*attr);
        const uint8_t *bytes = (const uint8_t *) (attr + 1);
        uint64_t value = 0;
        if (len < option->size)
            return _ERANGE;         // (nla_validate)
        if (option->as == NET_BRIDGE_MAC || option->as == NET_BRIDGE_BE16)
            for (int at = 0; at < option->size; at++)
                value = value << 8 | bytes[at];
        else
            memcpy(&value, bytes, option->size);
        set[sets++] = (struct net_bridge_setting) {.number = number, .value = value};
    }
    return sets;
}

// IFLA_LINKINFO's part about a bridge: its settings, and (`port`) a port's.
static int net_ns_set_bridge(struct net_namespace *ns, int index, const struct nlattr_ *data, bool port) {
    struct net_bridge_setting set[NET_BR_OPTIONS];
    if (data == NULL)
        return 0;
    const int count = bridge_settings_read(data, port, set);
    return count < 0 ? count : net_vif_bridge_set(ns, index, port, set, count);
}

// IFLA_OPERSTATE.
static uint8_t net_ns_operstate(const struct net_vif_info *vif) {
    return !vif->up ? IF_OPER_DOWN_NET_NS_ :
        vif->kind == NET_VIF_DUMMY ? IF_OPER_UNKNOWN_ :
        vif->kind == NET_VIF_BRIDGE ? (vif->lower_up ? IF_OPER_UP_ : IF_OPER_DOWN_NET_NS_) :
        vif->kind != NET_VIF_VETH ? (vif->lower_up ? IF_OPER_UNKNOWN_ : IF_OPER_DOWN_NET_NS_) :
        vif->lower_up ? IF_OPER_UP_ : IF_OPER_LOWERLAYERDOWN_NET_NS_;
}

static int net_ns_append_vif_link(struct fd *sock, const struct net_vif_info *vif,
        uint16_t type, uint16_t msg_flags, uint32_t seq) {
    char payload[1536];
    memset(payload, 0, sizeof(payload));
    size_t len = sizeof(struct ifinfomsg_);
    struct ifinfomsg_ *msg = (struct ifinfomsg_ *) payload;
    msg->ifi_family = AF_UNSPEC;
    msg->ifi_type = vif->ether ? ARPHRD_ETHER_ : ARPHRD_NONE_;
    msg->ifi_index = vif->index;
    unsigned flags = net_vif_linux_flags(vif);
    if (vif->up)
        flags |= IFF_UP_LINUX_;
    if (vif->lower_up)
        flags |= IFF_RUNNING_LINUX_ | IFF_LOWER_UP_LINUX_;
    msg->ifi_flags = flags;
    msg->ifi_change = 0xffffffffu;
    uint32_t mtu = vif->mtu, txqlen = vif->qlen;
    uint8_t operstate = net_ns_operstate(vif);
    uint8_t carrier = vif->lower_up ? 1 : 0;
    uint8_t broadcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    int err = netlink_append_attr_raw(payload, sizeof(payload), &len, IFLA_IFNAME_, vif->name, strlen(vif->name) + 1);
    if (err >= 0)
        err = netlink_append_attr_raw(payload, sizeof(payload), &len, IFLA_MTU_, &mtu, sizeof(mtu));
    if (err >= 0 && vif->ether)
        err = netlink_append_attr_raw(payload, sizeof(payload), &len, IFLA_ADDRESS_, vif->mac, sizeof(vif->mac));
    if (err >= 0 && vif->ether)
        err = netlink_append_attr_raw(payload, sizeof(payload), &len, IFLA_BROADCAST_, broadcast, sizeof(broadcast));
    if (err >= 0)
        err = netlink_append_attr_raw(payload, sizeof(payload), &len, IFLA_TXQLEN_, &txqlen, sizeof(txqlen));
    if (err >= 0)
        err = netlink_append_attr_raw(payload, sizeof(payload), &len, IFLA_OPERSTATE_, &operstate, sizeof(operstate));
    if (err >= 0)
        err = netlink_append_attr_raw(payload, sizeof(payload), &len, IFLA_CARRIER_, &carrier, sizeof(carrier));
    if (err >= 0 && vif->kind == NET_VIF_VETH && vif->peer_index != 0) {
        int32_t peer = vif->peer_index;
        err = netlink_append_attr_raw(payload, sizeof(payload), &len, IFLA_LINK_NET_NS_, &peer, sizeof(peer));
        const int32_t where = vif->peer_ns_id;
        if (err >= 0 && !vif->peer_here)
            err = netlink_append_attr_raw(payload, sizeof(payload), &len, IFLA_LINK_NETNSID_, &where, sizeof(where));
    }
    if (err >= 0 && vif->master_index != 0) {
        int32_t master = vif->master_index;
        err = netlink_append_attr_raw(payload, sizeof(payload), &len, IFLA_MASTER_, &master, sizeof(master));
    }
    if (err >= 0) {
        // IFLA_LINKINFO { IFLA_INFO_KIND "veth" | "dummy" | "bridge" | "tun", IFLA_INFO_DATA,
        // IFLA_INFO_SLAVE_KIND }
        const char *kind = vif->kind_name;
        char nested[1152];
        struct net_bridge_state state = {0};
        if (vif->kind == NET_VIF_BRIDGE || vif->master_index != 0)
            (void) net_vif_bridge_state(sock->socket.net_ns, vif->index, &state);
        size_t nested_len = 0;
        err = netlink_append_attr_raw(nested, sizeof(nested), &nested_len, IFLA_INFO_KIND_NET_NS_, kind, strlen(kind) + 1);
        if (err >= 0 && (vif->kind == NET_VIF_TUN || vif->kind == NET_VIF_TAP)) {
            char data[80];
            size_t data_len = 0;
            err = net_ns_tun_attrs(vif, data, sizeof(data), &data_len);
            if (err >= 0)
                err = netlink_append_attr_raw(nested, sizeof(nested), &nested_len, IFLA_INFO_DATA_NET_NS_, data, data_len);
        }
        char settings[640];
        size_t settings_len = 0;
        if (err >= 0 && state.is_bridge) {
            err = bridge_attrs(&state, false, settings, sizeof(settings), &settings_len);
            if (err >= 0)
                err = netlink_append_attr_raw(nested, sizeof(nested), &nested_len, IFLA_INFO_DATA_NET_NS_, settings, settings_len);
        }
        if (err >= 0 && vif->master_index != 0)
            err = netlink_append_attr_raw(nested, sizeof(nested), &nested_len, IFLA_INFO_SLAVE_KIND_, "bridge", sizeof("bridge"));
        if (err >= 0 && state.is_port) {
            settings_len = 0;
            err = bridge_attrs(&state, true, settings, sizeof(settings), &settings_len);
            if (err >= 0)
                err = netlink_append_attr_raw(nested, sizeof(nested), &nested_len, IFLA_INFO_SLAVE_DATA_, settings, settings_len);
        }
        if (err >= 0)
            err = netlink_append_attr_raw(payload, sizeof(payload), &len, IFLA_LINKINFO_NET_NS_, nested, nested_len);
    }
    if (err < 0)
        return err;
    return netlink_append_nlmsg(sock, type, msg_flags, seq, payload, len);
}

// `bridge link`: the ports of a namespace's bridges. With RTEXT_FILTER_BRVLAN the
// bridges too, and the one VLAN each is in.
static int net_ns_append_bridge_links(struct fd *sock, struct net_namespace *ns, const struct nlmsghdr_ *hdr,
        const void *payload, size_t payload_len) {
    const size_t head = NLMSG_ALIGN(sizeof(struct ifinfomsg_));
    const struct nlattr_ *mask = payload_len <= head ? NULL :
        netlink_attr_find((const char *) payload + head, payload_len - head, IFLA_EXT_MASK_);
    uint32_t wants = 0;
    if (mask != NULL && mask->nla_len >= sizeof(*mask) + 4)
        memcpy(&wants, mask + 1, 4);
    wants &= RTEXT_FILTER_BRVLAN_ | RTEXT_FILTER_BRVLAN_COMPRESSED_;
    int err = 0;
    for (int index = 0; err >= 0 && (index = net_vif_after(ns, index)) != 0;) {
        struct net_vif_info vif;
        struct net_bridge_state state;
        if (net_vif_get(ns, index, NULL, &vif) != 0 || net_vif_bridge_state(ns, index, &state) != 0 ||
                (!state.is_port && !(state.is_bridge && wants)))
            continue;
        char out[768] = {0}, settings[640];
        size_t len = sizeof(struct ifinfomsg_), settings_len = 0;
        struct ifinfomsg_ *msg = (struct ifinfomsg_ *) out;
        msg->ifi_family = AF_BRIDGE_;
        msg->ifi_type = ARPHRD_ETHER_;
        msg->ifi_index = index;
        msg->ifi_flags = net_vif_linux_flags(&vif) | (vif.up ? IFF_UP_LINUX_ : 0) |
            (vif.lower_up ? IFF_RUNNING_LINUX_ | IFF_LOWER_UP_LINUX_ : 0);
        const uint32_t mtu = vif.mtu;
        const int32_t master = vif.master_index, peer = vif.peer_index;
        const uint8_t operstate = net_ns_operstate(&vif);
        err = netlink_append_attr_raw(out, sizeof(out), &len, IFLA_IFNAME_, vif.name, strlen(vif.name) + 1);
        if (err >= 0 && state.is_port)
            err = netlink_append_attr_raw(out, sizeof(out), &len, IFLA_MASTER_, &master, sizeof(master));
        if (err >= 0)
            err = netlink_append_attr_raw(out, sizeof(out), &len, IFLA_MTU_, &mtu, sizeof(mtu));
        if (err >= 0)
            err = netlink_append_attr_raw(out, sizeof(out), &len, IFLA_OPERSTATE_, &operstate, sizeof(operstate));
        if (err >= 0)
            err = netlink_append_attr_raw(out, sizeof(out), &len, IFLA_ADDRESS_, vif.mac, sizeof(vif.mac));
        if (err >= 0 && peer != 0)
            err = netlink_append_attr_raw(out, sizeof(out), &len, IFLA_LINK_NET_NS_, &peer, sizeof(peer));
        if (err >= 0 && state.is_port) {
            err = bridge_attrs(&state, true, settings, sizeof(settings), &settings_len);
            if (err >= 0)
                err = netlink_append_attr_raw(out, sizeof(out), &len, IFLA_PROTINFO_ | NLA_F_NESTED_, settings, settings_len);
        }
        struct net_bridge_state bridge = state;
        if (state.is_port && net_vif_bridge_state(ns, state.bridge, &bridge) != 0)
            continue;
        const uint16_t vlan[2] = {6, (uint16_t) bridge.conf.of[NET_BR_VLAN_DEFAULT_PVID]};  // PVID, untagged
        if (err >= 0 && wants) {
            settings_len = 0;
            if (vlan[1] != 0)
                err = netlink_append_attr_raw(settings, sizeof(settings), &settings_len, IFLA_BRIDGE_VLAN_INFO_, vlan, sizeof(vlan));
            if (err >= 0)
                err = netlink_append_attr_raw(out, sizeof(out), &len, IFLA_AF_SPEC_, settings, settings_len);
        }
        if (err >= 0)
            err = netlink_append_nlmsg(sock, RTM_NEWLINK_, NLM_F_MULTI_, hdr->nlmsg_seq, out, len);
    }
    return err;
}

// `bridge fdb`: who is behind which port. The request is an ndmsg, or by an older
// program an ifinfomsg.
static int net_ns_append_bridge_fdb(struct fd *sock, struct net_namespace *ns, const struct nlmsghdr_ *hdr,
        const void *payload, size_t payload_len) {
    struct ndmsg_ {
        uint8_t family, pad[3];
        int32_t ifindex;
        uint16_t state;
        uint8_t flags, type;
    } asked = {0};
    int32_t bridge = 0;
    if (payload_len >= sizeof(asked) && payload_len != sizeof(struct ifinfomsg_) &&
            payload_len != sizeof(struct ifinfomsg_) + NLMSG_ALIGN(sizeof(struct nlattr_) + 4)) {
        memcpy(&asked, payload, sizeof(asked));
        const struct nlattr_ *master = netlink_attr_find((const char *) payload + sizeof(asked), payload_len - sizeof(asked), NDA_MASTER_);
        if (master != NULL && master->nla_len >= sizeof(*master) + 4)
            memcpy(&bridge, master + 1, 4);
    }
    struct net_bridge_neighbour *all = calloc(BRIDGE_FDB_MAX, sizeof(*all));
    if (all == NULL)
        return _ENOMEM;
    const int count = net_vif_bridge_neighbours(ns, bridge, all, BRIDGE_FDB_MAX);
    int err = 0;
    for (int i = 0; i < count && err >= 0; i++) {
        const struct net_bridge_neighbour *at = &all[i];
        if (asked.ifindex != 0 && asked.ifindex != at->link)
            continue;
        char out[96];
        size_t len = sizeof(struct ndmsg_);
        const struct ndmsg_ msg = {.family = AF_BRIDGE_, .ifindex = at->link, .state = at->own ? NUD_PERMANENT_ : NUD_REACHABLE_};
        memcpy(out, &msg, sizeof(msg));
        const int32_t master = at->bridge;
        const uint32_t more_flags = 0, ages[4] = {0};
        err = netlink_append_attr_raw(out, sizeof(out), &len, NDA_LLADDR_, at->mac, sizeof(at->mac));
        if (err >= 0)
            err = netlink_append_attr_raw(out, sizeof(out), &len, NDA_MASTER_, &master, sizeof(master));
        if (err >= 0)
            err = netlink_append_attr_raw(out, sizeof(out), &len, NDA_FLAGS_EXT_, &more_flags, sizeof(more_flags));
        if (err >= 0)
            err = netlink_append_attr_raw(out, sizeof(out), &len, NDA_CACHEINFO_, ages, sizeof(ages));
        if (err >= 0)
            err = netlink_append_nlmsg(sock, RTM_NEWNEIGH_, NLM_F_MULTI_, hdr->nlmsg_seq, out, len);
    }
    free(all);
    return err;
}

static int net_ns_append_lo_addr(struct fd *sock, uint32_t seq, uint16_t msg_flags, bool v6) {
    char payload[128];
    memset(payload, 0, sizeof(payload));
    size_t len = sizeof(struct ifaddrmsg_);
    struct ifaddrmsg_ *msg = (struct ifaddrmsg_ *) payload;
    msg->ifa_family = v6 ? AF_INET6_ : AF_INET_;
    msg->ifa_prefixlen = v6 ? 128 : 8;
    msg->ifa_flags = 0x80; // IFA_F_PERMANENT
    msg->ifa_scope = RT_SCOPE_HOST_;
    msg->ifa_index = NET_NS_LO_INDEX;
    int err;
    if (v6) {
        struct in6_addr addr = IN6ADDR_LOOPBACK_INIT;
        err = netlink_append_attr_raw(payload, sizeof(payload), &len, IFA_ADDRESS_, &addr, sizeof(addr));
    } else {
        struct in_addr addr = {.s_addr = htonl(INADDR_LOOPBACK)};
        err = netlink_append_attr_raw(payload, sizeof(payload), &len, IFA_LOCAL_, &addr, sizeof(addr));
        if (err >= 0)
            err = netlink_append_attr_raw(payload, sizeof(payload), &len, IFA_ADDRESS_, &addr, sizeof(addr));
        if (err >= 0)
            err = netlink_append_attr_raw(payload, sizeof(payload), &len, IFA_LABEL_, "lo", 3);
    }
    if (err < 0)
        return err;
    return netlink_append_nlmsg(sock, RTM_NEWADDR_, NLM_F_MULTI_ | msg_flags, seq, payload, len);
}

static int net_ns_append_vif_addr(struct fd *sock, uint16_t type, uint32_t seq, uint16_t msg_flags, const struct net_vif_info *vif, int which) {
    const struct net_vif_addr *addr = &vif->addrs[which];
    char payload[160];
    memset(payload, 0, sizeof(payload));
    size_t len = sizeof(struct ifaddrmsg_);
    struct ifaddrmsg_ *msg = (struct ifaddrmsg_ *) payload;
    msg->ifa_family = addr->v6 ? AF_INET6_ : AF_INET_;
    msg->ifa_prefixlen = addr->prefix;
    uint32_t flags = IFA_F_PERMANENT_;
    if (!addr->v6 && net_vif_addr_secondary(vif->addrs, which))
        flags |= IFA_F_SECONDARY_;
    if (addr->no_prefix_route)
        flags |= IFA_F_NOPREFIXROUTE_;
    msg->ifa_flags = (uint8_t) flags;
    bool link_local = addr->v6 ? (addr->addr[0] == 0xfe && (addr->addr[1] & 0xc0) == 0x80)
                               : (addr->addr[0] == 169 && addr->addr[1] == 254);
    msg->ifa_scope = link_local ? RT_SCOPE_LINK_ : RT_SCOPE_UNIVERSE_;
    msg->ifa_index = (uint32_t) vif->index;
    size_t size = addr->v6 ? 16 : 4;
    int err = 0;
    if (!addr->v6 || memcmp(addr->addr, addr->dst, size) != 0)
        err = netlink_append_attr_raw(payload, sizeof(payload), &len, IFA_LOCAL_, addr->addr, size);
    if (err >= 0)
        err = netlink_append_attr_raw(payload, sizeof(payload), &len, IFA_ADDRESS_, addr->dst, size);
    static const uint8_t none[4];
    if (err >= 0 && !addr->v6 && memcmp(addr->broadcast, none, 4) != 0)
        err = netlink_append_attr_raw(payload, sizeof(payload), &len, IFA_BROADCAST_, addr->broadcast, 4);
    if (err >= 0 && !addr->v6)
        err = netlink_append_attr_raw(payload, sizeof(payload), &len, IFA_LABEL_, vif->name, strlen(vif->name) + 1);
    if (err >= 0)
        err = netlink_append_attr_raw(payload, sizeof(payload), &len, IFA_FLAGS_, &flags, sizeof(flags));
    // How long it is good for, preferred and valid, which is for ever; then when
    // it was made and last changed.
    const uint32_t cache[4] = {0xffffffffu, 0xffffffffu};
    if (err >= 0)
        err = netlink_append_attr_raw(payload, sizeof(payload), &len, IFA_CACHEINFO_, cache, sizeof(cache));
    if (err < 0)
        return err;
    return netlink_append_nlmsg(sock, type, msg_flags, seq, payload, len);
}

// RTA_METRICS, as rtnetlink_put_metrics tells them: those that are set.
static int route_append_metrics(char *payload, size_t cap, size_t *len, const struct net_vif_metrics *metrics) {
    char nest[NET_VIF_RTAX_MAX * (sizeof(struct nlattr_) + 4) + sizeof(metrics->congestion)];
    memset(nest, 0, sizeof(nest));
    size_t used = 0;
    for (int i = 1; i <= NET_VIF_RTAX_MAX; i++) {
        if (metrics->value[i] == 0)
            continue;
        const bool name = i == NET_VIF_RTAX_CC_ALGO;
        int err = netlink_append_attr_raw(nest, sizeof(nest), &used, (uint16_t) i,
                name ? (const void *) metrics->congestion : &metrics->value[i], name ? strlen(metrics->congestion) + 1 : 4);
        if (err < 0)
            return err;
    }
    return used == 0 ? 0 : netlink_append_attr_raw(payload, cap, len, RTA_METRICS_NET_NS_, nest, used);
}

// And as ip_metrics_convert takes them.
static int route_read_metrics(const void *attrs, size_t attrs_len, struct net_vif_metrics *metrics) {
    const struct nlattr_ *all = netlink_attr_find(attrs, attrs_len, RTA_METRICS_NET_NS_);
    if (all == NULL)
        return 0;
    const char *at = (const char *) (all + 1);
    size_t left = all->nla_len - sizeof(*all);
    while (left >= sizeof(struct nlattr_)) {
        struct nlattr_ attr;
        memcpy(&attr, at, sizeof(attr));
        if (attr.nla_len < sizeof(attr) || attr.nla_len > left)
            break;
        const char *data = at + sizeof(attr);
        const size_t size = attr.nla_len - sizeof(attr);
        const unsigned number = attr.nla_type & 0x3fff;     // NLA_TYPE_MASK
        uint32_t value = 1;
        if (number > NET_VIF_RTAX_MAX)
            return _EINVAL;
        if (number == NET_VIF_RTAX_CC_ALGO) {
            snprintf(metrics->congestion, sizeof(metrics->congestion), "%.*s", (int) size, data);
            if (!tcp_congestion_known(metrics->congestion))
                return _EINVAL;
        } else if (number != 0) {
            if (size != sizeof(value))
                return _EINVAL;
            memcpy(&value, data, sizeof(value));
        }
        if (number == NET_VIF_RTAX_ADVMSS && value > 65535 - 40)
            value = 65535 - 40;
        else if (number == NET_VIF_RTAX_MTU && value > 65535 - 15)
            value = 65535 - 15;
        else if (number == NET_VIF_RTAX_HOPLIMIT && value > 255)
            value = 255;
        else if (number == NET_VIF_RTAX_FEATURES && (value & ~0x1fu) != 0)
            return _EINVAL;
        if (number != 0)
            metrics->value[number] = value;
        const size_t step = NLMSG_ALIGN(attr.nla_len);
        if (step >= left)
            break;
        at += step;
        left -= step;
    }
    return 0;
}

static int net_ns_append_vif_route(struct fd *sock, uint16_t type, uint16_t msg_flags, uint32_t seq,
        const struct net_vif_route *route, struct net_namespace *ns, const struct route_dump *dump) {
    char payload[400];
    memset(payload, 0, sizeof(payload));
    size_t len = sizeof(struct rtmsg_);
    struct rtmsg_ *msg = (struct rtmsg_ *) payload;
    msg->rtm_family = route->v6 ? AF_INET6_ : AF_INET_;
    msg->rtm_dst_len = route->prefix;
    msg->rtm_table = route->table < 256 ? (uint8_t) route->table : NET_VIF_TABLE_COMPAT;
    msg->rtm_protocol = route->protocol;
    msg->rtm_scope = route->scope;
    if (route->onlink)
        msg->rtm_flags = RTNH_F_ONLINK_NET_NS_;
    msg->rtm_type = route->type;
    if (!route_dump_wants(dump, msg, route->table, route->oif))
        return 0;
    // A route out of a link with no carrier is there and unusable: "dead
    // linkdown", as fib_sync_down_dev marks it.
    struct net_vif_info out;
    if (route->oif != 0 && net_vif_get(ns, route->oif, NULL, &out) == 0 && !out.lower_up)
        msg->rtm_flags |= (route->v6 ? 0 : RTNH_F_DEAD_NET_NS_) | RTNH_F_LINKDOWN_NET_NS_;
    size_t size = route->v6 ? 16 : 4;
    uint32_t table = route->table;
    int err = netlink_append_attr_raw(payload, sizeof(payload), &len, RTA_TABLE_, &table, sizeof(table));
    if (err >= 0 && route->prefix != 0)
        err = netlink_append_attr_raw(payload, sizeof(payload), &len, RTA_DST_, route->dst, size);
    // The address that made it is a connected route's preferred source.
    if (err >= 0 && route->has_src && !(route->connected && route->v6))
        err = netlink_append_attr_raw(payload, sizeof(payload), &len, RTA_PREFSRC_, route->src, size);
    if (err >= 0 && route->has_gateway)
        err = netlink_append_attr_raw(payload, sizeof(payload), &len, RTA_GATEWAY_, route->gateway, size);
    if (err >= 0 && route->metric != 0)
        err = netlink_append_attr_raw(payload, sizeof(payload), &len, RTA_PRIORITY_, &route->metric, sizeof(route->metric));
    if (err >= 0)
        err = route_append_metrics(payload, sizeof(payload), &len, &route->metrics);
    if (err >= 0 && route->oif != 0) {
        int32_t oif = route->oif;
        err = netlink_append_attr_raw(payload, sizeof(payload), &len, RTA_OIF_, &oif, sizeof(oif));
    }
    const uint8_t medium = 0;   // how a router is preferred, which IPv6 says of each
    if (err >= 0 && route->v6)
        err = netlink_append_attr_raw(payload, sizeof(payload), &len, RTA_PREF_NET_NS_, &medium, sizeof(medium));
    if (err < 0)
        return err;
    return netlink_append_nlmsg(sock, type, msg_flags | dump->flags, seq, payload, len);
}

// Does a link dump ask for the ports of one bridge only (IFLA_MASTER), or for one
// kind (IFLA_INFO_KIND)? netavark deletes its bridge when that lists no port.
static bool link_dump_narrowed(const void *payload, size_t payload_len, int32_t *master, char kind[32]) {
    const size_t head = NLMSG_ALIGN(sizeof(struct ifinfomsg_));
    *master = 0;
    kind[0] = '\0';
    if (payload_len <= head)
        return false;
    const void *attrs = (const char *) payload + head;
    const struct nlattr_ *of = netlink_attr_find(attrs, payload_len - head, IFLA_MASTER_);
    if (of != NULL && of->nla_len >= sizeof(*of) + sizeof(*master))
        memcpy(master, of + 1, sizeof(*master));
    const struct nlattr_ *info = netlink_attr_find(attrs, payload_len - head, IFLA_LINKINFO_NET_NS_);
    const struct nlattr_ *name = info == NULL ? NULL :
        netlink_attr_find(info + 1, info->nla_len - sizeof(*info), IFLA_INFO_KIND_NET_NS_);
    if (name != NULL)
        snprintf(kind, 32, "%.*s", (int) (name->nla_len - sizeof(*name)), (const char *) (name + 1));
    return *master != 0 || kind[0] != '\0';
}

static int netlink_append_vif_links(struct fd *sock, struct net_namespace *ns, const struct nlmsghdr_ *hdr,
        const void *payload, size_t payload_len) {
    struct net_vif_info vifs[NET_NS_MAX_VIFS];
    int32_t master;
    char kind[32];
    const uint16_t flags = NLM_F_MULTI_ | (link_dump_narrowed(payload, payload_len, &master, kind) ? NLM_F_DUMP_FILTERED_ : 0);
    int err = 0, n = net_vif_list(ns, vifs, NET_NS_MAX_VIFS);
    for (int i = 0; err >= 0 && i < n && i < NET_NS_MAX_VIFS; i++)
        if ((master == 0 || vifs[i].master_index == master) && (kind[0] == '\0' || strcmp(kind, vifs[i].kind_name) == 0))
            err = net_ns_append_vif_link(sock, &vifs[i], RTM_NEWLINK_, flags, hdr->nlmsg_seq);
    return err;
}

static int netlink_append_vif_addrs(struct fd *sock, struct net_namespace *ns, const struct nlmsghdr_ *hdr,
        const struct route_dump *dump) {
    struct net_vif_info vifs[NET_NS_MAX_VIFS];
    int err = 0, n = net_vif_list(ns, vifs, NET_NS_MAX_VIFS);
    for (int i = 0; err >= 0 && i < n && i < NET_NS_MAX_VIFS; i++) {
        for (int j = 0; err >= 0 && (dump->oif == 0 || dump->oif == vifs[i].index) && j < vifs[i].n_addrs; j++) {
            if (dump->family == AF_UNSPEC || dump->family == (vifs[i].addrs[j].v6 ? AF_INET6_ : AF_INET_))
                err = net_ns_append_vif_addr(sock, RTM_NEWADDR_, hdr->nlmsg_seq, NLM_F_MULTI_ | dump->flags, &vifs[i], j);
        }
    }
    return err;
}

// Table by table: what the links' addresses connect, and the routes added.
static int netlink_append_vif_routes(struct fd *sock, struct net_namespace *ns, const struct nlmsghdr_ *hdr,
        const struct route_dump *dump) {
    int err = 0, n;
    struct net_vif_route *routes = net_vif_routes(ns, &n);
    for (int i = 0; err >= 0 && i < n; i++)
        if (dump->family == AF_UNSPEC || dump->family == (routes[i].v6 ? AF_INET6_ : AF_INET_))
            err = net_ns_append_vif_route(sock, RTM_NEWROUTE_, NLM_F_MULTI_, hdr->nlmsg_seq, &routes[i], ns, dump);
    free(routes);
    return err;
}

// ---- rules (`ip rule`) ------------------------------------------------------------

struct fib_rule_hdr_ {
    uint8_t family, dst_len, src_len, tos;
    uint8_t table, res1, res2, action;
    uint32_t flags;
};
#define FIB_RULE_INVERT_ 0x2
#define FRA_DST_ 1
#define FRA_SRC_ 2
#define FRA_IIFNAME_ 3
#define FRA_GOTO_ 4
#define FRA_PRIORITY_ 6
#define FRA_FWMARK_ 10
#define FRA_SUPPRESS_IFGROUP_ 13
#define FRA_SUPPRESS_PREFIXLEN_ 14
#define FRA_TABLE_ 15
#define FRA_FWMASK_ 16
#define FRA_OIFNAME_ 17
#define FRA_L3MDEV_ 19
#define FRA_UID_RANGE_ 20
#define FRA_PROTOCOL_ 21
#define FRA_IP_PROTO_ 22
#define FRA_SPORT_RANGE_ 23
#define FRA_DPORT_RANGE_ 24

static int net_ns_append_rule(struct fd *sock, uint16_t type, uint16_t msg_flags, uint32_t seq, const struct net_vif_rule *rule) {
    char out[256];
    memset(out, 0, sizeof(out));
    size_t len = sizeof(struct fib_rule_hdr_);
    const size_t size = rule->v6 ? 16 : 4;
    *(struct fib_rule_hdr_ *) out = (struct fib_rule_hdr_) {
        .family = rule->v6 ? AF_INET6_ : AF_INET_, .dst_len = rule->dst_len, .src_len = rule->src_len, .tos = rule->tos,
        .table = rule->table < 256 ? (uint8_t) rule->table : NET_VIF_TABLE_COMPAT, .action = rule->action,
        .flags = rule->invert ? FIB_RULE_INVERT_ : 0,
    };
    const uint32_t suppress = (uint32_t) rule->suppress_prefix, uids[2] = {rule->uid_from, rule->uid_to};
    // (fib_nl_fill_rule's order)
    int err = netlink_append_attr_raw(out, sizeof(out), &len, FRA_TABLE_, &rule->table, 4);
    if (err >= 0)
        err = netlink_append_attr_raw(out, sizeof(out), &len, FRA_SUPPRESS_PREFIXLEN_, &suppress, 4);
    if (err >= 0)
        err = netlink_append_attr_raw(out, sizeof(out), &len, FRA_PROTOCOL_, &rule->protocol, 1);
    if (err >= 0 && rule->iif[0] != '\0')
        err = netlink_append_attr_raw(out, sizeof(out), &len, FRA_IIFNAME_, rule->iif, strlen(rule->iif) + 1);
    if (err >= 0 && rule->oif[0] != '\0')
        err = netlink_append_attr_raw(out, sizeof(out), &len, FRA_OIFNAME_, rule->oif, strlen(rule->oif) + 1);
    if (err >= 0 && rule->priority != 0)
        err = netlink_append_attr_raw(out, sizeof(out), &len, FRA_PRIORITY_, &rule->priority, 4);
    if (err >= 0 && rule->mark != 0)
        err = netlink_append_attr_raw(out, sizeof(out), &len, FRA_FWMARK_, &rule->mark, 4);
    if (err >= 0 && (rule->mark != 0 || rule->mask != 0))
        err = netlink_append_attr_raw(out, sizeof(out), &len, FRA_FWMASK_, &rule->mask, 4);
    if (err >= 0 && rule->has_uids)
        err = netlink_append_attr_raw(out, sizeof(out), &len, FRA_UID_RANGE_, uids, sizeof(uids));
    if (err >= 0 && rule->dst_len != 0)
        err = netlink_append_attr_raw(out, sizeof(out), &len, FRA_DST_, rule->dst, size);
    if (err >= 0 && rule->src_len != 0)
        err = netlink_append_attr_raw(out, sizeof(out), &len, FRA_SRC_, rule->src, size);
    return err < 0 ? err : netlink_append_nlmsg(sock, type, msg_flags, seq, out, len);
}

static int net_ns_rule_dump(struct fd *sock, struct net_namespace *ns, const struct nlmsghdr_ *hdr, uint8_t family) {
    int err = 0;
    struct net_vif_rule *rules = malloc(NET_VIF_RULES_MAX * sizeof(*rules));
    if (rules == NULL)
        return _ENOMEM;
    for (int v6 = 0; v6 < 2 && err >= 0; v6++) {
        if (family != AF_UNSPEC && family != (v6 ? AF_INET6_ : AF_INET_))
            continue;
        int n = net_vif_rules(ns, v6, rules, NET_VIF_RULES_MAX);
        for (int i = 0; i < n && err >= 0; i++)
            err = net_ns_append_rule(sock, RTM_NEWRULE_, NLM_F_MULTI_, hdr->nlmsg_seq, &rules[i]);
    }
    free(rules);
    return err < 0 ? err : netlink_append_done(sock, hdr->nlmsg_seq);
}

static bool rule_attr(const void *attrs, size_t attrs_len, uint16_t type, void *out, size_t size, int *err) {
    const struct nlattr_ *attr = netlink_attr_find(attrs, attrs_len, type);
    if (attr == NULL)
        return false;
    if (attr->nla_len < sizeof(*attr) + size) {
        *err = _EINVAL;
        return false;
    }
    memcpy(out, attr + 1, size);
    return true;
}

static bool net_ns_attr_name(const struct nlattr_ *attr, char *out, size_t size);

static int net_ns_rule_change(struct net_namespace *ns, const struct nlmsghdr_ *hdr, const void *payload, size_t payload_len) {
    if (payload_len < sizeof(struct fib_rule_hdr_))
        return _EINVAL;
    const struct fib_rule_hdr_ *req = payload;
    if (req->family != AF_INET_ && req->family != AF_INET6_)
        return _EAFNOSUPPORT;
    const void *attrs = (const char *) payload + NLMSG_ALIGN(sizeof(*req));
    size_t attrs_len = payload_len > NLMSG_ALIGN(sizeof(*req)) ? payload_len - NLMSG_ALIGN(sizeof(*req)) : 0;
    const bool adding = hdr->nlmsg_type == RTM_NEWRULE_, v6 = req->family == AF_INET6_;
    struct net_vif_rule rule = {
        .v6 = v6, .invert = (req->flags & FIB_RULE_INVERT_) != 0, .table = req->table, .action = req->action,
        .tos = req->tos, .src_len = req->src_len, .dst_len = req->dst_len, .suppress_prefix = -1,
    };
    int err = 0;
    unsigned said = 0;
    uint32_t uids[2], suppress;
    if (rule.src_len > (v6 ? 128 : 32) || rule.dst_len > (v6 ? 128 : 32))
        return _EINVAL;
    if ((rule.src_len != 0 && !rule_attr(attrs, attrs_len, FRA_SRC_, rule.src, v6 ? 16 : 4, &err)) ||
            (rule.dst_len != 0 && !rule_attr(attrs, attrs_len, FRA_DST_, rule.dst, v6 ? 16 : 4, &err)))
        return _EINVAL;
    if (rule_attr(attrs, attrs_len, FRA_PRIORITY_, &rule.priority, 4, &err))
        said |= NET_VIF_SAID_PRIORITY;
    rule_attr(attrs, attrs_len, FRA_TABLE_, &rule.table, 4, &err);
    if (rule.table != 0)
        said |= NET_VIF_SAID_TABLE;
    if (rule_attr(attrs, attrs_len, FRA_FWMARK_, &rule.mark, 4, &err)) {
        said |= NET_VIF_SAID_MARK;
        if (rule.mark != 0)
            rule.mask = 0xffffffffu;    // every bit of it, unless it is said which
    }
    if (rule_attr(attrs, attrs_len, FRA_FWMASK_, &rule.mask, 4, &err))
        said |= NET_VIF_SAID_MASK;
    if (rule_attr(attrs, attrs_len, FRA_SUPPRESS_PREFIXLEN_, &suppress, 4, &err)) {
        rule.suppress_prefix = (int32_t) suppress;
        said |= NET_VIF_SAID_SUPPRESS;
    }
    if (rule_attr(attrs, attrs_len, FRA_PROTOCOL_, &rule.protocol, 1, &err))
        said |= NET_VIF_SAID_PROTOCOL;
    if (rule_attr(attrs, attrs_len, FRA_UID_RANGE_, uids, sizeof(uids), &err)) {
        rule.uid_from = uids[0], rule.uid_to = uids[1];
        rule.has_uids = uids[0] != 0 || uids[1] != 0xffffffffu;
        said |= NET_VIF_SAID_UIDS;
        if (uids[0] > uids[1])
            err = _EINVAL;
    }
    if (!net_ns_attr_name(netlink_attr_find(attrs, attrs_len, FRA_IIFNAME_), rule.iif, sizeof(rule.iif)) ||
            !net_ns_attr_name(netlink_attr_find(attrs, attrs_len, FRA_OIFNAME_), rule.oif, sizeof(rule.oif)))
        err = _EINVAL;
    // What a socket's route is not chosen by here, and would be wrong to pass over.
    static const uint16_t not_here[] = {FRA_GOTO_, FRA_L3MDEV_, FRA_IP_PROTO_, FRA_SPORT_RANGE_, FRA_DPORT_RANGE_};
    for (unsigned i = 0; i < sizeof(not_here) / sizeof(not_here[0]) && err == 0 && adding; i++) {
        const struct nlattr_ *attr = netlink_attr_find(attrs, attrs_len, not_here[i]);
        uint8_t zeros[4] = {0};
        if (attr != NULL && memcmp(attr + 1, zeros, attr->nla_len - sizeof(*attr) < 4 ? attr->nla_len - sizeof(*attr) : 4) != 0)
            err = _EOPNOTSUPP;
    }
    if (err != 0)
        return err;
    if (!adding)
        return net_vif_rule_delete(ns, &rule, said);
    if (rule.action == NET_VIF_FR_TO_TABLE && rule.table == 0)
        return v6 ? _EINVAL : _ENOBUFS;
    return net_vif_rule_add(ns, &rule, !(said & NET_VIF_SAID_PRIORITY), (hdr->nlmsg_flags & NLM_F_EXCL_NET_NS_) != 0);
}

// ---- what changed, for whoever joined its group -----------------------------------

void netlink_vif_event(const struct net_vif_event *event) {
    uint32_t group;
    uint16_t type;
    const bool addr6 = event->vif.addrs[0].v6;
    static const struct route_dump all;
    switch (event->news) {
        case NET_VIF_NEWS_LINK: group = RTNLGRP_LINK_, type = RTM_NEWLINK_; break;
        case NET_VIF_NEWS_LINK_GONE: group = RTNLGRP_LINK_, type = RTM_DELLINK_; break;
        case NET_VIF_NEWS_ADDR: group = addr6 ? RTNLGRP_IPV6_IFADDR_ : RTNLGRP_IPV4_IFADDR_, type = RTM_NEWADDR_; break;
        case NET_VIF_NEWS_ADDR_GONE: group = addr6 ? RTNLGRP_IPV6_IFADDR_ : RTNLGRP_IPV4_IFADDR_, type = RTM_DELADDR_; break;
        case NET_VIF_NEWS_ROUTE: group = event->route.v6 ? RTNLGRP_IPV6_ROUTE_ : RTNLGRP_IPV4_ROUTE_, type = RTM_NEWROUTE_; break;
        case NET_VIF_NEWS_ROUTE_GONE:
            group = event->route.v6 ? RTNLGRP_IPV6_ROUTE_ : RTNLGRP_IPV4_ROUTE_, type = RTM_DELROUTE_NET_NS_; break;
        case NET_VIF_NEWS_RULE: group = event->rule.v6 ? RTNLGRP_IPV6_RULE_ : RTNLGRP_IPV4_RULE_, type = RTM_NEWRULE_; break;
        case NET_VIF_NEWS_RULE_GONE: group = event->rule.v6 ? RTNLGRP_IPV6_RULE_ : RTNLGRP_IPV4_RULE_, type = RTM_DELRULE_; break;
        default: return;
    }
    struct fd *candidates[NETLINK_NOTIFY_MAX_CANDIDATES];
    size_t count = netlink_notify_snapshot_candidates(event->ns, group, candidates);
    for (size_t i = 0; i < count; i++) {
        if (group == RTNLGRP_LINK_)
            net_ns_append_vif_link(candidates[i], &event->vif, type, 0, 0);
        else if (type == RTM_NEWADDR_ || type == RTM_DELADDR_)
            net_ns_append_vif_addr(candidates[i], type, 0, 0, &event->vif, 0);
        else if (type == RTM_NEWRULE_ || type == RTM_DELRULE_)
            net_ns_append_rule(candidates[i], type, 0, 0, &event->rule);
        else
            net_ns_append_vif_route(candidates[i], type, 0, 0, &event->route, event->ns, &all);
        poll_wakeup(candidates[i], POLL_READ);
        fd_close(candidates[i]);
    }
}

// A reply to a request that changes something: only when it asked for one.
static int net_ns_ack(struct fd *sock, const struct nlmsghdr_ *hdr, int err_code) {
    if (err_code != 0 || (hdr->nlmsg_flags & NLM_F_ACK_))
        return netlink_append_error(sock, hdr->nlmsg_seq, hdr, err_code);
    return 0;
}

// The namespace an attribute names by a process or by a file of its own, retained into *out
// (NULL there is the initial one); *named false when the request names none.
static int net_ns_named_by(const void *attrs, size_t len, uint16_t by_pid, uint16_t by_fd, bool *named, struct net_namespace **out) {
    *named = false;
    *out = NULL;
    const struct nlattr_ *pid_attr = netlink_attr_find(attrs, len, by_pid);
    const struct nlattr_ *fd_attr = netlink_attr_find(attrs, len, by_fd);
    if (pid_attr != NULL && pid_attr->nla_len >= sizeof(*pid_attr) + 4) {
        uint32_t pid;
        memcpy(&pid, pid_attr + 1, 4);
        struct task *task = pid_get_task_ref(pid);
        if (task == NULL)
            return _ESRCH;
        bool gone = true;
        if (task_lock_unless_exiting(task)) {
            if (!task->exiting) {
                gone = false;
                *out = net_ns_retain(task->net_ns);
            }
            unlock(&task->general_lock);
        }
        task_ref_cnt_mod(task, -1);
        if (gone)
            return _ESRCH;
        *named = true;
        return 0;
    }
    if (fd_attr != NULL && fd_attr->nla_len >= sizeof(*fd_attr) + 4) {
        int32_t fd_no;
        memcpy(&fd_no, fd_attr + 1, 4);
        struct fd *fd = f_get(fd_no);
        unsigned nstype;
        void *ns;
        if (fd == NULL)
            return _EBADF;
        if (!proc_ns_fd_info(fd, &nstype, &ns) || nstype != CLONE_NEWNET_SOCK_)
            return _EINVAL;
        *out = net_ns_retain(ns);
        *named = true;
        return 0;
    }
    return 0;
}

// By IFLA_NET_NS_PID or IFLA_NET_NS_FD.
static int net_ns_named(const void *attrs, size_t len, bool *named, struct net_namespace **out) {
    return net_ns_named_by(attrs, len, IFLA_NET_NS_PID_NET_NS_, IFLA_NET_NS_FD_NET_NS_, named, out);
}

struct user_namespace *net_ns_owner(const struct net_namespace *ns) {
    return ns != NULL ? ns->user_ns : NULL;
}

bool netlink_ns_capable(struct user_namespace *user_ns, unsigned cap) {
    return ns_capable(user_ns, cap) && netlink_opener_capable(user_ns, cap);
}

// May the caller administer `ns`'s network?
static bool net_ns_admin(struct net_namespace *ns) {
    return netlink_ns_capable(net_ns_owner(ns), CAP_NET_ADMIN_);
}

static bool net_ns_attr_name(const struct nlattr_ *attr, char *out, size_t size);

// The link a request names: by ifi_index, or by IFLA_IFNAME when that is 0.
// 0 for "lo", the vif's index, -1 for none, or -2 when it names nothing.
static int net_ns_request_link(struct net_namespace *ns, const struct ifinfomsg_ *req,
        const void *attrs, size_t attrs_len, struct net_vif_info *vif) {
    if (req->ifi_index == NET_NS_LO_INDEX)
        return 0;
    if (req->ifi_index != 0)
        return net_vif_get(ns, req->ifi_index, NULL, vif) == 0 ? req->ifi_index : -1;
    const struct nlattr_ *name = netlink_attr_find(attrs, attrs_len, IFLA_IFNAME_);
    if (name == NULL)
        return -2;
    if (netlink_attr_streq(name, "lo"))
        return 0;
    char text[NET_VIF_NAME_MAX];
    if (!net_ns_attr_name(name, text, sizeof(text)))
        return -1;
    return net_vif_get(ns, 0, text, vif) == 0 ? vif->index : -1;
}

// A string attribute, copied out NUL-terminated; false when it does not fit.
static bool net_ns_attr_name(const struct nlattr_ *attr, char *out, size_t size) {
    out[0] = '\0';
    if (attr == NULL)
        return true;
    size_t n = attr->nla_len - sizeof(*attr);
    while (n > 0 && ((const char *) (attr + 1))[n - 1] == '\0')
        n--;
    if (n >= size)
        return false;
    memcpy(out, attr + 1, n);
    out[n] = '\0';
    return true;
}

// rtnl_dev_combine_flags: what an ifinfomsg makes of IFF_UP. -1: as it is.
static int net_ns_request_up(const struct ifinfomsg_ *req) {
    if (req->ifi_change == 0 && req->ifi_flags == 0)
        return -1;
    if (req->ifi_change != 0 && !(req->ifi_change & IFF_UP_LINUX_))
        return -1;
    return (req->ifi_flags & IFF_UP_LINUX_) != 0;
}

// IFLA_MASTER: the bridge a link is to be a port of, 0 for none.
static void net_ns_request_master(const void *attrs, size_t attrs_len, struct net_vif_change *change) {
    const struct nlattr_ *master = netlink_attr_find(attrs, attrs_len, IFLA_MASTER_);
    if (master == NULL || master->nla_len < sizeof(*master) + 4)
        return;
    change->set_master = true;
    memcpy(&change->master, master + 1, 4);
}

// do_setlink, for a vif: name, MTU, MAC, master, up, and a move to another namespace.
static int net_ns_set_vif(struct net_namespace *ns, int index, const struct ifinfomsg_ *req,
        const void *attrs, size_t attrs_len, bool rename) {
    struct net_vif_change change = {.up = net_ns_request_up(req)};
    char name[NET_VIF_NAME_MAX];
    const struct nlattr_ *name_attr = rename ? netlink_attr_find(attrs, attrs_len, IFLA_IFNAME_) : NULL;
    if (!net_ns_attr_name(name_attr, name, sizeof(name)))
        return _EINVAL;
    if (name[0] != '\0')
        change.name = name;
    const struct nlattr_ *mtu = netlink_attr_find(attrs, attrs_len, IFLA_MTU_);
    if (mtu != NULL && mtu->nla_len >= sizeof(*mtu) + 4)
        memcpy(&change.mtu, mtu + 1, 4);
    const struct nlattr_ *mac = netlink_attr_find(attrs, attrs_len, IFLA_ADDRESS_);
    if (mac != NULL) {
        if (mac->nla_len != sizeof(*mac) + 6)
            return _EINVAL;
        change.mac = (const uint8_t *) (mac + 1);
    }
    net_ns_request_master(attrs, attrs_len, &change);
    bool named;
    struct net_namespace *to;
    int err = net_ns_named(attrs, attrs_len, &named, &to);
    if (err < 0)
        return err;
    if (named && to != ns) {
        // Linux takes CAP_NET_ADMIN over both.
        if (!net_ns_admin(to))
            err = _EPERM;
        change.move = true;
        change.to_ns = to;
    }
    if (err == 0)
        err = net_vif_change(ns, index, &change);
    // A move leaves the link down; the flags in the same request are not
    // applied to it there (do_setlink moves it first and finds it gone).
    net_ns_release(to);
    return err;
}

// RTM_NEWLINK with a kind, for a link that does not exist yet.
static int net_ns_new_vif(struct net_namespace *ns, const struct nlmsghdr_ *hdr, const struct ifinfomsg_ *req,
        const void *attrs, size_t attrs_len, const struct nlattr_ *linkinfo) {
    const void *info = linkinfo + 1;
    size_t info_len = linkinfo->nla_len - sizeof(*linkinfo);
    const struct nlattr_ *kind_attr = netlink_attr_find(info, info_len, IFLA_INFO_KIND_NET_NS_);
    enum net_vif_kind kind;
    if (kind_attr != NULL && netlink_attr_streq(kind_attr, "veth"))
        kind = NET_VIF_VETH;
    else if (kind_attr != NULL && netlink_attr_streq(kind_attr, "dummy"))
        kind = NET_VIF_DUMMY;
    else if (kind_attr != NULL && netlink_attr_streq(kind_attr, "bridge"))
        kind = NET_VIF_BRIDGE;
    else
        return _EOPNOTSUPP;
    if (!(hdr->nlmsg_flags & NLM_F_CREATE_NET_NS_))
        return _ENODEV;

    char name[NET_VIF_NAME_MAX], peer_name[NET_VIF_NAME_MAX];
    if (!net_ns_attr_name(netlink_attr_find(attrs, attrs_len, IFLA_IFNAME_), name, sizeof(name)))
        return _EINVAL;
    // The peer: VETH_INFO_PEER in IFLA_INFO_DATA, an ifinfomsg and its own
    // attributes.
    const struct ifinfomsg_ *peer_req = NULL;
    const void *peer_attrs = NULL;
    size_t peer_attrs_len = 0;
    peer_name[0] = '\0';
    if (kind == NET_VIF_VETH) {
        const struct nlattr_ *data = netlink_attr_find(info, info_len, IFLA_INFO_DATA_NET_NS_);
        const struct nlattr_ *peer = data != NULL
            ? netlink_attr_find(data + 1, data->nla_len - sizeof(*data), VETH_INFO_PEER_NET_NS_) : NULL;
        if (peer != NULL) {
            size_t peer_len = peer->nla_len - sizeof(*peer);
            if (peer_len < sizeof(struct ifinfomsg_))
                return _EINVAL;
            peer_req = (const struct ifinfomsg_ *) (peer + 1);
            peer_attrs = (const char *) peer_req + NLMSG_ALIGN(sizeof(*peer_req));
            peer_attrs_len = peer_len > NLMSG_ALIGN(sizeof(*peer_req)) ? peer_len - NLMSG_ALIGN(sizeof(*peer_req)) : 0;
            if (!net_ns_attr_name(netlink_attr_find(peer_attrs, peer_attrs_len, IFLA_IFNAME_), peer_name, sizeof(peer_name)))
                return _EINVAL;
        }
    }

    // Where each end goes: the request's namespace attribute moves the link
    // itself, the peer's its peer (which is otherwise where the link is).
    bool named;
    struct net_namespace *where, *peer_where = NULL;
    int err = net_ns_named(attrs, attrs_len, &named, &where);
    if (err < 0)
        return err;
    if (!named)
        where = net_ns_retain(ns);
    if (err == 0 && peer_req != NULL) {
        err = net_ns_named(peer_attrs, peer_attrs_len, &named, &peer_where);
        if (err == 0 && !named)
            peer_where = net_ns_retain(where);
    } else if (err == 0) {
        peer_where = net_ns_retain(where);
    }
    if (err == 0 && (!net_ns_admin(where) || (kind == NET_VIF_VETH && !net_ns_admin(peer_where))))
        err = _EPERM;
    int index = 0;
    if (err == 0)
        err = index = net_vif_create(where, kind, name[0] != '\0' ? name : NULL,
                peer_name[0] != '\0' ? peer_name : NULL, peer_where);
    // Then the flags and attributes each end was given, as
    // rtnl_configure_link applies them. (Another thread may have deleted it since:
    // there is then nothing to configure.)
    struct net_vif_info made = {0};
    if (err >= 0)
        err = 0;
    if (index > 0 && net_vif_get(where, index, NULL, &made) == 0) {
        // MTU and MAC from the request's own attributes, but not its namespace
        // (it is already there) or its name (it has it).
        struct net_vif_change change = {.up = net_ns_request_up(req)};
        const struct nlattr_ *mtu = netlink_attr_find(attrs, attrs_len, IFLA_MTU_);
        if (mtu != NULL && mtu->nla_len >= sizeof(*mtu) + 4)
            memcpy(&change.mtu, mtu + 1, 4);
        const struct nlattr_ *mac = netlink_attr_find(attrs, attrs_len, IFLA_ADDRESS_);
        if (mac != NULL && mac->nla_len == sizeof(*mac) + 6)
            change.mac = (const uint8_t *) (mac + 1);
        net_ns_request_master(attrs, attrs_len, &change);
        // One that cannot be what was asked is not made at all.
        err = kind != NET_VIF_BRIDGE ? 0 :
            net_ns_set_bridge(where, made.index, netlink_attr_find(info, info_len, IFLA_INFO_DATA_NET_NS_), false);
        if (err == 0)
            err = net_vif_change(where, made.index, &change);
        if (err < 0)
            (void) net_vif_delete(where, made.index);
        if (err == 0 && peer_req != NULL && made.peer_index != 0) {
            struct net_vif_change peer_change = {.up = net_ns_request_up(peer_req)};
            mtu = netlink_attr_find(peer_attrs, peer_attrs_len, IFLA_MTU_);
            if (mtu != NULL && mtu->nla_len >= sizeof(*mtu) + 4)
                memcpy(&peer_change.mtu, mtu + 1, 4);
            mac = netlink_attr_find(peer_attrs, peer_attrs_len, IFLA_ADDRESS_);
            if (mac != NULL && mac->nla_len == sizeof(*mac) + 6)
                peer_change.mac = (const uint8_t *) (mac + 1);
            net_vif_change(peer_where, made.peer_index, &peer_change);
        }
    }
    net_ns_release(where);
    net_ns_release(peer_where);
    return err;
}

static int net_ns_link_request(struct net_namespace *ns, const struct nlmsghdr_ *hdr,
        const void *payload, size_t payload_len) {
    if (payload_len < sizeof(struct ifinfomsg_))
        return _EINVAL;
    const struct ifinfomsg_ *req = payload;
    const void *attrs = (const char *) payload + NLMSG_ALIGN(sizeof(*req));
    size_t attrs_len = payload_len > NLMSG_ALIGN(sizeof(*req)) ? payload_len - NLMSG_ALIGN(sizeof(*req)) : 0;
    if (!netlink_ns_capable(net_ns_owner(ns), CAP_NET_ADMIN_))
        return _EPERM;
    struct net_vif_info vif;
    int which = net_ns_request_link(ns, req, attrs, attrs_len, &vif);
    const struct nlattr_ *linkinfo = netlink_attr_find(attrs, attrs_len, IFLA_LINKINFO_NET_NS_);

    if (hdr->nlmsg_type == RTM_DELLINK_) {
        if (which == 0)
            return _EOPNOTSUPP;     // the loopback cannot go
        if (which < 0)
            return which == -2 ? _EINVAL : _ENODEV;
        return net_vif_delete(ns, which);
    }
    if (which < 0) {
        // Nothing by that name or number: a new link, if the request says
        // what kind (RTM_SETLINK never makes one).
        if (hdr->nlmsg_type != RTM_NEWLINK_ || linkinfo == NULL)
            return which == -2 && hdr->nlmsg_type != RTM_NEWLINK_ ? _EINVAL :
                   hdr->nlmsg_type == RTM_NEWLINK_ && which == -2 ? _EOPNOTSUPP : _ENODEV;
        return net_ns_new_vif(ns, hdr, req, attrs, attrs_len, linkinfo);
    }
    if (hdr->nlmsg_type == RTM_NEWLINK_ && (hdr->nlmsg_flags & NLM_F_EXCL_NET_NS_))
        return _EEXIST;
    if (linkinfo != NULL) {
        // A kind that is not the link's own.
        const struct nlattr_ *kind = netlink_attr_find(linkinfo + 1, linkinfo->nla_len - sizeof(*linkinfo), IFLA_INFO_KIND_NET_NS_);
        const char *own = which == 0 ? NULL : vif.kind_name;
        if (kind != NULL && (own == NULL || !netlink_attr_streq(kind, own)))
            return _EOPNOTSUPP;
        // What a bridge is set to, and then a port.
        const size_t info_len = linkinfo->nla_len - sizeof(*linkinfo);
        const struct nlattr_ *port = netlink_attr_find(linkinfo + 1, info_len, IFLA_INFO_SLAVE_DATA_);
        int err = kind == NULL || which == 0 || vif.kind != NET_VIF_BRIDGE ? 0 :
            net_ns_set_bridge(ns, which, netlink_attr_find(linkinfo + 1, info_len, IFLA_INFO_DATA_NET_NS_), false);
        if (err == 0 && port != NULL)
            err = which == 0 ? _EOPNOTSUPP : net_ns_set_bridge(ns, which, port, true);
        if (err < 0)
            return err;
    }
    // `bridge link set`: a port's settings, or in an older program's words its state.
    if (req->ifi_family == AF_BRIDGE_ && hdr->nlmsg_type == RTM_SETLINK_NET_NS_) {
        const struct nlattr_ *port = netlink_attr_find(attrs, attrs_len, IFLA_PROTINFO_);
        if (which == 0 || (vif.kind != NET_VIF_BRIDGE && vif.master_index == 0))
            return _EOPNOTSUPP;
        if (port == NULL)
            return 0;       // (a VLAN: there is the one)
        if (vif.master_index == 0)
            return _EINVAL;
        if (port->nla_type & NLA_F_NESTED_)
            return net_ns_set_bridge(ns, which, port, true);
        if (port->nla_len < sizeof(*port) + 1)
            return _EINVAL;
        const struct net_bridge_setting state = {NET_BRPORT_STATE, *(const uint8_t *) (port + 1)};
        return net_vif_bridge_set(ns, which, true, &state, 1);
    }
    if (which == 0) {
        // "lo": up or down, and nowhere else.
        bool named;
        struct net_namespace *to;
        int err = net_ns_named(attrs, attrs_len, &named, &to);
        net_ns_release(to);
        if (err < 0)
            return err;
        if (named && to != ns)
            return _EINVAL;     // NETIF_F_NETNS_LOCAL
        int up = net_ns_request_up(req);
        if (up >= 0) {
            atomic_store(&ns->lo_up, up != 0);
            // Up, the loopback has its addresses, as Linux gives them.
            if (up) {
                atomic_store(&ns->lo_addr4, true);
                atomic_store(&ns->lo_addr6, true);
            }
        }
        return 0;
    }
    return net_ns_set_vif(ns, which, req, attrs, attrs_len, req->ifi_index != 0);
}

static int net_ns_addr_request(struct net_namespace *ns, const struct nlmsghdr_ *hdr,
        const void *payload, size_t payload_len) {
    if (payload_len < sizeof(struct ifaddrmsg_))
        return _EINVAL;
    const struct ifaddrmsg_ *req = payload;
    if (!netlink_ns_capable(net_ns_owner(ns), CAP_NET_ADMIN_))
        return _EPERM;
    bool add = hdr->nlmsg_type == RTM_NEWADDR_;
    if (req->ifa_index == NET_NS_LO_INDEX) {
        if (req->ifa_family == AF_INET_)
            atomic_store(&ns->lo_addr4, add);
        else if (req->ifa_family == AF_INET6_)
            atomic_store(&ns->lo_addr6, add);
        else
            return _EAFNOSUPPORT;
        return 0;
    }
    if (req->ifa_family != AF_INET_ && req->ifa_family != AF_INET6_)
        return _EAFNOSUPPORT;
    const void *attrs = (const char *) payload + NLMSG_ALIGN(sizeof(*req));
    size_t attrs_len = payload_len > NLMSG_ALIGN(sizeof(*req)) ? payload_len - NLMSG_ALIGN(sizeof(*req)) : 0;
    struct net_vif_addr addr = {.v6 = req->ifa_family == AF_INET6_, .prefix = req->ifa_prefixlen};
    size_t size = addr.v6 ? 16 : 4;
    // IFA_LOCAL is the address, and IFA_ADDRESS the far end or it again. Either
    // may be left out, and then it is what the other says.
    const struct nlattr_ *local = netlink_attr_find(attrs, attrs_len, IFA_LOCAL_);
    const struct nlattr_ *far_end = netlink_attr_find(attrs, attrs_len, IFA_ADDRESS_);
    const bool any_peer = !add && far_end == NULL;
    if (local == NULL)
        local = far_end;
    if (far_end == NULL)
        far_end = local;
    if (local == NULL || local->nla_len < sizeof(*local) + size || far_end->nla_len < sizeof(*far_end) + size)
        return _EINVAL;
    memcpy(addr.addr, local + 1, size);
    memcpy(addr.dst, far_end + 1, size);
    const struct nlattr_ *broadcast = netlink_attr_find(attrs, attrs_len, IFA_BROADCAST_);
    if (broadcast != NULL && !addr.v6 && broadcast->nla_len >= sizeof(*broadcast) + 4)
        memcpy(addr.broadcast, broadcast + 1, 4);
    const struct nlattr_ *flags = netlink_attr_find(attrs, attrs_len, IFA_FLAGS_);
    if (flags != NULL && flags->nla_len >= sizeof(*flags) + 4) {
        uint32_t bits;
        memcpy(&bits, flags + 1, 4);
        addr.no_prefix_route = (bits & IFA_F_NOPREFIXROUTE_) != 0;
    }
    if (req->ifa_index == 0)
        return _ENODEV;
    if (add && (hdr->nlmsg_flags & NLM_F_REPLACE_NET_NS_)) {
        int err = net_vif_address(ns, (int) req->ifa_index, true, &addr, false);
        return err == _EEXIST ? 0 : err;
    }
    return net_vif_address(ns, (int) req->ifa_index, add, &addr, any_peer);
}

// Is this route of the main table's, in the initial namespace, one the host has
// already, or would have? A program that sets the network up asks for those, and
// the network is up.
static bool net_main_route_is_hosts(struct net_namespace *ns, const struct net_vif_route *route) {
    struct host_reach reach;
    if (ns != NULL || route->table != RT_TABLE_MAIN_ || (route->type != 0 && route->type != NET_VIF_RTN_UNICAST) ||
            (route->oif != 0 && net_vif_get(NULL, route->oif, NULL, NULL) == 0))
        return false;
    uint8_t at[16];
    memcpy(at, route->dst, sizeof(at));
    if (route->prefix == 0)
        return route->oif != 0 || !route->has_gateway ||
            (host_reaches(route->v6, route->gateway, &reach) && reach.prefix > 0);
    return host_reaches(route->v6, at, &reach) && reach.prefix == route->prefix;
}

static int net_ns_route_change(struct net_namespace *ns, const struct nlmsghdr_ *hdr,
        const void *payload, size_t payload_len) {
    if (payload_len < sizeof(struct rtmsg_))
        return _EINVAL;
    const struct rtmsg_ *req = payload;
    if (!netlink_ns_capable(net_ns_owner(ns), CAP_NET_ADMIN_))
        return _EPERM;
    if (req->rtm_family != AF_INET_ && req->rtm_family != AF_INET6_)
        return _EAFNOSUPPORT;
    const void *attrs = (const char *) payload + NLMSG_ALIGN(sizeof(*req));
    size_t attrs_len = payload_len > NLMSG_ALIGN(sizeof(*req)) ? payload_len - NLMSG_ALIGN(sizeof(*req)) : 0;
    uint32_t table = req->rtm_table;
    const struct nlattr_ *table_attr = netlink_attr_find(attrs, attrs_len, RTA_TABLE_);
    if (table_attr != NULL && table_attr->nla_len >= sizeof(*table_attr) + 4)
        memcpy(&table, table_attr + 1, 4);
    if (table == RT_TABLE_UNSPEC_NET_NS_)
        table = RT_TABLE_MAIN_;
    struct net_vif_route route = {.v6 = req->rtm_family == AF_INET6_, .prefix = req->rtm_dst_len, .table = table};
    size_t size = route.v6 ? 16 : 4;
    const struct nlattr_ *dst = netlink_attr_find(attrs, attrs_len, RTA_DST_);
    if (dst != NULL) {
        if (dst->nla_len < sizeof(*dst) + size)
            return _EINVAL;
        memcpy(route.dst, dst + 1, size);
    }
    const struct nlattr_ *gateway = netlink_attr_find(attrs, attrs_len, RTA_GATEWAY_);
    if (gateway != NULL) {
        if (gateway->nla_len < sizeof(*gateway) + size)
            return _EINVAL;
        memcpy(route.gateway, gateway + 1, size);
        route.has_gateway = true;
    }
    const struct nlattr_ *src = netlink_attr_find(attrs, attrs_len, RTA_PREFSRC_);
    if (src != NULL) {
        if (src->nla_len < sizeof(*src) + size)
            return _EINVAL;
        memcpy(route.src, src + 1, size);
        route.has_src = true;
    }
    const struct nlattr_ *oif = netlink_attr_find(attrs, attrs_len, RTA_OIF_);
    if (oif != NULL && oif->nla_len >= sizeof(*oif) + 4)
        memcpy(&route.oif, oif + 1, 4);
    const struct nlattr_ *metric = netlink_attr_find(attrs, attrs_len, RTA_PRIORITY_);
    if (metric != NULL && metric->nla_len >= sizeof(*metric) + 4)
        memcpy(&route.metric, metric + 1, 4);
    const int metrics_err = route_read_metrics(attrs, attrs_len, &route.metrics);
    if (metrics_err < 0)
        return metrics_err;
    route.protocol = req->rtm_protocol;
    route.scope = route.v6 ? RT_SCOPE_UNIVERSE_ : req->rtm_scope;
    route.onlink = (req->rtm_flags & RTNH_F_ONLINK_NET_NS_) != 0;
    route.type = req->rtm_type;
    if (hdr->nlmsg_type != RTM_NEWROUTE_) {
        int err = net_vif_route_change(ns, NET_VIF_ROUTE_DELETE, &route);
        // One of the machine's own stays, and saying no would stop whoever
        // is only tidying up.
        return err == _ESRCH && net_main_route_is_hosts(ns, &route) ? 0 : err;
    }
    if (net_main_route_is_hosts(ns, &route))
        return 0;
    if (route.type != NET_VIF_RTN_UNICAST && route.type != NET_VIF_RTN_BLACKHOLE &&
            route.type != NET_VIF_RTN_UNREACHABLE && route.type != NET_VIF_RTN_PROHIBIT && route.type != NET_VIF_RTN_THROW)
        return _EOPNOTSUPP;
    // `ip route change` is for one there already, which a deletion would find.
    const bool replace = (hdr->nlmsg_flags & NLM_F_REPLACE_NET_NS_) != 0;
    if (replace && !(hdr->nlmsg_flags & NLM_F_CREATE_NET_NS_))
        return net_vif_route_change(ns, NET_VIF_ROUTE_CHANGE, &route);
    return net_vif_route_change(ns, replace ? NET_VIF_ROUTE_REPLACE :
            route.v6 || (hdr->nlmsg_flags & NLM_F_EXCL_NET_NS_) ? NET_VIF_ROUTE_ADD :
            (hdr->nlmsg_flags & NLM_F_APPEND_NET_NS_) ? NET_VIF_ROUTE_APPEND : NET_VIF_ROUTE_PREPEND, &route);
}

// Which way one address is reached (`ip route get`), as rt_fill_info and
// rt6_fill_node tell it.
static int net_ns_route_get(struct fd *sock, struct net_namespace *ns, const struct nlmsghdr_ *hdr,
        const void *payload, size_t payload_len) {
    if (payload_len < sizeof(struct rtmsg_))
        return netlink_append_error(sock, hdr->nlmsg_seq, hdr, _EINVAL);
    const struct rtmsg_ *req = payload;
    const void *attrs = (const char *) payload + NLMSG_ALIGN(sizeof(*req));
    size_t attrs_len = payload_len > NLMSG_ALIGN(sizeof(*req)) ? payload_len - NLMSG_ALIGN(sizeof(*req)) : 0;
    const bool v6 = req->rtm_family == AF_INET6_;
    const size_t size = v6 ? 16 : 4;
    uint8_t dst[16] = {0};
    int32_t oif = 0;
    const struct nlattr_ *attr = netlink_attr_find(attrs, attrs_len, RTA_DST_);
    if (attr != NULL && attr->nla_len >= sizeof(*attr) + size)
        memcpy(dst, attr + 1, size);
    const struct nlattr_ *from = netlink_attr_find(attrs, attrs_len, RTA_SRC_NET_NS_);
    if (from != NULL && from->nla_len < sizeof(*from) + size)
        from = NULL;
    attr = netlink_attr_find(attrs, attrs_len, RTA_OIF_);
    if (attr != NULL && attr->nla_len >= sizeof(*attr) + 4)
        memcpy(&oif, attr + 1, 4);

    struct net_vif_way way = {0};
    static const uint8_t loopback6[16] = {[15] = 1};
    const bool loop = v6 ? memcmp(dst, loopback6, 16) == 0 : dst[0] == 127;
    int err = 0;
    struct net_vif_ask ask = {.oif = oif, .uid = current->euid, .src = from != NULL ? (const uint8_t *) (from + 1) : NULL};
    attr = netlink_attr_find(attrs, attrs_len, RTA_MARK_NET_NS_);
    if (attr != NULL && attr->nla_len >= sizeof(*attr) + 4)
        memcpy(&ask.mark, attr + 1, 4);
    if (loop) {
        way.local = way.has_src = true;
        memcpy(way.src, dst, 16);
        if (ns != NULL && !atomic_load(&ns->lo_up))
            err = _ENETUNREACH;
    } else {
        err = net_vif_way(ns, v6, dst, &ask, &way);
    }
    if (err != 0)
        return netlink_append_error(sock, hdr->nlmsg_seq, hdr, err);

    char out[496];
    memset(out, 0, sizeof(out));
    size_t len = sizeof(struct rtmsg_);
    struct rtmsg_ *msg = (struct rtmsg_ *) out;
    msg->rtm_family = v6 ? AF_INET6_ : AF_INET_;
    msg->rtm_dst_len = v6 ? 128 : 32;
    // (IPv4 names the main table for the local one, and no metric.)
    uint32_t table = way.local ? (v6 ? RT_TABLE_LOCAL_ : RT_TABLE_MAIN_) : way.table != 0 ? way.table : RT_TABLE_MAIN_;
    msg->rtm_protocol = v6 ? (way.local ? RTPROT_KERNEL_ : way.protocol) : 0;
    msg->rtm_table = table < 256 ? (uint8_t) table : NET_VIF_TABLE_COMPAT;
    msg->rtm_type = way.local ? RTN_LOCAL_ : way.broadcast ? RTN_BROADCAST_NET_NS_ : RTN_UNICAST_;
    msg->rtm_scope = RT_SCOPE_UNIVERSE_;
    // Made for the question, and not one of the table's.
    msg->rtm_flags = v6 ? 0 : RTM_F_CLONED_NET_NS_ |
        (way.local ? 0x80000000u : 0) | (way.broadcast ? 0x90000000u : 0);
    err = netlink_append_attr_raw(out, sizeof(out), &len, RTA_TABLE_, &table, sizeof(table));
    if (err >= 0)
        err = netlink_append_attr_raw(out, sizeof(out), &len, RTA_DST_, dst, size);
    static const uint8_t any[16];
    if (err >= 0 && (from != NULL || v6)) {
        msg->rtm_src_len = v6 ? 128 : 32;
        err = netlink_append_attr_raw(out, sizeof(out), &len, RTA_SRC_NET_NS_, from != NULL ? (const void *) (from + 1) : any, size);
    }
    int32_t through = !way.local ? way.oif : ns != NULL ? NET_NS_LO_INDEX : (int32_t) host_ifindex_by_name("lo");
    if (err >= 0)
        err = netlink_append_attr_raw(out, sizeof(out), &len, RTA_OIF_, &through, sizeof(through));
    if (err >= 0 && way.has_src && from == NULL)
        err = netlink_append_attr_raw(out, sizeof(out), &len, RTA_PREFSRC_, way.src, size);
    if (err >= 0 && way.has_gateway)
        err = netlink_append_attr_raw(out, sizeof(out), &len, RTA_GATEWAY_, way.gateway, size);
    if (err >= 0 && way.metric != 0 && v6)
        err = netlink_append_attr_raw(out, sizeof(out), &len, RTA_PRIORITY_, &way.metric, sizeof(way.metric));
    if (err >= 0)
        err = route_append_metrics(out, sizeof(out), &len, &way.metrics);
    const uint8_t medium = 0;
    if (err >= 0 && v6)
        err = netlink_append_attr_raw(out, sizeof(out), &len, RTA_PREF_NET_NS_, &medium, sizeof(medium));
    uint32_t uid = user_ns_from_kuid_munged(current_user_ns(), current->uid);
    if (err >= 0 && !v6)
        err = netlink_append_attr_raw(out, sizeof(out), &len, RTA_UID_NET_NS_, &uid, sizeof(uid));
    if (err < 0)
        return err;
    return netlink_append_nlmsg(sock, RTM_NEWROUTE_, 0, hdr->nlmsg_seq, out, len);
}

// true when the request was one of this namespace's own to answer (*result
// is then what netlink_handle_route_request returns).
static bool net_ns_route_request(struct fd *sock, const struct nlmsghdr_ *hdr,
        const void *payload, size_t payload_len, int *result) {
    struct net_namespace *ns = sock->socket.net_ns;
    uint8_t family = payload_len >= 1 ? *(const uint8_t *) payload : AF_UNSPEC;
    switch (hdr->nlmsg_type) {
        case RTM_GETLINK_: {
            struct net_vif_info vif;
            if (hdr->nlmsg_flags & NLM_F_DUMP_) {
                int err = 0, refused = link_dump_check(sock, payload, payload_len);
                if (refused == 0 && family == AF_BRIDGE_) {
                    err = net_ns_append_bridge_links(sock, ns, hdr, payload, payload_len);
                } else if (refused == 0) {
                    int32_t master;
                    char kind[32];
                    if (!link_dump_narrowed(payload, payload_len, &master, kind))
                        err = net_ns_append_lo_link(sock, ns, hdr->nlmsg_seq, NLM_F_MULTI_);
                    if (err >= 0)
                        err = netlink_append_vif_links(sock, ns, hdr, payload, payload_len);
                }
                *result = err < 0 ? err : netlink_append_done_ex(sock, hdr->nlmsg_seq, 0, refused);
                return true;
            }
            // One link, by index or by name.
            if (payload_len < sizeof(struct ifinfomsg_)) {
                *result = netlink_append_error(sock, hdr->nlmsg_seq, hdr, _EINVAL);
                return true;
            }
            const struct ifinfomsg_ *req = payload;
            const void *attrs = (const char *) payload + NLMSG_ALIGN(sizeof(*req));
            size_t attrs_len = payload_len > NLMSG_ALIGN(sizeof(*req)) ? payload_len - NLMSG_ALIGN(sizeof(*req)) : 0;
            int which = net_ns_request_link(ns, req, attrs, attrs_len, &vif);
            int err;
            if (which == 0)
                err = net_ns_append_lo_link(sock, ns, hdr->nlmsg_seq, 0);
            else if (which > 0)
                err = net_ns_append_vif_link(sock, &vif, RTM_NEWLINK_, 0, hdr->nlmsg_seq);
            else
                err = netlink_append_error(sock, hdr->nlmsg_seq, hdr, which == -2 ? _EINVAL : _ENODEV);
            if (err >= 0 && which >= 0 && (hdr->nlmsg_flags & NLM_F_ACK_))
                err = netlink_append_error(sock, hdr->nlmsg_seq, hdr, 0);
            *result = err;
            return true;
        }
        case RTM_GETADDR_: {
            struct route_dump dump;
            int err = 0, refused = addr_dump_read(sock, ns, payload, payload_len, &dump);
            if (refused < 0) {
                *result = netlink_append_done_ex(sock, hdr->nlmsg_seq, dump.done_flags, refused);
                return true;
            }
            const bool with_lo = dump.oif == 0 || dump.oif == NET_NS_LO_INDEX;
            if (with_lo && atomic_load(&ns->lo_addr4) && (family == AF_UNSPEC || family == AF_INET_))
                err = net_ns_append_lo_addr(sock, hdr->nlmsg_seq, dump.flags, false);
            if (err >= 0 && with_lo && atomic_load(&ns->lo_addr6) && (family == AF_UNSPEC || family == AF_INET6_))
                err = net_ns_append_lo_addr(sock, hdr->nlmsg_seq, dump.flags, true);
            if (err >= 0)
                err = netlink_append_vif_addrs(sock, ns, hdr, &dump);
            *result = err < 0 ? err : netlink_append_done_ex(sock, hdr->nlmsg_seq, dump.done_flags, 0);
            return true;
        }
        case RTM_GETROUTE_: {
            // The main table: what the links' addresses connect, and the
            // routes added. (The loopback's own are in the local table, which
            // is not listed here.)
            if (!(hdr->nlmsg_flags & NLM_F_DUMP_)) {
                *result = net_ns_route_get(sock, ns, hdr, payload, payload_len);
                return true;
            }
            struct route_dump dump;
            bool none;
            int refused = route_dump_read(sock, ns, payload, payload_len, &dump, &none);
            if (refused < 0 || none) {
                *result = netlink_append_done_ex(sock, hdr->nlmsg_seq, dump.done_flags, refused);
                return true;
            }
            int err = netlink_append_vif_routes(sock, ns, hdr, &dump);
            *result = err < 0 ? err : netlink_append_done_ex(sock, hdr->nlmsg_seq, dump.done_flags, 0);
            return true;
        }
        case RTM_NEWADDR_:
        case RTM_DELADDR_:
            *result = net_ns_ack(sock, hdr, net_ns_addr_request(ns, hdr, payload, payload_len));
            return true;
        case RTM_NEWLINK_:
        case RTM_SETLINK_NET_NS_:
        case RTM_DELLINK_:
            *result = net_ns_ack(sock, hdr, net_ns_link_request(ns, hdr, payload, payload_len));
            return true;
        case RTM_NEWROUTE_:
        case RTM_DELROUTE_NET_NS_:
            *result = net_ns_ack(sock, hdr, net_ns_route_change(ns, hdr, payload, payload_len));
            return true;
    }
    return false;
}

// And in the initial namespace, where the links beside the host's are: true when it
// was about one of them, or is the same everywhere.
static bool net_main_route_request(struct fd *sock, const struct nlmsghdr_ *hdr,
        const void *payload, size_t payload_len, int *result) {
    const bool request = (hdr->nlmsg_flags & NLM_F_REQUEST_) != 0;
    if (request && hdr->nlmsg_type >= RTM_NEWLINK_ && ((hdr->nlmsg_type - RTM_NEWLINK_) & 3) != 2 &&
            !netlink_ns_capable(NULL, CAP_NET_ADMIN_)) {
        *result = netlink_append_error(sock, hdr->nlmsg_seq, hdr, _EPERM);
        return true;
    }
    switch (hdr->nlmsg_type) {
        case RTM_GETLINK_:
        case RTM_NEWLINK_:
        case RTM_SETLINK_NET_NS_:
        case RTM_DELLINK_: {
            if ((hdr->nlmsg_type == RTM_GETLINK_ && (hdr->nlmsg_flags & NLM_F_DUMP_)) || payload_len < sizeof(struct ifinfomsg_))
                return false;
            const struct ifinfomsg_ *req = payload;
            const void *attrs = (const char *) payload + NLMSG_ALIGN(sizeof(*req));
            size_t attrs_len = payload_len > NLMSG_ALIGN(sizeof(*req)) ? payload_len - NLMSG_ALIGN(sizeof(*req)) : 0;
            struct net_vif_info vif;
            const int which = net_ns_request_link(NULL, req, attrs, attrs_len, &vif);
            if (which > 0)
                break;
            // One to be made: with a kind, and no name the machine has.
            const struct nlattr_ *linkinfo = netlink_attr_find(attrs, attrs_len, IFLA_LINKINFO_NET_NS_);
            char name[IFNAMSIZ_ + 1];
            if (hdr->nlmsg_type != RTM_NEWLINK_ || which == 0 || req->ifi_index != 0 || linkinfo == NULL ||
                    netlink_attr_find(linkinfo + 1, linkinfo->nla_len - sizeof(*linkinfo), IFLA_INFO_KIND_NET_NS_) == NULL ||
                    !net_ns_attr_name(netlink_attr_find(attrs, attrs_len, IFLA_IFNAME_), name, sizeof(name)) ||
                    (name[0] != '\0' && host_ifindex_by_name(name) != 0 && !(hdr->nlmsg_flags & NLM_F_EXCL_NET_NS_)))
                return false;
            break;
        }
        case RTM_NEWADDR_:
        case RTM_DELADDR_:
            if (payload_len < sizeof(struct ifaddrmsg_) ||
                    net_vif_get(NULL, (int) ((const struct ifaddrmsg_ *) payload)->ifa_index, NULL, NULL) != 0)
                return false;
            break;
        case RTM_GETROUTE_:
            if (hdr->nlmsg_flags & NLM_F_DUMP_)
                return false;
            break;
        case RTM_NEWROUTE_:
        case RTM_DELROUTE_NET_NS_:
            break;
        default:
            return false;
    }
    return net_ns_route_request(sock, hdr, payload, payload_len, result);
}

static bool net_ns_rule_request(struct fd *sock, const struct nlmsghdr_ *hdr,
        const void *payload, size_t payload_len, int *result) {
    struct net_namespace *ns = sock->socket.net_ns;
    if (hdr->nlmsg_type == RTM_GETRULE_ && (hdr->nlmsg_flags & NLM_F_DUMP_)) {
        *result = net_ns_rule_dump(sock, ns, hdr, netlink_route_request_family(payload, payload_len));
        return true;
    }
    if (hdr->nlmsg_type != RTM_NEWRULE_ && hdr->nlmsg_type != RTM_DELRULE_)
        return false;
    *result = net_ns_ack(sock, hdr, netlink_ns_capable(net_ns_owner(ns), CAP_NET_ADMIN_) ?
            net_ns_rule_change(ns, hdr, payload, payload_len) : _EPERM);
    return true;
}

#define RTM_NEWNSID_ 88
#define RTM_GETNSID_ 90
#define NETNSA_NSID_ 1
#define NETNSA_PID_ 2
#define NETNSA_FD_ 3

static int net_ns_append_number(struct fd *sock, const struct nlmsghdr_ *hdr, uint16_t flags, int32_t number) {
    char payload[16] = {0};
    size_t len = NLMSG_ALIGN(1);        // (struct rtgenmsg: a family, of which there is none.)
    int err = netlink_append_attr_raw(payload, sizeof(payload), &len, NETNSA_NSID_, &number, sizeof(number));
    return err < 0 ? err : netlink_append_nlmsg(sock, RTM_NEWNSID_, flags, hdr->nlmsg_seq, payload, len);
}

// Which number another namespace has here: that of IFLA_LINK_NETNSID, or -1 when it
// has been given none.
static bool net_ns_number_request(struct fd *sock, const struct nlmsghdr_ *hdr,
        const void *payload, size_t payload_len, int *result) {
    struct net_namespace *ns = sock->socket.net_ns;
    if (hdr->nlmsg_type != RTM_GETNSID_)
        return false;
    if (hdr->nlmsg_flags & NLM_F_DUMP_) {
        int err = 0;
        for (int number = -1; err >= 0 && (number = net_vif_ns_number_next(ns, number)) >= 0;)
            err = net_ns_append_number(sock, hdr, NLM_F_MULTI_, number);
        *result = err < 0 ? err : netlink_append_done(sock, hdr->nlmsg_seq);
        return true;
    }
    const size_t head = NLMSG_ALIGN(1);
    const void *attrs = (const char *) payload + head;
    const size_t attrs_len = payload_len > head ? payload_len - head : 0;
    const struct nlattr_ *by_number = netlink_attr_find(attrs, attrs_len, NETNSA_NSID_);
    bool named;
    int32_t number = -1;
    struct net_namespace *other;
    int err = net_ns_named_by(attrs, attrs_len, NETNSA_PID_, NETNSA_FD_, &named, &other);
    if (err == 0 && named) {
        number = net_vif_ns_number(ns, other);
        net_ns_release(other);
    } else if (err == 0 && by_number != NULL && by_number->nla_len >= sizeof(*by_number) + sizeof(number)) {
        memcpy(&number, by_number + 1, sizeof(number));
        if (number < 0 || net_vif_ns_number_next(ns, number - 1) != number)
            number = -1;
    } else if (err == 0) {
        err = _EINVAL;
    }
    if (err == 0)
        err = net_ns_append_number(sock, hdr, 0, number);
    else
        err = netlink_append_error(sock, hdr->nlmsg_seq, hdr, err);
    *result = err < 0 || !(hdr->nlmsg_flags & NLM_F_ACK_) ? err : netlink_append_error(sock, hdr->nlmsg_seq, hdr, 0);
    return true;
}

int netlink_handle_route_request(struct fd *sock, const struct nlmsghdr_ *hdr,
        const void *payload, size_t payload_len) {
    int result;
    if (hdr->nlmsg_type == RTM_GETNEIGH_ && (hdr->nlmsg_flags & NLM_F_DUMP_) && payload_len >= 1 &&
            *(const uint8_t *) payload == AF_BRIDGE_) {
        result = net_ns_append_bridge_fdb(sock, sock->socket.net_ns, hdr, payload, payload_len);
        return result < 0 ? result : netlink_append_done(sock, hdr->nlmsg_seq);
    }
    if (net_ns_rule_request(sock, hdr, payload, payload_len, &result) ||
            net_ns_number_request(sock, hdr, payload, payload_len, &result) ||
            (sock->socket.net_ns != NULL ? net_ns_route_request : net_main_route_request)
                (sock, hdr, payload, payload_len, &result))
        return result;
    switch (hdr->nlmsg_type) {
        case RTM_GETLINK_:
            // Either bit of NLM_F_DUMP makes it a dump, as rtnetlink_rcv_msg
            // tests it.
            if (hdr->nlmsg_flags & NLM_F_DUMP_)
                return netlink_append_route_links(sock, hdr, payload, payload_len);
            return netlink_append_route_link_get(sock, hdr, payload, payload_len);
        case RTM_GETADDR_:
            return netlink_append_route_addrs(sock, hdr, payload, payload_len);
        case RTM_GETROUTE_:
            return netlink_append_route_routes(sock, hdr, payload, payload_len);
        default:
            // A bare NLMSG_DONE here is wrong for anything but a multi-part
            // dump terminator -- it doesn't match what a caller doing a
            // synchronous request/ack call (e.g. sd_netlink_call()-style,
            // matching on NLMSG_ERROR for its nlmsg_seq) is waiting for, so
            // that caller's recvmsg() never sees a satisfying reply and
            // blocks forever. Real Linux only replies at all when NLM_F_ACK
            // is set on the request; when it does, an accepted-but-
            // unimplemented request (RTM_NEWLINK/RTM_SETLINK/RTM_DELADDR/...
            // -- iSH doesn't actually configure anything) gets an
            // NLMSG_ERROR with error=0, the real ack, not EOPNOTSUPP: a
            // hard failure here would make callers that treat "the kernel
            // rejected my request" as fatal (as opposed to "iSH silently
            // no-ops it") abort setup entirely.
            //
            // Except a GET, which Linux always answers, whether or not the
            // request asked for an ack: with the table, or with EOPNOTSUPP
            // from rtnetlink_rcv_msg when nothing handles the type. Answering
            // nothing was survivable while a receive on an empty queue failed
            // at once with EAGAIN; now that it waits, it was a hang. `ip
            // neigh` and `ip rule` (RTM_GETNEIGH, RTM_GETRULE), busybox and
            // iproute2 alike, and iproute2's `ip netconf` (RTM_GETNETCONF)
            // sat for ever, where before they had spun at 100% CPU. A dump
            // gets the empty table, which is the table AOK has; a get of one
            // object, EOPNOTSUPP. A GET is a type whose kind bits,
            // (type - RTM_BASE) & 3, read 2 (rtnl_msgtype_kind), and only a
            // real request is one.
            if ((hdr->nlmsg_flags & NLM_F_REQUEST_) && hdr->nlmsg_type >= RTM_NEWLINK_ &&
                    ((hdr->nlmsg_type - RTM_NEWLINK_) & 3) == 2) {
                if (hdr->nlmsg_flags & NLM_F_DUMP_)
                    return netlink_append_done(sock, hdr->nlmsg_seq);
                return netlink_append_error(sock, hdr->nlmsg_seq, hdr, _EOPNOTSUPP);
            }
            if (hdr->nlmsg_flags & NLM_F_ACK_)
                return netlink_append_error(sock, hdr->nlmsg_seq, hdr, 0);
            return 0;
    }
}
