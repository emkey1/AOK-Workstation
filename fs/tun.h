#ifndef FS_TUN_H
#define FS_TUN_H

// /dev/net/tun (fs/tun.c): a network interface whose far end is a program. The
// interface is a link in fs/net_vif.c, of kind NET_VIF_TUN (IP packets) or
// NET_VIF_TAP (Ethernet frames), and this is the other half of it.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct tun;

// What a listing says of one (IFLA_INFO_DATA, tun_flags, owner, group).
struct tun_info {
    unsigned flags;             // IFF_TUN or IFF_TAP, and IFF_NO_PI, IFF_VNET_HDR, IFF_PERSIST
    uint32_t owner, group;      // the machine's IDs; (uint32_t) -1 for none
    uint64_t rx_packets, rx_bytes, tx_packets, tx_bytes;
};
#define IFF_TUN_ 0x0001
#define IFF_TAP_ 0x0002
#define IFF_TUN_PERSIST_ 0x0800
#define IFF_NO_PI_ 0x1000
#define IFF_VNET_HDR_ 0x4000

// For fs/net_vif.c, under its lock. The link holds a reference.
void tun_info(struct tun *tun, struct tun_info *out);
bool tun_carrier(struct tun *tun);
// The link went up or down.
void tun_link_up(struct tun *tun, bool up);
// The link is no more: whoever holds the descriptor has nothing attached.
void tun_link_gone(struct tun *tun);
void tun_retain(struct tun *tun);
void tun_unref(struct tun *tun);

// Hand the program a packet: an IP one, or a frame for a tap. It is lost when the
// link is down. When too many wait to be read it is not taken, and
// net_stack_room() says once they do not.
enum tun_sent { TUN_SENT, TUN_LOST, TUN_FULL };
enum tun_sent tun_send(struct tun *tun, const void *packet, size_t len);

// For a saved session (kernel/checkpoint.c): what a tun is, whoever holds it; one
// made of that, with nobody holding it; and a descriptor back on its own.
struct tun_saved {
    uint32_t type, flags;
    uint32_t persist, no_carrier;
    uint32_t owner, group;
    int32_t sndbuf, vnet_hdr_len;
    uint64_t rx_packets, rx_bytes, tx_packets, tx_bytes;
};
void tun_ckpt_get(struct tun *tun, struct tun_saved *out);
struct tun *tun_ckpt_new(const struct tun_saved *saved);
struct fd;
struct net_namespace;
bool tun_fd_is(const struct fd *fd);
int tun_ckpt_index(struct fd *fd);              // of the link; 0 for none
void tun_ckpt_attach(struct fd *fd, struct net_namespace *ns, int index);
// The network namespace the descriptor was opened in; what it is attached to may
// have been moved to another, which is that one's to find (tun_ckpt_link_ns).
struct net_namespace *tun_ckpt_net_ns(struct fd *fd);
struct net_namespace *tun_ckpt_link_ns(struct fd *fd);
// It was opened in `ns`.
void tun_ckpt_set_net_ns(struct fd *fd, struct net_namespace *ns);

#endif
