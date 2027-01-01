// The TCP/IP stack behind a tun or a tap: see fs/net_stack.h, and
// docs/dev-net-tun-plan.md. The protocols are lwIP's (deps/lwip); what is here is
// what lies between it and the two things it joins.
//
// To the packets. Each tun or tap (`struct link`) has an lwIP interface for its
// IPv6 addresses, the first, and one more for each of its IPv4 ones, since
// lwIP's have one of those each. Which one a packet came in at is settled by the address it is
// for. Routes are fs/net_vif.c's: a connection is bound to its interface when it
// is made, and the next hop is looked up as a packet leaves.
//
// To the sockets. An inet socket of a private namespace is a host AF_UNIX one
// (fs/sock/net_emul.c). A TCP connection through a tun is joined to one: the
// stack has the other end of it, and carries bytes between that and lwIP
// (`struct conn`). A datagram is handed over as it is sent, and one that arrives
// is sent on to the binding of its port, from a host socket that stands for its
// sender (`struct sender`).
//
// All of it is under one lock, which a guest's thread takes to hand in a packet
// or a datagram, and does the work there and then. One thread of our own waits
// for our ends of the sockets, and for lwIP's timers while there is anything
// they could be for.
//
// The initial namespace's sockets are the host's own TCP and UDP ones, and are
// joined over the host's loopback (fs/sock/net_main.c): there our end of a
// connection is a TCP socket, and it takes a moment to be made.
//
// What goes from one namespace to another past the packet filter, or out by the
// host's own network, takes no packets either (fs/net_fwd.c). For a connection the
// other side is then a socket of the host's instead of lwIP's (`conn->wire`), and
// bytes are carried from one to the other. A datagram's flow is remembered, with the
// host socket it leaves by (`struct flow`), so that what comes back is known. And the
// ports that rules send into a namespace are listened to here (`struct publish`).
//
// Locks: this one comes before fs/net_vif.c's, a tun's, net_emul's, net_main's and
// a poll's.

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "lwip/init.h"
#include "lwip/etharp.h"
#include "lwip/icmp.h"
#include "lwip/icmp6.h"
#include "lwip/inet_chksum.h"
#include "lwip/ip.h"
#include "lwip/ip4_frag.h"
#include "lwip/ip6_frag.h"
#include "lwip/nd6.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/prot/iana.h"
#include "lwip/raw.h"
#include "lwip/timeouts.h"
#include "lwip/udp.h"
#include "lwip/priv/tcp_priv.h"
#include "netif/ethernet.h"
#undef mem_init      // deps/lwip-shim/arch/cc.h: lwIP's is by another name, and this one is ours

#include "kernel/calls.h"
#include "kernel/random.h"
#include "kernel/signal.h"
#include "fs/fd.h"
#include "fs/net_fwd.h"
#include "fs/net_nf.h"
#include "fs/net_packet.h"
#include "fs/net_route.h"
#include "fs/net_stack.h"
#include "fs/net_vif.h"
#include "fs/poll.h"
#include "fs/tun.h"
#include "fs/sock.h"
#include "fs/sock/net_emul_far.h"
#include "fs/sock/net_main.h"
#include "util/list.h"
#include "util/sync.h"

#define PACKET_MAX 65535
#define ETH_HLEN_ 14
// lwIP counts a frame's bytes in 16 bits, headers and all.
#define MTU_MAX 65520
#define NEIGHBOURS_MAX 32
#define NEIGHBOUR_QUEUE 4
#define NEIGHBOUR_TRIES 3
#define NEIGHBOUR_FRESH_MS 60000
#define SENDERS_MAX 64
#define FAR_KEPT_MAX 1024
// How long the host is given to join two sockets on its loopback.
#define JOIN_MS 5000
// How long after the last packet lwIP's other tables may still have something to
// throw away (a reassembly, an address being asked for).
#define QUIET_MS 75000
// How much is read ahead of a guest that does not read.
#define WIRE_AHEAD 262144
// And what goes the other way before anybody else has a turn.
#define WIRE_TURN 262144
#define FLOWS_MAX 512
#define FLOW_ASKED_MS 30000
#define FLOW_ANSWERED_MS 180000
#define PUBLISH_MAX 1024

struct link;

// One of lwIP's interfaces.
struct stack_if {
    struct netif nif;
    struct link *link;
    bool has4;
    uint8_t addr4[4];
};

// Who has an IPv6 address on a tap. (IPv4's are in lwIP, which keeps those by
// interface; it keeps these by address alone, whatever network they are of.)
struct neighbour {
    bool used, known;
    uint8_t addr[16], mac[6];
    uint32_t heard_at, used_at, asked_at;
    int tries;
    int n_waiting;
    struct pbuf *waiting[NEIGHBOUR_QUEUE];
};

struct link {
    struct list links;
    struct tun *tun;            // a reference
    struct net_namespace *ns;   // compared, never followed
    int index;
    bool tap, up;
    unsigned mtu;
    uint8_t mac[6];
    int n_ifs;                  // one at least, IPv6's
    struct stack_if *ifs[NET_VIF_MAX_ADDRS + 1];
    struct neighbour neighbours[NEIGHBOURS_MAX];
};

// What a guest's socket has of its connection, for as long as the socket is
// there. `state` is read with no lock (sock_poll has a poll's).
enum tie_state {TIE_IDLE, TIE_CONNECTING, TIE_CONNECTED, TIE_FAILED, TIE_RESET};
struct net_stack_tie {
    _Atomic int state;
    bool told;                  // connect() has said that it is connected
    bool host;                  // the machine's own: once connected, the host says how it is
    int error;                  // the last connect's, for one that waited
    struct fd *sock;
    struct conn *conn;          // NULL: none, or over
    cond_t done;
};

struct conn {
    struct list links;
    struct stack_if *nif;
    struct tcp_pcb *pcb;        // NULL once lwIP has done with it
    int fd;                     // our end, or -1
    struct net_stack_tie *tie;  // NULL when no descriptor has it (yet)
    uint32_t far_id;            // of one that was accepted
    bool adopted;               // it has been given to a descriptor, once
    bool closed;                // ...which has been closed
    int error;                  // how it broke off, before it was accepted
    // From the far end, on its way to the guest.
    uint8_t *rx;
    size_t rx_at, rx_len, rx_size;
    bool rx_fin, rx_shut;       // the far end has finished, and the guest was told
    // The other way.
    bool tx_end, tx_fin;        // the guest has finished, and the far end was told
    uint8_t *held;              // what the far end would not take
    size_t held_at, held_len;
    bool look;                  // something changed: see to it
    bool reset;                 // to be ended with a reset
    // Of the machine's own network.
    bool host, v6;
    int door;                   // where the guest's socket is to connect, or -1
    bool joining;               // our end is connecting to a listener
    uint32_t join_at;
    uint16_t host_port;         // the guest's on the host; or ours, of one that came in
    bool named;                 // ...which has the far end's name (net_main_name)
    bool broken;                // the far end broke it off: so do we, once all is delivered
    // One that is not lwIP's: the host's socket on the other side, or -1; and is it
    // being connected?
    int wire;
    bool wire_joining;
    bool relay;                 // the guest's is to be joined to `into`, once the door is through
    struct net_stack_ends into;
};

// Datagrams from `from` that were changed on their way, or left by the host.
struct flow {
    struct list links;          // the last one used first
    uint8_t protocol;
    enum net_fwd_kind kind;
    struct net_stack_ends from, to;
    int fd;                     // that it leaves by, or -1
    uint16_t id;                // of a ping, there; or the host's port
    struct publish *publish;    // that it came in by, or NULL
    struct sockaddr_storage client;
    uint_t client_len;
    bool answered;
    uint32_t used_at;
};

// A port of the machine's that rules send elsewhere. `serial` is that of the guest's
// socket that has it and whose host socket `fd` is another descriptor of, 0 for one
// of our own.
struct publish {
    struct list links;
    bool tcp, v6, wanted;
    uint16_t port;              // network order
    uint32_t serial;
    int fd;
    bool rests;                 // until `rested_at`: there was no descriptor to be had
    uint32_t rested_at;
};

struct listener {
    struct list links;
    struct stack_if *nif;
    struct tcp_pcb *pcb;
    bool v6;
    uint16_t port;              // network order
};

// A host socket that a datagram from `ends.dst` is sent on from, so that the
// one who gets it reads that as its sender.
struct sender {
    struct list links;          // the last one used first
    struct net_stack_ends ends;
    int fd;
    uint32_t id;
    uint16_t port;              // on the machine's own network: the host's
    int held;                   // ...and how many are connected to it
};

static lock_t stack_lock = LOCK_INITIALIZER_NAMED("net_stack");
static struct list stack_links = LIST_INITIALIZER(stack_links);
static struct list conns = LIST_INITIALIZER(conns);
static struct list listeners = LIST_INITIALIZER(listeners);
static struct list senders = LIST_INITIALIZER(senders);
static int n_senders;           // that nobody holds
static struct list flows = LIST_INITIALIZER(flows);
static _Atomic int n_flows;
// The host's ping sockets, one of each family, that hear what routers say of what we
// sent by it (the sockets that sent it are only told of a port that nobody has).
#define EAR_IDLE_MS 10000
static struct {
    int fd;
    bool wanted;            // by a socket (sock_errq_host_wants)
    uint32_t used_at;
} ears[2] = {{.fd = -1}, {.fd = -1}};
static void ear_open(bool v6);
static struct list publishes = LIST_INITIALIZER(publishes);
static _Atomic int n_publishes;
static _Atomic uint8_t publish_ports[8192];     // a bit for each that a rule is about
static bool publish_look;               // they are to be gone through, at...
static uint32_t publish_at;
static bool started, start_failed;
static int wake_pipe[2] = {-1, -1};
static bool thread_waits;               // in poll, on what it knew
static struct netif *answer_netif;      // the one the packet at hand came in at
static uint32_t traffic_at;             // the last packet's time
static bool traffic_ever;
static uint8_t scratch[PACKET_MAX + ETH_HLEN_ + 1];
static uint8_t out_packet[PACKET_MAX + ETH_HLEN_ + 1];

// Bindings of far ends that are gone, which somebody may still have to be told
// the address of: what they sent is in a queue.
static uint32_t far_kept[FAR_KEPT_MAX];
static unsigned far_kept_at;

static void far_let_go(uint32_t id) {
    uint32_t *slot = &far_kept[far_kept_at++ % FAR_KEPT_MAX];
    if (*slot != 0)
        net_emul_far_release(*slot);
    *slot = id;
}

// ---- what lwIP asks of us -----------------------------------------------------

void net_stack_assert(const char *message, const char *file, int line) {
    die("network stack: %s (%s:%d)", message, file, line);
}

uint32_t net_stack_random(void) {
    uint32_t value = 0;
    get_random((char *) &value, sizeof(value));
    return value;
}

struct netif *net_stack_answer_netif(void) {
    return answer_netif;
}

u32_t sys_now(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (u32_t) ((uint64_t) now.tv_sec * 1000 + (uint64_t) now.tv_nsec / 1000000);
}

static void stack_kick(void) {
    if (thread_waits) {
        thread_waits = false;
        (void) !write(wake_pipe[1], "", 1);
    }
}

// (stack_thread runs the clock.)
void sys_timeouts_init(void) {
}

void tcp_timer_needed(void) {
    stack_kick();
}

// ---- addresses ----------------------------------------------------------------

static void to_ip(ip_addr_t *out, bool v6, const uint8_t *bytes, struct netif *nif) {
    if (v6) {
        IP_SET_TYPE_VAL(*out, IPADDR_TYPE_V6);
        memset(ip_2_ip6(out), 0, sizeof(*ip_2_ip6(out)));
        memcpy(ip_2_ip6(out)->addr, bytes, 16);
        ip6_addr_assign_zone(ip_2_ip6(out), IP6_UNICAST, nif);
    } else {
        memset(out, 0, sizeof(*out));
        IP_SET_TYPE_VAL(*out, IPADDR_TYPE_V4);
        memcpy(&ip_2_ip4(out)->addr, bytes, 4);
    }
}

static bool from_ip(uint8_t out[16], const ip_addr_t *ip) {
    memset(out, 0, 16);
    if (IP_IS_V6(ip)) {
        memcpy(out, ip_2_ip6(ip)->addr, 16);
        return true;
    }
    memcpy(out, &ip_2_ip4(ip)->addr, 4);
    return false;
}

// ---- packets out ----------------------------------------------------------------

// ERR_MEM for one that has to wait: TCP keeps it, and sends it when there is room
// (net_stack_room). Lost instead, a whole window at a time would be, and a
// connection wait for its retransmit timer; Linux's too holds back.
static err_t link_send(struct link *link, struct pbuf *p) {
    pbuf_copy_partial(p, out_packet, p->tot_len, 0);
    traffic_at = sys_now();
    traffic_ever = true;
    if (net_packet_any()) {
        struct net_namespace *ns;
        struct net_vif_info vif;
        if (net_vif_tun_where(link->tun, &ns, &vif) == 0)
            net_packet_seen(ns, &vif, out_packet, p->tot_len, true, NULL);
    }
    return tun_send(link->tun, out_packet, p->tot_len) == TUN_FULL ? ERR_MEM : ERR_OK;
}

static err_t frame_out(struct netif *nif, struct pbuf *p) {
    return link_send(((struct stack_if *) nif->state)->link, p);
}

// The next hop to `dst`, by the namespace's routes: `dst` itself on the link.
static void next_hop(struct link *link, bool v6, const uint8_t *dst, uint8_t hop[16]) {
    struct net_vif_way way;
    memset(hop, 0, 16);
    memcpy(hop, dst, v6 ? 16 : 4);
    if (net_vif_way(link->ns, v6, dst, &(struct net_vif_ask) {.oif = link->index}, &way) == 0 && way.has_gateway)
        memcpy(hop, way.gateway, 16);
}

static err_t packet_out4(struct netif *nif, struct pbuf *p, const ip4_addr_t *dst) {
    struct link *link = ((struct stack_if *) nif->state)->link;
    if (!link->tap) {
        return link_send(link, p);
    }
    if (ip4_addr_isbroadcast(dst, nif) || ip4_addr_ismulticast(dst))
        return etharp_output(nif, p, dst);
    uint8_t to[16] = {0}, hop[16];
    memcpy(to, &dst->addr, 4);
    next_hop(link, false, to, hop);
    ip4_addr_t via;
    memcpy(&via.addr, hop, 4);
    return etharp_output(nif, p, &via);
}

static struct neighbour *neighbour_find(struct link *link, const uint8_t *addr, bool make) {
    struct neighbour *oldest = NULL;
    uint32_t now = sys_now();
    for (int i = 0; i < NEIGHBOURS_MAX; i++) {
        struct neighbour *n = &link->neighbours[i];
        if (n->used && memcmp(n->addr, addr, 16) == 0)
            return n;
        if (!n->used ? oldest == NULL || oldest->used :
                oldest == NULL || (oldest->used && now - n->used_at > now - oldest->used_at))
            oldest = n;
    }
    if (!make)
        return NULL;
    for (int i = 0; i < oldest->n_waiting; i++)
        pbuf_free(oldest->waiting[i]);
    memset(oldest, 0, sizeof(*oldest));
    oldest->used = true;
    oldest->used_at = now;
    memcpy(oldest->addr, addr, 16);
    return oldest;
}

static err_t frame6_out(struct link *link, struct pbuf *p, const uint8_t mac[6]) {
    struct eth_addr from, to;
    memcpy(from.addr, link->mac, 6);
    memcpy(to.addr, mac, 6);
    return ethernet_output(&link->ifs[0]->nif, p, &from, &to, ETHTYPE_IPV6);
}

// Ask who has it, of everybody whose address ends as it does.
static void neighbour_ask(struct link *link, struct neighbour *n) {
    n->asked_at = sys_now();
    n->tries++;
    struct netif *nif = &link->ifs[0]->nif;
    struct pbuf *p = pbuf_alloc(PBUF_IP, 32, PBUF_RAM);
    if (p == NULL)
        return;
    // Type 135, the address asked for, and our own hardware address.
    uint8_t msg[32] = {135};
    memcpy(msg + 8, n->addr, 16);
    msg[24] = 1;
    msg[25] = 1;
    memcpy(msg + 26, link->mac, 6);
    pbuf_take(p, msg, sizeof(msg));
    ip6_addr_t to;
    ip6_addr_set_solicitednode(&to, PP_HTONL(0));
    memcpy((uint8_t *) to.addr + 13, n->addr + 13, 3);
    ip6_addr_assign_zone(&to, IP6_MULTICAST, nif);
    ip_addr_t target;
    to_ip(&target, true, n->addr, nif);
    const ip_addr_t *from = ip6_select_source_address(nif, ip_2_ip6(&target));
    if (from != NULL) {
        ((struct icmp6_hdr *) p->payload)->chksum = ip6_chksum_pseudo(p, IP6_NEXTH_ICMP6, p->tot_len, ip_2_ip6(from), &to);
        ip6_output_if(p, ip_2_ip6(from), &to, 255, 0, IP6_NEXTH_ICMP6, nif);
    }
    pbuf_free(p);
}

static void neighbour_heard(struct link *link, const uint8_t *addr, const uint8_t *mac, bool make) {
    struct neighbour *n = neighbour_find(link, addr, make);
    if (n == NULL)
        return;
    memcpy(n->mac, mac, 6);
    n->known = true;
    n->heard_at = sys_now();
    n->tries = 0;
    int count = n->n_waiting;
    n->n_waiting = 0;
    for (int i = 0; i < count; i++) {
        frame6_out(link, n->waiting[i], n->mac);
        pbuf_free(n->waiting[i]);
    }
}

static err_t packet_out6(struct netif *nif, struct pbuf *p, const ip6_addr_t *dst) {
    struct link *link = ((struct stack_if *) nif->state)->link;
    if (!link->tap) {
        return link_send(link, p);
    }
    uint8_t to[16], hop[16];
    memcpy(to, dst->addr, 16);
    if (to[0] == 0xff) {
        uint8_t mac[6] = {0x33, 0x33, to[12], to[13], to[14], to[15]};
        return frame6_out(link, p, mac);
    }
    next_hop(link, true, to, hop);
    struct neighbour *n = neighbour_find(link, hop, true);
    uint32_t now = sys_now();
    n->used_at = now;
    if (n->known) {
        const err_t err = frame6_out(link, p, n->mac);
        if (now - n->heard_at > NEIGHBOUR_FRESH_MS && now - n->asked_at > 1000)
            neighbour_ask(link, n);
        return err;
    }
    // Wait for the answer, the oldest making room.
    struct pbuf *copy = pbuf_clone(PBUF_LINK, PBUF_RAM, p);
    if (copy == NULL)
        return ERR_MEM;
    if (n->n_waiting == NEIGHBOUR_QUEUE) {
        pbuf_free(n->waiting[0]);
        memmove(n->waiting, n->waiting + 1, sizeof(n->waiting[0]) * (NEIGHBOUR_QUEUE - 1));
        n->n_waiting--;
    }
    n->waiting[n->n_waiting++] = copy;
    if (n->tries == 0)
        neighbour_ask(link, n);
    return ERR_OK;
}

// Once a second.
static void neighbours_tick(struct link *link) {
    for (int i = 0; i < NEIGHBOURS_MAX; i++) {
        struct neighbour *n = &link->neighbours[i];
        if (!n->used || n->known)
            continue;
        if (n->tries < NEIGHBOUR_TRIES) {
            neighbour_ask(link, n);
            continue;
        }
        for (int w = 0; w < n->n_waiting; w++)
            pbuf_free(n->waiting[w]);
        memset(n, 0, sizeof(*n));
    }
}

// ---- TCP connections --------------------------------------------------------------

// (`events` as the host's word: what the host said of its own half was not kept,
// while this was not connected, and an edge-triggered watch takes no other.)
static void tie_wake(struct net_stack_tie *tie, int events) {
    notify(&tie->done);
    poll_wakeup_for_host(tie->sock, events);
}

// It could not connect, or broke off.
static void tie_failed(struct net_stack_tie *tie, int error) {
    bool connecting = atomic_load(&tie->state) == TIE_CONNECTING;
    tie->conn = NULL;
    if (tie->host && !connecting)
        return;
    tie->error = error;
    tie->sock->socket.host_connect_error = error;
    atomic_store(&tie->state, connecting ? TIE_FAILED : TIE_RESET);
    tie_wake(tie, POLL_HUP);    // (and the rest as the socket says it)
}

static void conn_free(struct conn *conn) {
    if (conn->pcb != NULL) {
        tcp_arg(conn->pcb, NULL);
        tcp_recv(conn->pcb, NULL);
        tcp_sent(conn->pcb, NULL);
        tcp_err(conn->pcb, NULL);
        if (conn->reset || tcp_close(conn->pcb) != ERR_OK)
            tcp_abort(conn->pcb);
    }
    // And so the guest's is told, or the far end.
    const struct linger now = {.l_onoff = 1};
    if (conn->host && conn->fd >= 0 && conn->reset)
        (void) setsockopt(conn->fd, SOL_SOCKET, SO_LINGER, &now, sizeof(now));
    if (conn->wire >= 0 && conn->reset)
        (void) setsockopt(conn->wire, SOL_SOCKET, SO_LINGER, &now, sizeof(now));
    if (conn->wire >= 0)
        close(conn->wire);
    if (conn->fd >= 0)
        close(conn->fd);
    if (conn->door >= 0)
        close(conn->door);
    if (conn->named)
        net_main_unname(true, conn->v6, conn->host_port, -1);
    if (conn->far_id != 0)
        far_let_go(conn->far_id);
    if (conn->tie != NULL)
        conn->tie->conn = NULL;
    list_remove(&conn->links);
    free(conn->rx);
    free(conn->held);
    free(conn);
}

// To the guest, what there is and as much as it has room for. False when there
// is nobody to have it.
static bool conn_deliver(struct conn *conn) {
    while (conn->rx_len != 0) {
        ssize_t n = send(conn->fd, conn->rx + conn->rx_at, conn->rx_len, MSG_DONTWAIT);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS))
            break;
        if (n < 0) {
            // The guest reads no more (shutdown), or has closed it.
            if (conn->closed || !conn->adopted || conn->host)
                return false;
            n = (ssize_t) conn->rx_len;
        }
        conn->rx_at += (size_t) n;
        conn->rx_len -= (size_t) n;
        for (size_t left = (size_t) n; left != 0 && conn->pcb != NULL;) {
            u16_t some = (u16_t) (left > 0xffff ? 0xffff : left);
            tcp_recved(conn->pcb, some);
            left -= some;
        }
    }
    if (conn->rx_len == 0) {
        conn->rx_at = 0;
        if (conn->rx_fin && !conn->rx_shut) {
            conn->rx_shut = true;
            shutdown(conn->fd, SHUT_WR);
        }
    }
    return true;
}

static void conn_join(struct conn *conn);

static bool conn_takes(const struct conn *conn) {
    if (conn->wire >= 0)
        return !conn->wire_joining && !conn->tx_end && conn->held_len == 0;
    return conn->pcb != NULL && !conn->tx_end && conn->held_len == 0 &&
        tcp_sndbuf(conn->pcb) != 0 && tcp_sndqueuelen(conn->pcb) < TCP_SND_QUEUELEN / 2;
}

// ---- by the host's network

// The far end broke it off.
static void wire_broke(struct conn *conn, int error) {
    close(conn->wire);
    conn->wire = -1;
    conn->rx_fin = conn->tx_end = conn->tx_fin = true;
    conn->held_len = 0;
    conn->error = error;
    if (conn->tie != NULL)
        tie_failed(conn->tie, error);
    conn->tie = NULL;
}

// What the far end has said, as long as there is somewhere to put it.
static void wire_read(struct conn *conn) {
    while (conn->wire >= 0 && !conn->rx_fin && conn->rx_len < WIRE_AHEAD) {
        if (conn->rx_at + conn->rx_len == conn->rx_size) {
            if (conn->rx_at != 0) {
                memmove(conn->rx, conn->rx + conn->rx_at, conn->rx_len);
                conn->rx_at = 0;
            } else {
                const size_t size = conn->rx_size != 0 ? conn->rx_size * 2 : 65536;
                uint8_t *bigger = realloc(conn->rx, size);
                if (bigger == NULL)
                    return;
                conn->rx = bigger;
                conn->rx_size = size;
            }
        }
        const size_t at = conn->rx_at + conn->rx_len;
        const ssize_t n = recv(conn->wire, conn->rx + at, conn->rx_size - at, MSG_DONTWAIT);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            return;
        if (n < 0)
            wire_broke(conn, errno == ETIMEDOUT ? ETIMEDOUT : ECONNRESET);
        else if (n == 0)
            conn->rx_fin = true;
        else
            conn->rx_len += (size_t) n;
    }
}

// It ends before anybody accepted it: who listened does so no more. That is a reset,
// and not an end that the far side could hear of first.
static bool conn_refused(struct conn *conn) {
    if (!conn->adopted)
        conn->reset = true;
    return conn->reset;
}

// And what the guest has. The rest is held when the host takes no more.
// (Somebody here may take it as fast as it comes, and the lock is held: after its turn
// there is more to be read from `fd`, which our thread waits for as ever.)
static void wire_write(struct conn *conn) {
    size_t sent = 0;
    while (conn->wire >= 0 && !conn->tx_fin) {
        if (conn->held_len != 0) {
            const ssize_t n = send(conn->wire, conn->held + conn->held_at, conn->held_len, MSG_DONTWAIT);
            if (n < 0 && errno == EINTR)
                continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS))
                return;
            if (n < 0) {
                // (What it had said before is read first.)
                conn->held_len = 0;
                conn->tx_end = conn->tx_fin = true;
                wire_read(conn);
                if (conn->wire >= 0)
                    wire_broke(conn, ECONNRESET);
                return;
            }
            conn->held_at += (size_t) n;
            conn->held_len -= (size_t) n;
            sent += (size_t) n;
            continue;
        }
        if (sent >= WIRE_TURN)
            return;
        if (conn->tx_end) {
            (void) shutdown(conn->wire, SHUT_WR);
            conn->tx_fin = true;
            return;
        }
        if (conn->held == NULL && (conn->held = malloc(0xffff)) == NULL) {
            conn->reset = true;
            return;
        }
        const ssize_t n = recv(conn->fd, conn->held, 0xffff, MSG_DONTWAIT);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            return;
        if (n <= 0 && conn_refused(conn))
            return;
        if (n <= 0) {
            conn->tx_end = true;
            continue;
        }
        conn->held_at = 0;
        conn->held_len = (size_t) n;
    }
}

// To the far end, what the guest has said and as much as lwIP takes.
static void conn_collect(struct conn *conn) {
    if (conn->wire >= 0) {
        wire_write(conn);
        return;
    }
    bool wrote = false;
    while (conn->pcb != NULL && !conn->tx_fin) {
        if (conn->held_len != 0) {
            if (tcp_write(conn->pcb, conn->held + conn->held_at, (u16_t) conn->held_len, TCP_WRITE_FLAG_COPY) != ERR_OK)
                break;
            conn->held_len = 0;
            wrote = true;
        }
        if (conn->tx_end) {
            if (tcp_shutdown(conn->pcb, 0, 1) != ERR_OK)
                break;
            conn->tx_fin = true;
            break;
        }
        if (!conn_takes(conn))
            break;
        size_t room = tcp_sndbuf(conn->pcb);
        ssize_t n = recv(conn->fd, scratch, room < 0xffff ? room : 0xffff, MSG_DONTWAIT);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            break;
        if (n < 0 && conn->host) {
            conn->reset = true;
            break;
        }
        if (n <= 0 && conn_refused(conn))
            break;
        if (n <= 0) {
            conn->tx_end = true;
            continue;
        }
        if (tcp_write(conn->pcb, scratch, (u16_t) n, TCP_WRITE_FLAG_COPY) == ERR_OK) {
            wrote = true;
            continue;
        }
        if (conn->held == NULL)
            conn->held = malloc(0xffff);
        if (conn->held == NULL) {
            conn->reset = true;
            break;
        }
        memcpy(conn->held, scratch, (size_t) n);
        conn->held_at = 0;
        conn->held_len = (size_t) n;
    }
    if (wrote && conn->pcb != NULL)
        tcp_output(conn->pcb);
}

static struct conn *conn_new(void) {
    struct conn *conn = calloc(1, sizeof(*conn));
    if (conn != NULL)
        conn->fd = conn->door = conn->wire = -1;
    return conn;
}

static void host_buffers(int fd) {
    int size = 262144;
    (void) setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
    (void) setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
    (void) fcntl(fd, F_SETFD, FD_CLOEXEC);
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0)
        (void) fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

// ---- on the host's loopback

// A socket there with a port of its own, or `*port`, which is left in it.
static int loopback_socket(bool v6, int type, uint16_t *port) {
    int fd = socket(v6 ? AF_INET6 : AF_INET, type, 0);
    if (fd < 0)
        return -1;
    host_buffers(fd);
    struct sockaddr_storage addr;
    uint_t len;
    net_main_loopback(v6, *port, &addr, &len);
    socklen_t got = sizeof(addr);
    if (bind(fd, (struct sockaddr *) &addr, len) < 0 || getsockname(fd, (struct sockaddr *) &addr, &got) < 0) {
        close(fd);
        return -1;
    }
    *port = net_main_port(&addr);
    return fd;
}

// The guest's socket is to connect to a door of ours, which nobody else knows of.
static bool conn_open_door(struct conn *conn, struct fd *sock) {
    uint16_t port = 0;
    conn->door = loopback_socket(conn->v6, SOCK_STREAM, &port);
    if (conn->door < 0 || listen(conn->door, 4) < 0)
        return false;
    struct sockaddr_storage own, to;
    socklen_t own_len = sizeof(own);
    if (getsockname(sock->real_fd, (struct sockaddr *) &own, &own_len) < 0)
        return false;
    conn->host_port = net_main_port(&own);
    uint_t len;
    net_main_loopback_for(sock, conn->v6, port, &to, &len);
    conn->join_at = sys_now();
    return connect(sock->real_fd, (struct sockaddr *) &to, len) == 0 || errno == EINPROGRESS;
}

static bool conn_into(struct conn *conn, const struct net_stack_ends *ends);
static int host_join(int guest_fd);

// How far the host has got with it.
static void conn_join(struct conn *conn) {
    while (conn->door >= 0) {
        struct sockaddr_storage from;
        socklen_t len = sizeof(from);
        int fd = accept(conn->door, (struct sockaddr *) &from, &len);
        if (fd < 0 && (errno == EINTR || errno == ECONNABORTED))
            continue;
        if (fd < 0)
            break;
        if (net_main_port(&from) != conn->host_port) {
            close(fd);
            continue;
        }
        host_buffers(fd);
        net_main_no_delay(fd);
        close(conn->door);
        conn->door = -1;
        if (conn->relay) {
            // From here on the host says how it is: the other end may be somebody's
            // else, who has a tie of its own.
            struct net_stack_tie *tie = conn->tie;
            conn->wire = fd;
            conn->tie = NULL;
            if (tie != NULL)
                tie->conn = NULL;
            if (!conn_into(conn, &conn->into))
                conn->reset = true;
            if (tie != NULL) {
                atomic_store(&tie->state, TIE_CONNECTED);
                tie_wake(tie, POLL_WRITE);
            }
            break;
        }
        conn->fd = fd;
        if (conn->tie != NULL) {
            atomic_store(&conn->tie->state, TIE_CONNECTED);
            tie_wake(conn->tie, POLL_WRITE);
        }
    }
    if (conn->joining) {
        struct pollfd made = {.fd = conn->fd, .events = POLLOUT};
        if (poll(&made, 1, 0) > 0) {
            int error = 0;
            socklen_t len = sizeof(error);
            conn->joining = false;
            if (getsockopt(conn->fd, SOL_SOCKET, SO_ERROR, &error, &len) < 0 || error != 0)
                conn->reset = true;
            else
                net_main_no_delay(conn->fd);
        }
    }
    if (conn->wire_joining) {
        struct pollfd made = {.fd = conn->wire, .events = POLLOUT};
        if (poll(&made, 1, 0) > 0) {
            int error = 0;
            socklen_t len = sizeof(error);
            struct net_stack_tie *tie = conn->tie;
            conn->wire_joining = false;
            if (getsockopt(conn->wire, SOL_SOCKET, SO_ERROR, &error, &len) < 0)
                error = errno;
            if (error == 0) {
                net_main_no_delay(conn->wire);
                conn->fd = host_join(tie->sock->real_fd);
                error = conn->fd < 0 ? ENOBUFS : 0;
            }
            if (error != 0) {
                conn->reset = true;
                conn->tie = NULL;
                tie_failed(tie, error);
            } else {
                atomic_store(&tie->state, TIE_CONNECTED);
                tie_wake(tie, POLL_WRITE);
            }
        }
    }
    if ((conn->door >= 0 || conn->joining) && sys_now() - conn->join_at > JOIN_MS) {
        conn->reset = true;
        if (conn->tie != NULL)
            tie_failed(conn->tie, ETIMEDOUT);
    }
}

// Both ways, and whether that was the last of it.
static void conn_see_to(struct conn *conn) {
    conn->look = false;
    if ((conn->door >= 0 || conn->joining || conn->wire_joining) && !conn->reset)
        conn_join(conn);
    if ((conn->fd < 0 || conn->joining) && !conn->reset)
        return;     // still connecting
    if (!conn->reset)
        wire_read(conn);
    if (!conn->reset && !conn_deliver(conn))
        conn->reset = true;
    if (!conn->reset)
        conn_collect(conn);
    if (conn->broken && conn->rx_len == 0)
        conn->reset = true;
    bool nobody = conn->closed || (!conn->adopted && conn->tx_end);
    if (nobody && conn->tx_end && (conn->rx_len != 0 || !conn->adopted))
        conn->reset = true;     // closed with something unread, as Linux ends it, or never accepted
    bool sent = (conn->pcb == NULL && conn->wire < 0) || conn->tx_fin;
    if (conn->reset || (sent && (nobody || conn->rx_shut))) {
        if (conn->tie != NULL && conn->reset)
            tie_failed(conn->tie, ENOMEM);
        conn_free(conn);
    }
}

// Whatever a call into lwIP has left to do: it must not be done in the middle
// of one.
static void stack_settle(void) {
    bool again = true;
    while (again) {
        again = false;
        struct conn *conn, *tmp;
        list_for_each_entry_safe(&conns, conn, tmp, links) {
            if (conn->look) {
                conn_see_to(conn);
                again = true;
            }
        }
    }
    stack_kick();
}

static err_t conn_recv_cb(void *arg, struct tcp_pcb *UNUSED(pcb), struct pbuf *p, err_t UNUSED(err)) {
    struct conn *conn = arg;
    if (p == NULL) {
        conn->rx_fin = true;
        conn->look = true;
        return ERR_OK;
    }
    size_t need = conn->rx_len + p->tot_len;
    if (conn->rx_at + need > conn->rx_size) {
        memmove(conn->rx, conn->rx + conn->rx_at, conn->rx_len);
        conn->rx_at = 0;
        if (need > conn->rx_size) {
            size_t size = conn->rx_size != 0 ? conn->rx_size : 65536;
            while (size < need)
                size *= 2;
            uint8_t *bigger = realloc(conn->rx, size);
            if (bigger == NULL)
                return ERR_MEM;     // lwIP keeps it and asks again
            conn->rx = bigger;
            conn->rx_size = size;
        }
    }
    pbuf_copy_partial(p, conn->rx + conn->rx_at + conn->rx_len, p->tot_len, 0);
    conn->rx_len = need;
    pbuf_free(p);
    conn->look = true;
    return ERR_OK;
}

static err_t conn_sent_cb(void *arg, struct tcp_pcb *UNUSED(pcb), u16_t UNUSED(len)) {
    ((struct conn *) arg)->look = true;
    return ERR_OK;
}

// lwIP has done with it: the far end broke it off, or never answered.
static void conn_err_cb(void *arg, err_t err) {
    struct conn *conn = arg;
    if (conn == NULL)
        return;
    conn->pcb = NULL;
    conn->look = true;
    conn->rx_fin = true;
    if (err == ERR_CLSD)
        return;
    bool connecting = conn->fd < 0;
    if (conn->host && !connecting) {
        // The host tells the guest, after the last of what had arrived.
        conn->rx_fin = false;
        conn->tx_end = conn->broken = true;
        if (conn->tie != NULL)
            conn->tie->conn = NULL;
        conn->tie = NULL;
        return;
    }
    conn->error = err != ERR_RST ? ETIMEDOUT : connecting ? ECONNREFUSED : ECONNRESET;
    if (conn->tie != NULL) {
        tie_failed(conn->tie, conn->error);
        conn->tie = NULL;
        if (connecting) {
            conn_free(conn);
            return;
        }
    }
    // What had arrived is still there to be read, and then the error is.
    conn->tx_end = true;
}

static void conn_callbacks(struct conn *conn) {
    tcp_arg(conn->pcb, conn);
    tcp_recv(conn->pcb, conn_recv_cb);
    tcp_sent(conn->pcb, conn_sent_cb);
    tcp_err(conn->pcb, conn_err_cb);
    tcp_nagle_disable(conn->pcb);
}

// Connect the guest's descriptor to one of ours, which is returned. A listener
// is made for each: the app's own are lost when iOS suspends it.
static int host_join(int guest_fd) {
    struct sockaddr_un un;
    uint_t len;
    if (net_emul_fresh_addr(&un, &len) < 0)
        return -1;
    int joined = -1;
    int door = socket(AF_UNIX, SOCK_STREAM, 0);
    if (door < 0)
        return -1;
    unlink(un.sun_path);
    if (bind(door, (struct sockaddr *) &un, len) == 0 && listen(door, 1) == 0 &&
            connect(guest_fd, (struct sockaddr *) &un, len) == 0)
        joined = accept(door, NULL, NULL);
    unlink(un.sun_path);
    close(door);
    if (joined >= 0)
        host_buffers(joined);
    return joined;
}

static err_t conn_connected_cb(void *arg, struct tcp_pcb *UNUSED(pcb), err_t UNUSED(err)) {
    struct conn *conn = arg;
    struct net_stack_tie *tie = conn->tie;
    conn->look = true;
    if (conn->host) {
        if (conn_open_door(conn, tie->sock))
            return ERR_OK;
    } else {
        conn->fd = host_join(tie->sock->real_fd);
    }
    if (conn->fd < 0) {
        conn->tie = NULL;
        tie_failed(tie, ENOBUFS);
        conn->reset = true;
        return ERR_OK;
    }
    atomic_store(&tie->state, TIE_CONNECTED);
    tie_wake(tie, POLL_WRITE);
    return ERR_OK;
}

static struct link *link_by_index(const struct net_namespace *ns, int index) {
    struct link *link;
    list_for_each_entry(&stack_links, link, links)
        if (link->ns == ns && link->index == index)
            return link;
    return NULL;
}

// The interface of `link` that `src` leaves by: the one it is the address of,
// or its own first, for another link's.
static struct stack_if *link_if(struct link *link, bool v6, const uint8_t *src) {
    for (int i = 0; i < link->n_ifs && !v6; i++)
        if (link->ifs[i]->has4 && memcmp(link->ifs[i]->addr4, src, 4) == 0)
            return link->ifs[i];
    return link->ifs[!v6 && link->n_ifs > 1 ? 1 : 0];
}

static int tie_wait(struct net_stack_tie *tie) {
    while (atomic_load(&tie->state) == TIE_CONNECTING) {
        struct timespec timeout, *limit = NULL;
        if (sock_connect_timeout(tie->sock, &timeout))
            limit = &timeout;
        int err = wait_for_blocked(&tie->done, &stack_lock, limit);
        if (atomic_load(&tie->state) != TIE_CONNECTING)
            break;
        if (err == _ETIMEDOUT)
            return _EINPROGRESS;
        if (err < 0)
            return signal_restart_or_eintr(err);
    }
    if (atomic_load(&tie->state) == TIE_FAILED) {
        tie->sock->socket.host_connect_error = 0;
        atomic_store(&tie->state, TIE_IDLE);
        return err_map(tie->error);
    }
    if (atomic_load(&tie->state) == TIE_IDLE) {
        // Another thread let go of it (net_stack_let_go). SO_ERROR has why.
        return _EPIPE;
    }
    tie->told = true;
    return 0;
}

int net_stack_connect_again(struct fd *sock, bool nonblock) {
    struct net_stack_tie *tie = atomic_load(&sock->socket.net_tie);
    if (tie == NULL)
        return 1;
    int res = 1;
    lock(&stack_lock, 0);
    switch (atomic_load(&tie->state)) {
        case TIE_CONNECTING:
            res = nonblock ? _EALREADY : tie_wait(tie);
            break;
        case TIE_CONNECTED:
        case TIE_RESET:
            // The first to ask how it went is told so.
            res = tie->told ? _EISCONN : 0;
            tie->told = true;
            break;
        case TIE_FAILED:
            res = sock->socket.host_connect_error != 0 ? err_map(tie->error) : _ECONNABORTED;
            sock->socket.host_connect_error = 0;
            atomic_store(&tie->state, TIE_IDLE);
            break;
    }
    unlock(&stack_lock);
    return res;
}

static struct net_stack_tie *tie_new(struct fd *sock) {
    struct net_stack_tie *tie = calloc(1, sizeof(*tie));
    if (tie == NULL)
        return NULL;
    tie->sock = sock;
    tie->host = sock->socket.net_ns == NULL;
    cond_init(&tie->done);
    return tie;
}

int net_stack_connect(struct fd *sock, const struct net_stack_ends *ends, bool nonblock) {
    int res = _ENETUNREACH;
    lock(&stack_lock, 0);
    struct link *link = link_by_index(ends->ns, ends->oif);
    struct net_stack_tie *tie = atomic_load(&sock->socket.net_tie);
    if (link == NULL)
        goto out;
    res = _ENOMEM;
    if (tie == NULL) {
        tie = tie_new(sock);
        if (tie == NULL)
            goto out;
        atomic_store(&sock->socket.net_tie, tie);
    }
    if (tie->conn != NULL) {        // another thread's, in the meantime
        res = _EALREADY;
        goto out;
    }
    struct conn *conn = conn_new();
    if (conn == NULL)
        goto out;
    conn->host = sock->socket.net_ns == NULL;
    conn->v6 = ends->v6;
    conn->nif = link_if(link, ends->v6, ends->src);
    ip_addr_t src, dst;
    to_ip(&src, ends->v6, ends->src, &conn->nif->nif);
    to_ip(&dst, ends->v6, ends->dst, &conn->nif->nif);
    conn->pcb = tcp_new_ip_type(ends->v6 ? IPADDR_TYPE_V6 : IPADDR_TYPE_V4);
    if (conn->pcb == NULL) {
        free(conn);
        goto out;
    }
    conn->adopted = true;
    if (ends->ttl != 0)
        conn->pcb->ttl = ends->ttl;
    ip_set_option(conn->pcb, SOF_REUSEADDR);
    tcp_bind_netif(conn->pcb, &conn->nif->nif);
    conn_callbacks(conn);
    list_add(&conns, &conn->links);
    conn->tie = tie;
    tie->conn = conn;
    tie->told = false;
    tie->error = 0;
    sock->socket.host_connect_error = 0;
    atomic_store(&tie->state, TIE_CONNECTING);
    err_t err = tcp_bind(conn->pcb, &src, lwip_ntohs(ends->sport));
    if (err == ERR_OK)
        err = tcp_connect(conn->pcb, &dst, lwip_ntohs(ends->dport), conn_connected_cb);
    if (err != ERR_OK) {
        atomic_store(&tie->state, TIE_IDLE);
        conn->reset = true;
        conn_free(conn);
        res = err == ERR_USE ? _EADDRNOTAVAIL : err == ERR_RTE ? _ENETUNREACH : _ENOMEM;
        goto out;
    }
    stack_settle();
    res = nonblock ? _EINPROGRESS : tie_wait(tie);
out:
    unlock(&stack_lock);
    return res;
}

// A socket of the host's, connected or on its way there.
static int host_connect(int fd, const struct sockaddr_storage *to, uint_t len) {
    if (fd < 0)
        return errno_map();
    return connect(fd, (const struct sockaddr *) to, len) == 0 || errno == EINPROGRESS ? 0 : errno_map();
}

static int wire_connect(struct conn *conn, const struct net_fwd_path *path) {
    const struct net_stack_ends *ends = &path->ends;
    struct sockaddr_storage to;
    uint_t len;
    if (path->kind == NET_FWD_MAIN) {
        if (net_main_listener(ends->v6, ends->dst, ends->dport, &to, &len)) {
            // One of the guest's, whose accept() asks who this is.
            struct net_main_ends names = {.tcp = true, .v6 = ends->v6, .index = ends->oif, .far_port = ends->sport, .local_port = ends->dport};
            memcpy(names.far, ends->src, 16);
            memcpy(names.local, ends->dst, 16);
            conn->wire = loopback_socket(ends->v6, SOCK_STREAM, &conn->host_port);
            conn->named = conn->wire >= 0 && net_main_name(conn->host_port, &names);
            return conn->wire < 0 || conn->named ? host_connect(conn->wire, &to, len) : _ENOMEM;
        }
        // Or whoever else has the port, where the host has the address too.
        struct host_reach reach;
        if (!host_reaches(ends->v6, ends->dst, &reach) || !reach.own)
            return _ECONNREFUSED;
    }
    inet_write_addr(ends->v6 ? AF_INET6_ : AF_INET_, &to, &len, ends->v6, ends->dst, ends->dport);
    const int refused = sock_net_host_gate(&to);
    if (refused < 0)
        return refused;
    conn->wire = socket(ends->v6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
    if (conn->wire >= 0) {
        host_buffers(conn->wire);
        if (ends->ttl != 0) {
            const int ttl = ends->ttl;
            (void) setsockopt(conn->wire, ends->v6 ? IPPROTO_IPV6 : IPPROTO_IP, ends->v6 ? IPV6_UNICAST_HOPS : IP_TTL, &ttl, sizeof(ttl));
        }
    }
    return host_connect(conn->wire, &to, len);
}

static bool stack_start(void);

int net_stack_connect_path(struct fd *sock, const struct net_fwd_path *path, bool nonblock) {
    if (path->kind == NET_FWD_TUN)
        return net_stack_connect(sock, &path->ends, nonblock);
    int res = _ENOMEM;
    lock(&stack_lock, 0);
    struct net_stack_tie *tie = atomic_load(&sock->socket.net_tie);
    if (!stack_start())
        goto out;
    if (tie == NULL) {
        tie = tie_new(sock);
        if (tie == NULL)
            goto out;
        atomic_store(&sock->socket.net_tie, tie);
    }
    if (tie->conn != NULL) {        // another thread's, in the meantime
        res = _EALREADY;
        goto out;
    }
    struct conn *conn = conn_new();
    if (conn == NULL)
        goto out;
    conn->v6 = path->from.v6;
    list_add(&conns, &conn->links);
    conn->tie = tie;
    tie->conn = conn;
    tie->told = false;
    tie->error = 0;
    sock->socket.host_connect_error = 0;
    atomic_store(&tie->state, TIE_CONNECTING);
    traffic_at = sys_now();
    traffic_ever = true;
    if (sock->socket.net_ns == NULL) {
        // To somebody in a namespace, and by a door of ours to here.
        struct sockaddr_un un;
        uint_t len;
        conn->relay = true;
        conn->into = path->ends;
        if (!net_emul_listener(path->ends.ns, path->ends.v6, path->ends.dst, path->ends.dport, path->ends.oif, &un, &len))
            res = _ECONNREFUSED;
        else
            res = conn_open_door(conn, sock) ? 0 : _ENOBUFS;
    } else {
        conn->adopted = true;
        res = wire_connect(conn, path);
        conn->wire_joining = true;
    }
    if (res < 0) {
        atomic_store(&tie->state, TIE_IDLE);
        conn->reset = true;
        conn_free(conn);
        goto out;
    }
    conn->look = true;
    stack_settle();
    res = nonblock ? _EINPROGRESS : tie_wait(tie);
out:
    unlock(&stack_lock);
    return res;
}

bool net_stack_no_peer(const struct fd *sock) {
    struct net_stack_tie *tie = atomic_load(&sock->socket.net_tie);
    return tie != NULL && atomic_load(&tie->state) != TIE_CONNECTED;
}

bool net_stack_no_connection(const struct fd *sock) {
    struct net_stack_tie *tie = atomic_load(&sock->socket.net_tie);
    if (tie == NULL)
        return false;
    int state = atomic_load(&tie->state);
    return state != TIE_CONNECTING && state != TIE_CONNECTED;
}

bool net_stack_connecting(const struct fd *sock) {
    struct net_stack_tie *tie = atomic_load(&sock->socket.net_tie);
    return tie != NULL && atomic_load(&tie->state) == TIE_CONNECTING;
}

int net_stack_ready(struct fd *sock, bool nonblock) {
    struct net_stack_tie *tie = atomic_load(&sock->socket.net_tie);
    if (tie == NULL || atomic_load(&tie->state) != TIE_CONNECTING)
        return 0;
    if (nonblock)
        return _EAGAIN;
    lock(&stack_lock, 0);
    int err = tie_wait(tie);
    tie->told = false;
    unlock(&stack_lock);
    return err == _EINPROGRESS ? _EAGAIN : err;
}

int net_stack_poll(struct fd *sock) {
    struct net_stack_tie *tie = atomic_load(&sock->socket.net_tie);
    if (tie == NULL)
        return -1;
    int error = sock->socket.host_connect_error != 0 ? POLL_ERR : 0;
    switch (atomic_load(&tie->state)) {
        case TIE_CONNECTING:
            return 0;
        case TIE_FAILED:
        case TIE_RESET:
            return POLL_READ | POLL_WRITE | POLL_RDHUP | POLL_HUP | error;
    }
    return -1;
}

void net_stack_accepted(struct fd *sock, uint32_t far_id) {
    lock(&stack_lock, 0);
    struct conn *conn;
    list_for_each_entry(&conns, conn, links) {
        if (conn->far_id != far_id || conn->adopted)
            continue;
        struct net_stack_tie *tie = tie_new(sock);
        if (tie == NULL)
            break;
        conn->adopted = true;
        tie->told = true;
        atomic_store(&tie->state, TIE_CONNECTED);
        atomic_store(&sock->socket.net_tie, tie);
        if (conn->error != 0) {
            sock->socket.host_connect_error = conn->error;
            atomic_store(&tie->state, TIE_RESET);
        } else {
            tie->conn = conn;
            conn->tie = tie;
        }
        break;
    }
    unlock(&stack_lock);
}

void net_stack_accepted_host(struct fd *sock, bool v6, uint16_t port) {
    lock(&stack_lock, 0);
    struct conn *conn;
    list_for_each_entry(&conns, conn, links) {
        if (!conn->host || conn->adopted || !conn->named || conn->v6 != v6 || conn->host_port != port)
            continue;
        struct net_stack_tie *tie = tie_new(sock);
        if (tie == NULL)
            break;
        conn->adopted = true;
        conn->named = false;    // (accept() took it)
        tie->told = true;
        atomic_store(&tie->state, TIE_CONNECTED);
        atomic_store(&sock->socket.net_tie, tie);
        if (!conn->broken) {
            tie->conn = conn;
            conn->tie = tie;
        }
        conn->look = true;
        break;
    }
    stack_settle();
    unlock(&stack_lock);
}

void net_stack_closing(struct fd *sock) {
    struct net_stack_tie *tie = atomic_load(&sock->socket.net_tie);
    if (tie == NULL)
        return;
    lock(&stack_lock, 0);
    struct conn *conn = tie->conn;
    if (conn != NULL) {
        conn->tie = NULL;
        conn->closed = true;
        // Closed with something unread, or asked not to linger: a reset.
        int unread = 0;
        struct linger linger = {0};
        socklen_t len = sizeof(linger);
        if ((sock->real_fd >= 0 && ioctl(sock->real_fd, FIONREAD, &unread) == 0 && unread > 0) ||
                (getsockopt(sock->real_fd, SOL_SOCKET, SO_LINGER, &linger, &len) == 0 && linger.l_onoff && linger.l_linger == 0) ||
                conn->fd < 0) {
            conn->reset = true;
            conn_free(conn);
        } else {
            // What it wrote is still to be collected; then comes the end.
            shutdown(sock->real_fd, SHUT_RDWR);
            conn->look = true;
        }
        stack_settle();
    }
    atomic_store(&sock->socket.net_tie, NULL);
    unlock(&stack_lock);
    cond_destroy(&tie->done);
    free(tie);
}

bool net_stack_let_go(struct fd *sock) {
    struct net_stack_tie *tie = atomic_load(&sock->socket.net_tie);
    if (tie == NULL)
        return false;
    bool live = false;
    lock(&stack_lock, 0);
    struct conn *conn = tie->conn;
    if (conn != NULL) {
        live = atomic_load(&tie->state) == TIE_CONNECTING || !conn->rx_shut || !(atomic_load(&sock->socket.shut) & 2);
        tie->conn = NULL;
        conn->tie = NULL;
        conn->closed = true;
        conn->reset = true;
        conn_free(conn);
        stack_settle();
    }
    // (The tie stays: a thread may be waiting on it for the connection to be made.)
    tie->told = false;
    atomic_store(&tie->state, TIE_IDLE);
    notify(&tie->done);
    unlock(&stack_lock);
    return live;
}

// ---- listening --------------------------------------------------------------------

// A connection for somebody who listens on the host's loopback.
static struct conn *conn_in_host(struct tcp_pcb *pcb, bool v6, const uint8_t *local, const uint8_t *remote, int index) {
    struct sockaddr_storage to;
    uint_t to_len;
    if (!net_main_listener(v6, local, lwip_htons(pcb->local_port), &to, &to_len))
        return NULL;
    struct conn *conn = conn_new();
    if (conn == NULL)
        return NULL;
    struct net_main_ends ends = {.tcp = true, .v6 = v6, .index = index,
        .far_port = lwip_htons(pcb->remote_port), .local_port = lwip_htons(pcb->local_port)};
    memcpy(ends.far, remote, 16);
    memcpy(ends.local, local, 16);
    conn->host = conn->joining = true;
    conn->v6 = v6;
    conn->join_at = sys_now();
    conn->fd = loopback_socket(v6, SOCK_STREAM, &conn->host_port);
    conn->named = conn->fd >= 0 && net_main_name(conn->host_port, &ends);
    if (conn->named && (connect(conn->fd, (struct sockaddr *) &to, to_len) == 0 || errno == EINPROGRESS))
        return conn;
    if (conn->fd >= 0)
        close(conn->fd);
    if (conn->named)
        net_main_unname(true, v6, conn->host_port, -1);
    free(conn);
    return NULL;
}

// Our end of it is connected to whoever listens in a namespace.
static bool conn_into(struct conn *conn, const struct net_stack_ends *ends) {
    struct sockaddr_un to, from;
    uint_t to_len, from_len;
    uint32_t id;
    if (!net_emul_listener(ends->ns, ends->v6, ends->dst, ends->dport, ends->oif, &to, &to_len) ||
            net_emul_far_bind(ends->v6, ends->src, ends->sport, ends->dst, ends->oif, 0, &id, &from, &from_len) < 0)
        return false;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    bool joined = false;
    if (fd >= 0) {
        host_buffers(fd);
        unlink(from.sun_path);
        joined = bind(fd, (struct sockaddr *) &from, from_len) == 0 && connect(fd, (struct sockaddr *) &to, to_len) == 0;
        unlink(from.sun_path);
    }
    if (!joined) {
        if (fd >= 0)
            close(fd);
        net_emul_far_release(id);
        return false;
    }
    conn->fd = fd;
    conn->far_id = id;
    return true;
}

static err_t accept_cb(void *arg, struct tcp_pcb *pcb, err_t err) {
    struct listener *listener = arg;
    if (pcb == NULL || err != ERR_OK)
        return ERR_VAL;
    uint8_t local[16], remote[16];
    bool v6 = from_ip(local, &pcb->local_ip);
    from_ip(remote, &pcb->remote_ip);
    if (listener->nif->link->ns == NULL) {
        struct conn *conn = conn_in_host(pcb, v6, local, remote, listener->nif->link->index);
        if (conn == NULL)
            return ERR_VAL;
        conn->nif = listener->nif;
        conn->pcb = pcb;
        conn->look = true;
        conn_callbacks(conn);
        list_add(&conns, &conn->links);
        return ERR_OK;
    }
    struct conn *conn = conn_new();
    if (conn == NULL)
        return ERR_MEM;
    struct net_stack_ends ends = {
        .ns = listener->nif->link->ns, .v6 = v6, .sport = lwip_htons(pcb->remote_port), .dport = lwip_htons(pcb->local_port),
    };
    memcpy(ends.src, remote, 16);
    memcpy(ends.dst, local, 16);
    if (!conn_into(conn, &ends)) {
        free(conn);
        return ERR_VAL;
    }
    conn->nif = listener->nif;
    conn->pcb = pcb;
    conn_callbacks(conn);
    list_add(&conns, &conn->links);
    return ERR_OK;
}

static void listener_free(struct listener *listener) {
    tcp_arg(listener->pcb, NULL);
    tcp_close(listener->pcb);
    list_remove(&listener->links);
    free(listener);
}

// Somebody wants to connect to this port: lwIP listens there while a socket
// does, and is told to stop when none is found.
static void listener_sync(struct stack_if *nif, bool v6, const uint8_t *addr, uint16_t port) {
    struct listener *listener, *found = NULL;
    list_for_each_entry(&listeners, listener, links)
        if (listener->nif == nif && listener->port == port && listener->v6 == v6)
            found = listener;
    struct sockaddr_un un;
    struct sockaddr_storage in;
    uint_t len;
    bool wanted = nif->link->ns == NULL ? net_main_listener(v6, addr, port, &in, &len) :
        net_emul_listener(nif->link->ns, v6, addr, port, nif->link->index, &un, &len);
    if (wanted == (found != NULL))
        return;
    if (!wanted) {
        listener_free(found);
        return;
    }
    found = calloc(1, sizeof(*found));
    if (found == NULL)
        return;
    struct tcp_pcb *pcb = tcp_new_ip_type(v6 ? IPADDR_TYPE_V6 : IPADDR_TYPE_V4);
    if (pcb == NULL) {
        free(found);
        return;
    }
    ip_set_option(pcb, SOF_REUSEADDR);
    tcp_bind_netif(pcb, &nif->nif);
    struct tcp_pcb *listening = NULL;
    if (tcp_bind(pcb, v6 ? IP6_ADDR_ANY : IP4_ADDR_ANY, lwip_ntohs(port)) == ERR_OK)
        listening = tcp_listen(pcb);
    if (listening == NULL) {
        tcp_abort(pcb);
        free(found);
        return;
    }
    found->nif = nif;
    found->v6 = v6;
    found->port = port;
    found->pcb = listening;
    tcp_arg(listening, found);
    tcp_accept(listening, accept_cb);
    list_add(&listeners, &found->links);
}

// ---- datagrams ----------------------------------------------------------------------

static void sender_free(struct sender *sender) {
    list_remove(&sender->links);
    if (sender->held == 0)
        n_senders--;
    if (sender->ends.ns == NULL) {
        net_main_unname(false, sender->ends.v6, sender->port, sender->fd);
    } else {
        close(sender->fd);
        far_let_go(sender->id);
    }
    free(sender);
}

// Too many that nobody holds: the one that has been of no use for longest goes.
static void senders_trim(void) {
    struct sender *sender, *oldest = NULL;
    if (n_senders <= SENDERS_MAX)
        return;
    list_for_each_entry(&senders, sender, links)
        if (sender->held == 0)
            oldest = sender;
    if (oldest != NULL)
        sender_free(oldest);
}

static bool sender_name(const struct sender *sender) {
    const struct net_stack_ends *ends = &sender->ends;
    struct net_main_ends names = {.v6 = ends->v6, .index = ends->oif, .far_port = ends->dport, .local_port = ends->sport, .ttl = ends->ttl};
    memcpy(names.far, ends->dst, 16);
    memcpy(names.local, ends->src, 16);
    return net_main_name(sender->port, &names);
}

// On the machine's own network it has a port of the host's loopback.
static bool sender_bind_host(struct sender *sender) {
    static uint32_t next;
    sender->id = ++next != 0 ? next : ++next;
    sender->fd = loopback_socket(sender->ends.v6, SOCK_DGRAM, &sender->port);
    if (sender->fd < 0)
        return false;
    if (sender_name(sender))
        return true;
    close(sender->fd);
    return false;
}

// `ends` as the namespace sees them: dst is the one it came from.
static struct sender *sender_get(const struct net_stack_ends *ends) {
    struct sender *sender;
    list_for_each_entry(&senders, sender, links) {
        if (sender->ends.ns == ends->ns && sender->ends.oif == ends->oif && sender->ends.v6 == ends->v6 && sender->ends.dport == ends->dport &&
                (ends->ns != NULL ? sender->ends.ttl == ends->ttl : sender->ends.sport == ends->sport) &&
                memcmp(sender->ends.dst, ends->dst, 16) == 0 && memcmp(sender->ends.src, ends->src, 16) == 0) {
            // (A socket of the machine's that is connected hears this port and no other, so
            // it stays, and what is told of it changes.)
            if (ends->ns == NULL && ends->ttl != 0 && sender->ends.ttl != ends->ttl) {
                sender->ends.ttl = ends->ttl;
                (void) sender_name(sender);
            }
            list_remove(&sender->links);
            list_add(&senders, &sender->links);
            return sender;
        }
    }
    sender = calloc(1, sizeof(*sender));
    if (sender == NULL)
        return NULL;
    sender->ends = *ends;
    if (ends->ns == NULL) {
        if (!sender_bind_host(sender)) {
            free(sender);
            return NULL;
        }
        list_add(&senders, &sender->links);
        n_senders++;
        senders_trim();
        return sender;
    }
    struct sockaddr_un un;
    uint_t len;
    if (net_emul_far_bind(ends->v6, ends->dst, ends->dport, ends->src, ends->oif, ends->ttl, &sender->id, &un, &len) < 0) {
        free(sender);
        return NULL;
    }
    sender->fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    bool bound = false;
    if (sender->fd >= 0) {
        host_buffers(sender->fd);
        unlink(un.sun_path);
        bound = bind(sender->fd, (struct sockaddr *) &un, len) == 0;
        unlink(un.sun_path);
    }
    if (!bound) {
        if (sender->fd >= 0)
            close(sender->fd);
        net_emul_far_release(sender->id);
        free(sender);
        return NULL;
    }
    list_add(&senders, &sender->links);
    n_senders++;
    senders_trim();
    return sender;
}

// (No room there, and it is lost, as UDP's are.)
static void sender_send(struct sender *sender, const void *data, size_t len, const struct sockaddr *to, uint_t to_len) {
    host_unix_dgram_lock();
    const ssize_t sent = sendto(sender->fd, data, len, MSG_DONTWAIT, to, to_len);
    host_unix_dgram_unlock();
    if (sent >= 0 || sender->ends.ns != NULL ||
            errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS || errno == ECONNREFUSED || errno == EMSGSIZE)
        return;
    // iOS takes an app's sockets away when it suspends it. The port is still the
    // one that stands for the sender.
    close(sender->fd);
    sender->fd = loopback_socket(sender->ends.v6, SOCK_DGRAM, &sender->port);
    if (sender->fd >= 0)
        (void) !sendto(sender->fd, data, len, MSG_DONTWAIT, to, to_len);
}

int net_stack_door(const struct net_stack_ends *ends, uint32_t *door, uint16_t *port) {
    lock(&stack_lock, 0);
    struct sender *sender = sender_get(ends);
    if (sender != NULL) {
        if (sender->held++ == 0)
            n_senders--;
        *door = sender->id;
        *port = sender->port;
    }
    unlock(&stack_lock);
    return sender != NULL ? 0 : _ENOBUFS;
}

void net_stack_door_close(uint32_t door) {
    struct sender *sender;
    lock(&stack_lock, 0);
    list_for_each_entry(&senders, sender, links) {
        if (sender->ends.ns != NULL || sender->id != door)
            continue;
        if (--sender->held == 0) {
            n_senders++;
            senders_trim();
        }
        break;
    }
    unlock(&stack_lock);
}

int net_stack_udp_here(const struct net_stack_ends *ends, const void *data, size_t len) {
    struct sockaddr_storage to;
    uint_t to_len;
    if (!net_main_dgram_binding(ends->v6, ends->dst, ends->dport, ends->src, ends->sport, 0, &to, &to_len))
        return _ECONNREFUSED;
    struct net_stack_ends there = {.oif = ends->oif, .v6 = ends->v6, .sport = ends->dport, .dport = ends->sport};
    memcpy(there.src, ends->dst, 16);
    memcpy(there.dst, ends->src, 16);
    lock(&stack_lock, 0);
    struct sender *sender = sender_get(&there);
    if (sender != NULL)
        sender_send(sender, data, len, (struct sockaddr *) &to, to_len);
    unlock(&stack_lock);
    return 0;
}

static struct net_stack_ends ends_back(const struct net_stack_ends *ends);
static struct flow *flow_find(uint8_t protocol, const struct net_stack_ends *ends, bool *answer);
static void flow_answer(struct flow *flow, const void *data, size_t len);

// Every TCP packet is here before lwIP has it: whole, and behind whatever headers. When it
// is somebody who wants to connect, the rules are asked, and lwIP is to have a listener.
static u8_t tcp_in(void *UNUSED(arg), struct raw_pcb *UNUSED(pcb), struct pbuf *p, const ip_addr_t *UNUSED(addr)) {
    struct stack_if *nif = ip_current_input_netif()->state;
    const u16_t at = ip_current_header_tot_len();
    struct tcp_hdr header;
    if (p->tot_len < at + TCP_HLEN || pbuf_copy_partial(p, &header, TCP_HLEN, at) != TCP_HLEN ||
            (TCPH_FLAGS(&header) & (TCP_SYN | TCP_ACK | TCP_RST)) != TCP_SYN)
        return 0;
    struct net_stack_ends came = {.ns = nif->link->ns, .oif = nif->link->index, .sport = header.src, .dport = header.dest};
    came.v6 = from_ip(came.src, ip_current_src_addr());
    from_ip(came.dst, ip_current_dest_addr());
    // (Asked again by one that did not hear the answer.)
    for (const struct tcp_pcb *pcb = tcp_active_pcbs; pcb != NULL; pcb = pcb->next)
        if (pcb->local_port == lwip_ntohs(came.dport) && pcb->remote_port == lwip_ntohs(came.sport) && pcb->netif_idx == netif_get_index(&nif->nif) &&
                ip_addr_eq(&pcb->remote_ip, ip_current_src_addr()) && ip_addr_eq(&pcb->local_ip, ip_current_dest_addr()))
            return 0;
    const int said = net_fwd_arrives(&came, IP_PROTO_TCP, 0);
    if (said < 0) {
        if (said == _ECONNREFUSED)
            tcp_rst_netif(&nif->nif, 0, lwip_ntohl(header.seqno) + 1, ip_current_dest_addr(), ip_current_src_addr(),
                    lwip_ntohs(came.dport), lwip_ntohs(came.sport));
        pbuf_free(p);
        return 1;
    }
    listener_sync(nif, came.v6, came.dst, came.dport);
    return 0;
}

// lwIP hands every datagram here first: `p` is the whole packet, headers and
// all. 0 leaves it to lwIP, which has nobody for it and says so.
static bool datagram_give(const struct net_stack_ends *ends, const void *data, size_t len);
static u8_t udp_in(void *UNUSED(arg), struct raw_pcb *UNUSED(pcb), struct pbuf *p, const ip_addr_t *UNUSED(addr)) {
    struct netif *nif = ip_current_input_netif();
    const u16_t at = ip_current_header_tot_len();
    struct udp_hdr header;
    if (p->tot_len < at + UDP_HLEN || pbuf_copy_partial(p, &header, UDP_HLEN, at) != UDP_HLEN)
        return 0;
    u16_t len = lwip_ntohs(header.len);
    if (len < UDP_HLEN || len > p->tot_len - at)
        return 0;
    struct net_stack_ends ends = {
        .ns = ((struct stack_if *) nif->state)->link->ns,
        .oif = ((struct stack_if *) nif->state)->link->index,
        .sport = header.dest, .dport = header.src,
    };
    ends.v6 = from_ip(ends.src, ip_current_dest_addr());
    from_ip(ends.dst, ip_current_src_addr());
    ends.ttl = ends.v6 ? IP6H_HOPLIM(ip6_current_header()) : IPH_TTL(ip4_current_header());
    struct sockaddr_un to;
    struct sockaddr_storage in;
    uint_t to_len;
    // (Or it is what comes back of a flow that went out by it.)
    bool answer = false;
    const struct net_stack_ends came = ends_back(&ends);
    struct flow *flow = atomic_load(&n_flows) != 0 ? flow_find(IP_PROTO_UDP, &came, &answer) : NULL;
    if (!answer)
        flow = NULL;
    // (One that is refused goes on to lwIP, which has nobody for it and says so.)
    const int said = flow != NULL ? 0 : net_fwd_arrives(&came, IP_PROTO_UDP, 0);
    if (said == _ECONNREFUSED)
        return 0;
    if (said < 0) {
        pbuf_free(p);
        return 1;
    }
    if (flow != NULL ? false : ends.ns == NULL ? !net_main_dgram_binding(ends.v6, ends.src, ends.sport, ends.dst, ends.dport, ends.oif, &in, &to_len) :
            !net_emul_dgram_binding(ends.ns, ends.v6, ends.src, ends.sport, ends.oif, &to, &to_len))
        return 0;
    // (lwIP checks the sum of what it delivers itself, and this it does not.)
    if (header.chksum != 0 || ends.v6) {
        pbuf_remove_header(p, at);
        u16_t sum = ip_chksum_pseudo(p, IP_PROTO_UDP, p->tot_len, ip_current_src_addr(), ip_current_dest_addr());
        pbuf_add_header_force(p, at);
        if (sum != 0) {
            pbuf_free(p);
            return 1;
        }
    }
    len = (u16_t) (len - UDP_HLEN);
    pbuf_copy_partial(p, scratch, len, (u16_t) (at + UDP_HLEN));
    if (flow != NULL) {
        flow_answer(flow, scratch, len);
        pbuf_free(p);
        return 1;
    }
    (void) datagram_give(&came, scratch, len);
    pbuf_free(p);
    return 1;
}

static int udp_send_locked(const struct net_stack_ends *ends, const void *data, size_t len) {
    static struct udp_pcb *pcb;
    if (len > PACKET_MAX - UDP_HLEN - (ends->v6 ? 0 : IP_HLEN))
        return _EMSGSIZE;
    struct link *link = link_by_index(ends->ns, ends->oif);
    if (link == NULL)
        return _ENETUNREACH;
    if (pcb == NULL)
        pcb = udp_new_ip_type(IPADDR_TYPE_ANY);
    struct pbuf *p = pbuf_alloc(PBUF_TRANSPORT, (u16_t) len, PBUF_RAM);
    if (pcb == NULL || p == NULL) {
        if (p != NULL)
            pbuf_free(p);
        return _ENOBUFS;
    }
    pbuf_take(p, data, (u16_t) len);
    struct stack_if *nif = link_if(link, ends->v6, ends->src);
    ip_addr_t src, dst;
    to_ip(&src, ends->v6, ends->src, &nif->nif);
    to_ip(&dst, ends->v6, ends->dst, &nif->nif);
    // One stands for every socket: it is only ever sent from. (Not in lwIP's
    // table, which would give it what arrives.)
    ip_set_option(pcb, SOF_BROADCAST);
    pcb->local_port = lwip_ntohs(ends->sport);
    pcb->ttl = ends->ttl != 0 ? ends->ttl : UDP_TTL;
    udp_sendto_if_src(pcb, p, &dst, lwip_ntohs(ends->dport), &nif->nif, &src);
    pbuf_free(p);
    stack_settle();
    return 0;
}

int net_stack_udp_send(const struct net_stack_ends *ends, const void *data, size_t len) {
    lock(&stack_lock, 0);
    const int res = udp_send_locked(ends, data, len);
    unlock(&stack_lock);
    return res;
}

// ---- datagrams' flows (fs/net_fwd.h) ---------------------------------------------

static bool same_addr(const struct net_stack_ends *a, const uint8_t *one, const uint8_t *other) {
    return memcmp(one, other, a->v6 ? 16 : 4) == 0;
}

static bool ends_same(const struct net_stack_ends *a, const struct net_stack_ends *b) {
    return a->ns == b->ns && a->v6 == b->v6 && a->sport == b->sport && a->dport == b->dport && same_addr(a, a->src, b->src) && same_addr(a, a->dst, b->dst);
}

static struct net_stack_ends ends_back(const struct net_stack_ends *ends) {
    struct net_stack_ends back = *ends;
    memcpy(back.src, ends->dst, 16);
    memcpy(back.dst, ends->src, 16);
    back.sport = ends->dport;
    back.dport = ends->sport;
    return back;
}

static void flow_free(struct flow *flow) {
    list_remove(&flow->links);
    if (flow->fd >= 0)
        close(flow->fd);
    free(flow);
    atomic_fetch_sub(&n_flows, 1);
}

// The one that a datagram with these ends is of; *answer: as what came back.
static struct flow *flow_find(uint8_t protocol, const struct net_stack_ends *ends, bool *answer) {
    struct flow *flow;
    const struct net_stack_ends back = ends_back(ends);
    list_for_each_entry(&flows, flow, links) {
        if (flow->protocol != protocol)
            continue;
        *answer = flow->fd < 0 && ends_same(&flow->to, &back);
        if (*answer || (flow->publish == NULL && ends_same(&flow->from, ends)))
            return flow;
    }
    return NULL;
}

static struct flow *flow_new(uint8_t protocol, const struct net_fwd_path *path) {
    if (atomic_load(&n_flows) >= FLOWS_MAX)
        flow_free(list_last_entry(&flows, struct flow, links));
    struct flow *flow = calloc(1, sizeof(*flow));
    if (flow == NULL)
        return NULL;
    flow->protocol = protocol;
    flow->kind = path->kind;
    flow->from = path->from;
    flow->to = path->ends;
    flow->fd = -1;
    // Its answers are to be told from another's: by another port, if need be.
    struct flow *other;
    bool answer;
    struct net_stack_ends back = ends_back(&flow->to);
    for (int tries = 0; tries < 100 && path->translated && (other = flow_find(protocol, &back, &answer)) != NULL && answer; tries++)
        back.dport = flow->to.sport = lwip_htons((uint16_t) (32768 + net_stack_random() % 28000));
    list_add(&flows, &flow->links);
    atomic_fetch_add(&n_flows, 1);
    stack_kick();
    return flow;
}

static void flow_used(struct flow *flow) {
    flow->used_at = sys_now();
    list_remove(&flow->links);
    list_add(&flows, &flow->links);
}

// To the socket that `ends` are for. False when there is none.
static bool datagram_give(const struct net_stack_ends *ends, const void *data, size_t len) {
    struct sockaddr_un un;
    struct sockaddr_storage in;
    uint_t to_len;
    if (net_emul_for_many(ends->ns, ends->v6, ends->dst)) {
        // Each of them has a copy. (What is for a group stops at a link where nobody is in it.)
        if (net_is_group(ends->v6, ends->dst) && !net_mcast_heard(ends->ns, ends->v6, ends->oif, ends->dst))
            return false;
        const struct net_stack_ends there = ends_back(ends);
        struct net_hearer *hearers;
        const int count = ends->ns == NULL ? net_main_dgram_hearers(ends->v6, ends->dst, ends->dport, ends->src, ends->sport, ends->oif, &hearers) :
            net_emul_dgram_hearers(ends->ns, ends->v6, ends->dst, ends->dport, ends->src, ends->oif, &hearers);
        struct sender *sender = count > 0 ? sender_get(&there) : NULL;
        for (int i = 0; i < count && sender != NULL; i++)
            sender_send(sender, data, len, (struct sockaddr *) &hearers[i].at, hearers[i].len);
        if (count > 0)
            free(hearers);
        return count > 0;
    }
    if (ends->ns == NULL ? !net_main_dgram_binding(ends->v6, ends->dst, ends->dport, ends->src, ends->sport, ends->oif, &in, &to_len) :
            !net_emul_dgram_binding(ends->ns, ends->v6, ends->dst, ends->dport, ends->oif, &un, &to_len))
        return false;
    const struct net_stack_ends there = ends_back(ends);
    struct sender *sender = sender_get(&there);
    if (sender != NULL)
        sender_send(sender, data, len, ends->ns == NULL ? (struct sockaddr *) &in : (struct sockaddr *) &un, to_len);
    return true;
}

// What it sent came to nothing.
static void flow_told(const struct flow *flow, const struct net_said *said) {
    const struct net_stack_ends *from = &flow->from;
    if (from->ns != NULL)
        net_emul_undelivered(from, flow->protocol, flow->to.ttl != 0 ? flow->to.ttl : 64, said);
    else if (flow->protocol == IP_PROTO_UDP)
        net_main_dgram_error(from->v6, from->src, from->sport, from->dst, from->dport, said);
    else
        net_main_icmp_error(from->v6, from->sport, from->dst, said);
}

// Nobody has the port. (`data` is what was sent, as far as that is known.)
static void datagram_refused(const struct flow *flow, const void *data, size_t len) {
    struct net_said said;
    net_said_refused(&said, flow->from.v6, flow->from.dst, data, len);
    if (flow->from.ttl != 0)
        said.ttl = (uint8_t) (64 - (flow->from.ttl - flow->to.ttl));
    flow_told(flow, &said);
}

// A socket of the host's, connected to where it goes.
static int flow_open(const struct net_stack_ends *to, uint8_t protocol) {
    struct sockaddr_storage addr;
    uint_t len;
    inet_write_addr(to->v6 ? AF_INET6_ : AF_INET_, &addr, &len, to->v6, to->dst, protocol == IP_PROTO_UDP ? to->dport : 0);
    const int refused = sock_net_host_gate(&addr);
    if (refused < 0)
        return refused;
    int fd = socket(to->v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, protocol == IP_PROTO_UDP ? 0 : to->v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP);
    if (fd < 0)
        return errno_map();
    host_buffers(fd);
    if (to->ttl != 0) {
        const int ttl = to->ttl;
        (void) setsockopt(fd, to->v6 ? IPPROTO_IPV6 : IPPROTO_IP, to->v6 ? IPV6_UNICAST_HOPS : IP_TTL, &ttl, sizeof(ttl));
    }
    if (connect(fd, (struct sockaddr *) &addr, len) == 0)
        return fd;
    const int err = errno_map();
    close(fd);
    return err;
}

// What is sent now may go further, or less far, than what went before it.
static void flow_reach(struct flow *flow, uint8_t ttl) {
    if (ttl == flow->from.ttl || ttl == 0 || flow->from.ttl == 0)
        return;
    const int passed = flow->from.ttl - flow->to.ttl, left = ttl > passed ? ttl - passed : 1;
    flow->from.ttl = ttl;
    flow->to.ttl = (uint8_t) left;
    if (flow->fd >= 0)
        (void) setsockopt(flow->fd, flow->to.v6 ? IPPROTO_IPV6 : IPPROTO_IP, flow->to.v6 ? IPV6_UNICAST_HOPS : IP_TTL, &left, sizeof(left));
}

// Whether what is shown of it at one end (net_stack_udp_path) is not what comes to the other.
static bool flow_changes(const struct flow *flow) {
    return flow->kind == NET_FWD_OUTSIDE || memcmp(flow->from.dst, flow->to.dst, 16) != 0 || flow->from.dport != flow->to.dport;
}

static int icmp_send_locked(const struct net_stack_ends *ends, const void *data, size_t len);
static int flow_send(struct flow *flow, const void *data, size_t len) {
    flow_used(flow);
    if (net_packet_any() && flow->kind == NET_FWD_NS && flow_changes(flow)) {
        struct net_stack_ends sent_on = flow->to;
        sent_on.ns = NULL;
        sent_on.oif = 0;
        net_packet_datagram(&sent_on, data, len);
    }
    if (flow->kind == NET_FWD_TUN)
        return flow->protocol == IP_PROTO_UDP ? udp_send_locked(&flow->to, data, len) : icmp_send_locked(&flow->to, data, len);
    if (flow->fd < 0 && flow->kind != NET_FWD_OUTSIDE) {
        if (datagram_give(&flow->to, data, len))
            return 0;
        struct host_reach reach;
        if (flow->kind == NET_FWD_NS || !host_reaches(flow->to.v6, flow->to.dst, &reach) || !reach.own) {
            datagram_refused(flow, data, len);
            return 0;
        }
        // (Not one of the guest's: whoever else on the host has the port.)
    }
    for (int tries = 0; tries < 2; tries++) {
        if (flow->fd < 0) {
            const int fd = flow_open(&flow->to, flow->protocol);
            if (fd < 0)
                return fd;
            flow->fd = fd;
            struct sockaddr_storage own;
            socklen_t own_len = sizeof(own);
            if (flow->protocol == IP_PROTO_UDP && getsockname(fd, (struct sockaddr *) &own, &own_len) == 0)
                flow->id = flow->to.v6 ? ((struct sockaddr_in6 *) &own)->sin6_port : ((struct sockaddr_in *) &own)->sin_port;
            if (flow->publish == NULL)
                ear_open(flow->to.v6);
            stack_kick();
        }
        if (send(flow->fd, data, len, MSG_DONTWAIT) >= 0 || errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS)
            return 0;
        if (errno == EMSGSIZE)
            return _EMSGSIZE;
        if (errno == ECONNREFUSED) {
            datagram_refused(flow, "", 0);
            continue;       // (Said of the one before.)
        }
        // iOS takes an app's sockets away when it suspends it.
        close(flow->fd);
        flow->fd = -1;
    }
    return 0;
}

// What came for the one that began it.
static void flow_answer(struct flow *flow, const void *data, size_t len) {
    flow->answered = true;
    flow_used(flow);
    if (flow->publish != NULL) {
        (void) !sendto(flow->publish->fd, data, len, MSG_DONTWAIT, (struct sockaddr *) &flow->client, flow->client_len);
        return;
    }
    const struct net_stack_ends back = ends_back(&flow->from);
    if (net_packet_any() && back.ns != NULL && flow_changes(flow)) {
        // (Seen from where it is sent on to this one.)
        struct net_stack_ends sent_on = back;
        sent_on.ns = NULL;
        sent_on.oif = 0;
        net_packet_datagram(&sent_on, data, len);
    }
    (void) datagram_give(&back, data, len);
}

// An answer to a ping: its number is put back.
static void flow_echoed(struct flow *flow, uint8_t *msg, size_t len, uint8_t ttl) {
    const bool v6 = flow->from.v6;
    memcpy(msg + 4, &flow->from.sport, 2);
    net_emul_icmp_set_checksum(msg, len, v6, flow->from.dst, flow->from.src);
    flow->answered = true;
    flow_used(flow);
    // (It is passed on as often as what was sent.)
    const int passed = flow->from.ttl - flow->to.ttl;
    ttl = ttl > passed ? (uint8_t) (ttl - passed) : 1;
    if (flow->from.ns != NULL)
        net_packet_passes(NULL, v6, flow->protocol, flow->from.dst, flow->from.src, 0, ttl, msg, len);
    if (flow->from.ns != NULL)
        net_emul_icmp_arrived(flow->from.ns, v6, msg, len, flow->from.dst, flow->from.src, ttl);
    else
        net_main_icmp_arrived(v6, msg, len, flow->from.dst, flow->from.src, ttl);
}

// The host's own header is taken off.
static void flow_echo(struct flow *flow, uint8_t *msg, size_t len) {
    const bool v6 = flow->from.v6;
    uint8_t ttl = 64;
#if defined(__APPLE__)
    if (!v6 && len >= 20 && msg[0] >> 4 == 4) {
        const size_t header = (size_t) (msg[0] & 15) * 4;
        if (len < header)
            return;
        ttl = msg[8];
        msg += header;
        len -= header;
    }
    if (len < 8 || memcmp(msg + 4, &flow->id, 2) != 0)
        return;
#endif
    if (len >= 8 && msg[0] == (v6 ? 129 : 0))
        flow_echoed(flow, msg, len, ttl);
}

static void flow_read(struct flow *flow) {
    for (int i = 0; i < 64; i++) {
        const ssize_t n = recv(flow->fd, scratch, sizeof(scratch), MSG_DONTWAIT);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0) {
            if (errno == ECONNREFUSED && flow->protocol == IP_PROTO_UDP) {
                datagram_refused(flow, "", 0);
            } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != ECONNREFUSED && errno != EHOSTUNREACH && errno != ENETUNREACH) {
                close(flow->fd);
                flow->fd = -1;
                flow->kind = NET_FWD_OUTSIDE;
            }
            return;
        }
        if (flow->protocol == IP_PROTO_UDP)
            flow_answer(flow, scratch, (size_t) n);
        else
            flow_echo(flow, scratch, (size_t) n);
    }
}

static void flows_expire(uint32_t now) {
    struct flow *flow, *tmp;
    list_for_each_entry_safe(&flows, flow, tmp, links)
        if (now - flow->used_at > (flow->answered ? FLOW_ANSWERED_MS : FLOW_ASKED_MS))
            flow_free(flow);
}

bool net_stack_udp_known(struct net_fwd_path *path) {
    if (atomic_load(&n_flows) == 0)
        return false;
    bool answer;
    lock(&stack_lock, 0);
    const bool known = flow_find(IP_PROTO_UDP, &path->from, &answer) != NULL;
    unlock(&stack_lock);
    if (known)
        path->kind = NET_FWD_KNOWN;
    return known;
}

void net_stack_frame_in(struct net_namespace *ns, int index, const uint8_t *frame, size_t len) {
    const uint8_t *ip = frame + ETH_HLEN_;
    if (len < ETH_HLEN_ + IP_HLEN + UDP_HLEN)
        return;
    const unsigned type = (unsigned) frame[12] << 8 | frame[13];
    const bool v6 = type == ETHTYPE_IPV6;
    len -= ETH_HLEN_;
    const size_t head = v6 ? 40 : (size_t) (ip[0] & 15) * 4;
    if ((type != ETHTYPE_IP && !v6) || ip[0] >> 4 != (v6 ? 6 : 4) || head < IP_HLEN || len < head + UDP_HLEN || ip[v6 ? 6 : 9] != IP_PROTO_UDP)
        return;
    // (Pieces of one are not put together, and are nobody's.)
    if (!v6 && ((ip[6] & 0x3f) != 0 || ip[7] != 0))
        return;
    const uint8_t *udp = ip + head;
    const size_t size = (size_t) udp[4] << 8 | udp[5];
    if (size < UDP_HLEN || size > len - head)
        return;
    struct net_stack_ends ends = {.ns = ns, .oif = index, .v6 = v6};
    memcpy(ends.src, ip + (v6 ? 8 : 12), v6 ? 16 : 4);
    memcpy(ends.dst, ip + (v6 ? 24 : 16), v6 ? 16 : 4);
    memcpy(&ends.sport, udp, 2);
    memcpy(&ends.dport, udp + 2, 2);
    ends.ttl = ip[v6 ? 7 : 8];
    if ((!net_emul_for_many(ns, v6, ends.dst) && !net_vif_local(ns, v6, ends.dst)) || net_fwd_arrives(&ends, IP_PROTO_UDP, 0) < 0)
        return;
    lock(&stack_lock, 0);
    (void) datagram_give(&ends, udp + UDP_HLEN, size - UDP_HLEN);
    unlock(&stack_lock);
}

// To everybody on a link, or those of a group: as a frame, for whoever is there, and
// back to its own namespace.
static int udp_to_many(const struct net_fwd_path *path, const void *data, size_t len) {
    const struct net_stack_ends *ends = &path->ends;
    if (path->stays || (ends->ns != NULL && ends->oif == NET_NS_LO_INDEX))
        goto here;
    uint8_t *udp = malloc(UDP_HLEN + len);
    if (udp == NULL)
        return _ENOBUFS;
    const uint16_t size = htons((uint16_t) (UDP_HLEN + len));
    memcpy(udp, &ends->sport, 2);
    memcpy(udp + 2, &ends->dport, 2);
    memcpy(udp + 4, &size, 2);
    memset(udp + 6, 0, 2);
    memcpy(udp + UDP_HLEN, data, len);
    struct net_vif_info vif;
    uint8_t macs[12], *frame = NULL;
    size_t made;
    if (net_vif_get(ends->ns, ends->oif, NULL, &vif) == 0) {
        memset(macs, 0xff, 6);
        if (ends->v6) {
            macs[0] = macs[1] = 0x33;
            memcpy(macs + 2, ends->dst + 12, 4);
        } else if (net_is_group(false, ends->dst)) {
            memcpy(macs, (const uint8_t[]) {1, 0, 0x5e, ends->dst[1] & 0x7f, ends->dst[2], ends->dst[3]}, 6);
        }
        memcpy(macs + 6, vif.mac, 6);
        frame = net_packet_make(ends->v6, IP_PROTO_UDP, ends->src, ends->dst, ends->ttl, macs, udp, UDP_HLEN + len, &made);
    }
    free(udp);
    if (frame == NULL)
        return _ENOBUFS;
    net_vif_frame(ends->ns, ends->oif, frame, made, NULL);
    free(frame);
here:
    if (!path->no_loop) {
        lock(&stack_lock, 0);
        (void) datagram_give(ends, data, len);
        unlock(&stack_lock);
    }
    return 0;
}

int net_stack_udp_path(const struct net_fwd_path *path, const void *data, size_t len) {
    if (path->kind == NET_FWD_TUN && !path->translated && path->from.ns == path->ends.ns)
        return net_stack_udp_send(&path->ends, data, len);
    if (len > PACKET_MAX - UDP_HLEN - (path->from.v6 ? 0 : IP_HLEN))
        return _EMSGSIZE;
    if (path->kind == NET_FWD_MANY)
        return udp_to_many(path, data, len);
    if (net_packet_any())
        net_packet_datagram(&path->from, data, len);
    int res = 0;
    bool answer = false;
    lock(&stack_lock, 0);
    struct flow *flow = flow_find(IP_PROTO_UDP, &path->from, &answer);
    if (flow != NULL && answer) {
        flow_answer(flow, data, len);
    } else if (flow != NULL) {
        flow_reach(flow, path->from.ttl);
        res = flow_send(flow, data, len);
    } else if (path->kind == NET_FWD_KNOWN) {
        // (Not any more: lost.)
    } else if (!path->translated && path->kind != NET_FWD_OUTSIDE && path->kind != NET_FWD_TUN && datagram_give(&path->ends, data, len)) {
        // Nothing to remember: its answer finds its own way.
    } else if (!stack_start() || (flow = flow_new(IP_PROTO_UDP, path)) == NULL) {
        res = _ENOBUFS;
    } else {
        res = flow_send(flow, data, len);
    }
    unlock(&stack_lock);
    return res;
}

int net_stack_icmp_path(const struct net_fwd_path *path, const void *data, size_t len) {
    const bool v6 = path->from.v6;
    // (An answer to what is changed on its way, or comes from another network, has to find back.)
    if (path->kind == NET_FWD_TUN && ((!path->translated && path->from.ns == path->ends.ns) || *(const uint8_t *) data != (v6 ? 128 : 8)))
        return net_stack_icmp_send(&path->ends, data, len);
    const uint8_t protocol = v6 ? IP6_NEXTH_ICMP6 : IP_PROTO_ICMP;
    uint8_t *msg = malloc(len);
    if (msg == NULL)
        return _ENOMEM;
    memcpy(msg, data, len);
    int res = _ENOBUFS;
    bool answer;
    lock(&stack_lock, 0);
    struct flow *flow = flow_find(protocol, &path->from, &answer);
    if (flow == NULL && stack_start() && (flow = flow_new(protocol, path)) != NULL)
        flow->id = (uint16_t) net_stack_random();
    if (flow != NULL) {
        flow->to.sport = flow->id;
        flow_reach(flow, path->from.ttl);
        memcpy(msg + 4, &flow->id, 2);
        net_emul_icmp_set_checksum(msg, len, v6, flow->to.src, flow->to.dst);
        res = flow_send(flow, msg, len);
    }
    unlock(&stack_lock);
    free(msg);
    return res;
}

// ---- published ports --------------------------------------------------------------------

static bool port_published(uint16_t port) {
    const unsigned n = lwip_ntohs(port);
    return (atomic_load(&publish_ports[n / 8]) & 1u << n % 8) != 0;
}

static void publish_soon(uint32_t after) {
    publish_look = true;
    publish_at = sys_now() + after;
    if (stack_start())
        stack_kick();
}

void net_stack_publish_rules(void) {
    static bool any;
    uint16_t *ports = calloc(PUBLISH_MAX, sizeof(*ports));
    if (ports == NULL)
        return;
    const int n = net_nf_ports(NULL, ports, PUBLISH_MAX);
    lock(&stack_lock, 0);
    uint8_t *bits = calloc(1, sizeof(publish_ports));
    if (bits != NULL) {
        for (int i = 0; i < n; i++)
            bits[ports[i] / 8] |= (uint8_t) (1u << ports[i] % 8);
        for (size_t i = 0; i < sizeof(publish_ports); i++)
            atomic_store(&publish_ports[i], bits[i]);
    }
    // What was found out by the rules there were is not so any more.
    struct flow *flow, *tmp;
    list_for_each_entry_safe(&flows, flow, tmp, links)
        if (flow->publish != NULL)
            flow_free(flow);
    if (n != 0 || any)
        publish_soon(0);
    any = n != 0;
    unlock(&stack_lock);
    free(bits);
    free(ports);
}

void net_stack_publish_port(uint16_t port) {
    if (!port_published(port))
        return;
    lock(&stack_lock, 0);
    publish_soon(0);
    unlock(&stack_lock);
}

static void publish_free(struct publish *publish) {
    struct flow *flow, *tmp;
    list_for_each_entry_safe(&flows, flow, tmp, links)
        if (flow->publish == publish)
            flow_free(flow);
    list_remove(&publish->links);
    close(publish->fd);
    free(publish);
    atomic_fetch_sub(&n_publishes, 1);
}

void net_stack_publish_yield(bool tcp, uint16_t port, uint32_t serial) {
    if (atomic_load(&n_publishes) == 0 || !port_published(port))
        return;
    lock(&stack_lock, 0);
    struct publish *publish, *tmp;
    list_for_each_entry_safe(&publishes, publish, tmp, links) {
        if (publish->serial != serial || publish->tcp != tcp || publish->port != port)
            continue;
        publish_free(publish);
        // (It may come to nothing, and then the port is ours again.)
        publish_soon(1000);
    }
    unlock(&stack_lock);
}

static bool addr_is_loopback(bool v6, const uint8_t *addr) {
    static const uint8_t lo6[16] = {[15] = 1};
    return v6 ? memcmp(addr, lo6, 16) == 0 : addr[0] == 127;
}

// Do the rules send what comes for this port of the machine's into a namespace?
// `addr` is the one it is for, or NULL for any. When a program here has the port
// (`shared`) they are to do so wherever it comes from: who takes a connection cannot
// give it to the other one, and it is better off with a server that is there.
static bool publish_probe(bool tcp, bool v6, const uint8_t *addr, uint16_t port, bool shared) {
    static const uint8_t far4[16] = {192, 0, 2, 1}, far6[16] = {0x20, 1, 0xd, 0xb8, [15] = 1};
    static const uint8_t lo4[16] = {127, 0, 0, 1}, lo6[16] = {[15] = 1};
    struct host_reach reach = {0};
    const bool outside = host_reaches(v6, v6 ? far6 : far4, &reach) && (addr == NULL || !addr_is_loopback(v6, addr));
    bool any = false;
    for (int from_here = 0; from_here < 2; from_here++) {
        if (!from_here && !outside)
            continue;
        struct net_fwd_path path = {.from = {.v6 = v6, .sport = PP_HTONS(40000), .dport = port}};
        memcpy(path.from.dst, addr != NULL ? addr : from_here ? (v6 ? lo6 : lo4) : reach.src, 16);
        if (!from_here)
            memcpy(path.from.src, v6 ? far6 : far4, 16);
        const struct net_fwd_who who = {.arrives = !from_here, .oif = from_here ? 0 : (int) reach.ifindex};
        if (net_fwd_walk(&path, tcp ? IP_PROTO_TCP : IP_PROTO_UDP, &who) == 0 && path.kind == NET_FWD_NS)
            any = true;
        else if (shared)
            return false;
    }
    return any;
}

static void publish_add(bool tcp, bool v6, uint16_t port, uint32_t serial, int fd) {
    struct publish *publish = calloc(1, sizeof(*publish));
    if (publish == NULL) {
        close(fd);
        return;
    }
    (void) fcntl(fd, F_SETFD, FD_CLOEXEC);
    *publish = (struct publish) {.tcp = tcp, .v6 = v6, .wanted = true, .port = port, .serial = serial, .fd = fd};
    list_add_tail(&publishes, &publish->links);
    atomic_fetch_add(&n_publishes, 1);
}

// Whoever has one of the ports is not the one that is to hear of what comes there:
// podman's conmon keeps it, and does nothing with it. And a port nobody has is ours.
static void publish_sync(void) {
    publish_look = false;
    struct publish *publish, *tmp;
    list_for_each_entry(&publishes, publish, links)
        publish->wanted = false;
    struct net_main_open_port open;
    for (uint32_t after = 0; net_main_next_open(after, &open); after = open.serial) {
        if (!port_published(open.port))
            continue;
        bool known = false;
        list_for_each_entry(&publishes, publish, links)
            known |= publish->serial == open.serial && (publish->wanted = true);
        if (!known && publish_probe(open.tcp, open.v6, open.any ? NULL : open.addr, open.port, true)) {
            const int fd = net_main_dup_open(open.serial);
            if (fd >= 0)
                publish_add(open.tcp, open.v6, open.port, open.serial, fd);
        }
    }
    for (unsigned n = 1; n < 65536; n++) {
        const uint16_t port = lwip_htons((uint16_t) n);
        if (!port_published(port))
            continue;
        for (int tcp = 0; tcp < 2; tcp++) {
            struct publish *own = NULL;
            bool taken = false;
            list_for_each_entry(&publishes, publish, links) {
                if (publish->port != port || publish->tcp != (tcp != 0))
                    continue;
                if (publish->serial != 0)
                    taken |= publish->wanted;
                else
                    own = publish;
            }
            if (taken || !publish_probe(tcp, false, NULL, port, false))
                continue;
            if (own != NULL) {
                own->wanted = true;
                continue;
            }
            const int fd = socket(AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
            if (fd < 0)
                continue;
            host_buffers(fd);
            const int on = 1;
            if (tcp)
                (void) setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
            struct sockaddr_storage addr;
            uint_t len;
            static const uint8_t none[16];
            inet_write_addr(AF_INET_, &addr, &len, false, none, port);
            if (bind(fd, (struct sockaddr *) &addr, len) == 0 && (!tcp || listen(fd, 128) == 0))
                publish_add(tcp, false, port, 0, fd);
            else
                close(fd);
        }
    }
    list_for_each_entry_safe(&publishes, publish, tmp, links)
        if (!publish->wanted)
            publish_free(publish);
}

// From whom, and to which address of the machine's.
static bool publish_path(const struct publish *publish, const struct sockaddr_storage *client, const struct sockaddr_storage *here,
        struct net_fwd_path *path) {
    memset(path, 0, sizeof(*path));
    path->from.v6 = net_emul_addr_bytes(client, path->from.src);
    path->from.sport = net_main_port(client);
    path->from.dport = publish->port;
    struct host_reach reach = {0};
    const bool reached = host_reaches(path->from.v6, path->from.src, &reach);
    if (here != NULL)
        (void) net_emul_addr_bytes(here, path->from.dst);
    else
        memcpy(path->from.dst, reach.src, 16);
    const struct sockaddr_storage *sa = client;
    const bool own = net_main_is_loopback(sa) || (reached && reach.own);
    if (here == NULL && net_main_is_loopback(sa))
        memcpy(path->from.dst, path->from.src, 16);
    const struct net_fwd_who who = {.arrives = !own, .oif = own ? 0 : (int) reach.ifindex};
    return net_fwd_walk(path, publish->tcp ? IP_PROTO_TCP : IP_PROTO_UDP, &who) == 0 && path->kind == NET_FWD_NS;
}

#define PUBLISH_REST_MS 200

static bool publish_accept(struct publish *publish) {
    for (int i = 0; i < 64; i++) {
        struct sockaddr_storage client, here;
        socklen_t len = sizeof(client), here_len = sizeof(here);
        const int fd = accept(publish->fd, (struct sockaddr *) &client, &len);
        if (fd < 0 && (errno == EINTR || errno == ECONNABORTED))
            continue;
        if (fd < 0 && (errno == EMFILE || errno == ENFILE)) {
            // It stays there to be taken, and saying so all the time is no help.
            publish->rests = true;
            publish->rested_at = sys_now() + PUBLISH_REST_MS;
            return true;
        }
        if (fd < 0)
            return errno == EAGAIN || errno == EWOULDBLOCK;
        struct net_fwd_path path;
        struct conn *conn = conn_new();
        if (conn == NULL) {
            close(fd);
            continue;
        }
        conn->wire = fd;
        host_buffers(fd);
        net_main_no_delay(fd);
        list_add(&conns, &conn->links);
        if (getsockname(fd, (struct sockaddr *) &here, &here_len) < 0 || !publish_path(publish, &client, &here, &path) ||
                !conn_into(conn, &path.ends)) {
            conn->reset = true;
            conn_free(conn);
            continue;
        }
        conn->look = true;
    }
    return true;
}

static bool publish_receive(struct publish *publish) {
    for (int i = 0; i < 64; i++) {
        struct sockaddr_storage client;
        socklen_t len = sizeof(client);
        memset(&client, 0, sizeof(client));
        const ssize_t n = recvfrom(publish->fd, scratch, sizeof(scratch), MSG_DONTWAIT, (struct sockaddr *) &client, &len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return errno == EAGAIN || errno == EWOULDBLOCK || errno == ECONNREFUSED;
        struct flow *flow, *found = NULL;
        list_for_each_entry(&flows, flow, links)
            if (flow->publish == publish && flow->client_len == len && memcmp(&flow->client, &client, len) == 0) {
                found = flow;
                break;
            }
        if (found == NULL) {
            struct net_fwd_path path;
            if (!publish_path(publish, &client, NULL, &path))
                continue;
            // (Told from the others by its answers, whether it was changed or not.)
            path.translated = true;
            if ((found = flow_new(IP_PROTO_UDP, &path)) == NULL)
                continue;
            found->publish = publish;
            found->client = client;
            found->client_len = len;
        }
        flow_used(found);
        (void) datagram_give(&found->to, scratch, (size_t) n);
    }
    return true;
}

void net_stack_namespace_gone(const struct net_namespace *ns) {
    lock(&stack_lock, 0);
    struct flow *flow, *next;
    list_for_each_entry_safe(&flows, flow, next, links)
        if (flow->from.ns == ns || flow->to.ns == ns)
            flow_free(flow);
    struct sender *sender, *tmp;
    list_for_each_entry_safe(&senders, sender, tmp, links)
        if (sender->ends.ns == ns)
            sender_free(sender);
    unlock(&stack_lock);
}

// ---- ICMP ---------------------------------------------------------------------------

// The host's ping socket heard that this came to nothing.
static void flow_failed(struct flow *flow, const struct net_said *said) {
    if (flow->protocol != IP_PROTO_UDP) {
        // By the number that its sender gave it, and the checksum it then had.
        uint8_t *echo = scratch + ((const uint8_t *) said->data - scratch);
        uint16_t sum, number;
        memcpy(&sum, echo + 2, 2);
        memcpy(&number, echo + 4, 2);
        uint32_t was = (uint32_t) (uint16_t) ~sum + (uint16_t) ~number + flow->from.sport;
        was = (was & 0xffff) + (was >> 16);
        sum = (uint16_t) ~((was & 0xffff) + (was >> 16));
        memcpy(echo + 2, &sum, 2);
        memcpy(echo + 4, &flow->from.sport, 2);
    }
    flow_told(flow, said);
}

// The same of one that left by a tun. False when it was nobody else's.
static bool heard_by_tun(uint8_t protocol, const struct net_stack_ends *ends, const struct net_said *said) {
    struct flow *flow;
    list_for_each_entry(&flows, flow, links) {
        if (flow->kind == NET_FWD_TUN && flow->protocol == protocol && ends_same(&flow->to, ends)) {
            flow_failed(flow, said);
            return true;
        }
    }
    return false;
}

static void heard_by_host(bool v6, uint8_t protocol, uint16_t sport, const uint8_t *dst, uint16_t dport, const struct net_said *said) {
    struct flow *flow;
    list_for_each_entry(&flows, flow, links) {
        if (flow->fd < 0 || flow->publish != NULL || flow->protocol != protocol || flow->to.v6 != v6 || flow->id != sport ||
                memcmp(flow->to.dst, dst, v6 ? 16 : 4) != 0 || (protocol == IP_PROTO_UDP && flow->to.dport != dport))
            continue;
        // (Of a port that nobody has the flow's own socket is told.)
        if (protocol != IP_PROTO_UDP || said->error != ECONNREFUSED)
            flow_failed(flow, said);
        return;
    }
    sock_errq_heard(v6, protocol, sport, dst, dport, said);
}

// The packet an ICMP error is about, from its header on: who is told. `link` is NULL for
// one of the host's.
static void icmp_error_in(struct link *link, bool v6, struct net_said *said, const uint8_t *about, size_t len) {
    struct net_stack_ends ends = {.ns = link != NULL ? link->ns : NULL, .v6 = v6};
    size_t header;
    uint8_t protocol;
    if (v6) {
        header = 40;
        if (len < header + 4)
            return;
        protocol = about[6];
        memcpy(ends.src, about + 8, 16);
        memcpy(ends.dst, about + 24, 16);
    } else {
        header = len != 0 ? (size_t) (about[0] & 15) * 4 : 0;
        if (header < 20 || len < header + 4)
            return;
        protocol = about[9];
        memcpy(ends.src, about + 12, 4);
        memcpy(ends.dst, about + 16, 4);
    }
    memcpy(&ends.sport, about + header, 2);
    memcpy(&ends.dport, about + header + 2, 2);
    if (protocol == IP_PROTO_UDP || protocol == IP_PROTO_ICMP || protocol == IP6_NEXTH_ICMP6) {
        // (An echo request's id is where a port would be, but one further on.)
        uint16_t id;
        const size_t before = protocol == IP_PROTO_UDP ? header + 8 : header;
        if (len < header + 8)
            return;
        said->data = about + before;
        said->len = len - before;
        if (protocol != IP_PROTO_UDP) {
            if (about[header] == (v6 ? 128 : 8)) {
                memcpy(&id, about + header + 4, 2);
                ends.sport = id;
                ends.dport = 0;
                if (link == NULL)
                    heard_by_host(v6, protocol, id, ends.dst, 0, said);
                else if (heard_by_tun(protocol, &ends, said))
                    return;
                else if (ends.ns == NULL)
                    net_main_icmp_error(v6, id, ends.dst, said);
                else
                    net_emul_icmp_error(ends.ns, v6, id, ends.dst, said);
            }
            return;
        }
        if (link == NULL)
            heard_by_host(v6, protocol, ends.sport, ends.dst, ends.dport, said);
        else if (heard_by_tun(protocol, &ends, said))
            return;
        else if (ends.ns == NULL)
            net_main_dgram_error(v6, ends.src, ends.sport, ends.dst, ends.dport, said);
        else
            net_emul_dgram_error(ends.ns, v6, ends.src, ends.sport, ends.dst, ends.dport, said);
        return;
    }
    if (protocol != IP_PROTO_TCP || link == NULL)
        return;
    // One that is connected goes on trying.
    struct conn *conn;
    list_for_each_entry(&conns, conn, links) {
        if (conn->fd >= 0 || conn->door >= 0 || conn->tie == NULL || conn->pcb == NULL || conn->nif->link != link ||
                conn->pcb->local_port != lwip_ntohs(ends.sport) || conn->pcb->remote_port != lwip_ntohs(ends.dport))
            continue;
        uint8_t remote[16];
        if (from_ip(remote, &conn->pcb->remote_ip) != v6 || memcmp(remote, ends.dst, 16) != 0)
            continue;
        struct net_stack_tie *tie = conn->tie;
        conn->tie = NULL;
        tie_failed(tie, said->error);
        conn->reset = true;
        conn_free(conn);
        return;
    }
}

// What Linux makes of a message that something could not be delivered. A socket
// that may yet hear from there (UDP's, a ping's) is told of the `final` ones only.
static int icmp_errno(bool v6, uint8_t type, uint8_t code, bool *final) {
    *final = false;
    if (v6) {
        if (type == 3)
            return EHOSTUNREACH;
        if (type != 1)
            return 0;
        *final = code == 1 || code >= 4;
        return code == 4 ? ECONNREFUSED : code == 1 || code == 5 || code == 6 ? EACCES : code == 0 ? ENETUNREACH : EHOSTUNREACH;
    }
    if (type == 11)
        return EHOSTUNREACH;
    if (type != 3 || code == 4)
        return 0;
    *final = code != 0 && code != 1 && code != 5 && code != 11 && code != 12;
    switch (code) {
        case 0: case 6: case 9: case 11: return ENETUNREACH;
        case 2: return ENOPROTOOPT;
        case 3: return ECONNREFUSED;
        case 5: return EOPNOTSUPP;
    }
    return EHOSTUNREACH;
}

static void icmp_error(struct link *link, bool v6, const uint8_t *msg, size_t len, const uint8_t *from, uint8_t ttl) {
    struct net_said said = {.type = msg[0], .code = msg[1], .ttl = ttl};
    said.error = icmp_errno(v6, msg[0], msg[1], &said.final);
    memcpy(said.teller, from, v6 ? 16 : 4);
    if (said.error != 0)
        icmp_error_in(link, v6, &said, msg + 8, len - 8);
}

// ---- what routers say on the host's own network ------------------------------------------

static void ear_open(bool v6) {
    ears[v6].used_at = sys_now();
    if (ears[v6].fd >= 0 || !stack_start())
        return;
    const int fd = socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP), on = 1;
    if (fd < 0)
        return;
    host_buffers(fd);
    if (v6)
        (void) setsockopt(fd, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &on, sizeof(on));
    ears[v6].fd = fd;
    stack_kick();
}

static void ear_close(bool v6) {
    close(ears[v6].fd);
    ears[v6].fd = -1;
}

static void ear_hear(bool v6) {
    while (ears[v6].fd >= 0) {
        struct sockaddr_storage from;
        uint8_t control[CMSG_SPACE(sizeof(int)) * 2];
        struct iovec iov = {.iov_base = scratch, .iov_len = sizeof(scratch)};
        struct msghdr msg = {.msg_name = &from, .msg_namelen = sizeof(from), .msg_iov = &iov, .msg_iovlen = 1,
            .msg_control = control, .msg_controllen = sizeof(control)};
        ssize_t n = recvmsg(ears[v6].fd, &msg, MSG_DONTWAIT);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0) {
            // (An app that was suspended finds its sockets gone.)
            if (errno != EAGAIN && errno != EWOULDBLOCK)
                ear_close(v6);
            return;
        }
        const uint8_t *at = scratch;
        uint8_t who[16], ttl = 64;
        net_emul_addr_bytes(&from, who);
#if defined(__APPLE__)
        if (!v6) {
            const ssize_t header = (at[0] & 15) * 4;
            if (n < 20 || n < header)
                continue;
            ttl = at[8];
            at += header;
            n -= header;
        }
#endif
        for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); v6 && c != NULL; c = CMSG_NXTHDR(&msg, c))
            if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_len >= CMSG_LEN(sizeof(int)))
                ttl = *(uint8_t *) CMSG_DATA(c);
        if (n >= 8)
            icmp_error(NULL, v6, at, (size_t) n, who, ttl);
    }
}

// Which are to be listened to, before a wait.
static void ears_tend(void) {
    const uint32_t now = sys_now();
    struct flow *flow;
    list_for_each_entry(&flows, flow, links)
        if (flow->fd >= 0)
            ears[flow->to.v6].used_at = now;
    for (int v6 = 0; v6 < 2; v6++) {
        ears[v6].wanted = ears[v6].wanted && sock_errq_host_wants();
        if (ears[v6].wanted && ears[v6].fd < 0)
            ear_open(v6);
        else if (ears[v6].fd >= 0 && !ears[v6].wanted && now - ears[v6].used_at > EAR_IDLE_MS)
            ear_close(v6);
    }
}

void net_stack_listen(bool v6) {
    lock(&stack_lock, 0);
    ears[v6].wanted = true;
    ear_open(v6);
    unlock(&stack_lock);
}

void net_stack_hear(void) {
    lock(&stack_lock, 0);
    ear_hear(false);
    ear_hear(true);
    unlock(&stack_lock);
}

static u8_t icmp_in(void *UNUSED(arg), struct raw_pcb *UNUSED(pcb), struct pbuf *p, const ip_addr_t *UNUSED(addr)) {
    struct link *link = ((struct stack_if *) ip_current_input_netif()->state)->link;
    const u16_t at = ip_current_header_tot_len();
    if (p->tot_len < at + 8)
        return 0;
    const size_t len = p->tot_len - at;
    pbuf_copy_partial(p, scratch, (u16_t) len, at);
    uint8_t from[16], to[16];
    bool v6 = from_ip(from, ip_current_src_addr());
    from_ip(to, ip_current_dest_addr());
    const uint8_t type = scratch[0];
    // Who pings is asked about. (Not errors, which are about what was sent, nor who asks
    // for a hardware address: with that away, so is the link.)
    if (type == (v6 ? 128 : 8)) {
        struct net_stack_ends came = {.ns = link->ns, .oif = link->index, .v6 = v6};
        memcpy(came.src, from, 16);
        memcpy(came.dst, to, 16);
        memcpy(&came.sport, scratch + 4, 2);
        if (net_fwd_arrives(&came, v6 ? IP6_NEXTH_ICMP6 : IP_PROTO_ICMP, 0) < 0) {
            pbuf_free(p);
            return 1;
        }
    }
    if (v6 && link->tap) {
        // What was asked, and by whom: the first option is the hardware address.
        if (type == 136 && len >= 24) {
            for (size_t opt = 24; opt + 8 <= len && scratch[opt + 1] != 0; opt += (size_t) scratch[opt + 1] * 8)
                if (scratch[opt] == 2)
                    neighbour_heard(link, scratch + 8, scratch + opt + 2, false);
        } else if (type == 135 && len >= 32 && scratch[24] == 1) {
            neighbour_heard(link, from, scratch + 26, true);
        }
    }
    const uint8_t ttl = v6 ? IP6H_HOPLIM(ip6_current_header()) : IPH_TTL(ip4_current_header());
    if (type == (v6 ? 129 : 0) && atomic_load(&n_flows) != 0) {
        struct net_stack_ends back = {.ns = link->ns, .v6 = v6};
        memcpy(back.src, to, 16);
        memcpy(back.dst, from, 16);
        memcpy(&back.sport, scratch + 4, 2);
        struct flow *flow;
        list_for_each_entry(&flows, flow, links) {
            if (flow->kind == NET_FWD_TUN && flow->protocol == (v6 ? IP6_NEXTH_ICMP6 : IP_PROTO_ICMP) && ends_same(&flow->to, &back)) {
                flow_echoed(flow, scratch, len, ttl);
                pbuf_free(p);
                return 1;
            }
        }
    }
    if (link->ns != NULL)
        net_emul_icmp_arrived(link->ns, v6, scratch, len, from, to, ttl);
    else if (type == (v6 ? 129 : 0))
        net_main_icmp_arrived(v6, scratch, len, from, to, ttl);
    icmp_error(link, v6, scratch, len, from, ttl);
    // Routers' own business, which is fs/net_vif.c's here: lwIP is not to hear it.
    if (v6 && (type == 133 || type == 134 || type == 136 || type == 137)) {
        pbuf_free(p);
        return 1;
    }
    return 0;
}

static int icmp_send_locked(const struct net_stack_ends *ends, const void *data, size_t len) {
    if (len > PACKET_MAX - (ends->v6 ? 0 : IP_HLEN))
        return _EMSGSIZE;
    struct link *link = link_by_index(ends->ns, ends->oif);
    struct pbuf *p = link != NULL ? pbuf_alloc(PBUF_IP, (u16_t) len, PBUF_RAM) : NULL;
    if (p == NULL)
        return link == NULL ? _ENETUNREACH : _ENOBUFS;
    pbuf_take(p, data, (u16_t) len);
    struct stack_if *nif = link_if(link, ends->v6, ends->src);
    ip_addr_t src, dst;
    to_ip(&src, ends->v6, ends->src, &nif->nif);
    to_ip(&dst, ends->v6, ends->dst, &nif->nif);
    const uint8_t ttl = ends->ttl != 0 ? ends->ttl : 64;
    if (ends->v6)
        ip6_output_if_src(p, ip_2_ip6(&src), ip_2_ip6(&dst), ttl, 0, IP6_NEXTH_ICMP6, &nif->nif);
    else
        ip4_output_if_src(p, ip_2_ip4(&src), ip_2_ip4(&dst), ttl, 0, IP_PROTO_ICMP, &nif->nif);
    pbuf_free(p);
    stack_settle();
    return 0;
}

int net_stack_icmp_send(const struct net_stack_ends *ends, const void *data, size_t len) {
    lock(&stack_lock, 0);
    const int res = icmp_send_locked(ends, data, len);
    unlock(&stack_lock);
    return res;
}

// ---- packets in -----------------------------------------------------------------------

static bool link_has6(struct link *link, const uint8_t *addr) {
    struct netif *nif = &link->ifs[0]->nif;
    for (int i = 0; i < LWIP_IPV6_NUM_ADDRESSES; i++)
        if (ip6_addr_isvalid(netif_ip6_addr_state(nif, i)) && memcmp(netif_ip6_addr(nif, i)->addr, addr, 16) == 0)
            return true;
    return false;
}

// Whose the address is: this link's, or another's of the same namespace, which
// takes it as Linux does. NULL for nobody's here: nothing is forwarded.
static struct stack_if *link_for(struct link *link, bool v6, const uint8_t *addr) {
    struct link *other;
    for (int round = 0; round < 2; round++) {
        list_for_each_entry(&stack_links, other, links) {
            if (round == 0 ? other != link : other == link || other->ns != link->ns)
                continue;
            if (v6 && link_has6(other, addr))
                return other->ifs[0];
            for (int i = 0; i < other->n_ifs && !v6; i++)
                if (other->ifs[i]->has4 && memcmp(other->ifs[i]->addr4, addr, 4) == 0)
                    return other->ifs[i];
        }
    }
    if (v6)
        return addr[0] == 0xff ? link->ifs[0] : NULL;
    ip4_addr_t dst;
    memcpy(&dst.addr, addr, 4);
    // (A link with no address hears what is for everybody.)
    if (ip4_addr_ismulticast(&dst) || dst.addr == IPADDR_ANY || dst.addr == IPADDR_BROADCAST)
        return link->ifs[link->n_ifs > 1 ? 1 : 0];
    for (int i = 1; i < link->n_ifs; i++)
        if (ip4_addr_isbroadcast(&dst, &link->ifs[i]->nif))
            return link->ifs[i];
    return NULL;
}

// Whether an IPv4 packet may be from there, as Linux has it (ip_route_input_slow).
// 0.0.0.0 is a machine that has no address yet, whose DHCP client asks everybody.
static bool source_valid(const struct link *link, uint32_t src, uint32_t dst) {
    const uint8_t *from = (const uint8_t *) &src, *to = (const uint8_t *) &dst;
    if (src == IPADDR_ANY)
        return dst == IPADDR_BROADCAST || dst == IPADDR_ANY || (to[0] == 224 && to[1] == 0 && to[2] == 0);
    if (from[0] == 0 || to[0] == 0 || src == IPADDR_BROADCAST || (from[0] & 0xf0) == 224)
        return false;
    const ip4_addr_t one = {.addr = src};
    const struct link *each;
    list_for_each_entry(&stack_links, each, links)
        for (int i = 1; each->ns == link->ns && i < each->n_ifs; i++)
            if (ip4_addr_isbroadcast(&one, &each->ifs[i]->nif))
                return false;
    // (Nothing can be sent back by a link with no address, so nothing is heard.)
    return link->n_ifs > 1 || (dst != IPADDR_BROADCAST && (to[0] & 0xf0) != 224);
}

// The interface an IP packet is for.
static struct stack_if *ip_for(struct link *link, const uint8_t *ip, size_t len) {
    if (len < 20)
        return NULL;
    const bool v6 = ip[0] >> 4 == 6;
    if (v6 ? len < 40 : ip[0] >> 4 != 4)
        return NULL;
    uint8_t dst[16] = {0};
    memcpy(dst, ip + (v6 ? 24 : 16), v6 ? 16 : 4);
    struct stack_if *nif = link_for(link, v6, dst);
    uint32_t ends[2];
    memcpy(ends, ip + 12, sizeof(ends));
    if (nif == NULL || (!v6 && !source_valid(link, ends[0], ends[1])))
        return NULL;
    return nif;
}

void net_stack_room(struct tun *tun) {
    lock(&stack_lock, 0);
    // Whoever has been first goes last the next time.
    struct conn *conn, *next, *first = NULL;
    list_for_each_entry_safe(&conns, conn, next, links) {
        if (conn->pcb == NULL || conn->nif->link->tun != tun ||
                !(conn->pcb->flags & (TF_NAGLEMEMERR | TF_ACK_NOW)))
            continue;
        if (first == NULL)
            first = conn;
        if (tcp_output(conn->pcb) != ERR_OK)
            break;
    }
    if (first != NULL) {
        list_remove(&first->links);
        list_add_tail(&conns, &first->links);
    }
    unlock(&stack_lock);
}

void net_stack_input(struct tun *tun, const void *data, size_t len) {
    const uint8_t *bytes = data;
    if (len == 0 || len > PACKET_MAX)
        return;
    lock(&stack_lock, 0);
    struct link *link = NULL, *each;
    list_for_each_entry(&stack_links, each, links)
        if (each->tun == tun)
            link = each;
    if (link == NULL || !link->up)
        goto out;
    struct stack_if *nif;
    if (link->tap) {
        static const uint8_t none[6];
        if (len < ETH_HLEN_ || (!(bytes[0] & 1) && memcmp(bytes, link->mac, 6) != 0) || memcmp(bytes + 6, none, 6) == 0)
            goto out;
        const unsigned type = (unsigned) bytes[12] << 8 | bytes[13];
        if (type == ETHTYPE_ARP) {
            if (len < ETH_HLEN_ + 28)
                goto out;
            nif = link_for(link, false, bytes + ETH_HLEN_ + 24);
            if (nif == NULL || nif->link != link)
                goto out;
        } else if (type == ETHTYPE_IP || type == ETHTYPE_IPV6) {
            nif = ip_for(link, bytes + ETH_HLEN_, len - ETH_HLEN_);
        } else {
            goto out;
        }
    } else {
        nif = ip_for(link, bytes, len);
    }
    if (nif == NULL)
        goto out;
    struct pbuf *p = pbuf_alloc(PBUF_RAW, (u16_t) len, PBUF_RAM);
    if (p == NULL)
        goto out;
    pbuf_take(p, data, (u16_t) len);
    traffic_at = sys_now();
    traffic_ever = true;
    answer_netif = &nif->nif;
    if ((link->tap ? ethernet_input(p, &nif->nif) : ip_input(p, &nif->nif)) != ERR_OK)
        pbuf_free(p);
    answer_netif = NULL;
    stack_settle();
out:
    unlock(&stack_lock);
}

// ---- the ARP table (SIOCSARP and the others) --------------------------------------------

// One that a program tells, as a DHCP server does before it answers a client that has
// not taken its address yet: as if that had said so itself.
static void arp_told(struct stack_if *nif, const uint8_t addr[4], const uint8_t mac[6]) {
    struct etharp_hdr said = {
        .hwtype = PP_HTONS(LWIP_IANA_HWTYPE_ETHERNET), .proto = PP_HTONS(ETHTYPE_IP),
        .hwlen = ETH_HWADDR_LEN, .protolen = sizeof(ip4_addr_t), .opcode = PP_HTONS(ARP_REPLY),
    };
    memcpy(&said.shwaddr, mac, 6);
    memcpy(&said.sipaddr, addr, 4);
    memcpy(&said.dhwaddr, nif->nif.hwaddr, 6);
    memcpy(&said.dipaddr, nif->addr4, 4);
    struct pbuf *p = pbuf_alloc(PBUF_RAW, sizeof(said), PBUF_RAM);
    if (p == NULL)
        return;
    pbuf_take(p, &said, sizeof(said));
    etharp_input(p, &nif->nif);
}

int net_stack_arp(const struct net_namespace *ns, int index, enum net_stack_arp_call call, const uint8_t addr[4], uint8_t mac[6], bool *permanent) {
    int res = _ENXIO;
    ip4_addr_t ip;
    memcpy(&ip.addr, addr, 4);
    lock(&stack_lock, 0);
    struct link *link, *found = NULL;
    list_for_each_entry(&stack_links, link, links)
        if (link->ns == ns && link->index == index && link->tap)
            found = link;
    if (found != NULL && call == NET_STACK_ARP_SET)
        res = 0;
    // (lwIP's table has one for each address of ours that it is written to from.)
    for (int i = 1; found != NULL && i < found->n_ifs; i++) {
        struct stack_if *nif = found->ifs[i];
        struct eth_addr one, *eth;
        const ip4_addr_t *known;
        answer_netif = &nif->nif;
        if (call == NET_STACK_ARP_SET) {
            memcpy(&one, mac, 6);
            etharp_add_static_entry(&ip, &one);
            if (!*permanent) {
                etharp_remove_static_entry(&ip);
                arp_told(nif, addr, mac);
            }
        } else if (etharp_find_addr(&nif->nif, &ip, &eth, &known) >= 0) {
            res = 0;
            one = *eth;
            memcpy(mac, &one, 6);
            // (It takes away only what is there for good, and says so by that.)
            *permanent = etharp_remove_static_entry(&ip) == ERR_OK;
            if (*permanent == (call == NET_STACK_ARP_GET))
                etharp_add_static_entry(&ip, &one);
            if (!*permanent && call == NET_STACK_ARP_DELETE)
                etharp_remove_static_entry(&ip);
        }
        answer_netif = NULL;
    }
    stack_settle();
    unlock(&stack_lock);
    return res;
}

// ---- links ----------------------------------------------------------------------------

static err_t if_init(struct netif *nif) {
    struct stack_if *stack_if = nif->state;
    nif->name[0] = 't';
    nif->name[1] = 'n';
    nif->output = packet_out4;
    nif->output_ip6 = packet_out6;
    nif->linkoutput = frame_out;
    // (A tun's subnet has a broadcast address too.)
    nif->flags |= NETIF_FLAG_BROADCAST;
    if (stack_if->link->tap) {
        nif->hwaddr_len = 6;
        nif->flags |= NETIF_FLAG_ETHARP | NETIF_FLAG_ETHERNET;
    }
    return ERR_OK;
}

static struct stack_if *if_new(struct link *link) {
    struct stack_if *nif = calloc(1, sizeof(*nif));
    if (nif == NULL)
        return NULL;
    nif->link = link;
    if (netif_add_noaddr(&nif->nif, nif, if_init, ip_input) == NULL) {
        free(nif);
        return NULL;
    }
    return nif;
}

// Its connections end with it, and its address with neither lwIP's other
// interfaces nor their connections being told: they may have the same one, and
// it goes by the address alone.
static void if_free(struct stack_if *nif) {
    struct conn *conn, *next;
    list_for_each_entry_safe(&conns, conn, next, links) {
        if (conn->nif != nif)
            continue;
        if (conn->tie != NULL) {
            struct net_stack_tie *tie = conn->tie;
            conn->tie = NULL;
            tie_failed(tie, ENETDOWN);
        }
        conn->reset = true;
        conn_free(conn);
    }
    struct listener *listener, *after;
    list_for_each_entry_safe(&listeners, listener, after, links)
        if (listener->nif == nif)
            listener_free(listener);
    // Those that only wait for their time to pass, and one half open.
    struct tcp_pcb *pcb, *following;
    for (pcb = tcp_tw_pcbs; pcb != NULL; pcb = following) {
        following = pcb->next;
        if (pcb->netif_idx == netif_get_index(&nif->nif))
            tcp_abort(pcb);
    }
    for (pcb = tcp_active_pcbs; pcb != NULL; pcb = following) {
        following = pcb->next;
        if (pcb->netif_idx == netif_get_index(&nif->nif)) {
            tcp_abort(pcb);
            following = tcp_active_pcbs;
        }
    }
    ip4_addr_set_zero(ip_2_ip4(&nif->nif.ip_addr));
    for (int i = 0; i < LWIP_IPV6_NUM_ADDRESSES; i++)
        nif->nif.ip6_addr_state[i] = IP6_ADDR_INVALID;
    netif_remove(&nif->nif);
    free(nif);
}

static void link_free(struct link *link) {
    while (link->n_ifs > 0)
        if_free(link->ifs[--link->n_ifs]);
    for (int i = 0; i < NEIGHBOURS_MAX; i++)
        for (int w = 0; w < link->neighbours[i].n_waiting; w++)
            pbuf_free(link->neighbours[i].waiting[w]);
    struct sender *sender, *tmp;
    list_for_each_entry_safe(&senders, sender, tmp, links)
        if (sender->ends.ns == link->ns && sender->held == 0)
            sender_free(sender);
    list_remove(&link->links);
    tun_unref(link->tun);
    free(link);
}

// As fs/net_vif.c has it. False when there is no memory for it.
static bool link_sync(struct link *link, const struct net_vif_info *info) {
    link->index = info->index;
    link->mtu = info->mtu;
    link->up = info->up;
    memcpy(link->mac, info->mac, 6);

    // The IPv4 addresses that are gone.
    for (int i = link->n_ifs - 1; i > 0; i--) {
        bool there = false;
        for (int a = 0; a < info->n_addrs; a++)
            there |= !info->addrs[a].v6 && memcmp(info->addrs[a].addr, link->ifs[i]->addr4, 4) == 0;
        if (there)
            continue;
        if_free(link->ifs[i]);
        memmove(&link->ifs[i], &link->ifs[i + 1], sizeof(link->ifs[0]) * (size_t) (link->n_ifs - i - 1));
        link->n_ifs--;
    }
    if (link->n_ifs == 0) {
        if ((link->ifs[0] = if_new(link)) == NULL)
            return false;
        link->n_ifs = 1;
    }
    struct netif *first = &link->ifs[0]->nif;
    int n6 = 0;
    for (int a = 0; a < info->n_addrs; a++) {
        const struct net_vif_addr *addr = &info->addrs[a];
        if (addr->v6) {
            if (n6 == LWIP_IPV6_NUM_ADDRESSES)
                continue;
            ip_addr_t ip;
            to_ip(&ip, true, addr->addr, first);
            ip_addr_copy(first->ip6_addr[n6], ip);
            first->ip6_addr_state[n6++] = IP6_ADDR_PREFERRED;
            continue;
        }
        struct stack_if *nif = NULL;
        for (int i = 1; i < link->n_ifs; i++)
            if (memcmp(link->ifs[i]->addr4, addr->addr, 4) == 0)
                nif = link->ifs[i];
        if (nif == NULL) {
            if (link->n_ifs == NET_VIF_MAX_ADDRS + 1)
                continue;
            if ((nif = if_new(link)) == NULL)
                return false;
            link->ifs[link->n_ifs++] = nif;
        }
        nif->has4 = true;
        memcpy(nif->addr4, addr->addr, 4);
        // Set as they are, not by netif_set_addr, which would go through every
        // connection there is that has the old one.
        memcpy(&ip_2_ip4(&nif->nif.ip_addr)->addr, addr->addr, 4);
        // (All that lwIP asks of it is what a broadcast is, and a /31 has none.)
        const int prefix = addr->prefix == 31 ? 32 : addr->prefix;
        ip_2_ip4(&nif->nif.netmask)->addr = lwip_htonl(prefix == 0 ? 0 : 0xffffffffu << (32 - prefix));
    }
    for (int i = n6; i < LWIP_IPV6_NUM_ADDRESSES; i++)
        first->ip6_addr_state[i] = IP6_ADDR_INVALID;
    for (int i = 0; i < link->n_ifs; i++) {
        struct netif *nif = &link->ifs[i]->nif;
        memcpy(nif->hwaddr, link->mac, 6);
        nif->mtu = (u16_t) (link->mtu > MTU_MAX ? MTU_MAX : link->mtu);
        nif->mtu6 = nif->mtu;
        if (link->up)
            nif->flags |= NETIF_FLAG_UP | NETIF_FLAG_LINK_UP;
        else
            nif->flags &= (u8_t) ~(NETIF_FLAG_UP | NETIF_FLAG_LINK_UP);
    }
    return true;
}

static void *stack_thread(void *);

static bool stack_start(void) {
    if (started || start_failed)
        return started;
    start_failed = true;
    if (pipe(wake_pipe) < 0)
        return false;
    for (int i = 0; i < 2; i++) {
        (void) fcntl(wake_pipe[i], F_SETFD, FD_CLOEXEC);
        (void) fcntl(wake_pipe[i], F_SETFL, O_NONBLOCK);
    }
    lwip_init();
    struct raw_pcb *raw = raw_new_ip_type(IPADDR_TYPE_ANY, IP_PROTO_UDP);
    struct raw_pcb *tcp = raw_new_ip_type(IPADDR_TYPE_ANY, IP_PROTO_TCP);
    struct raw_pcb *icmp = raw_new_ip_type(IPADDR_TYPE_V4, IP_PROTO_ICMP);
    struct raw_pcb *icmp6 = raw_new_ip_type(IPADDR_TYPE_V6, IP6_NEXTH_ICMP6);
    if (raw == NULL || tcp == NULL || icmp == NULL || icmp6 == NULL)
        return false;
    raw_recv(raw, udp_in, NULL);
    raw_recv(tcp, tcp_in, NULL);
    raw_recv(icmp, icmp_in, NULL);
    raw_recv(icmp6, icmp_in, NULL);
    raw_bind(raw, IP_ANY_TYPE);
    raw_bind(tcp, IP_ANY_TYPE);
    raw_bind(icmp, IP4_ADDR_ANY);
    raw_bind(icmp6, IP6_ADDR_ANY);
    // None of the guest's signals are for it.
    sigset_t all, old;
    pthread_t thread;
    sigfillset(&all);
    pthread_sigmask(SIG_SETMASK, &all, &old);
    int failed = pthread_create(&thread, NULL, stack_thread, NULL);
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    if (failed)
        return false;
    pthread_detach(thread);
    started = true;
    start_failed = false;
    return true;
}

void net_stack_links_changed(void) {
    static _Atomic bool any = false;
    int max = net_vif_tun_count();
    if (max == 0 && !atomic_load(&any))
        return;
    lock(&stack_lock, 0);
    // The ones that have gone, or gone to another namespace.
    struct link *link, *tmp;
    struct net_vif_info info;
    struct net_namespace *ns;
    list_for_each_entry_safe(&stack_links, link, tmp, links)
        if (net_vif_tun_where(link->tun, &ns, &info) < 0 || ns != link->ns || !link_sync(link, &info))
            link_free(link);
    // The new ones.
    struct tun *tun;
    for (int i = 0; net_vif_tun_nth(i, &tun, &ns, &info); i++) {
        bool known = false;
        list_for_each_entry(&stack_links, link, links)
            known |= link->tun == tun;
        if (known || !stack_start() || (link = calloc(1, sizeof(*link))) == NULL) {
            tun_unref(tun);
            continue;
        }
        link->tun = tun;
        link->ns = ns;
        link->tap = info.kind == NET_VIF_TAP;
        list_add(&stack_links, &link->links);
        if (!link_sync(link, &info))
            link_free(link);
    }
    atomic_store(&any, !list_empty(&stack_links));
    stack_settle();
    unlock(&stack_lock);
}

// ---- our thread -------------------------------------------------------------------------

#define TICKS_MAX 240

static void *stack_thread(void *UNUSED(arg)) {
    struct pollfd *fds = NULL;
    size_t room = 0;
    uint32_t tcp_at = sys_now(), slow_at = tcp_at;
    lock(&stack_lock, 0);
    for (;;) {
        // What to wait for.
        size_t count = 3;
        struct conn *conn, *tmp;
        struct flow *flow, *flow_tmp;
        struct publish *publish, *publish_tmp;
        if (publish_look && (int32_t) (sys_now() - publish_at) >= 0)
            publish_sync();
        list_for_each_entry(&conns, conn, links)
            count += 2;
        count += (size_t) atomic_load(&n_flows) + (size_t) atomic_load(&n_publishes);
        if (count > room) {
            struct pollfd *more = realloc(fds, count * 2 * sizeof(*fds));
            if (more != NULL) {
                fds = more;
                room = count * 2;
            }
        }
        if (fds == NULL) {
            unlock(&stack_lock);
            sleep(1);
            lock(&stack_lock, 0);
            continue;
        }
        fds[0] = (struct pollfd) {.fd = wake_pipe[0], .events = POLLIN};
        count = 1;
        ears_tend();
        const bool listens = (ears[0].fd >= 0 && !ears[0].wanted) || (ears[1].fd >= 0 && !ears[1].wanted);
        for (int i = 0; i < 2; i++)
            if (ears[i].fd >= 0)
                fds[count++] = (struct pollfd) {.fd = ears[i].fd, .events = POLLIN};
        list_for_each_entry(&conns, conn, links) {
            short events = (short) ((conn_takes(conn) ? POLLIN : 0) | (conn->rx_len != 0 ? POLLOUT : 0));
            if (conn->door >= 0 && count < room)
                fds[count++] = (struct pollfd) {.fd = conn->door, .events = POLLIN};
            if (conn->joining)
                events = POLLOUT;
            if (conn->fd >= 0 && events != 0 && count < room)
                fds[count++] = (struct pollfd) {.fd = conn->fd, .events = events};
            if (conn->wire < 0)
                continue;
            events = conn->wire_joining ? POLLOUT : (short) ((!conn->rx_fin && conn->rx_len < WIRE_AHEAD ? POLLIN : 0) | (conn->held_len != 0 ? POLLOUT : 0));
            if (events != 0 && count < room)
                fds[count++] = (struct pollfd) {.fd = conn->wire, .events = events};
        }
        list_for_each_entry(&flows, flow, links)
            if (flow->fd >= 0 && count < room)
                fds[count++] = (struct pollfd) {.fd = flow->fd, .events = POLLIN};
        uint32_t now = sys_now();
        int rest = -1;
        list_for_each_entry(&publishes, publish, links) {
            if (publish->rests && (int32_t) (publish->rested_at - now) > 0) {
                rest = PUBLISH_REST_MS;
                continue;
            }
            publish->rests = false;
            if (count < room)
                fds[count++] = (struct pollfd) {.fd = publish->fd, .events = POLLIN};
        }
        const bool tcp = tcp_active_pcbs != NULL, waiting = tcp_tw_pcbs != NULL;
        const bool slow = traffic_ever && now - traffic_at < QUIET_MS;
        if (!tcp && !waiting)
            tcp_at = now;
        if (!slow)
            slow_at = now;
        // (Those that only wait for their time to pass can wait for a while.)
        const uint32_t step = tcp ? TCP_TMR_INTERVAL : 5000;
        int timeout = rest;
        if (tcp || waiting) {
            const int until = now - tcp_at >= step ? 0 : (int) (step - (now - tcp_at));
            if (timeout < 0 || until < timeout)
                timeout = until;
        }
        if (slow) {
            int until = now - slow_at >= 1000 ? 0 : (int) (1000 - (now - slow_at));
            if (timeout < 0 || until < timeout)
                timeout = until;
        }
        if ((atomic_load(&n_flows) != 0 || listens) && (timeout < 0 || timeout > 5000))
            timeout = 5000;
        if (publish_look) {
            const int32_t until = (int32_t) (publish_at - sys_now());
            if (timeout < 0 || until < timeout)
                timeout = until < 0 ? 0 : until;
        }
        thread_waits = true;
        unlock(&stack_lock);
        int ready = poll(fds, (nfds_t) count, timeout);
        lock(&stack_lock, 0);
        thread_waits = false;
        if (ready > 0) {
            if (fds[0].revents != 0) {
                char drain[64];
                (void) !read(wake_pipe[0], drain, sizeof(drain));
            }
            // (By number: some may be gone by now, and one that has another's
            // is only looked at for nothing.)
            for (size_t i = 1; i < count; i++) {
                if (fds[i].revents == 0)
                    continue;
                for (int ear = 0; ear < 2; ear++)
                    if (ears[ear].fd == fds[i].fd)
                        ear_hear(ear != 0);
                list_for_each_entry(&conns, conn, links)
                    if (conn->fd == fds[i].fd || conn->door == fds[i].fd || conn->wire == fds[i].fd)
                        conn->look = true;
                list_for_each_entry_safe(&flows, flow, flow_tmp, links)
                    if (flow->fd == fds[i].fd) {
                        flow_read(flow);
                        break;
                    }
                list_for_each_entry_safe(&publishes, publish, publish_tmp, links)
                    if (publish->fd == fds[i].fd) {
                        if (!(publish->tcp ? publish_accept : publish_receive)(publish)) {
                            // The app's sockets were taken away. The guest's are
                            // there again when it next has to do with them.
                            publish_free(publish);
                            publish_soon(1000);
                        }
                        break;
                    }
            }
        }
        flows_expire(sys_now());
        list_for_each_entry_safe(&conns, conn, tmp, links)
            if (conn->look)
                conn_see_to(conn);

        // The clock. After the app was suspended there is a lot of it to make
        // up for, and no use in all of it.
        now = sys_now();
        if (tcp_active_pcbs != NULL || tcp_tw_pcbs != NULL) {
            for (int i = 0; now - tcp_at >= TCP_TMR_INTERVAL && i < TICKS_MAX; i++, tcp_at += TCP_TMR_INTERVAL)
                tcp_tmr();
            if (now - tcp_at >= TCP_TMR_INTERVAL)
                tcp_at = now;
        }
        if (now - slow_at >= 1000) {
            slow_at = now;
            list_for_each_entry(&conns, conn, links)
                if (conn->door >= 0 || conn->joining)
                    conn->look = true;
            etharp_tmr();
            ip_reass_tmr();
            ip6_reass_tmr();
            nd6_tmr();
            struct link *link;
            list_for_each_entry(&stack_links, link, links)
                neighbours_tick(link);
        }
        stack_settle();
    }
    return NULL;
}
