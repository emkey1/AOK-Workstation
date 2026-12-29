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
#include "fs/net_stack.h"
#include "fs/net_vif.h"
#include "fs/poll.h"
#include "fs/tun.h"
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
    uint8_t *held;              // what lwIP would not take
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

static void tie_wake(struct net_stack_tie *tie, int events) {
    notify(&tie->done);
    poll_wakeup(tie->sock, events);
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
    tie_wake(tie, POLL_READ | POLL_WRITE | POLL_ERR | POLL_HUP);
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
    if (conn->host && conn->fd >= 0 && conn->reset) {
        // And so the guest's is told.
        struct linger now = {.l_onoff = 1};
        (void) setsockopt(conn->fd, SOL_SOCKET, SO_LINGER, &now, sizeof(now));
    }
    if (conn->fd >= 0)
        close(conn->fd);
    if (conn->door >= 0)
        close(conn->door);
    if (conn->named)
        net_main_unname(true, conn->v6, conn->host_port);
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
    return conn->pcb != NULL && !conn->tx_end && conn->held_len == 0 &&
        tcp_sndbuf(conn->pcb) != 0 && tcp_sndqueuelen(conn->pcb) < TCP_SND_QUEUELEN / 2;
}

// To the far end, what the guest has said and as much as lwIP takes.
static void conn_collect(struct conn *conn) {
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
        conn->fd = conn->door = -1;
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
        conn->fd = fd;
        host_buffers(fd);
        net_main_no_delay(conn->fd);
        close(conn->door);
        conn->door = -1;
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
    if ((conn->door >= 0 || conn->joining) && sys_now() - conn->join_at > JOIN_MS) {
        conn->reset = true;
        if (conn->tie != NULL)
            tie_failed(conn->tie, ETIMEDOUT);
    }
}

// Both ways, and whether that was the last of it.
static void conn_see_to(struct conn *conn) {
    conn->look = false;
    if (conn->host && !conn->reset)
        conn_join(conn);
    if ((conn->fd < 0 || conn->joining) && !conn->reset)
        return;     // still connecting
    if (!conn->reset && !conn_deliver(conn))
        conn->reset = true;
    if (!conn->reset)
        conn_collect(conn);
    if (conn->broken && conn->rx_len == 0)
        conn->reset = true;
    bool nobody = conn->closed || (!conn->adopted && conn->tx_end);
    if (nobody && conn->tx_end && conn->rx_len != 0)
        conn->reset = true;     // closed with something unread, as Linux ends it
    bool sent = conn->pcb == NULL || conn->tx_fin;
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
    conn->host = ends->ns == NULL;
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
        net_main_unname(true, v6, conn->host_port);
    free(conn);
    return NULL;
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
    uint32_t id;
    struct sockaddr_un to, from;
    uint_t to_len, from_len;
    if (!net_emul_listener(listener->nif->link->ns, v6, local, lwip_htons(pcb->local_port), &to, &to_len))
        return ERR_VAL;
    struct conn *conn = conn_new();
    if (conn == NULL)
        return ERR_MEM;
    if (net_emul_far_bind(v6, remote, lwip_htons(pcb->remote_port), local, &id, &from, &from_len) < 0) {
        free(conn);
        return ERR_MEM;
    }
    conn->fd = socket(AF_UNIX, SOCK_STREAM, 0);
    bool joined = false;
    if (conn->fd >= 0) {
        host_buffers(conn->fd);
        unlink(from.sun_path);
        joined = bind(conn->fd, (struct sockaddr *) &from, from_len) == 0 &&
            connect(conn->fd, (struct sockaddr *) &to, to_len) == 0;
        unlink(from.sun_path);
    }
    if (!joined) {
        if (conn->fd >= 0)
            close(conn->fd);
        net_emul_far_release(id);
        free(conn);
        return ERR_VAL;
    }
    conn->far_id = id;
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
        net_emul_listener(nif->link->ns, v6, addr, port, &un, &len);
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
    close(sender->fd);
    if (sender->ends.ns == NULL)
        net_main_unname(false, sender->ends.v6, sender->port);
    else
        far_let_go(sender->id);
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

// On the machine's own network it has a port of the host's loopback.
static bool sender_bind_host(struct sender *sender) {
    static uint32_t next;
    sender->id = ++next != 0 ? next : ++next;
    sender->fd = loopback_socket(sender->ends.v6, SOCK_DGRAM, &sender->port);
    if (sender->fd < 0)
        return false;
    const struct net_stack_ends *ends = &sender->ends;
    struct net_main_ends names = {.v6 = ends->v6, .index = ends->oif, .far_port = ends->dport, .local_port = ends->sport};
    memcpy(names.far, ends->dst, 16);
    memcpy(names.local, ends->src, 16);
    if (net_main_name(sender->port, &names))
        return true;
    close(sender->fd);
    return false;
}

// `ends` as the namespace sees them: dst is the one it came from.
static struct sender *sender_get(const struct net_stack_ends *ends) {
    struct sender *sender;
    list_for_each_entry(&senders, sender, links) {
        if (sender->ends.ns == ends->ns && sender->ends.v6 == ends->v6 && sender->ends.dport == ends->dport &&
                (ends->ns != NULL || sender->ends.sport == ends->sport) &&
                memcmp(sender->ends.dst, ends->dst, 16) == 0 && memcmp(sender->ends.src, ends->src, 16) == 0) {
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
    if (net_emul_far_bind(ends->v6, ends->dst, ends->dport, ends->src, &sender->id, &un, &len) < 0) {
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
    if (sendto(sender->fd, data, len, MSG_DONTWAIT, to, to_len) >= 0 || sender->ends.ns != NULL ||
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
    if (!net_main_dgram_binding(ends->v6, ends->dst, ends->dport, ends->src, ends->sport, &to, &to_len))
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

// lwIP hands every datagram here first: `p` is the whole packet, headers and
// all. 0 leaves it to lwIP, which has nobody for it and says so.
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
    struct sockaddr_un to;
    struct sockaddr_storage in;
    uint_t to_len;
    if (ends.ns == NULL ? !net_main_dgram_binding(ends.v6, ends.src, ends.sport, ends.dst, ends.dport, &in, &to_len) :
            !net_emul_dgram_binding(ends.ns, ends.v6, ends.src, ends.sport, &to, &to_len))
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
    struct sender *sender = sender_get(&ends);
    if (sender != NULL)
        sender_send(sender, scratch, len, ends.ns == NULL ? (struct sockaddr *) &in : (struct sockaddr *) &to, to_len);
    pbuf_free(p);
    return 1;
}

int net_stack_udp_send(const struct net_stack_ends *ends, const void *data, size_t len) {
    static struct udp_pcb *pcb;
    if (len > PACKET_MAX - UDP_HLEN - (ends->v6 ? 0 : IP_HLEN))
        return _EMSGSIZE;
    int res = 0;
    lock(&stack_lock, 0);
    struct link *link = link_by_index(ends->ns, ends->oif);
    if (link == NULL) {
        res = _ENETUNREACH;
        goto out;
    }
    if (pcb == NULL)
        pcb = udp_new_ip_type(IPADDR_TYPE_ANY);
    struct pbuf *p = pbuf_alloc(PBUF_TRANSPORT, (u16_t) len, PBUF_RAM);
    if (pcb == NULL || p == NULL) {
        if (p != NULL)
            pbuf_free(p);
        res = _ENOBUFS;
        goto out;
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
out:
    unlock(&stack_lock);
    return res;
}

// ---- ICMP ---------------------------------------------------------------------------

// The packet an ICMP error is about, from its header on: who is told.
static void icmp_error_in(struct link *link, bool v6, int error, bool final, const uint8_t *about, size_t len) {
    struct net_stack_ends ends = {.ns = link->ns, .v6 = v6};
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
        if (!final)
            return;
        if (protocol != IP_PROTO_UDP) {
            if (len >= header + 6 && about[header] == (v6 ? 128 : 8)) {
                memcpy(&id, about + header + 4, 2);
                if (ends.ns == NULL)
                    net_main_icmp_error(v6, id, ends.dst, error);
                else
                    net_emul_icmp_error(ends.ns, v6, id, ends.dst, error);
            }
            return;
        }
        if (ends.ns == NULL)
            net_main_dgram_error(v6, ends.src, ends.sport, ends.dst, ends.dport, error);
        else
            net_emul_dgram_error(ends.ns, v6, ends.src, ends.sport, ends.dst, ends.dport, error);
        return;
    }
    if (protocol != IP_PROTO_TCP)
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
        tie_failed(tie, error);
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
        if (type != 1)
            return 0;
        *final = code == 1 || code >= 4;
        return code == 4 ? ECONNREFUSED : code == 1 || code == 5 || code == 6 ? EACCES : code == 0 ? ENETUNREACH : EHOSTUNREACH;
    }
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
    const uint8_t type = scratch[0], code = scratch[1];
    bool final;
    int error = icmp_errno(v6, type, code, &final);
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
    if (link->ns != NULL)
        net_emul_icmp_arrived(link->ns, v6, scratch, len, from, to, ttl);
    else if (type == (v6 ? 129 : 0))
        net_main_icmp_arrived(v6, scratch, len, from, to, ttl);
    if (error != 0)
        icmp_error_in(link, v6, error, final, scratch + 8, len - 8);
    // Routers' own business, which is fs/net_vif.c's here: lwIP is not to hear it.
    if (v6 && (type == 133 || type == 134 || type == 136 || type == 137)) {
        pbuf_free(p);
        return 1;
    }
    return 0;
}

int net_stack_icmp_send(const struct net_stack_ends *ends, const void *data, size_t len) {
    int res = 0;
    if (len > PACKET_MAX - (ends->v6 ? 0 : IP_HLEN))
        return _EMSGSIZE;
    lock(&stack_lock, 0);
    struct link *link = link_by_index(ends->ns, ends->oif);
    struct pbuf *p = link != NULL ? pbuf_alloc(PBUF_IP, (u16_t) len, PBUF_RAM) : NULL;
    if (p == NULL) {
        res = link == NULL ? _ENETUNREACH : _ENOBUFS;
        goto out;
    }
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
out:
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
    if (ip4_addr_ismulticast(&dst))
        return link->n_ifs > 1 ? link->ifs[1] : NULL;
    for (int i = 1; i < link->n_ifs; i++)
        if (ip4_addr_isbroadcast(&dst, &link->ifs[i]->nif))
            return link->ifs[i];
    return NULL;
}

// The interface an IP packet is for, and a listener for it if it opens a
// connection.
static struct stack_if *ip_for(struct link *link, const uint8_t *ip, size_t len) {
    if (len < 20)
        return NULL;
    const bool v6 = ip[0] >> 4 == 6;
    if (v6 ? len < 40 : ip[0] >> 4 != 4)
        return NULL;
    uint8_t dst[16] = {0};
    memcpy(dst, ip + (v6 ? 24 : 16), v6 ? 16 : 4);
    struct stack_if *nif = link_for(link, v6, dst);
    if (nif == NULL)
        return NULL;
    const size_t header = v6 ? 40 : (size_t) (ip[0] & 15) * 4;
    const bool tcp = v6 ? ip[6] == IP_PROTO_TCP : ip[9] == IP_PROTO_TCP && ((ip[6] & 0x1f) | ip[7]) == 0;
    if (tcp && len >= header + TCP_HLEN && (ip[header + 13] & (TCP_SYN | TCP_ACK | TCP_RST)) == TCP_SYN) {
        uint16_t port;
        memcpy(&port, ip + header + 2, 2);
        listener_sync(nif, v6, dst, port);
    }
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

// ---- links ----------------------------------------------------------------------------

static err_t if_init(struct netif *nif) {
    struct stack_if *stack_if = nif->state;
    nif->name[0] = 't';
    nif->name[1] = 'n';
    nif->output = packet_out4;
    nif->output_ip6 = packet_out6;
    nif->linkoutput = frame_out;
    if (stack_if->link->tap) {
        nif->hwaddr_len = 6;
        nif->flags |= NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP | NETIF_FLAG_ETHERNET;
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
        ip_2_ip4(&nif->nif.netmask)->addr = lwip_htonl(addr->prefix == 0 ? 0 : 0xffffffffu << (32 - addr->prefix));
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
    struct raw_pcb *icmp = raw_new_ip_type(IPADDR_TYPE_V4, IP_PROTO_ICMP);
    struct raw_pcb *icmp6 = raw_new_ip_type(IPADDR_TYPE_V6, IP6_NEXTH_ICMP6);
    if (raw == NULL || icmp == NULL || icmp6 == NULL)
        return false;
    raw_recv(raw, udp_in, NULL);
    raw_recv(icmp, icmp_in, NULL);
    raw_recv(icmp6, icmp_in, NULL);
    raw_bind(raw, IP_ANY_TYPE);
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
        size_t count = 1;
        struct conn *conn, *tmp;
        list_for_each_entry(&conns, conn, links)
            count++;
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
        list_for_each_entry(&conns, conn, links) {
            short events = (short) ((conn_takes(conn) ? POLLIN : 0) | (conn->rx_len != 0 ? POLLOUT : 0));
            if (conn->door >= 0 && count < room)
                fds[count++] = (struct pollfd) {.fd = conn->door, .events = POLLIN};
            if (conn->joining)
                events = POLLOUT;
            if (conn->fd >= 0 && events != 0 && count < room)
                fds[count++] = (struct pollfd) {.fd = conn->fd, .events = events};
        }
        uint32_t now = sys_now();
        const bool tcp = tcp_active_pcbs != NULL, waiting = tcp_tw_pcbs != NULL;
        const bool slow = traffic_ever && now - traffic_at < QUIET_MS;
        if (!tcp && !waiting)
            tcp_at = now;
        if (!slow)
            slow_at = now;
        // (Those that only wait for their time to pass can wait for a while.)
        const uint32_t step = tcp ? TCP_TMR_INTERVAL : 5000;
        int timeout = -1;
        if (tcp || waiting)
            timeout = now - tcp_at >= step ? 0 : (int) (step - (now - tcp_at));
        if (slow) {
            int until = now - slow_at >= 1000 ? 0 : (int) (1000 - (now - slow_at));
            if (timeout < 0 || until < timeout)
                timeout = until;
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
                list_for_each_entry(&conns, conn, links)
                    if (conn->fd == fds[i].fd || conn->door == fds[i].fd)
                        conn->look = true;
            }
        }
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
