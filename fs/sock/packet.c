#include <sys/mman.h>
#include "fs/net_packet.h"
#include "fs/net_stack.h"
#include "fs/net_vif.h"
#include "fs/sock/filter.h"
#include "fs/sock/packet_ring.h"
#include "fs/sock/sock_internal.h"
#include "fs/real.h"
#include "fs/tun.h"
#include "kernel/net_ns.h"
#include "util/timer.h"

// ---- Packet sockets (AF_PACKET) ----------------------------------------------
//
// What passes a link, as it is there: the frames of a tap, a veth or a bridge, and the
// packets of a tun. The interfaces of the machine itself belong to the host, which
// shows an app nothing of what passes them and takes nothing for them. A socket can be
// bound to one and is told that it is down: a program then says so, and does not wait
// for what never comes.
//
// Each socket reads one end of a host socket pair, so that waiting, polling and
// timeouts are those of any other. What is put in at the other end is a struct
// packet_head and the bytes. One that has a ring (fs/sock/packet_ring.c) gets the bytes
// there, and through the pair the word that there are some.

struct packet_head {
    struct sockaddr_ll_ from;
    uint32_t len;           // of the packet, before a filter cut it
    uint32_t kept;          // what follows
    uint16_t net;           // where in that the network header is
    int64_t sec;
    int32_t nsec;
};

// Sockets that share what they hear between them: each frame is for one (PACKET_FANOUT).
struct packet_fanout {
    struct list links;
    unsigned members;
    uint16_t id;
    uint8_t type, flags;
    const struct net_namespace *ns;
    int ifindex;
    uint16_t protocol;
    unsigned turn;
    uint64_t frame;             // the one that it was asked about last...
    unsigned chosen, passed;    // ...and which of them it is for, and how many were asked
};
enum { FANOUT_HASH, FANOUT_LB, FANOUT_CPU, FANOUT_ROLLOVER, FANOUT_RND, FANOUT_QM };
enum { FANOUT_FLAG_ROLLOVER = 0x10, FANOUT_FLAG_UNIQUEID = 0x20, FANOUT_FLAG_IGNORE_OUTGOING = 0x40, FANOUT_FLAG_DEFRAG = 0x80 };

struct packet_sock {
    struct list links;      // packet_socks
    struct fd *sock;
    const struct net_namespace *ns;     // to compare with; the socket has the reference
    int push_fd;
    int ifindex;            // 0: every link
    uint16_t protocol;      // host order; 0 hears nothing
    int error;              // SO_ERROR
    struct sock_filter_op *filter;
    unsigned filter_count;
    uint32_t packets, drops;
    int64_t stamp[2];           // of the last one that was read
    int32_t option[PACKET_OPTIONS_];
    struct packet_fanout *fanout;
    // The rings, one after the other in a file of the host's that the program maps.
    struct packet_ring hears, sends;
    int ring_fd;                // -1 with none
    uint8_t *ring_memory;
    size_t ring_size;
    unsigned ring_maps;
    // Version 3: when a block that is not full is given to the program.
    struct timer *retire;
    bool retire_set;
    uint64_t retire_block;
};

static lock_t packet_lock = LOCK_INITIALIZER;
static struct list packet_socks = LIST_INITIALIZER(packet_socks);
static atomic_int packet_count;
static struct list packet_fanouts = LIST_INITIALIZER(packet_fanouts);
static uint64_t packet_frames;

bool net_packet_any(void) {
    return atomic_load_explicit(&packet_count, memory_order_relaxed) != 0;
}

#define ETH_HEAD 14
#define PACKET_ROOM 262144
#define ARPHRD_ETHER_ 1
#define ARPHRD_NONE_ 65534
#define ARPHRD_LOOPBACK_ 772

static int packet_make(dword_t type, uint16_t protocol, struct fd **out);

int packet_socket(dword_t type, dword_t protocol, struct fd **out) {
    const dword_t kind = type & SOCKET_TYPE_MASK;
    if (type & ~(SOCKET_TYPE_MASK | SOCK_NONBLOCK_ | SOCK_CLOEXEC_))
        return _EINVAL;
    if (kind == 0 || kind > SOCK_PACKET_ || (kind > SOCK_SEQPACKET_ && kind != SOCK_PACKET_))
        return _EINVAL;
    if (!ns_capable(current_net_ns() != NULL ? current_net_ns()->user_ns : NULL, CAP_NET_RAW_))
        return _EPERM;
    if (kind != SOCK_RAW_ && kind != SOCK_DGRAM_ && kind != SOCK_PACKET_)
        return _ESOCKTNOSUPPORT;
    return packet_make(type, ntohs((uint16_t) protocol), out);
}

// One of a saved session: whatever it heard is not there now.
int packet_restore(dword_t type, const void *name, struct fd **out) {
    struct sockaddr_ll_ was;
    memcpy(&was, name, sizeof(was));
    const int err = packet_make(type, ntohs(was.sll_protocol), out);
    if (err < 0)
        return err;
    struct packet_sock *packet = (*out)->socket.packet;
    lock(&packet_lock, 0);
    packet->ifindex = was.sll_ifindex;
    packet->error = _ENETDOWN;
    unlock(&packet_lock);
    return 0;
}

static int packet_make(dword_t type, uint16_t protocol, struct fd **out) {
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) < 0)
        return errno_map();
    const int size = PACKET_ROOM;
    (void) setsockopt(pair[1], SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
    (void) setsockopt(pair[0], SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
    struct packet_sock *packet = calloc(1, sizeof(*packet));
    struct fd *fd = packet == NULL ? NULL : sock_fd_adopt(pair[0], PF_PACKET_, (int) type, 0);
    if (fd == NULL) {
        free(packet);
        close(pair[0]);
        close(pair[1]);
        return _ENOMEM;
    }
    packet->sock = fd;
    packet->ns = fd->socket.net_ns;
    packet->push_fd = pair[1];
    packet->ring_fd = -1;
    packet->protocol = protocol;
    // (What Linux begins with.)
    fd->socket.so_rcvbuf = fd->socket.so_sndbuf = 212992;
    fd->socket.so_rcvbuf_set = fd->socket.so_sndbuf_set = true;
    fd->socket.packet = packet;
    lock(&packet_lock, 0);
    list_add_tail(&packet_socks, &packet->links);
    atomic_fetch_add(&packet_count, 1);
    unlock(&packet_lock);
    *out = fd;
    return 0;
}

static void fanout_leave_locked(struct packet_sock *packet) {
    struct packet_fanout *group = packet->fanout;
    packet->fanout = NULL;
    if (group != NULL && --group->members == 0) {
        list_remove(&group->links);
        free(group);
    }
}

void packet_close(struct fd *sock) {
    struct packet_sock *packet = sock->socket.packet;
    if (packet == NULL)
        return;
    lock(&packet_lock, 0);
    list_remove(&packet->links);
    atomic_fetch_sub(&packet_count, 1);
    sock->socket.packet = NULL;
    fanout_leave_locked(packet);
    unlock(&packet_lock);
    if (packet->retire != NULL)
        timer_free_wait(packet->retire);
    if (packet->ring_memory != NULL)
        munmap(packet->ring_memory, packet->ring_size);
    if (packet->ring_fd >= 0)
        close(packet->ring_fd);
    close(packet->push_fd);
    free(packet->filter);
    free(packet);
}

// ---- links ----

struct packet_link {
    struct net_vif_info vif;
    bool host;              // the machine's own: nothing passes it that can be seen
    bool lo;                // a private namespace's loopback
};

static int link_find(const struct fd *sock, int index, struct packet_link *link) {
    struct net_namespace *ns = sock->socket.net_ns;
    memset(link, 0, sizeof(*link));
    if (index <= 0)
        return _ENODEV;
    if (net_vif_get(ns, index, NULL, &link->vif) == 0)
        return 0;
    char name[IF_NAMESIZE];
    if (ns != NULL && index == NET_NS_LO_INDEX) {
        link->lo = true;
        link->vif.up = atomic_load(&ns->lo_up);
        link->vif.mtu = 65536;
    } else if (ns == NULL && host_ifname_by_index((unsigned) index, name) != NULL) {
        link->host = true;
    } else {
        return _ENODEV;
    }
    link->vif.index = index;
    return 0;
}

static uint16_t link_hatype(const struct packet_link *link) {
    return link->lo ? ARPHRD_LOOPBACK_ : link->host || link->vif.ether ? ARPHRD_ETHER_ : ARPHRD_NONE_;
}

int packet_bind(struct fd *sock, const void *addr, uint_t len) {
    struct packet_sock *packet = sock->socket.packet;
    const struct sockaddr_ll_ *to = addr;
    struct packet_link link = {.vif.up = true};
    if (sock->socket.type == SOCK_PACKET_ || len < sizeof(*to) || to->sll_family != PF_PACKET_)
        return _EINVAL;
    if (to->sll_ifindex != 0) {
        const int err = link_find(sock, to->sll_ifindex, &link);
        if (err < 0)
            return err;
    }
    lock(&packet_lock, 0);
    if (packet->fanout != NULL) {
        unlock(&packet_lock);
        return _EINVAL;
    }
    packet->ifindex = to->sll_ifindex;
    if (to->sll_protocol != 0)
        packet->protocol = ntohs(to->sll_protocol);
    packet->error = packet->protocol != 0 && !link.vif.up ? _ENETDOWN : 0;
    const bool failed = packet->error != 0;
    unlock(&packet_lock);
    if (failed) {
        socket_wait_wake(sock);
        poll_wakeup_for_host(sock, POLL_ERR);
    }
    return 0;
}

// What getsockname says. The length is the hardware address's too.
void packet_name(struct fd *sock, struct sockaddr_ll_ *name, uint_t *len) {
    struct packet_sock *packet = sock->socket.packet;
    struct packet_link link;
    lock(&packet_lock, 0);
    *name = (struct sockaddr_ll_) {
        .sll_family = PF_PACKET_, .sll_protocol = htons(packet->protocol), .sll_ifindex = packet->ifindex,
    };
    unlock(&packet_lock);
    if (link_find(sock, name->sll_ifindex, &link) == 0) {
        name->sll_hatype = link_hatype(&link);
        name->sll_halen = link.lo || link.host || link.vif.ether ? 6 : 0;
        memcpy(name->sll_addr, link.vif.mac, name->sll_halen);
    }
    *len = (uint_t) offsetof(struct sockaddr_ll_, sll_addr) + name->sll_halen;
}

// Into the guest's memory, as much of it as there is room for.
int packet_addr_write(guest_addr_t where, const void *name, uint_t room, uint_t len) {
    return user_write(where, name, room < len ? room : len) ? _EFAULT : 0;
}

// SO_ERROR, which is told once.
int packet_error_take(struct fd *sock) {
    struct packet_sock *packet = sock->socket.packet;
    lock(&packet_lock, 0);
    const int error = packet->error;
    packet->error = 0;
    unlock(&packet_lock);
    return error;
}

// For /proc/net/packet.
void packet_told(const struct fd *sock, uint16_t *protocol, int *ifindex, bool *running) {
    const struct packet_sock *packet = sock->socket.packet;
    lock(&packet_lock, 0);
    *protocol = packet != NULL ? packet->protocol : 0;
    *ifindex = packet != NULL ? packet->ifindex : 0;
    *running = packet != NULL && packet->protocol != 0 && packet->error == 0;
    unlock(&packet_lock);
}

bool packet_failed(const struct fd *sock) {
    const struct packet_sock *packet = sock->socket.packet;
    lock(&packet_lock, 0);
    const bool failed = packet != NULL && packet->error != 0;
    unlock(&packet_lock);
    return failed;
}

// ---- hearing ----

// The word that there is something in the ring. (When there is no room for it, there
// are others that say so.)
static void ring_tell_locked(const struct packet_sock *packet) {
    (void) !send(packet->push_fd, "", 1, MSG_DONTWAIT);
}

static void ring_retire_set_locked(struct packet_sock *packet) {
    if (packet->retire_set || packet->retire == NULL)
        return;
    const uint32_t ms = packet->hears.as.timeout != 0 ? packet->hears.as.timeout : 8;
    packet->retire_set = true;
    packet->retire_block = packet->hears.sequence;
    timer_set(packet->retire, (struct timer_spec) {.value = {.tv_sec = ms / 1000, .tv_nsec = (long) (ms % 1000) * 1000000}}, NULL);
}

static void ring_retire(void *data, uint64_t UNUSED(expirations)) {
    struct packet_sock *packet = data;
    lock(&packet_lock, 0);
    packet->retire_set = false;
    if (packet->hears.as.block_nr != 0 && packet->hears.open && packet->hears.packets != 0) {
        if (packet->hears.sequence != packet->retire_block)
            ring_retire_set_locked(packet);     // (a later one, which has its time too)
        else if (packet_ring_retire(&packet->hears))
            ring_tell_locked(packet);
    }
    unlock(&packet_lock);
}

// What is to be read: with a ring that is what is there, whatever the pair says.
int packet_poll(struct fd *sock, int types) {
    struct packet_sock *packet = sock->socket.packet;
    lock(&packet_lock, 0);
    if (packet->hears.as.block_nr != 0) {
        types &= ~POLL_READ;
        if (packet_ring_readable(&packet->hears)) {
            types |= POLL_READ;
        } else {
            char word[16];
            while (recv(sock->real_fd, word, sizeof(word), MSG_DONTWAIT) >= 0)
                continue;
        }
    }
    unlock(&packet_lock);
    return types;
}

int packet_mmap(struct fd *sock, struct mem *mem, page_t start, pages_t pages, off_t offset, int prot, int UNUSED(flags)) {
    struct packet_sock *packet = sock->socket.packet;
    lock(&packet_lock, 0);
    const bool fits = offset == 0 && packet->ring_size != 0 && (uint64_t) pages * PAGE_SIZE == packet->ring_size;
    const int host_fd = packet->ring_fd;
    if (fits)
        packet->ring_maps++;    // (the rings stay as they are from here on)
    unlock(&packet_lock);
    if (!fits)
        return _EINVAL;
    const int err = host_fd_mmap(host_fd, mem, start, pages, 0, prot, MMAP_SHARED);
    if (err < 0)
        packet_unmapped(sock);
    else
        mem_pt(mem, start)->data->packet_ring = true;
    return err;
}

void packet_unmapped(struct fd *sock) {
    lock(&packet_lock, 0);
    sock->socket.packet->ring_maps--;
    unlock(&packet_lock);
}

static int ring_set(struct fd *sock, bool sends, const struct packet_ring_ask *ask) {
    struct packet_sock *packet = sock->socket.packet;
    const bool wide = task_is_64bit(current);
    int fd = -1;
    uint8_t *memory = NULL;
    struct timer *timer = timer_new(CLOCK_MONOTONIC, ring_retire, packet);
    lock(&packet_lock, 0);
    struct packet_ring *ring = sends ? &packet->sends : &packet->hears;
    const struct packet_ring *other = sends ? &packet->hears : &packet->sends;
    const int version = packet->option[PACKET_VERSION_];
    const size_t size = (size_t) ask->block_size * ask->block_nr;
    int err = packet->ring_maps != 0 || (ask->block_nr != 0 && ring->as.block_nr != 0) ? _EBUSY :
        packet_ring_check(ask, version, wide, (unsigned) packet->option[PACKET_RESERVE_], sends);
    // Both in one piece, the one that hears first.
    const size_t whole = err < 0 ? 0 : (ask->block_nr != 0 ? size : 0) + other->size;
    if (whole != 0) {
        fd = host_unlinked_tmpfd();
        if (fd < 0 || ftruncate(fd, (off_t) whole) < 0)
            err = _ENOMEM;
        else if ((memory = mmap(NULL, whole, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0)) == MAP_FAILED)
            memory = NULL, err = _ENOMEM;
    }
    if (err == 0) {
        *ring = (struct packet_ring) {.as = *ask, .size = ask->block_nr != 0 ? size : 0, .version = version, .wide = wide};
        uint8_t *const hears_at = memory, *const sends_at = memory == NULL ? NULL : memory + packet->hears.size;
        if (other->size != 0)
            memcpy(sends ? hears_at : sends_at, other->at, other->size);
        uint8_t *const old = packet->ring_memory;
        const size_t old_size = packet->ring_size;
        const int old_fd = packet->ring_fd;
        // (A block that was being filled goes on being, at the same place.)
        const ptrdiff_t next = packet->hears.open ? packet->hears.next - packet->hears.at : 0;
        const ptrdiff_t last = packet->hears.open && packet->hears.last != NULL ? packet->hears.last - packet->hears.at : -1;
        packet_ring_begin(ring, sends ? sends_at : hears_at);
        packet->hears.at = hears_at;
        packet->sends.at = sends_at;
        if (packet->hears.open) {
            packet->hears.next = hears_at + next;
            packet->hears.last = last < 0 ? NULL : hears_at + last;
        }
        packet->ring_memory = memory;
        packet->ring_size = whole;
        packet->ring_fd = fd;
        if (old != NULL)
            munmap(old, old_size);
        fd = old_fd;
        memory = NULL;
        if (!sends) {
            // What was heard before is not in it.
            char word[16];
            while (recv(sock->real_fd, word, sizeof(word), MSG_DONTWAIT) >= 0)
                continue;
            if (version == TPACKET_V3_ && ask->block_nr != 0 && packet->retire == NULL) {
                packet->retire = timer;
                timer = NULL;
            }
        }
    }
    unlock(&packet_lock);
    if (memory != NULL)
        munmap(memory, whole);
    if (fd >= 0)
        close(fd);
    if (timer != NULL)
        timer_free(timer);
    return err;
}

// Whether a frame that a group hears is for this one of its sockets. They are asked in
// turn, each once.
static bool fanout_is_for_locked(struct packet_sock *packet, const struct fd *from, bool leaving, const struct sock_filter_packet *seen) {
    struct packet_fanout *group = packet->fanout;
    if (group->frame != packet_frames) {
        group->frame = packet_frames;
        group->passed = 0;
        group->chosen = 0;
        if (group->type == FANOUT_LB) {
            group->chosen = group->turn++ % group->members;
        } else if (group->type == FANOUT_RND) {
            group->chosen = (unsigned) (packet_frames * 0x9e3779b97f4a7c15u >> 40) % group->members;
        } else if (group->type == FANOUT_HASH) {
            // The same for both directions of a conversation: its addresses and ports.
            const uint8_t *ip = seen->data + seen->net;
            const size_t len = seen->len - seen->net;
            uint32_t sum = seen->protocol;
            const bool v4 = seen->protocol == 0x0800 && len >= 20, v6 = seen->protocol == 0x86dd && len >= 40;
            if (v4 || v6) {
                for (size_t i = v4 ? 12 : 8; i < (v4 ? 20 : 40); i++)
                    sum += (uint32_t) ip[i] << (i % 4 * 8);
                const uint8_t next = ip[v4 ? 9 : 6];
                const size_t head = v4 ? (size_t) (ip[0] & 15) * 4 : 40;
                sum += next;
                if ((next == IPPROTO_TCP || next == IPPROTO_UDP) && len >= head + 4 && !(v4 && ((ip[6] & 0x3f) | ip[7]) != 0))
                    sum += ((uint32_t) ip[head] << 8 | ip[head + 1]) + ((uint32_t) ip[head + 2] << 8 | ip[head + 3]);
            }
            sum ^= sum >> 16;
            group->chosen = (sum * 0x9e3779b1u >> 16) % group->members;
        }
    }
    if (from != NULL && from->socket.packet != NULL && from->socket.packet->fanout == group)
        return false;
    if (leaving && (group->flags & FANOUT_FLAG_IGNORE_OUTGOING))
        return false;
    return group->passed++ == group->chosen;
}

static int fanout_join(struct packet_sock *packet, uint32_t value) {
    const uint8_t type = (uint8_t) (value >> 16), flags = (uint8_t) (value >> 24);
    uint16_t id = (uint16_t) value;
    // (The two that ask a program which it is for are not there.)
    if (type > FANOUT_QM || (type == FANOUT_ROLLOVER && (flags & FANOUT_FLAG_ROLLOVER)) || (flags & 0x0f) != 0 ||
            ((flags & FANOUT_FLAG_UNIQUEID) && id != 0))
        return _EINVAL;
    struct packet_fanout *fresh = calloc(1, sizeof(*fresh)), *group, *found = NULL;
    if (fresh == NULL)
        return _ENOMEM;
    int err = 0;
    lock(&packet_lock, 0);
    if (packet->fanout != NULL)
        err = _EALREADY;
    else if (packet->protocol == 0 || packet->error != 0)
        err = _EINVAL;
    for (bool taken = true; err == 0 && taken; ) {
        taken = false;
        list_for_each_entry(&packet_fanouts, group, links) {
            if (group->ns != packet->ns || group->id != id)
                continue;
            found = group;
            taken = (flags & FANOUT_FLAG_UNIQUEID) != 0;
        }
        if (taken) {
            found = NULL;
            if (++id == 0)
                err = _ENOMEM;
        }
    }
    const uint8_t kept = flags & (uint8_t) ~FANOUT_FLAG_UNIQUEID;
    if (err == 0 && found == NULL) {
        *fresh = (struct packet_fanout) {
            .id = id, .type = type, .flags = kept, .ns = packet->ns, .ifindex = packet->ifindex, .protocol = packet->protocol,
        };
        list_add(&packet_fanouts, &fresh->links);
        found = fresh;
        fresh = NULL;
    } else if (err == 0 && (found->type != type || found->flags != kept || found->ifindex != packet->ifindex ||
                found->protocol != packet->protocol)) {
        err = _EINVAL;
    } else if (err == 0 && found->members >= 256) {
        err = _ENOSPC;
    }
    if (err == 0) {
        found->members++;
        packet->fanout = found;
    }
    unlock(&packet_lock);
    free(fresh);
    return err;
}

static void packet_give_locked(struct packet_sock *packet, struct packet_head *head, const struct sock_filter_packet *seen) {
    struct sock_filter_packet its = *seen;
    its.start = packet->sock->socket.type == SOCK_RAW_ ? 0 : seen->net;
    size_t kept = its.len - its.start;
    if (packet->filter != NULL) {
        const uint32_t most = sock_filter_run(packet->filter, packet->filter_count, &its);
        if (most == 0)
            return;
        if (most < kept)
            kept = most;
    }
    static uint8_t vnet[12];
    const size_t vnet_len = (size_t) packet->option[PACKET_VNET_HDR_SZ_];
    if (packet->hears.as.block_nr != 0) {
        const struct packet_ring_frame frame = {
            .from = &head->from, .data = its.data + its.start, .len = (uint32_t) (its.len - its.start), .kept = (uint32_t) kept,
            .net = (uint32_t) (its.net - its.start), .raw = packet->sock->socket.type == SOCK_RAW_,
            .reserve = (unsigned) packet->option[PACKET_RESERVE_], .vnet = (unsigned) vnet_len, .losing = packet->drops != 0,
            .now = {.tv_sec = (time_t) head->sec, .tv_nsec = head->nsec},
        };
        const enum packet_ring_put put = packet_ring_put(&packet->hears, &frame);
        packet->packets++;
        if (put == RING_FULL || put == RING_FULL_TOLD)
            packet->drops++;
        else if (packet->hears.version == TPACKET_V3_)
            ring_retire_set_locked(packet);
        if (put == RING_FULL_TOLD || put == RING_PUT_TOLD)
            ring_tell_locked(packet);
        return;
    }
    head->len = (uint32_t) (its.len - its.start);
    head->kept = (uint32_t) (kept + vnet_len);
    head->net = (uint16_t) (its.net - its.start);
    struct iovec iov[3] = {
        {.iov_base = head, .iov_len = sizeof(*head)}, {.iov_base = vnet, .iov_len = vnet_len},
        {.iov_base = (void *) (its.data + its.start), .iov_len = kept},
    };
    const struct msghdr msg = {.msg_iov = iov, .msg_iovlen = 3};
    ssize_t sent;
    do {
        sent = sendmsg(packet->push_fd, &msg, MSG_DONTWAIT);
    } while (sent < 0 && errno == EINTR);
    packet->packets++;
    if (sent < 0)
        packet->drops++;
}

// `as` is the protocol that whoever sent it says it is, 0 for what the frame says.
static void frame_seen(const struct net_namespace *ns, const struct packet_link *link, const uint8_t *frame, size_t len,
        bool leaving, const struct fd *from, uint16_t as) {
    static const uint8_t all[6] = {255, 255, 255, 255, 255, 255};
    const bool ether = link->vif.ether || link->lo;
    if (len < (ether ? ETH_HEAD : 1))
        return;
    struct packet_head head = {.from = {
        .sll_family = PF_PACKET_, .sll_ifindex = link->vif.index, .sll_hatype = link_hatype(link), .sll_halen = ether ? 6 : 0,
    }};
    uint16_t protocol = frame[0] >> 4 == 6 ? 0x86dd : 0x0800;
    uint8_t type = PACKET_HOST_;
    if (ether) {
        protocol = (uint16_t) (frame[12] << 8 | frame[13]);
        if (protocol < 1536)
            protocol = ETH_P_802_2_;    // (that was a length)
        memcpy(head.from.sll_addr, frame + 6, 6);
        if (memcmp(frame, all, 6) == 0)
            type = PACKET_BROADCAST_;
        else if (frame[0] & 1)
            type = PACKET_MULTICAST_;
        else if (!link->lo && memcmp(frame, link->vif.mac, 6) != 0)
            type = PACKET_OTHERHOST_;
    }
    if (leaving)
        type = PACKET_OUTGOING_;
    if (as != 0)
        protocol = as;
    head.from.sll_protocol = htons(protocol);
    head.from.sll_pkttype = type;
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    head.sec = now.tv_sec;
    head.nsec = (int32_t) now.tv_nsec;
    const struct sock_filter_packet seen = {
        .data = frame, .len = len, .net = ether ? ETH_HEAD : 0, .protocol = protocol,
        .hatype = head.from.sll_hatype, .pkttype = type, .ifindex = link->vif.index,
    };
    struct packet_sock *packet;
    lock(&packet_lock, 0);
    packet_frames++;
    list_for_each_entry(&packet_socks, packet, links) {
        if (packet->ns != ns || packet->sock == from || packet->protocol == 0 || packet->error != 0 ||
                (packet->ifindex != 0 && packet->ifindex != link->vif.index))
            continue;
        // One that asks for a protocol hears what comes in, but for what a port hands to
        // its bridge; and one that asks for all of them hears that and what leaves too.
        if (packet->protocol != ETH_P_ALL_ && (leaving || link->vif.master_index != 0 || packet->protocol != protocol))
            continue;
        if (leaving && packet->option[PACKET_IGNORE_OUTGOING_] != 0)
            continue;
        if (packet->fanout != NULL && !fanout_is_for_locked(packet, from, leaving, &seen))
            continue;
        packet_give_locked(packet, &head, &seen);
    }
    unlock(&packet_lock);
}

void net_packet_seen(const struct net_namespace *ns, const struct net_vif_info *vif, const void *frame, size_t len,
        bool leaving, const struct fd *from) {
    const struct packet_link link = {.vif = *vif};
    if (net_packet_any())
        frame_seen(ns, &link, frame, len, leaving, from, 0);
}

uint8_t *net_packet_make(bool v6, uint8_t protocol, const uint8_t *src, const uint8_t *dst, uint8_t ttl,
        const uint8_t ether[12], const void *payload, size_t len, size_t *made) {
    const size_t link = ether != NULL ? ETH_HEAD : 0, head = v6 ? 40 : 20;
    uint8_t *frame = len + head > UINT16_MAX ? NULL : calloc(1, link + head + len);
    if (frame == NULL)
        return NULL;
    if (ether != NULL) {
        memcpy(frame, ether, 12);
        frame[12] = v6 ? 0x86 : 0x08;
        frame[13] = v6 ? 0xdd : 0x00;
    }
    uint8_t *ip = frame + link;
    const size_t size = v6 ? len : len + head;
    if (ttl == 0)
        ttl = 64;
    if (v6) {
        ip[0] = 0x60;
        ip[4] = (uint8_t) (size >> 8), ip[5] = (uint8_t) size;
        ip[6] = protocol, ip[7] = ttl;
        memcpy(ip + 8, src, 16);
        memcpy(ip + 24, dst, 16);
    } else {
        static _Atomic uint16_t id;
        const uint16_t number = atomic_fetch_add(&id, 1);
        ip[0] = 0x45;
        ip[2] = (uint8_t) (size >> 8), ip[3] = (uint8_t) size;
        ip[4] = (uint8_t) (number >> 8), ip[5] = (uint8_t) number;
        ip[6] = 0x40;       // (not to be cut)
        ip[8] = ttl, ip[9] = protocol;
        memcpy(ip + 12, src, 4);
        memcpy(ip + 16, dst, 4);
        uint32_t sum = 0;
        for (unsigned i = 0; i < 20; i += 2)
            sum += (uint32_t) ip[i] << 8 | ip[i + 1];
        while (sum >> 16)
            sum = (sum & 0xffff) + (sum >> 16);
        ip[10] = (uint8_t) (~sum >> 8), ip[11] = (uint8_t) ~sum;
    }
    memcpy(ip + head, payload, len);
    if (protocol == IPPROTO_UDP && len >= 8) {
        // Over the addresses, the protocol and the length too.
        uint32_t sum = protocol + (uint32_t) len;
        const uint8_t *from = ip + (v6 ? 8 : 12);
        for (unsigned i = 0; i < (v6 ? 32u : 8u); i += 2)
            sum += (uint32_t) from[i] << 8 | from[i + 1];
        for (size_t i = 0; i < len; i++)
            sum += i & 1 ? ip[head + i] : (uint32_t) ip[head + i] << 8;
        while (sum >> 16)
            sum = (sum & 0xffff) + (sum >> 16);
        const uint16_t whole = (uint16_t) ~sum == 0 ? 0xffff : (uint16_t) ~sum;
        ip[head + 6] = (uint8_t) (whole >> 8), ip[head + 7] = (uint8_t) whole;
    }
    *made = link + head + len;
    return frame;
}

void net_packet_passes(struct net_namespace *ns, bool v6, uint8_t protocol, const uint8_t *src, const uint8_t *dst,
        int oif, uint8_t ttl, const void *payload, size_t len) {
    // (No more namespaces on the way than a packet lives through.)
    for (int hops = 0; hops < 8 && net_packet_any(); hops++) {
        static const uint8_t lo6[16] = {[15] = 1};
        struct net_vif_hop hop = {.kind = NET_VIF_HOP_HERE};
        const bool lo = v6 ? memcmp(dst, lo6, 16) == 0 : dst[0] == 127;
        if (!lo && net_vif_hop(ns, v6, dst, &(struct net_vif_ask) {.oif = oif}, &hop) < 0)
            return;
        uint8_t macs[12] = {0}, *frame;
        size_t made;
        struct net_vif_info out, in;
        if (hop.kind == NET_VIF_HOP_HERE) {
            if (ns == NULL || hops > 0)
                return;
            const struct packet_link link = {.lo = true, .vif = {.index = NET_NS_LO_INDEX, .up = true}};
            frame = net_packet_make(v6, protocol, src, dst, ttl, macs, payload, len, &made);
            if (frame != NULL) {
                frame_seen(ns, &link, frame, made, true, NULL, 0);
                frame_seen(ns, &link, frame, made, false, NULL, 0);
            }
            free(frame);
            return;
        }
        if (hop.kind != NET_VIF_HOP_NEXT || net_vif_get(ns, hop.out, NULL, &out) < 0 || net_vif_get(hop.to, hop.in, NULL, &in) < 0)
            return;
        memcpy(macs, in.mac, 6);
        memcpy(macs + 6, out.mac, 6);
        frame = net_packet_make(v6, protocol, src, dst, ttl, macs, payload, len, &made);
        if (frame == NULL)
            return;
        net_vif_frame_shown(ns, hop.out, frame, made);
        free(frame);
        if (net_vif_local(hop.to, v6, dst))
            return;
        ns = hop.to;
        oif = 0;
    }
}

void net_packet_datagram(const struct net_stack_ends *ends, const void *data, size_t len) {
    uint8_t *udp = len + 8 > UINT16_MAX ? NULL : malloc(len + 8);
    if (udp == NULL)
        return;
    memcpy(udp, &ends->sport, 2);
    memcpy(udp + 2, &ends->dport, 2);
    udp[4] = (uint8_t) ((len + 8) >> 8), udp[5] = (uint8_t) (len + 8);
    udp[6] = udp[7] = 0;
    memcpy(udp + 8, data, len);
    net_packet_passes(ends->ns, ends->v6, IPPROTO_UDP, ends->src, ends->dst, ends->oif, ends->ttl, udp, len + 8);
    free(udp);
}

ssize_t packet_recvmsg(struct fd *sock, struct msghdr *msg, int fake_flags, struct packet_aux *aux) {
    struct packet_head head;
    const size_t parts = (size_t) msg->msg_iovlen;
    struct iovec *iov = malloc((parts + 1) * sizeof(*iov));
    if (iov == NULL)
        return _ENOMEM;
    iov[0] = (struct iovec) {.iov_base = &head, .iov_len = sizeof(head)};
    if (parts != 0)
        memcpy(iov + 1, msg->msg_iov, parts * sizeof(*iov));
    const bool may_wait = !(fake_flags & MSG_DONTWAIT_) && !(fd_getflags(sock) & O_NONBLOCK_);
    struct socket_io_wait wait = {0};
    struct msghdr host = {.msg_iov = iov, .msg_iovlen = (__typeof__(host.msg_iovlen)) (parts + 1)};
    ssize_t res;
    while (true) {
        res = packet_error_take(sock);
        if (res < 0)
            break;
        host.msg_flags = 0;
        res = recvmsg(sock->real_fd, &host, MSG_DONTWAIT | (fake_flags & MSG_PEEK_ ? MSG_PEEK : 0));
        if (res == 1) {
            // (Of a ring: what there is, is not here.)
            if (fake_flags & MSG_PEEK_)
                (void) !recv(sock->real_fd, &head, 1, MSG_DONTWAIT);
            continue;
        }
        if (res >= 0 || (errno != EAGAIN && errno != EINTR)) {
            if (res < 0)
                res = errno_map();
            break;
        }
        if (errno == EINTR)
            continue;
        if (!may_wait) {
            res = _EAGAIN;
            break;
        }
        res = socket_wait_ready(sock, POLLIN, &wait);
        if (res < 0)
            break;
    }
    free(iov);
    if (res < 0)
        return res;
    if ((size_t) res < sizeof(head))
        return _EIO;
    res -= (ssize_t) sizeof(head);
    lock(&packet_lock, 0);
    sock->socket.packet->stamp[0] = head.sec;
    sock->socket.packet->stamp[1] = head.nsec;
    unlock(&packet_lock);
    if ((size_t) res < head.kept)
        msg->msg_flags |= MSG_TRUNC;
    if (msg->msg_name != NULL) {
        const size_t room = msg->msg_namelen < sizeof(head.from) ? msg->msg_namelen : sizeof(head.from);
        memcpy(msg->msg_name, &head.from, room);
        msg->msg_namelen = sizeof(head.from);
    }
    if (aux != NULL)
        *aux = (struct packet_aux) {
            .status = 1 /* TP_STATUS_USER */, .len = head.len, .kept = head.kept, .net = head.net,
            .sec = head.sec, .nsec = head.nsec,
        };
    return fake_flags & MSG_TRUNC_ ? (ssize_t) head.kept : res;
}

int packet_stamp(const struct fd *sock, int64_t when[2]) {
    lock(&packet_lock, 0);
    memcpy(when, sock->socket.packet->stamp, sizeof(sock->socket.packet->stamp));
    unlock(&packet_lock);
    return when[0] == 0 ? _ENOENT : 0;
}

// The next packet's length, for FIONREAD.
dword_t packet_queued(struct fd *sock) {
    struct packet_head head;
    const ssize_t n = recv(sock->real_fd, &head, sizeof(head), MSG_PEEK | MSG_DONTWAIT);
    return n == (ssize_t) sizeof(head) ? head.kept : 0;
}

// ---- sending ----

static int link_send(struct fd *sock, const struct packet_link *link, const uint8_t *frame, size_t len, uint16_t protocol) {
    struct net_namespace *ns = sock->socket.net_ns;
    if (link->lo) {
        frame_seen(ns, link, frame, len, true, sock, protocol);
        frame_seen(ns, link, frame, len, false, NULL, 0);
        return 0;
    }
    if (link->vif.kind == NET_VIF_TUN || link->vif.kind == NET_VIF_TAP) {
        frame_seen(ns, link, frame, len, true, sock, protocol);
        struct tun *tun = NULL;
        enum net_vif_kind kind;
        const int err = net_vif_tun_find(ns, link->vif.name, &kind, &tun);
        if (err < 0 || tun == NULL)
            return _ENETDOWN;
        const enum tun_sent sent = tun_send(tun, frame, len);
        tun_unref(tun);
        return sent == TUN_FULL ? _ENOBUFS : 0;
    }
    net_vif_frame(ns, link->vif.index, frame, len, sock);
    return 0;
}

static ssize_t packet_send_one(struct fd *sock, const uint8_t *data, size_t len, const struct sockaddr_ll_ *to,
        const struct packet_link *link, uint16_t protocol);

// What the program has put in its ring to be sent, all of it.
static ssize_t ring_send(struct fd *sock, const struct sockaddr_ll_ *to, const struct packet_link *link, uint16_t protocol) {
    struct packet_sock *packet = sock->socket.packet;
    const bool raw = sock->socket.type != SOCK_DGRAM_;
    ssize_t total = 0;
    while (true) {
        const uint8_t *data;
        uint8_t *copy = NULL;
        int64_t len;
        lock(&packet_lock, 0);
        const bool some = packet->sends.as.block_nr != 0 && packet_ring_send_next(&packet->sends, packet->option[PACKET_TX_HAS_OFF_] != 0, raw, &data, &len);
        const bool passes_over = packet->option[PACKET_LOSS_] != 0;
        if (some && len >= 0 && (copy = malloc((size_t) len + 1)) != NULL)
            memcpy(copy, data, (size_t) len);
        unlock(&packet_lock);
        if (!some)
            return total;
        ssize_t sent = len < 0 ? (ssize_t) len : copy == NULL ? _ENOBUFS : packet_send_one(sock, copy, (size_t) len, to, link, protocol);
        free(copy);
        const bool wrong = sent < 0 && sent != _ENOBUFS;
        lock(&packet_lock, 0);
        if (packet->sends.as.block_nr != 0)
            packet_ring_sent(&packet->sends, !wrong || passes_over);
        unlock(&packet_lock);
        if (wrong && !passes_over)
            return sent;
        total += sent > 0 ? sent : 0;
    }
}

ssize_t packet_send(struct fd *sock, const void *data, size_t len, const void *addr, uint_t addr_len) {
    struct packet_sock *packet = sock->socket.packet;
    const struct sockaddr_ll_ *to = addr;
    const bool raw = sock->socket.type != SOCK_DGRAM_;
    lock(&packet_lock, 0);
    int index = packet->ifindex;
    uint16_t protocol = packet->protocol;
    const bool from_ring = packet->sends.as.block_nr != 0;
    const size_t vnet = (size_t) packet->option[PACKET_VNET_HDR_SZ_];
    unlock(&packet_lock);
    if (to != NULL) {
        if (addr_len < offsetof(struct sockaddr_ll_, sll_addr) || to->sll_family != PF_PACKET_ ||
                addr_len < offsetof(struct sockaddr_ll_, sll_addr) + to->sll_halen)
            return _EINVAL;
        if (!raw && addr_len < sizeof(*to))
            return _EINVAL;
        index = to->sll_ifindex;
        protocol = ntohs(to->sll_protocol);
    }
    struct packet_link link;
    if (link_find(sock, index, &link) < 0)
        return _ENXIO;
    if (!link.vif.up)
        return _ENETDOWN;
    if (from_ring)
        return ring_send(sock, to, &link, protocol);
    if (vnet == 0)
        return packet_send_one(sock, data, len, to, &link, protocol);
    // A struct virtio_net_hdr goes first, and says which checksum is still to be made.
    if (len < vnet)
        return _EINVAL;
    uint8_t *frame = malloc(len);
    if (frame == NULL)
        return _ENOBUFS;
    memcpy(frame, data, len);
    uint8_t *body = frame + vnet;
    const size_t size = len - vnet;
    uint16_t start, offset;
    memcpy(&start, frame + 6, 2);
    memcpy(&offset, frame + 8, 2);
    ssize_t sent = _EINVAL;
    if ((frame[0] & 1) == 0 || (size_t) start + offset + 2 <= size) {
        if (frame[0] & 1) {
            uint32_t sum = 0;
            for (size_t i = start; i < size; i++)
                sum += (i - start) & 1 ? body[i] : (uint32_t) body[i] << 8;
            while (sum >> 16)
                sum = (sum & 0xffff) + (sum >> 16);
            const uint16_t whole = (uint16_t) ~sum == 0 ? 0xffff : (uint16_t) ~sum;
            body[start + offset] = (uint8_t) (whole >> 8);
            body[start + offset + 1] = (uint8_t) whole;
        }
        sent = packet_send_one(sock, body, size, to, &link, protocol);
    }
    free(frame);
    return sent < 0 ? sent : (ssize_t) len;
}

static ssize_t packet_send_one(struct fd *sock, const uint8_t *data, size_t len, const struct sockaddr_ll_ *to,
        const struct packet_link *found, uint16_t protocol) {
    const struct packet_link link = *found;
    const bool raw = sock->socket.type != SOCK_DGRAM_;
    const uint16_t as = protocol == ETH_P_ALL_ ? 0 : protocol;
    const size_t head = link.vif.ether || link.lo ? ETH_HEAD : 0;
    if (raw && len < head)
        return _EINVAL;
    if (len > link.vif.mtu + (raw ? head : 0))
        return _EMSGSIZE;
    if (raw || head == 0) {
        const int err = len == 0 ? 0 : link_send(sock, &link, data, len, as);
        return err < 0 ? err : (ssize_t) len;
    }
    uint8_t *frame = calloc(1, head + len);
    if (frame == NULL)
        return _ENOBUFS;
    if (to != NULL && to->sll_halen == 6)
        memcpy(frame, to->sll_addr, 6);
    memcpy(frame + 6, link.vif.mac, 6);
    frame[12] = (uint8_t) (protocol >> 8);
    frame[13] = (uint8_t) protocol;
    memcpy(frame + head, data, len);
    const int err = link_send(sock, &link, frame, head + len, as);
    free(frame);
    return err < 0 ? err : (ssize_t) len;
}

// ---- options ----

// The program takes over from the one before it. `ops` is the socket's from here on.
int packet_filter_set(struct fd *sock, struct sock_filter_op *ops, unsigned count) {
    struct packet_sock *packet = sock->socket.packet;
    lock(&packet_lock, 0);
    struct sock_filter_op *old = packet->filter;
    packet->filter = ops;
    packet->filter_count = count;
    unlock(&packet_lock);
    free(old);
    return ops == NULL && old == NULL ? _ENOENT : 0;
}

unsigned packet_filter_get(struct fd *sock, struct sock_filter_op *out, unsigned max) {
    struct packet_sock *packet = sock->socket.packet;
    lock(&packet_lock, 0);
    const unsigned count = packet->filter == NULL ? 0 : packet->filter_count;
    if (count != 0 && out != NULL)
        memcpy(out, packet->filter, (count < max ? count : max) * sizeof(*out));
    unlock(&packet_lock);
    return count;
}

void packet_options(struct fd *sock, int32_t *all, bool restore) {
    struct packet_sock *packet = sock->socket.packet;
    lock(&packet_lock, 0);
    memcpy(restore ? packet->option : all, restore ? all : packet->option, sizeof(packet->option));
    unlock(&packet_lock);
}

int packet_option_set(struct fd *sock, dword_t option, const void *value, dword_t len) {
    struct packet_sock *packet = sock->socket.packet;
    int32_t v = 0;
    if (len >= sizeof(v))
        memcpy(&v, value, sizeof(v));
    bool fixed = false;         // it is not changed while there is a ring
    switch (option) {
        case PACKET_ADD_MEMBERSHIP_: case PACKET_DROP_MEMBERSHIP_: {
            // Promiscuous, or a group: everything on a link of ours is heard as it is.
            struct { int32_t ifindex; uint16_t type, alen; uint8_t address[8]; } want;
            if (len < sizeof(want))
                return _EINVAL;
            memcpy(&want, value, sizeof(want));
            struct packet_link link;
            if (link_find(sock, want.ifindex, &link) < 0)
                return option == PACKET_ADD_MEMBERSHIP_ ? _ENODEV : _EADDRNOTAVAIL;
            return 0;
        }
        case PACKET_VERSION_:
            if (len != sizeof(v) || v < 0 || v > 2)
                return _EINVAL;
            fixed = true;
            break;
        case PACKET_RX_RING_: case PACKET_TX_RING_: {
            struct packet_ring_ask ask = {0};
            lock(&packet_lock, 0);
            const size_t want = packet->option[PACKET_VERSION_] == TPACKET_V3_ ? sizeof(ask) : offsetof(struct packet_ring_ask, timeout);
            unlock(&packet_lock);
            if (len < want)
                return _EINVAL;
            memcpy(&ask, value, want);
            return ring_set(sock, option == PACKET_TX_RING_, &ask);
        }
        case PACKET_FANOUT_:
            return len != sizeof(v) && len != 2 * sizeof(v) ? _EINVAL : fanout_join(packet, (uint32_t) v);
        case PACKET_FANOUT_DATA_:
            return _EINVAL;
        case PACKET_VNET_HDR_: case PACKET_VNET_HDR_SZ_:
            if (sock->socket.type != SOCK_RAW_ || len < sizeof(v))
                return _EINVAL;
            if (option == PACKET_VNET_HDR_)
                v = v != 0 ? 10 : 0;
            else if (v != 0 && v != 10 && v != 12)
                return _EINVAL;
            option = PACKET_VNET_HDR_SZ_;
            fixed = true;
            break;
        case PACKET_RESERVE_: case PACKET_LOSS_:
            if (len != sizeof(v) || (option == PACKET_RESERVE_ && v < 0))
                return _EINVAL;
            if (option == PACKET_LOSS_)
                v = v != 0;
            fixed = true;
            break;
        case PACKET_COPY_THRESH_: case PACKET_TIMESTAMP_:
            if (len != sizeof(v))
                return _EINVAL;
            break;
        case PACKET_AUXDATA_: case PACKET_ORIGDEV_: case PACKET_TX_HAS_OFF_:
            fixed = option == PACKET_TX_HAS_OFF_;
            if (len < sizeof(v))
                return _EINVAL;
            v = v != 0;
            break;
        case PACKET_QDISC_BYPASS_:
            if (len != sizeof(v))
                return _EINVAL;
            v = v != 0;
            break;
        case PACKET_IGNORE_OUTGOING_:
            if (len != sizeof(v) || v < 0 || v > 1)
                return _EINVAL;
            break;
        default:
            return _ENOPROTOOPT;
    }
    lock(&packet_lock, 0);
    const bool busy = fixed && (packet->hears.as.block_nr != 0 || packet->sends.as.block_nr != 0);
    if (!busy)
        packet->option[option] = v;
    unlock(&packet_lock);
    return busy ? _EBUSY : 0;
}

int packet_option_get(struct fd *sock, dword_t option, void *value, dword_t *len) {
    struct packet_sock *packet = sock->socket.packet;
    switch (option) {
        case PACKET_STATISTICS_: {
            lock(&packet_lock, 0);
            const uint32_t stats[3] = {packet->packets, packet->drops, 0};
            packet->packets = packet->drops = 0;
            const dword_t size = packet->option[PACKET_VERSION_] == TPACKET_V3_ ? 12 : 8;
            unlock(&packet_lock);
            memcpy(value, stats, size);
            *len = size;
            return 0;
        }
        case PACKET_HDRLEN_: {
            // How long the head of a frame is, of the version that is given.
            int32_t v;
            memcpy(&v, value, sizeof(v));
            if (*len < sizeof(v) || v < 0 || v > TPACKET_V3_)
                return _EINVAL;
            v = (int32_t) packet_ring_head_size(v, task_is_64bit(current));
            memcpy(value, &v, sizeof(v));
            *len = sizeof(v);
            return 0;
        }
        case PACKET_FANOUT_: case PACKET_VNET_HDR_: {
            lock(&packet_lock, 0);
            const struct packet_fanout *group = packet->fanout;
            const uint32_t v = option == PACKET_VNET_HDR_ ? packet->option[PACKET_VNET_HDR_SZ_] != 0 :
                group == NULL ? 0 : group->id | (uint32_t) group->type << 16 | (uint32_t) group->flags << 24;
            unlock(&packet_lock);
            memcpy(value, &v, sizeof(v));
            *len = sizeof(v);
            return 0;
        }
        case PACKET_ROLLOVER_STATS_:
            return _EINVAL;
        case PACKET_COPY_THRESH_: case PACKET_AUXDATA_: case PACKET_ORIGDEV_: case PACKET_VERSION_:
        case PACKET_RESERVE_: case PACKET_LOSS_: case PACKET_TIMESTAMP_: case PACKET_TX_HAS_OFF_:
        case PACKET_QDISC_BYPASS_: case PACKET_IGNORE_OUTGOING_: case PACKET_VNET_HDR_SZ_: {
            lock(&packet_lock, 0);
            const int32_t v = packet->option[option];
            unlock(&packet_lock);
            memcpy(value, &v, sizeof(v));
            *len = sizeof(v);
            return 0;
        }
    }
    return _ENOPROTOOPT;
}

bool packet_wants_aux(const struct fd *sock) {
    lock(&packet_lock, 0);
    const bool wants = sock->socket.packet->option[PACKET_AUXDATA_] != 0;
    unlock(&packet_lock);
    return wants;
}
