// /dev/net/tun: see fs/tun.h, and docs/dev-net-tun-plan.md.
//
// An open of the device is nothing until TUNSETIFF gives it an interface, new
// or one that was left behind (TUNSETPERSIST). From then on a read takes the
// next packet the network sends out through the interface, and a write is a
// packet that comes in by it. The interface goes when the descriptor does,
// unless it is persistent.
//
// The rules are Linux's (drivers/net/tun.c, measured on 6.12), the order of its
// refusals included. Which network it is, is settled when the device is opened,
// not when it is attached.
//
// Locks: the table of links (fs/net_vif.c) calls in here with its own held, so
// it comes before a tun's, and nothing here calls it with a tun's lock held.

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include "kernel/calls.h"
#include "kernel/fs.h"
#include "kernel/net_ns.h"
#include "kernel/task.h"
#include "kernel/user_ns.h"
#include "fs/dev.h"
#include "fs/net_packet.h"
#include "fs/net_stack.h"
#include "fs/net_vif.h"
#include "fs/poll.h"
#include "fs/tun.h"
#include "util/list.h"
#include "util/sync.h"

#define TUNSETNOCSUM_       0x400454c8
#define TUNSETDEBUG_        0x400454c9
#define TUNSETIFF_          0x400454ca
#define TUNSETPERSIST_      0x400454cb
#define TUNSETOWNER_        0x400454cc
#define TUNSETLINK_         0x400454cd
#define TUNSETGROUP_        0x400454ce
#define TUNGETFEATURES_     0x800454cf
#define TUNSETOFFLOAD_      0x400454d0
#define TUNGETIFF_          0x800454d2
#define TUNGETSNDBUF_       0x800454d3
#define TUNSETSNDBUF_       0x400454d4
#define TUNGETVNETHDRSZ_    0x800454d7
#define TUNSETVNETHDRSZ_    0x400454d8
#define TUNSETVNETLE_       0x400454dc
#define TUNGETVNETLE_       0x800454dd
#define TUNSETCARRIER_      0x400454e2
#define TUN_SIOCGIFHWADDR_  0x8927
#define TUN_SIOCSIFHWADDR_  0x8924

#define IFF_ONE_QUEUE_ 0x2000
#define IFF_TUN_EXCL_ 0x8000
#define TUN_FEATURES_ (IFF_TUN_ | IFF_TAP_ | IFF_NO_PI_ | IFF_ONE_QUEUE_ | IFF_VNET_HDR_)

#define TUN_QUEUE_MAX 500
#define TUN_ETH_HLEN 14
#define TUN_MAX_PACKET 65550
#define TUN_VNET_HDR_LEN 10     // struct virtio_net_hdr
#define TUN_PKT_STRIP_ 1

#define TUN_F_CSUM_ 0x01
#define TUN_F_TSO4_ 0x02
#define TUN_F_TSO6_ 0x04
#define TUN_F_TSO_ECN_ 0x08
#define TUN_F_UFO_ 0x10

#define VIRTIO_NET_HDR_F_NEEDS_CSUM_ 1
#define VIRTIO_NET_HDR_GSO_NONE_ 0
#define VIRTIO_NET_HDR_GSO_TCPV4_ 1
#define VIRTIO_NET_HDR_GSO_UDP_ 3
#define VIRTIO_NET_HDR_GSO_TCPV6_ 4
#define VIRTIO_NET_HDR_GSO_ECN_ 0x80

#define ETH_P_IP_ 0x0800
#define ETH_P_IPV6_ 0x86dd
#define ARPHRD_ETHER_ 1
#define ARPHRD_NONE_ 65534

struct tun_packet {
    struct list queue;
    size_t len;
    uint8_t data[];
};

struct tun {
    // One for the link and one for the descriptor attached to it.
    atomic_uint refcount;
    unsigned type;              // IFF_TUN or IFF_TAP: never changes
    lock_t lock;
    // The rest is the lock's.
    cond_t readable;
    struct list packets;
    unsigned count;
    bool refused;           // one was not taken, there being so many
    bool attached;              // to a descriptor
    bool up, gone, persist, no_carrier;
    unsigned flags;             // IFF_NO_PI, IFF_VNET_HDR
    uid_t_ owner, group;
    int sndbuf;
    int vnet_hdr_len;
    uint64_t rx_packets, rx_bytes, tx_packets, tx_bytes;
    // The descriptor, for its pollers; not a reference, a close takes it away.
    // With a lock of its own, never taken with `lock` held: a wakeup takes the
    // poll's lock, and whoever holds that asks tun_poll, which takes `lock`.
    lock_t fd_lock;
    struct fd *fd;
};

// One open of the device.
struct tun_file {
    lock_t lock;                // `tun`
    struct tun *tun;
    struct net_namespace *ns;   // the opener's
};

void tun_retain(struct tun *tun) {
    atomic_fetch_add(&tun->refcount, 1);
}

static void tun_empty_locked(struct tun *tun) {
    struct tun_packet *packet, *tmp;
    list_for_each_entry_safe(&tun->packets, packet, tmp, queue) {
        list_remove(&packet->queue);
        free(packet);
    }
    tun->count = 0;
}

void tun_unref(struct tun *tun) {
    if (atomic_fetch_sub(&tun->refcount, 1) != 1)
        return;
    tun_empty_locked(tun);
    cond_destroy(&tun->readable);
    pthread_mutex_destroy(&tun->lock.m);
    pthread_mutex_destroy(&tun->fd_lock.m);
    free(tun);
}

static struct tun *tun_new(unsigned type) {
    struct tun *tun = calloc(1, sizeof(*tun));
    if (tun == NULL)
        return NULL;
    atomic_init(&tun->refcount, 1);
    tun->type = type;
    lock_init(&tun->lock, "tun\0");
    lock_init(&tun->fd_lock, "tun_fd\0");
    cond_init(&tun->readable);
    list_init(&tun->packets);
    tun->owner = tun->group = (uid_t_) -1;
    tun->sndbuf = INT32_MAX;
    tun->vnet_hdr_len = TUN_VNET_HDR_LEN;
    return tun;
}

// Wake whoever polls the descriptor. With no lock of the tun's held.
static void tun_wake(struct tun *tun, int events) {
    lock(&tun->fd_lock, 0);
    if (tun->fd != NULL)
        poll_wakeup(tun->fd, events);
    unlock(&tun->fd_lock);
}

// Make `fd` the descriptor attached, or none.
static void tun_set_fd(struct tun *tun, struct fd *fd) {
    lock(&tun->fd_lock, 0);
    tun->fd = fd;
    unlock(&tun->fd_lock);
}

// ---- the link's side --------------------------------------------------------

void tun_info(struct tun *tun, struct tun_info *out) {
    lock(&tun->lock, 0);
    *out = (struct tun_info) {
        .flags = tun->type | tun->flags | (tun->persist ? IFF_TUN_PERSIST_ : 0),
        .owner = tun->owner, .group = tun->group,
        .rx_packets = tun->rx_packets, .rx_bytes = tun->rx_bytes,
        .tx_packets = tun->tx_packets, .tx_bytes = tun->tx_bytes,
    };
    unlock(&tun->lock);
}

bool tun_carrier(struct tun *tun) {
    lock(&tun->lock, 0);
    bool carrier = tun->attached && !tun->no_carrier;
    unlock(&tun->lock);
    return carrier;
}

void tun_link_up(struct tun *tun, bool up) {
    lock(&tun->lock, 0);
    bool changed = tun->up != up;
    tun->up = up;
    unlock(&tun->lock);
    if (changed && up)
        tun_wake(tun, POLL_WRITE);
}

void tun_link_gone(struct tun *tun) {
    lock(&tun->lock, 0);
    tun->gone = true;
    tun->up = false;
    tun_empty_locked(tun);
    notify(&tun->readable);
    unlock(&tun->lock);
    tun_wake(tun, POLL_ERR);
    tun_unref(tun);
}

enum tun_sent tun_send(struct tun *tun, const void *data, size_t len) {
    struct tun_packet *packet = malloc(sizeof(*packet) + len);
    if (packet == NULL)
        return TUN_LOST;
    packet->len = len;
    memcpy(packet->data, data, len);
    lock(&tun->lock, 0);
    enum tun_sent sent = !tun->up || !tun->attached ? TUN_LOST : tun->count < TUN_QUEUE_MAX ? TUN_SENT : TUN_FULL;
    if (sent == TUN_FULL)
        tun->refused = true;
    if (sent == TUN_SENT) {
        list_add_tail(&tun->packets, &packet->queue);
        tun->count++;
        notify(&tun->readable);
    }
    unlock(&tun->lock);
    if (sent == TUN_SENT)
        tun_wake(tun, POLL_READ);
    else
        free(packet);
    return sent;
}

// ---- the program's side -----------------------------------------------------

static int tun_open(int UNUSED(major), int UNUSED(minor), struct fd *fd) {
    struct tun_file *file = calloc(1, sizeof(*file));
    if (file == NULL)
        return _ENOMEM;
    lock_init(&file->lock, "tun_file\0");
    file->ns = net_ns_retain(current_net_ns());
    fd->data = file;
    return 0;
}

// What the descriptor is attached to, with a reference; NULL for nothing, and
// for one whose link was deleted.
static struct tun *tun_get(struct fd *fd) {
    struct tun_file *file = fd->data;
    lock(&file->lock, 0);
    struct tun *tun = file->tun;
    if (tun != NULL) {
        lock(&tun->lock, 0);
        bool gone = tun->gone;
        unlock(&tun->lock);
        if (gone)
            tun = NULL;
        else
            tun_retain(tun);
    }
    unlock(&file->lock);
    return tun;
}

// The descriptor lets go of its tun, whose link goes too unless it is to stay.
static void tun_detach(struct tun *tun) {
    tun_set_fd(tun, NULL);
    lock(&tun->lock, 0);
    tun->attached = false;
    bool stays = tun->persist;
    tun_empty_locked(tun);
    unlock(&tun->lock);
    if (!stays)
        net_vif_tun_delete(tun);
    tun_unref(tun);
}

static int tun_close(struct fd *fd) {
    struct tun_file *file = fd->data;
    if (file == NULL)
        return 0;
    if (file->tun != NULL)
        tun_detach(file->tun);
    net_ns_release(file->ns);
    pthread_mutex_destroy(&file->lock.m);
    free(file);
    fd->data = NULL;
    return 0;
}

static uint16_t tun_packet_proto(const struct tun *tun, const struct tun_packet *packet) {
    if (tun->type == IFF_TAP_)
        return packet->len >= TUN_ETH_HLEN ? (uint16_t) (packet->data[12] << 8 | packet->data[13]) : 0;
    return packet->data[0] >> 4 == 6 ? ETH_P_IPV6_ : ETH_P_IP_;
}

static ssize_t tun_read(struct fd *fd, void *buf, size_t bufsize) {
    struct tun *tun = tun_get(fd);
    if (tun == NULL)
        return _EBADFD;
    if (bufsize == 0) {
        tun_unref(tun);
        return 0;
    }
    ssize_t res = 0;
    lock(&tun->lock, 0);
    while (list_empty(&tun->packets)) {
        if (tun->gone)
            res = _EFAULT;
        else if (fd_getflags(fd) & O_NONBLOCK_)
            res = _EAGAIN;
        else if (wait_for_blocked(&tun->readable, &tun->lock, NULL))
            res = _EINTR;
        if (res < 0) {
            unlock(&tun->lock);
            tun_unref(tun);
            return res;
        }
    }
    struct tun_packet *packet = list_first_entry(&tun->packets, struct tun_packet, queue);
    list_remove(&packet->queue);
    tun->count--;
    const unsigned flags = tun->flags;
    const size_t vnet_len = flags & IFF_VNET_HDR_ ? (size_t) tun->vnet_hdr_len : 0;

    // A packet too long for the buffer is cut, and the header says so. One the
    // headers do not even fit before is lost.
    uint8_t *out = buf;
    size_t left = bufsize, total = packet->len + vnet_len;
    if (!(flags & IFF_NO_PI_)) {
        total += 4;
        if (left < 4) {
            res = _EINVAL;
        } else {
            uint16_t strip = left < total ? TUN_PKT_STRIP_ : 0, proto = tun_packet_proto(tun, packet);
            memcpy(out, &strip, 2);
            out[2] = (uint8_t) (proto >> 8);
            out[3] = (uint8_t) proto;
            out += 4;
            left -= 4;
        }
    }
    if (res == 0 && vnet_len != 0) {
        if (left < vnet_len) {
            res = _EINVAL;
        } else {
            memset(out, 0, vnet_len);   // whole, with its checksum
            out += vnet_len;
            left -= vnet_len;
        }
    }
    if (res == 0) {
        memcpy(out, packet->data, packet->len < left ? packet->len : left);
        res = (ssize_t) (total < bufsize ? total : bufsize);
        tun->tx_packets++;
        tun->tx_bytes += packet->len;
    }
    const bool room = tun->refused && tun->count <= TUN_QUEUE_MAX / 2;
    if (room)
        tun->refused = false;
    unlock(&tun->lock);
    free(packet);
    if (room)
        net_stack_room(tun);
    tun_unref(tun);
    return res;
}

// The checksum a virtio header asks for: of all from `start`, put `offset`
// beyond it, over the pseudo-header's sum that is there.
static bool tun_checksum(uint8_t *data, size_t len, size_t start, size_t offset) {
    if (start + offset + 2 > len)
        return false;
    uint32_t sum = 0;
    for (size_t i = start; i < len; i++)
        sum += ((i - start) & 1) ? data[i] : (uint32_t) data[i] << 8;
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    uint16_t folded = (uint16_t) ~sum;
    data[start + offset] = (uint8_t) (folded >> 8);
    data[start + offset + 1] = (uint8_t) folded;
    return true;
}

static ssize_t tun_write(struct fd *fd, const void *buf, size_t bufsize) {
    struct tun *tun = tun_get(fd);
    if (tun == NULL)
        return _EBADFD;
    lock(&tun->lock, 0);
    const unsigned flags = tun->flags;
    const size_t vnet_len = flags & IFF_VNET_HDR_ ? (size_t) tun->vnet_hdr_len : 0;
    const bool up = tun->up;
    unlock(&tun->lock);

    const uint8_t *data = buf;
    size_t len = bufsize;
    ssize_t res = (ssize_t) bufsize;
    uint8_t *summed = NULL;
    if (!(flags & IFF_NO_PI_)) {
        if (len < 4) {
            res = _EINVAL;
            goto out;
        }
        data += 4;
        len -= 4;
    }
    if (vnet_len != 0) {
        // flags, gso_type, hdr_len, gso_size, csum_start, csum_offset. Many
        // segments in one (a gso_type) are taken as the one they came as: the
        // stack has no use for them apart.
        if (len < vnet_len) {
            res = _EINVAL;
            goto out;
        }
        const bool sum = data[0] & VIRTIO_NET_HDR_F_NEEDS_CSUM_;
        const unsigned kind = data[1], type = kind & ~VIRTIO_NET_HDR_GSO_ECN_;
        uint16_t header, size, start, offset;
        memcpy(&header, data + 2, 2);
        memcpy(&size, data + 4, 2);
        memcpy(&start, data + 6, 2);
        memcpy(&offset, data + 8, 2);
        data += vnet_len;
        len -= vnet_len;
        if (header > len || (kind != VIRTIO_NET_HDR_GSO_NONE_ && (size == 0 ||
                    (type != VIRTIO_NET_HDR_GSO_TCPV4_ && type != VIRTIO_NET_HDR_GSO_TCPV6_ && type != VIRTIO_NET_HDR_GSO_UDP_)))) {
            res = _EINVAL;
            goto out;
        }
        if (sum) {
            summed = malloc(len + 1);
            if (summed == NULL) {
                res = _ENOMEM;
                goto out;
            }
            memcpy(summed, data, len);
            data = summed;
            if (!tun_checksum(summed, len, start, offset)) {
                res = _EINVAL;
                goto out;
            }
        }
    }
    if (tun->type == IFF_TAP_ ? len < TUN_ETH_HLEN :
            flags & IFF_NO_PI_ && (len == 0 || (data[0] >> 4 != 4 && data[0] >> 4 != 6))) {
        res = _EINVAL;
        goto out;
    }
    if (!up) {
        res = _EIO;
        goto out;
    }
    lock(&tun->lock, 0);
    tun->rx_packets++;
    tun->rx_bytes += len;
    unlock(&tun->lock);
    if (net_packet_any()) {
        struct net_namespace *ns;
        struct net_vif_info vif;
        if (net_vif_tun_where(tun, &ns, &vif) == 0)
            net_packet_seen(ns, &vif, data, len, false, NULL);
    }
    net_stack_input(tun, data, len);
out:
    free(summed);
    tun_unref(tun);
    return res;
}

// It has no place in it: one read is one packet, whatever the offset.
static ssize_t tun_pread(struct fd *fd, void *buf, size_t bufsize, off_t UNUSED(off)) {
    return tun_read(fd, buf, bufsize);
}

static ssize_t tun_pwrite(struct fd *fd, const void *buf, size_t bufsize, off_t UNUSED(off)) {
    return tun_write(fd, buf, bufsize);
}

static int tun_poll(struct fd *fd) {
    struct tun *tun = tun_get(fd);
    if (tun == NULL)
        return POLL_ERR;
    lock(&tun->lock, 0);
    int events = (list_empty(&tun->packets) ? 0 : POLL_READ) | (tun->up ? POLL_WRITE : 0);
    unlock(&tun->lock);
    tun_unref(tun);
    return events;
}

// ---- ioctls -----------------------------------------------------------------

// The first of struct ifreq, whose size is the guest's.
struct tun_ifreq {
    char name[NET_VIF_NAME_MAX];
    uint16_t value;             // ifr_flags, or ifr_hwaddr's family
    uint8_t mac[6];
};

static size_t tun_ifreq_size(void) {
    return current->abi == GUEST_ABI_I386 ? 32 : 40;
}

static int tun_attach(struct fd *fd, struct tun_ifreq *req) {
    struct tun_file *file = fd->data;
    struct tun *had = tun_get(fd);
    if (had != NULL) {
        tun_unref(had);
        return _EEXIST;
    }
    char name[NET_VIF_NAME_MAX];
    memcpy(name, req->name, sizeof(name));
    name[sizeof(name) - 1] = '\0';
    const unsigned flags = req->value;
    const bool admin = file->ns != NULL ? ns_capable(file->ns->user_ns, CAP_NET_ADMIN_) :
        current_capable(CAP_NET_ADMIN_);

    // One that is there, left by whoever had it.
    struct tun *tun = NULL;
    enum net_vif_kind kind;
    if (name[0] != '\0' && net_vif_tun_find(file->ns, name, &kind, &tun) == 0) {
        int err = 0;
        if (flags & IFF_TUN_EXCL_)
            err = _EBUSY;
        else if (tun == NULL || !(flags & tun->type))
            err = _EINVAL;
        if (err == 0) {
            lock(&tun->lock, 0);
            if (!admin && ((tun->owner != (uid_t_) -1 && tun->owner != current->euid) ||
                        (tun->group != (uid_t_) -1 && !current_in_group(tun->group))))
                err = _EPERM;
            else if (tun->attached)
                err = _EBUSY;
            else if (tun->gone)
                err = _EBADFD;
            else {
                tun->attached = true;
                tun->flags = flags & (IFF_NO_PI_ | IFF_VNET_HDR_);
            }
            unlock(&tun->lock);
        }
        if (err < 0) {
            if (tun != NULL)
                tun_unref(tun);
            return err;
        }
    } else {
        if (!admin)
            return _EPERM;
        if (!(flags & (IFF_TUN_ | IFF_TAP_)))
            return _EINVAL;
        const unsigned type = flags & IFF_TUN_ ? IFF_TUN_ : IFF_TAP_;
        tun = tun_new(type);
        if (tun == NULL)
            return _ENOMEM;
        tun->attached = true;
        tun->flags = flags & (IFF_NO_PI_ | IFF_VNET_HDR_);
        tun_retain(tun);        // the link's
        int err = net_vif_tun_create(file->ns, type == IFF_TUN_ ? NET_VIF_TUN : NET_VIF_TAP, name, tun);
        if (err < 0) {
            tun_unref(tun);
            tun_unref(tun);
            return err;
        }
    }
    // (One whose link was deleted makes room for this one. Another thread may
    // have attached the descriptor in the meantime, and then it is that one's.)
    lock(&file->lock, 0);
    struct tun *old = file->tun;
    bool raced = false;
    if (old != NULL) {
        lock(&old->lock, 0);
        raced = !old->gone;
        unlock(&old->lock);
    }
    if (!raced)
        file->tun = tun;
    unlock(&file->lock);
    if (raced) {
        tun_detach(tun);
        return _EEXIST;
    }
    if (old != NULL)
        tun_detach(old);
    tun_set_fd(tun, fd);
    struct net_vif_info info;
    if (net_vif_tun_info(tun, &info) == 0)
        memcpy(req->name, info.name, sizeof(req->name));
    net_vif_carrier_changed();
    return 0;
}

static ssize_t tun_ioctl_size(int cmd) {
    switch ((dword_t) cmd) {
        case TUNSETIFF_: case TUNGETIFF_: case TUN_SIOCGIFHWADDR_: case TUN_SIOCSIFHWADDR_:
            return (ssize_t) tun_ifreq_size();
        case TUNGETFEATURES_: case TUNGETSNDBUF_: case TUNSETSNDBUF_: case TUNGETVNETHDRSZ_:
        case TUNSETVNETHDRSZ_: case TUNSETVNETLE_: case TUNGETVNETLE_: case TUNSETCARRIER_:
            return sizeof(dword_t);
    }
    // The rest take a number, or are not there: EINVAL, which is this device's
    // own answer to a request it does not know, where others say ENOTTY.
    return 0;
}

static bool tun_offloads_known(dword_t offloads) {
    if (!(offloads & TUN_F_CSUM_))
        return offloads == 0;
    offloads &= ~(TUN_F_CSUM_ | TUN_F_UFO_);
    if (offloads & (TUN_F_TSO4_ | TUN_F_TSO6_))
        offloads &= ~(TUN_F_TSO4_ | TUN_F_TSO6_ | TUN_F_TSO_ECN_);
    return offloads == 0;
}

static int tun_ioctl(struct fd *fd, int cmd, void *arg) {
    struct tun_file *file = fd->data;
    struct tun_ifreq *req = arg;
    int *number = arg;
    if ((dword_t) cmd == TUNGETFEATURES_) {
        *number = TUN_FEATURES_;
        return 0;
    }
    if ((dword_t) cmd == TUNSETIFF_)
        return tun_attach(fd, req);
    struct tun *tun = tun_get(fd);
    if (tun == NULL)
        return _EBADFD;
    const dword_t value = (dword_t) (uintptr_t) arg;
    int err = 0;
    struct net_vif_info info;
    switch ((dword_t) cmd) {
        case TUNGETIFF_:
            memset(req, 0, tun_ifreq_size());
            if (net_vif_tun_info(tun, &info) < 0) {
                err = _EBADFD;
                break;
            }
            memcpy(req->name, info.name, sizeof(req->name));
            req->value = (uint16_t) info.tun.flags;
            break;
        case TUN_SIOCGIFHWADDR_:
            if (net_vif_tun_info(tun, &info) < 0) {
                err = _EBADFD;
                break;
            }
            memset(req, 0, tun_ifreq_size());
            memcpy(req->name, info.name, sizeof(req->name));
            req->value = tun->type == IFF_TAP_ ? ARPHRD_ETHER_ : ARPHRD_NONE_;
            memcpy(req->mac, info.mac, sizeof(req->mac));
            break;
        case TUN_SIOCSIFHWADDR_:
            if (tun->type != IFF_TAP_)
                err = _EOPNOTSUPP;
            else if (req->value != ARPHRD_ETHER_)
                err = _EINVAL;
            else if (req->mac[0] & 1)
                err = _EADDRNOTAVAIL;
            else if (net_vif_tun_info(tun, &info) == 0)
                err = net_vif_change(file->ns, info.index, &(struct net_vif_change) {.up = -1, .mac = req->mac});
            break;
        case TUNSETPERSIST_:
            lock(&tun->lock, 0);
            tun->persist = value != 0;
            unlock(&tun->lock);
            break;
        case TUNSETOWNER_:
        case TUNSETGROUP_: {
            uid_t_ id = (dword_t) cmd == TUNSETOWNER_ ? current_make_kuid(value) :
                user_ns_make_kgid(current_user_ns(), value);
            if (id == (uid_t_) -1) {
                err = _EINVAL;
                break;
            }
            lock(&tun->lock, 0);
            if ((dword_t) cmd == TUNSETOWNER_)
                tun->owner = id;
            else
                tun->group = id;
            unlock(&tun->lock);
            break;
        }
        case TUNSETOFFLOAD_:
            // What the program can take: checksums left to do, and segments
            // not cut up yet. It is given neither, so there is nothing to keep.
            // One that is not known is refused, which is how it is asked for.
            err = tun_offloads_known(value) ? 0 : _EINVAL;
            break;
        case TUNSETNOCSUM_:
        case TUNSETDEBUG_:
            break;
        case TUNSETLINK_:
            // The type may be changed while it is down. (It says nothing here.)
            lock(&tun->lock, 0);
            err = tun->up ? _EBUSY : 0;
            unlock(&tun->lock);
            break;
        case TUNGETSNDBUF_:
            *number = tun->sndbuf;
            break;
        case TUNSETSNDBUF_:
            if (*number <= 0)
                err = _EINVAL;
            else
                tun->sndbuf = *number;
            break;
        case TUNGETVNETHDRSZ_:
            *number = tun->vnet_hdr_len;
            break;
        case TUNSETVNETHDRSZ_:
            if (*number < TUN_VNET_HDR_LEN || *number > 128)
                err = _EINVAL;
            else {
                lock(&tun->lock, 0);
                tun->vnet_hdr_len = *number;
                unlock(&tun->lock);
            }
            break;
        case TUNGETVNETLE_:
            *number = 1;
            break;
        case TUNSETVNETLE_:
            break;
        case TUNSETCARRIER_:
            lock(&tun->lock, 0);
            tun->no_carrier = *number == 0;
            unlock(&tun->lock);
            break;
        default:
            err = _EINVAL;
    }
    tun_unref(tun);
    return err;
}

struct dev_ops tun_dev = {
    .open = tun_open,
    .fd = {
        .read = tun_read,
        .write = tun_write,
        .pread = tun_pread,
        .pwrite = tun_pwrite,
        .poll = tun_poll,
        .ioctl_size = tun_ioctl_size,
        .ioctl = tun_ioctl,
        .close = tun_close,
    },
};

// ---- a saved session ----------------------------------------------------------

void tun_ckpt_get(struct tun *tun, struct tun_saved *out) {
    lock(&tun->lock, 0);
    *out = (struct tun_saved) {
        .type = tun->type, .flags = tun->flags, .persist = tun->persist, .no_carrier = tun->no_carrier,
        .owner = tun->owner, .group = tun->group, .sndbuf = tun->sndbuf, .vnet_hdr_len = tun->vnet_hdr_len,
        .rx_packets = tun->rx_packets, .rx_bytes = tun->rx_bytes,
        .tx_packets = tun->tx_packets, .tx_bytes = tun->tx_bytes,
    };
    unlock(&tun->lock);
}

struct tun *tun_ckpt_new(const struct tun_saved *saved) {
    struct tun *tun = tun_new(saved->type);
    if (tun == NULL)
        return NULL;
    tun->flags = saved->flags;
    tun->persist = saved->persist != 0;
    tun->no_carrier = saved->no_carrier != 0;
    tun->owner = saved->owner;
    tun->group = saved->group;
    tun->sndbuf = saved->sndbuf;
    tun->vnet_hdr_len = saved->vnet_hdr_len;
    tun->rx_packets = saved->rx_packets, tun->rx_bytes = saved->rx_bytes;
    tun->tx_packets = saved->tx_packets, tun->tx_bytes = saved->tx_bytes;
    return tun;
}

bool tun_fd_is(const struct fd *fd) {
    return fd->ops == &tun_dev.fd && fd->data != NULL;
}

int tun_ckpt_index(struct fd *fd) {
    struct tun *tun = tun_get(fd);
    if (tun == NULL)
        return 0;
    struct net_vif_info info;
    int index = net_vif_tun_info(tun, &info) == 0 ? info.index : 0;
    tun_unref(tun);
    return index;
}

struct net_namespace *tun_ckpt_net_ns(struct fd *fd) {
    return ((struct tun_file *) fd->data)->ns;
}
struct net_namespace *tun_ckpt_link_ns(struct fd *fd) {
    struct tun *tun = tun_get(fd);
    struct net_namespace *ns = NULL;
    struct net_vif_info info;
    if (tun == NULL)
        return NULL;
    if (net_vif_tun_where(tun, &ns, &info) < 0)
        ns = NULL;
    tun_unref(tun);
    return ns;
}
void tun_ckpt_set_net_ns(struct fd *fd, struct net_namespace *ns) {
    struct tun_file *file = fd->data;
    struct net_namespace *was = file->ns;
    file->ns = net_ns_retain(ns);
    net_ns_release(was);
}
void tun_ckpt_attach(struct fd *fd, struct net_namespace *ns, int index) {
    struct tun_file *file = fd->data;
    struct net_vif_info info;
    enum net_vif_kind kind;
    struct tun *tun = NULL;
    if (index == 0 || net_vif_get(ns, index, NULL, &info) < 0 ||
            net_vif_tun_find(ns, info.name, &kind, &tun) < 0 || tun == NULL)
        return;
    lock(&tun->lock, 0);
    const bool taken = tun->attached;
    tun->attached = true;
    unlock(&tun->lock);
    if (taken) {
        tun_unref(tun);
        return;
    }
    lock(&file->lock, 0);
    file->tun = tun;
    unlock(&file->lock);
    tun_set_fd(tun, fd);
    net_stack_links_changed();
}
