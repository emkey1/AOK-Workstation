// What a datagram, raw or ping socket is told of what it sent: that nobody has the port,
// or that a router passed it on no further (IP_RECVERR, IPV6_RECVERR and MSG_ERRQUEUE).
//
// A private network namespace's comes from this kernel (net_emul_undelivered). For one
// that leaves by the host there is the message itself, which the host gives to a ping
// socket of fs/net_stack.c's (`ears`): it is matched here with the sockets that asked.
//
// Without the option a socket is told of a final error only, and if it is connected to
// where that came from: the error is the next call's to return. With it, of every one,
// connected or not, and there is a queue of them besides, with what was sent.
//
// Locks: errq_lock comes after all of those that a caller here holds (net_emul's,
// net_main's, the stack's), and before a poll's.

#include <errno.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include "kernel/calls.h"
#include "fs/fd.h"
#include "fs/poll.h"
#include "fs/sock.h"
#include "fs/net_stack.h"
#include "fs/sock/sock_internal.h"
#include "fs/sock/net_emul_far.h"

// (Linux goes by the room there is to receive into.)
#define ERRORS_MAX 256

struct sock_errq {
    struct list links;      // of those that send by the host
    bool listed;
    struct fd *sock;
    _Atomic unsigned count;
    atomic_bool owed;       // the host refused one, which is not in here yet
    struct list errors;
};

static lock_t errq_lock = LOCK_INITIALIZER;
static struct list host_errqs = LIST_INITIALIZER(host_errqs);
static _Atomic unsigned n_host_errqs;

bool sock_errq_any(const struct fd *sock) {
    const struct sock_errq *q = atomic_load(&sock->socket.errq);
    return q != NULL && atomic_load(&q->count) != 0;
}

bool sock_errq_host_wants(void) {
    return atomic_load(&n_host_errqs) != 0;
}

void sock_errq_owes(struct fd *sock) {
    struct sock_errq *q = atomic_load(&sock->socket.errq);
    if (q != NULL && !sock->socket.net_emul && atomic_load(&q->count) == 0)
        atomic_store(&q->owed, true);
}

static void purge_locked(struct sock_errq *q) {
    struct sock_error *one, *tmp;
    list_for_each_entry_safe(&q->errors, one, tmp, links) {
        list_remove(&one->links);
        free(one);
    }
    atomic_store(&q->count, 0);
}

void sock_errq_option(struct fd *sock) {
    const bool on = sock->socket.ip_recverr || sock->socket.ipv6_recverr;
    if (sock->socket.type == SOCK_STREAM_ || (sock->socket.domain != AF_INET_ && sock->socket.domain != AF_INET6_))
        return;
    bool listed = false;
    lock(&errq_lock, 0);
    struct sock_errq *q = atomic_load(&sock->socket.errq);
    if (q == NULL && on && (q = calloc(1, sizeof(*q))) != NULL) {
        q->sock = sock;
        list_init(&q->errors);
        if (!sock->socket.net_emul) {
            q->listed = listed = true;
            list_add(&host_errqs, &q->links);
            atomic_fetch_add(&n_host_errqs, 1);
        }
        atomic_store(&sock->socket.errq, q);
    } else if (q != NULL && !on) {
        purge_locked(q);
    }
    unlock(&errq_lock);
    if (listed)
        net_stack_listen(sock->socket.domain == AF_INET6_);
}

void sock_errq_close(struct fd *sock) {
    lock(&errq_lock, 0);
    struct sock_errq *q = atomic_load(&sock->socket.errq);
    if (q != NULL) {
        atomic_store(&sock->socket.errq, NULL);
        if (q->listed) {
            list_remove(&q->links);
            atomic_fetch_sub(&n_host_errqs, 1);
        }
        purge_locked(q);
    }
    unlock(&errq_lock);
    free(q);
}

static void queue_locked(struct sock_errq *q, bool v6, const uint8_t *dst, uint16_t port, const struct net_said *said) {
    // (A router quotes what fits the smallest packet, and so does this.)
    const size_t most = v6 ? 1184 : 520, len = said->len < most ? said->len : most;
    struct sock_error *one = atomic_load(&q->count) < ERRORS_MAX ? calloc(1, sizeof(*one) + len) : NULL;
    if (one == NULL)
        return;
    one->v6 = v6;
    memcpy(one->dst, dst, v6 ? 16 : 4);
    one->port = port;
    one->said = *said;
    one->said.data = one->data;
    one->said.len = len;
    memcpy(one->data, said->data, len);
    gettimeofday(&one->at, NULL);
    list_add_tail(&q->errors, &one->links);
    atomic_store(&q->owed, false);
    atomic_fetch_add(&q->count, 1);
}

static void told_locked(struct fd *sock, bool v6, const uint8_t *dst, uint16_t port, const struct net_said *said, bool connected, bool by_host) {
    struct sock_errq *q = atomic_load(&sock->socket.errq);
    const bool asked = v6 ? sock->socket.ipv6_recverr : sock->socket.ip_recverr;
    if (q != NULL && asked)
        queue_locked(q, v6, dst, port, said);
    else if (!connected || !said->final)
        return;
    if (!by_host)
        sock->socket.host_connect_error = said->error;
    socket_wait_wake(sock);
    poll_wakeup_for_host(sock, POLL_ERR);
}

void sock_told(struct fd *sock, bool v6, const uint8_t *dst, uint16_t port, const struct net_said *said, bool connected) {
    lock(&errq_lock, 0);
    told_locked(sock, v6, dst, port, said, connected, false);
    unlock(&errq_lock);
}

static bool is_at(const struct sockaddr_storage *addr, bool v6, const uint8_t *dst, uint16_t port) {
    uint8_t bytes[16];
    return net_emul_addr_bytes(addr, bytes) == v6 && memcmp(bytes, dst, v6 ? 16 : 4) == 0 &&
        (addr->ss_family == AF_INET6 ? ((const struct sockaddr_in6 *) addr)->sin6_port : ((const struct sockaddr_in *) addr)->sin_port) == port;
}

void sock_errq_heard(bool v6, uint8_t protocol, uint16_t sport, const uint8_t *dst, uint16_t dport, const struct net_said *said) {
    if (!sock_errq_host_wants())
        return;
    const bool udp = protocol == IPPROTO_UDP;
    struct sock_errq *q;
    lock(&errq_lock, 0);
    list_for_each_entry(&host_errqs, q, links) {
        struct fd *sock = q->sock;
        if (sock_is_icmp(sock) == udp || (!udp && (sock->socket.domain == AF_INET6_) != v6))
            continue;
        struct sockaddr_storage addr;
        socklen_t len = sizeof(addr);
        bool connected = false;
        if (udp) {
            if (getsockname(sock->real_fd, (struct sockaddr *) &addr, &len) < 0 ||
                    (addr.ss_family == AF_INET6 ? ((struct sockaddr_in6 *) &addr)->sin6_port : ((struct sockaddr_in *) &addr)->sin_port) != sport)
                continue;
            len = sizeof(addr);
            connected = getpeername(sock->real_fd, (struct sockaddr *) &addr, &len) == 0;
            if (connected && !is_at(&addr, v6, dst, dport))
                continue;
        } else if (sock->socket.type == SOCK_DGRAM_ && atomic_load(&sock->socket.ping_id) != sport) {
            continue;
        }
        // (That nobody has the port the host tells a connected one itself.)
        told_locked(sock, v6, dst, udp ? dport : 0, said, connected, connected && said->error == ECONNREFUSED);
    }
    unlock(&errq_lock);
}

// The host has its own word on a connected socket, which is not to be said twice.
static void host_error_drop(struct fd *sock) {
    int error;
    socklen_t len = sizeof(error);
    if (!sock->socket.net_emul)
        (void) getsockopt(sock->real_fd, SOL_SOCKET, SO_ERROR, &error, &len);
}

int sock_errq_pending(struct fd *sock) {
    if (atomic_load(&sock->socket.errq) == NULL)
        return 0;
    if (!sock->socket.net_emul)
        net_stack_hear();
    const int err = sock_take_pending_error(sock);
    if (err != 0)
        host_error_drop(sock);
    return err;
}

struct sock_error *sock_errq_take(struct fd *sock) {
    struct sock_errq *q = atomic_load(&sock->socket.errq);
    if (q == NULL)
        return NULL;
    if (!sock->socket.net_emul) {
        // (A connected socket is told by the host itself, a moment before we hear of it.)
        net_stack_hear();
        if (sock->socket.host_connect_error == ECONNREFUSED)
            sock_errq_owes(sock);
        for (int i = 0; i < 1000 && !sock_errq_any(sock) && atomic_load(&q->owed); i++) {
            (void) usleep(250);
            net_stack_hear();
        }
        atomic_store(&q->owed, false);
    }
    struct sock_error *one = NULL;
    lock(&errq_lock, 0);
    q = atomic_load(&sock->socket.errq);
    if (q != NULL && !list_empty(&q->errors)) {
        one = list_first_entry(&q->errors, struct sock_error, links);
        list_remove(&one->links);
        // (The next one's is what a call is told now.)
        if (atomic_fetch_sub(&q->count, 1) == 1) {
            sock->socket.host_connect_error = 0;
            host_error_drop(sock);
        } else {
            sock->socket.host_connect_error = list_first_entry(&q->errors, struct sock_error, links)->said.error;
        }
    }
    unlock(&errq_lock);
    return one;
}

ssize_t sock_error_read(const struct fd *sock, const struct sock_error *one, struct msghdr *msg) {
    size_t left = one->said.len;
    const uint8_t *from = one->data;
    for (int i = 0; i < (int) msg->msg_iovlen && left != 0; i++) {
        const size_t part = msg->msg_iov[i].iov_len < left ? msg->msg_iov[i].iov_len : left;
        memcpy(msg->msg_iov[i].iov_base, from, part);
        from += part;
        left -= part;
    }
    msg->msg_flags = left != 0 ? MSG_TRUNC : 0;
    msg->msg_controllen = 0;
    struct sockaddr_storage addr;
    uint_t len;
    inet_write_addr(sock->socket.domain, &addr, &len, one->v6, one->dst, one->port);
    if (msg->msg_name != NULL) {
        memcpy(msg->msg_name, &addr, msg->msg_namelen < len ? msg->msg_namelen : len);
        msg->msg_namelen = len;
    }
    return (ssize_t) (one->said.len - left);
}

unsigned sock_error_say(const struct fd *sock, const struct sock_error *one, uint8_t out[48]) {
    const struct net_said *said = &one->said;
    const struct sock_extended_err_ err = {
        .ee_errno = (uint32_t) -err_map(said->error),
        .ee_origin = one->v6 ? SO_EE_ORIGIN_ICMP6_ : SO_EE_ORIGIN_ICMP_,
        .ee_type = said->type,
        .ee_code = said->code,
        .ee_info = said->info,
    };
    memset(out, 0, 48);
    memcpy(out, &err, sizeof(err));
    uint8_t *who = out + sizeof(err);
    const uint16_t family = (uint16_t) sock->socket.domain;
    memcpy(who, &family, 2);
    if (sock->socket.domain == AF_INET_) {
        memcpy(who + 4, said->teller, 4);
        return sizeof(err) + 16;
    }
    if (one->v6) {
        memcpy(who + 8, said->teller, 16);
    } else {
        who[18] = who[19] = 0xff;
        memcpy(who + 20, said->teller, 4);
    }
    return sizeof(err) + 28;
}
