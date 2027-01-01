#include <limits.h>
#include "fs/fasync.h"
#include "fs/sock/sock_internal.h"
#include "fs/net_packet.h"
#include "fs/net_fwd.h"
#include "fs/net_stack.h"

#ifndef IOV_MAX
#define IOV_MAX 1024 // glibc only exposes IOV_MAX under _XOPEN_SOURCE
#endif

struct unix_inflight_user {
    uid_t_ uid;
    unsigned long count;
    struct unix_inflight_user *next;
};
#define UNIX_INFLIGHT_BUCKETS 32
static struct unix_inflight_user *unix_inflight_users[UNIX_INFLIGHT_BUCKETS];
static lock_t unix_inflight_lock = LOCK_INITIALIZER;

// Charge the parcel to the caller; false, with nothing charged, when the
// caller already has more in flight than it may.
static bool unix_inflight_charge(struct scm *scm) {
    uid_t_ uid = current->uid;
    rlim_t_ limit = rlimit(RLIMIT_NOFILE_);
    bool exempt = current_capable(CAP_SYS_RESOURCE_) || current_capable(CAP_SYS_ADMIN_);
    struct unix_inflight_user **bucket = &unix_inflight_users[uid % UNIX_INFLIGHT_BUCKETS];
    lock(&unix_inflight_lock, 0);
    struct unix_inflight_user *user = *bucket;
    while (user != NULL && user->uid != uid)
        user = user->next;
    if (user != NULL && user->count > limit && !exempt) {
        unlock(&unix_inflight_lock);
        return false;
    }
    if (user == NULL) {
        user = calloc(1, sizeof(*user));
        if (user == NULL) {
            // uncounted rather than refused: nothing is released for it either
            unlock(&unix_inflight_lock);
            return true;
        }
        user->uid = uid;
        user->next = *bucket;
        *bucket = user;
    }
    user->count += scm->num_fds;
    scm->inflight = scm->num_fds;
    scm->inflight_uid = uid;
    unlock(&unix_inflight_lock);
    return true;
}

static void unix_inflight_release(struct scm *scm) {
    if (scm->inflight == 0)
        return;
    struct unix_inflight_user **link = &unix_inflight_users[scm->inflight_uid % UNIX_INFLIGHT_BUCKETS];
    lock(&unix_inflight_lock, 0);
    for (; *link != NULL; link = &(*link)->next) {
        struct unix_inflight_user *user = *link;
        if (user->uid != scm->inflight_uid)
            continue;
        user->count = user->count > scm->inflight ? user->count - scm->inflight : 0;
        if (user->count == 0) {
            *link = user->next;
            free(user);
        }
        break;
    }
    unlock(&unix_inflight_lock);
    scm->inflight = 0;
}

void scm_free(struct scm *scm) {
    unix_inflight_release(scm);
    for (unsigned i = 0; i < scm->num_fds; i++)
        fd_close(scm->fds[i]);
    free(scm);
}

// ---- unix DGRAM SCM_RIGHTS registry ----
//
// Parcels of guest fds in flight on unix DGRAM sockets, keyed by the random
// cookie carried in the datagram's unix_dgram_cred_hdr (see that struct's
// comment). The sender registers, the receiver takes on the real (non-PEEK)
// read. A datagram that is dropped, discarded via plain read()/recvfrom(),
// or truncated never takes its parcel, so entries also expire: anything
// older than UNIX_DGRAM_SCM_TTL_SECS is released on the next registry
// operation (fd refs dropped via scm_free). In-emulator dgram delivery is
// effectively instant, so the TTL only bounds the leak from genuinely lost
// datagrams.
struct unix_dgram_scm {
    uint64_t cookie;
    struct scm *scm;
    time_t added;
    // A SEQPACKET message's parcel: it waits as long as its message does,
    // which on a connection nobody is reading yet can be any time at all, so
    // it never expires. The receiving socket's close releases it instead
    // (unix_seqpacket_discard_queue).
    bool keep;
    struct list list;
};
#define UNIX_DGRAM_SCM_TTL_SECS 60
static lock_t unix_dgram_scm_lock = LOCK_INITIALIZER;
static struct list unix_dgram_scms = LIST_INITIALIZER(unix_dgram_scms);

static void unix_dgram_scm_gc_locked(void) {
    time_t now = time(NULL);
    struct unix_dgram_scm *entry, *tmp;
    list_for_each_entry_safe(&unix_dgram_scms, entry, tmp, list) {
        if (entry->keep || now - entry->added < UNIX_DGRAM_SCM_TTL_SECS)
            continue;
        list_remove(&entry->list);
        scm_free(entry->scm);
        free(entry);
    }
}

// Takes ownership of `scm` on success; returns its cookie (never 0), or 0
// on allocation failure (caller keeps ownership). `keep`: see the field.
static uint64_t unix_dgram_scm_register(struct scm *scm, bool keep) {
    struct unix_dgram_scm *entry = malloc(sizeof(*entry));
    if (entry == NULL)
        return 0;
    lock(&unix_dgram_scm_lock, 0);
    unix_dgram_scm_gc_locked();
    do {
        arc4random_buf(&entry->cookie, sizeof(entry->cookie));
    } while (entry->cookie == 0);
    entry->scm = scm;
    entry->added = time(NULL);
    entry->keep = keep;
    list_add_tail(&unix_dgram_scms, &entry->list);
    uint64_t cookie = entry->cookie;
    unlock(&unix_dgram_scm_lock);
    return cookie;
}

// What a MSG_PEEK sees of the parcel for `cookie`: a copy, whose descriptors are
// other references to the same files. The parcel stays for the read.
static struct scm *unix_dgram_scm_copy(uint64_t cookie) {
    struct scm *copy = NULL;
    lock(&unix_dgram_scm_lock, 0);
    struct unix_dgram_scm *entry;
    list_for_each_entry(&unix_dgram_scms, entry, list) {
        if (cookie == 0 || entry->cookie != cookie)
            continue;
        copy = malloc(sizeof(*copy) + entry->scm->num_fds * sizeof(struct fd *));
        if (copy == NULL)
            break;
        *copy = (struct scm) {.num_fds = entry->scm->num_fds};
        for (unsigned i = 0; i < copy->num_fds; i++)
            copy->fds[i] = fd_retain(entry->scm->fds[i]);
        break;
    }
    unlock(&unix_dgram_scm_lock);
    return copy;
}

// Removes and returns the parcel for `cookie` (caller owns it and must
// scm_free after use), or NULL if it was never registered or already
// taken/expired.
struct scm *unix_dgram_scm_take(uint64_t cookie) {
    if (cookie == 0)
        return NULL;
    struct scm *scm = NULL;
    lock(&unix_dgram_scm_lock, 0);
    unix_dgram_scm_gc_locked();
    struct unix_dgram_scm *entry;
    list_for_each_entry(&unix_dgram_scms, entry, list) {
        if (entry->cookie == cookie) {
            list_remove(&entry->list);
            scm = entry->scm;
            free(entry);
            break;
        }
    }
    unlock(&unix_dgram_scm_lock);
    return scm;
}

struct guest_msghdr_marshaled {
    guest_addr_t msg_name;
    uint_t msg_namelen;
    guest_addr_t msg_iov;
    uint_t msg_iovlen;
    guest_addr_t msg_control;
    uint_t msg_controllen;
    int_t msg_flags;
    bool no_iov;        // the guest gave none, and msg_iovlen counts the empty one given it
};


static size_t guest_mmsghdr_size(enum guest_abi abi) {
    return abi == GUEST_ABI_AMD64 ? sizeof(struct amd64_mmsghdr_) : sizeof(struct i386_mmsghdr_);
}

static size_t guest_mmsghdr_len_offset(enum guest_abi abi) {
    return abi == GUEST_ABI_AMD64 ? offsetof(struct amd64_mmsghdr_, len) : offsetof(struct i386_mmsghdr_, len);
}

// By the caller's address space, not by the layout of its msghdr, which is
// amd64's for every 64-bit guest.
static bool guest_msghdr_addr_valid(qword_t addr) {
    return guest_abi_addr_valid(current->abi, addr);
}

static int read_guest_msghdr(guest_addr_t msghdr_addr, enum guest_abi abi, struct guest_msghdr_marshaled *msg) {
    if (abi == GUEST_ABI_AMD64) {
        struct amd64_msghdr_ raw;
        if (user_read(msghdr_addr, &raw, sizeof(raw)))
            return _EFAULT;
        if (!guest_msghdr_addr_valid(raw.msg_name) ||
                !guest_msghdr_addr_valid(raw.msg_iov) ||
                !guest_msghdr_addr_valid(raw.msg_control))
            return _EFAULT;
        if (raw.msg_name != 0 && (sdword_t) raw.msg_namelen < 0)
            return _EINVAL;
        if (raw.msg_iovlen > IOV_MAX)
            return _EMSGSIZE;
        if (raw.msg_controllen > UINT32_MAX)
            return _EINVAL;
        *msg = (struct guest_msghdr_marshaled) {
            .msg_name = raw.msg_name,
            .msg_namelen = raw.msg_namelen,
            .msg_iov = raw.msg_iov,
            .msg_iovlen = (uint_t) raw.msg_iovlen,
            .msg_control = raw.msg_control,
            .msg_controllen = (uint_t) raw.msg_controllen,
            .msg_flags = raw.msg_flags,
        };
        return 0;
    }

    struct i386_msghdr_ raw;
    if (user_read(msghdr_addr, &raw, sizeof(raw)))
        return _EFAULT;
    if (raw.msg_name != 0 && (sdword_t) raw.msg_namelen < 0)
        return _EINVAL;
    if (raw.msg_iovlen > IOV_MAX)
        return _EMSGSIZE;
    *msg = (struct guest_msghdr_marshaled) {
        .msg_name = raw.msg_name,
        .msg_namelen = raw.msg_namelen,
        .msg_iov = raw.msg_iov,
        .msg_iovlen = raw.msg_iovlen,
        .msg_control = raw.msg_control,
        .msg_controllen = raw.msg_controllen,
        .msg_flags = raw.msg_flags,
    };
    return 0;
}

static int write_guest_msghdr(guest_addr_t msghdr_addr, enum guest_abi abi, const struct guest_msghdr_marshaled *msg) {
    if (abi == GUEST_ABI_AMD64) {
        struct amd64_msghdr_ raw = {
            .msg_name = msg->msg_name,
            .msg_namelen = msg->msg_namelen,
            .msg_iov = msg->msg_iov,
            .msg_iovlen = msg->no_iov ? 0 : msg->msg_iovlen,
            .msg_control = msg->msg_control,
            .msg_controllen = msg->msg_controllen,
            .msg_flags = msg->msg_flags,
        };
        return user_write(msghdr_addr, &raw, sizeof(raw)) ? _EFAULT : 0;
    }

    struct i386_msghdr_ raw = {
        .msg_name = msg->msg_name,
        .msg_namelen = msg->msg_namelen,
        .msg_iov = msg->msg_iov,
        .msg_iovlen = msg->no_iov ? 0 : msg->msg_iovlen,
        .msg_control = msg->msg_control,
        .msg_controllen = msg->msg_controllen,
        .msg_flags = msg->msg_flags,
    };
    return user_write(msghdr_addr, &raw, sizeof(raw)) ? _EFAULT : 0;
}

// A message may have no buffers at all, as when pasta looks who has sent it one
// before it says where the rest is to go. Darwin has EMSGSIZE for that, so it is
// one buffer with no room.
static struct guest_iovec_ *read_guest_iovecs(struct guest_msghdr_marshaled *msg, enum guest_abi abi) {
    if (msg->msg_iovlen != 0)
        return user_read_iovecs_abi(current, abi, msg->msg_iov, msg->msg_iovlen);
    struct guest_iovec_ *none = calloc(1, sizeof(*none));
    if (none == NULL)
        return ERR_PTR(_ENOMEM);
    msg->msg_iovlen = 1;
    msg->no_iov = true;
    return none;
}

size_t guest_cmsg_hdr_size(enum guest_abi abi) {
    return abi == GUEST_ABI_AMD64 ? sizeof(struct amd64_cmsghdr_) : sizeof(struct i386_cmsghdr_);
}

static size_t guest_cmsg_space(enum guest_abi abi, size_t data_len) {
    size_t align = guest_abi_desc(abi).word_size;
    size_t cmsg_len = guest_cmsg_hdr_size(abi) + data_len;
    return (cmsg_len + align - 1) & ~(align - 1);
}

bool guest_cmsg_parse(enum guest_abi abi, const uint8_t *buffer, size_t capacity,
        size_t *offset, struct guest_cmsghdr_marshaled *cmsg, const uint8_t **data,
        size_t *data_len) {
    size_t hdr_size = guest_cmsg_hdr_size(abi);
    if (*offset + hdr_size > capacity)
        return false;

    size_t len;
    if (abi == GUEST_ABI_AMD64) {
        struct amd64_cmsghdr_ raw;
        memcpy(&raw, buffer + *offset, sizeof(raw));
        len = raw.len;
        cmsg->level = raw.level;
        cmsg->type = raw.type;
    } else {
        struct i386_cmsghdr_ raw;
        memcpy(&raw, buffer + *offset, sizeof(raw));
        len = raw.len;
        cmsg->level = raw.level;
        cmsg->type = raw.type;
    }

    if (len < hdr_size)
        return false;
    // Linux permits the last cmsg to end unpadded at exactly cmsg_len
    // (libwayland sends msg_controllen = CMSG_LEN, not CMSG_SPACE, so a
    // single-fd SCM_RIGHTS is 4 bytes short of the aligned size). Bounds-check
    // the unpadded length; the aligned advance may step past capacity, which
    // just terminates the caller's loop.
    if (*offset + len > capacity)
        return false;

    cmsg->len = len;
    *data = buffer + *offset + hdr_size;
    *data_len = len - hdr_size;
    *offset += guest_cmsg_space(abi, len - hdr_size);
    return true;
}

static bool guest_cmsg_append(enum guest_abi abi, uint8_t *buffer, size_t capacity, size_t *used,
        int_t level, int_t type, const void *data, size_t data_len) {
    size_t hdr_size = guest_cmsg_hdr_size(abi);
    size_t cmsg_len = hdr_size + data_len;
    size_t cmsg_space = guest_cmsg_space(abi, data_len);
    if (*used + cmsg_space > capacity)
        return false;

    if (abi == GUEST_ABI_AMD64) {
        struct amd64_cmsghdr_ raw = {
            .len = cmsg_len,
            .level = level,
            .type = type,
        };
        memcpy(buffer + *used, &raw, sizeof(raw));
    } else {
        struct i386_cmsghdr_ raw = {
            .len = cmsg_len,
            .level = level,
            .type = type,
        };
        memcpy(buffer + *used, &raw, sizeof(raw));
    }
    memcpy(buffer + *used + hdr_size, data, data_len);
    memset(buffer + *used + cmsg_len, 0, cmsg_space - cmsg_len);
    *used += cmsg_space;
    return true;
}

static struct cmsghdr *host_cmsg_first(struct msghdr *msg) {
    if (msg->msg_control == NULL || msg->msg_controllen < sizeof(struct cmsghdr))
        return NULL;
    struct cmsghdr *cmsg = (struct cmsghdr *) msg->msg_control;
    if (cmsg->cmsg_len < CMSG_LEN(0) || cmsg->cmsg_len > msg->msg_controllen)
        return NULL;
    return cmsg;
}

static struct cmsghdr *host_cmsg_next(struct msghdr *msg, struct cmsghdr *cmsg) {
    if (msg->msg_control == NULL || cmsg == NULL)
        return NULL;
    uint8_t *base = (uint8_t *) msg->msg_control;
    uint8_t *end = base + msg->msg_controllen;
    uint8_t *cur = (uint8_t *) cmsg;
    if (cur < base || cur + sizeof(struct cmsghdr) > end)
        return NULL;
    if (cmsg->cmsg_len < CMSG_LEN(0))
        return NULL;
    size_t data_len = cmsg->cmsg_len - CMSG_LEN(0);
    size_t step = CMSG_SPACE(data_len);
    if (step == 0)
        return NULL;
    uint8_t *next = cur + step;
    if (next + sizeof(struct cmsghdr) > end)
        return NULL;
    struct cmsghdr *next_cmsg = (struct cmsghdr *) next;
    if (next_cmsg->cmsg_len < CMSG_LEN(0) || next + next_cmsg->cmsg_len > end)
        return NULL;
    return next_cmsg;
}

static int sock_cmsg_level_to_fake(int level) {
    if (level == SOL_SOCKET)
        return SOL_SOCKET_;
    return level;
}

static int sock_cmsg_type_to_fake(int level, int type) {
    if (level == IPPROTO_IP) {
        switch (type) {
            case IP_TTL: return IP_TTL_;
            case IP_RECVTTL: return IP_TTL_;
            case IP_TOS: return IP_TOS_;
#if defined(__APPLE__)
            case IP_RECVTOS: return IP_TOS_; // what one arrives as there
#endif
            case IP_RECVERR_: return IP_RECVERR_;
#ifdef IP_PKTINFO
            // Darwin numbers this 26; Linux delivers it as cmsg type 8
            // (IP_PKTINFO_). Identical 12-byte in_pktinfo payload, no
            // payload translation needed.
            case IP_PKTINFO: return IP_PKTINFO_;
#endif
        }
    } else if (level == IPPROTO_IPV6) {
        switch (type) {
            case IPV6_HOPLIMIT: return IPV6_HOPLIMIT_;
            case IPV6_TCLASS: return IPV6_TCLASS_;
            case IPV6_RECVERR_: return IPV6_RECVERR_;
#if defined(__APPLE__)
            // What IPV6_RECVPKTINFO (set by value, 61: see fs/sock.h) delivers:
            // Darwin's RFC 3542 IPV6_PKTINFO, 46, hidden behind
            // __APPLE_USE_RFC_3542 like the option. Linux's is 50. The same
            // 20-byte in6_pktinfo either way. It was dropped, so an IPv6 server
            // that asked where a datagram was addressed -- chronyd's [::1]:323
            // -- never heard.
            case 46: return 50;
#endif
        }
    }
    return -1;
}

static bool sock_cmsg_translate_payload(int level, int type, const void *data, size_t data_len,
        const void **fake_data, size_t *fake_data_len, int *fake_level, int *fake_type,
        uint8_t *scratch, size_t scratch_cap) {
    *fake_level = sock_cmsg_level_to_fake(level);
    *fake_type = sock_cmsg_type_to_fake(level, type);
    if (*fake_type < 0)
        return false;

    *fake_data = data;
    *fake_data_len = data_len;

    if (level == IPPROTO_IP && type == IP_RECVTTL) {
        if (data_len < sizeof(uint8_t))
            return false;
        if (scratch_cap < sizeof(int))
            return false;
        *(int *) scratch = *(const uint8_t *) data;
        *fake_data = scratch;
        *fake_data_len = sizeof(int);
        return true;
    }

#ifdef IP_PKTINFO
    if (level == IPPROTO_IP && type == IP_PKTINFO && data_len == 12 && scratch_cap >= 12) {
        // The interface, the address to answer from, and the one it was sent
        // to. The host leaves the second empty; when it was sent to an address
        // of ours, that is the one.
        memcpy(scratch, data, 12);
        uint32_t from, to;
        memcpy(&from, scratch + 4, 4);
        memcpy(&to, scratch + 8, 4);
        if (from == 0 && to != INADDR_BROADCAST && !IN_MULTICAST(ntohl(to)))
            memcpy(scratch + 4, &to, 4);
        *fake_data = scratch;
        return true;
    }
#endif

    if (level == IPPROTO_IPV6 && type == IPV6_RECVERR_) {
        size_t need = sizeof(struct sock_extended_err_) + sizeof(struct sockaddr_in6_);
        if (data_len < sizeof(struct sock_extended_err_) + sizeof(struct sockaddr_in6))
            return false;
        if (scratch_cap < need)
            return false;

        struct sock_extended_err_ *guest_err = (struct sock_extended_err_ *) scratch;
        memcpy(guest_err, data, sizeof(*guest_err));

        const struct sockaddr_in6 *host_offender =
            (const struct sockaddr_in6 *) ((const uint8_t *) data + sizeof(*guest_err));
        struct sockaddr_in6_ *guest_offender =
            (struct sockaddr_in6_ *) (scratch + sizeof(*guest_err));
        memset(guest_offender, 0, sizeof(*guest_offender));
        guest_offender->sin6_family = AF_INET6_;
        guest_offender->sin6_port = host_offender->sin6_port;
        guest_offender->sin6_flowinfo = host_offender->sin6_flowinfo;
        guest_offender->sin6_addr = host_offender->sin6_addr;
        guest_offender->sin6_scope_id = host_offender->sin6_scope_id;

        *fake_data = scratch;
        *fake_data_len = need;
    }
    return true;
}

static void free_msghdr_iov(struct iovec *iov, size_t iovlen) {
    if (iov == NULL)
        return;
    for (size_t i = 0; i < iovlen; i++)
        free(iov[i].iov_base);
    free(iov);
}

bool unix_socket_get_peer_cred(struct fd *sock, struct ucred_ *cred) {
    bool have_cred = false;
    lock(&peer_lock, 0);
    if (sock->socket.unix_peer_cred_valid) {
        *cred = sock->socket.unix_peer_cred;
        have_cred = true;
    } else if (sock->socket.unix_peer != NULL) {
        *cred = sock->socket.unix_peer->socket.unix_cred;
        have_cred = true;
    }
    unlock(&peer_lock);
    return have_cred;
}

// sendmsg's first look at an AF_LOCAL message's control data: how many
// descriptors SCM_RIGHTS passes, and the SCM_CREDENTIALS asked for, checked.
// 0, or the error that refuses the message: EINVAL for anything malformed or
// any other kind of message, or more than 253 descriptors.
static int sendmsg_scm_count(enum guest_abi abi, const uint8_t *msg_control, size_t controllen,
        unsigned *num_fds_out, struct ucred_ *sent_cred, bool *have_sent_cred) {
    unsigned num_fds = 0;
    size_t cmsg_off = 0;
    while (cmsg_off < controllen) {
        struct guest_cmsghdr_marshaled cmsg;
        const uint8_t *cmsg_data;
        size_t data_len;
        if (!guest_cmsg_parse(abi, msg_control, controllen, &cmsg_off, &cmsg, &cmsg_data, &data_len))
            return _EINVAL;
        if (cmsg.level != SOL_SOCKET_)
            continue;
        if (cmsg.type == SCM_RIGHTS_) {
            if (data_len % sizeof(fd_t) != 0)
                return _EINVAL;
            num_fds += data_len / sizeof(fd_t);
        } else if (cmsg.type == SCM_CREDENTIALS_) {
            if (data_len != UCRED_SIZE)
                return _EINVAL;
            struct ucred_ cred = {0};
            memcpy(&cred, cmsg_data, UCRED_SIZE);
            int err = scm_check_creds(&cred, sent_cred);
            if (err < 0)
                return err;
            *have_sent_cred = true;
        } else {
            return _EINVAL;
        }
    }
    if (num_fds > 253) // *magic*
        return _EINVAL;
    *num_fds_out = num_fds;
    return 0;
}

// The descriptors SCM_RIGHTS names, each held, into `scm`, which has room for
// all of them. A number that names no open descriptor is EBADF, with
// scm->num_fds cut to the ones held; a malformed message is EINVAL.
static int sendmsg_scm_collect(enum guest_abi abi, const uint8_t *msg_control, size_t controllen,
        struct scm *scm) {
    unsigned fd_i = 0;
    size_t cmsg_off = 0;
    while (cmsg_off < controllen) {
        struct guest_cmsghdr_marshaled cmsg;
        const uint8_t *cmsg_data;
        size_t data_len;
        if (!guest_cmsg_parse(abi, msg_control, controllen, &cmsg_off, &cmsg, &cmsg_data, &data_len))
            return _EINVAL;
        if (cmsg.level != SOL_SOCKET_ || cmsg.type != SCM_RIGHTS_)
            continue;
        const fd_t *fds = (const fd_t *) cmsg_data;
        for (unsigned i = 0; i < data_len / sizeof(fd_t); i++) {
            STRACE(" sending fd %d", fds[i]);
            // A number that names no open descriptor is EBADF and
            // nothing is sent, as Linux's scm_fp_copy has it. (It
            // was a NULL handed to fd_retain: the emulator's own
            // crash, for any guest that passed a closed descriptor
            // or the -1 a failed open had just given it.)
            struct fd *passed = f_get_retain(fds[i]);
            if (passed == NULL) {
                scm->num_fds = fd_i; // only these are held
                return _EBADF;
            }
            scm->fds[fd_i++] = passed;
        }
    }
    return 0;
}

// A stream's parcel of descriptors, queued on the RECEIVING fd -- or, before
// the server's accept() has made one, with the connect side's cookie, to
// land on the accepted socket when unix_socket_finish_peer() links the two.
// Linux allows fd passing from the moment connect() returns, and a client
// that connects and immediately passes an fd (Wayland, D-Bus) used to get
// EPIPE here. EPIPE when there is neither. `real_controllen` is only logged.
static int sendmsg_scm_queue_stream(struct fd *sock, struct scm *scm, unsigned num_fds,
        size_t real_controllen) {
    // unix_token_lock nests OUTSIDE peer_lock.
    lock(&unix_token_lock, 0);
    lock(&peer_lock, 0);
    struct fd *peer = sock->socket.unix_peer;
    if (peer != NULL) {
        printk("INFO: scm-send pid=%d num_fds=%u sock_real=%d peer_real=%d real_ctrl_len=%zu\n",
               current ? current->pid : -1, num_fds, sock->real_fd, peer->real_fd,
               real_controllen);
        lock(&peer->lock, 0);
        list_add_tail(&peer->socket.unix_scm, &scm->queue);
        unlock(&peer->lock);
    } else if (unix_token_queue_scm_locked(sock, scm)) {
        printk("INFO: scm-send pid=%d num_fds=%u sock_real=%d peer_real=pending real_ctrl_len=%zu\n",
               current ? current->pid : -1, num_fds, sock->real_fd,
               real_controllen);
    } else {
        printk("INFO: scm-send pid=%d EPIPE: unix_peer is NULL on sock real_fd=%d\n",
               current ? current->pid : -1, sock->real_fd);
        unlock(&peer_lock);
        unlock(&unix_token_lock);
        return _EPIPE;
    }
    unlock(&peer_lock);
    unlock(&unix_token_lock);
    return 0;
}

// The link that a message's packet information has it leave by, or 0.
static int sendmsg_link(enum guest_abi abi, const struct guest_msghdr_marshaled *msg) {
    uint8_t control[256];
    size_t at = 0, len = msg->msg_controllen < sizeof(control) ? msg->msg_controllen : sizeof(control);
    struct guest_cmsghdr_marshaled cmsg;
    const uint8_t *data;
    size_t data_len;
    int32_t link = 0;
    if (msg->msg_control == 0 || len == 0 || user_read(msg->msg_control, control, len))
        return 0;
    while (at < len && guest_cmsg_parse(abi, control, len, &at, &cmsg, &data, &data_len)) {
        if (cmsg.level == IPPROTO_IP && cmsg.type == IP_PKTINFO_ && data_len >= 12)
            memcpy(&link, data, sizeof(link));
        else if (cmsg.level == IPPROTO_IPV6 && cmsg.type == 50 /* IPV6_PKTINFO */ && data_len >= 20)
            memcpy(&link, data + 16, sizeof(link));
    }
    return link;
}

static int_t sys_sendmsg_guest_abi(fd_t sock_fd, guest_addr_t msghdr_addr, int_t flags,
        enum guest_abi abi) {
    int err;
    STRACE("sendmsg(%d, %#llx, %d)", sock_fd, (unsigned long long) msghdr_addr, flags);
    int_t sock_err;
    struct fd *sock = sock_getfd(sock_fd, &sock_err);
    if (sock == NULL)
        return sock_err;

    struct msghdr msg = {};
    struct guest_msghdr_marshaled msg_fake;
    err = read_guest_msghdr(msghdr_addr, abi, &msg_fake);
    if (err < 0)
        return err;

    // msg_name. A SEQPACKET send ignores one, as Linux's does: the socket
    // is connected, and the message goes to its peer.
    struct sockaddr_max_ msg_name;
    if (msg_fake.msg_name != 0 && sock->socket.domain == PF_PACKET_) {
        int err = sock_addr_refused(sock, msg_fake.msg_name, msg_fake.msg_namelen, true);
        if (err < 0)
            return err;
        _Static_assert(sizeof(msg_name) >= sizeof(struct sockaddr_ll_), "room for one");
        const size_t most = msg_fake.msg_namelen < sizeof(msg_name) ? msg_fake.msg_namelen : sizeof(msg_name);
        if (user_read(msg_fake.msg_name, &msg_name, most))
            return _EFAULT;
        msg.msg_name = &msg_name;
        msg.msg_namelen = msg_fake.msg_namelen;
    } else if (msg_fake.msg_name != 0 && inet_stream_ignores_dest(sock)) {
        // (read, all the same: see sys_sendto_common)
        int err = sock_addr_readable(msg_fake.msg_name, msg_fake.msg_namelen);
        if (err < 0)
            return err;
        msg.msg_name = NULL;
    } else if (msg_fake.msg_name != 0 && !sock_is_unix_seqpacket(sock)) {
        int err = sock_addr_refused(sock, msg_fake.msg_name, msg_fake.msg_namelen, true);
        if (err < 0)
            return err;
        err = sockaddr_read(msg_fake.msg_name, &msg_name, &msg_fake.msg_namelen);
        if (err < 0)
            return err;
        err = sock_net_dest_gate(sock, &msg_name);
        if (err < 0)
            return err;
        if (sock->socket.domain == AF_INET_ && !sock->socket.net_emul)
            inet_nat_rewrite_dest(sock, &msg_name);
        msg.msg_name = &msg_name;
        msg.msg_namelen = msg_fake.msg_namelen;
    } else {
        msg.msg_name = NULL;
    }
    // Loopback in a private network namespace: as in sendto.
    bool net_emul_drop = false, to_stack = false, shown = false;
    struct net_fwd_path path;
    // Connected to port 0, which the host could only stand in for: Linux
    // sends to port 0, where nothing listens, so this is sent as far as the
    // sender is told, and nothing reaches the stand-in (sys_connect_common).
    if (msg.msg_name == NULL && sock->socket.inet_port0_peer)
        net_emul_drop = true;
    if (sock->socket.net_emul && !sock->socket.net_emul_icmp) {
        enum net_emul_to to;
        uint_t name_len = msg.msg_name != NULL ? msg.msg_namelen : 0;
        int emul_err = net_emul_send_dest(sock, msg.msg_name != NULL, &msg_name, &name_len, sendmsg_link(abi, &msg_fake), &to, &path);
        if (emul_err < 0)
            return emul_err;
        net_emul_drop = to == NET_EMUL_TO_NOBODY;
        shown = (net_packet_any() && (net_emul_drop || to == NET_EMUL_TO_ADDR)) || (net_emul_drop && path.told);
        to_stack = to == NET_EMUL_TO_STACK;
        msg.msg_name = to == NET_EMUL_TO_ADDR ? &msg_name : NULL;
        msg.msg_namelen = to == NET_EMUL_TO_ADDR ? name_len : 0;
    }

    // msg_iovec
    struct guest_iovec_ *msg_iov_fake = read_guest_iovecs(&msg_fake, abi);
    if (IS_ERR(msg_iov_fake))
        return PTR_ERR(msg_iov_fake);
    if (net_emul_drop && !shown) {
        // A datagram for a port nobody has: sent, as far as the sender is told.
        size_t total = 0;
        for (size_t i = 0; i < (size_t) msg_fake.msg_iovlen; i++)
            total += msg_iov_fake[i].len;
        free(msg_iov_fake);
        return (int_t) total;
    }
    struct iovec *msg_iov = NULL;
    if (msg_fake.msg_iovlen != 0) {
        msg_iov = calloc(msg_fake.msg_iovlen, sizeof(*msg_iov));
        if (msg_iov == NULL) {
            free(msg_iov_fake);
            return _ENOMEM;
        }
    }
    msg.msg_iov = msg_iov;
    msg.msg_iovlen = msg_fake.msg_iovlen;
    // SOCK_MAX_IO for the whole call, as sys_sendto_common: a stream is cut
    // there (the lengths that follow are then 0) and a message is refused.
    // Each length is a guest size_t; one malloc could not meet was read into
    // anyway.
    size_t iov_total = 0;
    for (size_t i = 0; i < (size_t) msg.msg_iovlen; i++) {
        size_t want = SOCK_MAX_IO - iov_total;
        if (msg_iov_fake[i].len <= want) {
            want = msg_iov_fake[i].len;
        } else if (sock->socket.type != SOCK_STREAM_) {
            err = _EMSGSIZE;
            goto out_free_iov;
        }
        iov_total += want;
        msg_iov_fake[i].len = want;
        msg_iov[i].iov_len = want;
        msg_iov[i].iov_base = malloc(want != 0 ? want : 1);
        err = _ENOMEM;
        if (msg_iov[i].iov_base == NULL)
            goto out_free_iov;
        err = _EFAULT;
        if (user_read(msg_iov_fake[i].base, msg_iov[i].iov_base, want))
            goto out_free_iov;
    }

    // A socket that fell back to the built-in /dev/log or initctl sink (no real
    // listener at connect time) discards its writes.
    if (sock_is_devlog_sink(sock) || sock_is_initctl_sink(sock)) {
        size_t total = 0;
        for (size_t i = 0; i < (size_t) msg.msg_iovlen; i++)
            total += msg_iov[i].iov_len;
        err = (int_t) total;
        goto out_free_iov;
    }
    // A connectionless sendmsg() to /dev/log or initctl delivers for real if a
    // daemon is bound there, and otherwise falls back to discarding (handled at
    // the send-error path below).
    bool sendmsg_devlog_fallback = sock->socket.domain == AF_LOCAL_ &&
        (guest_sockaddr_is_devlog(msg_fake.msg_name, msg_fake.msg_namelen) ||
         guest_sockaddr_is_initctl(msg_fake.msg_name, msg_fake.msg_namelen));

    if (sock->socket.domain == AF_NETLINK_) {
        err = netlink_handle_sendmsg(sock, &msg);
        goto out_free_iov;
    }
    // ICMP in a private network namespace: one message, answered here. And a
    // datagram that leaves it through a tun.
    if (sock->socket.net_emul_icmp || to_stack || shown || sock->socket.domain == PF_PACKET_) {
        size_t total = 0;
        for (size_t i = 0; i < (size_t) msg.msg_iovlen; i++)
            total += msg_iov[i].iov_len;
        uint8_t *whole = malloc(total != 0 ? total : 1);
        err = _ENOMEM;
        if (whole == NULL)
            goto out_free_iov;
        size_t at = 0;
        for (size_t i = 0; i < (size_t) msg.msg_iovlen; i++) {
            memcpy(whole + at, msg_iov[i].iov_base, msg_iov[i].iov_len);
            at += msg_iov[i].iov_len;
        }
        if (shown) {
            if (net_packet_any())
                net_packet_datagram(&path.from, whole, total);
            if (net_emul_drop)
                net_emul_lost(&path, whole, total);
            err = (int_t) total;
            // (And then it is sent, if it is for anybody.)
        } else if (to_stack) {
            err = net_stack_udp_path(&path, whole, total);
            if (err == 0)
                err = (int_t) total;
        } else {
            err = sock->socket.domain == PF_PACKET_ ? (int_t) packet_send(sock, whole, total, msg.msg_name, msg.msg_namelen) :
                (int_t) net_emul_icmp_send(sock, whole, total, msg.msg_name);
        }
        free(whole);
        if (!shown || net_emul_drop)
            goto out_free_iov;
    }
    if (sock_is_host_ping(sock)) {
        err = sock_ping_request(sock, msg.msg_iov, (size_t) msg.msg_iovlen);
        if (err < 0)
            goto out_free_iov;
    }
    if (sock_is_icmp(sock)) {
        err = net_main_send_icmp(sock, msg.msg_iov, (size_t) msg.msg_iovlen, msg.msg_name);
        if (err != NET_MAIN_HOSTS)
            goto out_free_iov;
    }

    // msg_control
    uint8_t msg_control_buf[2048];
    uint8_t *msg_control = NULL;
    if (msg_fake.msg_control != 0) {
        if (msg_fake.msg_controllen > sizeof(msg_control_buf)) {
            err = _EINVAL;
            goto out_free_iov;
        }
        msg_control = msg_control_buf;
        err = _EFAULT;
        if (user_read(msg_fake.msg_control, msg_control, msg_fake.msg_controllen))
            goto out_free_iov;
    }
    msg.msg_control = NULL;
    msg.msg_controllen = 0;

    int real_flags = sock_flags_to_real(flags);
    if (real_flags < 0) {
        err = _EINVAL;
        goto out_free_iov;
    }

    if (sock->socket.domain == AF_INET_ || sock->socket.domain == AF_INET6_) {
        struct inet_send_ctl ctl;
        err = inet_send_ctl_parse(sock, abi, msg_control, msg_fake.msg_controllen, msg.msg_name, &ctl);
        if (err < 0)
            goto out_free_iov;
        if (inet_dgram_send_wanted(sock, flags, &ctl)) {
            err = inet_dgram_send(sock, msg.msg_iov, (size_t) msg.msg_iovlen, msg.msg_name, msg.msg_namelen,
                    flags, &ctl);
            goto out_free_iov;
        }
    }

    err = net_stack_ready(sock, !socket_call_is_blocking(sock, real_flags));
    if (err < 0)
        goto out_free_iov;

    struct scm *scm = NULL;
    uint64_t dgram_scm_cookie = 0; // nonzero once a dgram parcel is registered
    // SCM_CREDENTIALS the sender chose, once checked: what a datagram's or a
    // SEQPACKET message's reader is told. (A stream's reader is told the
    // connection's, whatever is sent.)
    struct ucred_ sent_cred = {0};
    bool have_sent_cred = false;
    char real_msg_control[CMSG_SPACE(sizeof(int))]; // only used if actually sending an fd
    if (sock->socket.domain == AF_LOCAL_ && msg_control != NULL &&
            msg_fake.msg_controllen >= guest_cmsg_hdr_size(abi)) {
        err = unix_socket_finish_peer(sock);
        if (err < 0)
            goto out_free_iov;
        unsigned num_fds;
        err = sendmsg_scm_count(abi, msg_control, msg_fake.msg_controllen, &num_fds,
                &sent_cred, &have_sent_cred);
        if (err < 0)
            goto out_free_iov;

        if (num_fds > 0) {
            // The dgram transport carries the parcel by cookie in the
            // in-band header instead (registered below, after the fds are
            // collected), and so does SEQPACKET's framing; only the stream
            // transport uses the sentinel-fd + peer-queue scheme.
            if (!sock_is_unix_dgram(sock) && !sock_is_unix_seqpacket(sock)) {
            // send one (1) real fd and put the rest in a struct scm
            static int real_fd = -1;
            if (real_fd == -1) {
                real_fd = open(".", O_RDONLY);
                if (real_fd < 0)
                    ERRNO_DIE("no");
            }
            msg.msg_control = real_msg_control;
            msg.msg_controllen = sizeof(real_msg_control);
            struct cmsghdr *real_cmsg = CMSG_FIRSTHDR(&msg);
            real_cmsg->cmsg_level = SOL_SOCKET;
            real_cmsg->cmsg_type = SCM_RIGHTS;
            real_cmsg->cmsg_len = CMSG_LEN(sizeof(real_fd));
            memcpy(CMSG_DATA(real_cmsg), &real_fd, sizeof(real_fd));
            }

            scm = malloc(sizeof(struct scm) + num_fds * sizeof(struct fd *));
            list_init(&scm->queue);
            scm->num_fds = num_fds;
            scm->inflight = 0;
            err = sendmsg_scm_collect(abi, msg_control, msg_fake.msg_controllen, scm);
            if (err < 0)
                goto out_free_scm;
            // After the descriptors are known good (EBADF comes first on
            // Linux, from scm_fp_copy) and before anything is queued.
            if (!unix_inflight_charge(scm)) {
                err = _ETOOMANYREFS;
                goto out_free_scm;
            }
            if (sock_is_unix_dgram(sock) || sock_is_unix_seqpacket(sock)) {
                // Datagram transport: park the parcel in the registry and
                // ship its cookie in the in-band header (filled below).
                // There may legitimately be no unix_peer (sendmsg with
                // msg_name, many-senders-one-receiver sockets like
                // /run/systemd/notify). A SEQPACKET frame carries it the
                // same way, so the fds arrive with their own message.
                dgram_scm_cookie = unix_dgram_scm_register(scm, sock_is_unix_seqpacket(sock));
                if (dgram_scm_cookie == 0) {
                    err = _ENOMEM;
                    goto out_free_scm;
                }
            } else {
                // Stream transport.
                err = sendmsg_scm_queue_stream(sock, scm, num_fds, msg.msg_controllen);
                if (err < 0)
                    goto out_free_scm;
            }
        }
    }

    msg.msg_flags = sock_flags_to_real(msg_fake.msg_flags);
    err = _EINVAL;
    if (msg.msg_flags < 0)
        goto out_free_scm;

    sock_trace_sockaddr("local", sock->real_fd);
    sock_trace_sockaddr("peer", sock->real_fd);
    sock_trace_iov_preview(sock, msg.msg_iov, msg.msg_iovlen);
#if defined(__APPLE__)
    sock_trace_tcp_info("sendmsg-before", sock);
#endif

    size_t requested = sock_iov_requested(msg.msg_iov, msg.msg_iovlen);
    // AF_LOCAL datagrams carry the sender's guest creds in-band (see struct
    // unix_dgram_cred_hdr). Use a shadow msghdr with a prepended header iov
    // so the original msg (and its cleanup paths) stay untouched.
    bool unix_dgram_send = sock_is_unix_dgram(sock);
    bool unix_seqpacket_send = sock_is_unix_seqpacket(sock);
    struct unix_dgram_cred_hdr dgram_hdr;
    struct iovec *dgram_iov = NULL;
    struct msghdr host_send_msg = msg;
    if (unix_dgram_send) {
        unix_dgram_cred_hdr_fill(sock, &dgram_hdr);
        if (have_sent_cred)
            dgram_hdr.cred = sent_cred;
        dgram_hdr.scm_cookie = dgram_scm_cookie;
        dgram_iov = malloc((msg.msg_iovlen + 1) * sizeof(struct iovec));
        if (dgram_iov == NULL) {
            err = _ENOMEM;
            goto out_free_scm;
        }
        dgram_iov[0] = (struct iovec) {.iov_base = &dgram_hdr, .iov_len = sizeof(dgram_hdr)};
        memcpy(&dgram_iov[1], msg.msg_iov, msg.msg_iovlen * sizeof(struct iovec));
        host_send_msg.msg_iov = dgram_iov;
        host_send_msg.msg_iovlen = msg.msg_iovlen + 1;
    }
    ssize_t send_res = 0;
    // See the sendto path: a blocking stream send has to transmit the whole
    // request, and with the host call now nonblocking that loop is ours.
    bool send_all = !unix_dgram_send &&
        socket_call_is_blocking(sock, real_flags) && socket_is_stream(sock);
    size_t send_total = 0;
    struct iovec *resume_iov = NULL;
    int resume_iovlen = 0;
    struct msghdr resume_msg = {};
    struct socket_io_wait wait = {};
    socket_force_host_nonblock(sock);
    TASK_MAY_BLOCK {
        while (1) {
            errno = 0;
            struct msghdr *host_msg = unix_dgram_send ? &host_send_msg : &msg;
            if (resume_iov != NULL)
                host_msg = &resume_msg;
            if (unix_dgram_send && unix_dgram_too_long(sock, requested)) {
                send_res = -1;
                errno = EMSGSIZE;
            } else if (unix_seqpacket_send)
                send_res = unix_seqpacket_sendmsg(sock, &msg, real_flags, dgram_scm_cookie, have_sent_cred ? &sent_cred : NULL);
            else if (sock_is_udp(sock))
                send_res = udp_host_sendmsg(sock, host_msg, real_flags);
            else {
                send_res = unix_dgram_send ? unix_dgram_host_sendmsg(sock, host_msg, real_flags) :
                    sendmsg(sock->real_fd, host_msg, real_flags);
                if (send_res < 0 && errno == EISCONN && host_msg->msg_name != NULL && sock_is_icmp(sock))
                    send_res = sock_icmp_past_peer(sock, host_msg, real_flags);
                if (send_res < 0 && net_emul_pair_takes(sock, errno)) {
                    send_res = 0;
                    for (int i = 0; i < (int) host_msg->msg_iovlen; i++)
                        send_res += (ssize_t) host_msg->msg_iov[i].iov_len;
                }
                if (send_res < 0)
                    errno = host_unreachable_errno(host_msg->msg_name, errno);
            }
            if (send_res >= 0) {
                if (!send_all)
                    break;
                send_total += (size_t) send_res;
                if (send_res == 0 || send_total >= requested) {
                    send_res = (ssize_t) send_total;
                    break;
                }
                if (resume_iov == NULL) {
                    resume_iov = malloc((size_t) msg.msg_iovlen * sizeof(*resume_iov));
                    if (resume_iov == NULL) {
                        send_res = (ssize_t) send_total;
                        break;
                    }
                    memcpy(resume_iov, msg.msg_iov, (size_t) msg.msg_iovlen * sizeof(*resume_iov));
                    resume_iovlen = (int) msg.msg_iovlen;
                    resume_msg = msg;
                    // Any control data went out with the bytes already sent;
                    // repeating it on the continuation would hand the peer a
                    // second copy of the SCM_RIGHTS parcel.
                    resume_msg.msg_control = NULL;
                    resume_msg.msg_controllen = 0;
                    socket_iov_advance(resume_iov, &resume_iovlen, send_total);
                } else {
                    socket_iov_advance(resume_iov, &resume_iovlen, (size_t) send_res);
                }
                resume_msg.msg_iov = resume_iov;
                resume_msg.msg_iovlen = resume_iovlen;
                int wait_err = socket_wait_ready(sock, POLLOUT, &wait);
                if (wait_err < 0) {
                    send_res = (ssize_t) send_total;
                    break;
                }
                continue;
            }
            unix_dgram_queue_full(sock, &wait);
            if (socket_should_retry_io_eintr(sock, real_flags))
                continue;
            if (socket_should_retry_io_eagain(sock, real_flags)) {
                int wait_err = socket_wait_ready(sock, POLLOUT, &wait);
                if (wait_err < 0) {
                    send_res = send_total > 0 ? (ssize_t) send_total : wait_err;
                    break;
                }
                continue;
            }
            if (send_total > 0)
                send_res = (ssize_t) send_total;
            break;
        }
    }
    free(resume_iov);
    free(dgram_iov);
    if (unix_dgram_send && send_res >= (ssize_t) sizeof(dgram_hdr))
        send_res -= sizeof(dgram_hdr);
    if (sock->async.on && send_res >= 0)
        fasync_wrote(sock_fd, (int_t) send_res, requested);
    if (send_res < 0) {
        if (send_res > -4096 && send_res < 0 && errno == 0) {
            err = (int) send_res;
            goto out_free_scm;
        }
        if (socket_should_map_unix_eperm_to_eagain(sock, real_flags)) {
            err = _EAGAIN;
            sock_trace("sendmsg", sock, -1, err);
            sock_debug_event("sendmsg", sock, -1, err);
            sock_x11_event("sendmsg-eagain", sock, -1, err, requested);
            goto out_free_scm;
        }
        err = unix_host_missing_is_refused(sock,
                errno_map_flags((flags & MSG_NOSIGNAL_) || sock->socket.type != SOCK_STREAM_));
        if (msg.msg_name == NULL)
            err = unix_send_unconnected_err(sock, err);
        // A /dev/log or initctl path whose socket exists but has no live reader
        // falls back to discarding rather than failing the send.
        if (sendmsg_devlog_fallback &&
                (err == _ECONNREFUSED || err == _ENOTCONN || err == _ENOENT)) {
            err = (int_t) requested;
            goto out_free_scm;
        }
        sock_translate_err(sock, &err);
        err = inet_send_unconnected_err(sock, err, flags & MSG_NOSIGNAL_);
        sock_trace("sendmsg", sock, -1, err);
        sock_debug_event("sendmsg", sock, -1, err);
        if (err == _EAGAIN)
            sock_x11_event("sendmsg-eagain", sock, -1, err, requested);
        else
            sock_x11_event("sendmsg-err", sock, -1, err, requested);
        if (scm != NULL)
            printk("INFO: scm-send pid=%d real sendmsg FAILED: errno=%d err=%d sock_real=%d\n",
                   current ? current->pid : -1, errno, err, sock->real_fd);
        goto out_free_scm;
    }
    err = send_res;
    sock_trace("sendmsg", sock, err, 0);
    sock_debug_event("sendmsg", sock, err, 0);
    if ((size_t) send_res != requested)
        sock_x11_event("sendmsg-short", sock, send_res, 0, requested);
    if (scm != NULL)
        printk("INFO: scm-send pid=%d real sendmsg OK: sent=%d sock_real=%d ctrl_len=%zu\n",
               current ? current->pid : -1, err, sock->real_fd, msg.msg_controllen);
#if defined(__APPLE__)
    sock_trace_tcp_info("sendmsg-after", sock);
#endif
    goto out_free_iov;

out_free_scm:
    if (scm != NULL) {
        if (dgram_scm_cookie != 0) {
            // The failed datagram never delivered its cookie; reclaim the
            // parcel from the registry (take may return NULL only if it
            // already expired -- then the GC freed it for us).
            if (unix_dgram_scm_take(dgram_scm_cookie) != NULL)
                scm_free(scm);
        } else {
            // The parcel is on the peer fd's queue, or still waiting with
            // the connect cookie, or on neither because the failure came
            // before it was queued at all. The node itself knows which, so
            // hold both owners' locks and let list_remove_safe decide.
            lock(&unix_token_lock, 0);
            lock(&peer_lock, 0);
            struct fd *peer = sock->socket.unix_peer;
            if (peer != NULL)
                lock(&peer->lock, 0);
            list_remove_safe(&scm->queue);
            if (peer != NULL)
                unlock(&peer->lock);
            unlock(&peer_lock);
            unlock(&unix_token_lock);
            scm_free(scm);
        }
    }
out_free_iov:
    free_msghdr_iov(msg_iov, msg.msg_iovlen);
    free(msg_iov_fake);
    return fasync_wrote(sock_fd, err, 0);
}

int_t sys_sendmsg_guest(fd_t sock_fd, guest_addr_t msghdr_addr, int_t flags) {
    return sys_sendmsg_guest_abi(sock_fd, msghdr_addr, flags, GUEST_ABI_I386);
}

int_t sys_sendmsg(fd_t sock_fd, addr_t msghdr_addr, int_t flags) {
    return sys_sendmsg_guest(sock_fd, msghdr_addr, flags);
}

int_t sys_sendmsg_amd64(fd_t sock_fd, addr_t msghdr_addr, int_t flags) {
    return sys_sendmsg_guest_abi(sock_fd, msghdr_addr, flags, GUEST_ABI_AMD64);
}

int_t sys_sendmsg_amd64_guest(fd_t sock_fd, guest_addr_t msghdr_addr, int_t flags) {
    return sys_sendmsg_guest_abi(sock_fd, msghdr_addr, flags, GUEST_ABI_AMD64);
}

static int ipv6_recverr_errno_from_icmp6(uint8_t type, uint8_t code) {
    switch (type) {
        case ICMP6_DST_UNREACH:
            return code == ICMP6_DST_UNREACH_NOPORT ? ECONNREFUSED : EHOSTUNREACH;
        case ICMP6_PACKET_TOO_BIG:
            return EMSGSIZE;
        case ICMP6_TIME_EXCEEDED:
            return EHOSTUNREACH;
        case ICMP6_PARAM_PROB:
            return EPROTO;
        default:
            return EHOSTUNREACH;
    }
}

// MSG_ERRQUEUE reads the errors an Internet socket was sent, never its data, and
// never waits for one. AOK keeps them for an IPv6 datagram socket that asked
// (IPV6_RECVERR); every other queue is empty. The other families have no such
// queue and do not look at the flag.
bool sock_has_ipv6_errqueue(const struct fd *sock) {
    return sock->socket.domain == AF_INET6_ && sock->socket.type == SOCK_DGRAM_ &&
        sock->socket.ipv6_recverr;
}

bool sock_errqueue_is_inet(const struct fd *sock) {
    return sock->socket.domain == AF_INET_ || sock->socket.domain == AF_INET6_;
}

int ipv6_recverr_fd_get(struct fd *sock) {
    if (sock->socket.ipv6_recverr_fd >= 0)
        return sock->socket.ipv6_recverr_fd;
    int fd = socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6);
    if (fd < 0)
        return -1;
    sock->socket.ipv6_recverr_fd = fd;
    return fd;
}

static bool ipv6_recverr_matches_socket(struct fd *sock, const struct ip6_hdr *ip6,
        const struct udphdr *udp) {
    struct sockaddr_in6 peer = {};
    socklen_t peer_len = sizeof(peer);
    if (getpeername(sock->real_fd, (struct sockaddr *) &peer, &peer_len) < 0)
        return false;
    if (peer_len < sizeof(peer))
        return false;
    if (memcmp(&ip6->ip6_dst, &peer.sin6_addr, sizeof(peer.sin6_addr)) != 0)
        return false;
    if (udp->uh_dport != peer.sin6_port)
        return false;

    struct sockaddr_in6 local = {};
    socklen_t local_len = sizeof(local);
    if (getsockname(sock->real_fd, (struct sockaddr *) &local, &local_len) == 0 &&
            local_len >= sizeof(local)) {
        if (local.sin6_port != 0 && udp->uh_sport != local.sin6_port)
            return false;
    }
    return true;
}

static ssize_t recvmsg_ipv6_errqueue(struct fd *sock, struct msghdr *msg) {
    int errfd = ipv6_recverr_fd_get(sock);
    if (errfd < 0) {
        errno = EOPNOTSUPP;
        return -1;
    }

    while (1) {
        uint8_t packet[2048];
        struct sockaddr_in6 from = {};
        struct iovec iov = {.iov_base = packet, .iov_len = sizeof(packet)};
        struct msghdr raw = {
            .msg_name = &from,
            .msg_namelen = sizeof(from),
            .msg_iov = &iov,
            .msg_iovlen = 1,
        };
        ssize_t n = recvmsg(errfd, &raw, MSG_DONTWAIT);
        if (n < 0)
            return -1;
        if ((size_t) n < sizeof(struct icmp6_hdr) + sizeof(struct ip6_hdr) + sizeof(struct udphdr))
            continue;

        const struct icmp6_hdr *icmp6 = (const struct icmp6_hdr *) packet;
        switch (icmp6->icmp6_type) {
            case ICMP6_DST_UNREACH:
            case ICMP6_PACKET_TOO_BIG:
            case ICMP6_TIME_EXCEEDED:
            case ICMP6_PARAM_PROB:
                break;
            default:
                continue;
        }

        const uint8_t *quoted = packet + sizeof(struct icmp6_hdr);
        size_t quoted_len = (size_t) n - sizeof(struct icmp6_hdr);
        if (quoted_len < sizeof(struct ip6_hdr) + sizeof(struct udphdr))
            continue;

        const struct ip6_hdr *inner_ip6 = (const struct ip6_hdr *) quoted;
        if (inner_ip6->ip6_nxt != IPPROTO_UDP)
            continue;
        const struct udphdr *inner_udp =
            (const struct udphdr *) (quoted + sizeof(struct ip6_hdr));
        if (!ipv6_recverr_matches_socket(sock, inner_ip6, inner_udp))
            continue;

        if (msg->msg_name != NULL) {
            size_t copy_len = msg->msg_namelen < sizeof(from) ? msg->msg_namelen : sizeof(from);
            memcpy(msg->msg_name, &from, copy_len);
            msg->msg_namelen = sizeof(from);
        }

        if (msg->msg_control != NULL &&
                msg->msg_controllen >= CMSG_SPACE(sizeof(struct sock_extended_err_) + sizeof(struct sockaddr_in6))) {
            struct cmsghdr *cmsg = (struct cmsghdr *) msg->msg_control;
            cmsg->cmsg_level = IPPROTO_IPV6;
            cmsg->cmsg_type = IPV6_RECVERR_;
            cmsg->cmsg_len = CMSG_LEN(sizeof(struct sock_extended_err_) + sizeof(struct sockaddr_in6));

            struct sock_extended_err_ serr = {
                .ee_errno = ipv6_recverr_errno_from_icmp6(icmp6->icmp6_type, icmp6->icmp6_code),
                .ee_origin = SO_EE_ORIGIN_ICMP6_,
                .ee_type = icmp6->icmp6_type,
                .ee_code = icmp6->icmp6_code,
                .ee_info = icmp6->icmp6_type == ICMP6_PACKET_TOO_BIG ? ntohl(icmp6->icmp6_mtu) : 0,
                .ee_data = 0,
            };
            memcpy(CMSG_DATA(cmsg), &serr, sizeof(serr));
            memcpy((uint8_t *) CMSG_DATA(cmsg) + sizeof(serr), &from, sizeof(from));
            msg->msg_controllen = CMSG_SPACE(sizeof(struct sock_extended_err_) + sizeof(struct sockaddr_in6));
        } else {
            msg->msg_controllen = 0;
            msg->msg_flags |= MSG_CTRUNC;
        }

        size_t payload_len = quoted_len;
        size_t remaining = payload_len;
        const uint8_t *src = quoted;
        for (size_t i = 0; i < (size_t) msg->msg_iovlen && remaining > 0; i++) {
            size_t chunk = msg->msg_iov[i].iov_len;
            if (chunk > remaining)
                chunk = remaining;
            memcpy(msg->msg_iov[i].iov_base, src, chunk);
            src += chunk;
            remaining -= chunk;
        }
        msg->msg_flags &= ~MSG_TRUNC;
        if (remaining > 0)
            msg->msg_flags |= MSG_TRUNC;
        return payload_len;
    }
}

// The messages AOK adds itself, for options the host does not have
// (fd->socket.wants, set by fs/sock/opttab.c).
struct extra_cmsgs {
    unsigned count;
    struct extra_cmsg {
        int level, type;
        unsigned len;
        uint8_t data[32];
    } msg[8];
};

static void extra_add(struct extra_cmsgs *extra, int level, int type, const void *data, unsigned len) {
    if (extra->count == sizeof(extra->msg) / sizeof(extra->msg[0]))
        return;
    struct extra_cmsg *m = &extra->msg[extra->count++];
    m->level = level;
    m->type = type;
    m->len = len;
    memcpy(m->data, data, len);
}

// SO_TIMESTAMP and its three variants: when the message came, by the host's
// account of it if there is one (a datagram's), else now.
static void extra_timestamp(struct extra_cmsgs *extra, unsigned wants, enum guest_abi abi, const struct timeval *host) {
    struct timespec now;
    if (host != NULL)
        now = (struct timespec) {host->tv_sec, host->tv_usec * 1000};
    else
        clock_gettime(CLOCK_REALTIME, &now);
    bool nano = wants & (SOCK_WANTS_STAMPNS | SOCK_WANTS_STAMPNS_NEW);
    bool wide = wants & (SOCK_WANTS_STAMP_NEW | SOCK_WANTS_STAMPNS_NEW);
    int type = nano ? (wide ? SO_TIMESTAMPNS_NEW_ : SO_TIMESTAMPNS_) : (wide ? SO_TIMESTAMP_NEW_ : SO_TIMESTAMP_);
    int64_t v[2] = {now.tv_sec, nano ? now.tv_nsec : now.tv_nsec / 1000};
    if (abi == GUEST_ABI_I386 && !wide) {
        int32_t narrow[2] = {(int32_t) v[0], (int32_t) v[1]};
        extra_add(extra, SOL_SOCKET_, type, narrow, sizeof(narrow));
    } else {
        extra_add(extra, SOL_SOCKET_, type, v, sizeof(v));
    }
}

// IP_RECVORIGDSTADDR and its IPv6 twin: the address in the host's packet
// information, with the port the socket has.
static void extra_orig_dst(struct extra_cmsgs *extra, struct fd *sock, const void *addr, bool v6) {
    struct sockaddr_storage local;
    socklen_t len = sizeof(local);
    if (getsockname(sock->real_fd, (struct sockaddr *) &local, &len) < 0)
        return;
    net_main_local_name(sock, &local);
    if (v6 && local.ss_family == AF_INET6) {
        struct sockaddr_in6_ dst = {.sin6_family = AF_INET6_};
        dst.sin6_port = ((struct sockaddr_in6 *) &local)->sin6_port;
        memcpy(&dst.sin6_addr, addr, 16);
        extra_add(extra, IPPROTO_IPV6, IPV6_RECVORIGDSTADDR_, &dst, sizeof(dst));
    } else if (!v6) {
        struct { uint16_t family, port; uint8_t addr[4], zero[8]; } dst = {.family = AF_INET_};
        dst.port = local.ss_family == AF_INET6 ? ((struct sockaddr_in6 *) &local)->sin6_port :
            ((struct sockaddr_in *) &local)->sin_port;
        memcpy(dst.addr, addr, 4);
        extra_add(extra, IPPROTO_IP, IP_RECVORIGDSTADDR_, &dst, sizeof(dst));
    }
}

// Where a datagram in a private network namespace was sent to: read off its
// sender's address, as the host names it, since its host socket is no inet one.
static void extra_emul_dst(struct extra_cmsgs *extra, struct fd *sock, const struct msghdr *msg) {
    const unsigned wants = sock->socket.wants;
    bool v6;
    uint8_t dst[16], local[16];
    int index;
    int32_t ttl;
    if (!(wants & (SOCK_WANTS_DST4 | SOCK_WANTS_DST6 | SOCK_WANTS_PKTINFO4 | SOCK_WANTS_PKTINFO6 | SOCK_WANTS_TTL |
                    SOCK_WANTS_OLD_HOPS6 | SOCK_WANTS_OLD_PKTINFO6)) ||
            msg->msg_name == NULL || !net_emul_dgram_to(sock, msg->msg_name, msg->msg_namelen, &v6, dst, local, &index, &ttl))
        return;
    if (!v6 && (wants & SOCK_WANTS_PKTINFO4)) {
        uint8_t info[12];
        memcpy(info, &index, 4);
        memcpy(info + 4, local, 4);
        memcpy(info + 8, dst, 4);
        extra_add(extra, IPPROTO_IP, IP_PKTINFO_, info, sizeof(info));
    }
    if (!v6 && sock->socket.domain != AF_INET6_ && (wants & SOCK_WANTS_TTL))
        extra_add(extra, IPPROTO_IP, IP_TTL_, &ttl, sizeof(ttl));
    if (!v6 && (wants & SOCK_WANTS_DST4))
        extra_orig_dst(extra, sock, dst, false);
    if (sock->socket.domain != AF_INET6_)
        return;
    uint8_t info6[20] = {0};
    if (v6) {
        memcpy(info6, dst, 16);
    } else {
        info6[10] = info6[11] = 0xff;
        memcpy(info6 + 12, dst, 4);
    }
    memcpy(info6 + 16, &index, 4);
    if (wants & SOCK_WANTS_PKTINFO6)
        extra_add(extra, IPPROTO_IPV6, 50 /* IPV6_PKTINFO */, info6, sizeof(info6));
    if (v6 && (wants & SOCK_WANTS_TTL))
        extra_add(extra, IPPROTO_IPV6, IPV6_HOPLIMIT_, &ttl, sizeof(ttl));
    if (wants & SOCK_WANTS_OLD_PKTINFO6)
        extra_add(extra, IPPROTO_IPV6, IPV6_2292PKTINFO_, info6, sizeof(info6));
    if (v6 && (wants & SOCK_WANTS_OLD_HOPS6))
        extra_add(extra, IPPROTO_IPV6, IPV6_2292HOPLIMIT_, &ttl, sizeof(ttl));
    if (wants & SOCK_WANTS_DST6)
        extra_orig_dst(extra, sock, info6, true);
}

// The host's packet information, asked for but not by the guest.
static bool host_cmsg_unasked(const struct fd *sock, const struct cmsghdr *cmsg) {
    unsigned wants = sock->socket.wants;
#ifdef IP_PKTINFO
    if (cmsg->cmsg_level == IPPROTO_IP && cmsg->cmsg_type == IP_PKTINFO)
        return (wants & SOCK_WANTS_DST4) && !(wants & SOCK_WANTS_PKTINFO4);
#endif
#ifdef __APPLE__
    if (cmsg->cmsg_level == IPPROTO_IPV6 && cmsg->cmsg_type == 46)
        return !(wants & SOCK_WANTS_PKTINFO6);
#endif
    if (cmsg->cmsg_level == IPPROTO_IPV6 && cmsg->cmsg_type == IPV6_HOPLIMIT)
        return (wants & SOCK_WANTS_OLD_HOPS6) && !(wants & SOCK_WANTS_HOPS6);
    return false;
}

static void recvmsg_collect_extra(struct fd *sock, enum guest_abi abi, struct msghdr *msg,
        ssize_t got, struct extra_cmsgs *extra) {
    unsigned wants = sock->socket.wants;
    extra->count = 0;
    if (sock_net_emul_dgram(sock) && !sock->socket.net_emul_icmp)
        extra_emul_dst(extra, sock, msg);
    // (Packet information is the host's to say, but for IPv4's at an IPv6
    // socket.)
    if (!(wants & SOCK_WANTS_EXTRA) &&
            !((wants & SOCK_WANTS_PKTINFO4) && sock->socket.domain == AF_INET6_))
        return;
    bool stream = sock->socket.type == SOCK_STREAM_, local = sock->socket.domain == AF_LOCAL_;
    // (A stream's stamp is its bytes'; its end has none.)
    if ((wants & SOCK_WANTS_ANY_STAMP) && !(stream && (local || got <= 0))) {
        struct timeval host, *have = NULL;
        for (struct cmsghdr *c = host_cmsg_first(msg); c != NULL; c = host_cmsg_next(msg, c))
            if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_TIMESTAMP && c->cmsg_len >= CMSG_LEN(sizeof(host))) {
                memcpy(&host, CMSG_DATA(c), sizeof(host));
                have = &host;
            }
        extra_timestamp(extra, wants, abi, have);
    }
    if ((wants & SOCK_WANTS_MARK) && !local && !stream) {
        dword_t mark = 0; // nothing marks a packet here
        extra_add(extra, SOL_SOCKET_, SO_MARK_, &mark, sizeof(mark));
    }
    if (wants & (SOCK_WANTS_DST4 | SOCK_WANTS_DST6 | SOCK_WANTS_PKTINFO4)) {
        for (struct cmsghdr *c = host_cmsg_first(msg); c != NULL; c = host_cmsg_next(msg, c)) {
#ifdef IP_PKTINFO
            // struct in_pktinfo: the interface, a source to answer from, and
            // the destination.
            if ((wants & SOCK_WANTS_DST4) && c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_PKTINFO &&
                    c->cmsg_len >= CMSG_LEN(12))
                extra_orig_dst(extra, sock, (uint8_t *) CMSG_DATA(c) + 8, false);
#endif
#ifdef __APPLE__
            if ((wants & SOCK_WANTS_DST6) && c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == 46 &&
                    c->cmsg_len >= CMSG_LEN(20))
                extra_orig_dst(extra, sock, CMSG_DATA(c), true);
            // An IPv4 datagram at an IPv6 socket that asked about those too.
            if (sock->socket.domain == AF_INET6_ && c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == 46 &&
                    c->cmsg_len >= CMSG_LEN(20) && IN6_IS_ADDR_V4MAPPED((struct in6_addr *) CMSG_DATA(c))) {
                const uint8_t *host = CMSG_DATA(c);
                if (wants & SOCK_WANTS_DST4)
                    extra_orig_dst(extra, sock, host + 12, false);
                if (wants & SOCK_WANTS_PKTINFO4) {
                    uint8_t info[12];
                    memcpy(info, host + 16, 4);
                    memcpy(info + 4, host + 12, 4);
                    memcpy(info + 8, host + 12, 4);
                    extra_add(extra, IPPROTO_IP, IP_PKTINFO_, info, sizeof(info));
                }
            }
#endif
        }
    }
    if (wants & (SOCK_WANTS_OLD_HOPS6 | SOCK_WANTS_OLD_PKTINFO6)) {
        for (struct cmsghdr *c = host_cmsg_first(msg); c != NULL; c = host_cmsg_next(msg, c)) {
            if (c->cmsg_level != IPPROTO_IPV6)
                continue;
#ifdef __APPLE__
            if ((wants & SOCK_WANTS_OLD_PKTINFO6) && c->cmsg_type == 46 && c->cmsg_len >= CMSG_LEN(20))
                extra_add(extra, IPPROTO_IPV6, IPV6_2292PKTINFO_, CMSG_DATA(c), 20);
#endif
            if ((wants & SOCK_WANTS_OLD_HOPS6) && c->cmsg_type == IPV6_HOPLIMIT && c->cmsg_len >= CMSG_LEN(4))
                extra_add(extra, IPPROTO_IPV6, IPV6_2292HOPLIMIT_, CMSG_DATA(c), 4);
        }
    }
    // (Its message has been received and is still the one at the front.)
    int32_t ttl = (wants & (SOCK_WANTS_TTL | SOCK_WANTS_OLD_HOPS6)) && got >= 0 ? net_emul_icmp_ttl(sock) : -1;
    if (ttl >= 0 && sock->socket.domain == AF_INET6_) {
        if (wants & SOCK_WANTS_TTL)
            extra_add(extra, IPPROTO_IPV6, IPV6_HOPLIMIT_, &ttl, sizeof(ttl));
        if (wants & SOCK_WANTS_OLD_HOPS6)
            extra_add(extra, IPPROTO_IPV6, IPV6_2292HOPLIMIT_, &ttl, sizeof(ttl));
    }
    else if (ttl >= 0)
        extra_add(extra, IPPROTO_IP, IP_TTL_, &ttl, sizeof(ttl));
    if ((wants & SOCK_WANTS_INQ) && stream && !local) {
        // What is left to be read, or 1 for the end of the stream.
        int left = 0;
        char byte;
        (void) ioctl(sock->real_fd, FIONREAD, &left);
        if (left == 0 && recv(sock->real_fd, &byte, 1, MSG_PEEK | MSG_DONTWAIT) == 0)
            left = 1;
        extra_add(extra, IPPROTO_TCP, TCP_INQ_, &left, sizeof(left));
    }
    if ((wants & SOCK_WANTS_PIDFD) && local) {
        // Its place; the descriptor is made once there is room for it.
        fd_t none = -1;
        extra_add(extra, SOL_SOCKET_, SCM_PIDFD_, &none, sizeof(none));
    }
}

// recvmsg's control data for the guest: the host's messages translated, the
// descriptors a parcel passed installed as SCM_RIGHTS -- the stream's `scm`
// in place of the host's sentinel, and a datagram's `dgram_scm` -- and the
// sender's SCM_CREDENTIALS when the socket asked for them (`dgram_cred` if
// the datagram carried one, else the connected peer's). Written to the
// guest's buffer and its length into `msg_fake`; MSG_CTRUNC_ instead when
// it all does not fit in `guest_controllen_max`. 0, or ENOMEM or EFAULT.
static int recvmsg_put_control(struct fd *sock, enum guest_abi abi, struct msghdr *msg, ssize_t got,
        struct cmsghdr *cmsg, bool have_rights, struct scm *scm, struct scm *dgram_scm,
        bool want_passcred, bool have_dgram_cred, const struct ucred_ *dgram_cred,
        uint_t guest_controllen_max, int scm_install_flags,
        struct guest_msghdr_marshaled *msg_fake) {
    size_t guest_msg_control_len = 0;
    size_t required_msg_control = 0;
    struct ucred_ cred = {};
    struct extra_cmsgs extra;
    recvmsg_collect_extra(sock, abi, msg, got, &extra);
    for (unsigned i = 0; i < extra.count; i++)
        required_msg_control += guest_cmsg_space(abi, extra.msg[i].len);
    // Prefer the per-datagram sender cred that traveled with this exact
    // datagram (many-senders-one-receiver sockets like systemd's notify
    // socket have no meaningful connected-peer cred); fall back to the
    // connected peer's for stream/connected sockets.
    bool have_passcred = false;
    bool want_pidfd = sock->socket.wants & SOCK_WANTS_PIDFD;
    if (want_passcred || want_pidfd) {
        if (have_dgram_cred) {
            cred = *dgram_cred;
            have_passcred = true;
        } else {
            have_passcred = unix_socket_get_peer_cred(sock, &cred);
        }
    }
    struct ucred_ sender = have_passcred ? cred : (struct ucred_) {0};
    have_passcred = have_passcred && want_passcred;

    for (struct cmsghdr *iter = cmsg; iter != NULL; iter = host_cmsg_next(msg, iter)) {
        if (iter->cmsg_len < CMSG_LEN(0))
            continue;
        size_t data_len = iter->cmsg_len - CMSG_LEN(0);
        if (sock->socket.domain == AF_LOCAL_ &&
                iter->cmsg_level == SOL_SOCKET && iter->cmsg_type == SCM_RIGHTS) {
            if (have_rights)
                required_msg_control += guest_cmsg_space(abi, sizeof(fd_t) * scm->num_fds);
            continue;
        }
        if (host_cmsg_unasked(sock, iter))
            continue;
        const void *fake_data;
        size_t fake_data_len;
        int fake_level;
        int fake_type;
        uint8_t scratch[sizeof(struct sock_extended_err_) + sizeof(struct sockaddr_in6_)];
        if (!sock_cmsg_translate_payload(iter->cmsg_level, iter->cmsg_type,
                    CMSG_DATA(iter), data_len, &fake_data, &fake_data_len,
                    &fake_level, &fake_type, scratch, sizeof(scratch)))
            continue;
        required_msg_control += guest_cmsg_space(abi, fake_data_len);
        (void) fake_level;
    }
    if (dgram_scm != NULL)
        required_msg_control += guest_cmsg_space(abi, sizeof(fd_t) * dgram_scm->num_fds);
    if (have_passcred)
        required_msg_control += guest_cmsg_space(abi, UCRED_SIZE);

    if (required_msg_control > guest_controllen_max) {
        msg_fake->msg_flags |= MSG_CTRUNC_;
    } else if (required_msg_control != 0) {
        uint8_t *guest_msg_control = calloc(1, required_msg_control);
        if (guest_msg_control == NULL)
            return _ENOMEM;
        // As Linux orders them: the socket's own, the IP level's, and last the
        // sender's pidfd.
        for (unsigned i = 0; i < extra.count; i++)
            if (extra.msg[i].level == SOL_SOCKET_ && extra.msg[i].type != SCM_PIDFD_)
                (void) guest_cmsg_append(abi, guest_msg_control, required_msg_control, &guest_msg_control_len,
                        extra.msg[i].level, extra.msg[i].type, extra.msg[i].data, extra.msg[i].len);
        if (have_passcred) {
            // As the receiver's namespaces name the sender.
            cred.pid = current_pid_shown_or_zero(cred.pid);
            if (cred.uid != (uid_t_) -1)
                cred.uid = current_uid_shown(cred.uid);
            if (cred.gid != (uid_t_) -1)
                cred.gid = current_gid_shown(cred.gid);
            bool appended = guest_cmsg_append(abi, guest_msg_control, required_msg_control, &guest_msg_control_len,
                    SOL_SOCKET_, SCM_CREDENTIALS_, &cred, UCRED_SIZE);
            assert(appended);
        }
        for (struct cmsghdr *iter = cmsg; iter != NULL; iter = host_cmsg_next(msg, iter)) {
            if (iter->cmsg_len < CMSG_LEN(0))
                continue;
            size_t data_len = iter->cmsg_len - CMSG_LEN(0);
            if (sock->socket.domain == AF_LOCAL_ &&
                    iter->cmsg_level == SOL_SOCKET && iter->cmsg_type == SCM_RIGHTS) {
                if (!have_rights)
                    continue;
                fd_t fds[scm->num_fds];
                for (unsigned i = 0; i < scm->num_fds; i++) {
                    fd_retain(scm->fds[i]); // f_install takes ownership; scm_free releases separately
                    fds[i] = f_install(scm->fds[i], scm_install_flags);
                    STRACE(" receiving fd %d", fds[i]);
                }
                bool appended = guest_cmsg_append(abi, guest_msg_control, required_msg_control, &guest_msg_control_len,
                        SOL_SOCKET_, SCM_RIGHTS_, fds, sizeof(fd_t) * scm->num_fds);
                assert(appended);
                continue;
            }
            if (host_cmsg_unasked(sock, iter))
                continue;
            int fake_level = sock_cmsg_level_to_fake(iter->cmsg_level);
            const void *fake_data;
            size_t fake_data_len;
            int fake_type;
            uint8_t scratch[sizeof(struct sock_extended_err_) + sizeof(struct sockaddr_in6_)];
            if (!sock_cmsg_translate_payload(iter->cmsg_level, iter->cmsg_type,
                        CMSG_DATA(iter), data_len, &fake_data, &fake_data_len,
                        &fake_level, &fake_type, scratch, sizeof(scratch)))
                continue;
            bool appended = guest_cmsg_append(abi, guest_msg_control, required_msg_control, &guest_msg_control_len,
                    fake_level, fake_type, fake_data, fake_data_len);
            assert(appended);
        }
        if (dgram_scm != NULL) {
            // In-band dgram parcel (no host cmsg carries it; the cookie
            // in the datagram header did).
            fd_t fds[dgram_scm->num_fds];
            for (unsigned i = 0; i < dgram_scm->num_fds; i++) {
                fd_retain(dgram_scm->fds[i]); // f_install takes ownership; scm_free releases separately
                fds[i] = f_install(dgram_scm->fds[i], scm_install_flags);
                STRACE(" receiving dgram fd %d", fds[i]);
            }
            bool appended = guest_cmsg_append(abi, guest_msg_control, required_msg_control, &guest_msg_control_len,
                    SOL_SOCKET_, SCM_RIGHTS_, fds, sizeof(fd_t) * dgram_scm->num_fds);
            assert(appended);
        }
        for (unsigned i = 0; i < extra.count; i++) {
            struct extra_cmsg *m = &extra.msg[i];
            if (m->level == SOL_SOCKET_ && m->type != SCM_PIDFD_)
                continue;
            if (m->type == SCM_PIDFD_ && m->level == SOL_SOCKET_) {
                // (An error is said in the descriptor's place.)
                struct fd *pidfd = ucred_pidfd(&sender);
                fd_t f = IS_ERR(pidfd) ? (fd_t) PTR_ERR(pidfd) : f_install(pidfd, O_CLOEXEC_);
                memcpy(m->data, &f, sizeof(f));
            }
            (void) guest_cmsg_append(abi, guest_msg_control, required_msg_control, &guest_msg_control_len,
                    m->level, m->type, m->data, m->len);
        }
        if (user_write(msg_fake->msg_control, guest_msg_control, guest_msg_control_len)) {
            free(guest_msg_control);
            return _EFAULT;
        }
        free(guest_msg_control);
        msg_fake->msg_controllen = guest_msg_control_len;
    }
    return 0;
}

// What a packet socket has asked to be told with each packet.
static int recvmsg_packet_control(struct fd *sock, enum guest_abi abi, const struct packet_aux *aux,
        struct guest_msghdr_marshaled *msg_fake) {
    struct extra_cmsgs extra = {0};
    const struct { uint32_t status, len, kept; uint16_t mac, net, vlan_tci, vlan_tpid; } data = {
        .status = aux->status, .len = aux->len, .kept = aux->kept, .net = aux->net,
    };
    if (sock->socket.wants & SOCK_WANTS_ANY_STAMP) {
        const struct timeval at = {.tv_sec = aux->sec, .tv_usec = aux->nsec / 1000};
        extra_timestamp(&extra, sock->socket.wants, abi, &at);
    }
    if (packet_wants_aux(sock))
        extra_add(&extra, SOL_PACKET_, PACKET_AUXDATA_, &data, sizeof(data));
    uint8_t buffer[256];
    const size_t room = msg_fake->msg_controllen < sizeof(buffer) ? (size_t) msg_fake->msg_controllen : sizeof(buffer);
    size_t used = 0;
    for (unsigned i = 0; i < extra.count; i++)
        if (!guest_cmsg_append(abi, buffer, room, &used, extra.msg[i].level, extra.msg[i].type, extra.msg[i].data, extra.msg[i].len))
            msg_fake->msg_flags |= MSG_CTRUNC_;
    msg_fake->msg_controllen = used;
    return used != 0 && user_write(msg_fake->msg_control, buffer, used) ? _EFAULT : 0;
}

// recvmsg on a netlink socket, which is answered by netlink_handle_recvmsg
// rather than a host socket, and on a packet socket (packet_recvmsg). Frees what sys_recvmsg_guest_abi allocated and
// returns its result.
static int_t recvmsg_netlink(struct fd *sock, int_t flags, guest_addr_t msghdr_addr,
        enum guest_abi abi, struct msghdr *msg, struct guest_msghdr_marshaled *msg_fake,
        struct iovec *msg_iov, struct guest_iovec_ *msg_iov_fake, void *real_msg_control,
        char *msg_name, const char *msg_name_stack) {
    const bool packet = sock->socket.domain == PF_PACKET_;
    struct packet_aux aux = {0};
    ssize_t res = 0;
    TASK_MAY_BLOCK { // see the recvfrom path
        res = packet ? packet_recvmsg(sock, msg, flags, &aux) : netlink_handle_recvmsg(sock, msg, flags);
    }
    if (res >= 0) {
        size_t n = (size_t) res;
        for (size_t i = 0; i < (size_t) msg->msg_iovlen; i++) {
            size_t chunk_size = msg_iov[i].iov_len;
            if (chunk_size > n)
                chunk_size = n;
            if (chunk_size != 0)
                if (user_write(msg_iov_fake[i].base, msg_iov[i].iov_base, chunk_size)) {
                    free_msghdr_iov(msg_iov, msg->msg_iovlen);
                    free(msg_iov_fake);
                    free(real_msg_control);
                    if (msg_name != msg_name_stack)
                        free(msg_name);
                    return _EFAULT;
                }
            n -= chunk_size;
        }
    }
    free_msghdr_iov(msg_iov, msg->msg_iovlen);
    free(msg_iov_fake);
    free(real_msg_control);
    if (res < 0) {
        if (msg_name != msg_name_stack)
            free(msg_name);
        return res;
    }
    if (msg->msg_name != NULL) {
        int err = packet ? packet_addr_write(msg_fake->msg_name, msg->msg_name, msg_fake->msg_namelen, msg->msg_namelen) :
            netlink_sockaddr_write(msg_fake->msg_name, msg->msg_name, &msg->msg_namelen);
        if (err < 0) {
            if (msg_name != msg_name_stack)
                free(msg_name);
            return err;
        }
    }
    msg_fake->msg_namelen = msg->msg_namelen;
    msg_fake->msg_flags = sock_flags_from_real(msg->msg_flags);
    if (msg_name != msg_name_stack)
        free(msg_name);
    int err = 0;
    if (packet)
        err = recvmsg_packet_control(sock, abi, &aux, msg_fake);
    else
        msg_fake->msg_controllen = 0;
    if (err == 0)
        err = write_guest_msghdr(msghdr_addr, abi, msg_fake);
    if (err < 0)
        return err;
    return res;
}

// More than any datagram holds: a unix one is bounded by its sender's SO_SNDBUF.
#define DGRAM_LONGEST (256 * 1024)

// After recvmsg's read on an AF_LOCAL datagram socket: the in-band header taken
// off the front, which is the sender's credentials, and a parcel of descriptors
// on a real read.
static void recvmsg_unix_dgram_done(const struct unix_dgram_cred_hdr *dgram_hdr, int_t flags,
        ssize_t *res, bool *have_dgram_cred, struct scm **dgram_scm) {
    if (*res >= (ssize_t) sizeof(*dgram_hdr) && dgram_hdr->magic == UNIX_DGRAM_CRED_MAGIC) {
        *res -= sizeof(*dgram_hdr);
        *have_dgram_cred = true;
        // In-band SCM_RIGHTS parcel (see unix_dgram_cred_hdr). Consume
        // only on a real read; a MSG_PEEK gets descriptors of its own, as on
        // Linux, and the later real read still finds the parcel registered.
        if (dgram_hdr->scm_cookie != 0)
            *dgram_scm = flags & MSG_PEEK_ ? unix_dgram_scm_copy(dgram_hdr->scm_cookie)
                : unix_dgram_scm_take(dgram_hdr->scm_cookie);
    }
}

// Whether a datagram was cut off, and how long it was, from what it left in the
// buffer after the caller's own. Not from the host: its MSG_TRUNC comes back set
// on macOS even for a datagram that fit (an input MSG_TRUNC the host echoes), it
// counts the in-band cred header, and it does not say the length. A spurious
// MSG_TRUNC on the notify socket is FATAL: systemd treats it as "Received notify
// message exceeded maximum size" and drops every sd_notify READY=1, so
// journald/udevd/etc. never leave "activating" and boot wedges before
// basic.target.
static void recvmsg_dgram_length(struct msghdr *msg, int_t flags, ssize_t *res) {
    if (*res < 0)
        return;
    size_t caller_cap = sock_iov_requested(msg->msg_iov, msg->msg_iovlen);
    if ((size_t) *res > caller_cap) {
        msg->msg_flags |= MSG_TRUNC;
        if (!(flags & MSG_TRUNC_))
            *res = (ssize_t) caller_cap;
    } else {
        msg->msg_flags &= ~MSG_TRUNC;
    }
}

static int_t sys_recvmsg_guest_abi(fd_t sock_fd, guest_addr_t msghdr_addr, int_t flags,
        enum guest_abi abi) {
    STRACE("recvmsg(%d, %#llx, %d)", sock_fd, (unsigned long long) msghdr_addr, flags);
    // MSG_CMSG_CLOEXEC applies to every fd this call installs from SCM_RIGHTS.
    // It was ignored, so a descriptor a program had explicitly asked to be
    // close-on-exec arrived without it and leaked into the next exec -- and
    // there is no race-free way for the caller to repair that afterwards,
    // which is the entire reason the flag exists.
    int scm_install_flags = (flags & MSG_CMSG_CLOEXEC_) ? O_CLOEXEC_ : 0;
    int_t sock_err;
    struct fd *sock = sock_getfd(sock_fd, &sock_err);
    if (sock == NULL)
        return sock_err;

    struct msghdr msg = {};
    struct guest_msghdr_marshaled msg_fake;
    int err = read_guest_msghdr(msghdr_addr, abi, &msg_fake);
    if (err < 0)
        return err;

    int real_flags = sock_flags_to_real(flags);
    if (real_flags < 0)
        return _EINVAL;

    // msg_iovec (no initial content)
    struct guest_iovec_ *msg_iov_fake = read_guest_iovecs(&msg_fake, abi);
    if (IS_ERR(msg_iov_fake))
        return PTR_ERR(msg_iov_fake);
    bool errqueue = (flags & MSG_ERRQUEUE_) && sock_errqueue_is_inet(sock);
    if (errqueue && !sock_has_ipv6_errqueue(sock)) {
        free(msg_iov_fake);
        return _EAGAIN;
    }
    if (errqueue)
        real_flags |= MSG_DONTWAIT;
    // As sys_recvfrom_common: a stream is asked for what there is memory for.
    bool of_nothing = false;
    // MSG_TRUNC on TCP throws it away, as there.
    const bool discard = (flags & MSG_TRUNC_) && !errqueue && sock->socket.type == SOCK_STREAM_ &&
        (sock->socket.domain == AF_INET_ || sock->socket.domain == AF_INET6_);
    if (sock->socket.type == SOCK_STREAM_ && !discard) {
        bool whole = true;
        size_t room = 0, first = msg_fake.msg_iovlen;   // the first that asks for something
        for (size_t i = 0; i < msg_fake.msg_iovlen; i++) {
            size_t len = msg_iov_fake[i].len, reach = whole ? user_reach(msg_iov_fake[i].base, len, true) : 0;
            if (len > 0 && first == msg_fake.msg_iovlen)
                first = i;
            room += reach;
            whole = whole && reach == len;
            msg_iov_fake[i].len = reach;
        }
        // And of none, one byte is looked at once there is one: to be refused,
        // or, when nothing was asked for, left alone.
        if (room == 0) {
            of_nothing = first == msg_fake.msg_iovlen;
            msg_iov_fake[of_nothing ? 0 : first].len = 1;
            flags = (flags | MSG_PEEK_) & ~MSG_WAITALL_;
            real_flags = (real_flags | MSG_PEEK) & ~MSG_WAITALL;
        }
    }
    struct iovec *msg_iov = NULL;
    if (msg_fake.msg_iovlen != 0) {
        msg_iov = calloc(msg_fake.msg_iovlen, sizeof(*msg_iov));
        if (msg_iov == NULL) {
            free(msg_iov_fake);
            return _ENOMEM;
        }
    }

    // msg_name
    char msg_name_stack[128];
    char *msg_name = msg_name_stack;
    if (msg_fake.msg_namelen > sizeof(msg_name_stack)) {
        msg_name = malloc(msg_fake.msg_namelen);
        if (msg_name == NULL) {
            free(msg_iov_fake);
            free(msg_iov);
            return _ENOMEM;
        }
    }
    if (msg_fake.msg_name != 0) {
        msg.msg_name = msg_name;
        msg.msg_namelen = msg_fake.msg_namelen;
        // (Room for the path the host names a private network namespace's
        // sender by; see sys_recvfrom_common.)
        if ((sock->socket.net_emul || sock_is_udp(sock)) && msg_name == msg_name_stack)
            msg.msg_namelen = sizeof(msg_name_stack);
    } else if ((sock_net_emul_dgram(sock) || sock_is_udp(sock)) && msg_fake.msg_controllen != 0) {
        // (Asked of the host all the same: extra_emul_dst and net_main_control
        // read it.)
        msg.msg_name = msg_name;
        msg.msg_namelen = sizeof(msg_name_stack);
    } else {
        msg.msg_name = NULL;
        msg.msg_namelen = 0;
    }

    uint_t guest_controllen_max = msg_fake.msg_controllen;
    char local_rights_msg_control[CMSG_SPACE(sizeof(int))] = {};
    void *real_msg_control = NULL;
    // On MSG_PEEK over an AF_LOCAL socket, do NOT request ancillary data from
    // the host. macOS duplicates the SCM_RIGHTS sentinel fd on a peek and that
    // disturbs the control data still queued for the message, so the following
    // real recvmsg delivered a corrupt/mismatched fd (reproduced: peek then
    // read yields the sentinel/directory fd -> EBADF on the guest's first
    // read). Peeking only the data leaves our scm queue and the host's
    // ancillary pristine; the fds arrive correctly on the real read, which is
    // exactly what peek-to-size callers (dbus, systemd) do.
    bool peek_af_local = (flags & MSG_PEEK_) && sock->socket.domain == AF_LOCAL_;
    if (msg_fake.msg_controllen != 0 && !peek_af_local) {
        size_t real_msg_controllen = guest_controllen_max;
        if (sock->socket.domain == AF_LOCAL_ && real_msg_controllen < sizeof(local_rights_msg_control))
            real_msg_controllen = sizeof(local_rights_msg_control);
        // Room for what only AOK asked the host for.
        if (sock->socket.wants & SOCK_WANTS_EXTRA)
            real_msg_controllen += 128;
        real_msg_control = calloc(1, real_msg_controllen);
        if (real_msg_control == NULL) {
            free(msg_iov_fake);
            free(msg_iov);
            if (msg_name != msg_name_stack)
                free(msg_name);
            return _ENOMEM;
        }
        msg.msg_control = real_msg_control;
        msg.msg_controllen = real_msg_controllen;
    } else {
        msg.msg_control = NULL;
        msg.msg_controllen = 0;
    }
    msg.msg_iov = msg_iov;
    msg.msg_iovlen = msg_fake.msg_iovlen;
    // (SOCK_MAX_IO for the whole call, as sys_sendmsg_guest_abi.)
    size_t iov_total = 0;
    bool iov_nomem = false;
    for (size_t i = 0; i < (size_t) msg.msg_iovlen; i++) {
        size_t want = SOCK_MAX_IO - iov_total;
        if (msg_iov_fake[i].len < want)
            want = msg_iov_fake[i].len;
        iov_total += want;
        msg_iov[i].iov_len = want;
        msg_iov[i].iov_base = malloc(want != 0 ? want : 1);
        if (msg_iov[i].iov_base == NULL)
            iov_nomem = true;
    }
    if (iov_nomem) {
        free_msghdr_iov(msg_iov, msg.msg_iovlen);
        free(msg_iov_fake);
        free(real_msg_control);
        if (msg_name != msg_name_stack)
            free(msg_name);
        return _ENOMEM;
    }

    if (sock_is_initctl_sink(sock)) {
        msg_fake.msg_namelen = 0;
        msg_fake.msg_controllen = 0;
        msg_fake.msg_flags = 0;
        free_msghdr_iov(msg_iov, msg.msg_iovlen);
        free(msg_iov_fake);
        free(real_msg_control);
        if (msg_name != msg_name_stack)
            free(msg_name);
        err = write_guest_msghdr(msghdr_addr, abi, &msg_fake);
        if (err < 0)
            return err;
        return 0;
    }

    if (sock->socket.domain == AF_NETLINK_ || sock->socket.domain == PF_PACKET_)
        return recvmsg_netlink(sock, flags, msghdr_addr, abi, &msg, &msg_fake, msg_iov,
                msg_iov_fake, real_msg_control, msg_name, msg_name_stack);

    if (sock->socket.domain == AF_LOCAL_) {
        int peer_err = unix_socket_finish_peer(sock);
        if (peer_err < 0) {
            free_msghdr_iov(msg_iov, msg.msg_iovlen);
            free(msg_iov_fake);
            free(real_msg_control);
            if (msg_name != msg_name_stack)
                free(msg_name);
            return peer_err;
        }
    }
    int ready = net_stack_ready(sock, !socket_call_is_blocking(sock, real_flags));
    if (ready < 0) {
        free_msghdr_iov(msg_iov, msg.msg_iovlen);
        free(msg_iov_fake);
        free(real_msg_control);
        if (msg_name != msg_name_stack)
            free(msg_name);
        return ready;
    }

    // AF_LOCAL datagrams arrive with an in-band cred header (see struct
    // unix_dgram_cred_hdr): receive through a shadow msghdr whose first iov
    // lands the header in a scratch struct, leaving the caller's iovs to
    // receive only real payload. The original msg (and its cleanup paths)
    // stay untouched; mutated fields are copied back after the call.
    bool unix_dgram = sock_is_unix_dgram(sock);
    struct unix_dgram_cred_hdr dgram_hdr = {};
    struct iovec *dgram_iov = NULL;
    struct msghdr host_recv_msg = msg;
    // And a buffer after the caller's, for what does not fit there: a byte of it
    // says there is more, and with MSG_TRUNC all of it, how much. (Darwin answers
    // a read of nothing with 0, whether or not there is a datagram: a byte asked
    // for makes it look.)
    bool measured = unix_dgram || (sock->socket.type != SOCK_STREAM_ && !sock_is_unix_seqpacket(sock) && !errqueue &&
        ((flags & MSG_TRUNC_) || sock_iov_requested(msg.msg_iov, msg.msg_iovlen) == 0));
    size_t rest_size = flags & MSG_TRUNC_ ? DGRAM_LONGEST : 1;
    char rest_byte, *rest = &rest_byte;
    if (measured) {
        dgram_iov = malloc((msg.msg_iovlen + 2) * sizeof(struct iovec));
        if (rest_size > 1)
            rest = malloc(rest_size);
        if (dgram_iov == NULL || rest == NULL) {
            free(dgram_iov);
            if (rest != &rest_byte)
                free(rest);
            free_msghdr_iov(msg_iov, msg.msg_iovlen);
            free(msg_iov_fake);
            free(real_msg_control);
            if (msg_name != msg_name_stack)
                free(msg_name);
            return _ENOMEM;
        }
        size_t before = 0;
        if (unix_dgram)
            dgram_iov[before++] = (struct iovec) {.iov_base = &dgram_hdr, .iov_len = sizeof(dgram_hdr)};
        memcpy(&dgram_iov[before], msg.msg_iov, msg.msg_iovlen * sizeof(struct iovec));
        dgram_iov[before + msg.msg_iovlen] = (struct iovec) {.iov_base = rest, .iov_len = rest_size};
        host_recv_msg.msg_iov = dgram_iov;
        host_recv_msg.msg_iovlen = msg.msg_iovlen + before + 1;
    }
    struct msghdr *host_msg = measured ? &host_recv_msg : &msg;
    // A SEQPACKET frame's header goes to scratch the same way (see
    // unix_seqpacket_recvmsg).
    bool unix_seqpacket = sock_is_unix_seqpacket(sock);
    struct unix_seqpacket_hdr seq_hdr = {};
    ssize_t res = 0;
    // See the recvfrom path for why MSG_WAITALL cannot reach a nonblocking
    // host socket. Same emulation, over the iovec array instead of a buffer.
    size_t recv_requested = sock_iov_requested(msg.msg_iov, msg.msg_iovlen);
    bool waitall = (real_flags & MSG_WAITALL) && !unix_dgram &&
        socket_call_is_blocking(sock, real_flags) && socket_is_stream(sock);
    bool waitall_peek = waitall && (real_flags & MSG_PEEK);
    int host_flags = waitall ? (real_flags & ~MSG_WAITALL) : real_flags;
    size_t got = 0;
    struct iovec *resume_iov = NULL;
    int resume_iovlen = 0;
    struct msghdr resume_msg = {};
    struct socket_io_wait wait = {};
    bool peer_gone_dropped = false;
    socket_force_host_nonblock(sock);
    const size_t peek_skip = errqueue || (real_flags & MSG_OOB) ? 0 : sock_peek_offset(sock, host_flags);
    TASK_MAY_BLOCK {
        while (1) {
            sigset_t oldmask;
            // Not around a SEQPACKET read, nor a non-blocking call; see
            // sys_recvfrom_common.
            // (Asked each time round: a rule may come while this waits.)
            const bool host_ping = sock_hears_some(sock);
            bool host_call_guarded = !unix_seqpacket && !host_ping && socket_call_is_blocking(sock, real_flags);
            if (host_call_guarded && !socket_blocking_syscall_begin(&oldmask)) {
                // A stray poke is not an interruption; see sys_recvfrom_common.
                if (!socket_guest_signal_pending())
                    continue;
                res = errno_map();
                errno = 0;
                break;
            }
            if (host_ping)
                sock_hearing(sock, true);
            errno = 0;
            struct msghdr *attempt = resume_iov != NULL ? &resume_msg : host_msg;
            if (errqueue) {
                res = recvmsg_ipv6_errqueue(sock, attempt);
            } else if (unix_seqpacket) {
                res = unix_seqpacket_recvmsg(sock, attempt, host_flags, &seq_hdr);
                // The sender, as Linux names an unbound one: the family alone.
                if (res >= 0 && attempt->msg_name != NULL) {
                    ((struct sockaddr *) attempt->msg_name)->sa_family = AF_UNIX;
                    attempt->msg_namelen = sizeof(sa_family_t);
                }
            } else if (peek_skip != 0) {
                res = sock_peek_past(sock, attempt, peek_skip, host_flags, &wait.queue_full);
            } else if (host_ping && (res = sock_ping_heard(sock)) <= 0) {
                if (res == 0)
                    errno = EAGAIN;
                res = -1;
            } else {
                res = sock_host_recvmsg(sock, attempt, host_flags);
            }
            if (host_ping) {
                res = udp_filter_cut(sock, res);
                sock_hearing(sock, false);
            }
            if (host_call_guarded)
                socket_blocking_syscall_end();
            if (res >= 0) {
                if (!waitall)
                    break;
                if (waitall_peek) {
                    // Nothing to accumulate: a peek re-reads from the front.
                    if (res == 0 || (size_t) res >= recv_requested)
                        break;
                } else {
                    got += (size_t) res;
                    if (res == 0 || got >= recv_requested) {
                        res = (ssize_t) got;
                        break;
                    }
                    if (resume_iov == NULL) {
                        resume_iov = malloc((size_t) msg.msg_iovlen * sizeof(*resume_iov));
                        if (resume_iov == NULL) {
                            res = (ssize_t) got;
                            break;
                        }
                        memcpy(resume_iov, msg.msg_iov,
                               (size_t) msg.msg_iovlen * sizeof(*resume_iov));
                        resume_iovlen = (int) msg.msg_iovlen;
                        resume_msg = *host_msg;
                        // The name and control buffers were filled by the
                        // first chunk; a continuation must not overwrite them.
                        resume_msg.msg_name = NULL;
                        resume_msg.msg_namelen = 0;
                        resume_msg.msg_control = NULL;
                        resume_msg.msg_controllen = 0;
                        socket_iov_advance(resume_iov, &resume_iovlen, got);
                    } else {
                        socket_iov_advance(resume_iov, &resume_iovlen, (size_t) res);
                    }
                    resume_msg.msg_iov = resume_iov;
                    resume_msg.msg_iovlen = resume_iovlen;
                }
                int wait_err = socket_wait_ready(sock, POLLIN, &wait);
                if (wait_err < 0) {
                    if (!waitall_peek)
                        res = (ssize_t) got;
                    break;
                }
                continue;
            }
            if (sock_io_drop_peer_gone(sock, &peer_gone_dropped))
                continue;
            if (socket_should_retry_io_eintr(sock, real_flags))
                continue;
            if (unix_dgram_read_over(sock, real_flags)) {
                res = 0;
                break;
            }
            if (socket_should_retry_io_eagain(sock, real_flags)) {
                int wait_err = socket_wait_ready(sock, POLLIN, &wait);
                if (wait_err < 0) {
                    res = got > 0 ? (ssize_t) got : wait_err;
                    errno = 0;
                    break;
                }
                continue;
            }
            if (got > 0)
                res = (ssize_t) got;
            break;
        }
    }
    free(resume_iov);
    bool have_dgram_cred = false;
    struct scm *dgram_scm = NULL;
    if (measured) {
        // Copy back the fields the kernel mutates in the msghdr it was given.
        msg.msg_namelen = host_recv_msg.msg_namelen;
        msg.msg_controllen = host_recv_msg.msg_controllen;
        msg.msg_flags = host_recv_msg.msg_flags;
        free(dgram_iov);
        if (rest != &rest_byte)
            free(rest);
    }
    if (unix_dgram)
        recvmsg_unix_dgram_done(&dgram_hdr, flags, &res, &have_dgram_cred, &dgram_scm);
    if (measured)
        recvmsg_dgram_length(&msg, flags, &res);
    if (of_nothing && res > 0)
        res = 0;
    if (res > 0 && !errqueue)
        sock_peek_moved(sock, (real_flags & MSG_PEEK) != 0, (size_t) res);
    if (res > 0 && !errqueue && sock_is_icmp(sock) && !sock->socket.net_emul)
        net_main_icmp_from(sock, &msg, (size_t) res, (real_flags & MSG_PEEK) != 0);
    if (res >= 0 && !errqueue)
        net_main_control(sock, msg.msg_name, &msg);
    // (A stream has no messages to cut off. Darwin repeats the flag it was given.)
    if (sock->socket.type == SOCK_STREAM_ && !errqueue)
        msg.msg_flags &= ~MSG_TRUNC;
    if (unix_seqpacket && res >= 0 && seq_hdr.magic == UNIX_SEQPACKET_MAGIC) {
        // The frame carried what a datagram's header carries: the sender's
        // credentials, and its descriptors, copied by a peek (see the
        // datagram case above). MSG_TRUNC asks for the message's own
        // length, which may be more than was copied.
        dgram_hdr.cred = seq_hdr.cred;
        have_dgram_cred = true;
        if (seq_hdr.scm_cookie != 0)
            dgram_scm = flags & MSG_PEEK_ ? unix_dgram_scm_copy(seq_hdr.scm_cookie)
                : unix_dgram_scm_take(seq_hdr.scm_cookie);
        if (flags & MSG_TRUNC_)
            res = (ssize_t) seq_hdr.len;
    }
    size_t requested = sock_iov_requested(msg.msg_iov, msg.msg_iovlen);
    err = 0;
    if (sock->urgent_held && res > 0 && !(real_flags & (MSG_OOB | MSG_PEEK)))
        sock_urgent_passed(sock, (size_t) res);
    if (res <= 0) {
        // A pending socket error outranks both EOF and EAGAIN, and AOK's own
        // poll probe may already have taken it off the host. See
        // sock_take_pending_error.
        int pending = sock_take_pending_error(sock);
        if (pending != 0) {
            res = -1;
            err = pending;
            sock_trace("recvmsg", sock, -1, err);
            sock_debug_event("recvmsg", sock, -1, err);
            goto out_recvmsg_done;
        }
    }
    if (res < 0) {
        if (res > -4096 && res < 0 && errno == 0)
            err = (int) res;
        else if (socket_should_map_unix_eperm_to_eagain(sock, real_flags))
            err = _EAGAIN;
        else
            err = errno_map();
        bool was_dead = sock->socket.conn_dead;
        sock_translate_err(sock, &err);
        err = unix_recv_unconnected_err(sock, err);
        // Already reported; a connection that is gone reads EOF from here on.
        if (was_dead && err == _ECONNRESET) {
            res = 0;
            err = 0;
            sock_trace("recvmsg", sock, 0, 0);
            goto out_recvmsg_done;
        }
        sock_trace("recvmsg", sock, -1, err);
        sock_debug_event("recvmsg", sock, -1, err);
        if (err == _EAGAIN)
            sock_x11_event("recvmsg-eagain", sock, -1, err, requested);
        else
            sock_x11_event("recvmsg-err", sock, -1, err, requested);
    } else {
        sock_trace("recvmsg", sock, res, 0);
        sock_debug_event("recvmsg", sock, res, 0);
        if (res == 0)
            sock_x11_event("recvmsg-eof", sock, 0, 0, requested);
        if (sock_trace_enabled()) {
            printk("INFO: net recvmsg-flags pid=%d comm=%s real=%d flags=%#x namelen=%u controllen=%zu\n",
                   current->pid, current->comm, sock->real_fd, msg.msg_flags,
                   (unsigned) msg.msg_namelen, msg.msg_controllen);
        }
    }
out_recvmsg_done:
    // don't return err quite yet, there are outstanding mallocs
    msg_fake.msg_flags = sock_flags_from_real(msg.msg_flags);

    // msg_iovec (changed)
    // copy as many bytes as were received, according to the return value
    size_t n = res;
    if (res < 0)
        n = 0;
    for (size_t i = 0; i < (size_t) msg.msg_iovlen; i++) {
        size_t chunk_size = msg_iov[i].iov_len;
        if (chunk_size > n)
            chunk_size = n;
        if (chunk_size > 0 && !discard)
            if (user_write(msg_iov_fake[i].base, msg_iov[i].iov_base, chunk_size))
                goto out_recvmsg_fault;
        n -= chunk_size;
    }
    free_msghdr_iov(msg_iov, msg.msg_iovlen);
    free(msg_iov_fake);

    // msg_control (changed)
    msg_fake.msg_controllen = 0;
    struct cmsghdr *cmsg = host_cmsg_first(&msg);
    struct cmsghdr *rights_cmsg = NULL;
    bool have_rights = false;
    for (struct cmsghdr *iter = cmsg; iter != NULL; iter = host_cmsg_next(&msg, iter)) {
        if (sock->socket.domain == AF_LOCAL_ &&
                iter->cmsg_level == SOL_SOCKET && iter->cmsg_type == SCM_RIGHTS) {
            have_rights = true;
            rights_cmsg = iter;
            break;
        }
    }
    bool want_passcred = sock->socket.domain == AF_LOCAL_ &&
        sock->socket.unix_passcred && res >= 0;
    struct scm *scm = NULL;
    if (have_rights) {
        int dummy_fd = ((int *) CMSG_DATA(rights_cmsg))[0];
        close(dummy_fd);

        lock(&sock->lock, 0);
        if (list_empty(&sock->socket.unix_scm)) {
            // Defensive: the host delivered our SCM_RIGHTS sentinel fd but no
            // struct scm is queued on this socket -- the two channels (the
            // host-side sentinel carrying the message and our own scm queue
            // carrying the real guest fds) have desynced. Never abort the
            // emulator over it: an assert here SIGABRT'd all of iSH mid-boot
            // on amd64 Arch (the desync came from MSG_PEEK duplicating the
            // sentinel -- now suppressed above). Deliver the message without
            // the fds instead of crashing.
            unlock(&sock->lock);
            have_rights = false;
        } else {
            scm = list_first_entry(&sock->socket.unix_scm, struct scm, queue);
            list_remove(&scm->queue);
            unlock(&sock->lock);
        }

        if (scm != NULL && res < 0) {
            scm_free(scm);
            free(real_msg_control);
            if (msg_name != msg_name_stack)
                free(msg_name);
            return err;
        }
    }

    if (res >= 0 && msg_fake.msg_control != 0 &&
            (cmsg != NULL || want_passcred || dgram_scm != NULL || (sock->socket.wants & SOCK_WANTS_EXTRA) ||
                (sock->socket.net_emul && (sock->socket.wants & (SOCK_WANTS_PKTINFO4 | SOCK_WANTS_PKTINFO6))))) {
        err = recvmsg_put_control(sock, abi, &msg, res, cmsg, have_rights, scm, dgram_scm,
                want_passcred, have_dgram_cred, &dgram_hdr.cred, guest_controllen_max,
                scm_install_flags, &msg_fake);
        if (err < 0) {
            if (scm != NULL)
                scm_free(scm);
            if (dgram_scm != NULL)
                scm_free(dgram_scm);
            free(real_msg_control);
            if (msg_name != msg_name_stack)
                free(msg_name);
            return err;
        }
    }
    if (scm != NULL)
        scm_free(scm);
    // Taken but undeliverable (no/too-small guest control buffer, CTRUNC,
    // error): the parcel's fds are released, matching Linux discarding
    // SCM_RIGHTS the receiver made no room for.
    if (dgram_scm != NULL)
        scm_free(dgram_scm);

    // by now the iovecs and scm have been freed so we can return
    if (res < 0) {
        free(real_msg_control);
        if (msg_name != msg_name_stack)
            free(msg_name);
        return err;
    }

    bool icmp_have = false, icmp_v6 = false;
    uint8_t icmp_from[16];
    if (sock->socket.net_emul_icmp && res > 0)
        icmp_have = net_emul_icmp_from_take(sock, (real_flags & MSG_PEEK) != 0, &icmp_v6, icmp_from);
    // msg_name (changed)
    if (msg_fake.msg_name == 0) {
        msg.msg_namelen = 0;
    } else if (msg.msg_name != 0) {
        if (sock->socket.net_emul_icmp)
            net_emul_icmp_from_report(sock, icmp_have, icmp_v6, icmp_from, msg.msg_name, &msg.msg_namelen);
        else if (sock->socket.net_emul)
            net_emul_from_host(sock, msg.msg_name, &msg.msg_namelen);
        else if (sock->socket.domain == AF_INET_)
            inet_nat_rewrite_src(sock, msg.msg_name);
        net_main_from(sock, msg.msg_name);
        int err;
        if (sock->socket.domain == AF_LOCAL_)
            err = unix_sender_write(sock, unix_dgram ? &dgram_hdr : NULL,
                    unix_dgram || unix_seqpacket ? have_dgram_cred : res > 0 && !(real_flags & MSG_OOB),
                    msg_fake.msg_name, msg_fake.msg_namelen, &msg.msg_namelen);
        else
            err = sockaddr_write(msg_fake.msg_name, msg.msg_name, msg_fake.msg_namelen, &msg.msg_namelen);
        if (err < 0) {
            free(real_msg_control);
            if (msg_name != msg_name_stack)
                free(msg_name);
            return err;
        }
    }
    msg_fake.msg_namelen = msg.msg_namelen;

    free(real_msg_control);
    if (msg_name != msg_name_stack)
        free(msg_name);
    err = write_guest_msghdr(msghdr_addr, abi, &msg_fake);
    if (err < 0)
        return err;
    return res;

out_recvmsg_fault:
    free_msghdr_iov(msg_iov, msg.msg_iovlen);
    free(msg_iov_fake);
    free(real_msg_control);
    if (msg_name != msg_name_stack)
        free(msg_name);
    return _EFAULT;
}

int_t sys_recvmsg_guest(fd_t sock_fd, guest_addr_t msghdr_addr, int_t flags) {
    return sys_recvmsg_guest_abi(sock_fd, msghdr_addr, flags, GUEST_ABI_I386);
}

int_t sys_recvmsg(fd_t sock_fd, addr_t msghdr_addr, int_t flags) {
    return sys_recvmsg_guest(sock_fd, msghdr_addr, flags);
}

int_t sys_recvmsg_amd64(fd_t sock_fd, addr_t msghdr_addr, int_t flags) {
    return sys_recvmsg_guest_abi(sock_fd, msghdr_addr, flags, GUEST_ABI_AMD64);
}

int_t sys_recvmsg_amd64_guest(fd_t sock_fd, guest_addr_t msghdr_addr, int_t flags) {
    return sys_recvmsg_guest_abi(sock_fd, msghdr_addr, flags, GUEST_ABI_AMD64);
}

// recvmmsg(2) as Linux's do_recvmmsg() runs it. `abi` is the layout of the
// mmsghdr array, `timeout_abi` the layout of the timeout: they differ for
// i386's recvmmsg_time64, which keeps 32-bit message headers but takes a
// 64-bit timespec.
//
// Linux's rules, all observable and all checked against it:
//  - a timeout that cannot be read is EFAULT, and one with a negative field or
//    tv_nsec past a second is EINVAL, before anything is received;
//  - after the first message the call goes on blocking for the rest of `vlen`
//    unless the caller set MSG_WAITFORONE (or the socket is non-blocking);
//  - the timeout is only looked at after each message, so it never cuts short
//    the wait for the first one, and a wait for a later one ends only when
//    that message arrives and the time is found to have run out (the BUGS
//    entry in recvmmsg(2));
//  - when at least one message came, the time left is written back.
// Until 2026-12-16 the timeout was ignored and MSG_DONTWAIT was added after the
// first message whatever the caller asked, so every call returned as if
// MSG_WAITFORONE had been passed: a server reading three datagrams with flags 0
// got one.
static int_t sys_recvmmsg_guest_abi(fd_t sock_fd, guest_addr_t msg_vec, uint_t vec_len, int_t flags,
        guest_addr_t timeout_addr, enum guest_abi abi, enum guest_abi timeout_abi) {
    struct timespec deadline = {0};
    struct timespec remaining = {0};
    bool have_timeout = timeout_addr != 0;
    bool zero_timeout = false;
    if (have_timeout) {
        struct timespec timeout;
        if (read_guest_timespec_abi(timeout_abi, timeout_addr, &timeout) < 0)
            return _EFAULT;
        if (timeout.tv_sec < 0 || timeout.tv_nsec < 0 || timeout.tv_nsec >= 1000000000L)
            return _EINVAL;
        zero_timeout = timespec_is_zero(timeout);
        if (!zero_timeout)
            deadline = timespec_add(timespec_now(CLOCK_MONOTONIC), timeout);
    }

    int num_received = 0;
    int recv_flags = flags & ~MSG_WAITFORONE_;
    size_t msg_stride = guest_mmsghdr_size(abi);
    size_t msg_len_offset = guest_mmsghdr_len_offset(abi);
    for (unsigned i = 0; i < vec_len; i++) {
        guest_addr_t msghdr = msg_vec + i * msg_stride;
        int_t res = sys_recvmsg_guest_abi(sock_fd, msghdr, recv_flags, abi);
        if (res >= 0) {
            guest_addr_t msg_len_addr = msghdr + msg_len_offset;
            if (user_put(msg_len_addr, res))
                res = _EFAULT;
        }
        if (res < 0) {
            if (num_received > 0)
                break;
            return res;
        }
        num_received++;
        if (flags & MSG_WAITFORONE_)
            recv_flags |= MSG_DONTWAIT_;
        if (have_timeout) {
            if (!zero_timeout)
                remaining = timespec_subtract(deadline, timespec_now(CLOCK_MONOTONIC));
            if (zero_timeout || !timespec_positive(remaining)) {
                remaining = (struct timespec) {0};
                break;
            }
        }
    }
    if (have_timeout && num_received > 0 &&
            write_guest_timespec_abi(timeout_abi, timeout_addr, &remaining) < 0)
        return _EFAULT;
    return num_received;
}

int_t sys_recvmmsg_guest(fd_t sock_fd, guest_addr_t msg_vec, uint_t vec_len, int_t flags, guest_addr_t timeout_addr) {
    return sys_recvmmsg_guest_abi(sock_fd, msg_vec, vec_len, flags, timeout_addr, GUEST_ABI_I386, GUEST_ABI_I386);
}

int_t sys_recvmmsg(fd_t sock_fd, addr_t msg_vec, uint_t vec_len, int_t flags, addr_t timeout_addr) {
    return sys_recvmmsg_guest(sock_fd, msg_vec, vec_len, flags, timeout_addr);
}

int_t sys_recvmmsg_time64_guest(fd_t sock_fd, guest_addr_t msg_vec, uint_t vec_len, int_t flags, guest_addr_t timeout_addr) {
    return sys_recvmmsg_guest_abi(sock_fd, msg_vec, vec_len, flags, timeout_addr, GUEST_ABI_I386, GUEST_ABI_AMD64);
}

int_t sys_recvmmsg_time64(fd_t sock_fd, addr_t msg_vec, uint_t vec_len, int_t flags, addr_t timeout_addr) {
    return sys_recvmmsg_time64_guest(sock_fd, msg_vec, vec_len, flags, timeout_addr);
}

int_t sys_recvmmsg_amd64(fd_t sock_fd, addr_t msg_vec, uint_t vec_len, int_t flags, addr_t timeout_addr) {
    return sys_recvmmsg_guest_abi(sock_fd, msg_vec, vec_len, flags, timeout_addr, GUEST_ABI_AMD64, GUEST_ABI_AMD64);
}

int_t sys_recvmmsg_amd64_guest(fd_t sock_fd, guest_addr_t msg_vec, uint_t vec_len, int_t flags, guest_addr_t timeout_addr) {
    return sys_recvmmsg_guest_abi(sock_fd, msg_vec, vec_len, flags, timeout_addr, GUEST_ABI_AMD64, GUEST_ABI_AMD64);
}

static int_t sys_sendmmsg_guest_abi(fd_t sock_fd, guest_addr_t msg_vec, uint_t vec_len, int_t flags,
        enum guest_abi abi) {
    int num_sent = 0;
    size_t msg_stride = guest_mmsghdr_size(abi);
    size_t msg_len_offset = guest_mmsghdr_len_offset(abi);
    for (unsigned i = 0; i < vec_len; i++) {
        guest_addr_t msghdr = msg_vec + i * msg_stride;
        int_t res = sys_sendmsg_guest_abi(sock_fd, msghdr, flags, abi);
        if (res >= 0) {
            guest_addr_t msg_len_addr = msghdr + msg_len_offset;
            if (user_put(msg_len_addr, res))
                res = _EFAULT;
        }
        if (res < 0) {
            // From the man page:
            // If an error occurs after at least one message has been sent, the
            // call succeeds, and returns the number of messages sent.  The
            // error code is lost.
            if (num_sent > 0)
                break;
            return res;
        }
        num_sent++;
        if (res == 0) {
            // This means the socket is non-blocking and can't be written to anymore.
            break;
        }
    }
    return num_sent;
}

int_t sys_sendmmsg_guest(fd_t sock_fd, guest_addr_t msg_vec, uint_t vec_len, int_t flags) {
    return sys_sendmmsg_guest_abi(sock_fd, msg_vec, vec_len, flags, GUEST_ABI_I386);
}

int_t sys_sendmmsg(fd_t sock_fd, addr_t msg_vec, uint_t vec_len, int_t flags) {
    return sys_sendmmsg_guest(sock_fd, msg_vec, vec_len, flags);
}

int_t sys_sendmmsg_amd64(fd_t sock_fd, addr_t msg_vec, uint_t vec_len, int_t flags) {
    return sys_sendmmsg_guest_abi(sock_fd, msg_vec, vec_len, flags, GUEST_ABI_AMD64);
}

int_t sys_sendmmsg_amd64_guest(fd_t sock_fd, guest_addr_t msg_vec, uint_t vec_len, int_t flags) {
    return sys_sendmmsg_guest_abi(sock_fd, msg_vec, vec_len, flags, GUEST_ABI_AMD64);
}
