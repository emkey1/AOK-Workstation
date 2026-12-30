#ifndef FS_SOCK_FILTER_H
#define FS_SOCK_FILTER_H

// Classic BPF, as SO_ATTACH_FILTER takes it: a small program that looks at a packet
// and says how much of it the socket is to have (fs/sock/filter.c).

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// struct sock_filter, the same for every guest.
struct sock_filter_op {
    uint16_t code;
    uint8_t jt, jf;
    uint32_t k;
};
#define SOCK_FILTER_MAX 4096

// Would Linux take it? 0 or _EINVAL.
int sock_filter_check(const struct sock_filter_op *ops, unsigned count);

struct sock_filter_packet {
    const uint8_t *data;        // from the link's header on
    size_t len;
    size_t start;               // where the socket's data begins: 0, or past that header
    size_t net;                 // where the network header is
    uint16_t protocol;          // host order
    uint16_t hatype;
    uint8_t pkttype;
    int ifindex;
};
// How many bytes of the packet it lets in, from `start` on; 0 for none.
uint32_t sock_filter_run(const struct sock_filter_op *ops, unsigned count, const struct sock_filter_packet *packet);

#endif
