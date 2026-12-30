#ifndef FS_SOCK_PACKET_RING_H
#define FS_SOCK_PACKET_RING_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>
#include "fs/sock.h"

// Memory that a packet socket shares with the program that reads it (PACKET_RX_RING,
// PACKET_TX_RING): frames are put there, and each says whose it is now. libpcap, and so
// tcpdump, listens in no other way. All of it is under the lock of fs/sock/packet.c.

enum { TPACKET_V1_, TPACKET_V2_, TPACKET_V3_ };
enum {
    TP_STATUS_KERNEL_ = 0, TP_STATUS_USER_ = 1, TP_STATUS_COPY_ = 2, TP_STATUS_LOSING_ = 4, TP_STATUS_BLK_TMO_ = 32,
    TP_STATUS_SEND_REQUEST_ = 1, TP_STATUS_SENDING_ = 2, TP_STATUS_WRONG_FORMAT_ = 4,
};

// What the options are given: struct tpacket_req3, of which the first two versions
// have the first four.
struct packet_ring_ask {
    uint32_t block_size, block_nr, frame_size, frame_nr;
    uint32_t timeout, priv, features;
};

struct packet_ring {
    struct packet_ring_ask as;      // block_nr 0: there is none
    uint8_t *at;                    // in the socket's memory
    size_t size;
    int version;
    bool wide;                      // a 64-bit program's struct tpacket_hdr
    unsigned head;                  // the frame that is next; of version 3, the block
    // Of version 3, the block that is being filled.
    bool open;
    uint8_t *next, *last;
    uint32_t packets;
    uint64_t sequence;
};

// One frame, as it is to be put there.
struct packet_ring_frame {
    const struct sockaddr_ll_ *from;
    const uint8_t *data;
    uint32_t len, kept;
    uint32_t net;                   // where in `data` the network header is
    bool raw;                       // `data` begins with the link's header
    unsigned reserve, vnet;
    bool losing;
    struct timespec now;
};

size_t packet_ring_head_size(int version, bool wide);
// 0, or what is wrong with it.
int packet_ring_check(const struct packet_ring_ask *ask, int version, bool wide, unsigned reserve, bool sends);
void packet_ring_begin(struct packet_ring *ring, uint8_t *at);

enum packet_ring_put { RING_FULL, RING_FULL_TOLD, RING_PUT, RING_PUT_TOLD };
// ..._TOLD when there is something new to read: in version 3 that is a whole block.
enum packet_ring_put packet_ring_put(struct packet_ring *ring, const struct packet_ring_frame *frame);
// Version 3: the block that is being filled is given to the program as it is.
bool packet_ring_retire(struct packet_ring *ring);
bool packet_ring_readable(const struct packet_ring *ring);

// The next frame that the program wants sent: its bytes and how many, or a negative error
// for one that is no frame; false when there is none. packet_ring_sent says what came of it.
bool packet_ring_send_next(struct packet_ring *ring, bool has_offset, bool raw, const uint8_t **data, int64_t *len);
void packet_ring_sent(struct packet_ring *ring, bool ok);

#endif
