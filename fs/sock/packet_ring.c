#include <string.h>
#include "fs/sock/packet_ring.h"
#include "kernel/errno.h"
#include "emu/memory.h"

#define ALIGN_UP(n, to) (((n) + (to) - 1) & ~((size_t) (to) - 1))
#define FRAME_ALIGN 16
#define BLOCK_HEAD 48           // struct tpacket_block_desc
#define ADDR_SIZE sizeof(struct sockaddr_ll_)

static void put32(uint8_t *at, uint32_t value) {
    memcpy(at, &value, sizeof(value));
}
static void put16(uint8_t *at, uint16_t value) {
    memcpy(at, &value, sizeof(value));
}
static uint32_t get32(const uint8_t *at) {
    uint32_t value;
    memcpy(&value, at, sizeof(value));
    return value;
}

// Whose a frame or a block is. The program writes it too, at any time.
static uint32_t status_get(const uint8_t *at) {
    return __atomic_load_n((const uint32_t *) (const void *) at, __ATOMIC_ACQUIRE);
}
static void status_set(const struct packet_ring *ring, uint8_t *at, uint32_t status) {
    if (ring->version == TPACKET_V1_ && ring->wide)
        put32(at + 4, 0);
    __atomic_store_n((uint32_t *) (void *) at, status, __ATOMIC_RELEASE);
}

size_t packet_ring_head_size(int version, bool wide) {
    return version == TPACKET_V3_ ? 48 : version == TPACKET_V2_ || wide ? 32 : 24;
}

static size_t block_room(const struct packet_ring_ask *ask) {
    return BLOCK_HEAD + ALIGN_UP((size_t) ask->priv, 8);
}

int packet_ring_check(const struct packet_ring_ask *ask, int version, bool wide, unsigned reserve, bool sends) {
    if (ask->block_nr == 0)
        return ask->frame_nr != 0 ? _EINVAL : 0;
    if ((int32_t) ask->block_size <= 0 || ask->block_size % PAGE_SIZE != 0)
        return _EINVAL;
    if (version == TPACKET_V3_ && !sends && block_room(ask) >= ask->block_size)
        return _EINVAL;
    if (ask->frame_size < ALIGN_UP(packet_ring_head_size(version, wide), FRAME_ALIGN) + ADDR_SIZE + (size_t) reserve ||
            ask->frame_size % FRAME_ALIGN != 0)
        return _EINVAL;
    const uint32_t each = ask->block_size / ask->frame_size;
    if (each == 0 || ask->block_size > UINT32_MAX / ask->block_nr || (uint64_t) each * ask->block_nr != ask->frame_nr)
        return _EINVAL;
    if (version == TPACKET_V3_ && sends && (ask->timeout != 0 || ask->priv != 0 || ask->features != 0))
        return _EINVAL;
    return 0;
}

static uint8_t *block_at(const struct packet_ring *ring, unsigned block) {
    return ring->at + (size_t) block * ring->as.block_size;
}

static uint8_t *frame_at(const struct packet_ring *ring, unsigned frame) {
    const unsigned each = ring->as.block_size / ring->as.frame_size;
    return block_at(ring, frame / each) + (size_t) (frame % each) * ring->as.frame_size;
}

// The block at the head is filled from here on, if the program has given it back.
static bool block_open(struct packet_ring *ring, struct timespec now) {
    uint8_t *block = block_at(ring, ring->head);
    if (status_get(block + 8) & TP_STATUS_USER_)
        return false;
    const uint32_t room = (uint32_t) block_room(&ring->as);
    const uint64_t sequence = ++ring->sequence;
    put32(block, TPACKET_V3_);
    put32(block + 4, BLOCK_HEAD);
    put32(block + 12, 0);
    put32(block + 16, room);
    put32(block + 20, room);
    memcpy(block + 24, &sequence, sizeof(sequence));
    put32(block + 32, (uint32_t) now.tv_sec);
    put32(block + 36, (uint32_t) now.tv_nsec);
    ring->next = block + room;
    ring->last = NULL;
    ring->packets = 0;
    ring->open = true;
    return true;
}

static void block_close(struct packet_ring *ring, uint32_t status) {
    uint8_t *block = block_at(ring, ring->head);
    put32(ring->last, 0);       // (there is no next one)
    memcpy(block + 40, ring->last + 4, 8);
    status_set(ring, block + 8, TP_STATUS_USER_ | status);
    ring->head = (ring->head + 1) % ring->as.block_nr;
    ring->open = false;
}

void packet_ring_begin(struct packet_ring *ring, uint8_t *at) {
    ring->at = at;
    ring->head = 0;
    ring->sequence = 0;
    ring->open = false;
}

bool packet_ring_retire(struct packet_ring *ring) {
    if (!ring->open || ring->packets == 0)
        return false;
    block_close(ring, TP_STATUS_BLK_TMO_);
    return true;
}

enum packet_ring_put packet_ring_put(struct packet_ring *ring, const struct packet_ring_frame *frame) {
    const size_t head = ALIGN_UP(packet_ring_head_size(ring->version, ring->wide), FRAME_ALIGN);
    size_t net = ALIGN_UP(head + ADDR_SIZE + (frame->raw && frame->net > 16 ? frame->net : 16), FRAME_ALIGN) + frame->reserve + frame->vnet;
    size_t mac = frame->raw ? net - frame->net : net;
    size_t kept = frame->kept;
    if (net > UINT16_MAX)
        return RING_FULL;
    const size_t most = ring->version == TPACKET_V3_ ? ring->as.block_size - block_room(&ring->as) : ring->as.frame_size;
    if (mac > most) {
        kept = 0;
        mac = most;
    } else if (mac + kept > most) {
        kept = most - mac;
    }

    enum packet_ring_put told = RING_PUT;
    uint32_t status = TP_STATUS_USER_ | (frame->losing ? TP_STATUS_LOSING_ : 0);
    uint8_t *at;
    if (ring->version != TPACKET_V3_) {
        at = frame_at(ring, ring->head);
        if (status_get(at) != TP_STATUS_KERNEL_)
            return RING_FULL;
        ring->head = (ring->head + 1) % ring->as.frame_nr;
        told = RING_PUT_TOLD;
    } else {
        const size_t takes = ALIGN_UP(mac + kept, 8);
        if (ring->open && ring->next + takes >= block_at(ring, ring->head) + ring->as.block_size) {
            block_close(ring, frame->losing ? TP_STATUS_LOSING_ : 0);
            told = RING_PUT_TOLD;
        }
        // (A block may be the program's from now on, and the next one be so still.)
        if (!ring->open && !block_open(ring, frame->now))
            return told == RING_PUT_TOLD ? RING_FULL_TOLD : RING_FULL;
        uint8_t *block = block_at(ring, ring->head);
        at = ring->next;
        ring->last = at;
        ring->next += takes;
        ring->packets++;
        put32(block + 12, ring->packets);
        put32(block + 20, (uint32_t) (ring->next - block));
        put32(at, (uint32_t) takes);
    }

    memset(at + 4, 0, head - 4);
    const uint32_t sec = (uint32_t) frame->now.tv_sec, nsec = (uint32_t) frame->now.tv_nsec;
    if (ring->version == TPACKET_V3_) {
        put32(at + 4, sec);
        put32(at + 8, nsec);
        put32(at + 12, (uint32_t) kept);
        put32(at + 16, frame->len);
        put16(at + 24, (uint16_t) mac);
        put16(at + 26, (uint16_t) net);
    } else {
        uint8_t *rest = at + (ring->version == TPACKET_V1_ && ring->wide ? 8 : 4);
        put32(rest, frame->len);
        put32(rest + 4, (uint32_t) kept);
        put16(rest + 8, (uint16_t) mac);
        put16(rest + 10, (uint16_t) net);
        put32(rest + 12, sec);
        put32(rest + 16, ring->version == TPACKET_V1_ ? nsec / 1000 : nsec);
    }
    memcpy(at + head, frame->from, ADDR_SIZE);
    if (frame->vnet != 0 && kept != 0)
        memset(at + mac - frame->vnet, 0, frame->vnet);
    memcpy(at + mac, frame->data, kept);
    if (ring->version == TPACKET_V3_)
        put32(at + 20, status);
    else
        status_set(ring, at, status);
    return told;
}

bool packet_ring_readable(const struct packet_ring *ring) {
    if (ring->as.block_nr == 0)
        return false;
    const unsigned count = ring->version == TPACKET_V3_ ? ring->as.block_nr : ring->as.frame_nr;
    const unsigned before = (ring->head != 0 ? ring->head : count) - 1;
    return status_get(ring->version == TPACKET_V3_ ? block_at(ring, before) + 8 : frame_at(ring, before)) != TP_STATUS_KERNEL_;
}

// ---- sending ----

static uint8_t *send_status_at(const struct packet_ring *ring) {
    return frame_at(ring, ring->head) + (ring->version == TPACKET_V3_ ? 20 : 0);
}

bool packet_ring_send_next(struct packet_ring *ring, bool has_offset, bool raw, const uint8_t **data, int64_t *len) {
    uint8_t *at = frame_at(ring, ring->head);
    if (status_get(send_status_at(ring)) != TP_STATUS_SEND_REQUEST_)
        return false;
    status_set(ring, send_status_at(ring), TP_STATUS_SENDING_);
    const size_t head = ALIGN_UP(packet_ring_head_size(ring->version, ring->wide), FRAME_ALIGN);
    size_t offset = head;
    const uint8_t *rest = at + (ring->version == TPACKET_V3_ ? 16 : ring->version == TPACKET_V1_ && ring->wide ? 8 : 4);
    *len = get32(rest);
    if (has_offset) {
        // The program says where in the frame it is.
        uint16_t said;
        memcpy(&said, ring->version == TPACKET_V3_ ? at + (raw ? 24 : 26) : rest + (raw ? 8 : 10), sizeof(said));
        offset = said;
        if (offset < head || offset >= ring->as.frame_size) {
            *len = _EINVAL;
            return true;
        }
    }
    if (ring->version == TPACKET_V3_ && get32(at) != 0)
        *len = _EINVAL;         // (frames of one size only)
    else if ((uint64_t) *len > ring->as.frame_size - offset)
        *len = _EMSGSIZE;
    *data = at + offset;
    return true;
}

void packet_ring_sent(struct packet_ring *ring, bool ok) {
    status_set(ring, send_status_at(ring), ok ? TP_STATUS_KERNEL_ : TP_STATUS_WRONG_FORMAT_);
    if (ok)
        ring->head = (ring->head + 1) % ring->as.frame_nr;
}
