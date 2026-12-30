// The memory that a packet socket shares with whoever reads it (PACKET_RX_RING), which is
// how libpcap listens, and so tcpdump; PACKET_TX_RING, PACKET_FANOUT and PACKET_VNET_HDR.
//
// Frames come in by a tap. Which rings are taken and which are not, where in a ring a
// frame lies, whose it is, when poll says so, and what is lost with a full one, for the
// three versions of its layout. Every answer is Linux 6.12's.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/if_tun.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define PROTO 0x88b5
#define V3_HEAD sizeof(struct tpacket_block_desc)

static int failures, tap, dev;

static void is(const char *what, long got, long want) {
    if (got != want || getenv("VERBOSE") != NULL)
        printf("%s %s: %ld%s%ld\n", got == want ? "ok  " : "FAIL", what, got, got == want ? " = " : ", not ", want);
    failures += got != want;
}

static int result(int r) {
    return r < 0 ? -errno : r;
}

static int packet_socket(int type) {
    int s = socket(AF_PACKET, type, htons(PROTO));
    struct sockaddr_ll at = {.sll_family = AF_PACKET, .sll_protocol = htons(PROTO), .sll_ifindex = dev};
    if (s < 0 || bind(s, (void *) &at, sizeof(at)) < 0) {
        perror("packet socket");
        exit(1);
    }
    return s;
}

static int set(int s, int option, int value) {
    return result(setsockopt(s, SOL_PACKET, option, &value, sizeof(value)));
}

static int ring(int s, int which, unsigned block, unsigned blocks, unsigned frame, unsigned frames, unsigned tov, unsigned priv) {
    struct tpacket_req3 r = {.tp_block_size = block, .tp_block_nr = blocks, .tp_frame_size = frame, .tp_frame_nr = frames,
        .tp_retire_blk_tov = tov, .tp_sizeof_priv = priv};
    return result(setsockopt(s, SOL_PACKET, which, &r, sizeof(r)));
}

// A frame from outside, `len` bytes and marked.
static void arrive(int mark, int len) {
    uint8_t f[2000] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 0, 0, 0, 0, 9, PROTO >> 8, PROTO & 255, (uint8_t) mark};
    for (int i = 15; i < len; i++)
        f[i] = (uint8_t) i;
    if (write(tap, f, (size_t) len) != len)
        perror("tap");
}

static int ready(int s, int ms) {
    struct pollfd p = {.fd = s, .events = POLLIN};
    return poll(&p, 1, ms) > 0 ? p.revents : 0;
}

static struct tpacket_stats counts(int s) {
    struct tpacket_stats_v3 st = {0};
    socklen_t n = sizeof(st);
    getsockopt(s, SOL_PACKET, PACKET_STATISTICS, &st, &n);
    return (struct tpacket_stats) {.tp_packets = st.tp_packets, .tp_drops = st.tp_drops};
}

static void refusals(void) {
    int s = packet_socket(SOCK_RAW);
    is("no blocks, no frames", ring(s, PACKET_RX_RING, 0, 0, 0, 0, 0, 0), 0);
    is("no blocks, some frames", ring(s, PACKET_RX_RING, 0, 0, 0, 1, 0, 0), -EINVAL);
    is("a block of no page", ring(s, PACKET_RX_RING, 1000, 1, 1000, 1, 0, 0), -EINVAL);
    is("a frame too small", ring(s, PACKET_RX_RING, 4096, 1, 48, 85, 0, 0), -EINVAL);
    is("a frame not aligned", ring(s, PACKET_RX_RING, 4096, 1, 1000, 4, 0, 0), -EINVAL);
    is("a frame bigger than a block", ring(s, PACKET_RX_RING, 4096, 1, 8192, 1, 0, 0), -EINVAL);
    is("a wrong count", ring(s, PACKET_RX_RING, 4096, 2, 1024, 7, 0, 0), -EINVAL);
    is("a short request", result(setsockopt(s, SOL_PACKET, PACKET_RX_RING, &(int) {0}, 4)), -EINVAL);
    is("mapped with none", mmap(NULL, 4096, PROT_READ, MAP_SHARED, s, 0) == MAP_FAILED ? -errno : 0, -EINVAL);
    is("version 3", set(s, PACKET_VERSION, TPACKET_V3), 0);
    is("version 9", set(s, PACKET_VERSION, 9), -EINVAL);
    is("version 3 with 16 bytes", result(setsockopt(s, SOL_PACKET, PACKET_RX_RING, &(struct tpacket_req) {4096, 1, 2048, 2}, 16)), -EINVAL);
    is("nothing left of a block", ring(s, PACKET_RX_RING, 4096, 1, 2048, 2, 0, 4048), -EINVAL);
    is("sent with a time", ring(s, PACKET_TX_RING, 4096, 1, 2048, 2, 10, 0), -EINVAL);
    is("a ring", ring(s, PACKET_RX_RING, 8192, 2, 2048, 8, 0, 0), 0);
    is("another", ring(s, PACKET_RX_RING, 8192, 2, 2048, 8, 0, 0), -EBUSY);
    is("version with a ring", set(s, PACKET_VERSION, TPACKET_V2), -EBUSY);
    is("reserve with a ring", set(s, PACKET_RESERVE, 4), -EBUSY);
    is("half mapped", mmap(NULL, 8192, PROT_READ, MAP_SHARED, s, 0) == MAP_FAILED ? -errno : 0, -EINVAL);
    is("mapped from inside", mmap(NULL, 16384, PROT_READ, MAP_SHARED, s, 4096) == MAP_FAILED ? -errno : 0, -EINVAL);
    void *m = mmap(NULL, 16384, PROT_READ | PROT_WRITE, MAP_SHARED, s, 0);
    is("mapped", m == MAP_FAILED ? -errno : 0, 0);
    is("taken away when mapped", ring(s, PACKET_RX_RING, 0, 0, 0, 0, 0, 0), -EBUSY);
    munmap(m, 16384);
    is("taken away", ring(s, PACKET_RX_RING, 0, 0, 0, 0, 0, 0), 0);
    is("version with none", set(s, PACKET_VERSION, TPACKET_V2), 0);
    for (int v = 0; v < 4; v++) {
        int head = v;
        socklen_t n = sizeof(head);
        const int r = result(getsockopt(s, SOL_PACKET, PACKET_HDRLEN, &head, &n));
        is("a head's length", r < 0 ? r : head, v == 0 ? (long) sizeof(struct tpacket_hdr) : v == 1 ? 32 : v == 2 ? 48 : -EINVAL);
    }
    close(s);
}

// Versions 1 and 2: four frames of 2 KB.
static void frames(int version, int type) {
    char what[80];
#define IS(name, got, want) (snprintf(what, sizeof(what), "v%d %s: %s", version + 1, type == SOCK_RAW ? "raw" : "dgram", name), is(what, got, want))
    int s = packet_socket(type);
    set(s, PACKET_VERSION, version);
    IS("reserve", set(s, PACKET_RESERVE, 8), 0);
    IS("ring", ring(s, PACKET_RX_RING, 4096, 2, 2048, 4, 0, 0), 0);
    uint8_t *m = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, s, 0);
    if (m == MAP_FAILED) {
        IS("mapped", -errno, 0);
        return;
    }
    IS("nothing yet", ready(s, 0), 0);
    const int skip = type == SOCK_RAW ? 0 : 14;
    for (int i = 0; i < 5; i++)
        arrive(i, i == 1 ? 1500 : 100 + i);
    IS("ready", ready(s, 1000), POLLIN);
    struct tpacket_stats st = counts(s);
    IS("heard", st.tp_packets, 5);
    IS("lost", st.tp_drops, 1);
    char b[100];
    IS("not by recv", result((int) recv(s, b, sizeof(b), MSG_DONTWAIT)), -EAGAIN);
    IS("still ready", ready(s, 0), POLLIN);
    for (int i = 0; i < 4; i++) {
        uint8_t *f = m + i * 2048;
        unsigned status, len, kept, mac, net, sec;
        const struct sockaddr_ll *from;
        if (version == TPACKET_V1) {
            struct tpacket_hdr *h = (void *) f;
            status = (unsigned) h->tp_status, len = h->tp_len, kept = h->tp_snaplen, mac = h->tp_mac, net = h->tp_net, sec = h->tp_sec;
            from = (void *) (f + TPACKET_ALIGN(sizeof(*h)));
        } else {
            struct tpacket2_hdr *h = (void *) f;
            status = h->tp_status, len = h->tp_len, kept = h->tp_snaplen, mac = h->tp_mac, net = h->tp_net, sec = h->tp_sec;
            from = (void *) (f + TPACKET_ALIGN(sizeof(*h)));
        }
        const int size = (i == 1 ? 1500 : 100 + i) - skip;
        IS("status", status & 7, TP_STATUS_USER);
        IS("length", len, size);
        IS("kept", kept, size);
        IS("mac", mac, type == SOCK_RAW ? 74 : 88);
        IS("net", net, 88);
        IS("time", labs((long) sec - (long) time(NULL)) < 5, 1);
        IS("mark", f[net], i);
        IS("a byte", f[mac + 40], 40 + skip);
        IS("from", from->sll_ifindex, dev);
        IS("protocol", ntohs(from->sll_protocol), PROTO);
        IS("type", from->sll_pkttype, PACKET_BROADCAST);
        IS("address", from->sll_addr[5], 9);
        if (version == TPACKET_V1)
            ((struct tpacket_hdr *) f)->tp_status = TP_STATUS_KERNEL;
        else
            ((struct tpacket2_hdr *) f)->tp_status = TP_STATUS_KERNEL;
    }
    IS("read", ready(s, 0), 0);
    for (int i = 0; i < 5; i++)
        arrive(20 + i, 60);
    ready(s, 1000);
    IS("the next one's place", m[88], 20);
    // The first of these came when none had been lost since it was asked.
    const uint32_t *status = (const uint32_t *) (void *) m;
    IS("none lost before it", status[0] & 4, 0);
    memset(m, 0, 8);
    arrive(30, 60);
    ready(s, 1000);
    IS("one lost before it", status[0] & 4, TP_STATUS_LOSING);
    munmap(m, 8192);
    close(s);
#undef IS
}

static struct tpacket_hdr_v1 *block(uint8_t *m, int i) {
    return &((struct tpacket_block_desc *) (void *) (m + i * 8192))->hdr.bh1;
}

static void blocks(void) {
    int s = packet_socket(SOCK_RAW);
    set(s, PACKET_VERSION, TPACKET_V3);
    is("v3 ring", ring(s, PACKET_RX_RING, 8192, 2, 2048, 8, 60, 20), 0);
    uint8_t *m = mmap(NULL, 16384, PROT_READ | PROT_WRITE, MAP_SHARED, s, 0);
    if (m == MAP_FAILED) {
        is("v3 mapped", -errno, 0);
        return;
    }
    is("v3 nothing yet", ready(s, 0), 0);
    arrive(1, 100);
    arrive(2, 61);
    is("v3 not before its time", ready(s, 0), 0);
    is("v3 ready", ready(s, 2000), POLLIN);
    struct tpacket_block_desc *d = (void *) m;
    is("v3 version", d->version, TPACKET_V3);
    is("v3 private", d->offset_to_priv, V3_HEAD);
    is("v3 block", block(m, 0)->block_status, TP_STATUS_USER | TP_STATUS_BLK_TMO);
    is("v3 packets", block(m, 0)->num_pkts, 2);
    is("v3 the first", block(m, 0)->offset_to_first_pkt, V3_HEAD + 24);
    is("v3 number", (long) block(m, 0)->seq_num, 1);
    is("v3 used", block(m, 0)->blk_len, V3_HEAD + 24 + 184 + 144);
    struct tpacket3_hdr *h = (void *) (m + V3_HEAD + 24);
    is("v3 next", h->tp_next_offset, 184);
    is("v3 status", h->tp_status & 7, TP_STATUS_USER);
    is("v3 length", h->tp_len, 100);
    is("v3 mac", h->tp_mac, 82);
    is("v3 net", h->tp_net, 96);
    is("v3 mark", ((uint8_t *) h)[96], 1);
    is("v3 from", ((struct sockaddr_ll *) (void *) ((uint8_t *) h + TPACKET_ALIGN(sizeof(*h))))->sll_ifindex, dev);
    h = (void *) ((uint8_t *) h + h->tp_next_offset);
    is("v3 second length", h->tp_snaplen, 61);
    is("v3 last", h->tp_next_offset, 0);
    is("v3 the last one's time", block(m, 0)->ts_last_pkt.ts_sec, h->tp_sec);
    // Full ones: what goes into a block, and what is lost with both the program's.
    for (int i = 0; i < 12; i++)
        arrive(10 + i, 1500);
    is("v3 second block", block(m, 1)->block_status & 1, TP_STATUS_USER);
    is("v3 its packets", block(m, 1)->num_pkts, 5);
    is("v3 its number", (long) block(m, 1)->seq_num, 2);
    is("v3 its first mark", m[8192 + V3_HEAD + 24 + 96], 10);
    struct tpacket_stats st = counts(s);
    is("v3 heard", st.tp_packets, 14);
    is("v3 lost", st.tp_drops, 7);
    block(m, 0)->block_status = TP_STATUS_KERNEL;
    is("v3 the other is there", ready(s, 0), POLLIN);
    block(m, 1)->block_status = TP_STATUS_KERNEL;
    is("v3 all read", ready(s, 0), 0);
    arrive(40, 200);
    is("v3 again", ready(s, 2000), POLLIN);
    is("v3 again its number", (long) block(m, 0)->seq_num, 3);
    is("v3 again its mark", m[V3_HEAD + 24 + 96], 40);
    munmap(m, 16384);
    close(s);
}

static int left(uint8_t *f) {
    struct pollfd p = {.fd = tap, .events = POLLIN};
    while (poll(&p, 1, 300) > 0) {
        const int n = (int) read(tap, f, 2000);
        if (n > 14 && f[12] == PROTO >> 8 && f[13] == (PROTO & 255))
            return n;
    }
    return -1;
}

static void sends(void) {
    uint8_t f[2000];
    int s = packet_socket(SOCK_RAW);
    set(s, PACKET_VERSION, TPACKET_V2);
    is("both rings: hears", ring(s, PACKET_RX_RING, 4096, 1, 2048, 2, 0, 0), 0);
    is("both rings: sends", ring(s, PACKET_TX_RING, 4096, 1, 2048, 2, 0, 0), 0);
    uint8_t *m = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, s, 0);
    if (m == MAP_FAILED) {
        is("both mapped", -errno, 0);
        return;
    }
    for (int i = 0; i < 2; i++) {
        struct tpacket2_hdr *h = (void *) (m + 4096 + i * 2048);
        uint8_t *data = (uint8_t *) h + TPACKET2_HDRLEN - sizeof(struct sockaddr_ll);
        memset(data, 0xff, 12);
        data[12] = PROTO >> 8, data[13] = PROTO & 255, data[14] = (uint8_t) (70 + i);
        h->tp_len = (unsigned) (60 + i);
        h->tp_status = TP_STATUS_SEND_REQUEST;
    }
    is("sent", result((int) send(s, NULL, 0, 0)), 121);
    for (int i = 0; i < 2; i++) {
        is("sent length", left(f), 60 + i);
        is("sent mark", f[14], 70 + i);
        is("sent status", ((struct tpacket2_hdr *) (void *) (m + 4096 + i * 2048))->tp_status & 7, TP_STATUS_AVAILABLE);
    }
    is("nothing to send", result((int) send(s, NULL, 0, 0)), 0);
    struct tpacket2_hdr *h = (void *) (m + 4096);
    h->tp_len = 3000;
    h->tp_status = TP_STATUS_SEND_REQUEST;
    is("too long", result((int) send(s, NULL, 0, 0)), -EMSGSIZE);
    is("too long status", h->tp_status, TP_STATUS_WRONG_FORMAT);
    arrive(5, 60);
    is("both: heard", ready(s, 1000), POLLIN);
    is("both: mark", m[80], 5);
    munmap(m, 8192);
    close(s);
}

static int drain(int s) {
    char b[100];
    int n = 0;
    while (recv(s, b, sizeof(b), MSG_DONTWAIT) > 0)
        n++;
    return n;
}

static void shared(void) {
    int s[3], got;
    for (int i = 0; i < 3; i++)
        s[i] = packet_socket(SOCK_RAW);
    socklen_t n = sizeof(got);
    getsockopt(s[0], SOL_PACKET, PACKET_FANOUT, &got, &n);
    is("no group", got, 0);
    is("group", set(s[0], PACKET_FANOUT, 77 | PACKET_FANOUT_LB << 16), 0);
    is("group twice", set(s[0], PACKET_FANOUT, 77 | PACKET_FANOUT_LB << 16), -EALREADY);
    is("group of another kind", set(s[1], PACKET_FANOUT, 77 | PACKET_FANOUT_HASH << 16), -EINVAL);
    is("a kind there is not", set(s[1], PACKET_FANOUT, 77 | 99 << 16), -EINVAL);
    is("group second", set(s[1], PACKET_FANOUT, 77 | PACKET_FANOUT_LB << 16), 0);
    getsockopt(s[1], SOL_PACKET, PACKET_FANOUT, &got, &n);
    is("group told", got, 77 | PACKET_FANOUT_LB << 16);
    for (int i = 0; i < 10; i++)
        arrive(i, 60);
    ready(s[2], 1000);
    is("the first's", drain(s[0]), 5);
    is("the second's", drain(s[1]), 5);
    is("one apart from them", drain(s[2]), 10);
    close(s[0]);
    arrive(1, 60);
    is("the one that is left", drain(s[1]), 1);
    int h[2] = {packet_socket(SOCK_RAW), packet_socket(SOCK_RAW)};
    set(h[0], PACKET_FANOUT, 78 | PACKET_FANOUT_HASH << 16);
    set(h[1], PACKET_FANOUT, 78 | PACKET_FANOUT_HASH << 16);
    for (int i = 0; i < 6; i++)
        arrive(3, 60);
    const int first = drain(h[0]), second = drain(h[1]);
    is("one conversation, one hearer", first + second == 6 && (first == 0 || second == 0), 1);
    close(h[0]);
    close(h[1]);
    close(s[1]);
    close(s[2]);
}

static void vnet(void) {
    uint8_t b[200], f[2000];
    int d = packet_socket(SOCK_DGRAM), s = packet_socket(SOCK_RAW), got = -1;
    socklen_t n = sizeof(got);
    is("vnet of a dgram", set(d, PACKET_VNET_HDR, 1), -EINVAL);
    is("vnet", set(s, PACKET_VNET_HDR, 1), 0);
    getsockopt(s, SOL_PACKET, PACKET_VNET_HDR, &got, &n);
    is("vnet told", got, 1);
    arrive(9, 60);
    ready(s, 1000);
    is("vnet length", (long) recv(s, b, sizeof(b), MSG_DONTWAIT), 70);
    is("vnet mark", b[24], 9);
    // One whose checksum is to be made: over the last 8 bytes, put at 2 of them.
    memset(b, 0, sizeof(b));
    memset(b + 10, 0xff, 12);
    b[0] = 1;
    memcpy(b + 6, &(uint16_t) {52}, 2);
    memcpy(b + 8, &(uint16_t) {2}, 2);
    b[22] = PROTO >> 8, b[23] = PROTO & 255;
    b[10 + 52] = 0x12, b[10 + 53] = 0x34, b[10 + 58] = 1;
    is("vnet sent", result((int) send(s, b, 70, 0)), 70);
    is("vnet on the wire", left(f), 60);
    is("vnet checksum", f[54] << 8 | f[55], 0xffff & ~(0x1234 + 0x0100));
    is("vnet short", result((int) send(s, b, 5, 0)), -EINVAL);
    close(d);
    close(s);
}

int main(void) {
    int s = socket(AF_PACKET, SOCK_RAW, 0);
    if (s < 0) {
        printf("SKIP: packet_socket: %s\n", strerror(errno));
        return errno == EPERM ? 0 : 1;
    }
    close(s);
    if (unshare(CLONE_NEWNET) < 0) {
        printf("SKIP: unshare: %s\n", strerror(errno));
        return 0;
    }
    tap = open("/dev/net/tun", O_RDWR | O_NONBLOCK);
    struct ifreq r = {.ifr_name = "ring0", .ifr_flags = IFF_TAP | IFF_NO_PI};
    s = socket(AF_INET, SOCK_DGRAM, 0);
    if (tap < 0 || ioctl(tap, TUNSETIFF, &r) < 0) {
        perror("/dev/net/tun");
        return 1;
    }
    r.ifr_flags = IFF_UP;
    if (ioctl(s, SIOCSIFFLAGS, &r) < 0)
        perror("up");
    dev = (int) if_nametoindex("ring0");
    refusals();
    for (int version = TPACKET_V1; version <= TPACKET_V2; version++) {
        frames(version, SOCK_RAW);
        frames(version, SOCK_DGRAM);
    }
    blocks();
    sends();
    shared();
    vnet();
    printf("packet_ring: %s\n", failures == 0 ? "PASS" : "FAIL");
    return failures != 0;
}
