#include <stdlib.h>
#include <string.h>
#include "kernel/errno.h"
#include "kernel/random.h"
#include "fs/sock/filter.h"

// ---- Classic BPF ------------------------------------------------------------
//
// An accumulator, an index, sixteen words of memory and jumps that go forwards
// only, so that every program ends.

enum {
    LD = 0x00, LDX = 0x01, ST = 0x02, STX = 0x03, ALU = 0x04, JMP = 0x05, RET = 0x06, MISC = 0x07,
    W = 0x00, H = 0x08, B = 0x10,
    IMM = 0x00, ABS = 0x20, IND = 0x40, MEM = 0x60, LEN = 0x80, MSH = 0xa0,
    ADD = 0x00, SUB = 0x10, MUL = 0x20, DIV = 0x30, OR = 0x40, AND = 0x50, LSH = 0x60, RSH = 0x70,
    NEG = 0x80, MOD = 0x90, XOR = 0xa0,
    JA = 0x00, JEQ = 0x10, JGT = 0x20, JGE = 0x30, JSET = 0x40,
    K = 0x00, X = 0x08, A = 0x10,
    TAX = 0x00, TXA = 0x80,
};
#define MEMWORDS 16

// Loads from places that are not in the packet's data (SKF_*).
#define AD_OFF 0xfffff000u      // what is known of the packet
#define NET_OFF 0xfff00000u     // from the network header
#define LL_OFF 0xffe00000u      // from the link's
enum {
    AD_PROTOCOL = 0, AD_PKTTYPE = 4, AD_IFINDEX = 8, AD_NLATTR = 12, AD_NLATTR_NEST = 16, AD_MARK = 20,
    AD_QUEUE = 24, AD_HATYPE = 28, AD_RXHASH = 32, AD_CPU = 36, AD_ALU_XOR_X = 40, AD_VLAN_TAG = 44,
    AD_VLAN_TAG_PRESENT = 48, AD_PAY_OFFSET = 52, AD_RANDOM = 56, AD_VLAN_TPID = 60, AD_MAX = 64,
};

static bool code_known(uint16_t code) {
    switch (code) {
        case LD | W | ABS: case LD | H | ABS: case LD | B | ABS:
        case LD | W | IND: case LD | H | IND: case LD | B | IND:
        case LD | IMM: case LD | MEM: case LD | W | LEN:
        case LDX | IMM: case LDX | MEM: case LDX | W | LEN: case LDX | B | MSH:
        case ST: case STX:
        case ALU | ADD | K: case ALU | ADD | X: case ALU | SUB | K: case ALU | SUB | X:
        case ALU | MUL | K: case ALU | MUL | X: case ALU | DIV | K: case ALU | DIV | X:
        case ALU | MOD | K: case ALU | MOD | X: case ALU | AND | K: case ALU | AND | X:
        case ALU | OR | K: case ALU | OR | X: case ALU | XOR | K: case ALU | XOR | X:
        case ALU | LSH | K: case ALU | LSH | X: case ALU | RSH | K: case ALU | RSH | X:
        case ALU | NEG:
        case JMP | JA:
        case JMP | JEQ | K: case JMP | JEQ | X: case JMP | JGT | K: case JMP | JGT | X:
        case JMP | JGE | K: case JMP | JGE | X: case JMP | JSET | K: case JMP | JSET | X:
        case RET | K: case RET | A:
        case MISC | TAX: case MISC | TXA:
            return true;
    }
    return false;
}

// Is every word of the memory written before it is read, whichever way is taken?
static int memory_check(const struct sock_filter_op *ops, unsigned count) {
    uint16_t *there = malloc(count * sizeof(*there));
    if (there == NULL)
        return _ENOMEM;
    memset(there, 0xff, count * sizeof(*there));
    uint16_t written = 0;
    int err = 0;
    for (unsigned pc = 0; pc < count && err == 0; pc++) {
        const struct sock_filter_op *op = &ops[pc];
        written &= there[pc];
        if (op->code == ST || op->code == STX) {
            written |= (uint16_t) (1u << op->k);
        } else if (op->code == (LD | MEM) || op->code == (LDX | MEM)) {
            if (!(written & (1u << op->k)))
                err = _EINVAL;
        } else if (op->code == (JMP | JA)) {
            there[pc + 1 + op->k] &= written;
            written = 0xffff;
        } else if ((op->code & 7) == JMP) {
            there[pc + 1 + op->jt] &= written;
            there[pc + 1 + op->jf] &= written;
            written = 0xffff;
        }
    }
    free(there);
    return err;
}

int sock_filter_check(const struct sock_filter_op *ops, unsigned count) {
    if (count == 0 || count > SOCK_FILTER_MAX)
        return _EINVAL;
    for (unsigned pc = 0; pc < count; pc++) {
        const struct sock_filter_op *op = &ops[pc];
        const unsigned left = count - pc - 1;
        if (!code_known(op->code))
            return _EINVAL;
        switch (op->code) {
            case ALU | DIV | K: case ALU | MOD | K:
                if (op->k == 0)
                    return _EINVAL;
                break;
            case ALU | LSH | K: case ALU | RSH | K:
                if (op->k >= 32)
                    return _EINVAL;
                break;
            case LD | MEM: case LDX | MEM: case ST: case STX:
                if (op->k >= MEMWORDS)
                    return _EINVAL;
                break;
            case JMP | JA:
                if (op->k >= left)
                    return _EINVAL;
                break;
            case LD | W | ABS: case LD | H | ABS: case LD | B | ABS:
                if (op->k >= AD_OFF && (op->k - AD_OFF >= AD_MAX || (op->k - AD_OFF) % 4 != 0))
                    return _EINVAL;
                break;
            default:
                if ((op->code & 7) == JMP && (op->jt >= left || op->jf >= left))
                    return _EINVAL;
        }
    }
    const uint16_t last = ops[count - 1].code;
    if (last != (RET | K) && last != (RET | A))
        return _EINVAL;
    return memory_check(ops, count);
}

// `size` bytes at `offset`, big end first. False when they are not all there.
static bool load(const struct sock_filter_packet *packet, uint32_t offset, unsigned size, uint32_t *value) {
    size_t at;
    if (offset < 0x80000000u)
        at = packet->start + offset;
    else if (offset >= NET_OFF)
        at = packet->net + (offset - NET_OFF);
    else if (offset >= LL_OFF)
        at = offset - LL_OFF;
    else
        return false;
    if (at > packet->len || packet->len - at < size)
        return false;
    *value = 0;
    for (unsigned i = 0; i < size; i++)
        *value = *value << 8 | packet->data[at + i];
    return true;
}

// Where what a TCP or UDP packet carries begins; past the IP header for another.
static uint32_t payload_offset(const struct sock_filter_packet *packet) {
    uint32_t v, at = NET_OFF, protocol;
    if (packet->protocol == 0x0800 && load(packet, NET_OFF, 1, &v) && load(packet, NET_OFF + 9, 1, &protocol))
        at += (v & 15) * 4;
    else if (packet->protocol == 0x86dd && load(packet, NET_OFF + 6, 1, &protocol))
        at += 40;
    else
        return 0;
    if (protocol == 6 && load(packet, at + 12, 1, &v))
        at += (v >> 4) * 4;
    else if (protocol == 17)
        at += 8;
    return (uint32_t) (at - NET_OFF + packet->net - packet->start);
}

static uint32_t known(const struct sock_filter_packet *packet, uint32_t what, uint32_t a, uint32_t x) {
    uint32_t some;
    switch (what) {
        case AD_PROTOCOL: return packet->protocol;
        case AD_PKTTYPE: return packet->pkttype;
        case AD_IFINDEX: return (uint32_t) packet->ifindex;
        case AD_HATYPE: return packet->hatype;
        case AD_ALU_XOR_X: return a ^ x;
        case AD_PAY_OFFSET: return payload_offset(packet);
        case AD_RANDOM: return get_random((char *) &some, sizeof(some)) < 0 ? 0 : some;
    }
    // No VLANs, marks, queues or hashes, and one CPU to be told of.
    return 0;
}

uint32_t sock_filter_run(const struct sock_filter_op *ops, unsigned count, const struct sock_filter_packet *packet) {
    uint32_t a = 0, x = 0, mem[MEMWORDS] = {0};
    for (unsigned pc = 0; pc < count; pc++) {
        const struct sock_filter_op *op = &ops[pc];
        const uint32_t k = op->k, by = op->code & X ? x : k;
        bool jump;
        switch (op->code) {
            case LD | W | ABS: case LD | H | ABS: case LD | B | ABS:
                if (k >= AD_OFF) {
                    a = known(packet, k - AD_OFF, a, x);
                    break;
                }
                if (!load(packet, k, (op->code & 0x18) == W ? 4 : (op->code & 0x18) == H ? 2 : 1, &a))
                    return 0;
                break;
            case LD | W | IND: case LD | H | IND: case LD | B | IND:
                if (!load(packet, x + k, (op->code & 0x18) == W ? 4 : (op->code & 0x18) == H ? 2 : 1, &a))
                    return 0;
                break;
            case LDX | B | MSH:
                if (!load(packet, k, 1, &x))
                    return 0;
                x = (x & 15) * 4;
                break;
            case LD | IMM: a = k; break;
            case LDX | IMM: x = k; break;
            case LD | MEM: a = mem[k]; break;
            case LDX | MEM: x = mem[k]; break;
            case LD | W | LEN: a = (uint32_t) (packet->len - packet->start); break;
            case LDX | W | LEN: x = (uint32_t) (packet->len - packet->start); break;
            case ST: mem[k] = a; break;
            case STX: mem[k] = x; break;
            case MISC | TAX: x = a; break;
            case MISC | TXA: a = x; break;
            case RET | K: return k;
            case RET | A: return a;
            case ALU | NEG: a = -a; break;
            case JMP | JA: pc += k; break;
            default:
                if ((op->code & 7) == JMP) {
                    switch (op->code & 0xf0) {
                        case JEQ: jump = a == by; break;
                        case JGT: jump = a > by; break;
                        case JGE: jump = a >= by; break;
                        default: jump = (a & by) != 0; break;
                    }
                    pc += jump ? op->jt : op->jf;
                    break;
                }
                switch (op->code & 0xf0) {
                    case ADD: a += by; break;
                    case SUB: a -= by; break;
                    case MUL: a *= by; break;
                    case AND: a &= by; break;
                    case OR: a |= by; break;
                    case XOR: a ^= by; break;
                    case LSH: a <<= by & 31; break;
                    case RSH: a >>= by & 31; break;
                    default:
                        if (by == 0)
                            return 0;
                        a = (op->code & 0xf0) == DIV ? a / by : a % by;
                }
        }
    }
    return 0;
}
