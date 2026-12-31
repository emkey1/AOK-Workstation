// The AltiVec multiply-and-adds, and the other vector instructions the ppc64
// guest came without: gcc -O2 makes vmsumubm and vmsumuhm of an ordinary
// summing loop, and a program that had one died of SIGILL.
//
// Each runs on the same few hundred vectors, the extremes among them, and is
// compared with its definition in the Power ISA written out in plain C. That C
// is kept from the vectoriser, which would make the same instructions of it.
// (tests/ppc64/gen_vec_diff.py compares all of VMX and VSX with an oracle.)
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "test_common.h"

#define PLAIN __attribute__((noinline, optimize("no-tree-vectorize", "no-tree-slp-vectorize")))

typedef union {
    uint8_t b[16];
    uint16_t h[8];
    uint32_t w[4];
    unsigned __int128 q;
} vec __attribute__((aligned(16)));

static uint64_t seed = 0x2545f4914f6cdd1dULL;
static uint64_t rnd(void) {
    seed ^= seed << 13;
    seed ^= seed >> 7;
    seed ^= seed << 17;
    return seed;
}

static vec some(int round) {
    static const uint16_t edge[] = {0x8000, 0x7fff, 0xffff, 0, 1, 0x8000, 0x80ff, 0x7f80};
    vec v;
    for (int i = 0; i < 8; i++)
        v.h[i] = round & 1 ? edge[(rnd() >> 20) & 7] : (uint16_t) (rnd() >> 20);
    return v;
}

static int64_t clamp(int64_t x, int64_t lo, int64_t hi) {
    return x < lo ? lo : x > hi ? hi : x;
}

enum { MHADD, MHRADD, MLADD, MSUMUB, MSUMMB, MSUMUH, MSUMUHS, MSUMSH, MSUMSHS,
    ADDCUQ, SUBCUQ, ADDEUQ, ADDECUQ, SUBEUQ, SUBECUQ, PERMXOR, PKPX, UPKHPX, UPKLPX, OPS };

// Elements are numbered as the host of a little-endian guest has them: every
// one of these treats its elements alike, except where a 15 - i or a half says.
static PLAIN vec expected(int op, vec a, vec b, vec c) {
    vec r;
    memset(&r, 0, sizeof(r));
    unsigned __int128 y = op == SUBCUQ || op == SUBEUQ || op == SUBECUQ ? ~b.q : b.q;
    unsigned in = op == ADDCUQ ? 0 : op == SUBCUQ ? 1 : (unsigned) (c.q & 1);
    unsigned __int128 sum = a.q + y, all = sum + in;
    switch (op) {
        case MHADD: case MHRADD:
            for (int i = 0; i < 8; i++) {
                int32_t p = (int32_t) (int16_t) a.h[i] * (int16_t) b.h[i];
                r.h[i] = (uint16_t) clamp(((p + (op == MHRADD ? 0x4000 : 0)) >> 15) + (int16_t) c.h[i],
                                          -32768, 32767);
            }
            break;
        case MLADD:
            for (int i = 0; i < 8; i++)
                r.h[i] = (uint16_t) ((uint32_t) a.h[i] * b.h[i] + c.h[i]);
            break;
        case MSUMUB: case MSUMMB:
            for (int i = 0; i < 4; i++) {
                r.w[i] = c.w[i];
                for (int k = 4 * i; k < 4 * i + 4; k++)
                    r.w[i] += (uint32_t) ((op == MSUMMB ? (int8_t) a.b[k] : a.b[k]) * b.b[k]);
            }
            break;
        case MSUMUH: case MSUMUHS:
            for (int i = 0; i < 4; i++) {
                uint64_t s = (uint64_t) c.w[i] + (uint64_t) a.h[2 * i] * b.h[2 * i] +
                             (uint64_t) a.h[2 * i + 1] * b.h[2 * i + 1];
                r.w[i] = op == MSUMUHS && s > UINT32_MAX ? UINT32_MAX : (uint32_t) s;
            }
            break;
        case MSUMSH: case MSUMSHS:
            for (int i = 0; i < 4; i++) {
                int64_t s = (int64_t) (int32_t) c.w[i] +
                            (int64_t) (int16_t) a.h[2 * i] * (int16_t) b.h[2 * i] +
                            (int64_t) (int16_t) a.h[2 * i + 1] * (int16_t) b.h[2 * i + 1];
                r.w[i] = (uint32_t) (op == MSUMSHS ? clamp(s, INT32_MIN, INT32_MAX) : s);
            }
            break;
        case ADDEUQ: case SUBEUQ:
            r.q = all;
            break;
        case ADDCUQ: case SUBCUQ: case ADDECUQ: case SUBECUQ:
            r.q = (sum < a.q) | (all < sum);
            break;
        case PERMXOR:
            for (int i = 0; i < 16; i++)
                r.b[i] = a.b[15 - (c.b[i] >> 4)] ^ b.b[15 - (c.b[i] & 15)];
            break;
        case PKPX:
            for (int i = 0; i < 8; i++) {
                uint32_t w = i < 4 ? b.w[i] : a.w[i - 4];
                r.h[i] = (uint16_t) (((w >> 24 & 1) << 15) | ((w >> 19 & 31) << 10) |
                                     ((w >> 11 & 31) << 5) | (w >> 3 & 31));
            }
            break;
        case UPKHPX: case UPKLPX:
            for (int i = 0; i < 4; i++) {
                uint32_t h = b.h[op == UPKHPX ? i + 4 : i];
                r.w[i] = (h >> 15 ? 0xff000000u : 0) | (h >> 10 & 31) << 16 | (h >> 5 & 31) << 8 | (h & 31);
            }
            break;
    }
    return r;
}

#define RUN(insn) __asm__ volatile(".machine push\n\t.machine power8\n\t" insn "\n\t.machine pop" \
        : "=v"(vr) : "v"(va), "v"(vb), "v"(vc))

static PLAIN vec got(int op, vec a, vec b, vec c) {
    __vector unsigned char va, vb, vc, vr = {0};
    vec r;
    memcpy(&va, &a, 16);
    memcpy(&vb, &b, 16);
    memcpy(&vc, &c, 16);
    switch (op) {
        case MHADD: RUN("vmhaddshs %0,%1,%2,%3"); break;
        case MHRADD: RUN("vmhraddshs %0,%1,%2,%3"); break;
        case MLADD: RUN("vmladduhm %0,%1,%2,%3"); break;
        case MSUMUB: RUN("vmsumubm %0,%1,%2,%3"); break;
        case MSUMMB: RUN("vmsummbm %0,%1,%2,%3"); break;
        case MSUMUH: RUN("vmsumuhm %0,%1,%2,%3"); break;
        case MSUMUHS: RUN("vmsumuhs %0,%1,%2,%3"); break;
        case MSUMSH: RUN("vmsumshm %0,%1,%2,%3"); break;
        case MSUMSHS: RUN("vmsumshs %0,%1,%2,%3"); break;
        case ADDCUQ: RUN("vaddcuq %0,%1,%2"); break;
        case SUBCUQ: RUN("vsubcuq %0,%1,%2"); break;
        case ADDEUQ: RUN("vaddeuqm %0,%1,%2,%3"); break;
        case ADDECUQ: RUN("vaddecuq %0,%1,%2,%3"); break;
        case SUBEUQ: RUN("vsubeuqm %0,%1,%2,%3"); break;
        case SUBECUQ: RUN("vsubecuq %0,%1,%2,%3"); break;
        case PERMXOR: RUN("vpermxor %0,%1,%2,%3"); break;
        case PKPX: RUN("vpkpx %0,%1,%2"); break;
        case UPKHPX: RUN("vupkhpx %0,%2"); break;
        case UPKLPX: RUN("vupklpx %0,%2"); break;
    }
    memcpy(&r, &vr, 16);
    return r;
}

static const char *const names[OPS] = {"vmhaddshs", "vmhraddshs", "vmladduhm", "vmsumubm", "vmsummbm",
    "vmsumuhm", "vmsumuhs", "vmsumshm", "vmsumshs", "vaddcuq", "vsubcuq", "vaddeuqm", "vaddecuq",
    "vsubeuqm", "vsubecuq", "vpermxor", "vpkpx", "vupkhpx", "vupklpx"};

int main(int argc, char **argv) {
    test_init(argc, argv);
    for (int op = 0; op < OPS; op++) {
        int wrong = 0;
        for (int round = 0; round < 400; round++) {
            vec a = some(round), b = some(round), c = some(round);
            if (round % 5 == 0)
                b.q = ~a.q;     // all ones, so the carry in decides the carry out
            if (round % 5 == 1)
                b.q = a.q;
            vec want = expected(op, a, b, c), have = got(op, a, b, c);
            if (want.q != have.q && wrong++ == 0)
                printf("%s round %d: got %016llx%016llx, want %016llx%016llx\n", names[op], round,
                       (unsigned long long) (have.q >> 64), (unsigned long long) have.q,
                       (unsigned long long) (want.q >> 64), (unsigned long long) want.q);
        }
        test_check(wrong == 0, "%s: %d of 400 wrong", names[op], wrong);
    }
    return finish_suite("ppc64_vector_sums");
}
