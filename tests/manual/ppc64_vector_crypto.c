// The vector crypto instructions of ISA 2.07, which OpenSSL and others use
// where AT_HWCAP2 has PPC_FEATURE2_VEC_CRYPTO: vcipher and its inverse,
// vsbox, vshasigmaw and vshasigmad, and the carryless vpmsum of four sizes.
//
// Each runs on a few hundred vectors and is compared with its definition in
// the Power ISA in plain C, and AES-128 as a whole with FIPS 197's example.
// (tests/ppc64/gen_vec_diff.py compares them with an oracle.)
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/auxv.h>

#include "test_common.h"

#if !defined(__powerpc64__)
int main(int argc, char **argv) {
    test_init(argc, argv);
    printf("ppc64_vector_crypto: SKIP (powerpc only)\n");
    return 0;
}
#else

typedef union {
    uint8_t b[16];
    uint16_t h[8];
    uint32_t w[4];
    uint64_t d[2];
} vec __attribute__((aligned(16)));

static uint64_t seed = 0x9e3779b97f4a7c15ULL;
static uint64_t rnd(void) {
    seed ^= seed << 13;
    seed ^= seed >> 7;
    seed ^= seed << 17;
    return seed;
}

// ---- AES, by its definition: byte 0 is the register's first, b[15] here ----------
static uint8_t sbox[256], unbox[256];
static uint8_t times(uint8_t a, uint8_t b) {
    uint8_t r = 0;
    for (; b != 0; b >>= 1) {
        if (b & 1)
            r ^= a;
        a = (uint8_t) (a << 1 ^ (a & 0x80 ? 0x1b : 0));
    }
    return r;
}
static void make_sbox(void) {
    for (int x = 0; x < 256; x++) {
        uint8_t inverse = 0;
        for (int y = 1; y < 256 && inverse == 0; y++)
            if (times((uint8_t) x, (uint8_t) y) == 1)
                inverse = (uint8_t) y;
        unsigned s = inverse, r = 0x63;
        for (int i = 0; i < 5; i++)
            r ^= s << i | s >> (8 - i);
        sbox[x] = (uint8_t) r;
        unbox[(uint8_t) r] = (uint8_t) x;
    }
}
static void shift_rows(uint8_t *s, int back) {
    uint8_t t[16];
    for (int c = 0; c < 4; c++)
        for (int r = 0; r < 4; r++)
            t[4 * c + r] = s[4 * ((c + (back ? 4 - r : r)) % 4) + r];
    memcpy(s, t, 16);
}
static void mix_columns(uint8_t *s, uint8_t m0, uint8_t m1, uint8_t m2, uint8_t m3) {
    for (int c = 0; c < 16; c += 4) {
        uint8_t t[4];
        for (int r = 0; r < 4; r++)
            t[r] = times(s[c + r], m0) ^ times(s[c + (r + 1) % 4], m1) ^
                times(s[c + (r + 2) % 4], m2) ^ times(s[c + (r + 3) % 4], m3);
        memcpy(s + c, t, 4);
    }
}

static uint64_t clmul_low(uint64_t a, uint64_t b) {
    uint64_t r = 0;
    for (int i = 0; i < 64; i++)
        if (b >> i & 1)
            r ^= a << i;
    return r;
}
static uint64_t clmul_high(uint64_t a, uint64_t b) {
    uint64_t r = 0;
    for (int i = 1; i < 64; i++)
        if (b >> i & 1)
            r ^= a >> (64 - i);
    return r;
}

enum { CIPHER, CIPHERLAST, NCIPHER, NCIPHERLAST, SBOX, SUMB, SUMH, SUMW, SUMD, OPS };
static const char *const names[] = { "vcipher", "vcipherlast", "vncipher", "vncipherlast", "vsbox",
    "vpmsumb", "vpmsumh", "vpmsumw", "vpmsumd" };

static vec expected(int op, vec a, vec b) {
    uint8_t s[16], k[16];
    vec r;
    memset(&r, 0, sizeof(r));
    for (int i = 0; i < 16; i++) {
        s[i] = a.b[15 - i];
        k[i] = b.b[15 - i];
    }
    int inverse = op == NCIPHER || op == NCIPHERLAST;
    switch (op) {
        case SUMB:
            for (int i = 0; i < 16; i++)
                r.h[i / 2] ^= (uint16_t) clmul_low(a.b[i], b.b[i]);
            return r;
        case SUMH:
            for (int i = 0; i < 8; i++)
                r.w[i / 2] ^= (uint32_t) clmul_low(a.h[i], b.h[i]);
            return r;
        case SUMW:
            for (int i = 0; i < 4; i++)
                r.d[i / 2] ^= clmul_low(a.w[i], b.w[i]);
            return r;
        case SUMD:
            for (int i = 0; i < 2; i++) {
                r.d[0] ^= clmul_low(a.d[i], b.d[i]);
                r.d[1] ^= clmul_high(a.d[i], b.d[i]);
            }
            return r;
    }
    if (op != SBOX)
        shift_rows(s, inverse);
    for (int i = 0; i < 16; i++)
        s[i] = inverse ? unbox[s[i]] : sbox[s[i]];
    if (op == CIPHER)
        mix_columns(s, 2, 3, 1, 1);
    for (int i = 0; i < 16 && op != SBOX; i++)
        s[i] ^= k[i];
    if (op == NCIPHER)
        mix_columns(s, 14, 11, 13, 9);
    for (int i = 0; i < 16; i++)
        r.b[15 - i] = s[i];
    return r;
}

// `same`: into the register of the first operand, or the second
#define RUN(insn) do { \
    if (same == 0) \
        __asm__ volatile("lvx 0,0,%0\n\tlvx 1,0,%1\n\t" insn " 2,0,1\n\tstvx 2,0,%2" \
            : : "r"(&a), "r"(&b), "r"(&r) : "memory", "v0", "v1", "v2"); \
    else if (same == 1) \
        __asm__ volatile("lvx 0,0,%0\n\tlvx 1,0,%1\n\t" insn " 0,0,1\n\tstvx 0,0,%2" \
            : : "r"(&a), "r"(&b), "r"(&r) : "memory", "v0", "v1"); \
    else \
        __asm__ volatile("lvx 0,0,%0\n\tlvx 1,0,%1\n\t" insn " 1,0,1\n\tstvx 1,0,%2" \
            : : "r"(&a), "r"(&b), "r"(&r) : "memory", "v0", "v1"); \
    } while (0)
static vec run(int op, vec a, vec b, int same) {
    vec r;
    switch (op) {
        case CIPHER: RUN("vcipher"); break;
        case CIPHERLAST: RUN("vcipherlast"); break;
        case NCIPHER: RUN("vncipher"); break;
        case NCIPHERLAST: RUN("vncipherlast"); break;
        case SUMB: RUN("vpmsumb"); break;
        case SUMH: RUN("vpmsumh"); break;
        case SUMW: RUN("vpmsumw"); break;
        case SUMD: RUN("vpmsumd"); break;
        default:
            __asm__ volatile("lvx 0,0,%0\n\tvsbox 0,0\n\tstvx 0,0,%1" : : "r"(&a), "r"(&r) : "memory", "v0");
    }
    return r;
}

// ---- SHA-2's sigmas: ST and SIX are in the instruction, so one asm for each -------
static uint64_t rotr(uint64_t x, int n, int bits) {
    return bits == 32 ? (uint32_t) (x >> n | x << (32 - n)) : x >> n | x << (64 - n);
}
static uint64_t sigma(uint64_t x, int bits, int st, int one) {
    static const int by[2][2][2][3] = {
        {{{7, 18, 3}, {17, 19, 10}}, {{2, 13, 22}, {6, 11, 25}}},
        {{{1, 8, 7}, {19, 61, 6}}, {{28, 34, 39}, {14, 18, 41}}}};
    const int *n = by[bits == 64][st][one];
    return rotr(x, n[0], bits) ^ rotr(x, n[1], bits) ^ (st ? rotr(x, n[2], bits) : x >> n[2]);
}
static void check_sigma(int bits, int st, int six, vec a, vec r) {
    vec want;
    // SIX's first bit is the first word's, and the first doubleword's; the
    // second doubleword's is its third.
    if (bits == 32)
        for (int i = 0; i < 4; i++)
            want.w[i] = (uint32_t) sigma(a.w[i], 32, st, six >> i & 1);
    else
        for (int i = 0; i < 2; i++)
            want.d[i] = sigma(a.d[i], 64, st, six >> (i == 1 ? 3 : 1) & 1);
    test_check(memcmp(&want, &r, 16) == 0, "vshasigma%c %d, %d: %016llx%016llx, not %016llx%016llx",
        bits == 32 ? 'w' : 'd', st, six, (unsigned long long) r.d[1], (unsigned long long) r.d[0],
        (unsigned long long) want.d[1], (unsigned long long) want.d[0]);
}
#define SIGMA1(st, six) do { vec r; \
    __asm__ volatile("lvx 0,0,%0\n\tvshasigmaw 1,0," #st "," #six "\n\tstvx 1,0,%1" \
        : : "r"(&a), "r"(&r) : "memory", "v0", "v1"); \
    check_sigma(32, st, six, a, r); \
    __asm__ volatile("lvx 0,0,%0\n\tvshasigmad 0,0," #st "," #six "\n\tstvx 0,0,%1" \
        : : "r"(&a), "r"(&r) : "memory", "v0"); \
    check_sigma(64, st, six, a, r); } while (0)
#define SIGMA4(st, a, b, c, d) SIGMA1(st, a); SIGMA1(st, b); SIGMA1(st, c); SIGMA1(st, d)
#define SIGMA16(st) SIGMA4(st, 0, 1, 2, 3); SIGMA4(st, 4, 5, 6, 7); SIGMA4(st, 8, 9, 10, 11); SIGMA4(st, 12, 13, 14, 15)

// FIPS 197, appendix B: with the key schedule made by vsbox too.
static vec from_bytes(const uint8_t *p) {
    vec v;
    for (int i = 0; i < 16; i++)
        v.b[15 - i] = p[i];
    return v;
}
static void check_aes(void) {
    static const uint8_t key[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
    static const uint8_t plain[16] = {0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37, 0x07, 0x34};
    static const uint8_t secret[16] = {0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc, 0x09, 0xfb, 0xdc, 0x11, 0x85, 0x97, 0x19, 0x6a, 0x0b, 0x32};
    vec k[11], s = from_bytes(plain), want = from_bytes(secret);
    k[0] = from_bytes(key);
    uint8_t rcon = 1;
    for (int i = 1; i < 11; i++, rcon = times(rcon, 2)) {
        // w[3] is the key's first word here
        vec t = run(SBOX, k[i - 1], k[i - 1], 0);
        uint32_t g = (t.w[0] << 8 | t.w[0] >> 24) ^ (uint32_t) rcon << 24;
        for (int j = 3; j >= 0; j--)
            g = k[i].w[j] = k[i - 1].w[j] ^ g;
    }
    s.d[0] ^= k[0].d[0];
    s.d[1] ^= k[0].d[1];
    for (int i = 1; i < 10; i++)
        s = run(CIPHER, s, k[i], 1);
    s = run(CIPHERLAST, s, k[10], 1);
    test_check(memcmp(&s, &want, 16) == 0, "AES-128 of FIPS 197's example");
    s.d[0] ^= k[10].d[0];
    s.d[1] ^= k[10].d[1];
    for (int i = 9; i > 0; i--)
        s = run(NCIPHER, s, k[i], 1);
    s = run(NCIPHERLAST, s, k[0], 1);
    want = from_bytes(plain);
    test_check(memcmp(&s, &want, 16) == 0, "and back");
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    test_check(getauxval(AT_HWCAP2) & 0x02000000, "AT_HWCAP2 has PPC_FEATURE2_VEC_CRYPTO");
    make_sbox();
    for (int round = 0; round < 200; round++) {
        vec a, b;
        for (int i = 0; i < 2; i++) {
            a.d[i] = round % 16 == 0 ? -(uint64_t) (round & 16) : rnd();
            b.d[i] = round % 16 == 1 ? ~0ULL : rnd();
        }
        for (int op = 0; op < OPS; op++)
            for (int same = 0; same < 3; same++) {
                vec want = expected(op, a, b), r = run(op, a, b, same);
                test_check(memcmp(&want, &r, 16) == 0, "%s of %016llx%016llx, %016llx%016llx: %016llx%016llx, not %016llx%016llx",
                    names[op], (unsigned long long) a.d[1], (unsigned long long) a.d[0], (unsigned long long) b.d[1],
                    (unsigned long long) b.d[0], (unsigned long long) r.d[1], (unsigned long long) r.d[0],
                    (unsigned long long) want.d[1], (unsigned long long) want.d[0]);
            }
        SIGMA16(0);
        SIGMA16(1);
    }
    check_aes();
    return finish_suite("ppc64_vector_crypto");
}
#endif
