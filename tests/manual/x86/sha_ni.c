// The x86 SHA instructions (SHA1RNDS4, SHA1NEXTE, SHA1MSG1/2, SHA256RNDS2,
// SHA256MSG1/2): each against the pseudo-code of Intel's manual, which an AMD
// Ryzen and an Intel Arrow Lake agree with on every case here; register and
// aligned memory sources, one register as both operands, XMM0 as an operand,
// and XMM8-15 on amd64; and whole SHA-1 and SHA-256 blocks made with them. A
// misaligned operand faults on Intel's, as the manual says, and is read on
// AMD's, so that is asked only of a processor that calls itself Intel's. Where the processor says it has none, there is nothing to check.
#include <cpuid.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct { uint32_t w[4]; } __attribute__((aligned(16))) v128;

static unsigned long checks, bad;
static uint64_t rng = 0x9e3779b97f4a7c15ull;
static uint32_t rnd(void) {
    rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
    return (uint32_t) (rng >> 16);
}
static v128 rndv(void) { v128 v; for (int i = 0; i < 4; i++) v.w[i] = rnd(); return v; }
static uint32_t rol(uint32_t x, int n) { return x << n | x >> (32 - n); }
static uint32_t ror(uint32_t x, int n) { return x >> n | x << (32 - n); }

// ---- the manual's pseudo-code; w[3] is bits 127:96 ----
static v128 m_rnds4(v128 d, v128 s, int imm) {
    static const uint32_t K[4] = {0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xca62c1d6};
    uint32_t a = d.w[3], b = d.w[2], c = d.w[1], dd = d.w[0], e = 0;
    imm &= 3;
    for (int i = 0; i < 4; i++) {
        uint32_t f = imm == 0 ? (b & c) ^ (~b & dd) : imm == 2 ? (b & c) ^ (b & dd) ^ (c & dd) : b ^ c ^ dd;
        uint32_t t = f + rol(a, 5) + s.w[3 - i] + e + K[imm];
        e = dd; dd = c; c = rol(b, 30); b = a; a = t;
    }
    return (v128) {{dd, c, b, a}};
}
static v128 m_nexte(v128 d, v128 s) { s.w[3] += rol(d.w[3], 30); return s; }
static v128 m_1msg1(v128 d, v128 s) {
    return (v128) {{s.w[2] ^ d.w[0], s.w[3] ^ d.w[1], d.w[0] ^ d.w[2], d.w[1] ^ d.w[3]}};
}
static v128 m_1msg2(v128 d, v128 s) {
    uint32_t w16 = rol(d.w[3] ^ s.w[2], 1);
    return (v128) {{rol(d.w[0] ^ w16, 1), rol(d.w[1] ^ s.w[0], 1), rol(d.w[2] ^ s.w[1], 1), w16}};
}
static v128 m_rnds2(v128 d, v128 s, v128 wk) {
    uint32_t a = s.w[3], b = s.w[2], e = s.w[1], f = s.w[0], c = d.w[3], dd = d.w[2], g = d.w[1], h = d.w[0];
    for (int i = 0; i < 2; i++) {
        uint32_t t = ((e & f) ^ (~e & g)) + (ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)) + wk.w[i] + h;
        uint32_t u = ((a & b) ^ (a & c) ^ (b & c)) + (ror(a, 2) ^ ror(a, 13) ^ ror(a, 22));
        h = g; g = f; f = e; e = dd + t; dd = c; c = b; b = a; a = t + u;
    }
    return (v128) {{f, e, b, a}};
}
static uint32_t s0(uint32_t x) { return ror(x, 7) ^ ror(x, 18) ^ x >> 3; }
static uint32_t s1(uint32_t x) { return ror(x, 17) ^ ror(x, 19) ^ x >> 10; }
static v128 m_2msg1(v128 d, v128 s) {
    return (v128) {{d.w[0] + s0(d.w[1]), d.w[1] + s0(d.w[2]), d.w[2] + s0(d.w[3]), d.w[3] + s0(s.w[0])}};
}
static v128 m_2msg2(v128 d, v128 s) {
    uint32_t w16 = d.w[0] + s1(s.w[2]), w17 = d.w[1] + s1(s.w[3]);
    return (v128) {{w16, w17, d.w[2] + s1(w16), d.w[3] + s1(w17)}};
}

static void check(const char *what, v128 got, v128 want) {
    checks++;
    if (memcmp(&got, &want, 16) && bad++ < 20)
        printf("FAIL %s: %08x %08x %08x %08x, want %08x %08x %08x %08x\n", what, got.w[0], got.w[1], got.w[2],
                got.w[3], want.w[0], want.w[1], want.w[2], want.w[3]);
}

#define CLOB "xmm0", "xmm1", "xmm2", "memory"
// xmm1 the destination, xmm2 or memory the source, xmm0 the implicit words
#define RUN(INSN, D, S, W, OUT) __asm__ volatile("movdqa %1, %%xmm1\n movdqa %2, %%xmm2\n movdqa %3, %%xmm0\n" \
        INSN "\n movdqa %%xmm1, %0" : "=m"(OUT) : "m"(D), "m"(S), "m"(W) : CLOB)
#define ONE(NAME, OP, MODEL, SELF) do { \
    RUN(OP "%%xmm2, %%xmm1", d, s, w, out); check(NAME " reg", out, MODEL); \
    RUN(OP "%2, %%xmm1", d, s, w, out); check(NAME " mem", out, MODEL); \
    RUN(OP "%%xmm1, %%xmm1", d, s, w, out); check(NAME " one register", out, SELF); \
} while (0)
#ifdef __x86_64__
#define HIGH(NAME, OP, MODEL) do { \
    __asm__ volatile("movdqa %1, %%xmm9\n movdqa %2, %%xmm14\n movdqa %3, %%xmm0\n" OP "%%xmm14, %%xmm9\n movdqa %%xmm9, %0" \
            : "=m"(out) : "m"(d), "m"(s), "m"(w) : "xmm0", "xmm9", "xmm14", "memory"); \
    check(NAME " xmm14, xmm9", out, MODEL); \
    __asm__ volatile("movdqa %1, %%xmm9\n movdqa %3, %%xmm0\n mov %4, %%r12\n" OP "-32(%%r12), %%xmm9\n movdqa %%xmm9, %0" \
            : "=m"(out) : "m"(d), "m"(s), "m"(w), "r"((uintptr_t) &s + 32) : "xmm0", "xmm9", "r12", "memory"); \
    check(NAME " -32(r12), xmm9", out, MODEL); \
} while (0)
#else
#define HIGH(NAME, OP, MODEL) do {} while (0)
#endif

static void values(void) {
    v128 d = rndv(), s = rndv(), w = rndv(), out;
    ONE("sha1nexte", "sha1nexte ", m_nexte(d, s), m_nexte(d, d));
    ONE("sha1msg1", "sha1msg1 ", m_1msg1(d, s), m_1msg1(d, d));
    ONE("sha1msg2", "sha1msg2 ", m_1msg2(d, s), m_1msg2(d, d));
    ONE("sha256rnds2", "sha256rnds2 %%xmm0, ", m_rnds2(d, s, w), m_rnds2(d, d, w));
    ONE("sha256msg1", "sha256msg1 ", m_2msg1(d, s), m_2msg1(d, d));
    ONE("sha256msg2", "sha256msg2 ", m_2msg2(d, s), m_2msg2(d, d));
    ONE("sha1rnds4 0", "sha1rnds4 $0, ", m_rnds4(d, s, 0), m_rnds4(d, d, 0));
    ONE("sha1rnds4 1", "sha1rnds4 $1, ", m_rnds4(d, s, 1), m_rnds4(d, d, 1));
    ONE("sha1rnds4 2", "sha1rnds4 $2, ", m_rnds4(d, s, 2), m_rnds4(d, d, 2));
    ONE("sha1rnds4 3", "sha1rnds4 $3, ", m_rnds4(d, s, 3), m_rnds4(d, d, 3));
    ONE("sha1rnds4 0xfe", "sha1rnds4 $0xfe, ", m_rnds4(d, s, 2), m_rnds4(d, d, 2));
    HIGH("sha1nexte", "sha1nexte ", m_nexte(d, s));
    HIGH("sha1msg1", "sha1msg1 ", m_1msg1(d, s));
    HIGH("sha1msg2", "sha1msg2 ", m_1msg2(d, s));
    HIGH("sha256rnds2", "sha256rnds2 %%xmm0, ", m_rnds2(d, s, w));
    HIGH("sha256msg1", "sha256msg1 ", m_2msg1(d, s));
    HIGH("sha256msg2", "sha256msg2 ", m_2msg2(d, s));
    HIGH("sha1rnds4", "sha1rnds4 $1, ", m_rnds4(d, s, 1));

    // XMM0 as the source or the destination of the one that also reads it
    RUN("sha256rnds2 %%xmm0, %%xmm0, %%xmm1", d, s, w, out);
    check("sha256rnds2 from xmm0", out, m_rnds2(d, w, w));
    RUN("sha256rnds2 %%xmm0, %%xmm2, %%xmm0\n movdqa %%xmm0, %%xmm1", d, s, w, out);
    check("sha256rnds2 into xmm0", out, m_rnds2(w, s, w));
}

static sigjmp_buf jb;
static volatile int sig;
static void caught(int s) { sig = s; siglongjmp(jb, 1); }
#define MISALIGNED(NAME, OP) do { \
    sig = 0; \
    if (!sigsetjmp(jb, 1)) \
        __asm__ volatile(OP "(%0), %%xmm1" :: "r"((char *) area + 4) : CLOB); \
    checks++; \
    if (sig != SIGSEGV && bad++ < 20) printf("FAIL " NAME " at a misaligned address: signal %d, want SIGSEGV\n", sig); \
} while (0)

// ---- whole blocks, the way hash libraries use them ----
static const uint32_t K2[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,
    0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,
    0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,
    0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,
    0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,
    0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
static uint32_t be(const uint8_t *p) { return (uint32_t) p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }
static v128 add(v128 a, v128 b) { for (int i = 0; i < 4; i++) a.w[i] += b.w[i]; return a; }
#define OP2(NAME, OP) static v128 NAME(v128 d, v128 s) { \
    v128 zero = {{0}}, out; RUN(OP "%%xmm2, %%xmm1", d, s, zero, out); return out; }
OP2(nexte, "sha1nexte ") OP2(msg1_1, "sha1msg1 ") OP2(msg1_2, "sha1msg2 ")
OP2(msg2_1, "sha256msg1 ") OP2(msg2_2, "sha256msg2 ")
OP2(rnds4_0, "sha1rnds4 $0, ") OP2(rnds4_1, "sha1rnds4 $1, ")
OP2(rnds4_2, "sha1rnds4 $2, ") OP2(rnds4_3, "sha1rnds4 $3, ")
static v128 rnds2(v128 d, v128 s, v128 wk) {
    v128 out;
    RUN("sha256rnds2 %%xmm0, %%xmm2, %%xmm1", d, s, wk, out);
    return out;
}

static const uint8_t block[64] = {'a', 'b', 'c', 0x80, [63] = 24};     // "abc", padded

static void sha256_abc(void) {
    static const v128 want[2] = {{{0x96177a9c, 0xb00361a3, 0x8f01cfea, 0xba7816bf}},     // F E B A
        {{0xf20015ad, 0xb410ff61, 0x5dae2223, 0x414140de}}};                               // H G D C
    const v128 abef0 = {{0x9b05688c, 0x510e527f, 0xbb67ae85, 0x6a09e667}};
    const v128 cdgh0 = {{0x5be0cd19, 0x1f83d9ab, 0xa54ff53a, 0x3c6ef372}};
    v128 abef = abef0, cdgh = cdgh0, m[16];
    for (int i = 0; i < 16; i++)
        m[i / 4].w[i % 4] = be(block + 4 * i);
    for (int i = 4; i < 16; i++) {
        v128 w7 = {{m[i - 2].w[1], m[i - 2].w[2], m[i - 2].w[3], m[i - 1].w[0]}};
        m[i] = msg2_2(add(msg2_1(m[i - 4], m[i - 3]), w7), m[i - 1]);
    }
    for (int i = 0; i < 16; i++) {
        v128 k, wk;
        memcpy(&k, K2 + 4 * i, 16);
        wk = add(m[i], k);
        cdgh = rnds2(cdgh, abef, wk);          // now the state's A B E F, and abef its C D G H
        wk.w[0] = wk.w[2]; wk.w[1] = wk.w[3];
        abef = rnds2(abef, cdgh, wk);
    }
    check("SHA-256 of abc, ABEF", add(abef, abef0), want[0]);
    check("SHA-256 of abc, CDGH", add(cdgh, cdgh0), want[1]);
}

static void sha1_abc(void) {
    static const v128 want = {{0x7850c26c, 0xba3e2571, 0x4706816a, 0xa9993e36}};           // D C B A
    const v128 abcd0 = {{0x10325476, 0x98badcfe, 0xefcdab89, 0x67452301}}, e0 = {{0, 0, 0, 0xc3d2e1f0}};
    static v128 (*const rnds4[4])(v128, v128) = {rnds4_0, rnds4_1, rnds4_2, rnds4_3};
    v128 abcd = abcd0, before = abcd0, m[20];
    for (int i = 0; i < 16; i++)
        m[i / 4].w[3 - i % 4] = be(block + 4 * i);
    for (int i = 4; i < 20; i++) {
        v128 t = msg1_1(m[i - 4], m[i - 3]);
        for (int j = 0; j < 4; j++)
            t.w[j] ^= m[i - 2].w[j];
        m[i] = msg1_2(t, m[i - 1]);
    }
    for (int i = 0; i < 20; i++) {
        v128 we = i == 0 ? add(e0, m[0]) : nexte(before, m[i]);
        before = abcd;
        abcd = rnds4[i / 5](abcd, we);
    }
    check("SHA-1 of abc, ABCD", add(abcd, abcd0), want);
    v128 e = nexte(before, e0), wante = {{0, 0, 0, 0x9cd0d89d}};
    check("SHA-1 of abc, E", e, wante);
}

int main(void) {
    unsigned a, b = 0, c, d;
    __get_cpuid(0, &a, &b, &c, &d);
    int intel = b == 0x756e6547;               // "Genu"
    b = 0;
    if (!__get_cpuid_count(7, 0, &a, &b, &c, &d) || !(b & 1u << 29)) {
        printf("sha_ni: PASS (the processor says it has no SHA instructions)\n");
        return 0;
    }
    for (int i = 0; i < 500; i++)
        values();
    sha1_abc();
    sha256_abc();

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = caught;
    sa.sa_flags = SA_NODEFER;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGILL, &sa, NULL);
    static v128 area[2];
    if (intel) {
        MISALIGNED("sha1nexte", "sha1nexte ");
        MISALIGNED("sha1msg1", "sha1msg1 ");
        MISALIGNED("sha1msg2", "sha1msg2 ");
        MISALIGNED("sha1rnds4", "sha1rnds4 $1, ");
        MISALIGNED("sha256rnds2", "sha256rnds2 %%xmm0, ");
        MISALIGNED("sha256msg1", "sha256msg1 ");
        MISALIGNED("sha256msg2", "sha256msg2 ");
    }

    printf("sha_ni: %s (%lu checks, %lu wrong)\n", bad ? "FAIL" : "PASS", checks, bad);
    return bad != 0;
}
