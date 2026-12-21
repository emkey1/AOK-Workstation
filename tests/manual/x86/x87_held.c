// x87_held.c -- long runs of x87 code against real hardware.
//
// AOK's JIT may hold an x87 register as a double while the control word asks
// for double or single precision (jit/gadgets-aarch64/x87-dbl.S), and works
// out the inexact flag and C1 only if they are looked at. What decides which
// way an instruction goes is what ran before it, so this runs sequences: each
// case is 40 random instructions, made here as machine code -- arithmetic,
// loads and stores of every kind, compares and branches, copies, the control
// and status words, MMX, MXCSR, and the runs AOK fuses (x87-chain.S) -- under a control word that changes now and then, over
// ordinary values with a few awkward ones among them. At the end every
// register, the tags, the status and control words, what was stored and
// MXCSR go into a hash, and the hashes of 64 cases at a time are compared
// with an AMD Ryzen's. The same bytes are run by i386 and amd64.
//
// The first half runs before any SSE arithmetic, whose flags the x87's must
// not reach (MXCSR's PE stays clear); the second half has some.
//
// Then all of it again with a timer's signals landing in it, whose handler
// uses the x87 itself: the kernel must take, and give back, the same state.
//
// x87_held -v prints each case's hash; -d N, case N's code and state;
// -r FROM TO, a hash of each 64 cases of a range, to compare more of them with
// a machine at hand; -a, the answers below, on that machine. (An Intel Arrow
// Lake gives the same ones.)
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/time.h>

#define CASES 8192
#define GROUP 64
#define OPS 40
static const uint32_t expect[CASES / GROUP] = {
    0x232e1996, 0x02873506, 0xba229243, 0x7bb7f40f, 0x6aaa6233, 0x78ca205b, 0xd5b3c426, 0x8c48829d,
    0x8a7f068e, 0xa32a7735, 0xea2543d4, 0xec95bc45, 0xad258ebe, 0x6257b4ed, 0x884e164a, 0xf5cc21e2,
    0xc44b0aa7, 0x7b77499a, 0x76c37999, 0x5e5d06b6, 0x9ee12361, 0xdeb440ea, 0xeb39bbc6, 0xa5f2dada,
    0x1312fd69, 0x015b9ba0, 0xd46e654c, 0x6cb5e264, 0xc0479119, 0x2db22210, 0x08b6da32, 0xb6b748f9,
    0x148cef40, 0x90bc1320, 0x9dbd822e, 0x40876947, 0xd7a124e3, 0x7c784fd8, 0xa860a5b6, 0x99d65942,
    0x77901954, 0x5368570e, 0x5f2e652f, 0xbfed1f29, 0xd464cfb8, 0x3d9ddb96, 0x5f6e7b1d, 0xde98c456,
    0x1756161d, 0x39e76c53, 0xfbcd9b4a, 0xb2af2517, 0x9918a966, 0xb5e75382, 0x34ce72a3, 0x8f2fd66c,
    0x884a77b0, 0xc62e319f, 0xb0e23bb8, 0x9f34313e, 0x39f66ca0, 0x51b99940, 0x132cf369, 0xce420225,
    0x7b991714, 0x1f55df32, 0x74d02a45, 0x0e0a50ad, 0x85b8f527, 0x22babd0f, 0x77ec169c, 0x9ba47054,
    0x656799db, 0xc3891004, 0xde54a7d9, 0x7b6a7ed3, 0xae58e36b, 0xf85d8d13, 0x95e64e7a, 0x3ced5e69,
    0x5840b8d2, 0x89d9ac7a, 0x32bd58c0, 0x7ff0818b, 0xd2857c17, 0x2436f9e7, 0x12c80ae0, 0xa79eab25,
    0x6d80d48f, 0xf2a9e801, 0x81d35824, 0x6c063411, 0xbcce4c33, 0xae887dd2, 0xbe0fbebe, 0x5d05c076,
    0xbc8d431b, 0xf8b0966c, 0x763cdec4, 0x72a1e864, 0x36d4a7fe, 0x250e9d1f, 0x5473990c, 0x42aeeb27,
    0x4fa74418, 0xca6a08fd, 0x199ee406, 0xfd84996e, 0x47286912, 0xc74e31fa, 0x11556860, 0xa51e41b5,
    0x397e68e6, 0x0b6643fa, 0x657ae7e4, 0x96e8c1b2, 0xea03d78a, 0xbdddda91, 0xb8ba3d53, 0x196359fe,
    0x5952fc79, 0xa6e19d66, 0x5acee83c, 0xdcdf95b0, 0xedcdb118, 0xb2634a3a, 0x76c66294, 0x5fb08d56,
};

static uint64_t seed;
static uint32_t rnd(void) {
    seed = seed * 6364136223846793005ull + 1442695040888963407ull;
    return (uint32_t) (seed >> 33);
}
static uint32_t pick(uint32_t n) { return rnd() % n; }

// The data the code works on, at EDI/RDI: disp8 reaches 128 bytes.
static struct {
    uint64_t in[8];         // 0
    uint64_t out[7];        // 64
    uint16_t cw[2];         // 120
    uint32_t mx;            // 124
} mem __attribute__((aligned(64)));
static uint8_t image[108] __attribute__((aligned(16)));
static uint32_t mxcsr_in, mxcsr_out;
static uint8_t *code;
static unsigned at;
static void b(unsigned v) { code[at++] = (uint8_t) v; }
static void bm(unsigned op, unsigned reg, unsigned disp) { b(op); b(0x47 | reg << 3); b(disp); }

static uint64_t f64bits(uint32_t e, uint64_t frac, uint32_t sign) {
    return (uint64_t) sign << 63 | (uint64_t) e << 52 | (frac & 0xfffffffffffffull);
}
static uint64_t value(void) {
    uint64_t r = (uint64_t) rnd() << 32 ^ (uint64_t) rnd() << 11 ^ rnd();
    uint32_t s = pick(2), k = pick(40);
    if (k < 12) return f64bits(1023 - 6 + pick(12), r, s);              // ordinary
    if (k < 22) return f64bits(1023 - 6 + pick(12), r & ~0x1fffffffull, s); // a single's
    if (k < 28) return f64bits(1023 + pick(8), r & 0xff00000000000ull, s);  // short: exact sums
    if (k < 32) return f64bits(1023 - 130 + pick(260), r, s);           // about a single's range
    if (k < 34) return f64bits(1023 - 520 + pick(40), r, s);            // the edges of what is held
    if (k < 36) return f64bits(1023 + 480 + pick(40), r, s);
    if (k == 36) return f64bits(pick(2) ? 0 : 2047, pick(2) ? r : 0, s); // denormal, zero, inf, NaN
    if (k == 37) return f64bits(1 + pick(2046), r, s);
    return f64bits(0, 0, s);
}
static uint32_t value32(void) {
    uint32_t k = pick(16);
    if (k == 0) return pick(2) << 31 | (pick(2) ? 0xffu << 23 : 0) | (pick(2) ? rnd() & 0x7fffff : 0);
    if (k == 1) return rnd() ^ rnd() << 1;
    return pick(2) << 31 | (127 - 8 + pick(16)) << 23 | (rnd() & 0x7fffff);
}

static unsigned cword(void) {
    unsigned k = pick(16);
    unsigned pc = k < 8 ? 2 : k < 14 ? 0 : k == 14 ? 3 : 1;
    unsigned rc = pick(6) ? 0 : pick(4);
    return 0x7f | pc << 8 | rc << 10;
}
static void set_cw(unsigned cw) {   // movw $cw, 120(%edi); fldcw 120(%edi)
    b(0x66); b(0xc7); b(0x47); b(120); b(cw & 0xff); b(cw >> 8);
    bm(0xd9, 5, 120);
}

static int depth, nout;
static unsigned slot(void) { nout = (nout + 1) % 7; return 64 + 8 * (unsigned) nout; }
static void push1(void) {
    switch (pick(12)) {
    case 0: case 1: case 2: bm(0xdd, 0, 8 * pick(4)); break;            // fld m64
    case 3: case 4: case 5: bm(0xd9, 0, 32 + 4 * pick(4)); break;       // fld m32
    case 6: bm(0xdb, 0, 48 + 4 * pick(2)); break;                       // fild m32
    case 7: bm(0xdf, 0, 48 + 2 * pick(4)); break;                       // fild m16
    case 8: bm(0xdf, 5, 56); break;                                     // fild m64
    case 9: b(0xd9); b(0xe8 + pick(7)); break;                          // fld1 ... fldz
    default: b(0xd9); b(0xc0 + pick(depth > 0 ? (unsigned) depth : 1)); // fld st(i)
    }
    depth++;
}
static void emit(int sse) {
    // Now and then leave the stack to over- or underflow.
    int wild = pick(60) == 0;
    if (depth < 2 && !wild) { push1(); return; }
    if (depth > 0 && pick(5) == 0) {
        // fld or not; fmul st, st(i) or fmul m; f{add,sub,subr}p st(j), st
        unsigned load = pick(4), rm = pick(wild ? 8 : (unsigned) depth + (load < 3)), n = (unsigned) depth + (load < 3);
        if (load == 0) bm(0xd9, 0, 32 + 4 * pick(4));
        else if (load == 1) bm(0xdd, 0, 8 * pick(4));
        else if (load == 2) { b(0xd9); b(0xc0 + pick((unsigned) depth)); }
        if (load < 3) depth++;
        if (load == 3 && pick(2)) bm(pick(2) ? 0xd8 : 0xdc, 1, 8 * pick(4));
        else { b(0xd8); b(0xc8 + rm); }
        if (pick(4) && n > 1) {
            static const uint8_t p[3] = {0xc0, 0xe0, 0xe8};
            b(0xde); b(p[pick(3)] + 1 + pick(n - 1)); depth--;
        }
        return;
    }
    if (depth > 0 && pick(14) == 0) {
        // fcomi or fucomi, popping or not; jcc over an fchs
        unsigned p = pick(2);
        static const uint8_t cc[8] = {0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x7a, 0x7b};
        b(p ? 0xdf : 0xdb); b((pick(2) ? 0xe8 : 0xf0) + pick(wild ? 8 : (unsigned) depth));
        depth -= (int) p;
        b(cc[pick(8)]); b(2); b(0xd9); b(0xe0);
        return;
    }
    unsigned k = pick(100), i = pick(wild ? 8 : (unsigned) depth);
    static const uint8_t ar[6] = {0, 1, 4, 5, 6, 7};
    unsigned op = ar[pick(6)];
    if (k < 18 && (depth < 7 || wild)) { push1(); return; }
    if (k < 26) { b(0xd8); b(0xc0 | op << 3 | i); return; }             // op st, st(i)
    if (k < 32) { b(0xdc); b(0xc0 | op << 3 | i); return; }             // op st(i), st
    if (k < 40) { if (i == 0) i = 1; b(0xde); b(0xc0 | op << 3 | i); depth--; return; }
    if (k < 47) { bm(0xd8, op, 32 + 4 * pick(4)); return; }             // m32
    if (k < 53) { bm(0xdc, op, 8 * pick(4)); return; }                  // m64
    if (k < 55) { bm(0xda, op, 48 + 4 * pick(2)); return; }             // m32int
    if (k < 57) { bm(0xde, op, 48 + 2 * pick(4)); return; }             // m16int
    if (k < 62) { b(0xd9); b(0xc8 + i); return; }                       // fxch
    if (k < 65) { b(0xd9); b(pick(2) ? 0xe0 : 0xe1); return; }          // fchs, fabs
    if (k < 67) { b(0xd9); b(0xfa); return; }                           // fsqrt
    if (k < 69) { b(0xdd); b((pick(2) ? 0xd0 : 0xd8) + i); if (code[at - 1] >= 0xd8) depth--; return; }
    if (k < 78) {                                                       // stores
        unsigned p = pick(2), o = slot();
        switch (pick(9)) {
        case 0: case 1: case 2: bm(0xd9, 2 + p, o); break;
        case 3: case 4: bm(0xdd, 2 + p, o); break;
        case 5: bm(0xdb, 2 + p, o); break;
        case 6: bm(0xdf, 2 + p, o); break;
        case 7: bm(0xdf, 7, o); p = 1; break;
        default: { static const uint8_t t[3] = {0xdb, 0xdd, 0xdf}; bm(t[pick(3)], 1, o); p = 1; }
        }
        depth -= (int) p;
        return;
    }
    if (k < 86) {                                                       // compares, and what they set
        unsigned c = pick(8);
        if (c == 0) { b(0xd8); b(0xd0 + i); }
        else if (c == 1) { b(0xd8); b(0xd8 + i); depth--; }
        else if (c == 2) { b(0xda); b(0xe9); depth -= 2; }
        else if (c == 3) { bm(0xd8, 2, 32 + 4 * pick(4)); }
        else if (c == 4) { bm(0xdc, 3, 8 * pick(4)); depth--; }
        else if (c == 5) { b(0xd9); b(0xe4 + pick(2)); }                // ftst, fxam
        else {                                                          // fcomi, then fcmov or setcc
            unsigned p = pick(2);
            b(p ? 0xdf : 0xdb); b((pick(2) ? 0xe8 : 0xf0) + i);
            if (p) depth--;
            unsigned o = slot();
            static const uint8_t cc[3] = {0x92, 0x94, 0x9a};
            for (unsigned n = 0; n < 3; n++) { b(0x0f); b(cc[n]); b(0x47); b(o + n); }
            if (depth > 1) { b(pick(2) ? 0xda : 0xdb); b(0xc0 | pick(4) << 3 | pick((unsigned) depth)); }
            return;
        }
        bm(0xdd, 7, slot());                                            // fnstsw m16
        return;
    }
    if (k < 90) { bm(0xdd, 7, slot()); return; }
    if (k < 94) { set_cw(cword()); return; }
    if (k == 94) { b(0xd9); b(0xfc); return; }                          // frndint
    if (k == 95) {
        unsigned c = pick(5);
        if (c == 0) { unsigned d = depth > 0 ? (unsigned) depth - 1 : 0; b(0xdd); b(0xc0 + d); depth--; }   // ffree the deepest
        else if (c == 1) { b(0xd9); b(0xfd); }                          // fscale
        else if (c == 2) { b(0xd9); b(0xf8); }                          // fprem
        else if (c == 3) { b(0xd9); b(0xf6); b(0xd9); b(0xf7); }        // fdecstp, fincstp
        else { b(0xdb); b(0xe2); }                                      // fnclex
        return;
    }
    if (k == 96) { b(0x0f); b(0xae); b(0x5f); b(slot()); return; }      // stmxcsr
    if (k == 97 && pick(3) == 0) {                                      // MMX: movq mm1, m; paddd; movq m, mm; emms
        unsigned o = slot();
        b(0x0f); b(0x6f); b(0x4f); b(0);
        b(0x0f); b(0xfe); b(0xc8 + pick(8));
        b(0x0f); b(0x7f); b(0x4f); b(o);
        if (pick(2)) { b(0x0f); b(0x77); depth = 0; } else depth = 8;
        return;
    }
    if (k == 98 && sse) {                                               // movss xmm0, m; divss xmm0, m; movss
        unsigned o = slot();
        b(0xf3); b(0x0f); b(0x10); b(0x47); b(32);
        b(0xf3); b(0x0f); b(0x5e); b(0x47); b(36);
        b(0xf3); b(0x0f); b(0x11); b(0x47); b(o);
        return;
    }
    if (k == 99 && sse && pick(3) == 0) {                               // ldmxcsr: MXCSR as it began
        b(0x0f); b(0xae); b(0x57); b(124);
        return;
    }
    b(0xd9); b(0xd0);                                                   // fnop
}

static uint32_t fnv(uint32_t h, const void *p, size_t n) {
    for (const uint8_t *c = p; n--; c++)
        h = (h ^ *c) * 16777619u;
    return h;
}

static uint32_t run(int n, int dump) {
    int sse = n / (CASES / 2) & 1;
    seed = 0x9e3779b97f4a7c15ull * (uint64_t) (n + 1);
    for (int i = 0; i < 8; i++) rnd();
    memset(&mem, 0, sizeof(mem));
    for (int i = 0; i < 4; i++) mem.in[i] = value();
    for (int i = 0; i < 2; i++) mem.in[4 + i] = value32() | (uint64_t) value32() << 32;
    mem.in[6] = pick(2) ? (uint64_t) (pick(2000) - 1000) | (uint64_t) pick(9) << 32 : (uint64_t) rnd() << 32 ^ rnd();
    mem.in[7] = pick(3) ? pick(100000) - 50000ull : (uint64_t) rnd() << 32 ^ (uint64_t) rnd() << 3;
    // MXCSR: usually as a process starts, sometimes rounding elsewhere
    mem.mx = mxcsr_in = 0x1f80 | (sse && pick(4) == 0 ? pick(4) << 13 : 0) | (sse && pick(2) ? 0x20 : 0);
    at = 0; depth = 0; nout = 0;
    b(0xdb); b(0xe3);                           // fninit
    set_cw(cword());
    if (pick(8)) {                              // PE set to begin with: fld1; fidiv 3...; fstp st
        b(0x66); b(0xc7); b(0x47); b(64); b(3); b(0);
        b(0xd9); b(0xe8); bm(0xde, 6, 64); b(0xdd); b(0xd8);
    }
    // Some go round twice, the second time with the stack as the first left it:
    // code that finds TOP elsewhere than when it was translated (x87-known.S).
    int twice = pick(4) == 0;
    unsigned top = 0;
    if (twice) { b(0xb9); b(2); b(0); b(0); b(0); top = at; }   // mov ecx, 2
    for (int i = 0; i < OPS; i++) {
        emit(sse);
        if (depth < 0) depth = 0;
        if (depth > 8) depth = 8;
    }
    if (twice) {
        b(0xff); b(0xc9);                       // dec ecx; jnz
        b(0x0f); b(0x85);
        uint32_t rel = top - (at + 4);
        for (int i = 0; i < 4; i++) b((uint8_t) (rel >> 8 * i));
    }
    b(0xc3);
    void (*fn)(void) = (void (*)(void)) (uintptr_t) code;
    // Every register zero, and then empty: MMX reads what is in one.
    __asm__ volatile("fninit; fldz; fldz; fldz; fldz; fldz; fldz; fldz; fldz; fninit\n\t"
                     "ldmxcsr %1\n\t"
#if defined(__x86_64__)
                     "subq $128, %%rsp\n\tcall *%3\n\taddq $128, %%rsp\n\t"
#else
                     "call *%3\n\t"
#endif
                     "stmxcsr %0\n\tfnsave %2\n\tfninit"
                     : "=m"(mxcsr_out), "+m"(mxcsr_in), "=m"(image)
                     : "r"(fn), "D"(&mem) : "memory", "cc", "ecx", "xmm0"
#if defined(__x86_64__)
                     , "mm0", "mm1"
#endif
                     );
    uint32_t dflt = 0x1f80;
    __asm__ volatile("ldmxcsr %0" : : "m"(dflt));
    memset(image + 12, 0, 16);                  // the instruction and operand pointers, the opcode
    uint32_t h = fnv(2166136261u, image, sizeof(image));
    h = fnv(h, &mem.out, sizeof(mem.out));
    h = fnv(h, &mxcsr_out, 4);
    if (dump) {
        for (unsigned i = 0; i < at; i++) printf("%02x%s", code[i], i % 32 == 31 ? "\n" : " ");
        printf("\ncw %02x%02x sw %02x%02x tag %02x%02x mxcsr %04x\n", image[1], image[0], image[5], image[4],
               image[9], image[8], mxcsr_out);
        for (int i = 0; i < 8; i++) printf("in%d %016llx out %016llx\n", i, (unsigned long long) mem.in[i],
                                           i < 7 ? (unsigned long long) mem.out[i] : 0);
        for (int i = 0; i < 8; i++) {
            uint64_t m; uint16_t e;
            memcpy(&m, image + 28 + 10 * i, 8); memcpy(&e, image + 36 + 10 * i, 2);
            printf("st%d %04x %016llx\n", i, e, (unsigned long long) m);
        }
    }
    return h;
}

static volatile sig_atomic_t signals, handler_bad;
static void on_alarm(int sig) {
    (void) sig;
    static const double three = 3, third = 1.0 / 3;
    static const uint16_t cw = 0x27f;
    double r;
    __asm__ volatile("fninit; fldcw %1; fld1; fdivl %2; fstpl %0; fldpi; fldpi; fmulp"
                     : "=m"(r) : "m"(cw), "m"(three) : "st");
    if (memcmp(&r, &third, 8) != 0)
        handler_bad = 1;
    signals++;
}

static int groups(const char *when, int verbose, int answers) {
    int bad = 0;
    for (int g = 0; g < CASES / GROUP; g++) {
        uint32_t h = 2166136261u;
        for (int i = 0; i < GROUP; i++) {
            uint32_t c = run(g * GROUP + i, 0);
            if (verbose) printf("%d %08x\n", g * GROUP + i, c);
            h = fnv(h, &c, 4);
        }
        if (answers) { printf("0x%08x,%s", h, g % 8 == 7 ? "\n" : " "); continue; }
        if (h != expect[g]) {
            bad++;
            if (!verbose)
                printf("cases %d-%d%s: %08x, hardware %08x\n", g * GROUP, g * GROUP + GROUP - 1, when, h, expect[g]);
        }
    }
    return bad;
}

int main(int argc, char **argv) {
    code = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (code == MAP_FAILED) { perror("mmap"); return 1; }
    if (argc > 2 && strcmp(argv[1], "-d") == 0) {
        printf("%08x\n", run(atoi(argv[2]), 1));
        return 0;
    }
    if (argc > 3 && strcmp(argv[1], "-r") == 0) {
        for (int g = atoi(argv[2]) / GROUP; g < atoi(argv[3]) / GROUP; g++) {
            uint32_t h = 2166136261u;
            for (int i = 0; i < GROUP; i++) {
                uint32_t c = run(g * GROUP + i, 0);
                h = fnv(h, &c, 4);
            }
            printf("%d %08x\n", g * GROUP, h);
        }
        return 0;
    }
    int verbose = argc > 1 && strcmp(argv[1], "-v") == 0;
    int answers = argc > 1 && strcmp(argv[1], "-a") == 0;
    int bad = groups("", verbose, answers);
    if (verbose || answers)
        return bad != 0;

    struct sigaction sa = {.sa_handler = on_alarm, .sa_flags = SA_RESTART};
    struct itimerval every = {{0, 500}, {0, 500}}, off = {{0, 0}, {0, 0}};
    sigaction(SIGALRM, &sa, NULL);
    setitimer(ITIMER_REAL, &every, NULL);
    // A pass takes a few ms on real hardware: enough of them to be hit.
    for (int pass = 0; pass < 400 && signals < 50 && !bad; pass++)
        bad += groups(" under signals", 0, 0);
    setitimer(ITIMER_REAL, &off, NULL);
    if (signals < 50) { printf("only %d signals came\n", (int) signals); bad++; }
    if (handler_bad) { printf("the handler's own division was wrong\n"); bad++; }
    printf("x87_held: %s (%d cases, %d groups of %d differ, %d signals)\n", bad ? "FAIL" : "PASS", CASES, bad, GROUP,
           (int) signals);
    return bad != 0;
}
