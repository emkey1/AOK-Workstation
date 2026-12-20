// The MMX <-> SSE conversions, 0F 2A/2C/2D and 66 0F 2A/2C/2D:
// CVTPI2PS, CVTPI2PD, CVT(T)PS2PI and CVT(T)PD2PI, register and memory forms,
// on i386 and amd64 guests. The i386 engine had no decoding for any of them
// (SIGILL; reported from a DXVK game that runs CVTPI2PS tens of thousands of
// times a second).
//
// Each packed lane is checked against the scalar instruction that defines it
// (CVTSI2SS/SD, CVT(T)SS2SI, CVT(T)SD2SI), which sse_float checks against
// answers recorded on real hardware, under seven MXCSR modes, MXCSR's flags
// included. Also: CVTPI2PS keeps the destination's high quadword and
// CVTPI2PD writes all of it; a misaligned m128 for CVT(T)PD2PI is #GP
// (SIGSEGV), while the m64 forms take any alignment; and an MMX write leaves
// the x87 stack as MMX code does (TOP 0, no register empty, the written
// register's exponent all ones). This test passes on real x86 hardware.
#pragma GCC target("sse2")

#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int failures;
#define CHECK(c, ...) do { if (!(c)) { failures++; printf("FAIL: " __VA_ARGS__); printf("\n"); } } while (0)

static uint64_t rs = 0x9e3779b97f4a7c15ull;
static uint64_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }

static const uint32_t fsp[] = {0, 0x80000000, 0x3f800000, 0xbf800000, 0x7f800000, 0xff800000,
    0x7fc00000, 0xffa12345, 0x00000001, 0x807fffff, 0x3f000000, 0x3fc00000, 0x40200000,
    0xbfc00000, 0x4effffff, 0x4f000000, 0xcf000000, 0xcf000001, 0x7f7fffff};
static const uint64_t dsp[] = {0, 0x8000000000000000ull, 0x3ff0000000000000ull, 0x7ff0000000000000ull,
    0xfff8000000000000ull, 1, 0x800fffffffffffffull, 0x3fe0000000000000ull, 0x3ff8000000000000ull,
    0xbff8000000000000ull, 0x41dfffffffc00000ull, 0x41dfffffffe00000ull, 0x41e0000000000000ull,
    0xc1e0000000000000ull, 0xc1e0000000200000ull, 0x7fefffffffffffffull};
static uint32_t rfloat(void) {
    uint64_t r = rnd();
    if (r & 1) return fsp[(r >> 8) % (sizeof fsp / 4)];
    return (uint32_t) ((r & 0x807fffff) | ((uint64_t) (127 - 4 + (r >> 40) % 40) << 23));
}
static uint64_t rdouble(void) {
    uint64_t r = rnd();
    if (r & 1) return dsp[(r >> 8) % (sizeof dsp / 8)];
    return (r & 0x800fffffffffffffull) | ((uint64_t) (1023 - 4 + (r >> 40) % 40) << 52);
}
static int32_t rint32(void) {
    uint64_t r = rnd();
    if (r & 1) return (int32_t) ((r >> 20) % 2000) - 1000;
    if (r & 2) return (int32_t) (0x80000000u >> (r >> 30) % 4);
    return (int32_t) rnd();
}

static const uint32_t modes[] = {0x1f80, 0x3f80, 0x5f80, 0x7f80, 0x9f80, 0x1fc0, 0x9fc0};
#define FLAGS 0x3f

struct io {
    uint8_t x[16] __attribute__((aligned(16)));   // the xmm destination or source
    uint8_t m[24] __attribute__((aligned(16)));   // the memory operand (and misaligned room)
    uint64_t mm;                                  // the MMX source or destination
    uint32_t mx;
};

// one form: MXCSR in, operands in, the instruction, everything back out
#define FORM(fn, insn) \
    __attribute__((noinline)) static void fn(struct io *io) { \
        __asm__ volatile("ldmxcsr %[mx]\n movdqu %[x], %%xmm1\n movq %[mm], %%mm1\n" \
                         insn "\n movdqu %%xmm1, %[x]\n movq %%mm1, %[mm]\n stmxcsr %[mx]\n emms" \
                         : [x] "+m"(io->x), [mm] "+m"(io->mm), [mx] "+m"(io->mx) : [m] "m"(io->m) \
                         : "memory", "xmm1", "mm1"); \
    }
FORM(f_pi2ps_r, "cvtpi2ps %%mm1, %%xmm1")
FORM(f_pi2ps_m, "cvtpi2ps %[m], %%xmm1")
FORM(f_pi2pd_r, "cvtpi2pd %%mm1, %%xmm1")
FORM(f_pi2pd_m, "cvtpi2pd %[m], %%xmm1")
FORM(f_ps2pi_r, "cvtps2pi %%xmm1, %%mm1")
FORM(f_ps2pi_m, "cvtps2pi %[m], %%mm1")
FORM(f_tps2pi_r, "cvttps2pi %%xmm1, %%mm1")
FORM(f_tps2pi_m, "cvttps2pi %[m], %%mm1")
FORM(f_pd2pi_r, "cvtpd2pi %%xmm1, %%mm1")
FORM(f_pd2pi_m, "cvtpd2pi %[m], %%mm1")
FORM(f_tpd2pi_r, "cvttpd2pi %%xmm1, %%mm1")
FORM(f_tpd2pi_m, "cvttpd2pi %[m], %%mm1")

// the scalar definitions: one lane under MXCSR mx; *mx comes back with its flags
static float s_i2f(int32_t v, uint32_t *mx) {
    float r;
    __asm__ volatile("ldmxcsr %2\n cvtsi2ss %1, %%xmm0\n movss %%xmm0, %0\n stmxcsr %2"
                     : "=m"(r) : "m"(v), "m"(*mx) : "memory", "xmm0");
    return r;
}
static double s_i2d(int32_t v, uint32_t *mx) {
    double r;
    __asm__ volatile("ldmxcsr %2\n cvtsi2sd %1, %%xmm0\n movsd %%xmm0, %0\n stmxcsr %2"
                     : "=m"(r) : "m"(v), "m"(*mx) : "memory", "xmm0");
    return r;
}
static int32_t s_f2i(uint32_t v, int trunc, uint32_t *mx) {
    int32_t r;
    if (trunc)
        __asm__ volatile("ldmxcsr %2\n cvttss2si %1, %%eax\n mov %%eax, %0\n stmxcsr %2"
                         : "=m"(r) : "m"(v), "m"(*mx) : "memory", "eax");
    else
        __asm__ volatile("ldmxcsr %2\n cvtss2si %1, %%eax\n mov %%eax, %0\n stmxcsr %2"
                         : "=m"(r) : "m"(v), "m"(*mx) : "memory", "eax");
    return r;
}
static int32_t s_d2i(uint64_t v, int trunc, uint32_t *mx) {
    int32_t r;
    if (trunc)
        __asm__ volatile("ldmxcsr %2\n cvttsd2si %1, %%eax\n mov %%eax, %0\n stmxcsr %2"
                         : "=m"(r) : "m"(v), "m"(*mx) : "memory", "eax");
    else
        __asm__ volatile("ldmxcsr %2\n cvtsd2si %1, %%eax\n mov %%eax, %0\n stmxcsr %2"
                         : "=m"(r) : "m"(v), "m"(*mx) : "memory", "eax");
    return r;
}

static void fill(struct io *io, uint32_t mode) {
    for (int i = 0; i < 16; i += 8) { uint64_t r = rnd(); memcpy(io->x + i, &r, 8); }
    for (int i = 0; i < 24; i += 8) { uint64_t r = rnd(); memcpy(io->m + i, &r, 8); }
    io->mm = rnd();
    io->mx = mode;
}

// int32 pair -> two singles (low quadword), high quadword kept
static void t_pi2ps(int mem, uint32_t mode, int n) {
    struct io io; fill(&io, mode);
    int32_t v[2] = {rint32(), rint32()};
    if (mem) memcpy(io.m, v, 8); else memcpy(&io.mm, v, 8);
    uint8_t before[16]; memcpy(before, io.x, 16);
    uint32_t emx = mode;
    float e[2] = {s_i2f(v[0], &emx), s_i2f(v[1], &emx)};
    (mem ? f_pi2ps_m : f_pi2ps_r)(&io);
    uint32_t got[2], want[2];
    memcpy(got, io.x, 8);
    memcpy(want, e, 8);
    CHECK(!memcmp(got, want, 8), "cvtpi2ps%s mode %#x case %d: %d %d -> %08x %08x, want %08x %08x",
          mem ? " m64" : "", mode, n, v[0], v[1], got[0], got[1], want[0], want[1]);
    CHECK(!memcmp(io.x + 8, before + 8, 8), "cvtpi2ps%s case %d: high quadword changed", mem ? " m64" : "", n);
    CHECK((io.mx & FLAGS) == (emx & FLAGS), "cvtpi2ps%s mode %#x case %d: mxcsr %#x, want %#x",
          mem ? " m64" : "", mode, n, io.mx, emx);
}

// int32 pair -> two doubles, all 128 bits written
static void t_pi2pd(int mem, uint32_t mode, int n) {
    struct io io; fill(&io, mode);
    int32_t v[2] = {rint32(), rint32()};
    if (mem) memcpy(io.m, v, 8); else memcpy(&io.mm, v, 8);
    uint32_t emx = mode;
    double e[2] = {s_i2d(v[0], &emx), s_i2d(v[1], &emx)};
    (mem ? f_pi2pd_m : f_pi2pd_r)(&io);
    CHECK(!memcmp(io.x, e, 16), "cvtpi2pd%s case %d: %d %d", mem ? " m64" : "", n, v[0], v[1]);
    CHECK((io.mx & FLAGS) == (emx & FLAGS), "cvtpi2pd%s case %d: mxcsr %#x, want %#x",
          mem ? " m64" : "", n, io.mx, emx);
}

// the low two singles -> int32 pair in mm
static void t_ps2pi(int mem, int trunc, uint32_t mode, int n) {
    struct io io; fill(&io, mode);
    uint32_t v[2] = {rfloat(), rfloat()};
    if (mem) memcpy(io.m, v, 8); else memcpy(io.x, v, 8);
    uint32_t emx = mode;
    int32_t e[2] = {s_f2i(v[0], trunc, &emx), s_f2i(v[1], trunc, &emx)};
    void (*f)(struct io *) = trunc ? (mem ? f_tps2pi_m : f_tps2pi_r) : (mem ? f_ps2pi_m : f_ps2pi_r);
    f(&io);
    const char *name = trunc ? "cvttps2pi" : "cvtps2pi";
    CHECK(!memcmp(&io.mm, e, 8), "%s%s mode %#x case %d: %08x %08x -> %08x %08x, want %08x %08x",
          name, mem ? " m64" : "", mode, n, v[0], v[1], (uint32_t) io.mm, (uint32_t) (io.mm >> 32),
          (uint32_t) e[0], (uint32_t) e[1]);
    CHECK((io.mx & FLAGS) == (emx & FLAGS), "%s%s mode %#x case %d: mxcsr %#x, want %#x",
          name, mem ? " m64" : "", mode, n, io.mx, emx);
}

// two doubles -> int32 pair in mm
static void t_pd2pi(int mem, int trunc, uint32_t mode, int n) {
    struct io io; fill(&io, mode);
    uint64_t v[2] = {rdouble(), rdouble()};
    if (mem) memcpy(io.m, v, 16); else memcpy(io.x, v, 16);
    uint32_t emx = mode;
    int32_t e[2] = {s_d2i(v[0], trunc, &emx), s_d2i(v[1], trunc, &emx)};
    void (*f)(struct io *) = trunc ? (mem ? f_tpd2pi_m : f_tpd2pi_r) : (mem ? f_pd2pi_m : f_pd2pi_r);
    f(&io);
    const char *name = trunc ? "cvttpd2pi" : "cvtpd2pi";
    CHECK(!memcmp(&io.mm, e, 8), "%s%s mode %#x case %d: %016llx %016llx -> %08x %08x, want %08x %08x",
          name, mem ? " m128" : "", mode, n, (unsigned long long) v[0], (unsigned long long) v[1],
          (uint32_t) io.mm, (uint32_t) (io.mm >> 32), (uint32_t) e[0], (uint32_t) e[1]);
    CHECK((io.mx & FLAGS) == (emx & FLAGS), "%s%s mode %#x case %d: mxcsr %#x, want %#x",
          name, mem ? " m128" : "", mode, n, io.mx, emx);
}

static sigjmp_buf jb;
static void on_segv(int sig) { (void) sig; siglongjmp(jb, 1); }

// CVT(T)PD2PI's m128 must be 16-byte aligned; the m64 forms need not be
static void t_alignment(void) {
    static uint8_t buf[48] __attribute__((aligned(16)));
    double two[2] = {1.5, -2.5};
    memcpy(buf + 8, two, 16);
    struct sigaction sa = {0}, old;
    sa.sa_handler = on_segv;
    sigaction(SIGSEGV, &sa, &old);
    volatile int faulted = 0;
    if (sigsetjmp(jb, 1) == 0)
        __asm__ volatile("cvtpd2pi %0, %%mm1\n emms" :: "m"(*(uint8_t (*)[16]) (buf + 8)) : "mm1");
    else
        faulted = 1;
    CHECK(faulted, "cvtpd2pi from a misaligned m128 did not fault");
    faulted = 0;
    if (sigsetjmp(jb, 1) == 0)
        __asm__ volatile("cvttpd2pi %0, %%mm1\n emms" :: "m"(*(uint8_t (*)[16]) (buf + 8)) : "mm1");
    else
        faulted = 1;
    CHECK(faulted, "cvttpd2pi from a misaligned m128 did not fault");
    __asm__ volatile("emms");
    // m64 sources at an odd address: no fault, and the right answer
    int32_t pair[2] = {7, -9};
    memcpy(buf + 3, pair, 8);
    float got[4] = {0};
    faulted = 0;
    if (sigsetjmp(jb, 1) == 0)
        __asm__ volatile("xorps %%xmm1, %%xmm1\n cvtpi2ps %1, %%xmm1\n movups %%xmm1, %0\n emms"
                         : "=m"(got) : "m"(*(uint8_t (*)[8]) (buf + 3)) : "xmm1");
    else
        faulted = 1;
    CHECK(!faulted && got[0] == 7.0f && got[1] == -9.0f, "cvtpi2ps from an unaligned m64: %g %g%s",
          got[0], got[1], faulted ? " (faulted)" : "");
    sigaction(SIGSEGV, &old, NULL);
}

// after an MMX write the x87 stack is MMX's: TOP 0, all tags valid, and the
// written register's sign and exponent all ones
static void t_x87_state(void) {
    uint8_t env[108];
    float two[4] = {3.0f, -4.0f, 0, 0};
    __asm__ volatile("fninit\n fld1\n fld1\n movups %1, %%xmm1\n cvtps2pi %%xmm1, %%mm3\n fnsave %0"
                     : "=m"(env) : "m"(two) : "xmm1", "mm3", "st", "st(1)");
    uint16_t sw, tw;
    memcpy(&sw, env + 4, 2);
    memcpy(&tw, env + 8, 2);
    CHECK(((sw >> 11) & 7) == 0, "after cvtps2pi: x87 TOP %d, want 0", (sw >> 11) & 7);
    // FNSAVE's full tag word classifies each register (00 valid, 01 zero,
    // 10 special, 11 empty); after MMX code none is empty
    for (int i = 0; i < 8; i++)
        CHECK(((tw >> 2 * i) & 3) != 3, "after cvtps2pi: x87 register %d is empty (tag word %#x)", i, tw);
    uint64_t mant; uint16_t se;
    memcpy(&mant, env + 28 + 3 * 10, 8);
    memcpy(&se, env + 28 + 3 * 10 + 8, 2);
    CHECK(mant == ((uint64_t) (uint32_t) 3 | ((uint64_t) (uint32_t) -4 << 32)), "mm3 %016llx, want 3 and -4",
          (unsigned long long) mant);
    CHECK(se == 0xffff, "after cvtps2pi: mm3's sign/exponent %#x, want 0xffff", se);
    __asm__ volatile("frstor %0\n emms" :: "m"(env));
}

int main(void) {
    for (unsigned mi = 0; mi < sizeof modes / sizeof modes[0]; mi++)
        for (int n = 0; n < 64; n++)
            for (int mem = 0; mem < 2; mem++) {
                t_pi2ps(mem, modes[mi], n);
                t_pi2pd(mem, modes[mi], n);
                t_ps2pi(mem, 0, modes[mi], n);
                t_ps2pi(mem, 1, modes[mi], n);
                t_pd2pi(mem, 0, modes[mi], n);
                t_pd2pi(mem, 1, modes[mi], n);
            }
    t_alignment();
    t_x87_state();
    if (failures) {
        printf("sse_mmx_cvt: %d failure(s)\n", failures);
        return 1;
    }
    printf("sse_mmx_cvt: PASS\n");
    return 0;
}
