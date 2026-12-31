// Unmasked SSE and AVX floating-point exceptions on the x86 guests: SIGFPE at
// the instruction, trap 19 (#XM), with nothing written -- no register, no
// flag -- and MXCSR holding what the instruction raised.
//
// Every operation below runs on every operand pair with each exception
// unmasked alone, all of them, and three mixtures. The handler notes si_code,
// REG_TRAPNO, where the fault was, MXCSR and the destination as it finds
// them, masks everything and returns, so the instruction runs again and gives
// its masked answer. All of that goes into one hash per operation.
//
// The hashes are real hardware's (camd, an AMD Zen; the same on 32 and 64
// bits). -v prints the rows, to compare against a machine.
//
// With an overflow or an underflow delivered, PE is left out of the MXCSR the
// handler saw: the hardware reports whether the result was exact with its
// exponent wrapped, AOK whether the masked one was.
//
// AVX-512's rows have no hash (Intel's emulator does not deliver these
// signals): what the instruction raises with everything masked says which
// exception must come, and the answer after it must be the masked one.
#define _GNU_SOURCE
#pragma GCC target("sse2")
#include <cpuid.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>
#include <xmmintrin.h>

typedef struct { uint8_t b[32]; } __attribute__((aligned(32))) V;

static volatile int hits, bad_ip, bad_trap;
static volatile int got_code;
static volatile unsigned got_mxcsr;
static uint8_t got_dst[16];
static void *volatile want_ip;
static volatile int bad_kept, check_kept;
static int have_sse41, have_avx, have_fma, have_f16c, have_512;

#ifdef __x86_64__
#define REG_AX_ REG_RAX
#else
#define REG_AX_ REG_EAX
#endif
static unsigned *ctx_mxcsr(ucontext_t *uc, uint8_t **xmm0) {
#ifdef __x86_64__
    uint8_t *fx = (uint8_t *) uc->uc_mcontext.fpregs;
#else
    uint8_t *fx = (uint8_t *) uc->uc_mcontext.fpregs + 112; // past the FNSAVE image
#endif
    *xmm0 = fx + 160;
    return (unsigned *) (fx + 24);
}

static void on_fpe(int sig, siginfo_t *si, void *ctx) {
    (void) sig;
    ucontext_t *uc = ctx;
    uint8_t *xmm0;
    unsigned *m = ctx_mxcsr(uc, &xmm0);
    hits++;
    got_code = si->si_code;
    got_mxcsr = *m;
    if (got_code == FPE_FLTOVF || got_code == FPE_FLTUND)
        got_mxcsr &= ~0x20u;
    memcpy(got_dst, xmm0, 16);
#ifdef __x86_64__
    void *ip = (void *) uc->uc_mcontext.gregs[REG_RIP];
#else
    void *ip = (void *) uc->uc_mcontext.gregs[REG_EIP];
#endif
    if (ip != want_ip || si->si_addr != want_ip)
        bad_ip = 1;
    if (uc->uc_mcontext.gregs[REG_TRAPNO] != 19 || uc->uc_mcontext.gregs[REG_ERR] != 0)
        bad_trap = 1;
    // What the instruction would have written, set by OP below.
    if (check_kept && ((uc->uc_mcontext.gregs[REG_EFL] & 0x45) != 0x44 ||
            (uint32_t) uc->uc_mcontext.gregs[REG_AX_] != 0x5a5a5a5a))
        bad_kept = 1;
    *m = (*m & ~0x3fu) | 0x1f80;
}

struct out { V x0; uint32_t gpr; uint32_t flags; uint32_t mxcsr; uint64_t mm; };
// Everything the assembly touches, at one register: the stack pointer moves.
struct io { V a, b, c, x0; uint32_t mx, mxo, flags, def; uint64_t mm; };
#define AT(f) [f] "i"(offsetof(struct io, f))

#ifdef __x86_64__
#define P "%%rsi"
#define LEA_IP "lea 1f(%%rip), %%rcx\n mov %%rcx, %[ip]\n"
#define SETF "lea -128(%%rsp), %%rsp\n mov $0x44, %%ecx\n push %%rcx\n popfq\n"
#define PUSHF "pushfq\n pop %%rcx\n mov %%ecx, %c[flags](" P ")\n lea 128(%%rsp), %%rsp\n"
#define CX "rcx"
#else
#define P "%%esi"
#define LEA_IP "call 2f\n 2: popl %%ecx\n addl $1f-2b, %%ecx\n movl %%ecx, %[ip]\n"
#define SETF "mov $0x44, %%ecx\n push %%ecx\n popfl\n"
#define PUSHF "pushfl\n pop %%ecx\n mov %%ecx, %c[flags](" P ")\n"
#define CX "ecx"
#endif
#define MEM_B "%c[b](" P ")"

static void out_of(const struct io *io, struct out *o) {
    o->x0 = io->x0;
    o->flags = io->flags;
    o->mxcsr = io->mxo;
    o->mm = io->mm;
}

// eax is the general register an operation may write. xmm0 (ymm0) is its
// destination and first operand, xmm1 the second, xmm2 a third.
#define OP(name, load, insn, store, last) \
static void name(const V *a, const V *b, const V *c, uint32_t mxcsr, struct out *o) { \
    uint32_t eax = 0x5a5a5a5a; \
    struct io io = {.a = *a, .b = *b, .c = *c, .mx = mxcsr, .def = 0x1f80}; \
    check_kept = 1; \
    __asm__ volatile( \
        load " %c[a](" P "), %%" last "0\n" load " " MEM_B ", %%" last "1\n" load " %c[c](" P "), %%" last "2\n" \
        LEA_IP SETF \
        "ldmxcsr %c[mx](" P ")\n" \
        "1: " insn "\n" \
        PUSHF \
        "stmxcsr %c[mxo](" P ")\n" \
        store " %%" last "0, %c[x0](" P ")\n" \
        "ldmxcsr %c[def](" P ")\n" \
        : [ip] "=m"(want_ip), "+a"(eax) \
        : "S"(&io), AT(a), AT(b), AT(c), AT(x0), AT(mx), AT(mxo), AT(flags), AT(def) \
        : CX, "xmm0", "xmm1", "xmm2", "cc", "memory"); \
    check_kept = 0; \
    out_of(&io, o); \
    o->gpr = eax; \
}
#define SSE(name, insn) OP(name, "movups", insn, "movups", "xmm")
#define AVX(name, insn) OP(name, "vmovups", insn, "vmovups", "ymm")

SSE(o_addsd, "addsd %%xmm1, %%xmm0")
SSE(o_addss, "addss %%xmm1, %%xmm0")
SSE(o_addpd, "addpd %%xmm1, %%xmm0")
SSE(o_addps, "addps %%xmm1, %%xmm0")
SSE(o_addsd_m, "addsd " MEM_B ", %%xmm0")
SSE(o_subsd, "subsd %%xmm1, %%xmm0")
SSE(o_subps, "subps %%xmm1, %%xmm0")
SSE(o_mulsd, "mulsd %%xmm1, %%xmm0")
SSE(o_mulss, "mulss %%xmm1, %%xmm0")
SSE(o_mulpd, "mulpd %%xmm1, %%xmm0")
SSE(o_mulps, "mulps %%xmm1, %%xmm0")
SSE(o_divsd, "divsd %%xmm1, %%xmm0")
SSE(o_divss, "divss %%xmm1, %%xmm0")
SSE(o_divpd, "divpd %%xmm1, %%xmm0")
SSE(o_divps, "divps %%xmm1, %%xmm0")
SSE(o_divsd_m, "divsd " MEM_B ", %%xmm0")
SSE(o_sqrtsd, "sqrtsd %%xmm1, %%xmm0")
SSE(o_sqrtps, "sqrtps %%xmm1, %%xmm0")
SSE(o_minsd, "minsd %%xmm1, %%xmm0")
SSE(o_maxps, "maxps %%xmm1, %%xmm0")
SSE(o_cmpeqsd, "cmpeqsd %%xmm1, %%xmm0")
SSE(o_cmpltpd, "cmpltpd %%xmm1, %%xmm0")
SSE(o_comisd, "comisd %%xmm1, %%xmm0")
SSE(o_ucomisd, "ucomisd %%xmm1, %%xmm0")
SSE(o_ucomiss, "ucomiss %%xmm1, %%xmm0")
SSE(o_comisd_m, "comisd " MEM_B ", %%xmm0")
SSE(o_cvtsd2ss, "cvtsd2ss %%xmm1, %%xmm0")
SSE(o_cvtss2sd, "cvtss2sd %%xmm1, %%xmm0")
SSE(o_cvtpd2ps, "cvtpd2ps %%xmm1, %%xmm0")
SSE(o_cvtps2pd, "cvtps2pd %%xmm1, %%xmm0")
SSE(o_cvtdq2ps, "cvtdq2ps %%xmm1, %%xmm0")
SSE(o_cvtsi2ss, "cvtsi2ssl " MEM_B ", %%xmm0")
SSE(o_cvtsd2si, "cvtsd2si %%xmm1, %%eax")
SSE(o_cvttsd2si, "cvttsd2si %%xmm1, %%eax")
SSE(o_cvtss2si, "cvtss2si %%xmm1, %%eax")
SSE(o_cvtps2dq, "cvtps2dq %%xmm1, %%xmm0")
SSE(o_cvttps2dq, "cvttps2dq %%xmm1, %%xmm0")
SSE(o_cvtpd2dq, "cvtpd2dq %%xmm1, %%xmm0")
SSE(o_cvttpd2dq, "cvttpd2dq %%xmm1, %%xmm0")
SSE(o_addsubpd, "addsubpd %%xmm1, %%xmm0")
SSE(o_haddpd, "haddpd %%xmm1, %%xmm0")
SSE(o_hsubps, "hsubps %%xmm1, %%xmm0")
SSE(o_roundsd, "roundsd $4, %%xmm1, %%xmm0")
SSE(o_roundsd_n, "roundsd $12, %%xmm1, %%xmm0")
AVX(o_vaddpd, "vaddpd %%ymm1, %%ymm0, %%ymm0")
AVX(o_vmulps, "vmulps %%ymm0, %%ymm1, %%ymm0")
AVX(o_vdivsd, "vdivsd %%xmm1, %%xmm0, %%xmm0")
AVX(o_vcomiss, "vcomiss %%xmm1, %%xmm0")
AVX(o_vcvtpd2ps, "vcvtpd2psy %%ymm0, %%xmm0")
AVX(o_vfma_sd, "vfmadd231sd %%xmm1, %%xmm1, %%xmm0")
AVX(o_vfma_ps, "vfmadd213ps %%ymm2, %%ymm1, %%ymm0")
AVX(o_vcvtph2ps, "vcvtph2ps %%xmm1, %%ymm0")
AVX(o_vcvtps2ph, "vcvtps2ph $4, %%ymm1, %%xmm0")

// AVX-512, on the low 256 bits of what is loaded: k1 leaves out element 1.
#define EVEX(name, insn) OP(name, "movl $0xfd, %%ecx\n kmovw %%ecx, %%k1\n vmovups", insn, "vmovups", "ymm")
EVEX(o_e_addpd, "vaddpd %%zmm1, %%zmm0, %%zmm0%{%%k1%}")
EVEX(o_e_divps, "vdivps %%zmm1, %%zmm0, %%zmm0%{%%k1%}%{z%}")
EVEX(o_e_mulpd, "vmulpd %%zmm0, %%zmm1, %%zmm0%{%%k1%}")
EVEX(o_e_mulsd, "vmulsd %%xmm1, %%xmm0, %%xmm0%{%%k1%}")
EVEX(o_e_divpd_sae, "vdivpd %{rn-sae%}, %%zmm1, %%zmm0, %%zmm0")
EVEX(o_e_mulpd_sae, "vmulpd %{rz-sae%}, %%zmm1, %%zmm0, %%zmm0")
EVEX(o_e_cmppd, "vcmppd $1, %%zmm1, %%zmm0, %%k2%{%%k1%}\n kmovw %%k2, %%ecx\n vmovd %%ecx, %%xmm0")
EVEX(o_e_scalefsd, "vscalefsd %%xmm1, %%xmm0, %%xmm0")
EVEX(o_e_getexppd, "vgetexppd %%zmm1, %%zmm0")
EVEX(o_e_rndscaleps, "vrndscaleps $4, %%zmm1, %%zmm0")
EVEX(o_e_cvtpd2ps, "vcvtpd2ps %%zmm1, %%ymm0%{%%k1%}")
EVEX(o_e_cvttsd2usi, "vcvttsd2usi %%xmm1, %%eax")
EVEX(o_e_fmaps, "vfmadd213ps %%zmm2, %%zmm1, %%zmm0%{%%k1%}")

// CVTPS2PI writes an MMX register, which an exception must leave alone too.
static void o_cvtps2pi(const V *a, const V *b, const V *c, uint32_t mxcsr, struct out *o) {
    (void) c;
    struct io io = {.a = *a, .b = *b, .mx = mxcsr, .def = 0x1f80, .mm = 0x1122334455667788ull};
    __asm__ volatile(
        "movups %c[a](" P "), %%xmm0\n movups " MEM_B ", %%xmm1\n movq %c[mm](" P "), %%mm3\n"
        LEA_IP
        "ldmxcsr %c[mx](" P ")\n"
        "1: cvtps2pi %%xmm1, %%mm3\n"
        "stmxcsr %c[mxo](" P ")\n"
        "movq %%mm3, %c[mm](" P ")\n emms\n movups %%xmm0, %c[x0](" P ")\n ldmxcsr %c[def](" P ")\n"
        : [ip] "=m"(want_ip)
        : "S"(&io), AT(a), AT(b), AT(x0), AT(mx), AT(mxo), AT(def), AT(mm)
        : CX, "xmm0", "xmm1", "mm3", "cc", "memory");
    out_of(&io, o);
}

typedef void (*op_fn)(const V *, const V *, const V *, uint32_t, struct out *);
enum { D, S, H, I };
static struct op {
    const char *name;
    op_fn fn;
    int type;           // of the operands
    int *need;
    uint32_t hash;
} ops[] = {
#define E(n, t, need, hash) {#n, o_##n, t, need, hash},
    E(addsd, D, NULL, 0x46d282b0)
    E(addss, S, NULL, 0xe6a10a1a)
    E(addpd, D, NULL, 0xb1136330)
    E(addps, S, NULL, 0x21782991)
    E(addsd_m, D, NULL, 0x46d282b0)
    E(subsd, D, NULL, 0x98e19d13)
    E(subps, S, NULL, 0xfca3893a)
    E(mulsd, D, NULL, 0x46451521)
    E(mulss, S, NULL, 0xa60b1733)
    E(mulpd, D, NULL, 0x743539a9)
    E(mulps, S, NULL, 0x7cd6ceba)
    E(divsd, D, NULL, 0x1c602dc0)
    E(divss, S, NULL, 0x4951eb71)
    E(divpd, D, NULL, 0x8627738c)
    E(divps, S, NULL, 0x9a50b8e4)
    E(divsd_m, D, NULL, 0x1c602dc0)
    E(sqrtsd, D, NULL, 0x7bd7dbee)
    E(sqrtps, S, NULL, 0x5bdb87a6)
    E(minsd, D, NULL, 0x2a918bfe)
    E(maxps, S, NULL, 0xf5992d8e)
    E(cmpeqsd, D, NULL, 0x345c75cf)
    E(cmpltpd, D, NULL, 0x1ae8ad5e)
    E(comisd, D, NULL, 0x5c7e3fb2)
    E(ucomisd, D, NULL, 0x3e5ec173)
    E(ucomiss, S, NULL, 0x833558f3)
    E(comisd_m, D, NULL, 0x5c7e3fb2)
    E(cvtsd2ss, H, NULL, 0xebcd7a3b)
    E(cvtss2sd, S, NULL, 0x44b185ac)
    E(cvtpd2ps, H, NULL, 0xa8eadd4a)
    E(cvtps2pd, S, NULL, 0xf7ca1f24)
    E(cvtdq2ps, S, NULL, 0x90148382)
    E(cvtsi2ss, S, NULL, 0x47bfcfc3)
    E(cvtsd2si, D, NULL, 0x439b0173)
    E(cvttsd2si, D, NULL, 0x439b0173)
    E(cvtss2si, S, NULL, 0xcf7ca112)
    E(cvtps2dq, S, NULL, 0x39ebd51b)
    E(cvttps2dq, S, NULL, 0x224beb2b)
    E(cvtpd2dq, D, NULL, 0x8fde58eb)
    E(cvttpd2dq, D, NULL, 0x69cd1ebb)
    E(addsubpd, D, NULL, 0xdc02831b)
    E(haddpd, D, NULL, 0x2d4c7c12)
    E(hsubps, S, NULL, 0x8eb29783)
    E(roundsd, D, &have_sse41, 0x84d1a52a)
    E(roundsd_n, D, &have_sse41, 0xbad74f8a)
    E(vaddpd, D, &have_avx, 0xf4d5b069)
    E(vmulps, S, &have_avx, 0xfc140acd)
    E(vdivsd, D, &have_avx, 0x1c602dc0)
    E(vcomiss, S, &have_avx, 0xf60c4356)
    E(vcvtpd2ps, H, &have_avx, 0x6554767a)
    E(vfma_sd, D, &have_fma, 0xc610ac6a)
    E(vfma_ps, S, &have_fma, 0xecbd23ed)
    E(vcvtph2ps, S, &have_f16c, 0xc4180cb2)
    E(vcvtps2ph, S, &have_f16c, 0x442aa016)
    E(e_addpd, D, &have_512, 0)
    E(e_divps, S, &have_512, 0)
    E(e_mulpd, D, &have_512, 0)
    E(e_mulsd, D, &have_512, 0)
    E(e_divpd_sae, D, &have_512, 0)
    E(e_mulpd_sae, D, &have_512, 0)
    E(e_cmppd, D, &have_512, 0)
    E(e_scalefsd, D, &have_512, 0)
    E(e_getexppd, D, &have_512, 0)
    E(e_rndscaleps, S, &have_512, 0)
    E(e_cvtpd2ps, H, &have_512, 0)
    E(e_cvttsd2usi, D, &have_512, 0)
    E(e_fmaps, S, &have_512, 0)
    E(cvtps2pi, S, NULL, 0xcd89ff22)
};

#define NOPS (sizeof(ops) / sizeof(ops[0]))
static uint64_t dv[][4] = { // a0 a1 b0 b1
    {0, 0, 0, 0},                                                         // 0/0
    {0x3ff0000000000000, 0x3ff0000000000000, 0, 0x4008000000000000},      // 1/0, 1/3
    {0x7fefffffffffffff, 0x3ff0000000000000, 0x7fefffffffffffff, 0x3ff0000000000000}, // overflow
    {0x7fe0000000000000, 0x3ff0000000000000, 0x4000000000000000, 0x4000000000000000}, // *2: exact overflow
    {0x0010000000000001, 0x3ff0000000000000, 0x3fd5555555555555, 0x3ff0000000000000}, // tiny, inexact
    {0x0020000000000000, 0x3ff0000000000000, 0x3fd0000000000000, 0x3ff0000000000000}, // tiny, exact
    {0x0000000000000003, 0x3ff0000000000000, 0x3ff0000000000000, 0x4000000000000000}, // denormal operand
    {0x3ff0000000000000, 0x4000000000000000, 0x0000000000000003, 0x3ff0000000000000}, // and the other
    {0x7ff4000000000001, 0x3ff0000000000000, 0x3ff0000000000000, 0x4008000000000000}, // SNaN
    {0x7ff8000000000001, 0x3ff0000000000000, 0x4008000000000000, 0x3ff0000000000000}, // QNaN
    {0x7ff0000000000000, 0x3ff0000000000000, 0xfff0000000000000, 0},                  // inf - inf, 1/0
    {0x3ff0000000000001, 0x3ff0000000000000, 0x3ca0000000000001, 0x4000000000000000}, // inexact
    {0x4000000000000000, 0x4010000000000000, 0x4000000000000000, 0x4010000000000000}, // nothing
    {0xbff0000000000000, 0x4010000000000000, 0xbff0000000000000, 0xc000000000000000}, // sqrt(-1)
    {0x3ff0000000000000, 0x3ff8000000000000, 0x41f0000000000000, 0x3ff8000000000000}, // to int: too big
    {0x001fffffffffffff, 0x3ff0000000000000, 0x3fe0000000000000, 0x3ff0000000000000}, // rounds up to normal
    {0x0010000000000000, 0x3ff0000000000000, 0x8010000000000001, 0x3ff0000000000000}, // a + b exact tiny
};
#define NDV (sizeof(dv) / sizeof(dv[0]))
static uint32_t sv[][8] = { // a0-3 b0-3
    {0, 0, 0, 0, 0, 0, 0, 0},
    {0x3f800000, 0x3f800000, 0x3f800000, 0x3f800000, 0, 0x40400000, 0x3f800000, 0x40000000},
    {0x7f7fffff, 0x3f800000, 0x3f800000, 0x3f800000, 0x7f7fffff, 0x3f800000, 0x3f800000, 0x3f800000},
    {0x7f000000, 0x3f800000, 0x3f800000, 0x3f800000, 0x40000000, 0x40000000, 0x3f800000, 0x3f800000},
    {0x00800001, 0x3f800000, 0x3f800000, 0x3f800000, 0x3eaaaaab, 0x3f800000, 0x3f800000, 0x3f800000},
    {0x01000000, 0x3f800000, 0x3f800000, 0x3f800000, 0x3e800000, 0x3f800000, 0x3f800000, 0x3f800000},
    {0x00000003, 0x3f800000, 0x3f800000, 0x3f800000, 0x3f800000, 0x40000000, 0x3f800000, 0x3f800000},
    {0x3f800000, 0x40000000, 0x3f800000, 0x3f800000, 0x00000003, 0x3f800000, 0x3f800000, 0x3f800000},
    {0x7fa00001, 0x3f800000, 0x3f800000, 0x3f800000, 0x3f800000, 0x40400000, 0x3f800000, 0x3f800000},
    {0x7fc00001, 0x3f800000, 0x3f800000, 0x3f800000, 0x40400000, 0x3f800000, 0x3f800000, 0x3f800000},
    {0x7f800000, 0x3f800000, 0x3f800000, 0x3f800000, 0xff800000, 0, 0x3f800000, 0x3f800000},
    {0x3f800001, 0x3f800000, 0x3f800000, 0x3f800000, 0x33000001, 0x40000000, 0x3f800000, 0x3f800000},
    {0x40000000, 0x40800000, 0x40000000, 0x40800000, 0x40000000, 0x40800000, 0x40000000, 0x40800000},
    {0xbf800000, 0x40800000, 0x3f800000, 0x3f800000, 0xbf800000, 0xc0000000, 0x3f800000, 0x3f800000},
    {0x3f800000, 0x3fc00000, 0x3f800000, 0x3f800000, 0x4f800000, 0x3fc00000, 0x3f800000, 0x3f800000},
    {0x00ffffff, 0x3f800000, 0x3f800000, 0x3f800000, 0x3f000000, 0x3f800000, 0x3f800000, 0x3f800000},
    {0x3f800000, 0x3f800000, 0x00800000, 0x3f800000, 0x3f800000, 0x3f800000, 0x80800001, 0x3f800000},
};
// Doubles for the conversions to single, and halves.
static uint64_t nv[][2] = {
    {0x3ff0000000000000, 0x3fd5555555555555},   // exact, inexact
    {0x47efffffffffffff, 0x3ff0000000000000},   // overflow, inexact
    {0x47f0000000000000, 0x3ff0000000000000},   // overflow, exact but for the exponent
    {0x3800000000000000, 0x3ff0000000000000},   // tiny, exact
    {0x3800000000000001, 0x3ff0000000000000},   // tiny, inexact
    {0x380fffffffffffff, 0x3ff0000000000000},   // rounds up to the smallest normal
    {0x7ff4000000000000, 0x3ff0000000000000},
    {0x0000000000000001, 0x3ff0000000000000},
};
static const uint32_t unmask[] = {0, 1, 2, 4, 8, 16, 32, 63, 1 | 4 | 8, 16 | 32, 2 | 32};
#define NUM (sizeof(unmask) / sizeof(unmask[0]))
static const uint32_t extra[] = {0, 0x8000, 0x3f, 0x40}; // FTZ; every flag already there; DAZ

static int verbose;
static uint32_t h;
static void mix(const void *p, size_t n) {
    const uint8_t *q = p;
    while (n--)
        h = (h ^ *q++) * 16777619u;
}

static void row(struct op *o, const V *a, const V *b, const V *c, int k, uint32_t um, uint32_t ex) {
    struct out out;
    memset(&out, 0, sizeof(out));
    hits = got_code = 0;
    got_mxcsr = 0;
    memset(got_dst, 0, sizeof(got_dst));
    uint32_t mx = (0x1f80 & ~(um << 7)) | ex;
    o->fn(a, b, c, mx, &out);
    if (hits > 1) {
        fprintf(stderr, "%s: %d signals for one instruction\n", o->name, hits);
        exit(1);
    }
    int kept = hits && memcmp(got_dst, a, 16) == 0;
    out.flags &= 0x45;
    uint32_t r[] = {hits, got_code, got_mxcsr, kept, out.gpr, out.flags, out.mxcsr};
    mix(r, sizeof(r));
    mix(&out.x0, sizeof(out.x0));
    mix(&out.mm, sizeof(out.mm));
    if (verbose) {
        printf("%s %2d um=%02x ex=%04x: code %d mxcsr %04x kept %d; gpr %08x fl %02x mx %04x ", o->name, k, um, ex,
               got_code, got_mxcsr, kept, out.gpr, out.flags, out.mxcsr);
        for (int i = 31; i >= 0; i--)
            printf("%02x", out.x0.b[i]);
        printf(" %016llx\n", (unsigned long long) out.mm);
    }
}

// Hashless: does the row follow from what the masked instruction raises?
static int bad_rule;
static void rule(struct op *o, const V *a, const V *b, const V *c, int k, uint32_t um, uint32_t ex) {
    struct out m, u;
    memset(&m, 0, sizeof(m));
    memset(&u, 0, sizeof(u));
    uint32_t ctl = ex & 0x8040;
    o->fn(a, b, c, 0x1f80 | ctl, &m);
    hits = got_code = 0;
    o->fn(a, b, c, (0x1f80 & ~(um << 7)) | ex, &u);
    uint32_t f = m.mxcsr & 0x3f, t = f & um;
    int want = t & 1 ? 7 : t & 2 && !(t & 5) ? 5 : t & 4 ? 3 : t & 8 ? 4 : t & 16 ? 5 : t & 32 ? 6 : 0;
    if (f & um & 7 && t & 2 && t & 4)
        want = 3;
    // An exact tiny result raises UE only when it is unmasked, and FTZ makes
    // of it an inexact zero only when it is masked.
    int sticky = ex & 0x3f;     // (then si_code names an old one)
    int exact = (um & 16) && hits && (got_code == 5 || sticky) && !(t & 23);
    int ok = exact || (hits != 0) == (want != 0);
    if (ok && hits && !exact && !sticky && !(um & 16))
        ok = got_code == want;
    if (hits && memcmp(got_dst, a, 16) != 0)
        ok = 0;
    if (!((um & 16) && ctl & 0x8000 && !hits) && (memcmp(&m.x0, &u.x0, sizeof(m.x0)) != 0 || m.gpr != u.gpr))
        ok = 0;
    if (!ok) {
        bad_rule++;
        if (verbose || bad_rule <= 3)
            printf("%s %d um=%02x ex=%04x: raises %02x, code %d (%d), mxcsr %04x, answer %s\n", o->name, k, um, ex, f,
                   got_code, want, u.mxcsr, memcmp(&m.x0, &u.x0, sizeof(m.x0)) ? "differs" : "the same");
    }
}

static uint32_t run_op(struct op *o) {
    h = 2166136261u;
    unsigned n = o->type == D ? NDV : o->type == H ? sizeof(nv) / sizeof(nv[0]) : sizeof(sv) / sizeof(sv[0]);
    for (unsigned k = 0; k < n; k++) {
        V a, b, c;
        if (o->type == D) {
            for (int i = 0; i < 4; i++) {
                memcpy(a.b + 8 * i, &dv[k][i & 1], 8);
                memcpy(b.b + 8 * i, &dv[k][2 + (i & 1)], 8);
            }
        } else if (o->type == H) {
            for (int i = 0; i < 4; i++) {
                memcpy(a.b + 8 * i, &nv[k][i & 1], 8);
                memcpy(b.b + 8 * i, &nv[k][i & 1], 8);
            }
        } else {
            for (int i = 0; i < 8; i++) {
                memcpy(a.b + 4 * i, &sv[k][i & 3], 4);
                memcpy(b.b + 4 * i, &sv[k][4 + (i & 3)], 4);
            }
        }
        for (int i = 0; i < 8; i++) {
            uint32_t one = i & 1 ? 0x3f800000 : 0;
            memcpy(c.b + 4 * i, &one, 4);
        }
        for (unsigned u = 0; u < NUM; u++)
            for (unsigned e = 0; e < sizeof(extra) / sizeof(extra[0]); e++)
                (o->hash != 0 ? row : rule)(o, &a, &b, &c, k, unmask[u], extra[e]);
    }
    return h;
}

// What feenableexcept does to MXCSR, a division in a loop, and the signal.
static int enabled_way(void) {
    pid_t pid = fork();
    if (pid == 0) {
        _mm_setcsr(_mm_getcsr() & ~(_MM_MASK_DIV_ZERO | _MM_MASK_INVALID | _MM_MASK_OVERFLOW));
        signal(SIGFPE, SIG_DFL);
        volatile double x = 0;
        double sum = 0;
        for (int i = 100; i >= 0; i--) {
            __m128d v = _mm_set_sd(i);
            __asm__ volatile("divsd %1, %0" : "=x"(v) : "x"(v), "0"(_mm_set_sd(1.0 + x)));
            double t;
            _mm_store_sd(&t, v);
            sum += t;
        }
        _exit(sum > 0 ? 1 : 2);
    }
    int st;
    waitpid(pid, &st, 0);
    return WIFSIGNALED(st) && WTERMSIG(st) == SIGFPE;
}

// The mask set before a fork is the child's too, and a program run with exec
// starts with everything masked.
static int inherited(void) {
    _mm_setcsr(0x1f80 & ~_MM_MASK_DIV_ZERO);
    pid_t pid = fork();
    if (pid == 0) {
        signal(SIGFPE, SIG_DFL);
        __m128d one = _mm_set_sd(1), zero = _mm_setzero_pd();
        __asm__ volatile("divsd %1, %0" : "+x"(one) : "x"(zero));
        _exit(0);
    }
    _mm_setcsr(0x1f80);
    int st;
    waitpid(pid, &st, 0);
    return WIFSIGNALED(st) && WTERMSIG(st) == SIGFPE;
}

// The memory operand faults with an exception unmasked: the program sees
// SIGSEGV with its own MXCSR, sticky flags and FTZ included, and goes on.
static sigjmp_buf jb;
static volatile unsigned segv_mxcsr;
static void on_segv(int sig, siginfo_t *si, void *ctx) {
    (void) sig; (void) si;
    uint8_t *xmm0;
    segv_mxcsr = *ctx_mxcsr(ctx, &xmm0);
    siglongjmp(jb, 1);
}
static int faulting(void) {
    struct sigaction sa, old;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = on_segv;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, &old);
    void *p = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    unsigned mx = (0x1f80 & ~(_MM_MASK_UNDERFLOW | _MM_MASK_DIV_ZERO)) | 0x8000 | 0x04 | 0x20;
    if (sigsetjmp(jb, 1) == 0) {
        _mm_setcsr(mx);
        __m128d v = _mm_set_sd(1);
        __asm__ volatile("divsd (%1), %0" : "+x"(v) : "r"(p));
    }
    _mm_setcsr(0x1f80);
    sigaction(SIGSEGV, &old, NULL);
    munmap(p, 4096);
    if (segv_mxcsr != mx)
        printf("MXCSR %#x at the fault, not %#x\n", segv_mxcsr, mx);
    return segv_mxcsr == mx;
}

// Threads: some divide by zero with everything masked, all the time, while
// others unmask it, take the signal and go back. Only those see one.
static __thread volatile int mine;
static void on_thread_fpe(int sig, siginfo_t *si, void *ctx) {
    (void) sig; (void) si;
    uint8_t *xmm0;
    unsigned *m = ctx_mxcsr(ctx, &xmm0);
    mine++;
    *m = 0x1f80;
}
static double div0(void) {
    __m128d v = _mm_set_sd(1), z = _mm_setzero_pd();
    double r;
    __asm__ volatile("divsd %1, %0" : "+x"(v) : "x"(z));
    _mm_store_sd(&r, v);
    return r;
}
static volatile int stop;
static void *masked(void *arg) {
    (void) arg;
    while (!stop)
        if (div0() < 1e300)
            return (void *) 1;
    return (void *) (long) mine;
}
static void *unmasker(void *arg) {
    (void) arg;
    long wrong = 0;
    for (int i = 0; i < 2000; i++) {
        int was = mine;
        _mm_setcsr(0x1f80 & ~_MM_MASK_DIV_ZERO);
        double r = div0();
        _mm_setcsr(0x1f80);
        if (mine != was + 1 || r < 1e300)
            wrong++;
        div0();
        if (mine != was + 1)
            wrong++;
    }
    return (void *) wrong;
}
static int threads(void) {
    struct sigaction sa, old;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = on_thread_fpe;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGFPE, &sa, &old);
    pthread_t m[2], u[3];
    long bad = 0;
    void *r;
    stop = 0;
    for (int i = 0; i < 2; i++)
        pthread_create(&m[i], NULL, masked, NULL);
    for (int i = 0; i < 3; i++)
        pthread_create(&u[i], NULL, unmasker, NULL);
    for (int i = 0; i < 3; i++) {
        pthread_join(u[i], &r);
        bad += (long) r;
    }
    stop = 1;
    for (int i = 0; i < 2; i++) {
        pthread_join(m[i], &r);
        bad += (long) r;
    }
    sigaction(SIGFPE, &old, NULL);
    return bad == 0;
}

// A debugger's single step: over LDMXCSR to the division, and there the
// signal and not another step.
extern char step_ldmxcsr[], step_div[];
static int stepped(void) {
    pid_t pid = fork();
    if (pid == 0) {
        static const unsigned mx = 0x1f80 & ~_MM_MASK_DIV_ZERO;
        signal(SIGFPE, SIG_DFL);
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        __m128d v = _mm_set_sd(1), z = _mm_setzero_pd();
        raise(SIGSTOP);
        __asm__ volatile(".globl step_ldmxcsr, step_div\nstep_ldmxcsr: ldmxcsr %2\nstep_div: divsd %1, %0"
                         : "+x"(v) : "x"(z), "m"(mx));
        _exit(0);
    }
    int st, ok = 0, last = 0;
    unsigned long ip = 0;
    waitpid(pid, &st, 0);
    for (int i = 0; i < 100000; i++) {
        if (ptrace(PTRACE_SINGLESTEP, pid, 0, 0) < 0 || waitpid(pid, &st, 0) < 0 || !WIFSTOPPED(st))
            break;
        struct user_regs_struct regs;
        ptrace(PTRACE_GETREGS, pid, 0, &regs);
#ifdef __x86_64__
        unsigned long now = regs.rip;
#else
        unsigned long now = regs.eip;
#endif
        if (WSTOPSIG(st) != SIGTRAP) {
            ok = WSTOPSIG(st) == SIGFPE && last && now == ip;
            break;
        }
        last = ip == (unsigned long) step_ldmxcsr && now == (unsigned long) step_div;
        ip = now;
    }
    kill(pid, SIGKILL);
    waitpid(pid, &st, 0);
    return ok;
}

int main(int argc, char **argv) {
    verbose = argc > 1 && strcmp(argv[1], "-v") == 0;
    unsigned ax, bx, cx, dx;
    __cpuid(1, ax, bx, cx, dx);
    have_sse41 = cx >> 19 & 1;
    unsigned lo = 0, hi;
    if (cx >> 27 & 1)
        __asm__("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
    have_avx = (cx >> 28 & 1) && (lo & 6) == 6;
    have_fma = have_avx && (cx >> 12 & 1);
    have_f16c = have_avx && (cx >> 29 & 1);
    __cpuid_count(7, 0, ax, bx, cx, dx);
    have_512 = have_avx && (lo & 0xe6) == 0xe6 && (bx >> 16 & 1);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = on_fpe;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGFPE, &sa, NULL);

    int fails = 0;
    for (unsigned i = 0; i < NOPS; i++) {
        if (ops[i].need != NULL && !*ops[i].need) {
            printf("%s: not on this processor\n", ops[i].name);
            continue;
        }
        bad_ip = bad_trap = bad_kept = 0;
        bad_rule = 0;
        uint32_t got = run_op(&ops[i]);
        if (ops[i].hash == 0)
            got = bad_rule;     // rows that broke the rule
        if (verbose)
            printf("HASH %s 0x%08x\n", ops[i].name, got);
        if (got != ops[i].hash || bad_ip || bad_trap || bad_kept) {
            printf("FAIL %s: hash %08x, not %08x%s%s%s\n", ops[i].name, got, ops[i].hash,
                   bad_ip ? "; the wrong address" : "", bad_trap ? "; the wrong trap number" : "",
                   bad_kept ? "; EFLAGS or EAX written" : "");
            fails++;
        }
    }
    if (!enabled_way()) {
        printf("FAIL: 1/0 with the divide-by-zero exception enabled did not end the program with SIGFPE\n");
        fails++;
    }
    if (!inherited()) {
        printf("FAIL: a forked child lost the exceptions its parent enabled\n");
        fails++;
    }
    if (!faulting()) {
        printf("FAIL: a page fault with exceptions unmasked changed MXCSR\n");
        fails++;
    }
    if (!threads()) {
        printf("FAIL: threads with different exceptions unmasked\n");
        fails++;
    }
    if (!stepped()) {
        printf("FAIL: a single step over LDMXCSR, then the exception\n");
        fails++;
    }
    if (fails == 0)
        printf("sse_fp_traps: PASS\n");
    return fails != 0;
}
