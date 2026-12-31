// ppc64: floating-point exceptions a program enables in FPSCR (VE OE UE ZE
// XE). With one enabled, what an instruction writes changes: nothing after an
// invalid operation or a division by zero, a result with its exponent wrapped
// after an overflow or underflow, and never a vector. With PR_SET_FPEXC (what
// glibc's feenableexcept calls) it is a SIGFPE at the instruction as well.
//
// Each row runs one instruction on one set of operands with some exceptions
// enabled, and records the signal, the target, FPSCR and CR1. The hash of an
// instruction's rows is that of qemu-ppc64le 10.0 (-cpu power8), which itself
// fails the checks of si_code, a vector's flags, PR_GET_FPEXC and leftover();
// -v prints the rows. Not compared: FPRF, FR, FI and which VX bit (AOK keeps none of
// them), a vector's XX, and an estimate's result.
#define _GNU_SOURCE
#include <errno.h>
#include <math.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

#define VE 0x80
#define OE 0x40
#define UE 0x20
#define ZE 0x10
#define XE 0x08
#define ALL 0xf8

struct io {
    uint64_t v[4][2];           // the target before, A, B, C: doublewords 0, 1
    uint64_t fpscr, ip, cr, out_fpscr, out[2];
} __attribute__((aligned(16)));

static __thread volatile int hits;
static __thread volatile int got_code, bad_ip, bad_code, bad_vector, stay;
static __thread volatile uint64_t got_fpscr;
static __thread struct io *running;

#ifndef PT_NIP
#define PT_NIP 32
#endif
static void on_fpe(int sig, siginfo_t *si, void *ctx) {
    (void) sig;
    ucontext_t *uc = ctx;
    hits++;
    got_code = si->si_code;
    if ((uint64_t) si->si_addr != uc->uc_mcontext.gp_regs[PT_NIP] ||
            (running != NULL && running->ip != uc->uc_mcontext.gp_regs[PT_NIP]))
        bad_ip = 1;
    uint64_t f;
    memcpy(&f, &uc->uc_mcontext.fp_regs[32], 8);
    got_fpscr = f;
    if (stay)                   // (leave FPSCR: see leftover())
        stay = 0;
    else
        f &= 0x6;
    memcpy(&uc->uc_mcontext.fp_regs[32], &f, 8);
    uc->uc_mcontext.gp_regs[PT_NIP] += 4;
}

// One instruction: vs1 = op(vs2 = A, vs3 = B, vs4 = C), CR0-1 cleared.
#define OP(fn, insn) \
    static void fn(struct io *io) { \
        register struct io *p __asm__("r4") = io; \
        __asm__ volatile( \
            "mflr 6\n bcl 20,31,1f\n1: mflr 7\n addi 7,7,2f-1b\n mtlr 6\n std 7,72(4)\n" \
            "li 6,0\n lxvd2x 1,6,4\n li 6,16\n lxvd2x 2,6,4\n li 6,32\n lxvd2x 3,6,4\n li 6,48\n lxvd2x 4,6,4\n" \
            "li 6,0\n mtcrf 0xc0,6\n lfd 0,64(4)\n mtfsf 0xff,0\n" \
            "2: " insn "\n" \
            "mfcr 6\n std 6,80(4)\n mffs 0\n stfd 0,88(4)\n li 6,96\n stxvd2x 1,6,4\n" \
            "li 6,0\n mtfsfi 6,0\n mtfsfi 7,0\n" \
            : "+r"(p) : : "r6", "r7", "lr", "cr0", "cr1", "cr6", "fr0", "fr1", "fr2", "fr3", "fr4", "memory"); \
    }
OP(o_fadd, "fadd 1,2,3")
OP(o_fsub, "fsub 1,2,3")
OP(o_fmul, "fmul 1,2,3")
OP(o_fdiv, "fdiv 1,2,3")
OP(o_fsqrt, "fsqrt 1,3")
OP(o_fre, "fre 1,3")
OP(o_frsqrte, "frsqrte 1,3")
OP(o_fmadd, "fmadd 1,2,4,3")
OP(o_fmsub, "fmsub 1,2,4,3")
OP(o_fnmadd, "fnmadd 1,2,4,3")
OP(o_fnmsub, "fnmsub 1,2,4,3")
OP(o_fcmpu, "fcmpu 1,2,3")
OP(o_fcmpo, "fcmpo 1,2,3")
OP(o_fctiwz, "fctiwz 1,3")
OP(o_fctid, "fctid 1,3")
OP(o_fctiw, "fctiw 1,3")
OP(o_fctiwu, "fctiwu 1,3")
OP(o_fctidu, "fctidu 1,3")
OP(o_fctiduz, "fctiduz 1,3")
OP(o_frim, "frim 1,3")
OP(o_fadd_, "fadd. 1,2,3")
OP(o_fmul_, "fmul. 1,2,3")
OP(o_fcfids, "fcfids 1,3")
OP(o_fcfid, "fcfid 1,3")
OP(o_xsadddp, "xsadddp 1,2,3")
OP(o_xsmuldp, "xsmuldp 1,2,3")
OP(o_xsdivdp, "xsdivdp 1,2,3")
OP(o_xsmaddadp, "xsmaddadp 1,2,3")
OP(o_xsmaddmdp, "xsmaddmdp 1,2,3")
OP(o_xsnmsubmdp, "xsnmsubmdp 1,2,3")
OP(o_xsmaxdp, "xsmaxdp 1,2,3")
OP(o_xscmpodp, "xscmpodp 1,2,3")
OP(o_xsrdpic, "xsrdpic 1,3")
OP(o_xvadddp, "xvadddp 1,2,3")
OP(o_xvsubdp, "xvsubdp 1,2,3")
OP(o_xvmuldp, "xvmuldp 1,2,3")
OP(o_xvdivdp, "xvdivdp 1,2,3")
OP(o_xvmaddadp, "xvmaddadp 1,2,3")
OP(o_xvnmsubmdp, "xvnmsubmdp 1,2,3")
OP(o_xvcvdpsxds, "xvcvdpsxds 1,3")
OP(o_xvrdpic, "xvrdpic 1,3")
OP(o_xvsqrtdp, "xvsqrtdp 1,3")
OP(o_xvcmpgtdp, "xvcmpgtdp 1,2,3")
OP(o_xvmindp, "xvmindp 1,2,3")
OP(o_fadds, "fadds 1,2,3")
OP(o_fsubs, "fsubs 1,2,3")
OP(o_fmuls, "fmuls 1,2,3")
OP(o_fdivs, "fdivs 1,2,3")
OP(o_fres, "fres 1,3")
OP(o_fsqrts, "fsqrts 1,3")
OP(o_fmadds, "fmadds 1,2,4,3")
OP(o_fnmsubs, "fnmsubs 1,2,4,3")
OP(o_xsaddsp, "xsaddsp 1,2,3")
OP(o_xsmulsp, "xsmulsp 1,2,3")
OP(o_xsmaddasp, "xsmaddasp 1,2,3")
OP(o_frsp, "frsp 1,3")
OP(o_xscvdpsp, "xscvdpsp 1,3")
OP(o_xvaddsp, "xvaddsp 1,2,3")
OP(o_xvmulsp, "xvmulsp 1,2,3")
OP(o_xvdivsp, "xvdivsp 1,2,3")
OP(o_xvmaddmsp, "xvmaddmsp 1,2,3")
OP(o_xvcvspdp, "xvcvspdp 1,3")
OP(o_xvcvspsxws, "xvcvspsxws 1,3")
OP(o_xvcmpeqsp, "xvcmpeqsp 1,2,3")
OP(o_xvcvdpsp, "xvcvdpsp 1,3")

// The operands: doubles, singles held as doubles, doubles that become singles,
// and pairs of singles.
static const uint64_t dval[] = {
    0, 0x3ff0000000000000, 0x4008000000000000, 0xbff5555555555555,
    0x7fefffffffffffff, 0x7fe0000000000001, 0xffe8000000000000, 0x0010000000000000,
    0x0018000000000001, 0x800fffffffffffff, 0x0000000000000003, 0x1ff0000000000000,
    0x2005555555555555, 0x7ff0000000000000, 0x7ff8000000000001, 0x7ff0000000000001,
    0x41e8000000100000, 0xc00c000000000000,
};
static const uint64_t fval[] = {
    0, 0x3ff0000000000000, 0x4008000000000000, 0xbff5555560000000,
    0x47efffffe0000000, 0x47e0000020000000, 0xc7e8000000000000, 0x3810000000000000,
    0x3818000020000000, 0xb80fffffc0000000, 0x36a8000000000000, 0x3bf0000000000000,
    0x3c05555560000000, 0x7ff0000000000000, 0x7ff8000020000000, 0x7ff0000020000000,
    0x43e0000020000000, 0x3e70000000000000,
};
static const uint64_t nval[] = {
    0, 0x3ff0000000000001, 0x47efffffefffffff, 0x47effffff0000000, 0xc7f0000000000000,
    0x4aa5555555555555, 0x3810000000000001, 0x380fffffffffffff, 0x3800000000000000,
    0xb7f5555555555555, 0x36a0000000000000, 0x3690000000000000, 0x3680000000000001,
    0x7ff0000000000000, 0x7ff8000000000001, 0x7ff0000000000001, 0x4008000000000000, 0x3650000000000001,
};
static const uint64_t wval[] = {
    0, 0x3f80000040400000, 0x404000003f800000, 0xbfaaaaab3f800000,
    0x7f7fffff3f800000, 0x3f8000007f000001, 0xff40000040000000, 0x0080000000800000,
    0x00c0000100000000, 0x3f800000807fffff, 0x0000000300000000, 0x1f8000001f800000,
    0x202aaaab3f800000, 0x7f80000000000000, 0x7fc000013f800000, 0x7f8000013f800000,
    0x5f00000100000000, 0x3380000033800000,
};
#define NVAL 18

static uint32_t fnv(uint32_t h, const void *p, size_t n) {
    const uint8_t *b = p;
    while (n--)
        h = (h ^ *b++) * 16777619u;
    return h;
}

enum { VECTOR = 1, ESTIMATE = 2, NEGATED = 4, NO_UE = 8, WORD = 16, NO_XE = 32, RECORD = 64 };
static struct op {
    const char *name;
    void (*fn)(struct io *io);
    const uint64_t *val;
    int flags;
    uint32_t hash;
} ops[] = {
#define E(n, val, flags, hash) {#n, o_##n, val, flags, hash},
    E(fadd, dval, 0, 0x84388a7e)
    E(fsub, dval, 0, 0xabde3544)
    E(fmul, dval, 0, 0xd3537e01)
    E(fdiv, dval, 0, 0x7e09d911)
    E(fsqrt, dval, 0, 0xf072b859)
    E(fre, dval, ESTIMATE, 0xffbe7e5d)
    E(frsqrte, dval, ESTIMATE, 0x104aed65)
    E(fmadd, dval, 0, 0xc35a7b0c)
    E(fmsub, dval, 0, 0x4cfb1a7e)
    E(fnmadd, dval, NEGATED, 0x81056122)
    E(fnmsub, dval, NEGATED, 0xe8408901)
    E(fcmpu, dval, 0, 0xaa155ef9)
    E(fcmpo, dval, 0, 0x73ad6721)
    E(fctiwz, dval, WORD, 0x37dfea95)
    E(fctiw, dval, WORD, 0x9f18a64d)
    E(fctiwu, dval, WORD, 0x45a4a19d)
    E(fctidu, dval, 0, 0x5d3966ed)
    E(fctid, dval, 0, 0xf3e974a5)
    E(fctiduz, dval, 0, 0x95eafced)
    E(frim, dval, 0, 0x130f6a25)
    E(fadd_, dval, RECORD, 0x98060493)
    E(fmul_, dval, RECORD, 0xe69194f4)
    E(fcfids, dval, NO_XE, 0xaa9946f9)
    E(fcfid, dval, NO_XE, 0xe362fa05)
    E(xsadddp, dval, 0, 0x84388a7e)
    E(xsmuldp, dval, 0, 0xd3537e01)
    E(xsdivdp, dval, 0, 0x7e09d911)
    E(xsmaddadp, dval, 0, 0x1695285f)
    E(xsmaddmdp, dval, 0, 0xc35a7b0c)
    E(xsnmsubmdp, dval, NEGATED, 0xe8408901)
    E(xsmaxdp, dval, NO_UE, 0x2d76721c)
    E(xscmpodp, dval, 0, 0x73ad6721)
    E(xsrdpic, dval, 0, 0xc051a279)
    E(xvadddp, dval, VECTOR, 0x9759fbfc)
    E(xvsubdp, dval, VECTOR, 0xb8ebf1e8)
    E(xvmuldp, dval, VECTOR, 0x5b4b4a46)
    E(xvdivdp, dval, VECTOR, 0x76c25ea4)
    E(xvmaddadp, dval, VECTOR, 0x6618b015)
    E(xvnmsubmdp, dval, VECTOR | NEGATED, 0x796521c2)
    E(xvcvdpsxds, dval, VECTOR, 0x9beb0a35)
    E(xvrdpic, dval, VECTOR, 0xaa26abd5)
    E(xvsqrtdp, dval, VECTOR, 0x63ea1265)
    E(xvcmpgtdp, dval, VECTOR, 0xc6ea4345)
    E(xvmindp, dval, VECTOR | NO_UE, 0x16b13cce)
    E(fadds, fval, 0, 0xc8892719)
    E(fsubs, fval, 0, 0x3e9c1fcc)
    E(fmuls, fval, 0, 0xd13cf6ad)
    E(fdivs, fval, 0, 0xc4bb1fc3)
    E(fres, fval, ESTIMATE, 0x7168fa75)
    E(fsqrts, fval, 0, 0x0273e041)
    E(fmadds, fval, 0, 0x154eddae)
    E(fnmsubs, fval, NEGATED, 0x37896d94)
    E(xsaddsp, fval, 0, 0xc8892719)
    E(xsmulsp, fval, 0, 0xd13cf6ad)
    E(xsmaddasp, fval, 0, 0x3b32d07c)
    E(frsp, nval, 0, 0x3a6866e9)
    E(xscvdpsp, nval, 0, 0x4a51774d)
    E(xvaddsp, wval, VECTOR, 0xa575a356)
    E(xvmulsp, wval, VECTOR, 0x9aed5e7f)
    E(xvdivsp, wval, VECTOR, 0x566e993e)
    E(xvmaddmsp, wval, VECTOR, 0x747e9b80)
    E(xvcvspdp, wval, VECTOR, 0x64f76a05)
    E(xvcvspsxws, wval, VECTOR, 0xab86a70d)
    E(xvcmpeqsp, wval, VECTOR, 0xb73f449d)
    E(xvcvdpsp, nval, VECTOR, 0x8d083425)
};
static int verbose;

static uint32_t run_op(struct op *o) {
    uint32_t h = 2166136261u, plain_fpscr = 0;
    for (int a = 0; a < NVAL; a++)
        for (int b = 0; b < NVAL; b++)
            for (int e = 0; e < 9; e++) {
                static const uint8_t enable[9] = {0, VE, ZE, XE, ALL, OE | UE, OE | UE, OE | UE, OE | UE};
                uint32_t en = enable[e] | (e >= 5 ? e - 5 : 0);
                // qemu rounds a negated multiply-add after negating it, and
                // has a minimum of a denormal underflow, and a conversion write
                // nothing with XE.
                if ((o->flags & NO_XE && en & XE) || (o->flags & NEGATED && e >= 7) ||
                    (o->flags & NO_UE && en & UE))
                    continue;
                struct io io;
                memset(&io, 0, sizeof(io));
                const uint64_t *v = o->val;
                int c = (a * 5 + b * 3 + 1) % NVAL;
                uint64_t in[4][2] = {{v[c], v[(c + 2) % NVAL]}, {v[a], v[(a + 1) % NVAL]},
                                     {v[b], v[(b + 4) % NVAL]}, {v[c], v[(c + 2) % NVAL]}};
                memcpy(io.v, in, sizeof(in));
                io.fpscr = en;
                if (o->flags & ESTIMATE)
                    io.v[0][0] = 0x1234567890abcdef;
                hits = got_code = 0;
                running = &io;
                o->fn(&io);
                uint64_t f = hits ? got_fpscr : io.out_fpscr;
                struct { uint32_t signal, fpscr; uint64_t cr, out[2]; } r;
                memset(&r, 0, sizeof(r));
                r.signal = hits;
                r.fpscr = f & (o->flags & VECTOR ? 0xfc0000fb : 0xfe0000fb);
                if (o->flags & VECTOR && r.fpscr & 0x10000000)
                    r.fpscr &= ~0x08000000;     // (which qemu then leaves out)
                // si_code by Linux's rule (__parse_fpscr)
                uint32_t on = f >> 22 & f;
                if (hits && got_code != (on & VE ? FPE_FLTINV : on & OE ? FPE_FLTOVF : on & UE ? FPE_FLTUND :
                                         on & ZE ? FPE_FLTDIV : FPE_FLTRES))
                    bad_code = 1;
                // A vector records what every element raises, enabled or not
                // (qemu stops at the first that traps).
                if (e == 0)
                    plain_fpscr = f;
                if (o->flags & VECTOR && !(en & UE) && (f ^ plain_fpscr) & (en & OE ? 0xbc000000 : 0xbe000000))
                    bad_code = 1;
                r.cr = io.cr & 0xff000000;
                // (CR1 is FPSCR's top field; qemu leaves it alone at a trap)
                if (o->flags & RECORD && hits) {
                    if (r.cr != (f >> 4 & 0x0f000000))
                        bad_code = 1;
                    r.cr = 0;
                }
                r.out[0] = io.out[0];
                if (o->flags & VECTOR)
                    r.out[1] = io.out[1];
                // and writes nothing when one of them traps, whichever exception
                // that is (qemu writes the rest unless it was VE's or ZE's).
                if (o->flags & VECTOR && on & 0xf8) {
                    if (hits != 1 || memcmp(io.out, io.v[0], 16) != 0)
                        bad_vector = 1;
                    memset(&r, 0, sizeof(r));
                    r.fpscr = en;
                }
                if (o->flags & WORD)    // (the high half is undefined)
                    r.out[0] = (uint32_t) r.out[0] | (uint64_t) (hits != 0) << 32;
                if (o->flags & ESTIMATE && memcmp(io.out, io.v[0], 8) != 0)
                    r.out[0] = 1;
                h = fnv(h, &r, sizeof(r));
                if (verbose)
                    printf("%s %d %d en=%02x: signal %x fpscr %08x cr %02x out %016llx %016llx\n", o->name, a, b, en,
                           r.signal, r.fpscr, (unsigned) (r.cr >> 24), (unsigned long long) r.out[0],
                           (unsigned long long) r.out[1]);
            }
    running = NULL;
    return h;
}

static double divide(double a, double b) {
    double r = 7;
    __asm__ volatile("fdiv %0, %1, %2" : "+d"(r) : "d"(a), "d"(b));
    return r;
}
static uint64_t fpscr_get(void) {
    double f;
    uint64_t v;
    __asm__ volatile("mffs %0" : "=d"(f));
    memcpy(&v, &f, 8);
    return v;
}

static int fails;
static void check(int ok, const char *what) {
    if (!ok) {
        printf("FAIL: %s\n", what);
        fails++;
    }
}
static void set_fpscr(uint32_t v) {
    double d;
    uint64_t x = v;
    memcpy(&d, &x, 8);
    __asm__ volatile("mtfsf 0xff, %0" : : "d"(d));
}

static void mode(void) {
    unsigned m = 9;
    check(prctl(PR_GET_FPEXC, &m) == 0 && m == 0, "PR_GET_FPEXC is not 0 at the start");
    // Enabled, but no signal asked for: the target alone stays.
    hits = 0;
    set_fpscr(ZE);
    double r = divide(1, 0);
    uint32_t f = (uint32_t) fpscr_get();
    set_fpscr(0);
    check(hits == 0 && r == 7, "a division by zero with ZE set wrote its target, or was a signal unasked");
    check((f & 0xc4000010) == 0xc4000010, "FPSCR after it lacks FX, FEX or ZX");
    check(prctl(PR_SET_FPEXC, 0x80) == -1 && errno == EINVAL && prctl(PR_SET_FPEXC, 4) == -1, "PR_SET_FPEXC takes modes there are not");
    for (unsigned i = 1; i <= 3; i++)
        check(prctl(PR_SET_FPEXC, i) == 0 && prctl(PR_GET_FPEXC, &m) == 0 && m == i, "PR_SET_FPEXC");
    pid_t pid = fork();
    if (pid == 0) {
        signal(SIGFPE, SIG_DFL);
        set_fpscr(ZE);
        divide(1, 0);
        _exit(0);
    }
    int st;
    waitpid(pid, &st, 0);
    check(WIFSIGNALED(st) && WTERMSIG(st) == SIGFPE, "1/0 with ZE set did not end a child with SIGFPE");
}

// Writing FPSCR itself: an enable meets an exception already recorded.
static void written(void) {
    hits = 0;
    set_fpscr(0);
    divide(1, 0);
    check(hits == 0, "a signal with nothing enabled");
    __asm__ volatile("mtfsb1 27");      // ZE
    check(hits == 1 && got_code == FPE_FLTDIV, "mtfsb1 of ZE with ZX recorded is no signal");
    hits = 0;
    set_fpscr(0x02000000 | XE);
    check(hits == 1 && got_code == FPE_FLTRES, "mtfsf of XX and XE is no signal");
    hits = 0;
    set_fpscr(0);
    __asm__ volatile("mtfsfi 6, 8");    // VE
    __asm__ volatile("mtfsb1 21");      // VXSOFT
    check(hits == 1 && got_code == FPE_FLTINV, "VXSOFT with VE is no signal");
    set_fpscr(0);
}

// A handler that goes on with the exception still recorded: the next
// floating-point instruction is the next signal, before it runs.
static void leftover(void) {
    set_fpscr(ZE);
    hits = 0;
    stay = 1;
    double r = divide(1, 0), s = divide(6, 2);
    check(hits == 2 && r == 7 && s == 7, "an exception left recorded is not a signal at the next instruction");
    set_fpscr(0);
}

// AltiVec's own arithmetic knows none of this.
static void altivec(void) {
    hits = 0;
    set_fpscr(ALL);
    float a[4] __attribute__((aligned(16))) = {3e38f, 1e-38f, INFINITY, 1}, b[4] __attribute__((aligned(16)));
    memcpy(b, a, 16);
    __asm__ volatile("lvx 2, 0, %0\n vsubfp 3, 2, 2\n vaddfp 3, 2, 2\n stvx 3, 0, %1"
                     : : "r"(a), "r"(b) : "v2", "v3", "memory");
    check(hits == 0 && (fpscr_get() & 0xfe000000) == 0, "AltiVec arithmetic raised an exception");
    set_fpscr(0);
}

static volatile int stop;
static void *plain(void *arg) {
    (void) arg;
    long bad = 0;
    while (!stop)
        bad += divide(1, 0) != INFINITY;
    return (void *) (bad + hits);
}
static void *enabler(void *arg) {
    (void) arg;
    long bad = 0;
    for (int i = 0; i < 2000; i++) {
        hits = 0;
        set_fpscr(ZE);
        double r = divide(1, 0);
        set_fpscr(0);
        bad += hits != 1 || r != 7;
        bad += divide(1, 0) != INFINITY || hits != 1;
    }
    return (void *) bad;
}
static void threads(void) {
    pthread_t p[2], e[3];
    long bad = 0;
    void *r;
    for (int i = 0; i < 2; i++)
        pthread_create(&p[i], NULL, plain, NULL);
    for (int i = 0; i < 3; i++)
        pthread_create(&e[i], NULL, enabler, NULL);
    for (int i = 0; i < 3; i++) {
        pthread_join(e[i], &r);
        bad += (long) r;
    }
    stop = 1;
    for (int i = 0; i < 2; i++) {
        pthread_join(p[i], &r);
        bad += (long) r;
    }
    check(bad == 0, "threads with different exceptions enabled");
}

int main(int argc, char **argv) {
    verbose = argc > 1 && strcmp(argv[1], "-v") == 0;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = on_fpe;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGFPE, &sa, NULL);
    mode();
    for (unsigned i = 0; i < sizeof(ops) / sizeof(ops[0]); i++) {
        bad_ip = bad_code = bad_vector = 0;
        uint32_t h = run_op(&ops[i]);
        if (verbose)
            printf("HASH %s %08x\n", ops[i].name, h);
        if (h != ops[i].hash || bad_ip || bad_code || bad_vector) {
            printf("FAIL %s: hash %08x, not %08x%s%s%s\n", ops[i].name, h, ops[i].hash, bad_ip ? "; the wrong address" : "",
                   bad_code ? "; the wrong si_code, or flags of a vector" : "",
                   bad_vector ? "; a vector written, or no signal" : "");
            fails++;
        }
    }
    written();
    leftover();
    altivec();
    threads();
    if (fails == 0)
        printf("ppc64_fp_traps: PASS\n");
    return fails != 0;
}
