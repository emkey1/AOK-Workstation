// i386 vector memory accesses with a base + disp address, which AOK folds into
// one gadget (/proc/ish/i386_jit_fuse "vaddr"), faulting: each touches a
// PROT_NONE page; the SIGSEGV handler checks the faulting eip is the access's
// own and si_addr the address, then points the base register (ecx) at a good
// copy and returns, so the instruction restarts. The registers and memory
// afterwards must equal a run that never faulted: an op applied before the
// fault and again on restart (a load fused with the ops after it) shows up.
// One case per folded gadget, the load fused with one and two ops, an MMX
// source (its stash comes before the address), and a load across the page
// boundary; and the x87 memory forms ("x87addr"), the stack's top and the
// status word compared too. Checked on an AMD Ryzen (gcc -m32).
#define _GNU_SOURCE
#ifndef __x86_64__
#pragma GCC target("sse2")
#endif
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <ucontext.h>

#define PG 4096
static char *bad, *good;            // bad: two pages, the second PROT_NONE
static volatile uintptr_t want_eip, want_addr, good_base;
static volatile int faults, wrong_eip, wrong_addr;

static void on_segv(int sig, siginfo_t *si, void *ctx) {
    (void) sig;
    ucontext_t *uc = ctx;
    faults++;
    if ((uintptr_t) uc->uc_mcontext.gregs[REG_EIP] != want_eip)
        wrong_eip++;
    if ((uintptr_t) si->si_addr != want_addr)
        wrong_addr++;
    uc->uc_mcontext.gregs[REG_ECX] = (greg_t) good_base;
}

// st: xmm0, xmm1, xmm2 in, xmm0 out (4 words each); mm0 in and out after.
// The access is at label 1, its address stored to *eip before it runs.
#define CASE(name, body) \
    static void name(uint32_t *st, char *base, uintptr_t *eip) { \
        __asm__ volatile("movups (%0), %%xmm0\n\tmovups 16(%0), %%xmm1\n\tmovups 32(%0), %%xmm2\n\t" \
            "movq 48(%0), %%mm0\n\t" \
            "call 2f\n2:\tpop %%eax\n\tlea 1f-2b(%%eax), %%eax\n\tmov %%eax, (%2)\n" \
            "1:\t" body "\n\t" \
            "movups %%xmm0, (%0)\n\tmovq %%mm0, 48(%0)\n\temms" \
            :: "r"(st), "c"(base), "r"(eip) : "eax", "xmm0", "xmm1", "xmm2", "mm0", "memory"); }
CASE(c_movss_ld, "movss 8(%%ecx), %%xmm0")
CASE(c_movsd_ld, "movsd 8(%%ecx), %%xmm0")
CASE(c_movss_st, "movss %%xmm1, 8(%%ecx)")
CASE(c_movsd_st, "movsd %%xmm1, 8(%%ecx)")
CASE(c_movups_st, "movups %%xmm1, 8(%%ecx)")
CASE(c_movups_ld, "movups 8(%%ecx), %%xmm0")
CASE(c_addss_m, "addss 8(%%ecx), %%xmm0")
CASE(c_addsd_m, "addsd 8(%%ecx), %%xmm0")
CASE(c_movlps_ld, "movlps 8(%%ecx), %%xmm0")
CASE(c_movlps_st, "movlps %%xmm1, 8(%%ecx)")
CASE(c_paddd_mm, "paddd 8(%%ecx), %%mm0")
CASE(c_ld_op, "movss 8(%%ecx), %%xmm0\n\taddss %%xmm1, %%xmm0")
CASE(c_ld_op_op, "movss 8(%%ecx), %%xmm0\n\tmulss %%xmm1, %%xmm0\n\taddss %%xmm2, %%xmm0")
CASE(c_ldd_op_op, "movsd 8(%%ecx), %%xmm0\n\tmulsd %%xmm1, %%xmm0\n\taddsd %%xmm0, %%xmm0")
CASE(c_cross_ld, "movsd -12(%%ecx), %%xmm0\n\taddsd %%xmm1, %%xmm0")

// x87: st(0) = the double at 64, the access at label 1, then the status word
// to 80 and the top popped to 72.
#define CASE87P(name, pre, body) \
    static void name(uint32_t *st, char *base, uintptr_t *eip) { \
        __asm__ volatile("fninit\n\tfldl 64(%0)\n\t" pre "\n\t" \
            "call 2f\n2:\tpop %%eax\n\tlea 1f-2b(%%eax), %%eax\n\tmov %%eax, (%2)\n" \
            "1:\t" body "\n\t" \
            "fnstsw 80(%0)\n\tfstpl 72(%0)\n\tfninit" \
            :: "r"(st), "c"(base), "r"(eip) : "eax", "memory"); }
#define CASE87(name, body) CASE87P(name, "", body)
CASE87(x_flds, "flds 8(%%ecx)")
CASE87(x_fldl, "fldl 8(%%ecx)")
CASE87(x_fadds, "fadds 8(%%ecx)")
CASE87(x_fmull, "fmull 8(%%ecx)")
CASE87(x_fdivrs, "fdivrs 8(%%ecx)")
CASE87(x_fildl, "fildl 8(%%ecx)")
CASE87(x_fiadds, "fiadds 8(%%ecx)")
CASE87(x_fcompl, "fcompl 8(%%ecx)")
CASE87(x_fsts, "fsts 8(%%ecx)")
CASE87P(x_fstpl, "fld %%st(0)", "fstpl 8(%%ecx)")
CASE87P(x_fistpl, "fld %%st(0)", "fistpl 8(%%ecx)")
CASE87(x_fldt, "fldt 8(%%ecx)")
// Two and four x87 instructions that AOK runs as one, at double precision and
// with something inexact done first (x87-known.S): the access that faults is
// the last, and those before it are done by then, once.
#define CASE87D(name, pre, body) \
    static void name(uint32_t *st, char *base, uintptr_t *eip) { \
        __asm__ volatile("fninit\n\tpushl $0x27f\n\tfldcw (%%esp)\n\tpopl %%eax\n\t" \
            "fldl 64(%0)\n\tfld1\n\tfdivs 4(%0)\n\tfld1\n\tfadd %%st(1), %%st\n\t" \
            "call 2f\n2:\tpop %%eax\n\tlea 1f-2b(%%eax), %%eax\n\tmov %%eax, (%2)\n\t" \
            pre "\n1:\t" body "\n\t" \
            "fnstsw 80(%0)\n\tfstpl 72(%0)\n\tfstpl 84(%0)\n\tfninit" \
            :: "r"(st), "c"(base), "r"(eip) : "eax", "memory"); }
CASE87D(d_xst, "fxch %%st(2)", "fsts 8(%%ecx)")
CASE87D(d_xstp, "fxch %%st(1)", "fstps 8(%%ecx)")
CASE87D(d_xstpl, "fxch %%st(2)", "fstpl 8(%%ecx)")
CASE87D(d_xadd, "fxch %%st(1)", "fadds 8(%%ecx)")
CASE87D(d_xmul, "fxch %%st(2)", "fmuls 8(%%ecx)")
CASE87D(d_ld2, "flds -8(%%ecx)", "flds 8(%%ecx)\n\tfaddp\n\tfaddp")
CASE87D(d_ld2b, "lea -256(%%ecx), %%eax\n\tflds 128(%%eax)", "flds 8(%%ecx)\n\tfaddp\n\tfaddp")
CASE87D(d_quad, "flds -8(%%ecx)\n\tfmul %%st(3), %%st\n\tfaddp", "fadds 8(%%ecx)")

typedef void case_fn(uint32_t *, char *, uintptr_t *);
static const struct { const char *name; case_fn *fn; int store; long off; } cases[] = {
    {"movss load", c_movss_ld, 0, 0}, {"movsd load", c_movsd_ld, 0, 0},
    {"movss store", c_movss_st, 1, 0}, {"movsd store", c_movsd_st, 1, 0},
    {"movups store", c_movups_st, 1, 0}, {"movups load", c_movups_ld, 0, 0},
    {"addss mem", c_addss_m, 0, 0}, {"addsd mem", c_addsd_m, 0, 0},
    {"movlps load", c_movlps_ld, 0, 0}, {"movlps store", c_movlps_st, 1, 0},
    {"paddd mm, mem", c_paddd_mm, 0, 0}, {"movss load+addss", c_ld_op, 0, 0},
    {"movss load+mulss+addss", c_ld_op_op, 0, 0}, {"movsd load+mulsd+addsd", c_ldd_op_op, 0, 0},
    {"movsd load across the page", c_cross_ld, 0, -12},
    {"flds", x_flds, 0, 0}, {"fldl", x_fldl, 0, 0}, {"fadds", x_fadds, 0, 0},
    {"fmull", x_fmull, 0, 0}, {"fdivrs", x_fdivrs, 0, 0}, {"fildl", x_fildl, 0, 0},
    {"fiadds", x_fiadds, 0, 0}, {"fcompl", x_fcompl, 0, 0}, {"fsts", x_fsts, 1, 0},
    {"fstpl", x_fstpl, 1, 0}, {"fistpl", x_fistpl, 1, 0}, {"fldt", x_fldt, 0, 0},
    {"fxch+fsts", d_xst, 1, 0}, {"fxch+fstps", d_xstp, 1, 0}, {"fxch+fstpl", d_xstpl, 1, 0},
    {"fxch+fadds", d_xadd, 0, 0}, {"fxch+fmuls", d_xmul, 0, 0}, {"flds+fmul+faddp+fadds", d_quad, 0, 0},
    {"flds+flds", d_ld2, 0, 0}, {"flds+flds, two bases", d_ld2b, 0, 0},
};

int main(void) {
    bad = mmap(NULL, 2 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    good = mmap(NULL, 2 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (bad == MAP_FAILED || good == MAP_FAILED)
        return 2;
    struct sigaction sa = {0};
    sa.sa_sigaction = on_segv;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    int bad_cases = 0;
    const int n = sizeof cases / sizeof cases[0];
    for (int i = 0; i < n; i++) {
        // base so that base + 8 is the first byte of the second page; the
        // page-crossing case's access (disp -12) starts 4 bytes before it
        long adj = cases[i].off ? 16 : 0;
        char *gbase = good + PG - 8 + adj, *bbase = bad + PG - 8 + adj;
        uint32_t ref[24], got[24];
        for (int k = 0; k < 24; k++)
            ref[k] = 0x3f800000u + (uint32_t) (k * 0x10101u);
        double x0 = 1.375;              // the x87 cases' st(0)
        memcpy(&ref[16], &x0, 8);
        for (int k = 0; k < 2 * PG; k += 4) {
            uint32_t v = 0x40000000u + (uint32_t) k * 0x1001u;
            memcpy(good + k, &v, 4);
        }
        memcpy(got, ref, sizeof ref);
        uintptr_t e;
        // reference: no fault
        mprotect(bad + PG, PG, PROT_READ | PROT_WRITE);
        cases[i].fn(ref, gbase, &e);
        char gmem[64];
        memcpy(gmem, good + PG - 32, 64);
        // reset the good copy, then fault on bad and restart on good
        for (int k = 0; k < 2 * PG; k += 4) {
            uint32_t v = 0x40000000u + (uint32_t) k * 0x1001u;
            memcpy(good + k, &v, 4);
            memcpy(bad + k, &v, 4);
        }
        mprotect(bad + PG, PG, PROT_NONE);
        faults = wrong_eip = wrong_addr = 0;
        good_base = (uintptr_t) gbase;
        want_addr = (uintptr_t) bad + PG;
        // the asm stores the access's address into want_eip before it runs
        want_eip = 0;
        cases[i].fn(got, bbase, (uintptr_t *) &want_eip);
        int ok = faults == 1 && !wrong_eip && !wrong_addr && !memcmp(got, ref, sizeof ref) &&
                !memcmp(gmem, good + PG - 32, 64);
        if (!ok) {
            bad_cases++;
            printf("FAIL %s: faults %d, wrong eip %d, wrong addr %d, regs %s, memory %s\n", cases[i].name,
                    faults, wrong_eip, wrong_addr, memcmp(got, ref, sizeof ref) ? "differ" : "same",
                    memcmp(gmem, good + PG - 32, 64) ? "differs" : "same");
        }
    }
    printf("i386_fold_fault: %s (%d cases, %d failed)\n", bad_cases ? "FAIL" : "PASS", n, bad_cases);
    return bad_cases != 0;
}
