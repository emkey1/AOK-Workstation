// (U)COMISS/SD followed straight by a jcc, which AOK's i386 and amd64 front
// ends fuse into one gadget (the "comisjcc" switch in
// /proc/ish/{i386,amd64}_jit_fuse). Every condition code, all four compares,
// register and memory source, against the SDM's flag rule (unordered: ZF PF CF;
// less: CF; equal: ZF; OF SF AF clear), with set<cc> after the same compare as
// a second witness that does not go through the fused branch. Checked on an
// AMD Ryzen. amd64_comis_jcc.c builds the same file for amd64.
#ifndef __x86_64__
#pragma GCC target("sse2")
#endif
#include <math.h>
#include <stdio.h>
#ifndef TEST_NAME
#define TEST_NAME "i386_comis_jcc"
#endif

#define CCS(X, ...) X(o, __VA_ARGS__) X(no, __VA_ARGS__) X(b, __VA_ARGS__) X(ae, __VA_ARGS__) \
    X(e, __VA_ARGS__) X(ne, __VA_ARGS__) X(be, __VA_ARGS__) X(a, __VA_ARGS__) \
    X(s, __VA_ARGS__) X(ns, __VA_ARGS__) X(p, __VA_ARGS__) X(np, __VA_ARGS__) \
    X(l, __VA_ARGS__) X(ge, __VA_ARGS__) X(le, __VA_ARGS__) X(g, __VA_ARGS__)

// Branch on dst (a) compared with src (b): register source, then memory.
#define BR(cc, op, T) \
    static int br_r_##op##_##cc(T a, T b) { int r; \
        __asm__ volatile(#op " %2, %1\n\tj" #cc " 1f\n\tmovl $0, %0\n\tjmp 2f\n1:\tmovl $1, %0\n2:" \
            : "=r"(r) : "x"(a), "x"(b) : "cc"); return r; } \
    static int br_m_##op##_##cc(T a, T b) { int r; \
        __asm__ volatile(#op " %2, %1\n\tj" #cc " 1f\n\tmovl $0, %0\n\tjmp 2f\n1:\tmovl $1, %0\n2:" \
            : "=r"(r) : "x"(a), "m"(b) : "cc"); return r; } \
    static int set_##op##_##cc(T a, T b) { unsigned char r; \
        __asm__ volatile(#op " %2, %1\n\tset" #cc " %0" : "=q"(r) : "x"(a), "x"(b) : "cc"); return r; }
CCS(BR, comiss, float) CCS(BR, ucomiss, float) CCS(BR, comisd, double) CCS(BR, ucomisd, double)

typedef int (*brf)(float, float);
typedef int (*brd)(double, double);
#define ROWF(cc, op) {br_r_##op##_##cc, br_m_##op##_##cc, set_##op##_##cc},
#define ROWD(cc, op) {br_r_##op##_##cc, br_m_##op##_##cc, set_##op##_##cc},
static const brf fns_f[2][16][3] = {{CCS(ROWF, comiss)}, {CCS(ROWF, ucomiss)}};
static const brd fns_d[2][16][3] = {{CCS(ROWD, comisd)}, {CCS(ROWD, ucomisd)}};
static const char *const ccn[16] = {"o", "no", "b", "ae", "e", "ne", "be", "a",
    "s", "ns", "p", "np", "l", "ge", "le", "g"};
static const char *const opn[4] = {"comiss", "ucomiss", "comisd", "ucomisd"};

// The condition from the flags the SDM gives the compare (OF = SF = 0).
static int want(int unord, int less, int eq, int cc) {
    int cf = unord || less, zf = unord || eq, pf = unord, r;
    switch (cc >> 1) {
    case 0: r = 0; break;           // o
    case 1: r = cf; break;          // b
    case 2: r = zf; break;          // e
    case 3: r = cf || zf; break;    // be
    case 4: r = 0; break;           // s
    case 5: r = pf; break;          // p
    case 6: r = 0; break;           // l: SF != OF
    default: r = zf; break;         // le: ZF || SF != OF
    }
    return (cc & 1) ? !r : r;
}

int main(void) {
    const double v[] = {0.0, -0.0, 1.0, 2.0, -1.0, INFINITY, -INFINITY, NAN, 1e-310, 3e38};
    const int nv = sizeof v / sizeof v[0];
    int checks = 0, bad = 0;
    for (int op = 0; op < 4; op++)
        for (int i = 0; i < nv; i++)
            for (int j = 0; j < nv; j++)
                for (int cc = 0; cc < 16; cc++) {
                    double a = v[i], b = v[j];
                    int got[3];
                    if (op < 2) {
                        float fa = (float) a, fb = (float) b;
                        a = fa, b = fb;     // compare what the float holds
                        for (int k = 0; k < 3; k++)
                            got[k] = fns_f[op][cc][k](fa, fb);
                    } else {
                        for (int k = 0; k < 3; k++)
                            got[k] = fns_d[op - 2][cc][k](a, b);
                    }
                    int un = isnan(a) || isnan(b);
                    int w = want(un, !un && a < b, !un && a == b, cc);
                    for (int k = 0; k < 3; k++) {
                        checks++;
                        if (got[k] != w) {
                            if (bad++ < 20)
                                printf("FAIL %s j%s %s: %g vs %g took %d, want %d\n", opn[op], ccn[cc],
                                        k == 0 ? "reg" : k == 1 ? "mem" : "setcc", a, b, got[k], w);
                        }
                    }
                }
    printf(TEST_NAME ": %s (%d checks, %d mismatches)\n", bad ? "FAIL" : "PASS", checks, bad);
    return bad != 0;
}
