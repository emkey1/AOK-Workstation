// ppc64le's single-precision multiply-adds round the exact sum once. AOK does
// them in double, where the sum of two singles' product and a third can land
// halfway between two singles that it was not halfway between, and rounding
// that again went the wrong way. The answers are qemu's, in all four rounding
// modes, with FPSCR's OX, UX, ZX and XX; fnmadds and fnmsubs are the same
// rounded value, negated (the ISA's words; qemu 10 negates it first).
#include <stdint.h>
#include <stdio.h>

#include "test_common.h"

#if !defined(__powerpc64__)
int main(int argc, char **argv) {
    test_init(argc, argv);
    printf("ppc64_madd_single: SKIP (powerpc only)\n");
    return 0;
}
#else

struct answer { uint64_t bits; unsigned flags; };
static const struct { uint64_t v[3]; struct answer want[2][4]; } rows[] = {    // a, c, b; fmadds, fmsubs
    {{0x3cf8270000000000, 0xc0af620000000000, 0x3a40000000000000},
        {{{0xbdb7afbf60000000, 0x1}, {0xbdb7afbf60000000, 0x1}, {0xbdb7afbf60000000, 0x1}, {0xbdb7afbf80000000, 0x1}},
        {{0xbdb7afbf80000000, 0x1}, {0xbdb7afbf60000000, 0x1}, {0xbdb7afbf60000000, 0x1}, {0xbdb7afbf80000000, 0x1}}}},
    {{0x3bb0b70000000000, 0x40b6c50000000000, 0xb878000000000000},
        {{{0x3c77c96d20000000, 0x1}, {0x3c77c96d20000000, 0x1}, {0x3c77c96d40000000, 0x1}, {0x3c77c96d20000000, 0x1}},
        {{0x3c77c96d40000000, 0x1}, {0x3c77c96d20000000, 0x1}, {0x3c77c96d40000000, 0x1}, {0x3c77c96d20000000, 0x1}}}},
    {{0x3bb3630000000000, 0x40ba2d0000000000, 0xb878000000000000},
        {{{0x3c7fb76660000000, 0x1}, {0x3c7fb76660000000, 0x1}, {0x3c7fb76680000000, 0x1}, {0x3c7fb76660000000, 0x1}},
        {{0x3c7fb76680000000, 0x1}, {0x3c7fb76660000000, 0x1}, {0x3c7fb76680000000, 0x1}, {0x3c7fb76660000000, 0x1}}}},
    {{0x40bf470000000000, 0xc0a71a0000000000, 0x3c30000000000000},
        {{{0xc1769471a0000000, 0x1}, {0xc1769471a0000000, 0x1}, {0xc1769471a0000000, 0x1}, {0xc1769471c0000000, 0x1}},
        {{0xc1769471c0000000, 0x1}, {0xc1769471a0000000, 0x1}, {0xc1769471a0000000, 0x1}, {0xc1769471c0000000, 0x1}}}},
    {{0x3bb20f0000000000, 0x40b5d30000000000, 0x3878000000000000},
        {{{0x3c78a1d5e0000000, 0x1}, {0x3c78a1d5c0000000, 0x1}, {0x3c78a1d5e0000000, 0x1}, {0x3c78a1d5c0000000, 0x1}},
        {{0x3c78a1d5c0000000, 0x1}, {0x3c78a1d5c0000000, 0x1}, {0x3c78a1d5e0000000, 0x1}, {0x3c78a1d5c0000000, 0x1}}}},
    {{0x3cf1a10000000000, 0x40b9890000000000, 0x0},
        {{{0x3dbc228280000000, 0x1}, {0x3dbc228280000000, 0x1}, {0x3dbc2282a0000000, 0x1}, {0x3dbc228280000000, 0x1}},
        {{0x3dbc228280000000, 0x1}, {0x3dbc228280000000, 0x1}, {0x3dbc2282a0000000, 0x1}, {0x3dbc228280000000, 0x1}}}},
    {{0x380fffffc0000000, 0xb6a0000000000000, 0xb6a0000000000000},
        {{{0xb6a0000000000000, 0x5}, {0xb6a0000000000000, 0x5}, {0xb6a0000000000000, 0x5}, {0xb6b0000000000000, 0x5}},
        {{0x36a0000000000000, 0x5}, {0x0000000000000000, 0x5}, {0x36a0000000000000, 0x5}, {0x0000000000000000, 0x5}}}},
    {{0x380fffffc0000000, 0x36a0000000000000, 0x3810000000000000},
        {{{0x3810000000000000, 0x1}, {0x3810000000000000, 0x1}, {0x3810000020000000, 0x1}, {0x3810000000000000, 0x1}},
        {{0xb810000000000000, 0x5}, {0xb80fffffc0000000, 0x5}, {0xb80fffffc0000000, 0x5}, {0xb810000000000000, 0x5}}}},
    {{0x3c606c4c00000000, 0x3b40000000000000, 0xb6a0000000000000},
        {{{0x37b06c4000000000, 0x5}, {0x37b06c4000000000, 0x5}, {0x37b06c4800000000, 0x5}, {0x37b06c4000000000, 0x5}},
        {{0x37b06c5000000000, 0x5}, {0x37b06c5000000000, 0x5}, {0x37b06c5800000000, 0x5}, {0x37b06c5000000000, 0x5}}}},
    {{0x3be5f40000000000, 0x3b40000000000000, 0x36a0000000000000},
        {{{0x3736000000000000, 0x5}, {0x3735f80000000000, 0x5}, {0x3736000000000000, 0x5}, {0x3735f80000000000, 0x5}},
        {{0x3735f00000000000, 0x5}, {0x3735e80000000000, 0x5}, {0x3735f00000000000, 0x5}, {0x3735e80000000000, 0x5}}}},
    {{0x3bbca00000000000, 0x3b40000000000000, 0xb6a0000000000000},
        {{{0x370c800000000000, 0x5}, {0x370c400000000000, 0x5}, {0x370c800000000000, 0x5}, {0x370c400000000000, 0x5}},
        {{0x370d000000000000, 0x5}, {0x370cc00000000000, 0x5}, {0x370d000000000000, 0x5}, {0x370cc00000000000, 0x5}}}},
    {{0x3c8827c700000000, 0x3b40000000000000, 0xb6a0000000000000},
        {{{0x37d827c400000000, 0x5}, {0x37d827c400000000, 0x5}, {0x37d827c600000000, 0x5}, {0x37d827c400000000, 0x5}},
        {{0x37d827c800000000, 0x5}, {0x37d827c800000000, 0x5}, {0x37d827ca00000000, 0x5}, {0x37d827c800000000, 0x5}}}},
};

static double from(uint64_t u) {
    union { uint64_t u; double d; } c = {u};
    return c.d;
}
static uint64_t bits(double d) {
    union { double d; uint64_t u; } c = {d};
    return c.u;
}

#define RUN(insn) ({ \
        double r_, s_; \
        __asm__ volatile("mtfsf 255,%5; " insn " %0,%2,%3,%4; mffs %1; mtfsf 255,%6" : "=&d"(r_), "=&d"(s_) \
            : "d"(from(rows[i].v[0])), "d"(from(rows[i].v[1])), "d"(from(rows[i].v[2])), "d"(from(mode)), "d"(0.0)); \
        (struct answer) {bits(r_), (unsigned) (bits(s_) >> 25 & 0xf)}; })

static void check(const char *name, unsigned i, unsigned mode, struct answer got, struct answer want, uint64_t sign) {
    test_check(got.bits == (want.bits ^ sign) && got.flags == want.flags, "%s of row %u, mode %u: %016llx, flags %x; wanted %016llx, %x",
        name, i, mode, (unsigned long long) got.bits, got.flags, (unsigned long long) (want.bits ^ sign), want.flags);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    for (unsigned i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        for (unsigned mode = 0; mode < 4; mode++) {
            check("fmadds", i, mode, RUN("fmadds"), rows[i].want[0][mode], 0);
            check("fmsubs", i, mode, RUN("fmsubs"), rows[i].want[1][mode], 0);
            check("fnmadds", i, mode, RUN("fnmadds"), rows[i].want[0][mode], 1ULL << 63);
            check("fnmsubs", i, mode, RUN("fnmsubs"), rows[i].want[1][mode], 1ULL << 63);
        }
    }
    return finish_suite("ppc64_madd_single");
}
#endif
