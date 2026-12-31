#!/usr/bin/env python3
# Single-precision arithmetic, compared bit for bit: the multiply-adds, whose
# exact sum may lie beside the middle between two singles, NaNs with a payload,
# denormal and overflowing results. Prints a C program that prints a line an
# operation; run it under qemu-ppc64le (-cpu power8) and on AOK, and diff.
# The negated multiply-adds differ in rn2 and rn3: the ISA rounds and then
# negates, and qemu 10 negates first.
#
#   python3 gen_fma_diff.py > fma.c && powerpc64le-linux-gnu-gcc -static -mcpu=power8 -O1 -o fma fma.c
import random, struct
random.seed(583)
def sbits(b): return struct.unpack('<d', struct.pack('<d', struct.unpack('<f', struct.pack('<I', b))[0]))[0]
def dbl(x): return struct.unpack('<Q', struct.pack('<d', x))[0]
def single(b):  # a single's bits as the double an FPR holds, a NaN's payload with it
    s, e, f = b >> 31, b >> 23 & 255, b & 0x7fffff
    if e == 255: return s << 63 | 0x7ff << 52 | f << 29
    return dbl(sbits(b))
SPECIAL = [0, 0x80000000, 0x3f800000, 0xbf800000, 0x7f800000, 0xff800000, 1, 0x80000001, 0x7fffff, 0x800000, 0x7f7fffff, 0xff7fffff]
NANS = [0x7ff8000000000000, 0xfff8123456789abc, 0x7ff0000000000001, 0x7ff4567890123456, 0xfff00000deadbeef, 0x7ff8000020000000]
rows = []
def mk(e, f, s=0): return s << 31 | e << 23 | f
for _ in range(150):    # any single, of middling size
    rows.append(tuple(single(mk(random.randrange(90, 165), random.getrandbits(23), random.getrandbits(1))) for _ in range(3)))
for _ in range(250):    # a * c = an odd multiple of half a unit in the last place, and b far below it
    while True:
        a = random.randrange(1 << 12, 1 << 13) | 1; c = random.randrange(1 << 11, 1 << 13) | 1
        if (a * c).bit_length() == 25: break
    ea = random.choice([0, 0, 40, -60, -80, 90, 100]); s = random.choice([1, -1])
    p = float(a) * 2.0 ** ea; q = float(c) * s
    b = random.choice([1, -1, 1, -1, 0]) * 2.0 ** (ea - random.choice([30, 31, 40, 45, 60])) * random.choice([1, 1.5])
    if abs(b) < 2.0 ** -149: b = 0.0
    rows.append(tuple(dbl(struct.unpack('<f', struct.pack('<f', x))[0]) for x in (p, q, b)))
for _ in range(120):    # results that are denormal singles, halfway at every place
    k = random.randrange(1, 24); a = (random.getrandbits(k) | 1) * 2.0 ** -75; c = 2.0 ** -75
    b = random.choice([1, -1, 0]) * 2.0 ** -149 if random.random() < .3 else random.choice([1, -1]) * (random.getrandbits(8)) * 2.0 ** -149
    rows.append((dbl(a), dbl(c), dbl(b)))
for _ in range(20):     # the edge of overflow
    rows.append((dbl(float((1 << 24) - 1) * 2.0 ** 60), dbl(2.0 ** 44), dbl(random.choice([1, -1]) * 2.0 ** random.choice([102, 103, 90, 70, 40]))))
for _ in range(120):
    rows.append(tuple(random.choice(NANS) if random.random() < .45 else single(random.choice(SPECIAL)) for _ in range(3)))
# frt, fra, frc, frb
OPS = ['fmadds', 'fmsubs', 'fnmadds', 'fnmsubs', 'fmadd', 'fmsub', 'fnmadd', 'fnmsub']
TWO = ['fadds', 'fsubs', 'fdivs', 'fadd', 'fsub', 'fdiv', 'fmuls', 'fmul']
ONE = ['fsqrts', 'fsqrt', 'frsp']
VSX = ['xsmaddasp', 'xsmsubasp', 'xsnmaddasp', 'xsnmsubasp', 'xsaddsp', 'xssubsp', 'xsmulsp', 'xsdivsp', 'xsmaddmsp', 'xsnmsubmsp']
print('#include <stdio.h>\n#include <stdint.h>\nstatic const uint64_t v[][3] = {')
for r in rows: print('    {%s},' % ', '.join('%#x' % x for x in r))
print('''};
static double d(uint64_t x) { union { uint64_t u; double f; } c = {x}; return c.f; }
static void out(const char *n, int rn, unsigned i, double r, double fpscr) {
    union { double f; uint64_t u; } c = {r}, s = {fpscr};
    printf("%s rn%d %u: %016llx %x\\n", n, rn, i, (unsigned long long) c.u, (unsigned) (s.u >> 25 & 0x1f));
}
#define SETUP "mtfsf 255,%4\\n\\t"
#define RUN(n, insn) do { double r = d(v[i][2]), s; \\
    __asm__ volatile(SETUP insn "\\n\\tmffs %1" : "+&d"(r), "=&d"(s) : "d"(d(v[i][0])), "d"(d(v[i][1])), "d"(d(rn)), "d"(d(v[i][2]))); \\
    out(n, rn, i, r, s); } while (0)
int main(void) {
    for (int rn = 0; rn < 4; rn++) for (unsigned i = 0; i < sizeof(v) / sizeof(v[0]); i++) {''')
for o in OPS: print('        RUN("%s", "%s %%0,%%2,%%3,%%5");' % (o, o))
for o in TWO: print('        RUN("%s", "%s %%0,%%2,%%3");' % (o, o))
for o in ONE: print('        RUN("%s", "%s %%0,%%2");' % (o, o))
for o in VSX: print('        RUN("%s", "%s %%x0,%%x2,%%x3");' % (o, o))
print('    }\n    return 0;\n}')
