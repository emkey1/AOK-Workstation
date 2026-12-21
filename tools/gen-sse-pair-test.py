#!/usr/bin/env python3
# Generates tests/manual/x86/{i386,amd64}_sse_pair.c (usage: this script
# [--amd64] [--answers FILE] OUT.c): two scalar SSE ADD/SUB/MUL back to back,
# the second a register form, the shape the i386 and amd64 front ends fuse
# into one gadget (jit/gen.c gen_xf_pair, math.S
# amd64_xf_<op1><op2>s{s,d}_{rr,mr}<fw>). Every pair of ops, single and double,
# in each of the four register arrangements (the second op reading neither,
# the first's destination as its source, as its destination, as both: the
# gadget's fw variants), with the first op's source a register or memory
# (amd64's _mr gadgets; on i386 a load into xmm15), under four MXCSR modes
# (default, FTZ+DAZ, round down, round to zero), over operands that reach the
# bodies' slow paths: denormals, NaNs (signalling and quiet), infinities,
# zeros, overflow, and results at the smallest normal. All four registers,
# upper lanes included, and MXCSR's flags are hashed per pair and mode and
# checked against an AMD Ryzen's (camd: `gcc -O2 -m32 -msse2`, or `gcc -O2`
# for --amd64, run with "hashes", and pass that output to this script with
# --answers). The amd64 test keeps two of its four registers in xmm8-15, so
# the REX-extended register numbers go through the fused gadget's fields too.
#
# With --amd64 it also covers MOVQ and packed add/sub/mul pairs (math.S
# amd64_xf_zq_*, amd64_xf_lq_*, amd64_xf_*_zq_rr*), every lane of the packed
# operands filled from the same values.
#
# Both: a MOVSS/MOVSD load then a scalar add/sub/mul (ls; math.S
# amd64_xf_ls_*, i386_xf_ld_*), in the four register arrangements against the
# loaded register; and the load then two scalar ops (ls2; amd64_xf_ls2_*,
# i386_xf_ld2_*), the first op in the four arrangements against the loaded
# register, the second in the four against the first's destination.
#
# Switch the fusion off (echo ssepair=0 > /proc/ish/i386_jit_fuse, or
# amd64_jit_fuse) and the same test checks the unfused gadgets against the
# same answers.
import random, struct, sys

args = sys.argv[1:]
amd64 = '--amd64' in args
if amd64:
    args.remove('--amd64')
NAME = 'amd64_sse_pair' if amd64 else 'i386_sse_pair'
# the xmm register each of the four state slots lives in
REGS = [0, 9, 10, 3] if amd64 else [0, 1, 2, 3]
answers = {}
if '--answers' in args:
    i = args.index('--answers')
    for line in open(args[i + 1]):
        k, v = line.split()
        answers[k] = v
    del args[i:i + 2]
out = args[0]

OPS = ['add', 'sub', 'mul']
# fw: (op1 src, op1 dst, op2 src, op2 dst) as state slots, AT&T order is src,dst
ARR = [(1, 0, 3, 2), (1, 0, 0, 2), (1, 0, 2, 0), (1, 0, 0, 0)]
MODES = [0x1f80, 0x9fc0, 0x3f80, 0x7f80]

rnd = random.Random(692)

def f32(x): return struct.unpack('<I', struct.pack('<f', x))[0]
def f64(x): return struct.unpack('<Q', struct.pack('<d', x))[0]

def specials(t):
    if t == 's':
        return [0, 0x80000000, 0x7f800000, 0xff800000, 0x7fc00001, 0x7f800123,
                0xffc00000, 0x00000001, 0x807fffff, 0x00400000, 0x00800000,
                0x7f7fffff, 0x3f800000, 0xbf800000, 0x20000000, 0x1f800000,
                0x5f800000, 0x3f800001]
    return [0, 1 << 63, 0x7ff0000000000000, 0xfff0000000000000, 0x7ff8000000000001,
            0x7ff0000000000123, 0xfff8000000000000, 1, 0x800fffffffffffff,
            0x0008000000000000, 0x0010000000000000, 0x7fefffffffffffff,
            0x3ff0000000000000, 0xbff0000000000000, 0x2000000000000000,
            0x1ff0000000000000, 0x5ff0000000000000, 0x3ff0000000000001]

def normal(t):
    if t == 's':
        return f32(rnd.choice([-1, 1]) * rnd.uniform(0.5, 2) * 2.0 ** rnd.randint(-20, 20))
    return f64(rnd.choice([-1, 1]) * rnd.uniform(0.5, 2) * 2.0 ** rnd.randint(-60, 60))

def cases(t):
    sp = specials(t)
    cs = [(normal(t), normal(t), normal(t)) for _ in range(24)]
    for v in sp:
        cs.append((v, normal(t), normal(t)))
        cs.append((normal(t), v, normal(t)))
        cs.append((normal(t), normal(t), v))
    for _ in range(40):
        cs.append((rnd.choice(sp), rnd.choice(sp), rnd.choice(sp)))
    # products right at the smallest normal (the tininess window) and below
    mn = 0x00800000 if t == 's' else 0x0010000000000000
    for k in range(8):
        if t == 's':
            a = f32(2.0 ** -63 * (1 + k / 8)); b = f32(2.0 ** -63 / (1 + k / 8) * (1 - 2 ** -24))
        else:
            a = f64(2.0 ** -511 * (1 + k / 8)); b = f64(2.0 ** -511 / (1 + k / 8) * (1 - 2 ** -53))
        cs.append((a, b, mn))
        cs.append((a, b, mn | (1 << (31 if t == 's' else 63))))
    return cs

# m: the first op's source is memory (slot 1's value, read from the buffer),
# the fused _mr gadget on amd64, a load into xmm15 and _rr on i386
combos = [('mr' if m else 'rr', t, a, b, fw) for m in (0, 1) for t in 'sd' for a in OPS for b in OPS
          for fw in range(4)]
# amd64 only: a register MOVQ (low quadword, high one zeroed) then a packed
# op (zq), MOVQ from memory then a packed op (lq), a packed op then MOVQ
# (pzq; fw 1 when the MOVQ reads the op's destination, 0 when another
# register). Every lane of a packed operand holds a case value.
if amd64:
    combos += [(k, t, '', b, fw) for k in ('zq', 'lq') for t in 'sd' for b in OPS for fw in range(4)]
    combos += [('pzq', t, a, '', z) for t in 'sd' for a in OPS for z in range(2)]
# a MOVSS/MOVSD load (slot 1's value) into the first op's destination, then
# a scalar op
combos += [('ls', t, '', b, fw) for t in 'sd' for b in OPS for fw in range(4)]
# the load into slot 0, then two ops; fw = fw1 * 4 + fw3
combos += [('ls2', t, a, b, fw) for t in 'sd' for a in OPS for b in OPS for fw in range(16)]
# the first op against the loaded slot 0, the second against its destination D
LS2_OP1 = [(1, 2), (0, 2), (1, 0), (0, 0)]
def ls2_op2(fw3, d): return [(3, 1), (d, 1), (3, d), (d, d)][fw3]
def pname(c):
    k, t, a, b, fw = c
    if k in ('rr', 'mr'):
        return f'{a}s{t}{" mem" if k == "mr" else ""}+{b}s{t}/fw{fw}'
    if k == 'zq':
        return f'movq+{b}p{t}/fw{fw}'
    if k == 'lq':
        return f'movq mem+{b}p{t}/fw{fw}'
    if k == 'ls':
        return f'movs{t} mem+{b}s{t}/fw{fw}'
    if k == 'ls2':
        return f'movs{t} mem+{a}s{t}+{b}s{t}/fw{fw // 4}{fw % 4}'
    return f'{a}p{t}+movq/{"d1" if fw else "other"}'
L = []
w = L.append
w('// Generated by tools/gen-sse-pair-test.py' + (' --amd64' if amd64 else '') + ' -- do not edit.')
w('//')
w('// Two SSE ops back to back that the')
w(f'// {"amd64" if amd64 else "i386"} front end fuses into one gadget, every pair and register arrangement,')
w('// against an AMD Ryzen, hashed per pair and MXCSR mode (see the generator).')
w('#include <stdint.h>')
w('#include <stdio.h>')
w('#include <string.h>')
for t in 'sd':
    cs = cases(t)
    w(f'static const uint64_t cases_{t}[][3] = {{')
    for c in cs:
        w('    {' + ', '.join(f'{v:#x}ull' for v in c) + '},')
    w('};')
w(f'static const uint32_t modes[{len(MODES)}] = {{' + ', '.join(f'{m:#x}' for m in MODES) + '};')
w('typedef void pair_fn(uint32_t *st, uint32_t *mx);')
for i, (k, t, a, b, fw) in enumerate(combos):
    w(f'static void p{i}(uint32_t *st, uint32_t *mx) {{')
    R = REGS
    ld = ''.join(f'movups {16 * k}(%0), %%xmm{R[k]}\\n\\t' for k in range(4))
    stq = '\\n\\t'.join(f'movups %%xmm{R[k]}, {16 * k}(%0)' for k in range(4))
    w(f'    __asm__ volatile("{ld}ldmxcsr (%1)\\n\\t"')
    if k == 'ls2':
        s1, e1 = LS2_OP1[fw // 4]
        s2, e2 = ls2_op2(fw % 4, e1)
        ops = (f'movs{t} 16(%0), %%xmm{R[0]}\\n\\t{a}s{t} %%xmm{R[s1]}, %%xmm{R[e1]}\\n\\t'
               f'{b}s{t} %%xmm{R[s2]}, %%xmm{R[e2]}')
    elif k == 'pzq':
        ops = f'{a}p{t} %%xmm{R[1]}, %%xmm{R[0]}\\n\\tmovq %%xmm{R[0] if fw else R[3]}, %%xmm{R[2]}'
    else:
        s1, d1, s2, d2 = ARR[fw]
        src1 = '16(%0)' if k in ('mr', 'lq', 'ls') else f'%%xmm{R[s1]}'
        first = (f'movq {src1}, %%xmm{R[d1]}' if k in ('zq', 'lq') else
                 f'movs{t} {src1}, %%xmm{R[d1]}' if k == 'ls' else f'{a}s{t} {src1}, %%xmm{R[d1]}')
        second = f'{b}p{t}' if k in ('zq', 'lq') else f'{b}s{t}'
        ops = f'{first}\\n\\t{second} %%xmm{R[s2]}, %%xmm{R[d2]}'
    w(f'            "{ops}\\n\\t"')
    w(f'            "stmxcsr (%1)\\n\\tldmxcsr 4(%1)\\n\\t{stq}"')
    clob = ', '.join(f'"xmm{r}"' for r in R)
    w(f'            :: "r"(st), "r"(mx) : {clob}, "memory");')
    w('}')
w(f'#define NP {len(combos)}')
w('static pair_fn *const fns[NP] = {' + ', '.join(f'p{i}' for i in range(len(combos))) + '};')
w('static const char dbl[NP] = {' + ', '.join('1' if c[1] == 'd' else '0' for c in combos) + '};')
w('static const char pk[NP] = {' + ', '.join('1' if c[0] in ('zq', 'lq', 'pzq') else '0' for c in combos) + '};')
w('static const char *const names[NP] = {' + ', '.join(f'"{pname(c)}"' for c in combos) + '};')
if answers:
    w(f'static const uint64_t want[NP][{len(MODES)}] = {{')
    for i in range(len(combos)):
        w('    {' + ', '.join(answers[f'{i}.{m}'] + 'ull' for m in range(len(MODES))) + '},')
    w('};')
else:
    w(f'static const uint64_t want[NP][{len(MODES)}];   // (run with "hashes" on camd)')
w('''static uint64_t fnv(uint64_t h, const void *p, size_t n) {
    const unsigned char *b = p;
    while (n--)
        h = (h ^ *b++) * 0x100000001b3ull;
    return h;
}
int main(int argc, char **argv) {
    int print = argc > 1 && !strcmp(argv[1], "hashes");
    int bad = 0, checks = 0;
    for (int i = 0; i < NP; i++) {
        const uint64_t (*cs)[3] = dbl[i] ? cases_d : cases_s;
        int n = dbl[i] ? sizeof(cases_d) / sizeof(cases_d[0]) : sizeof(cases_s) / sizeof(cases_s[0]);
        for (int m = 0; m < (int) (sizeof(modes) / sizeof(modes[0])); m++) {
            uint64_t h = 0xcbf29ce484222325ull;
            for (int c = 0; c < n; c++) {
                uint32_t st[16], mx[2] = {modes[m], 0x1f80};
                // distinct upper lanes in every register: the scalar ops keep them
                for (int r = 0; r < 4; r++)
                    for (int l = 0; l < 4; l++)
                        st[r * 4 + l] = 0x5a5a0000u | (r << 8) | (l << 4) | (c & 15);
                for (int r = 0; r < 4; r++) {
                    // a packed op's every lane, else lane 0
                    int lanes = pk[i] ? (dbl[i] ? 2 : 4) : 1;
                    for (int l = 0; l < lanes; l++) {
                        uint64_t v = cs[(c + l * 5) % n][r == 3 ? 1 : r];
                        if (dbl[i])
                            memcpy(&st[r * 4 + l * 2], &v, 8);
                        else
                            st[r * 4 + l] = (uint32_t) v;
                    }
                }
                fns[i](st, mx);
                h = fnv(h, st, sizeof(st));
                h = fnv(h, &mx[0], 4);
            }
            if (print) {
                printf("%d.%d %#llx\\n", i, m, (unsigned long long) h);
                continue;
            }
            checks++;
            if (h != want[i][m]) {
                printf("FAIL %s mode %#x: %#llx, want %#llx\\n", names[i], modes[m],
                        (unsigned long long) h, (unsigned long long) want[i][m]);
                bad++;
            }
        }
    }
    if (!print)
        printf("@NAME@: %s (%d pairs, %d checks, %d mismatches)\\n", bad ? "FAIL" : "PASS", NP, checks, bad);
    return bad != 0;
}''')
open(out, 'w').write('\n'.join(L).replace('@NAME@', NAME) + '\n')
