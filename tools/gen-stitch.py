#!/usr/bin/env python3
"""gen-stitch.py [--max N] PAIRS_H OUT_INC OUT_H TABLE... -- the arm64 guest's
stitched gadgets (docs/gadget_stitching_plan.md).

A stitched gadget is the fused pairs (frag.h, pairs.h) taken from two bodies to
N: the bodies of a run of gadgets one after another -- every one but the last
with `last` 0, so it falls through to the next with _ip at the next one's
parameters -- the last with `last` 1, which dispatches; then the bodies' stubs.
Each body reads its own parameters and commits its result before the next
starts, so a fault or a signal in body k finds bodies 1..k-1 done, exactly as
between gadgets.

Each TABLE has one run a line, as gadget names: jit/guest-arm64/stitch.tab,
from tools/jitprof-stitch.py --emit, most valuable first; and stitch-test.tab,
the runs tests/manual/arm64/stitch_run.c makes, so that it tests stitched
gadgets whatever the profiles chose. A run in two tables is built once. PAIRS_H gives each
gadget's body family (F_) and its parameter count (NP_); a gadget with an F_
and no NP_ ends a block and may only come last.

A name after the first may carry "+n<d>" and "+m<d>" (d 1 to 15; "+n" is
"+n1"): that body takes its first or second operand from the result of the
body d before it, in a host register, instead of from the operand's slot (R_
of that body; it must have one, and K_ of this one must allow the operand).
From the body just before (d 1) it is the register that body left it in, x12
or x17 (v30 for an FP value, which is forwarded no further), as the second of a fused pair takes it (frag.h's fuse2). From further
back it is a copy: after the producing body a `mov` puts its result in one of
SAVE (x3-x6, x20, x26: no body writes them, save_c keeps the first four
across the slow paths' calls, and the C they call keeps the other two), each
held until its last reader. If more than SAVE's results would be held at once,
the later ones are not: their readers load from the slot. gen.c computes each
step's shape from the steps' parameters (arm64_chain_shape) and falls back to
the same run without it.

OUT_INC (jit/guest-arm64/stitch.inc) is assembler, included at the end of
control.S after the pairs, where the branch bodies are defined. OUT_H
(jit/guest-arm64/stitch.h) is the table gen.c matches blocks against
(arm64_block_fuse): per entry its gadget and its run, and per element of a run
the words its step must take (1 + NP_), or 0 for a block's last gadget.

--max N drops runs longer than N gadgets (default: keep all).

Regenerate both after changing TABLE or a family in frag.h/pairs.h:
    python3 tools/gen-stitch.py jit/guest-arm64/pairs.h jit/guest-arm64/stitch.inc \\
        jit/guest-arm64/stitch.h jit/guest-arm64/stitch.tab jit/guest-arm64/stitch-test.tab
"""
import re, sys

args = sys.argv[1:]
maxlen = 0
if args[:1] == ['--max']:
    maxlen = int(args[1]); args = args[2:]
if len(args) < 4:
    sys.exit(__doc__)
pairs_path, inc_path, h_path = args[:3]
tab_paths = args[3:]

src = open(pairs_path).read()
fam = dict(re.findall(r'^#define F_(\w+) (.*)$', src, re.M))
np = {k: int(v) for k, v in re.findall(r'^#define NP_(\w+) (\d+)\s*$', src, re.M)}
res = {k: v.strip() for k, v in re.findall(r'^#define R_(\w+) (.*)$', src, re.M)}
kk = {k: int(v) for k, v in re.findall(r'^#define K_(\w+) (\d+)\s*$', src, re.M)}
ops = {k: v.strip() for k, v in re.findall(r'^#define OPS_(\w+) (.*)$', src, re.M)}
# What each family writes in cpu_state besides NZCV, for gen.c's
# arm64_chain_shape (a forward from d back needs no step between to write the
# slot): gen.c's ARM64_WR_*. Every family must be here.
WR_ANY, WR_NONE, WR_P1, WR_LDP, WR_LDP_WB, WR_P2, WR_P1P2, WR_P1LO = range(8)
WR = {
    # the slot named by the first parameter
    'f_alu_imm': WR_P1, 'f_alu_reg': WR_P1, 'f_alu_reg_lsl': WR_P1, 'f_alu_reg_sh': WR_P1,
    'f_alu_ext': WR_P1, 'f_mvn': WR_P1, 'f_adc_z': WR_P1, 'f_adc': WR_P1, 'f_madd': WR_P1,
    'f_mull': WR_P1, 'f_bfm': WR_P1, 'f_umov': WR_P1, 'f_mov_const': WR_P1,
    'f_load': WR_P1, 'f_load_rx': WR_P1,
    'f_alu1': WR_P1, 'f_movk': WR_P1, 'f_csel': WR_P1,
    'f_fp1': WR_P1, 'f_fp2': WR_P1, 'f_fp3': WR_P1, 'f_fcsel': WR_P1,
    'f_cvt_if': WR_P1, 'f_cvt_fi': WR_P1, 'f_vload': WR_P1, 'f_vload_rx': WR_P1,
    # that and the base's, the second (its R_ is the first's)
    'f_load_wb': WR_P1P2,
    # the slot in the first parameter's low 16 bits
    'f_rmw': WR_P1LO,
    # no register
    'f_store': WR_NONE, 'f_store_rx': WR_NONE, 'f_stp': WR_NONE,
    'f_cmp_imm': WR_NONE, 'f_cmp_reg': WR_NONE, 'f_ccmp': WR_NONE, 'f_fcmp': WR_NONE,
    'f_vstore': WR_NONE, 'f_vstore_rx': WR_NONE, 'f_barrier': WR_NONE,
    # the two slots packed in the first parameter; and the base's, the second
    'f_ldp': WR_LDP, 'f_ldp_wb': WR_LDP_WB, 'f_stp_wb': WR_P2, 'f_store_wb': WR_P2,
    # a block's last gadget (and bl, blr write X30): nothing comes after it
    'f_b': WR_ANY, 'f_bl': WR_ANY, 'f_br_cached': WR_ANY, 'f_blr_cached': WR_ANY,
    'f_cb': WR_ANY, 'f_cb_bk': WR_ANY, 'f_tb': WR_ANY, 'f_tb_bk': WR_ANY,
    'f_bcond': WR_ANY, 'f_bcond_nf': WR_ANY, 'f_fused_cmpi': WR_ANY, 'f_fused_cmpr': WR_ANY,
    'f_fused_opsi': WR_ANY, 'f_fused_opsr': WR_ANY, 'f_fused_ldcmpr': WR_ANY,
}
for g, f in fam.items():
    family = f.split(',')[0].strip()
    if family not in WR:
        sys.exit('gen-stitch: %s: what family %s writes is not known (WR)' % (g, family))
    if res.get(g, '_') != '_' and WR[family] not in (WR_P1, WR_P1P2, WR_P1LO):
        sys.exit('gen-stitch: %s leaves a result in a register but does not write its first parameter' % g)
def wr_of(g):
    return WR[fam[g].split(',')[0].strip()]

# Where a result from further back than the body before is held (see above).
SAVE = ['3', '4', '5', '6', '20', '26']
# The R_ of the bodies that make an FP value (v30). It is only forwarded to the
# body right after: no vector register outlives a slow path's call.
FP_RES = '30'
MAXD = 15

def parse(tok):
    """A token: (gadget, dn, dm), each d 0 (none) or how many bodies back."""
    parts = tok.split('+')
    d = {'n': 0, 'm': 0}
    for p in parts[1:]:
        if p[:1] not in d or (p[1:] and not p[1:].isdigit()):
            return parts[0], -1, -1
        d[p[0]] = int(p[1:] or 1)
    return parts[0], d['n'], d['m']

def unparse(g, dn, dm):
    t = g
    for o, d in (('n', dn), ('m', dm)):
        if d:
            t += '+' + o + (str(d) if d > 1 else '')
    return t

def allocate(toks):
    """The save registers for a run's results read from further back than the
    next body: {producer index: register}. A result whose interval finds none
    free is not held (its readers load from the slot); the count of those."""
    last = {}
    for j, (g, dn, dm) in enumerate(toks):
        for d in (dn, dm):
            if d >= 2:
                last[j - d] = max(last.get(j - d, 0), j)
    held, active, unheld = {}, [], 0
    for p in sorted(last):
        # a register read by body j is free for a result made by body j or later
        active = [(e, r) for e, r in active if e > p]
        free = [r for r in SAVE if r not in [r2 for _, r2 in active]]
        if not free:
            unheld += 1
            continue
        held[p] = free[0]
        active.append((last[p], free[0]))
    return held, unheld

entries = []
seen = set()
dropped = {'short': 0, 'nobody': 0, 'ender': 0, 'dup': 0, 'long': 0, 'forward': 0}
lines = [l for t in tab_paths for l in open(t)]
for line in lines:
    line = line.strip()
    if not line or line.startswith('#'):
        continue
    toks = [parse(t) for t in line.split()]
    if toks:
        toks[0] = (toks[0][0], 0, 0)  # the first body has none before it
    seq = tuple(unparse(*t) for t in toks)
    if len(seq) < 2:
        dropped['short'] += 1; continue
    if maxlen and len(seq) > maxlen:
        dropped['long'] += 1; continue
    if any(g not in fam for g, _, _ in toks):
        dropped['nobody'] += 1; continue
    if any(g not in np for g, _, _ in toks[:-1]):
        dropped['ender'] += 1; continue
    def bad(j, g, o, d):
        return d < 0 or d > MAXD or (d and (d > j or kk.get(g, 0) <= o or res.get(toks[j - d][0], '_') == '_'
                                       or (d > 1 and res[toks[j - d][0]] == FP_RES)))
    if any(bad(j, g, 0, dn) or bad(j, g, 1, dm) for j, (g, dn, dm) in enumerate(toks)):
        dropped['forward'] += 1; continue
    if seq in seen:
        dropped['dup'] += 1; continue
    seen.add(seq)
    entries.append(seq)
if not entries:
    sys.exit('gen-stitch: no usable entries in ' + ' '.join(tab_paths))

hdr = ('Generated by tools/gen-stitch.py from %s (%d entries) -- do not edit;\n'
       'docs/gadget_stitching_plan.md.' % (' and '.join(t.split('/')[-1] for t in tab_paths), len(entries)))

stats = {'fw1': 0, 'deep': 0, 'unheld': 0}
with open(inc_path, 'w') as f:
    f.write('// ' + hdr.replace('\n', '\n// ') + '\n')
    f.write('// Assembled at the end of control.S, after the pairs (frag.h has the bodies).\n\n')
    f.write('.macro st_body id, last, fam, a1, a2, a3, a4, a5, fn=_, fm=_\n'
            '    \\fam\\()_body \\id, \\last, \\a1, \\a2, \\a3, \\a4, \\a5, \\fn, \\fm\n'
            '.endm\n'
            '.macro st_stub id, last, fam, a1, a2, a3, a4, a5\n'
            '    \\fam\\()_stub \\id, \\last, \\a1, \\a2, \\a3, \\a4, \\a5\n'
            '.endm\n\n.text\n')
    for i, seq in enumerate(entries):
        n = len(seq)
        toks = [parse(t) for t in seq]
        held, unheld = allocate(toks)
        stats['unheld'] += unheld
        f.write('.gadget stitch_%d\n' % i)
        for j, (g, dn, dm) in enumerate(toks):
            def src(d):
                if d == 1:
                    stats['fw1'] += 1
                    return res[toks[j - 1][0]]
                if d >= 2 and (j - d) in held:
                    stats['deep'] += 1
                    return held[j - d]
                return '_'
            f.write('    st_body st%d_%d, %d, F_%s, %s, %s\n' % (i, j, 1 if j == n - 1 else 0, g, src(dn), src(dm)))
            if j in held:
                f.write('    mov x%s, x%s\n' % (held[j], res[g]))
        for j, (g, dn, dm) in enumerate(toks):
            f.write('    st_stub st%d_%d, %d, F_%s\n' % (i, j, 1 if j == n - 1 else 0, g))

elems = [parse(t)[0] for seq in entries for t in seq]
# Every gadget with a body: arm64_chain_shape's table.
chain = sorted(fam)
with open(h_path, 'w') as f:
    f.write('// ' + hdr.replace('\n', '\n// ') + '\n')
    f.write('// Included by jit/gen.c (arm64_block_fuse) under ISH_JIT_ARM64_GUEST.\n\n')
    f.write('#define ARM64_STITCH_N %d\n#define ARM64_STITCH_ELEMS %d\n\n' % (len(entries), len(elems)))
    f.write('#define ARM64_CHAIN_N %d\n\n' % len(chain))
    for g in sorted(set(elems) | set(chain)):
        f.write('extern void gadget_arm64_%s(void);\n' % g)
    for i in range(len(entries)):
        f.write('extern void gadget_arm64_stitch_%d(void);\n' % i)
    f.write('\n// Each entry\'s stitched gadget.\n')
    f.write('static void (*const arm64_stitch_fn[ARM64_STITCH_N])(void) = {\n')
    for i in range(len(entries)):
        f.write('    gadget_arm64_stitch_%d,\n' % i)
    f.write('};\n// Each entry\'s run length.\n')
    f.write('static const uint16_t arm64_stitch_len[ARM64_STITCH_N] = {\n')
    for seq in entries:
        f.write('    %d,\n' % len(seq))
    f.write('};\n// The runs, one after another.\n')
    f.write('static void (*const arm64_stitch_elem[ARM64_STITCH_ELEMS])(void) = {\n')
    for i, seq in enumerate(entries):
        f.write('    ' + ', '.join('gadget_arm64_%s' % parse(t)[0] for t in seq) + ', // %d\n' % i)
    f.write('};\n// The words each element\'s step takes: its gadget and NP_ parameters;\n'
            '// 0 for a gadget that ends a block (only ever last).\n')
    f.write('static const uint8_t arm64_stitch_words[ARM64_STITCH_ELEMS] = {\n')
    for i, seq in enumerate(entries):
        f.write('    ' + ', '.join(str(1 + np[g]) if g in np else '0' for g, _, _ in map(parse, seq)) + ', // %d\n' % i)
    f.write('};\n// Each element\'s shape: how many bodies back the result its first operand\n'
            '// takes is (low four bits) and its second\'s (high four); 0 none ("+n<d>", "+m<d>").\n')
    f.write('static const uint8_t arm64_stitch_shape[ARM64_STITCH_ELEMS] = {\n')
    for i, seq in enumerate(entries):
        f.write('    ' + ', '.join(str(dn | dm << 4) for _, dn, dm in map(parse, seq)) + ', // %d\n' % i)
    f.write('};\n\n// Each gadget\'s R_ (0: none), K_ and OPS_ from pairs.h, and what it writes\n'
            '// (ARM64_WR_*), for arm64_chain_shape.\n')
    f.write('static const struct arm64_chain_info arm64_chain_info[ARM64_CHAIN_N] = {\n')
    for g in chain:
        r = res.get(g, '_')
        f.write('    {gadget_arm64_%s, %s, %d, %d, {%s}},\n' % (g, '0' if r == '_' else r, kk.get(g, 0), wr_of(g),
                                                             ops.get(g, '{0, PAIR_OP_NONE}')))
    f.write('};\n')

print('gen-stitch: %d entries, %d gadgets in them, longest %d; forwards %d from the body before, '
      '%d from further back, %d results not held; dropped %s' % (
    len(entries), len(elems), max(len(s) for s in entries), stats['fw1'], stats['deep'], stats['unheld'],
    ', '.join('%s %d' % kv for kv in dropped.items() if kv[1]) or 'none'))
