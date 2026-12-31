#!/usr/bin/env python3
"""jitprof-stitch.py [options] PROFILE... -- would stitched gadgets pay, and would
a table of them chosen from some programs serve others?

A stitched gadget is the fused pairs (jit/guest-arm64/frag.h, pairs.h) taken
from two bodies to N: the bodies of a run of gadgets one after another, then
one dispatch. This reads the "arm64g"/"riscv64g" lines of ISH_JIT_PROFILE files
(jit/jitprof.c: each block as the gadgets it was translated to, before pairing,
with the pair pass's marks) and asks, per profile:

  - how many dispatches the block's gadgets would take with no fusion (none),
    and with the pair pass as it ran (pairs, from the marks);
  - a RUN is a maximal stretch of steps whose gadgets all have a body in
    frag.h (an F_ line in pairs.h), where a gadget that ends a block (an F_
    with no NP_) may only come last. A run of L steps stitched is one
    dispatch. Steps with no body stay as they are;
  - ceiling: every run of two or more stitched;
  - a TABLE is the K runs (as gadget-name sequences) that save the most
    dispatches beyond the pairs, by their mean share across the training
    profiles. A run is stitched when its sequence is in the table (exact),
    or -- with --frag -- when table entries cover pieces of it, longest first
    from the left; what is left keeps its pairs.
  - self: the table trained on every profile given, this one included (what
    a table made from the very programs it serves gets, like AOJIT's);
    loo: trained on every profile but this one; cross: trained only on the
    profiles of the other group (--groups: a profile's group is the part of
    its file name before the first '-', e.g. a-gcc / d-gcc).

Every share is of the dispatches with no fusion. Options:
  --pairs PAIRS_H   default jit/guest-arm64/pairs.h
  --k K[,K...]      table sizes, default 256,1024,4096
  --frag            also match table entries as pieces of longer runs
  --sizes NM_FILE   `nm -n ish` output: estimate a table's bytes from the
                    gadgets' symbol spacing (a body = its gadget less a
                    20-byte dispatch)
  --top N           list the N most valuable sequences of the full table
  --emit K FILE     instead of the report: write the K-entry table trained on
                    every profile given, one sequence a line, most valuable
                    first -- jit/guest-arm64/stitch.tab, for tools/gen-stitch.py
  --no-shape        key runs on the gadgets alone. By default a step after a
                    run's first carries "+n<d>" or "+m<d>" ("+n" for d 1) when
                    it could take its first or second operand from the result
                    of the step d before it in the run (the profile's hundred
                    thousands, jit/gen.c's arm64_chain_shape): a stitched body
                    that forwards
  --depth D         only forwards from at most D steps back (default 15; 1 is
                    the pairs' own, from the step just before)
  --fwd-stats       instead of the report: per profile, of the operands the
                    executed steps inside runs read, the share each distance
                    could forward from
  --test-runs LO HI FILE
                    instead of the report: write the runs of the blocks that
                    start at LO..HI (stitch_run --ranges prints them) that follow
                    a `clrex`, tests/manual/arm64/stitch_run.c's separator --
                    jit/guest-arm64/stitch-test.tab
  --unseen G[,G...] profiles of these groups are never trained on: their loo
                    and cross are tables trained on the rest (programs no
                    table saw)
  --libc LIB[,LIB...]
                    the C library's ELF files (tools/jitprof-libc.py says how a
                    block is found to be theirs): adds a report of, per
                    profile, the share of the dispatches in their blocks, the
                    share of the ceiling's saving there, and with --reserve
                    what loo becomes when the table keeps room for them
  --reserve R[,R...]
                    with --libc: tables whose first R entries are the runs
                    that save the most in the libraries' blocks, the rest
                    filled as usual
"""
import sys, re, collections, os

args = sys.argv[1:]
pairs_h = 'jit/guest-arm64/pairs.h'
ks = [256, 1024, 4096]
frag = False
nm_file = None
top = 0
emit = None
shape = True
depth = 15
fwd_stats = False
test_runs = None
unseen = set()
libc_paths = None
reserve = []
paths = []
while args:
    a = args.pop(0)
    if a == '--pairs': pairs_h = args.pop(0)
    elif a == '--k': ks = [int(x) for x in args.pop(0).split(',')]
    elif a == '--frag': frag = True
    elif a == '--sizes': nm_file = args.pop(0)
    elif a == '--top': top = int(args.pop(0))
    elif a == '--emit': emit = (int(args.pop(0)), args.pop(0))
    elif a == '--no-shape': shape = False
    elif a == '--depth': depth = int(args.pop(0))
    elif a == '--fwd-stats': fwd_stats = True
    elif a == '--test-runs': test_runs = (int(args.pop(0), 16), int(args.pop(0), 16), args.pop(0))
    elif a == '--unseen': unseen = set(args.pop(0).split(','))
    elif a == '--libc': libc_paths = args.pop(0).split(',')
    elif a == '--reserve': reserve = [int(x) for x in args.pop(0).split(',')]
    elif a.startswith('--'): sys.exit('unknown option ' + a)
    else: paths.append(a)
if not paths:
    sys.exit(__doc__)

src = open(pairs_h).read()
bodies = set(re.findall(r'^#define F_(\w+) ', src, re.M))
middles = set(re.findall(r'^#define NP_(\w+) ', src, re.M))
enders = bodies - middles
prefix = 'riscv64_' if 'riscv64' in pairs_h else 'arm64_'

def strip(name):
    # jitprof prints the symbol less its leading underscore: gadget_arm64_x.
    for p in ('gadget_' + prefix, 'gadget_'):
        if name.startswith(p):
            return name[len(p):]
    return name

def shape_of(c):
    """A step's shape from its profile count field: (dn, dm), each how many
    steps back the result its first or second operand could take is, 0 none.
    Profiles from before shapes have only the ten-thousands digit: the step
    just before, into the first operand (1) or the second (2)."""
    if not shape:
        return (0, 0)
    sh = (c // 100000) % 256
    if sh:
        dn, dm = sh & 15, sh >> 4
    else:
        old = (c // 10000) % 10
        dn, dm = (1 if old == 1 else 0), (1 if old == 2 else 0)
    return (dn if dn <= depth else 0, dm if dm <= depth else 0)

libmod = None
if libc_paths:
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        'jitprof_libc', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'jitprof-libc.py'))
    libmod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(libmod)

# profile -> list of (count, [(gadget, fused_onto_previous, (dn, dm))]);
# inlib[tag] says, block by block, whether it is the C library's (--libc).
profiles = []
inlib = {}
for path in paths:
    blocks = []
    flags = []
    lib_lines = libmod.libc_lines(path, libc_paths) if libmod else set()
    for ln, line in enumerate(open(path)):
        p = line.split()
        if len(p) < 4 or p[0] not in ('arm64g', 'riscv64g'):
            continue
        n = int(p[1])
        if n == 0:
            continue
        steps = []
        for t in p[3:]:
            name, w, c = t.rsplit('/', 2)
            c = int(c)
            steps.append((strip(name), (c // 100) % 10 != 0, shape_of(c)))
        blocks.append((n, steps))
        flags.append(ln in lib_lines)
    tag = os.path.basename(path)
    if tag.endswith('.prof'):
        tag = tag[:-5]
    inlib[tag] = flags
    profiles.append((tag, blocks))

def token(g, dn, dm):
    t = g
    for o, d in (('n', dn), ('m', dm)):
        if d:
            t += '+' + o + (str(d) if d > 1 else '')
    return t

def key_of(steps, a, b):
    """A run's table key: its gadgets, each marked with the operands it could
    take from a step before it in the run, and how far back."""
    out = []
    for k in range(a, b):
        dn, dm = steps[k][2]
        inrun = k - a
        out.append(token(steps[k][0], dn if dn <= inrun else 0, dm if dm <= inrun else 0))
    return tuple(out)

def plain(tok):
    return tok.partition('+')[0]

def from_start(toks):
    """A run's tokens as a piece of it that begins at toks[0] sees them: what
    comes from before the piece is not forwarded."""
    out = []
    for t, tok in enumerate(toks):
        parts = tok.split('+')
        d = {'n': 0, 'm': 0}
        for q in parts[1:]:
            d[q[0]] = int(q[1:] or 1)
        out.append(token(parts[0], d['n'] if d['n'] <= t else 0, d['m'] if d['m'] <= t else 0))
    return tuple(out)

def runs_of(steps):
    """Split a block's steps into maximal runs: [(start, end)] half-open, each
    of gadgets with bodies, an ender only last."""
    out = []
    i = 0
    n = len(steps)
    while i < n:
        g = steps[i][0]
        if g not in middles:
            if g in enders and i + 1 == n:
                pass  # a lone ender: a run of one, nothing to stitch
            i += 1
            continue
        j = i
        while j < n and steps[j][0] in middles:
            j += 1
        if j < n and steps[j][0] in enders:
            j += 1
        out.append((i, j))
        i = j
    return out

if test_runs is not None:
    lo, hi, out = test_runs
    found = []
    for path in paths:
        for line in open(path):
            p = line.split()
            if len(p) < 4 or p[0] != 'arm64g' or not lo <= int(p[2], 16) < hi:
                continue
            steps = []
            for t in p[3:]:
                name, w, c = t.rsplit('/', 2)
                steps.append((strip(name), False, shape_of(int(c))))
            for i, j in runs_of(steps):
                key = key_of(steps, i, j)
                if j - i >= 2 and i > 0 and steps[i - 1][0] == 'clrex' and key not in found:
                    found.append(key)
    if not found:
        sys.exit('no runs after a clrex in blocks at %#x..%#x' % (lo, hi))
    with open(out, 'w') as f:
        f.write('# The runs tests/manual/arm64/stitch_run.c stitches, so that it tests stitched\n')
        f.write('# gadgets whatever the profiles chose: %d, from a profile of the test.\n' % len(found))
        f.write('# Written by tools/jitprof-stitch.py --test-runs; tools/gen-stitch.py builds from it.\n')
        for key in found:
            f.write(' '.join(key) + '\n')
    print('%d runs, %d gadgets' % (len(found), sum(len(k) for k in found)))
    sys.exit(0)

if fwd_stats:
    print('Of the operands executed steps inside runs read (their first two), the share the')
    print('result of a step d before it in the run could give, by d.')
    print('%-8s %7s %7s %7s %7s %7s %7s' % ('profile', 'd=1', 'd=2', 'd=3', 'd=4-7', 'd=8-15', 'any'))
    for tag, blocks in profiles:
        by = collections.Counter()
        tot = 0
        for n, steps in blocks:
            for a, b in runs_of(steps):
                for k in range(a, b):
                    tot += 2 * n
                    for d in steps[k][2]:
                        if 0 < d <= k - a:
                            by[1 if d == 1 else 2 if d == 2 else 3 if d == 3 else 4 if d < 8 else 8] += n
        t = max(tot, 1)
        print('%-8s %6.1f%% %6.1f%% %6.1f%% %6.1f%% %6.1f%% %6.1f%%' % (tag, 100.0 * by[1] / t, 100.0 * by[2] / t,
              100.0 * by[3] / t, 100.0 * by[4] / t, 100.0 * by[8] / t, 100.0 * sum(by.values()) / t))
    sys.exit(0)

def pair_dispatches(steps, a, b):
    """Dispatches the pair pass left in steps[a:b]."""
    return sum(1 for k in range(a, b) if not (k > a and steps[k][1]))

# Per profile: totals, and each run sequence's saving beyond the pairs.
stats = {}
for tag, blocks in profiles:
    none = pairs = 0
    ceil_saved = 0
    lib_none = lib_ceil = 0
    savings = collections.Counter()
    savings_lib = collections.Counter()
    runs = []  # (count, key, steps, a, b, pd, lib) for re-scoring against tables
    for (n, steps), lib in zip(blocks, inlib[tag]):
        none += n * len(steps)
        pairs += n * sum(1 for (g, f, _) in steps if not f)
        if lib:
            lib_none += n * len(steps)
        for a, b in runs_of(steps):
            if b - a < 2:
                continue
            key = key_of(steps, a, b)
            pd = pair_dispatches(steps, a, b)
            s = n * (pd - 1)
            ceil_saved += s
            if s:
                savings[key] += s
                if lib:
                    savings_lib[key] += s
                    lib_ceil += s
            runs.append((n, key, steps, a, b, pd, lib))
    stats[tag] = dict(none=max(none, 1), pairs=pairs, ceil=pairs - ceil_saved,
                      ceil_saved=ceil_saved, lib_none=lib_none, lib_ceil=lib_ceil,
                      savings=savings, savings_lib=savings_lib, runs=runs)

def ranking(train, which):
    score = collections.Counter()
    for t in train:
        st = stats[t]
        for key, s in st[which].items():
            score[key] += s / st['none']
    return score

def table(train, k, r=0):
    """The K runs that save the most across `train`; with r, the first r are
    the runs that save the most in the C library's blocks."""
    tab = [key for key, _ in ranking(train, 'savings_lib').most_common(r)] if r else []
    have = set(tab)
    for key, _ in ranking(train, 'savings').most_common():
        if len(tab) >= k:
            break
        if key not in have:
            tab.append(key)
            have.add(key)
    return tab

def frag_cover(key, tab_by_first, maxlen):
    """Dispatches for a run whose whole sequence is not in the table: table
    entries matched as pieces, longest first, left to right. Returns
    (dispatches, matched_positions) -- the unmatched steps keep their pairs,
    which the caller counts."""
    pieces = []
    i = 0
    L = len(key)
    while i < L:
        best = 0
        # a piece's bodies forward only from inside it
        first = plain(key[i])
        tail = None
        for cand in tab_by_first.get(first, ()):
            l = len(cand)
            if l > best and l <= L - i:
                if tail is None:
                    tail = from_start(key[i:])
                if tail[:l] == cand:
                    best = l
        if best >= 2:
            pieces.append((i, i + best))
            i += best
        else:
            i += 1
    return pieces

def run_dispatches(steps, a, b, pieces):
    """Dispatches in steps[a:b] when `pieces` (run-relative, half-open) are
    stitched: one each; a step outside them still rides on the one before it
    only if that pair is intact, i.e. the one before is outside them too."""
    inside = [False] * (b - a)
    for i, j in pieces:
        for k in range(i, j):
            inside[k] = True
    d = len(pieces)
    for k in range(b - a):
        if inside[k]:
            continue
        fused = steps[a + k][1] and k > 0 and not inside[k - 1]
        if not fused:
            d += 1
    return d

def saved(tag, tab, lib_only=False):
    """Dispatches the table saves beyond the pairs: in every run, or with
    lib_only in the C library's."""
    st = stats[tag]
    tset = set(tab)
    by_first = collections.defaultdict(list)
    if frag:
        for key in tab:
            by_first[key[0]].append(key)
    s = 0
    for n, key, steps, a, b, pd, lib in st['runs']:
        if lib_only and not lib:
            continue
        if key in tset:
            s += n * (pd - 1)
        elif frag:
            pieces = frag_cover(key, by_first, 0)
            if pieces:
                s += n * (pd - run_dispatches(steps, a, b, pieces))
    return s

def score(tag, tab):
    return stats[tag]['pairs'] - saved(tag, tab)

tags = [t for t, _ in profiles]
groups = {t: t.split('-', 1)[0] for t in tags}
trainable = [t for t in tags if groups[t] not in unseen]
if emit is not None:
    k, out = emit
    with open(out, 'w') as f:
        f.write('# Stitched gadgets for the arm64 guest: the %d runs of gadgets that save the\n' % k)
        f.write('# most dispatches beyond the fused pairs, by mean share across %d profiles\n' % len(trainable))
        f.write('# (%s). One a line, most valuable first.\n' % ' '.join(trainable))
        f.write('# Written by tools/jitprof-stitch.py --emit; tools/gen-stitch.py builds from it.\n')
        for key in table(trainable, k):
            f.write(' '.join(key) + '\n')
    sys.exit(0)
pct = lambda tag, d: 100.0 * (1 - d / stats[tag]['none'])

sizes = {}
if nm_file:
    syms = []
    for line in open(nm_file):
        p = line.split()
        if len(p) >= 3 and p[1] in ('T', 't'):
            syms.append((int(p[0], 16), p[2]))
    syms.sort()
    for (addr, name), (nxt, _) in zip(syms, syms[1:]):
        name = name.lstrip('_')
        if name.startswith('gadget_' + prefix):
            sizes[name[len('gadget_' + prefix):]] = nxt - addr

def table_bytes(tab):
    if not sizes:
        return None
    total = 0
    for key in tab:
        total += sum(max(sizes.get(g, 64) - 20, 4) for g in key) + 20
    return total

print('Shares are of the dispatches with no fusion. %d profiles; %d gadgets with bodies, %d of them only last.%s' % (
    len(tags), len(bodies), len(enders), ' Tables also match as pieces (--frag).' if frag else ''))
print()
hdr = '%-8s %6s %6s %6s' % ('profile', 'pairs', 'ceil', 'runlen')
for k in ks:
    hdr += ' | K=%-5d self   loo  cross' % k
print(hdr)
full = {k: table(trainable, k) for k in ks}
for tag in tags:
    st = stats[tag]
    # mean run length, weighted by executions
    tot = sum(n * (b - a) for n, key, steps, a, b, pd, lib in st['runs'])
    cnt = sum(n for n, key, steps, a, b, pd, lib in st['runs'])
    line = '%-8s %5.1f%% %5.1f%% %6.1f' % (tag, pct(tag, st['pairs']), pct(tag, st['ceil']), tot / max(cnt, 1))
    others = [t for t in trainable if t != tag]
    cross_train = [t for t in trainable if groups[t] != groups[tag]]
    for k in ks:
        s = pct(tag, score(tag, full[k]))
        l = pct(tag, score(tag, table(others, k)))
        c = pct(tag, score(tag, table(cross_train, k))) if cross_train else float('nan')
        line += ' |        %5.1f %5.1f %5.1f' % (s, l, c)
    print(line)
print()
for k in ks:
    b = table_bytes(full[k])
    lens = [len(key) for key in full[k]]
    print('K=%d: entries %d, mean length %.1f, longest %d%s' % (
        k, len(lens), sum(lens) / max(len(lens), 1), max(lens or [0]),
        ', about %.0f KiB of code' % (b / 1024) if b is not None else ''))
if libmod:
    print()
    print('The C library (%s): libc is the share of the dispatches with no fusion in its' % ', '.join(
        os.path.basename(p) for p in libc_paths))
    print('blocks; libceil, of the ceiling\'s saving. Then loo, and loo with the first R entries')
    print('kept for the runs that save the most in the library (+R): the whole profile\'s')
    print('share, then the share of the library\'s ceiling each takes; last, how much of what')
    print('loo saves beyond the pairs is in the library.')
    hdr = '%-8s %6s %7s' % ('profile', 'libc', 'libceil')
    for k in ks:
        cols = ['loo'] + ['+%d' % r for r in reserve]
        hdr += ' | K=%-4d %s | in libc %s | of loo' % (
            k, ' '.join('%5s' % c for c in cols), ' '.join('%5s' % c for c in cols))
    print(hdr)
    for tag in tags:
        st = stats[tag]
        others = [t for t in trainable if t != tag]
        line = '%-8s %5.1f%% %6.1f%%' % (tag, 100.0 * st['lib_none'] / st['none'],
                                         100.0 * st['lib_ceil'] / max(st['ceil_saved'], 1))
        for k in ks:
            tabs = [table(others, k)] + [table(others, k, r) for r in reserve]
            line += ' |        %s |         %s | %5.1f%%' % (
                ' '.join('%5.1f' % pct(tag, score(tag, t)) for t in tabs),
                ' '.join('%5.1f' % (100.0 * saved(tag, t, True) / max(st['lib_ceil'], 1)) for t in tabs),
                100.0 * saved(tag, tabs[0], True) / max(saved(tag, tabs[0]), 1))
        print(line)
if top:
    print()
    sc = collections.Counter()
    for t in tags:
        for key, s in stats[t]['savings'].items():
            sc[key] += s / stats[t]['none']
    for key, v in sc.most_common(top):
        print('%6.2f%%  %s' % (100.0 * v / len(tags), ' '.join(key)))
