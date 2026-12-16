#!/usr/bin/env python3
"""Source survey for docs/code_cleanup_plan.md: file and function lengths, classes
per file, repeated blocks, and functions whose name appears once in the tree.

usage: tools/source-survey.py REPO OUTDIR        (writes OUTDIR/survey.txt, survey.json)
       W=8 tools/source-survey.py REPO OUTDIR    (repeated-block window, default 12 lines)

It reads text, not a parse tree, so it ranks well and counts roughly:
- A function is whatever sits between a column-0 "{" level and its match. A
  function with a column-0 "if" inside is cut there: gen_step64 in jit/gen.c is
  one function of about 7,485 lines and is reported as several shorter ones.
- "Repeated" means a window of W consecutive code lines (comments, blank lines
  and lone braces dropped) that occurs twice or more. "exact" compares the text;
  "renamed" replaces every identifier and number first, so it also counts code
  that only looks alike. Generated files are counted with the rest.
- "Appears once" is a word count over the tracked sources. A function used only
  through a macro that pastes its name is missed; one named in a comment is not
  listed. The linker's dead-strip map is the better answer for C (see the plan).
"""
import collections
import hashlib
import json
import os
import re
import subprocess
import sys

repo, out = sys.argv[1], sys.argv[2]
os.makedirs(out, exist_ok=True)
DIRS = ['app', 'kernel', 'fs', 'jit', 'emu', 'util', 'platform', 'vdso', 'tools', 'main.c']
EXT = ('.c', '.h', '.m', '.S', '.inc', '.swift')
files = subprocess.check_output(['git', '-C', repo, 'ls-files', '--'] + DIRS, text=True).split('\n')
files = [f for f in files if f.endswith(EXT)]


def read(f):
    try:
        return open(os.path.join(repo, f), encoding='utf-8', errors='replace').read()
    except OSError:
        return ''


def strip_code(text):
    """Blank out comments, strings and char literals, keeping line structure."""
    o = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == '/' and i + 1 < n and text[i + 1] == '/':
            j = text.find('\n', i)
            j = n if j < 0 else j
            i = j
        elif c == '/' and i + 1 < n and text[i + 1] == '*':
            j = text.find('*/', i + 2)
            j = n if j < 0 else j + 2
            o.append(''.join(ch if ch == '\n' else ' ' for ch in text[i:j]))
            i = j
        elif c == '"' or c == "'":
            j = i + 1
            while j < n and text[j] != c and text[j] != '\n':
                j += 2 if text[j] == '\\' else 1
            o.append(c + c)
            i = min(j + 1, n)
        else:
            o.append(c)
            i += 1
    return ''.join(o)


FUNC_SKIP = re.compile(r'^\s*(typedef|struct|union|enum|@interface|@protocol|extern\s+"C"|namespace)\b')
funcs = []      # (file, name, start, end, length)
classes = collections.defaultdict(list)   # file -> [(name, start, end)]
loc = {}
if0 = []
for f in files:
    text = read(f)
    lines = text.split('\n')
    loc[f] = len(lines)
    if f.endswith(('.S', '.inc')):
        continue
    code = strip_code(text).split('\n')
    # #if 0 blocks
    depth_pp, start0 = [], None
    for ln, l in enumerate(code, 1):
        s = l.strip()
        if s.startswith('#if'):
            depth_pp.append(ln if re.match(r'#if\s+0\b', s) else 0)
        elif s.startswith('#endif') and depth_pp:
            st = depth_pp.pop()
            if st:
                if0.append((f, st, ln, ln - st + 1))
    # classes
    cur = None
    for ln, l in enumerate(code, 1):
        m = re.match(r'\s*@implementation\s+(\w+)(\s*\((\w*)\))?', l)
        if m:
            cur = (m.group(1) + ('(' + (m.group(3) or '') + ')' if m.group(2) else ''), ln)
        elif re.match(r'\s*@end\b', l) and cur:
            classes[f].append((cur[0], cur[1], ln))
            cur = None
    # top-level braces
    depth, sig, start = 0, [], 0
    for ln, l in enumerate(code, 1):
        if l.startswith('#'):
            continue
        if depth == 0:
            s = l.strip()
            if s:
                sig.append(s)
        for ch in l:
            if ch == '{':
                if depth == 0:
                    start = ln
                depth += 1
            elif ch == '}':
                depth = max(0, depth - 1)
                if depth == 0:
                    head = ' '.join(sig)
                    head = head[:head.find('{')] if '{' in head else head
                    if '(' in head and '=' not in head.split('(')[0] and not FUNC_SKIP.match(head):
                        m = re.match(r'\s*[-+]\s*\([^)]*\)\s*(\w+)', head)
                        if m:
                            name = ('-' if head.lstrip()[0] == '-' else '+') + m.group(1)
                            sel = re.findall(r'(\w+)\s*:', head)
                            if sel:
                                name = head.lstrip()[0] + ':'.join(sel) + ':'
                        else:
                            m = re.search(r'(\w+)\s*\(', head)
                            name = m.group(1) if m else '?'
                        static = bool(re.match(r'\s*(static|static inline|inline static)\b', head))
                        funcs.append((f, name, start, ln, ln - start + 1, static))
                    sig = []
        if depth == 0 and l.rstrip().endswith(';'):
            sig = []

# ---------- repeated blocks ----------
W = int(os.environ.get("W", "12"))


def norm_lines(f, text, type2):
    res = []
    code = strip_code(text).split('\n')
    for ln, l in enumerate(code, 1):
        s = re.sub(r'\s+', ' ', l.strip())
        if len(s) < 4 or s in ('{', '}', '};', 'break;', 'else {', '} else {', 'return;', '#endif', '@end'):
            continue
        if s.startswith('#include') or s.startswith('#import'):
            continue
        if type2:
            s = re.sub(r'\b0x[0-9a-fA-F]+\b|\b\d+\b', 'N', s)
            s = re.sub(r'\b[A-Za-z_]\w*\b', lambda m: m.group(0) if m.group(0) in KEY else 'I', s)
        res.append((ln, s))
    return res


KEY = set('if else for while do switch case default return break continue goto static const struct union enum '
          'typedef sizeof void int char long unsigned signed short float double inline'.split())


def clones(type2):
    index = collections.defaultdict(list)
    per = {}
    for f in files:
        nl = norm_lines(f, read(f), type2)
        per[f] = nl
        for i in range(len(nl) - W + 1):
            win = [s for _, s in nl[i:i + W]]
            if len(set(win)) < int(W*0.75) or sum(map(len, win)) < (W*12 if type2 else W*27):
                continue
            h = hashlib.blake2b('\n'.join(win).encode(), digest_size=8).digest()
            index[h].append((f, i))
    dup_lines = collections.defaultdict(set)
    pair = collections.Counter()
    for h, occ in index.items():
        if len(occ) < 2:
            continue
        fs = sorted(set(f for f, _ in occ))
        for f, i in occ:
            nl = per[f]
            for k in range(i, i + W):
                dup_lines[f].add(nl[k][0])
        if len(fs) == 1:
            pair[(fs[0], fs[0])] += 1
        else:
            for a in range(len(fs)):
                for b in range(a + 1, len(fs)):
                    pair[(fs[a], fs[b])] += 1
    return dup_lines, pair, per


res = {}
for type2 in (False, True):
    dup, pair, per = clones(type2)
    tag = 'renamed' if type2 else 'exact'
    rows = sorted(((len(v), len(per[f]), f) for f, v in dup.items()), reverse=True)
    res[tag] = {
        'total_dup_lines': sum(r[0] for r in rows),
        'total_code_lines': sum(len(v) for v in per.values()),
        'by_file': rows[:60],
        'pairs': [(n, a, b) for (a, b), n in pair.most_common(60)],
    }
    by_dir = collections.Counter()
    tot_dir = collections.Counter()
    for f, v in per.items():
        tot_dir[f.split('/')[0]] += len(v)
    for f, v in dup.items():
        by_dir[f.split('/')[0]] += len(v)
    res[tag]['by_dir'] = {d: (by_dir[d], tot_dir[d]) for d in tot_dir}

# ---------- unreferenced functions ----------
allsrc = subprocess.check_output(['git', '-C', repo, 'ls-files'], text=True).split('\n')
allsrc = [f for f in allsrc if f.endswith(EXT + ('.py', '.sh', '.build', '.tab', '.pbxproj', '.txt', '.exp'))
          and not f.startswith('deps/') or f.startswith(('deps/smallclue-shim', 'deps/zsh-shim', 'deps/bash-shim',
                                                         'deps/libgit2-shim', 'deps/rust-native'))]
counts = collections.Counter()
word = re.compile(r'[A-Za-z_]\w*')
for f in allsrc:
    t = read(f)
    counts.update(word.findall(t))
unref = []
for f, name, s, e, n, static in funcs:
    if name[0] in '-+' or name in ('main', '?'):
        continue
    if counts[name] <= 1:
        unref.append((n, f, name, s, static))
unref.sort(reverse=True)

# ---------- write ----------
funcs.sort(key=lambda r: -r[4])
json.dump({'loc': loc, 'funcs': funcs[:400], 'classes': classes, 'if0': if0, 'clones': res,
           'unref': unref}, open(os.path.join(out, 'survey.json'), 'w'), indent=0)

with open(os.path.join(out, 'survey.txt'), 'w') as o:
    o.write('FILES %d, lines %d\n' % (len(files), sum(loc.values())))
    o.write('\nFUNCTIONS: %d found\n' % len(funcs))
    for lim in (100, 200, 300, 500, 1000):
        o.write('  >= %4d lines: %d\n' % (lim, sum(1 for r in funcs if r[4] >= lim)))
    o.write('\nLONGEST FUNCTIONS\n')
    for f, name, s, e, n, st in funcs[:70]:
        o.write('  %5d  %s:%d  %s\n' % (n, f, s, name))
    o.write('\nFILES BY FUNCTION COUNT AND SHARE IN FUNCTIONS >= 200 LINES\n')
    agg = collections.defaultdict(lambda: [0, 0, 0])
    for f, name, s, e, n, st in funcs:
        a = agg[f]
        a[0] += 1
        if n >= 200:
            a[1] += 1
            a[2] += n
    for f, a in sorted(agg.items(), key=lambda kv: -kv[1][2])[:40]:
        o.write('  %-44s %5d lines  %4d functions  %3d long ones holding %5d lines\n' % (f, loc[f], a[0], a[1], a[2]))
    o.write('\nCLASSES PER FILE (files with more than one @implementation)\n')
    for f, cl in sorted(classes.items(), key=lambda kv: -len(kv[1])):
        if len(cl) > 1:
            o.write('  %s: %d\n' % (f, len(cl)))
            for name, s, e in sorted(cl, key=lambda c: c[1] - c[2])[:14]:
                o.write('      %5d  %s (%d-%d)\n' % (e - s + 1, name, s, e))
    o.write('\n#if 0 BLOCKS: %d, %d lines\n' % (len(if0), sum(r[3] for r in if0)))
    for f, s, e, n in sorted(if0, key=lambda r: -r[3])[:15]:
        o.write('  %5d  %s:%d\n' % (n, f, s))
    for tag in ('exact', 'renamed'):
        r = res[tag]
        o.write('\nREPEATED BLOCKS (%s, windows of %d code lines): %d of %d code lines\n' %
                (tag, W, r['total_dup_lines'], r['total_code_lines']))
        for d, (a, b) in sorted(r['by_dir'].items(), key=lambda kv: -kv[1][0]):
            o.write('  %-10s %6d of %6d (%.1f%%)\n' % (d, a, b, 100.0 * a / max(b, 1)))
        o.write(' by file:\n')
        for n, tot, f in r['by_file'][:40]:
            o.write('  %6d of %6d  %s\n' % (n, tot, f))
        o.write(' by pair (shared windows):\n')
        for n, a, b in r['pairs'][:40]:
            o.write('  %6d  %s  <->  %s\n' % (n, a, b if b != a else '(itself)'))
    o.write('\nFUNCTIONS WHOSE NAME APPEARS ONCE IN THE TREE: %d, %d lines\n' % (len(unref), sum(r[0] for r in unref)))
    for n, f, name, s, st in unref[:80]:
        o.write('  %5d  %s:%d  %s%s\n' % (n, f, s, name, ' (static)' if st else ''))
