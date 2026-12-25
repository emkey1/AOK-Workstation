#!/usr/bin/env python3
"""Every generated file that is checked in is what its generator makes today.

A generated file edited by hand, or a generator edited without being re-run,
leaves the tree saying two things: the next person to run the generator gets
a file that differs from the one that was tested, and nothing says why. So
each generator below is run into a temporary directory and its output
compared byte for byte with the checked-in file.

Three ways a generator is run:

- Plain: it needs nothing but this tree and python3.
- From its answers: the x86 known-answer tests embed answers recorded on real
  hardware or under Intel SDE (camd), which is not here. The answers are
  taken back out of the checked-in file, and the generator is re-run on
  them; or, for the generators that keep their answers in a dict, run with
  every answer left as a wildcard and the checked-in file matched against
  the result. Either way the answers themselves are not checked, only that
  everything around them is what the generator writes.
- Optional: needs something only some machines have (Homebrew's llvm-mc, the
  root archives in the deps/rootfs-manifest submodule, zsh's checkout). It
  runs where that is present and says it was skipped where it is not.

Not checked, because they cannot be re-made from what is here:
kernel/syscall_names.h, kernel/ppc64_syscalls.h and kernel/ppc64_termios.h
(Linux's uapi headers, and for the last a powerpc cross toolchain),
jit/hle-table.inc (made inside a glibc guest), and app/Licences.json, which
has its own check (check-licences.py).

Usage: tools/check-generated.py [-v] [NAME...]   (NAME: a substring of the
checked-in path, to run some of them)
"""
import contextlib
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
T = 'tools/'
X86 = 'tests/manual/x86/'


def both(gen, name):
    """An x86 test generator run for amd64 and, with --i386, for i386."""
    return [(T + gen, X86 + 'amd64_' + name, []), (T + gen, X86 + 'i386_' + name, ['--i386'])]


# (generator, checked-in output, extra arguments before OUT)
PLAIN = [
    (T + 'gen-a64-vldst-test.py', 'tests/manual/arm64/arm64_vldst_gadgets.c', []),
    (T + 'gen-amd64-0f-rm-test.py', X86 + 'amd64_0f_rm.c', []),
    (T + 'gen-amd64-alu-test.py', X86 + 'amd64_alu_mem.c', []),
    (T + 'gen-amd64-misc-rm-test.py', X86 + 'amd64_misc_rm.c', []),
    (T + 'gen-amd64-shift-test.py', X86 + 'amd64_shift.c', []),
    (T + 'gen-rv-rcache.py', 'jit/guest-riscv64/rcache.S', []),
    (T + 'gen-rv-rcache-test.py', 'tests/manual/riscv64/rcache_run.c', []),
    (T + 'gen-simd-spec3.py', 'jit/guest-arm64/simd_spec3.S', []),
]
for _g, _n in (('pcmpstr', 'pcmpstr'), ('sse-int', 'sse_int'), ('sse-mov', 'sse_mov'),
               ('sse-shift', 'sse_shift'), ('sse4-int', 'sse4_int'),
               ('sse4-misc', 'sse4_misc')):
    PLAIN += both('gen-amd64-%s-test.py' % _g, _n + '.c')
for _n in ('bmi', 'float', 'gpr', 'imm', 'int', 'mask', 'misc', 'move', 'width'):
    PLAIN += both('gen-vex-%s-test.py' % _n, 'vex_%s.c' % _n)

# Generators whose answers live in an `answers = {}` dict filled from a file.
WILDCARD = both('gen-sse-tiny-test.py', 'sse_tiny.c')
for _n in ('cmp', 'ext', 'float', 'gather', 'int', 'kmask', 'misc', 'perm', 'xform'):
    WILDCARD += both('gen-avx512-%s-test.py' % _n, 'avx512_%s.c' % _n)
for _n in ('f16c', 'fma', 'gather'):
    WILDCARD += both('gen-vex-%s-test.py' % _n, 'vex_%s.c' % _n)

# (generator, output, how its answers are written in the output, argv with
# ANS and OUT in place of the answers file and the output)
EXTRACTED = [
    (T + 'gen-amd64-sse-ud-test.py', X86 + 'amd64_sse_ud.c', 'want', ['test', 'ANS', 'OUT']),
    (T + 'gen-vex-ud-test.py', X86 + 'amd64_vex_ud.c', 'want', ['test', 'ANS', 'OUT']),
    (T + 'gen-vex-ud-test.py', X86 + 'i386_vex_ud.c', 'want', ['test', 'ANS', 'OUT', '--i386']),
    (T + 'gen-evex-ud-test.py', X86 + 'amd64_evex_ud.c', 'want', ['test', 'ANS', 'OUT']),
    (T + 'gen-evex-ud-test.py', X86 + 'i386_evex_ud.c', 'want', ['test', 'ANS', 'OUT', '--i386']),
    (T + 'gen-amd64-sse-float-test.py', X86 + 'amd64_sse_float.c', 'u16', ['test', 'ANS', 'OUT']),
    (T + 'gen-amd64-sse-float-test.py', X86 + 'i386_sse_float.c', 'u16',
     ['--i386', 'test', 'ANS', 'OUT']),
    (T + 'gen-x87-trans-test.py', X86 + 'x87_trans.c', 'trans', ['test', 'ANS', 'OUT']),
    (T + 'gen-x87-test.py', X86 + 'x87_kat.c', 'u16', ['test', 'ANS', 'OUT']),
    (T + 'gen-x87-test.py', X86 + 'x87_kat_unmasked.c', 'u16', ['test-unmasked', 'ANS', 'OUT']),
]


def extract_answers(kind, text):
    """The answers a generator was given, read back out of what it wrote."""
    if kind == 'want':    # static const unsigned char want[] = { 1, 0, ... };
        m = re.search(r'static const unsigned char want\[\] = \{([^}]*)\};', text)
        return '\n'.join(v.strip() for v in m.group(1).split(',') if v.strip()) + '\n'
    if kind == 'u16':     # static const uint16_t answers[] = { 0x1234, ... };
        m = re.search(r'static const uint16_t answers\[\] = \{(.*?)\};', text, re.S)
        return '\n'.join(re.findall(r'0x([0-9a-f]{4})', m.group(1))) + '\n'
    if kind == 'trans':   # {sw,tag,a0,b0,a1ull,b1ull}, one row per case
        rows = re.findall(r'^\{0x([0-9a-f]+),0x([0-9a-f]+),0x([0-9a-f]+),0x([0-9a-f]+),'
                          r'0x([0-9a-f]+)ull,0x([0-9a-f]+)ull\},$', text, re.M)
        return ''.join('x x x x x -> %s %s %s:%s %s:%s\n' % (sw, tag, a0, a1, b0, b1)
                       for sw, tag, a0, b0, a1, b1 in rows)
    raise ValueError(kind)


def run(argv, stdout=subprocess.DEVNULL):
    done = subprocess.run(argv, cwd=ROOT, stdout=stdout, stderr=subprocess.PIPE, text=True)
    if done.returncode != 0:
        raise RuntimeError('%s exited %d: %s' % (' '.join(argv), done.returncode,
                                                 done.stderr.strip()[-400:]))


def same(made, checked_in):
    with open(made, 'rb') as a, open(os.path.join(ROOT, checked_in), 'rb') as b:
        return a.read() == b.read()


def check_wildcard(gen, out_rel, extra, tmp):
    """Run gen with an answers dict that hands out numbered placeholders, then
    match the checked-in file with each placeholder standing for one number."""
    src = open(os.path.join(ROOT, gen)).read()
    if src.count('answers = {}') != 1:
        raise RuntimeError('%s no longer has one `answers = {}`' % gen)

    class Placeholders(dict):
        n = 0

        def __getitem__(self, key):
            Placeholders.n += 1
            return '@@ANSWER%d@@' % Placeholders.n

        def __bool__(self):
            return True

    out = os.path.join(tmp, 'out')
    saved = sys.argv
    sys.argv = [gen] + extra + [out]
    try:
        env = {'__name__': '__main__', '__file__': os.path.join(ROOT, gen),
               '__Placeholders': Placeholders}
        code = compile(src.replace('answers = {}', 'answers = __Placeholders()'), gen, 'exec')
        cwd = os.getcwd()
        os.chdir(ROOT)
        try:
            with contextlib.redirect_stdout(io.StringIO()):   # its "N forms"
                exec(code, env)
        finally:
            os.chdir(cwd)
    finally:
        sys.argv = saved
    # re.escape leaves @ and digits alone, so each placeholder survives it.
    pattern = re.sub(r'@@ANSWER\d+@@', '(?:0x[0-9a-fA-F]+|-?[0-9]+)', re.escape(open(out).read()))
    return re.fullmatch(pattern, open(os.path.join(ROOT, out_rel)).read(), re.S) is not None


def checks():
    """(label, function returning True, False, or a string saying why it was
    skipped)."""
    out = []

    def plain(gen, rel, extra):
        def f(tmp):
            made = os.path.join(tmp, 'out')
            run([sys.executable, gen] + extra + [made])
            return same(made, rel)
        return f
    for gen, rel, extra in PLAIN:
        out.append((rel, plain(gen, rel, extra)))

    def rvv(tmp):
        made = os.path.join(tmp, 'out')
        with open(made, 'w') as f:
            run([sys.executable, T + 'gen-rvv-gadget-test.py'], stdout=f)
        return same(made, 'tests/manual/riscv64/riscv64_rvv_gadgets.c')
    out.append(('tests/manual/riscv64/riscv64_rvv_gadgets.c', rvv))

    def stitch(tmp):
        inc, h = os.path.join(tmp, 'stitch.inc'), os.path.join(tmp, 'stitch.h')
        d = 'jit/guest-arm64/'
        run([sys.executable, T + 'gen-stitch.py', d + 'pairs.h', inc, h,
             d + 'stitch.tab', d + 'stitch-test.tab'])
        return same(inc, d + 'stitch.inc') and same(h, d + 'stitch.h')
    out.append(('jit/guest-arm64/stitch.inc and stitch.h', stitch))

    def appendices(tmp):
        run([sys.executable, 'docs/book/appendices/generate.py', tmp])
        names = [n for n in os.listdir(tmp) if n.endswith('.md')]
        return bool(names) and all(same(os.path.join(tmp, n), 'docs/book/appendices/' + n)
                                   for n in names)
    out.append(('docs/book/appendices/appendix-*.md', appendices))

    def share(tmp):
        if not os.path.isdir(os.path.join(ROOT, 'deps/zsh/Completion')):
            return 'deps/zsh is not checked out'
        run(['/bin/sh', T + 'gen-native-share-manifests.sh', tmp])
        return all(same(os.path.join(tmp, n), 'fs/' + n)
                   for n in ('aok-terminfo.manifest', 'aok-zsh-functions.manifest'))
    out.append(('fs/aok-terminfo.manifest and aok-zsh-functions.manifest', share))

    def wildcard(gen, rel, extra):
        return lambda tmp: check_wildcard(gen, rel, extra, tmp)
    for gen, rel, extra in WILDCARD:
        out.append((rel + ' (answers aside)', wildcard(gen, rel, extra)))

    def extracted(gen, rel, kind, argv):
        def f(tmp):
            ans, made = os.path.join(tmp, 'answers'), os.path.join(tmp, 'out')
            with open(ans, 'w') as a:
                a.write(extract_answers(kind, open(os.path.join(ROOT, rel)).read()))
            run([sys.executable, gen] + [ans if x == 'ANS' else made if x == 'OUT' else x
                                         for x in argv])
            return same(made, rel)
        return f
    for gen, rel, kind, argv in EXTRACTED:
        out.append((rel + ' (from its answers)', extracted(gen, rel, kind, argv)))

    def decode_vectors(tmp):
        mc = '/opt/homebrew/opt/llvm/bin/llvm-mc'
        if not os.access(mc, os.X_OK):
            return 'no Homebrew llvm-mc'
        made = os.path.join(tmp, 'out')
        with open(made, 'w') as f:
            run([sys.executable, 'tests/riscv64/gen_decode_vectors.py'], stdout=f)
        return same(made, 'tests/riscv64/decode_vectors.h')
    out.append(('tests/riscv64/decode_vectors.h', decode_vectors))

    def root_manifests(tmp):
        archives = os.path.join(ROOT, 'deps/rootfs-manifest/archives')
        made_any = False
        for md in sorted(os.listdir(os.path.join(ROOT, 'docs/root-manifests'))):
            if not md.endswith('.md'):
                continue
            tar = os.path.join(archives, md[:-3] + '.tar.xz')
            if not os.path.exists(tar):
                return 'deps/rootfs-manifest has no %s' % os.path.basename(tar)
            run([sys.executable, T + 'root-manifest.py', tar, '-o', tmp])
            if not same(os.path.join(tmp, md), 'docs/root-manifests/' + md):
                return False
            made_any = True
        return made_any
    out.append(('docs/root-manifests/*.md', root_manifests))
    return out


def main():
    args = sys.argv[1:]
    verbose = '-v' in args
    wanted = [a for a in args if a != '-v']
    stale, skipped, ran = [], [], 0
    for label, f in checks():
        if wanted and not any(w in label for w in wanted):
            continue
        tmp = tempfile.mkdtemp(prefix='check-generated.')
        try:
            result = f(tmp)
        except Exception as e:          # a generator that fails is a failure
            result = False
            label += ': ' + str(e)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        if isinstance(result, str):
            skipped.append('%s (skipped: %s)' % (label, result))
        elif result:
            ran += 1
            if verbose:
                print('fresh  ' + label)
        else:
            ran += 1
            stale.append(label)
    for s in skipped:
        print(s)
    for s in stale:
        print('STALE  ' + s)
    print('%d generated file(s) checked, %d stale, %d skipped' % (ran, len(stale), len(skipped)))
    if stale:
        print('Re-run the generator named in the file\'s header, or put its edits into the '
              'generator, so the two say the same thing.')
    return 1 if stale else 0


if __name__ == '__main__':
    sys.exit(main())
