#!/usr/bin/env python3
"""Prove that a change only moved code: compare two builds function by function.

usage:
  tools/same-code.py summarize BUILD_DIR [--list FILE] [--prefix PATH ...] > before.json
  tools/same-code.py compare before.json after.json [--show N]
  tools/same-code.py objects BUILD_DIR_A BUILD_DIR_B     (summarize both and compare)
  tools/same-code.py self-test      (moves that must pass, changes that must fail)

--list names the objects to read, one path per line, instead of every .o under
BUILD_DIR: a build directory keeps the objects of files that no longer exist.

tools/check-same-code.sh drives this: it builds two commits in the same
directory with the flags below and runs `compare`. See docs/code_cleanup_plan.md
("Method") for what a move is and why this is its proof.

WHAT IT COMPARES. Every arm64 Mach-O object (.o) under BUILD_DIR is read
directly. Each section is cut into atoms at its symbols, the way the linker
cuts it. Every NAMED atom -- a function, a gadget, a table, a static variable,
an Objective-C method -- is compared by name across all objects together, so a
function that moved to another file is still the same function. An atom is
equal when its bytes are equal and its relocations point at the same things.
Relocations are compared by what they point at, not where: a string by its
text, a constant by its bytes, an anonymous table by its contents, a named
thing by its name. So the compiler's own numbering (l_.str.12, ltmp3, the
order of strings, which object a function sits in) cannot make two equal
builds look different, and a lost inline, a changed constant, a reordered
statement or a different call all do.

WHAT IT IGNORES, and why each is safe for a move:
- Debug information, unwind tables (__DWARF, __eh_frame, __compact_unwind) and
  __llvm_addrsig: derived from the code that is compared.
- Anonymous atoms on their own (string literals, selector references, literal
  pools, and local symbols the compiler numbers per file, such as
  -[X y]_block_invoke.259 or f.cold.1): they are compared wherever something refers to them, which is the
  only way they matter. Splitting a file duplicates them per object; the linker
  merges them again.
- Block numbers. A method's blocks may be numbered _block_invoke_2 in one
  file and _block_invoke.360 in another; blocks are compared by content,
  wherever the method that makes them refers to them.
- Copies of a protocol's metadata: every object that uses a protocol emits
  its own, privately, and the linker keeps one. Compared as a set.
- Instance variable offsets and a class's instanceStart and instanceSize. They
  are the compiler's guess from the superclass ivars it can see, and the
  runtime slides them when the class is realised, so a subclass moved away
  from its superclass's @implementation runs the same. The ivars themselves
  are compared in the ivar list, and code that used a constant offset and now
  loads one is a change in the code, which is reported.
- Where a zero-initialised variable is (__bss, __common or a common symbol:
  making a static one hidden moves it), and its size beyond a multiple of 16
  bytes, which is padding the next variable decides.
- An Objective-C method moving between a class and one of its categories.
  Method names lose their "(Category)" part, and the class's methods,
  properties and protocols are compared as one set per class, over the class
  and all its categories. A method present twice (in the class and in a
  category) still counts twice, and +load or +initialize moving into or out of
  a category is reported, because the runtime treats those differently.

Summaries are cached by object content in $SAME_CODE_CACHE (default
~/.cache/aok-same-code), so a second run reads only the objects that changed.

THE BUILD MUST PIN POSITION MACROS. assert() and the lock macros record
__FILE__/__FILE_NAME__/__LINE__, and kernel/checkpoint.c and kernel/hostinfo.m
record __DATE__/__TIME__. A move changes the first three and a rebuild changes
the last two, so both builds are made with
    -Wno-builtin-macro-redefined -D__LINE__=0 -D__FILE__='"f"'
    -D__FILE_NAME__='"f"' -D__DATE__='"d"' -D__TIME__='"t"'
which changes those constants and nothing else. The check proves a change
equal in that build; the shipped build differs from it only in those values.
"""
import collections
import hashlib
import json
import os
import re
import struct
import subprocess
import sys

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
N_STAB, N_TYPE, N_EXT = 0xE0, 0x0E, 0x01
N_UNDF, N_SECT = 0x0, 0xE
N_WEAK_DEF = 0x0080
S_ZEROFILL, S_CSTRING, S_LIT4, S_LIT8, S_LIT16 = 0x1, 0x2, 0x3, 0x4, 0xE
S_GB_ZEROFILL, S_THREAD_LOCAL_ZEROFILL = 0xC, 0x12
ZEROFILL = {S_ZEROFILL, S_GB_ZEROFILL, S_THREAD_LOCAL_ZEROFILL}
R_UNSIGNED, R_SUBTRACTOR, R_ADDEND, R_POINTER_TO_GOT = 0, 1, 10, 7
R_GOT = {5, 6, 7}   # GOT_LOAD_PAGE21, GOT_LOAD_PAGEOFF12, POINTER_TO_GOT
CACHE_VERSION = b'same-code 7\n'
DATA_RELOCS = {R_UNSIGNED, R_SUBTRACTOR, R_POINTER_TO_GOT}
SKIP_SEGMENTS = {'__DWARF', '__LLVM'}
SKIP_SECTIONS = {('__TEXT', '__eh_frame'), ('__LD', '__compact_unwind'),
                 ('__DATA', '__llvm_addrsig')}
STRING_SECTIONS = {'__cstring', '__objc_methname', '__objc_methtype', '__objc_classname'}

# Compiler-made names, numbered per object or per order: identified by content.
ANON = re.compile(r'^(l|L|ltmp|_OBJC_SELECTOR_REFERENCES_|_OBJC_CLASSLIST_REFERENCES_|'
                  r'_OBJC_CLASSLIST_SUP_REFS_|_OBJC_PROTOCOL_REFERENCES_|___block_literal_global|'
                  r'__unnamed_|_\.str|_OBJC_LABEL_)')
# Local symbols the compiler numbers through the whole file (blocks, cold
# splits, outlined code): one new string elsewhere renumbers them all. A
# method's blocks are numbered _block_invoke, _block_invoke_2, ... in one file
# and may come out _block_invoke, _block_invoke.360, _block_invoke_2, ... in
# another: the number is not the block, so blocks are known by their content.
# GCC_except_table<N> is an exception table numbered by its function's place
# in the file; the tables are derived from the code, like the unwind tables.
# A static local inside a block (static const char text[] in a method's block)
# is named after the last global declared above it, not after the block:
# _kSecond_block_invoke.text. Moving that global out renames it, so it too is
# known by its content, wherever the block refers to it.
NUMBERED = re.compile(r'\.\d+$|^_?OUTLINED_FUNCTION_\d+$|_block_invoke(?:_\d+)?$|^GCC_except_table\d+$|'
                      r'_block_invoke(?:_\d+)?\.[A-Za-z_]\w*$')
CATEGORY_IN_NAME = re.compile(r'([-+]\[[A-Za-z_]\w*)\([A-Za-z_]\w*\)')
BLOCK_LEN = re.compile(r'^(_{2,3})\d+(?=[-+]\[)')
METHOD_LIST = re.compile(r'^__OBJC_\$_(?:CATEGORY_)?(INSTANCE_METHODS|CLASS_METHODS)_(\w+?)(?:_\$_\w+)?$')
PROP_LIST = re.compile(r'^__OBJC_\$_(?:CLASS_)?PROP_LIST_(\w+?)(?:_\$_\w+)?$')
PROTO_LIST = re.compile(r'^__OBJC_(?:CLASS|CATEGORY)_PROTOCOLS_\$_(\w+?)(?:_\$_\w+)?$')
CATEGORY_STRUCT = re.compile(r'^__OBJC_\$_CATEGORY_\w+_\$_\w+$')
CLASS_RO = re.compile(r'^__OBJC_(?:METACLASS|CLASS)_RO_\$_')
# A protocol's metadata is emitted, privately, by every object that uses the
# protocol, and the linker keeps one: compared as a set, like a weak symbol.
PROTOCOL_DATA = '__OBJC_$_PROTOCOL_'
PROTOCOL_DEF = re.compile(r'^__OBJC_PROTOCOL_\$_(\w+)$')
# An instance variable's offset, and a class's instanceStart and instanceSize,
# are the compiler's guess from the superclass ivars it can see; the runtime
# slides them when the class is realised (the non-fragile ABI). A subclass
# moved away from its superclass's @implementation guesses differently and runs
# the same. The ivars themselves (names, types, sizes, order) are compared in
# the class's ivar list.
IVAR_OFFSET = '_OBJC_IVAR_$_'


def norm_name(name):
    name = CATEGORY_IN_NAME.sub(r'\1', name)
    return BLOCK_LEN.sub(r'\1', name)


def norm_text(data):
    try:
        s = data.decode('utf-8')
    except UnicodeDecodeError:
        return data.hex()
    return CATEGORY_IN_NAME.sub(r'\1', s)


class Obj:
    def __init__(self, path):
        self.path = path
        self.ok = False
        with open(path, 'rb') as f:
            self.buf = f.read()
        if len(self.buf) < 32 or struct.unpack_from('<I', self.buf)[0] != MH_MAGIC_64:
            return
        _, cpu, _, _, ncmds, _, _, _ = struct.unpack_from('<IiiIIIII', self.buf)
        self.sections = []          # dicts, index = n_sect - 1
        self.syms = []
        off = 32
        symtab = None
        for _ in range(ncmds):
            cmd, size = struct.unpack_from('<II', self.buf, off)
            if cmd == LC_SEGMENT_64:
                nsects = struct.unpack_from('<I', self.buf, off + 64)[0]
                s = off + 72
                for _ in range(nsects):
                    sect = self.buf[s:s + 16].rstrip(b'\0').decode()
                    seg = self.buf[s + 16:s + 32].rstrip(b'\0').decode()
                    addr, ssize, offset, align, reloff, nreloc, flags = struct.unpack_from('<QQIIIII', self.buf, s + 32)
                    self.sections.append(dict(sect=sect, seg=seg, addr=addr, size=ssize, offset=offset,
                                              align=align, reloff=reloff, nreloc=nreloc, type=flags & 0xFF))
                    s += 80
            elif cmd == LC_SYMTAB:
                symtab = struct.unpack_from('<IIII', self.buf, off + 8)
            off += size
        if symtab:
            symoff, nsyms, stroff, strsize = symtab
            for i in range(nsyms):
                strx, ntype, nsect, desc, value = struct.unpack_from('<IBBHQ', self.buf, symoff + 16 * i)
                end = self.buf.index(b'\0', stroff + strx)
                name = self.buf[stroff + strx:end].decode('utf-8', 'replace')
                self.syms.append(dict(name=name, type=ntype, sect=nsect, value=value, desc=desc))
        self.ok = True

    def content(self, sec):
        if sec['type'] in ZEROFILL:
            return None
        return self.buf[sec['offset']:sec['offset'] + sec['size']]

    def relocs(self, sec):
        out = []
        for i in range(sec['nreloc']):
            addr, info = struct.unpack_from('<iI', self.buf, sec['reloff'] + 8 * i)
            out.append(dict(addr=addr, symnum=info & 0xFFFFFF, pcrel=(info >> 24) & 1,
                            length=(info >> 25) & 3, extern=(info >> 27) & 1, type=(info >> 28) & 0xF))
        out.sort(key=lambda r: r['addr'])   # stable: ADDEND stays before its partner
        return out


class Summary:
    def __init__(self):
        self.entities = collections.defaultdict(list)   # name -> [(hash, size, obj)]
        self.lists = collections.defaultdict(list)      # (kind, class) -> [entry]
        self.notes = []


def zerofill_body(size):
    # Zeroes: only the size matters, and a variable's size runs to where the
    # next one starts, so it includes padding its neighbours decide. Rounded up
    # to 16 bytes.
    return ('zerofill', -(-size // 16) * 16)


def zerofill_hash(size):
    """A zero-initialised variable's hash, wherever the compiler put it: __bss,
    __common, or a common symbol (a hidden tentative definition)."""
    return hashlib.blake2b(repr((('zerofill',), zerofill_body(size), [])).encode('utf-8', 'replace'),
                           digest_size=12).hexdigest()


def summarize_obj(obj, summary, root):
    secs = obj.sections
    rel = os.path.relpath(obj.path, root)
    # atoms per section: sorted starts with their names
    starts = collections.defaultdict(lambda: collections.defaultdict(list))
    weak = {s['name'] for s in obj.syms if s['desc'] & N_WEAK_DEF}
    protocols = {m.group(1) for s in obj.syms if (s['type'] & N_TYPE) == N_SECT
                 for m in [PROTOCOL_DEF.match(s['name'])] if m}
    numbered = {s['name'] for s in obj.syms
                if not s['type'] & (N_STAB | N_EXT) and NUMBERED.search(s['name'])}

    def is_anon(n):
        return bool(ANON.match(n)) or n in numbered
    for s in obj.syms:
        if s['type'] & N_STAB or (s['type'] & N_TYPE) != N_SECT or s['sect'] == 0:
            continue
        starts[s['sect'] - 1][s['value']].append(s['name'])
    atoms = {}       # sect index -> sorted list of (start, end, names)
    for i, sec in enumerate(secs):
        pts = sorted(starts[i].keys())
        lst = []
        if not pts or pts[0] > sec['addr']:
            pts = [sec['addr']] + pts
            starts[i].setdefault(sec['addr'], [])
        for k, a in enumerate(pts):
            b = pts[k + 1] if k + 1 < len(pts) else sec['addr'] + sec['size']
            lst.append((a, b, starts[i][a]))
        atoms[i] = lst
    relocs = {i: obj.relocs(sec) for i, sec in enumerate(secs)}
    memo = {}

    def atom_at(si, addr):
        lst = atoms[si]
        lo, hi = 0, len(lst) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            a, b, _ = lst[mid]
            if addr < a:
                hi = mid - 1
            elif addr >= b and not (a == b == addr):
                lo = mid + 1
            else:
                return lst[mid]
        return lst[-1] if lst and addr == lst[-1][1] else None

    def named(names):
        return [n for n in names if not is_anon(n)]

    def ident(si, addr):
        """What an address points at, independent of numbering and layout."""
        if si < 0 or si >= len(secs):
            return ('bad', si, addr)
        sec = secs[si]
        data = obj.content(sec)
        off = addr - sec['addr']
        if sec['type'] == S_CSTRING or sec['sect'] in STRING_SECTIONS:
            if data is None or not 0 <= off <= len(data):
                return ('strbad', off)
            st = data.rfind(b'\0', 0, off) + 1
            en = data.find(b'\0', off)
            en = len(data) if en < 0 else en
            return ('str', norm_text(data[st:en]), off - st)
        if sec['type'] in (S_LIT4, S_LIT8, S_LIT16):
            w = {S_LIT4: 4, S_LIT8: 8, S_LIT16: 16}[sec['type']]
            return ('lit', data[off:off + w].hex() if data else '')
        atom = atom_at(si, addr)
        if atom is None:
            return ('noatom', sec['sect'], off)
        a, b, names = atom
        nm = named(names)
        if nm:
            return ('sym', min(norm_name(n) for n in nm), addr - a)
        return ('anon', atom_hash(si, atom), addr - a)

    def target(r, addend, si, data, base):
        """Resolve one relocation to an identity."""
        if r['extern']:
            s = obj.syms[r['symnum']]
            if (s['type'] & N_TYPE) == N_SECT and s['sect']:
                if is_anon(s['name']) or r['type'] in DATA_RELOCS:
                    return ident(s['sect'] - 1, s['value'] + addend)
                return ('sym', norm_name(s['name']), addend)
            # Defined in another object: the same thing as defined in this one,
            # which is what a move does to it.
            return ('sym', norm_name(s['name']), addend)
        # non-extern: the bytes hold the target address
        if r['type'] in DATA_RELOCS and data is not None:
            w = 1 << r['length']
            fld = data[r['addr']:r['addr'] + w]
            val = int.from_bytes(fld, 'little', signed=False)
            return ident(r['symnum'] - 1, val)
        return ('sect', r['symnum'], addend)

    def atom_norm(si, atom):
        """Bytes with relocated fields cleared, plus the relocation targets."""
        sec = secs[si]
        a, b, names = atom
        data = obj.content(sec)
        if data is None:
            return zerofill_body(b - a), []
        body = bytearray(data[a - sec['addr']:b - sec['addr']])
        targets = []
        addend = 0
        pending_sub = None
        sec_off = a - sec['addr']
        for r in relocs[si]:
            ro = r['addr'] - sec_off
            if not 0 <= ro < len(body):
                continue
            if r['type'] == R_ADDEND:
                addend = r['symnum'] - (1 << 24) if r['symnum'] & 0x800000 else r['symnum']
                continue
            w = 1 << r['length']
            add = addend
            if r['type'] in DATA_RELOCS:
                fld = bytes(body[ro:ro + w])
                if r['extern']:
                    add = int.from_bytes(fld, 'little', signed=True)
                t = target(r, add, si, data, a)
                body[ro:ro + w] = b'\0' * w
            else:
                t = target(r, add, si, data, a)
            addend = 0
            if r['type'] == R_SUBTRACTOR:
                # Relative to a place inside this same atom (a relative method
                # list's entry, say): the difference names only the target.
                pending_sub = t
                if r['extern']:
                    s = obj.syms[r['symnum']]
                    if (s['type'] & N_TYPE) == N_SECT and s['sect'] - 1 == si and a <= s['value'] + add < b:
                        pending_sub = ('self',)
                continue
            if pending_sub is not None:
                t = ('diff', t, pending_sub)
                pending_sub = None
            targets.append((ro, r['type'], r['pcrel'], r['length'], t))
        # trailing alignment padding, which depends on the next atom
        pad = 0
        limit = (1 << sec['align']) - 1
        while pad < limit and pad < len(body) and body[-1 - pad] == 0 and not any(
                t[0] >= len(body) - 1 - pad for t in targets):
            pad += 1
        if pad:
            del body[len(body) - pad:]
        return bytes(body), targets

    def atom_hash(si, atom):
        key = (si, atom[0])
        if key in memo:
            return memo[key]
        memo[key] = 'cycle'
        body, targets = atom_norm(si, atom)
        # __bss and __common are both zeroes; a static zero-initialised
        # variable made hidden moves from one to the other.
        where = ('zerofill',) if secs[si]['type'] in ZEROFILL else (secs[si]['seg'], secs[si]['sect'])
        h = hashlib.blake2b(repr((where, body, targets)).encode('utf-8', 'replace'),
                            digest_size=12).hexdigest()
        memo[key] = h
        return h

    for si, sec in enumerate(secs):
        if sec['seg'] in SKIP_SEGMENTS or (sec['seg'], sec['sect']) in SKIP_SECTIONS:
            continue
        if sec['type'] == S_CSTRING or sec['sect'] in STRING_SECTIONS or sec['type'] in (S_LIT4, S_LIT8, S_LIT16):
            continue
        for atom in atoms[si]:
            a, b, names = atom
            nm = named(names)
            if not nm:
                continue
            for n in nm:
                nn = norm_name(n)
                if n.startswith(IVAR_OFFSET):
                    summary.entities[nn].append(('ivar offset, set by the runtime', b - a, rel, False, []))
                    continue
                pm = PROP_LIST.match(n)
                if n.startswith(PROTOCOL_DATA) or (pm and pm.group(1) in protocols):
                    summary.entities[nn].append((atom_hash(si, atom), b - a, rel, True, []))
                    continue
                m = METHOD_LIST.match(n) or PROP_LIST.match(n) or PROTO_LIST.match(n)
                if m:
                    body, targets = atom_norm(si, atom)
                    kind = ('methods' if METHOD_LIST.match(n) else 'props' if PROP_LIST.match(n) else 'protos')
                    cls = m.group(m.lastindex)
                    if kind == 'methods':
                        kind += '-' + m.group(1)
                    width = {'props': 2, 'protos': 1}.get(kind, 3)
                    ts = [t[4] for t in targets]
                    if len(ts) % width:
                        summary.notes.append('%s: %s has %d relocations, not a multiple of %d; compared whole'
                                             % (rel, n, len(ts), width))
                        summary.entities[nn].append((atom_hash(si, atom), b - a, rel, False, []))
                        continue
                    for k in range(0, len(ts), width):
                        entry = repr(ts[k:k + width])
                        if '_CATEGORY_' in n and ("'load'" in entry or "'initialize'" in entry):
                            entry += ' (in a category)'
                        summary.lists[(kind, cls)].append(entry)
                    continue
                if CATEGORY_STRUCT.match(n):
                    continue
                if CLASS_RO.match(n):
                    body, targets = atom_norm(si, atom)
                    targets = [t for t in targets if not (t[4][0] == 'sym' and (
                        METHOD_LIST.match(t[4][1]) or PROP_LIST.match(t[4][1]) or PROTO_LIST.match(t[4][1])))]
                    # a list that became empty leaves a null where a pointer was
                    if n.startswith('__OBJC_CLASS_RO_$_'):
                        body = body[:4] + bytes(8) + body[12:]   # instanceStart, instanceSize
                    h = hashlib.blake2b(repr((sec['seg'], sec['sect'], body, targets)).encode(),
                                        digest_size=12).hexdigest()
                    summary.entities[nn].append((h, b - a, rel, False, []))
                    continue
                body, targets = atom_norm(si, atom)
                got = sorted({t[4][1] for t in targets if t[1] in R_GOT and t[4][0] == 'sym'})
                summary.entities[nn].append((atom_hash(si, atom), b - a, rel, n in weak, got))
    # common symbols
    for s in obj.syms:
        if not s['type'] & N_STAB and (s['type'] & N_TYPE) == N_UNDF and s['type'] & N_EXT and s['value']:
            summary.entities[norm_name(s['name'])].append((zerofill_hash(s['value']), s['value'], rel, True, []))


def summarize(root, prefixes=(), listed=None):
    summary = Summary()
    count = 0
    if listed is None:
        paths = []
        for d, dirs, files in os.walk(root):
            dirs.sort()
            paths += [os.path.join(d, f) for f in sorted(files) if f.endswith('.o')]
    else:
        paths = sorted(listed)
    cache = os.environ.get('SAME_CODE_CACHE', os.path.expanduser('~/.cache/aok-same-code'))
    os.makedirs(cache, exist_ok=True)
    for p in paths:
        rel = os.path.relpath(p, root)
        if prefixes and not any(rel.startswith(x) for x in prefixes):
            continue
        # An object's summary depends only on its bytes, so it is kept by
        # content: after a move, only the objects that changed are read again.
        with open(p, 'rb') as f:
            key = hashlib.blake2b(CACHE_VERSION + f.read(), digest_size=16).hexdigest()
        cpath = os.path.join(cache, key[:2], key + '.json')
        try:
            with open(cpath) as f:
                one = json.load(f)
        except (OSError, ValueError):
            obj = Obj(p)
            if not obj.ok:
                summary.notes.append('%s: not an arm64 Mach-O object; skipped' % rel)
                continue
            part = Summary()
            summarize_obj(obj, part, os.path.dirname(p))
            one = {'entities': part.entities, 'lists': [[k[0], k[1], v] for k, v in part.lists.items()],
                   'notes': part.notes}
            os.makedirs(os.path.dirname(cpath), exist_ok=True)
            with open(cpath + '.tmp', 'w') as f:
                json.dump(one, f)
            os.replace(cpath + '.tmp', cpath)
        for name, entries in one['entities'].items():
            summary.entities[name] += [(e[0], e[1], rel, e[3], e[4]) for e in entries]
        for kind, cls, entries in one['lists']:
            summary.lists[(kind, cls)] += entries
        summary.notes += [rel + ': ' + n.split(': ', 1)[-1] for n in one['notes']]
        count += 1
    return {'objects': count,
            'entities': {k: sorted(v, key=repr) for k, v in summary.entities.items()},
            'lists': {'%s %s' % k: sorted(v) for k, v in summary.lists.items()},
            'notes': summary.notes}


def compare(a, b, show=40):
    ea, eb = a['entities'], b['entities']
    added = sorted(set(eb) - set(ea))
    removed = sorted(set(ea) - set(eb))
    changed = []
    def bodies(e):
        # A weak definition (a block's copy helper, an inline function) is
        # emitted by every object that needs it and kept once by the linker:
        # compare those as a set, everything else as a multiset.
        if all(x[3] for x in e):
            return sorted(set(x[0] for x in e))
        return sorted(x[0] for x in e)

    for k in sorted(set(ea) & set(eb)):
        if bodies(ea[k]) != bodies(eb[k]):
            changed.append(k)
    la, lb = a['lists'], b['lists']
    lchanged = []
    for k in sorted(set(la) | set(lb)):
        ca, cb = collections.Counter(la.get(k, [])), collections.Counter(lb.get(k, []))
        if ca != cb:
            lchanged.append((k, ca - cb, cb - ca))
    moved = 0
    for k in set(ea) & set(eb):
        if k not in changed and sorted(x[2] for x in ea[k]) != sorted(x[2] for x in eb[k]):
            moved += 1
    print('objects: %d before, %d after' % (a['objects'], b['objects']))
    print('named things: %d before, %d after; %d in another object file now, unchanged'
          % (len(ea), len(eb), moved))
    ok = not (added or removed or changed or lchanged)

    def where(e, k):
        return ', '.join(sorted(set('%s (%d bytes)' % (x[2], x[1]) for x in e[k])))[:200]

    for title, items, src in (('ADDED', added, eb), ('REMOVED', removed, ea)):
        if items:
            print('\n%s: %d' % (title, len(items)))
            for k in items[:show]:
                print('  %s  in %s' % (k, where(src, k)))
            if len(items) > show:
                print('  ... %d more' % (len(items) - show))
    if changed:
        print('\nCHANGED: %d' % len(changed))
        for k in changed[:show]:
            print('  %s\n      before: %s\n      after:  %s' % (k, where(ea, k), where(eb, k)))
            got_a = set(g for x in ea[k] for g in x[4])
            got_b = set(g for x in eb[k] for g in x[4])
            if got_b - got_a:
                print('      now reaches %s through the GOT, an extra load: declare it'
                      ' __attribute__((visibility("hidden"))) where the moved code sees it'
                      % ', '.join(sorted(got_b - got_a)))
        if len(changed) > show:
            print('  ... %d more' % (len(changed) - show))
    if lchanged:
        print('\nOBJECTIVE-C LISTS CHANGED: %d' % len(lchanged))
        for k, gone, new in lchanged[:show]:
            print('  %s: %d entries gone, %d new' % (k, sum(gone.values()), sum(new.values())))
            for e in list(gone)[:3]:
                print('      - %s' % e[:160])
            for e in list(new)[:3]:
                print('      + %s' % e[:160])
    for n in sorted(set(b['notes']) - set(a['notes']))[:10]:
        print('note: %s' % n)
    print('\n%s' % ('SAME CODE' if ok else 'NOT THE SAME CODE'))
    return 0 if ok else 1


SELF_TEST_C = r"""#include <assert.h>
#include <stdio.h>
static int helper(int x) { return x * 7 + 1; }
int table[4] = {1, 2, 3, 4};
const char *names[] = {"alpha", "beta"};
int f(int x) { assert(x > 0); printf("f %d\n", x); return helper(x) + table[x & 3]; }
int g(int x) { printf("g %s\n", names[x & 1]); switch (x) { case 0: return 5; case 1: return 9; case 2: return 13; case 3: return 2; case 4: return 77; default: return -1; } }
"""
SELF_TEST_HDR = """#import <Foundation/Foundation.h>
@interface Box : NSObject
@property (nonatomic) NSInteger count;
- (NSInteger)twice;
- (void)report;
@end
"""
SELF_TEST_SUPER = """#import <Foundation/Foundation.h>
@protocol Scalable <NSObject>
@property (nonatomic) double scale;
@end
@interface Base : NSOperation
@end
@interface Sub : Base <Scalable>
- (NSArray *)menu;
@end
"""
SELF_TEST_BASE_IMPL = '@implementation Base { NSInteger _a; double _b; id _c; }\n@end\n'
SELF_TEST_SUB_IMPL = ('@implementation Sub { NSInteger _n; NSString *_title; }\n@synthesize scale = _scale;\n'
                      '- (NSArray *)menu { return @[^{ NSLog(@"a %ld", (long)self->_n); }, ^{ NSLog(@"b"); },'
                      ' ^{ dispatch_async(dispatch_get_main_queue(), ^{ NSLog(@"c %@", self->_title); }); }]; }\n@end\n')
SELF_TEST_TWICE = '- (NSInteger)twice { NSAssert(self.count >= 0, @"neg"); dispatch_async(dispatch_get_main_queue(), ^{ NSLog(@"t %ld", (long)self.count); }); return self.count * 2; }\n'
SELF_TEST_REPORT = '- (void)report { NSLog(@"%s %ld", __func__, (long)BoxShared); dispatch_async(dispatch_get_main_queue(), ^{ NSLog(@"later %ld", (long)self.count); }); }\n'


ZF_USE = 'void *zf_get(void) { return zf_live; }\n'
# A static local in a block, after two globals: it is named _kSecond_block_invoke.text.
BL_GLOBALS = 'NSString *const kFirst = @"first";\nNSString *const kSecond = @"second";\n'
BL = ('#import <Foundation/Foundation.h>\n#include <stdio.h>\n' + BL_GLOBALS +
      '@interface Runner : NSObject\n+ (void)run;\n@end\n@implementation Runner\n+ (void)run {\n'
      '    dispatch_async(dispatch_get_main_queue(), ^{\n'
      '        static const char text[] = "a static local in a block";\n        puts(text);\n    });\n}\n@end\n')
ZF = ('static void *zf_live;\nstatic char zf_key;\nstatic char zf_key2;\n'
      'void zf_set(void *p) { zf_live = p; zf_key = 1; zf_key2 = 2; }\n' + ZF_USE)


def self_test():
    """The comparator's controls: moves that must pass, changes that must fail."""
    import shutil
    import tempfile
    pins = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'same-code-pins.h')
    sdk = subprocess.check_output(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], text=True).strip()
    top = tempfile.mkdtemp(prefix='same-code-test.')
    os.environ['SAME_CODE_CACHE'] = os.path.join(top, 'cache')
    C, H, TW, RP = SELF_TEST_C, SELF_TEST_HDR, SELF_TEST_TWICE, SELF_TEST_REPORT
    g_line = [l for l in C.splitlines(True) if l.startswith('int g')][0]
    helper = 'static int helper(int x) { return x * 7 + 1; }\n'
    objc_base = {'a.m': H + 'NSInteger BoxShared = 3;\n@implementation Box\n+ (void)load { BoxShared = 4; }\n' + TW + RP + '@end\n'}
    objc_class = H + 'NSInteger BoxShared = 3;\n@implementation Box\n+ (void)load { BoxShared = 4; }\n' + TW + '@end\n'
    hidden = '__attribute__((visibility("hidden"))) '
    objc_cat = H + hidden + 'extern NSInteger BoxShared;\n@implementation Box (Report)\n' + RP + '@end\n'
    cases = [
        # name, base files, changed files, expected same
        ('C: functions reordered, lines shifted', {'a.c': C},
         {'a.c': '\n/* moved */\n\n' + C.replace(g_line, '').replace('int f(', g_line + 'int f(')}, True),
        ('C: one token changed', {'a.c': C}, {'a.c': C.replace('x * 7 + 1', 'x * 7 + 2')}, False),
        ('C: function moved to another file', {'a.c': C},
         {'a.c': C.replace(g_line, ''), 'b.c': '#include <stdio.h>\n' + hidden + 'extern const char *names[];\n' + g_line}, True),
        ('C: moved, but its global is reached through the GOT', {'a.c': C},
         {'a.c': C.replace(g_line, ''), 'b.c': '#include <stdio.h>\nextern const char *names[];\n' + g_line}, False),
        ('C: static helper moved out (inlining lost)', {'a.c': C},
         {'a.c': C.replace(helper, 'int helper(int x);\n'), 'h.c': helper.replace('static ', '')}, False),
        ('C: zeroed static made hidden, used from another file', {'a.c': ZF},
         {'a.c': ZF.replace('static void *zf_live;', hidden + 'void *zf_live;').replace(ZF_USE, ''),
          'b.c': hidden + 'extern void *zf_live;\n' + ZF_USE}, True),
        ('C: zeroed static given a value', {'a.c': ZF},
         {'a.c': ZF.replace('static void *zf_live;', 'static void *zf_live = (void *)1;')}, False),
        ('ObjC: method moved into a category in another file', objc_base,
         {'a.m': objc_class, 'b.m': objc_cat}, True),
        ('ObjC: +load moved into the category', objc_base,
         {'a.m': objc_class.replace('+ (void)load { BoxShared = 4; }\n', ''),
          'b.m': objc_cat.replace('(Report)\n', '(Report)\n+ (void)load { BoxShared = 4; }\n')}, False),
        ('ObjC: method in the class and copied into a category', objc_base,
         {'a.m': objc_base['a.m'], 'b.m': objc_cat}, False),
        ('ObjC: subclass moved away from its superclass', {'a.m': SELF_TEST_SUPER + SELF_TEST_BASE_IMPL + SELF_TEST_SUB_IMPL},
         {'a.m': SELF_TEST_SUPER + SELF_TEST_BASE_IMPL, 'b.m': SELF_TEST_SUPER + SELF_TEST_SUB_IMPL}, True),
        ('ObjC: moved subclass loses its constant ivar offsets',
         {'a.m': SELF_TEST_SUPER.replace(': NSOperation', ': NSObject') + SELF_TEST_BASE_IMPL + SELF_TEST_SUB_IMPL},
         {'a.m': SELF_TEST_SUPER.replace(': NSOperation', ': NSObject') + SELF_TEST_BASE_IMPL,
          'b.m': SELF_TEST_SUPER.replace(': NSOperation', ': NSObject') + SELF_TEST_SUB_IMPL}, False),
        ('ObjC: moved subclass with an ivar type changed', {'a.m': SELF_TEST_SUPER + SELF_TEST_BASE_IMPL + SELF_TEST_SUB_IMPL},
         {'a.m': SELF_TEST_SUPER + SELF_TEST_BASE_IMPL,
          'b.m': SELF_TEST_SUPER + SELF_TEST_SUB_IMPL.replace('NSInteger _n;', 'int _n;')}, False),
        ('ObjC: one block changed in a moved method', {'a.m': SELF_TEST_SUPER + SELF_TEST_BASE_IMPL + SELF_TEST_SUB_IMPL},
         {'a.m': SELF_TEST_SUPER + SELF_TEST_BASE_IMPL,
          'b.m': SELF_TEST_SUPER + SELF_TEST_SUB_IMPL.replace('@"b"', '@"B"')}, False),
        ('ObjC: global above a block moved out (its static renamed)', {'a.m': BL},
         {'a.m': BL.replace('NSString *const kSecond = @"second";\n', ''),
          'b.m': '#import <Foundation/Foundation.h>\nNSString *const kSecond = @"second";\n'}, True),
        ('ObjC: a block\'s static local changed', {'a.m': BL},
         {'a.m': BL.replace('a static local in a block', 'a static local in a black')}, False),
        ('ObjC: one token changed in a moved method', objc_base,
         {'a.m': objc_class, 'b.m': objc_cat.replace('later %ld', 'later: %ld')}, False),
    ]
    failed = 0
    try:
        for i, (name, base, new, want) in enumerate(cases):
            dirs = []
            for tag, files in (('a', base), ('b', new)):
                d = os.path.join(top, '%d%s' % (i, tag))
                os.makedirs(d)
                for fn, text in files.items():
                    with open(os.path.join(d, fn), 'w') as f:
                        f.write(text)
                    subprocess.check_call(['xcrun', 'clang', '-target', 'arm64-apple-ios16.0', '-isysroot', sdk,
                                           '-O2', '-g', '-fobjc-arc', '-w', '-include', pins, '-c',
                                           os.path.join(d, fn), '-o', os.path.join(d, fn + '.o')])
                dirs.append(d)
            import io
            import contextlib
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                got = compare(summarize(dirs[0]), summarize(dirs[1])) == 0
            ok = got == want
            failed += not ok
            print('%s  %-55s expected %-9s got %s' % ('ok  ' if ok else 'FAIL', name,
                                                       'same' if want else 'different', 'same' if got else 'different'))
    finally:
        shutil.rmtree(top)
    print('self-test: %s' % ('passed' if not failed else '%d FAILED' % failed))
    return 1 if failed else 0


def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        return 2
    cmd = args.pop(0)
    if cmd == 'summarize':
        prefixes = []
        root = None
        listed = None
        while args:
            x = args.pop(0)
            if x == '--prefix':
                prefixes.append(args.pop(0))
            elif x == '--list':
                listed = [l.strip() for l in open(args.pop(0)) if l.strip()]
            else:
                root = x
        json.dump(summarize(root, prefixes, listed), sys.stdout)
        return 0
    if cmd == 'compare':
        show = 40
        if '--show' in args:
            i = args.index('--show')
            show = int(args[i + 1])
            del args[i:i + 2]
        a, b = (json.load(open(p)) for p in args[:2])
        return compare(a, b, show)
    if cmd == 'self-test':
        return self_test()
    if cmd == 'objects':
        return compare(summarize(args[0]), summarize(args[1]))
    print(__doc__)
    return 2


if __name__ == '__main__':
    sys.exit(main())
