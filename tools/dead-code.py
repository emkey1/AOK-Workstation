#!/usr/bin/env python3
"""List AOK's own code that no link keeps: the start of the cleanup's sweep.

usage: tools/dead-code.py REPO MAP [MAP ...] > report.txt

Each MAP is a linker map made with -dead_strip (Xcode: LD_GENERATE_MAP_FILE=YES;
the command line: -Wl,-dead_strip -Wl,-map,FILE). Pass every product that
links our code -- the app, the File Provider, the command-line ish -- because
code one of them drops another may keep. docs/code_cleanup_plan.md (Phase 0)
has the commands that made the maps it quotes.

A function is reported when some map lists it as dead-stripped and no map
keeps it. A source file is reported when it belongs to the tree (not deps/),
is a .c, .m or .S that one of the maps names an object for in some other
build, and no map loaded its object at all -- or, with --all-sources, when no
map names it at all.

This is a list of candidates, not of deletions. Deleting needs what the plan
says (C. A deletion): a search by name, text and selector, and the other
configurations still building. Code reached only through an environment
variable is not dead, and neither is code only another guest_archs setting or
an x86 host builds.
"""
import collections
import os
import re
import subprocess
import sys

OBJ_LINE = re.compile(r'^\[\s*(\d+)\] (.*)$')
SYM_LINE = re.compile(r'^(0x[0-9A-Fa-f]+|<<dead>>)\t(0x[0-9A-Fa-f]+)\t\[\s*(\d+)\] (.*)$')
NOT_CODE = re.compile(r'^(literal string|anon|__OBJC_|_OBJC_|l_|L|ltmp|___block_descriptor|'
                      r'___copy_helper|___destroy_helper|__unnamed|CSWTCH|GCC_except|non-lazy|'
                      r'objc-cat-list|__swift|_\$s|___swift)')


def own_sources(repo):
    out = subprocess.check_output(['git', '-C', repo, 'ls-files', '*.c', '*.m', '*.S'], text=True)
    return [p for p in out.split() if not p.startswith('deps/')]


def object_key(path):
    """An object's file name, whichever form the map gives: a path, or an
    archive member as lib.a[12](member.o)."""
    m = re.search(r'\(([^()]+\.o)\)$', path)
    return m.group(1) if m else os.path.basename(path)


def parse(path):
    objs = {}
    live = collections.defaultdict(set)
    dead = collections.defaultdict(dict)
    section = None
    with open(path, errors='replace') as f:
        for line in f:
            line = line.rstrip('\n')
            if line.startswith('# Object files:'):
                section = 'objs'
                continue
            if line.startswith('# Sections:'):
                section = None
                continue
            if line.startswith('# Symbols:') or line.startswith('# Dead Stripped Symbols:'):
                section = 'syms'
                continue
            if section == 'objs':
                m = OBJ_LINE.match(line)
                if m:
                    objs[int(m.group(1))] = m.group(2)
            elif section == 'syms':
                m = SYM_LINE.match(line)
                if not m:
                    continue
                addr, size, idx, name = m.groups()
                if NOT_CODE.match(name):
                    continue
                key = object_key(objs.get(int(idx), '?'))
                if addr == '<<dead>>':
                    dead[key][name] = int(size, 16)
                else:
                    live[key].add(name)
    return {object_key(p) for p in objs.values()}, live, dead


def main():
    args = sys.argv[1:]
    all_sources = '--all-sources' in args
    args = [a for a in args if a != '--all-sources']
    if len(args) < 2:
        print(__doc__)
        return 2
    repo, maps = args[0], args[1:]
    sources = own_sources(repo)
    # object name -> source: meson flattens the path (kernel_calls.c.o), Xcode
    # keeps the base name (TerminalViewController.o).
    by_obj = {}
    for s in sources:
        by_obj[s.replace('/', '_') + '.o'] = s
        by_obj.setdefault(os.path.splitext(os.path.basename(s))[0] + '.o', s)
    loaded = set()
    live = collections.defaultdict(set)
    dead = collections.defaultdict(dict)
    for m in maps:
        objs, lv, dd = parse(m)
        loaded |= objs
        for k, v in lv.items():
            live[k] |= v
        for k, v in dd.items():
            dead[k].update(v)
    # A name kept anywhere is kept: static functions are matched per object,
    # anything else by name alone, since the products differ in what file
    # supplies it.
    live_anywhere = set().union(*live.values()) if live else set()
    report = collections.defaultdict(list)
    for obj, names in dead.items():
        src = by_obj.get(obj)
        if not src:
            continue
        for name, size in names.items():
            if name in live[obj] or name in live_anywhere:
                continue
            report[src].append((size, name))
    total = sum(s for v in report.values() for s, _ in v)
    count = sum(len(v) for v in report.values())
    print('Functions no link keeps: %d, %d bytes, in %d files.' % (count, total, len(report)))
    print('Maps: %s\n' % ', '.join(maps))
    for src, items in sorted(report.items(), key=lambda kv: -sum(s for s, _ in kv[1])):
        print('%s  (%d bytes)' % (src, sum(s for s, _ in items)))
        for size, name in sorted(items, reverse=True):
            print('  %7d  %s' % (size, name))
    unloaded = []
    for s in sources:
        names = {s.replace('/', '_') + '.o', os.path.splitext(os.path.basename(s))[0] + '.o'}
        if not names & loaded:
            unloaded.append(s)
    if unloaded:
        print('\nOwn sources no map loads (%s):' % ('every one' if all_sources else
              'many are tests, tools or other hosts; check each'))
        for s in unloaded:
            print('  ' + s)
    return 0


if __name__ == '__main__':
    sys.exit(main())
