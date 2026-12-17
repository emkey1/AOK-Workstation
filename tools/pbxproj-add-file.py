#!/usr/bin/env python3
"""Add a source file to iSH-AOK.xcodeproj the way its neighbour is there.

usage: tools/pbxproj-add-file.py NEW --like EXISTING [--project PATH]

NEW and EXISTING are paths from the top of the tree, in the same directory
(app/WorkspaceViewController+Tabs.m --like app/WorkspaceViewController.m).
NEW gets a file reference of its own type in EXISTING's group, right after it,
and -- when the two have the same extension -- a build file in every build
phase EXISTING is in (the Sources of each target that compiles it, a Headers
phase), with the same settings. A header added like a .m goes into the group
only, which is what a private header needs.

The code cleanup (docs/code_cleanup_plan.md) splits the app's big files into
many; this is so each split is one command and cannot miss a target. Meson
needs no tool: a new .c is one line beside its neighbour in its directory's
meson.build, and a piece #included by one .c (the plan's way for hot code) is
in no build file.

Object ids are made from the path, so a second run with the same arguments
would make the same ids; it refuses instead, as it refuses anything it cannot
place exactly once. The file is rewritten only after every edit has been made
in memory.
"""
import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys

TYPES = {'.m': 'sourcecode.c.objc', '.h': 'sourcecode.c.h', '.c': 'sourcecode.c.c',
         '.mm': 'sourcecode.cpp.objcpp', '.S': 'sourcecode.asm', '.swift': 'sourcecode.swift'}


def die(msg):
    sys.exit('pbxproj-add-file: ' + msg)


def make_id(text, path, kind):
    h = hashlib.sha1(('AOK:%s:%s' % (path, kind)).encode()).hexdigest().upper()
    for i in range(0, len(h) - 24):
        cand = h[i:i + 24]
        if cand not in text:
            return cand
    die('could not make a unique id')


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('new')
    ap.add_argument('--like', required=True)
    ap.add_argument('--project', default='iSH-AOK.xcodeproj/project.pbxproj')
    a = ap.parse_args()
    new, like = os.path.normpath(a.new), os.path.normpath(a.like)
    if os.path.dirname(new) != os.path.dirname(like):
        die('%s and %s are not in the same directory' % (new, like))
    nb, lb = os.path.basename(new), os.path.basename(like)
    with open(a.project, encoding='utf-8') as f:
        text = f.read()
    lines = text.split('\n')

    if re.search(r'/\* %s \*/ = \{isa = PBXFileReference' % re.escape(nb), text):
        die('%s is already in the project' % nb)

    # EXISTING's file reference: exactly one.
    ref_re = re.compile(r'^(\t+)([0-9A-F]{24}) /\* %s \*/ = \{isa = PBXFileReference;(.*)\};$' % re.escape(lb))
    refs = [(i, m) for i, l in enumerate(lines) for m in [ref_re.match(l)] if m]
    if len(refs) != 1:
        die('%d file references named %s; expected one' % (len(refs), lb))
    ref_i, ref_m = refs[0]
    like_id = ref_m.group(2)
    attrs = ref_m.group(3)
    if 'path = %s;' % lb not in attrs and 'path = "%s";' % lb not in attrs:
        die('%s is referenced by a path other than its name: %s' % (lb, attrs.strip()))
    new_ext, like_ext = os.path.splitext(nb)[1], os.path.splitext(lb)[1]
    new_attrs = attrs.replace('path = %s;' % lb, 'path = %s;' % nb).replace('path = "%s";' % lb, 'path = "%s";' % nb)
    if new_ext != like_ext:
        if new_ext not in TYPES:
            die('no file type known for %s' % new_ext)
        new_attrs = re.sub(r'lastKnownFileType = [^;]+;', 'lastKnownFileType = %s;' % TYPES[new_ext], new_attrs)
    # Xcode quotes a name with anything else in it ("UIApplication+OpenURL.h");
    # an unquoted + made the whole project unreadable.
    if re.search(r'[^A-Za-z0-9_./]', nb) and 'path = "' not in new_attrs:
        new_attrs = new_attrs.replace('path = %s;' % nb, 'path = "%s";' % nb)
    new_id = make_id(text, new, 'ref')
    edits = []   # (line index to insert after, new line)
    edits.append((ref_i, '%s%s /* %s */ = {isa = PBXFileReference;%s};' % (ref_m.group(1), new_id, nb, new_attrs)))

    # The group holding EXISTING: exactly one.
    child_re = re.compile(r'^(\t+)%s /\* %s \*/,$' % (like_id, re.escape(lb)))
    kids = [(i, m) for i, l in enumerate(lines) for m in [child_re.match(l)] if m]
    if len(kids) != 1:
        die('%s is in %d groups; expected one' % (lb, len(kids)))
    edits.append((kids[0][0], '%s%s /* %s */,' % (kids[0][1].group(1), new_id, nb)))

    # Build files, only between files of the same kind.
    added = []
    if new_ext == like_ext:
        bf_re = re.compile(r'^(\t+)([0-9A-F]{24}) /\* %s in (\w+) \*/ = \{isa = PBXBuildFile; fileRef = %s /\* %s \*/;(.*)\};$'
                           % (re.escape(lb), like_id, re.escape(lb)))
        for i, l in enumerate(lines):
            m = bf_re.match(l)
            if not m:
                continue
            ind, bf_id, phase, rest = m.groups()
            nbf = make_id(text + ''.join(e[1] for e in edits), new, 'build:' + bf_id)
            edits.append((i, '%s%s /* %s in %s */ = {isa = PBXBuildFile; fileRef = %s /* %s */;%s};'
                          % (ind, nbf, nb, phase, new_id, nb, rest)))
            mem_re = re.compile(r'^(\t+)%s /\* %s in %s \*/,$' % (bf_id, re.escape(lb), phase))
            mems = [(j, mm) for j, ll in enumerate(lines) for mm in [mem_re.match(ll)] if mm]
            if len(mems) != 1:
                die('build file %s is in %d phases; expected one' % (bf_id, len(mems)))
            edits.append((mems[0][0], '%s%s /* %s in %s */,' % (mems[0][1].group(1), nbf, nb, phase)))
            added.append(phase)

    for i, line in sorted(edits, key=lambda e: e[0], reverse=True):
        lines.insert(i + 1, line)
    out = '\n'.join(lines)
    assert len(out) > len(text)
    tmp = a.project + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        f.write(out)
    # The project must still parse, or Xcode refuses the whole thing.
    if shutil.which('plutil') and subprocess.call(['plutil', '-convert', 'json', '-o', '/dev/null', tmp]) != 0:
        os.unlink(tmp)
        die('the edited project does not parse; nothing written')
    os.replace(tmp, a.project)
    print('added %s like %s: group%s' % (nb, lb, ''.join(', ' + p for p in added) or ', no build phase'))
    return 0


if __name__ == '__main__':
    sys.exit(main())
