#!/usr/bin/env python3
"""Generate the aokfs embedded-file table from a manifest.

Reads a manifest listing files to expose under /AOK/tests, reads each file's
bytes from the source directory, and emits a C include defining:

    struct aokfs_gen_file { const char *path; const char *data;
                            unsigned size; unsigned mode; };
    static const char aokfs_gen_data_N[] = "...";
    static const struct aokfs_gen_file aokfs_gen_files[] = { ... };
    #define AOKFS_GEN_FILE_COUNT (...)

The embedding is byte-exact: file content is reproduced verbatim (size is the
real byte count, not strlen). fs/aok.c consults this table so any edit to a
listed file -- or adding a new manifest line -- propagates on the next build.

The tests manifest (the one whose source directory holds setup-regressions.sh)
is also the guest suite's list of tests: its lines carry run and root columns,
checked here, and the manifest itself is served as /AOK/tests/aok-tests.manifest
for setup-regressions.sh to read.

Usage: gen-aokfs.py <manifest> <source-dir> <output.inc>
                    [dest-prefix] [symbol-suffix]
                    [--also <manifest> <source-dir> <dest-prefix>]...

Each --also group adds another manifest, read from its own source directory
and served under its own prefix, to the SAME table. /native/libs is served
that way: helix's runtime, the terminfo database and zsh's function tree come
from three places in the repository and are one nested table in fs/aok.c.
"""

import os
import re
import sys


def parse_manifest(manifest_path):
    """Return a list of (filename, mode, words) from the manifest.

    words are what follows the name and the optional octal mode: the tests
    manifest's run and root columns (check_test_list reads them). Every other
    manifest has none, and a word there is refused, so a typo cannot pass for
    a column."""
    entries = []
    with open(manifest_path, "r") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            name = parts[0]
            words = parts[1:]
            if words and re.fullmatch(r"[0-7]+", words[0]):
                mode = int(words.pop(0), 8)
            else:
                mode = 0o555 if name.endswith(".sh") else 0o444
            entries.append((name, mode, words))
    return entries


def escape_line(seg):
    """Escape one line of bytes into a C string-literal body (no quotes)."""
    out = []
    for b in seg:
        if b == 0x5C:        # backslash
            out.append("\\\\")
        elif b == 0x22:      # double quote
            out.append("\\\"")
        elif b == 0x09:      # tab
            out.append("\\t")
        elif b == 0x3F:      # question mark: `??x` would be a trigraph
            out.append("\\?")
        elif 0x20 <= b <= 0x7E:
            out.append(chr(b))
        else:
            # 3-digit octal: unambiguous (C reads at most 3 octal digits), so a
            # following literal digit cannot extend the escape.
            out.append("\\%03o" % b)
    return "".join(out)


def emit_data(data, var):
    """Emit a `static const char <var>[] = ...;` reproducing data byte-exact."""
    lines = data.split(b"\n")
    pieces = ["static const char %s[] =" % var]
    if data == b"":
        pieces.append('    "";')
        return "\n".join(pieces)
    for i, seg in enumerate(lines):
        is_last = i == len(lines) - 1
        if is_last and seg == b"":
            # File ended with a newline; the previous segment already carried
            # its trailing \n. Nothing to emit for the empty final segment.
            continue
        body = escape_line(seg)
        suffix = "" if is_last else "\\n"
        pieces.append('    "%s%s"' % (body, suffix))
    pieces[-1] += ";"
    return "\n".join(pieces)


TEST_GUESTS = ("i386", "amd64", "arm64", "riscv64", "ppc64", "x86")


def is_tests_manifest(source_dir):
    """The tests manifest is the one read from beside setup-regressions.sh."""
    return os.path.exists(os.path.join(source_dir, "setup-regressions.sh"))


def check_test_list(manifest_path, entries, source_dir):
    """Refuse a manifest whose columns the guest suite would misread.

    The tests manifest is also the suite's list of tests (setup-regressions.sh
    reads it from /AOK/tests), and the runner ignores a word it does not know.
    So a misspelt guest in run=, or a word in the wrong place, would quietly
    take a test off a list; the build is the one place that sees every line.
    Other manifests have no columns beyond the mode.

    Returns an error string, or None.
    """
    problems = []
    names = {}
    tests = is_tests_manifest(source_dir)
    for name, _mode, words in entries:
        if not tests:
            if words:
                problems.append("%s: unknown column(s) %s" % (name, " ".join(words)))
            continue
        run = None
        root = False
        for word in words:
            if word == "run":
                run = TEST_GUESTS
            elif word.startswith("run="):
                run = word[4:].split(",")
                bad = [g for g in run if g not in TEST_GUESTS]
                if bad or not word[4:]:
                    problems.append("%s: %s names no guest this suite knows "
                                    "(%s)" % (name, word, ", ".join(TEST_GUESTS)))
            elif word == "root":
                root = True
            else:
                problems.append("%s: unknown column %s" % (name, word))
        for word in sorted(set(words)):
            if words.count(word) > 1:
                problems.append("%s: %s given twice" % (name, word))
        if root and run is None:
            problems.append("%s: root without run" % name)
        if run is None:
            continue
        if not name.endswith(".c"):
            problems.append("%s: only a .c source can be run" % name)
        test = os.path.basename(name)[:-2]
        if test in names:
            problems.append("%s: test name %s is %s's already"
                            % (name, test, names[test]))
        names[test] = name
    if not problems:
        return None
    return "%s:\n%s" % (manifest_path, "".join("    %s\n" % p for p in problems))


def usage():
    sys.stderr.write(
        "usage: gen-aokfs.py <manifest> <source-dir> <output.inc> "
        "[dest-prefix] [symbol-suffix] "
        "[--also <manifest> <source-dir> <dest-prefix>]...\n")
    return 2


def main():
    args = sys.argv[1:]
    extra = []
    if "--also" in args:
        at = args.index("--also")
        rest = args[at:]
        args = args[:at]
        while rest:
            if rest[0] != "--also" or len(rest) < 4:
                return usage()
            extra.append((rest[1], rest[2], rest[3]))
            rest = rest[4:]
    if len(args) not in (3, 4, 5):
        return usage()

    manifest_path, source_dir, output_path = args[0:3]
    # dest-prefix is the directory the files are served under (default /tests).
    # symbol-suffix keeps the emitted C symbols unique so multiple generated
    # tables (e.g. tests and tools) can coexist in one translation unit.
    dest_prefix = args[3] if len(args) > 3 else "/tests"
    sym_suffix = args[4] if len(args) > 4 else ""
    groups = [(manifest_path, source_dir, dest_prefix)] + extra

    # (served-name, mode, source-file, dest-prefix) for every file in every group.
    entries = []
    for g_manifest, g_source, g_prefix in groups:
        g_entries = parse_manifest(g_manifest)
        err = check_test_list(g_manifest, g_entries, g_source)
        if err:
            sys.stderr.write(err)
            return 1
        entries.extend((name, mode, os.path.join(g_source, name), g_prefix)
                       for name, mode, _words in g_entries)
        # The suite reads its list of tests from the manifest, so the manifest
        # is served beside the tests it names.
        if is_tests_manifest(g_source):
            entries.append(("aok-tests.manifest", 0o444, g_manifest, g_prefix))

    out = []
    out.append("/* Auto-generated by tools/gen-aokfs.py from %s. Do not edit. */"
               % os.path.basename(manifest_path))
    out.append("")
    out.append("#ifndef AOKFS_GEN_FILE_STRUCT_DEFINED")
    out.append("#define AOKFS_GEN_FILE_STRUCT_DEFINED")
    out.append("struct aokfs_gen_file {")
    out.append("    const char *path;")
    out.append("    const char *data;")
    out.append("    unsigned size;")
    out.append("    unsigned mode;")
    out.append("};")
    out.append("#endif")
    out.append("")

    table = []
    for idx, (name, mode, src, g_prefix) in enumerate(entries):
        with open(src, "rb") as f:
            data = f.read()
        var = "aokfs_gen_data%s_%d" % (sym_suffix, idx)
        out.append(emit_data(data, var))
        out.append("")
        table.append('    { "%s/%s", %s, %uu, 0%ou },'
                     % (g_prefix, name, var, len(data), mode))

    out.append("static const struct aokfs_gen_file aokfs_gen_files%s[] = {"
               % sym_suffix)
    out.extend(table)
    out.append("};")
    out.append("")
    out.append("#define AOKFS_GEN_FILE_COUNT%s "
               "(sizeof(aokfs_gen_files%s) / sizeof(aokfs_gen_files%s[0]))"
               % (sym_suffix, sym_suffix, sym_suffix))
    out.append("")

    # The directories those files live in, DERIVED rather than listed.
    #
    # fs/aok.c enumerates a directory node by hand for every subdirectory it
    # serves, and says so: adding one means an enum entry plus edits in four
    # more places. That is fine for the three or four that /tools has and
    # impossible for a tree like helix's runtime, which is a couple of hundred
    # directories deep in places. So a manifest whose names contain slashes
    # gets its directories worked out here, once, from the paths themselves --
    # every proper prefix of every file, uniqued and sorted so that a parent
    # always precedes its children.
    dirs = set()
    for g_manifest, g_source, g_prefix in groups:
        g_names = [name for name, _m, _s, p in entries if p == g_prefix]
        if not g_names:
            continue   # an empty group must not conjure its prefix up
        if not (any("/" in name for name in g_names) or len(groups) > 1):
            continue
        # The destination's own components too, not just the ones inside the
        # manifest: files served at /native/libs/helix/themes need
        # /native/libs and /native/libs/helix to exist as directories, and
        # neither appears in any manifest line. fs/aok.c looks these up AFTER
        # its hand-written node table, so a prefix that is already a real node
        # -- /native, or /tests for the other manifests -- keeps winning.
        parts = [c for c in g_prefix.split("/") if c]
        for i in range(1, len(parts) + 1):
            dirs.add("/" + "/".join(parts[:i]))
    for name, _mode, _src, g_prefix in entries:
        parts = name.split("/")[:-1]
        for i in range(1, len(parts) + 1):
            dirs.add("%s/%s" % (g_prefix, "/".join(parts[:i])))
    # __unused__ because only the tables fs/aok.c actually serves nested will
    # reference this; GCC's -Wunused-const-variable would otherwise fail the
    # Linux build for the tables that do not.
    out.append("__attribute__((__unused__))")
    out.append("static const char *const aokfs_gen_dirs%s[] = {" % sym_suffix)
    for d in sorted(dirs):
        out.append('    "%s",' % d)
    if not dirs:
        # A zero-length array is not C, and an empty manifest is legal.
        out.append("    (const char *) 0,")
    out.append("};")
    out.append("")
    out.append("#define AOKFS_GEN_DIR_COUNT%s %d" % (sym_suffix, len(dirs)))
    out.append("")

    text = "\n".join(out)
    # Only rewrite if changed, to avoid needless recompiles.
    if os.path.exists(output_path):
        with open(output_path, "r") as f:
            if f.read() == text:
                return 0
    with open(output_path, "w") as f:
        f.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
