project('ish', 'c',
    default_options: ['default_library=static', 'c_std=gnu11', 'warning_level=2'])
cc = meson.get_compiler('c')

if cc.get_id() == 'clang'
    add_project_arguments('-Wimplicit-fallthrough', '-Wtautological-constant-in-range-compare', language: 'c')
    # Errors, not warnings. Both of these fired on kernel/native.c's registry
    # for weeks and were printed by every single build -- a positional
    # initializer had put a function pointer into a bool and a string literal
    # into a function pointer, so native zsh ran setuid-root and a checkpoint
    # CALLED the string. Nothing about that is a style question, and a warning
    # in a log nobody greps for is the same as no warning at all.
    #
    # clang only, deliberately: the vendored trees carry '-w' in their own
    # c_args, which comes after these and wins, and GCC on the Linux CI is a
    # different compiler with a different idea of what these catch.
    add_project_arguments('-Werror=incompatible-pointer-types',
                          '-Werror=pointer-bool-conversion', language: 'c')
endif

if get_option('b_sanitize').split(',').contains('undefined')
    add_project_arguments('-fno-sanitize=alignment', language: 'c')
endif

log_on = get_option('log').split()
log_off = get_option('nolog').split()
foreach channel : log_on + log_off
    if log_on.contains(channel)
        add_project_arguments('-DDEBUG_' + channel + '=1', language: 'c')
    else
        add_project_arguments('-DDEBUG_' + channel + '=0', language: 'c')
    endif
endforeach
# glibc hides a good deal behind feature-test macros that Darwin exposes anyway
# -- off64_t and the cookie_io typedefs, RUN_LVL in <utmpx.h>, and more. Darwin
# ignores the macro, so it is set for everyone rather than gated.
add_project_arguments('-D_GNU_SOURCE', language: 'c')
add_project_arguments('-DLOG_HANDLER_' + get_option('log_handler').to_upper() + '=1', language: 'c')
add_project_arguments('-DENGINE_' + get_option('engine').to_upper() + '=1', language: 'c')

if get_option('no_crlf')
    add_project_arguments('-DNO_CRLF', language: 'c')
endif

add_project_arguments('-Wno-switch', language: 'c')

# Whether the deps/bash submodule is populated, decided HERE rather than beside
# the bash target further down: kernel/native.c's registry needs the answer as a
# define, and add_project_arguments has to run before any target is declared.
#
# A weak symbol would keep this local to one file and was tried first. It does
# not work: ld64 will not leave an unresolved REFERENCE in a static initializer,
# weak_import included, so a build without deps/bash failed to link on the table
# entry itself.
fs_early = import('fs')
bash_opt = get_option('native_bash')
bash_present = fs_early.exists('deps/bash/shell.c')
if bash_opt.disabled()
    # Not merely unregistered: libbash never gets built, so link_whole below
    # folds nothing in. See meson_options.txt for why that distinction matters.
    have_bash = false
elif bash_opt.enabled() and not bash_present
    error('-Dnative_bash=enabled but deps/bash is not checked out. Either:\n' +
          '    git submodule update --init deps/bash\n' +
          '  or build without it: -Dnative_bash=disabled')
else
    have_bash = bash_present
endif
if have_bash
    # Populated but STALE is the case worth catching by name. A pull that moves
    # the submodule pointer does not move the submodule, so deps/bash can be a
    # bash without the sources AOK's build lists -- and the error that produced
    # was `File deps/bash/aok_fork.c does not exist`, which says nothing about
    # what to do. Checked here so the whole configure stops with the command.
    if not fs_early.exists('deps/bash/aok_fork.c')
        error('deps/bash is checked out at an older commit than this build ' +
              'expects (aok_fork.c is missing). Update it with:\n' +
              '    git submodule update --init deps/bash')
    endif
    add_project_arguments('-DISH_NATIVE_BASH=1', language: 'c')
endif

# The same question for zsh, and the same reason it is answered here: the
# registry in kernel/native.c needs it as a define before any target exists.
#
# deps/zsh is a CONFIGURED tree rather than a pristine checkout, and that is
# what the test looks for. zsh generates a great deal of its own source --
# config.h, Src/signames.c, every module's .mdh and .epro, Src/bltinmods.list
# -- and this build compiles those generated files rather than reproducing
# zsh's mkmakemod.sh in meson. So the marker is config.h, not a .c: a tree
# someone unpacked but never configured would otherwise fail much later with a
# missing "../config.h" from inside a generated header.
zsh_opt = get_option('native_zsh')
zsh_present = fs_early.exists('deps/zsh/config.h') and fs_early.exists('deps/zsh/Src/bltinmods.list')
if zsh_opt.disabled()
    have_zsh = false
elif zsh_opt.enabled() and not zsh_present
    error('-Dnative_zsh=enabled but deps/zsh is not a configured zsh tree.\n' +
          '  It is a submodule now, and the generated sources are committed in\n' +
          '  it, so there is nothing to configure -- just check it out:\n' +
          '    git submodule update --init deps/zsh\n' +
          '  To re-generate them instead (a new zsh, or different options):\n' +
          '    cd deps/zsh && ../../tools/configure-zsh.sh && make prep\n' +
          '  Or build without zsh: -Dnative_zsh=disabled')
else
    have_zsh = zsh_present
endif
if have_zsh
    add_project_arguments('-DISH_NATIVE_ZSH=1', language: 'c')
endif

# Said out loud at configure time, because the consequence is a licensing one
# and the alternative is finding out from an App Store takedown. OpenSSH and
# libarchive are BSD, liblzma public domain, and AOK-Workstation's own GPL is what
# LICENSE.IOS covers. smallclue was MIT until 2026-11-04 and is Apache-2.0
# from there on, which is one-way compatible with the GPLv3 this app is under;
# its section 4(d) asks that its NOTICE travel with it, and deps/smallclue's
# NOTICE also records that libgit2 -- compiled in on Apple hosts for the git
# applet, see have_libgit2 below -- is GPLv2 with a linking exception. So the
# binary does carry GPL other than AOK's own, and the written offer on the
# Legal screen is what covers it.
summary({'native bash': have_bash ? 'yes -- binary contains GPLv3 (bash, readline)'
                                  : 'no -- no GPLv3; libgit2 is GPLv2 + linking exception'},
        section: 'Licensing')
# zsh is in the OTHER column and says so, because "another shell compiled in"
# reads like the same licensing question and is not: zsh's licence is
# permissive, and the only GPL files in its tree are three completion SCRIPTS
# that nothing here compiles or installs.
summary({'native zsh': have_zsh ? 'yes -- permissive (zsh LICENCE), no GPL compiled'
                                : 'no'},
        section: 'Licensing')

# dash, and the one thing about it that has to be checked rather than trusted.
#
# dash is BSD-3-Clause except src/mksignames.c, which is GPL-2+ and whose
# OUTPUT is linked -- Debian's own copyright file says so in as many words. The
# vendored tree (deps/dash, emkey1/dash) has that file REMOVED and replaced by
# src/aok_mksignames.c under dash's own licence.
#
# THE GUARD BELOW IS THE POINT. Removing a file from a fork is not durable on
# its own: a merge from Debian restores it silently, the build picks it up
# through the same HELPERS rule, and the binary quietly carries GPL-derived
# content again with nothing in the log to say so. Configure fails instead.
dash_dir = 'deps/dash'
# Like deps/zsh, this must be a PREPARED tree rather than a pristine checkout:
# dash generates five of the objects it links (builtins, init, nodes, signames,
# syntax) from its own helpers, and meson does not reimplement that. The marker
# is a generated file, so a checkout that has never been built fails the test.
#   cd deps/dash && ../../tools/configure-dash.sh
# Configure only: the generated sources are committed, and dash's own `make`
# fails from a clean checkout (see tools/configure-dash.sh).
dash_opt = get_option('native_dash')
dash_prepared = fs_early.exists(dash_dir / 'src/signames.c') and fs_early.exists(dash_dir / 'config.h')
dash_present = fs_early.exists(dash_dir / 'src/aok_mksignames.c')
if fs_early.exists(dash_dir / 'src/mksignames.c')
    error('deps/dash/src/mksignames.c is present.\n' +
          '  That file is GPL-2+ (it is bash\'s) and its generated output is\n' +
          '  LINKED into the binary, which is exactly what AOK-Workstation removed it to\n' +
          '  avoid -- see README.md, "Native bash and licensing".\n' +
          '  It has almost certainly come back through a merge from Debian.\n' +
          '  Remove it again; src/aok_mksignames.c replaces it.')
endif
if dash_opt.disabled()
    have_dash = false
elif dash_opt.enabled() and not dash_prepared
    error('-Dnative_dash=enabled but deps/dash is not a prepared dash tree.\n' +
          '  Its generated sources are committed but config.h is not; configure it once:\n' +
          '    git submodule update --init deps/dash\n' +
          '    cd deps/dash && ../../tools/configure-dash.sh\n' +
          '  Or build without dash: -Dnative_dash=disabled')
else
    have_dash = dash_prepared
endif
if have_dash
    add_project_arguments('-DISH_NATIVE_DASH=1', language: 'c')
endif
# Spelled out rather than nested, because meson forbids a nested ternary.
if have_dash
    dash_summary = 'yes -- permissive (BSD-3-Clause), GPL generator removed'
elif dash_present
    dash_summary = 'no -- tree present but not prepared (see tools/configure-dash.sh)'
else
    dash_summary = 'no'
endif
summary({'native dash': dash_summary}, section: 'Licensing')

# Resolved here (rather than next to the gadget source lists below) because
# it also drives a project-wide define, and add_project_arguments must run
# before any target is declared. The arm64-GUEST gadgets
# (jit/guest-arm64/*.S) are literal AArch64 assembly, only built when the
# HOST gadget set is aarch64 — ISH_JIT_ARM64_GUEST tells the C side
# (jit/gen.c) whether those gadget symbols exist, so non-aarch64 hosts
# (e.g. the x86_64 CLI test build) compile a clean unsupported stub instead
# of failing to link.
jit_cpu_family = get_option('jit_cpu_family')
if jit_cpu_family == ''
    jit_cpu_family = host_machine.cpu_family()
endif

# Guest architecture selection. Default is every supported guest; each can be
# disabled with e.g. -Dguest_archs=i386,amd64. At least one must remain. The
# ISH_GUEST_* defines gate ELF detection (kernel/exec.c) so a disabled arch's
# binaries fail exec with ENOEXEC. For arm64 (and future guest-gadget arches)
# disabling also drops the engine sources; the i386/amd64 translation units
# stay compiled regardless because the x86 decoder template, the host gadget
# sets, and jit/gen.c are interwoven (gadgets-*/[control,math].S call
# amd64_jit_* helpers from emu/amd64_interp.c) — for those two the option is
# a functional gate, not yet a size optimization.
guest_archs = get_option('guest_archs')
if guest_archs.length() == 0
    error('guest_archs must enable at least one guest architecture (i386, amd64, arm64, riscv64, ppc64)')
endif
foreach garch : ['i386', 'amd64', 'arm64', 'riscv64', 'ppc64']
    add_project_arguments('-DISH_GUEST_' + garch.to_upper() + '=' + (guest_archs.contains(garch) ? '1' : '0'), language: 'c')
endforeach

# Which instruction sequence the arm64-guest gadget dispatcher uses to load the
# next gadget pointer. This exists because the right answer is host-generation
# dependent and the difference is large: for the x86 gadgets, ldar measured 4.3%
# FASTER on Apple Silicon and 2.04x SLOWER on an A9 (ARMv8.0) -- see the warning
# in jit/gadgets-aarch64/gadgets.h and commits 861da1d1 / 95140ab7. The arm64
# guest still dispatches through ldar, so it may be paying that same penalty on
# ARMv8.0 hardware; this switch is how that gets A/B'd on a device without
# hand-patching a header. Default 'ldar' keeps existing behaviour.
add_project_arguments('-DISH_ARM64_GRET_' + get_option('arm64_gret').to_upper() + '=1', language: 'c')

if jit_cpu_family == 'aarch64' and guest_archs.contains('arm64')
    add_project_arguments('-DISH_JIT_ARM64_GUEST=1', language: 'c')
elif guest_archs.contains('arm64')
    warning('arm64 guest enabled but host gadget set is ' + jit_cpu_family
            + ': the arm64 engine is aarch64-host-only, arm64 binaries will not run')
endif

if jit_cpu_family == 'aarch64' and guest_archs.contains('riscv64')
    add_project_arguments('-DISH_JIT_RISCV64_GUEST=1', language: 'c')
elif guest_archs.contains('riscv64')
    warning('riscv64 guest enabled but host gadget set is ' + jit_cpu_family
            + ': the riscv64 engine is aarch64-host-only, riscv64 binaries will not run')
endif

if jit_cpu_family == 'aarch64' and guest_archs.contains('ppc64')
    add_project_arguments('-DISH_JIT_PPC64_GUEST=1', language: 'c')
elif guest_archs.contains('ppc64')
    warning('ppc64 guest enabled but host gadget set is ' + jit_cpu_family
            + ': the ppc64 engine is aarch64-host-only, ppc64 binaries will not run')
endif

includes = [include_directories('.')]

threads = dependency('threads')
librt = cc.find_library('rt', required: false)
libm = cc.find_library('m', required: false)
libdl = cc.find_library('dl', required: false)
# gcc/glibc on x86_64 lower the aarch64-guest CASP 128-bit compare-and-swap
# (emu/tlb.c's arm64_casp) to a __atomic_compare_exchange_16 libcall rather
# than inlining it, which needs -latomic. Apple clang always inlines it, so
# this is a no-op there.
libatomic = cc.find_library('atomic', required: false)
sqlite3 = cc.find_library('sqlite3')
# zlib, for SmallCLUE's tar and gzip. Public on macOS AND iOS -- both SDKs ship
# zlib.h and libz.tbd -- so unlike a vendored library this costs nothing but the
# link. required: false so a host without it still builds, with tar and gzip
# excluded exactly as they were before.
zlib = cc.find_library('z', required: false, has_headers: ['zlib.h'])

# libcompression: Apple's in-OS compressor (LZ4, LZFSE, ZLIB). Public on macOS
# 10.11+ and iOS 9+, so like zlib above this costs nothing but the link -- no
# vendored code, nothing to keep up to date. Used by kernel/memcomp.c, the
# phase-0 measurement for guest-memory compression. required: false so a host
# without it still builds; memcomp_available() then reports no compressor and
# the /proc surface says so rather than lying.
libcompression = cc.find_library('compression', required: false, has_headers: ['compression.h'])
if libcompression.found()
    add_project_arguments('-DISH_HAVE_LIBCOMPRESSION=1', language: 'c')
endif
if zlib.found()
    # kernel/smallclue_glue.c defines tar/gzip/gunzip/zcat stubs when this is
    # absent. add_project_arguments has to run before any target is declared,
    # which is why it is here rather than beside the applet list below.
    add_project_arguments('-DISH_HAVE_ZLIB=1', language: 'c')
endif

# curl, wget and `md <url>` need libcurl, which the iOS SDK does not have in
# any form -- no header, no tbd. deps/smallclue-shim/curl/curl.h supplies the
# slice of the easy API SmallCLUE uses on top of NSURLSession, which needs an
# Objective-C compiler. add_languages must run before any target is declared.
#
# required: false so that a toolchain without one still builds, with curl and
# wget refusing honestly as they do today. Apple-only for the obvious reason:
# elsewhere there is no Foundation to implement it with.
# A Rust program compiled into the binary, reached the only way a foreign
# toolchain can be: by rewriting its libc imports onto the shim.
#
# kernel/native_libc.h redirects libc by #define, which reaches only the
# translation units AOK compiles. Rust's std is not one of them, so its
# open()/read() bind to the host at link time and would resolve against iOS.
# tools/gen-nlibc-renames.py reads the header and emits the objcopy flags that
# rewrite exactly the set it redirects -- generated rather than listed so the
# two cannot drift.
#
# Not the linker's -alias, which was the first thing that worked and is wrong:
# an alias is global, so it would redirect AOK's OWN calls too, and the kernel
# must reach the real host open(). Rewriting one archive is the scoped version.
#
# required: false throughout -- a machine without a Rust toolchain builds
# everything else exactly as before.
#
# rustup's cargo in cargo_home comes before PATH's. xcode-meson.sh puts
# /opt/homebrew/bin on PATH, so with PATH first a Mac that also had Homebrew's
# rust (MBP5) built the crate with that cargo, which cannot have the iOS std
# ("could not compile aok_native"). Only rustup adds the iOS targets.
cargo = find_program(join_paths(get_option('cargo_home'), 'bin', 'cargo'), 'cargo', required: false)
llvm_objcopy = find_program('llvm-objcopy', '/opt/homebrew/opt/llvm/bin/llvm-objcopy',
                            '/usr/local/opt/llvm/bin/llvm-objcopy', required: false)
have_rust_native = false
# Declared out here because the -D that turns on the registry entry is decided
# outside the block that sets it, and meson has no notion of an unset variable.
have_helix = false
if get_option('native_rust') != 'disabled'
    if cargo.found() and llvm_objcopy.found() and host_machine.system() in ['darwin', 'ios']
        have_rust_native = true
    elif get_option('native_rust') == 'enabled'
        error('native_rust=enabled but cargo or llvm-objcopy is missing')
    elif get_option('native_helix').enabled()
        error('native_helix needs the Rust toolchain: cargo and llvm-objcopy')
    endif
endif
if have_rust_native
    # The crate patches tokio and signal-hook-registry to the AOK forks
    # (deps/rust-native/Cargo.toml, [patch.crates-io]); cargo would say so
    # itself, but a configure-time error names the fix.
    if not fs_early.exists('deps/tokio/tokio/Cargo.toml') or \
       not fs_early.exists('deps/signal-hook/signal-hook-registry/Cargo.toml')
        error('native_rust: the tokio/signal-hook forks are empty -- ' +
              'git submodule update --init deps/tokio deps/signal-hook')
    endif
endif

# Decided here rather than beside the crate that builds it, because the
# /AOK/native/libs table is generated a long way above that and has to know
# whether helix's runtime is going in.
if get_option('native_helix').enabled()
    if not have_rust_native
        error('native_helix needs the Rust toolchain: cargo and llvm-objcopy')
    endif
    # fs_early, not fs_mod: this runs before the latter is imported, and it
    # has to run here because the /AOK/native/libs table is generated further
    # down and needs to know whether helix's runtime is going in.
    if not fs_early.exists('deps/helix/helix-term/Cargo.toml')
        error('native_helix: deps/helix is empty -- git submodule update --init deps/helix')
    endif
    have_helix = true
endif

have_curl_shim = false
if host_machine.system() in ['darwin', 'ios']
    have_curl_shim = add_languages('objc', required: false, native: false)
endif
if not have_curl_shim and host_machine.system() in ['darwin', 'ios']
    warning('no Objective-C compiler -- curl and wget will be stubs')
endif
dependencies = [librt, libm, libdl, libatomic, threads, sqlite3, libcompression]
if zlib.found()
    dependencies += zlib
endif
if have_curl_shim
    dependencies += dependency('foundation')
endif

# zsh needs tgetent/tgetstr/tgoto/tputs and, unlike bash, does not bundle a
# termcap of its own. This USED to add -ltermcap (or -lcurses) here, and that
# was the bug kernel/native_termcap.c exists to fix: the system library reads
# the HOST's terminfo database, so on a device -- which has none -- ZLE got no
# capabilities and could not move the cursor. The shim answers those six names
# from the GUEST's database now, so the system library is not merely
# unnecessary, it is the wrong answer. It also takes away the reason the app
# build could not have zsh: the Xcode project links the meson archives by name
# and would have had to grow a libcurses of its own, and there is nothing left
# for it to link (the iOS SDK ships the .tbd stubs but no curses.h/term.h,
# which is also why deps/zsh is configured termcap-only).
if have_zsh
    # iconv, which zsh uses for two things: converting a filename that is
    # not valid in the current charset (Src/utils.c zreaddir) and turning a
    # \u escape into the locale's encoding (ucs4tomb). Darwin and iOS both
    # ship libiconv, so this is a link-line entry rather than a port. The
    # alternative was configuring zsh without it, which silently changes what
    # $'é' produces -- not a thing to decide by omission.
    #
    # Where it LIVES is not the same question as whether it is there. Darwin and
    # iOS ship it as a separate libiconv, which is what this originally assumed;
    # glibc and musl put iconv_open inside libc itself and have no -liconv to
    # link at all. Asking only the first question broke every Linux CI build
    # from e06c2aa5 until this commit -- `ld: cannot find -liconv' -- while the
    # mac job went on passing, because on the mac the assumption was true.
    iconv_lib = cc.find_library('iconv', required: false)
    if iconv_lib.found()
        dependencies += iconv_lib
    elif not cc.has_function('iconv_open', prefix: '#include <iconv.h>')
        error('zsh needs iconv: no libiconv, and no iconv_open in libc either')
    endif
endif

subdir('vdso') # ish depends on the vdso

offsets = custom_target('offsets',
    output: 'cpu-offsets.h', input: 'jit/offsets.c', depfile: 'cpu-offsets.h.d',
    command: [find_program('tools/staticdefine.sh'), '@OUTDIR@/compile_commands.json', '@INPUT@', '@OUTPUT@', '@DEPFILE@'])

# Generate the embedded /AOK/tests table (consumed by fs/aok.c) from the curated
# fs/aok-tests.manifest, so the regression sources under tests/manual/ ship in
# /AOK/tests automatically. Editing a listed test, or adding a manifest line,
# propagates on the next build. The manifest is read at configure time so every
# listed source is a proper build dependency.
fs_mod = import('fs')
python = find_program('python3')
aok_test_srcs = []
foreach line : fs_mod.read('fs/aok-tests.manifest').strip().split('\n')
    entry = line.strip()
    if entry != '' and not entry.startswith('#')
        aok_test_srcs += files('tests/manual' / entry.split()[0])
    endif
endforeach
aok_generated_tests = custom_target('aok_generated_tests',
    output: 'aok_generated_tests.inc',
    input: [files('tools/gen-aokfs.py', 'fs/aok-tests.manifest')] + aok_test_srcs,
    command: [python, '@INPUT0@', '@INPUT1@',
              meson.current_source_dir() / 'tests' / 'manual', '@OUTPUT@'])

# Same mechanism for the /AOK/tools table, from fs/aok-tools.manifest with
# sources under opt/AOK/tools/. Files are served read-only at /AOK/tools/<name>.
aok_tool_srcs = []
foreach line : fs_mod.read('fs/aok-tools.manifest').strip().split('\n')
    entry = line.strip()
    if entry != '' and not entry.startswith('#')
        aok_tool_srcs += files('opt/AOK/tools' / entry.split()[0])
    endif
endforeach
aok_generated_tools = custom_target('aok_generated_tools',
    output: 'aok_generated_tools.inc',
    input: [files('tools/gen-aokfs.py', 'fs/aok-tools.manifest')] + aok_tool_srcs,
    command: [python, '@INPUT0@', '@INPUT1@',
              meson.current_source_dir() / 'opt' / 'AOK' / 'tools', '@OUTPUT@',
              '/tools', '_tools'])

# Same mechanism for the /AOK/docs table, from fs/aok-docs.manifest with
# sources under opt/AOK/docs/. Files are served read-only at /AOK/docs/<name>.
aok_doc_srcs = []
foreach line : fs_mod.read('fs/aok-docs.manifest').strip().split('\n')
    entry = line.strip()
    if entry != '' and not entry.startswith('#')
        aok_doc_srcs += files('opt/AOK/docs' / entry.split()[0])
    endif
endforeach
aok_generated_docs = custom_target('aok_generated_docs',
    output: 'aok_generated_docs.inc',
    input: [files('tools/gen-aokfs.py', 'fs/aok-docs.manifest')] + aok_doc_srcs,
    command: [python, '@INPUT0@', '@INPUT1@',
              meson.current_source_dir() / 'opt' / 'AOK' / 'docs', '@OUTPUT@',
              '/docs', '_docs'])

# The book (docs/book/) ships at /AOK/docs/book. Same generator, a different
# source root -- the book is written in the repository proper, not under
# opt/AOK/docs, and copying it there to ship it would be two copies to keep in
# step. Nested paths (appendices/) are fine: gen-aokfs.py derives the
# intermediate directory entries.
aok_book_srcs = []
foreach line : fs_mod.read('fs/aok-book.manifest').strip().split('\n')
    entry = line.strip()
    if entry != '' and not entry.startswith('#')
        aok_book_srcs += files('docs/book' / entry.split()[0])
    endif
endforeach
aok_generated_book = custom_target('aok_generated_book',
    output: 'aok_generated_book.inc',
    input: [files('tools/gen-aokfs.py', 'fs/aok-book.manifest')] + aok_book_srcs,
    command: [python, '@INPUT0@', '@INPUT1@',
              meson.current_source_dir() / 'docs' / 'book', '@OUTPUT@',
              '/docs/book', '_book'])

# Same mechanism for /AOK/native/libs, from fs/aok-libs.manifest with sources
# under deps/helix/runtime/. Unlike the three above, its names NEST -- the
# directories are derived from the paths by the generator rather than declared
# in fs/aok.c, which is what lets it serve a tree with a directory per
# language.
#
# Helix's runtime is only built when helix is; without it the manifest's files
# would be a megabyte of queries and themes for an editor that is not in the
# binary, and the empty manifest stands in for it.
aok_libs_manifest = have_helix ? 'fs/aok-libs.manifest' : 'fs/aok-libs-empty.manifest'
aok_lib_srcs = []
foreach line : fs_mod.read(aok_libs_manifest).strip().split('\n')
    entry = line.strip()
    if entry != '' and not entry.startswith('#')
        aok_lib_srcs += files('deps/helix/runtime' / entry.split()[0])
    endif
endforeach
# The same table also serves what a shell with no distro under it would
# otherwise find in /usr/share: the terminfo database (always -- native zsh,
# hx and the applets all want a terminal description) and zsh's function tree
# (with zsh). A native-mode root links /usr/share/terminfo here
# (kernel/native_root.c), and kernel/zsh_glue.c puts the zsh tree on FPATH.
# tools/gen-native-share-manifests.sh regenerates both manifests.
aok_libs_groups = [['fs/aok-terminfo.manifest', 'opt/AOK/share/terminfo', '/native/libs/terminfo'],
                   # /AOK/bundled: built ahead of time for guest roots, by
                   # tools/build-bundled.sh, so setup scripts link instead of
                   # compiling on the device.
                   ['fs/aok-bundled.manifest', 'opt/AOK/bundled', '/bundled']]
if have_zsh
    aok_libs_groups += [['fs/aok-zsh-functions.manifest', 'deps/zsh', '/native/libs/zsh']]
endif
aok_libs_also = []
aok_libs_manifests = []
foreach g : aok_libs_groups
    aok_libs_manifests += files(g[0])
    aok_libs_also += ['--also', meson.current_source_dir() / g[0],
                      meson.current_source_dir() / g[1], g[2]]
    foreach line : fs_mod.read(g[0]).strip().split('\n')
        entry = line.strip()
        if entry != '' and not entry.startswith('#')
            aok_lib_srcs += files(g[1] / entry.split()[0])
        endif
    endforeach
endforeach
aok_generated_libs = custom_target('aok_generated_libs',
    output: 'aok_generated_libs.inc',
    input: [files('tools/gen-aokfs.py', aok_libs_manifest)] + aok_libs_manifests + aok_lib_srcs,
    command: [python, '@INPUT0@', '@INPUT1@',
              meson.current_source_dir() / 'deps' / 'helix' / 'runtime', '@OUTPUT@',
              '/native/libs/helix', '_libs'] + aok_libs_also)

# The syscall numbers a native program may issue, generated from calls.c's own
# table so the two cannot drift. The hand-written list this replaces named 77
# of the 217 syscalls AOK implements -- "only what the shim uses" -- which is
# the same shape of gap tools/check-native-libc.py exists to close, and it left
# bash with 140 kernel calls it could not reach for no reason but that nobody
# had needed them yet.
native_syscall_nums = custom_target('native_syscall_nums',
    output: 'native_syscall_nums.h',
    input: files('tools/gen-native-syscalls.py', 'kernel/calls/table_arm64.inc'),
    command: [python, '@INPUT0@', '@INPUT1@', '@OUTPUT@'])

# The SmallCLUE this build carries, as "<commit> <date>", for a native root's
# /etc/os-release. vcs_tag reruns on every build, so a submodule bump shows
# without a reconfigure; a tree with no git gets "unknown".
smallclue_version_h = vcs_tag(
    command: ['git', '-C', meson.current_source_dir() / 'deps/smallclue',
              'log', '-1', '--format=%h %cs'],
    input: 'kernel/smallclue_version.h.in',
    output: 'smallclue_version.h',
    fallback: 'unknown')

# The emulator and the JIT. emu/meson.build and jit/meson.build hold the
# lists; the order here is the order of the objects in libish_emu.a.
gadgets = 'jit/gadgets-' + jit_cpu_family # resolved at the top of this file
subdir('emu')
subdir('jit')
emu_src = emu_core_src + jit_src + jit_gadget_src + emu_arm64_src + jit_guest_src

# math.S is assembled without debug information. It is the x86 guests' ALU,
# SSE, AVX and AVX-512 gadgets: 17,500 lines of macros that expand to 6.6 MB
# of code and 119,000 symbols. With -g the assembler also writes a line table
# and a DWARF label for every one of them, and that took it 195 s on an M4
# Mac, against 31 s without (2026-10-14) -- the longest step of every build,
# Xcode's included, by 170 s; everything else was done at 118 s. Its symbols
# are kept, so a backtrace or lldb still names the gadget; what goes is
# stepping through it by source line. Its objects are folded into
# libish_emu.a (link_whole), because the Xcode project links that archive by
# name; tools/gadget-vreg-audit.py reads this library's directory too.
libish_emu_math = static_library('ish_emu_math', [gadgets+'/math.S', offsets],
    include_directories: includes, c_args: ['-g0'])
libish_emu = library('ish_emu', emu_src, include_directories: includes,
    link_whole: libish_emu_math)

libfakefs = library('fakefs',
    ['fs/fake-db.c', 'fs/fake-migrate.c', 'fs/fake-rebuild.c', 'fs/fake-conn.c', 'fs/fake-cache.c',
     'fs/fake-snapshot.c',
     'util/lockstats.c',
     'util/thread-buffer.c'],
    include_directories: includes,
    dependencies: sqlite3)

subdir('kernel')
subdir('fs')
subdir('util')
subdir('platform')
# libish's own sources, in the order of its objects. kernel/poll.c and
# epoll.c come after fs/, where they have always been.
src = kernel_src + fs_src + kernel_poll_src + util_src + emu_host_src + platform_src

subdir('deps/meson/smallclue')

liblibgit2 = []
if have_libgit2
    liblibgit2 = [static_library('git2', libgit2_src,
        include_directories: [include_directories(
            'deps/libgit2-shim',
            libgit2_dir / 'include',
            libgit2_dir / 'src/util',
            libgit2_dir / 'src/libgit2',
            libgit2_dir / 'deps/xdiff',
            libgit2_dir / 'deps/llhttp'), includes],
        c_args: [
            '-include', meson.current_source_dir() / 'kernel/native_libc.h',
            '-D_GNU_SOURCE', '-DNDEBUG', '-DNO_MMAP',
            '-DSHA1DC_NO_STANDARD_INCLUDES=1',
            '-DSHA1DC_CUSTOM_INCLUDE_SHA1_C="git2_util.h"',
            '-DSHA1DC_CUSTOM_INCLUDE_UBC_CHECK_C="git2_util.h"',
            '-w',  # vendored code, not ours to police
        ])]
endif

libsmallclue = static_library('smallclue', smallclue_src + smallclue_extra_src,
    include_directories: [includes, smallclue_includes, libgit2_includes] + openssh_includes,
    c_args: smallclue_c_args)

# NOT compiled with the native_libc.h force-include the rest of SmallCLUE
# gets. This file's whole job is to talk to Foundation, so redirecting its
# libc onto the guest would be redirecting the wrong half -- the bytes go
# back to the caller's write callback, which IS redirected, and that is
# where the guest belongs in this picture. deps/smallclue-shim/curl/curl.h
# says the rest.
# The Rust native program: cargo, then the objcopy rename, in one step.
# See tools/build-rust-native.sh for why they cannot be separated.
librustnative = []
if have_rust_native
    nlibc_renames = custom_target('nlibc-renames',
        input: 'kernel/native_libc.h',
        output: 'nlibc-renames.txt',
        command: [find_program('tools/gen-nlibc-renames.py'), '@INPUT@'],
        capture: true)
    # helix is a cargo FEATURE of the one native-Rust crate, not a crate
    # of its own. Each staticlib carries its own std, so two of them in a
    # link is thousands of duplicate symbols -- which is what happened the
    # first time this was two crates.
    native_features = get_option('native_rust_features')
    if have_helix
        native_features = native_features == '' ? 'helix' : native_features + ',helix'
    endif

    rust_native_lib = custom_target('rust-native',
        input: nlibc_renames,
        output: 'aok_native_routed.o',
        command: [find_program('tools/build-rust-native.sh'),
                  meson.current_source_dir() / 'deps/rust-native',
                  '@OUTPUT@', cargo, llvm_objcopy, '@INPUT@',
                  # Empty for a host build; the Xcode path passes the iOS
                  # triple, because a crate built for macOS would link but
                  # target the wrong platform.
                  get_option('native_rust_target'),
                  # Part of the command line rather than only the
                  # environment, so ninja notices a change to it. Through
                  # the environment alone the option could be flipped and
                  # yesterday's crate would ship.
                  native_features],
        # Without this the crate's own sources are invisible to ninja --
        # cargo would rebuild them but the target is only rerun when the
        # rename list changes, so an edit to the Rust silently ships the
        # previous binary. Caught exactly that way.
        depend_files: files('deps/rust-native/src/lib.rs',
                            'deps/rust-native/src/probe.rs',
                            'deps/rust-native/src/helix.rs',
                            'deps/rust-native/Cargo.toml',
                            # The AOK-patched files in the fork submodules;
                            # an edit there must re-run cargo. Not the
                            # whole trees -- these are the files the AOK
                            # branches actually touch, and an upstream
                            # bump changes Cargo.toml/Cargo.lock anyway.
                            'deps/tokio/tokio/src/aok_embedded.rs',
                            'deps/tokio/tokio/src/signal/registry.rs',
                            'deps/tokio/tokio/src/process/unix/mod.rs',
                            'deps/signal-hook/signal-hook-registry/src/aok_embedded.rs',
                            'deps/signal-hook/signal-hook-registry/src/lib.rs',
                            'deps/helix/helix-term/src/logging.rs',
                            'deps/helix/helix-stdx/src/env.rs',
                            'deps/helix/helix-loader/src/lib.rs'),
        build_by_default: true)
    # One object, added to libish's own objects, rather than a second
    # archive next to it. The Xcode build does not link through meson --
    # it links -lish against the archive meson produced -- so anything
    # carried on a meson dependency's link_args reaches the CLI build and
    # nothing else. Inside libish.a it needs no cooperation from either
    # build system.
    librustnative = [rust_native_lib]
endif

libcurlshim = []
if have_curl_shim
    libcurlshim = [static_library('curlshim',
        files('deps/smallclue-shim/curl_nsurlsession.m'),
        include_directories: [includes, smallclue_includes],
        objc_args: ['-fobjc-arc'])]
endif

# Nextvi gets an archive of its own for one reason: a -D that must apply to
# its translation unit and to no other. It is a program written to run once
# and exit, and AOK runs it again every time someone types `vi`, so its
# entry point is renamed and kernel/nextvi_glue.c supplies a
# nextvi_main_entry that resets the state a fresh process would have had.
# Renaming through the compiler is how SmallCLUE's own CMake build already
# turns Nextvi's main() into nextvi_main_entry.
libnextvi = []
if have_nextvi
    libnextvi = static_library('nextvi', files(nextvi_dir / 'vi.c'),
        include_directories: [includes, smallclue_includes],
        c_args: nextvi_c_args)
endif

libopenssh = []
libopenssh_special = []
if have_openssh
    # implicit_include_directories: false, and it matters. Meson otherwise
    # puts the target's build dir and the PROJECT SOURCE ROOT ahead of
    # every -I given here -- and AOK's root has a misc.h, as does OpenSSH.
    # A quoted #include "misc.h" from a source under openbsd-compat/ does
    # not find its own directory, so it walked the -I list and read AOK's,
    # leaving SSH_TUNMODE_* undeclared in port-net.c with no hint that the
    # wrong header had been used. Nothing here wants AOK's headers anyway:
    # the one AOK file these sources see is kernel/native_libc.h, which is
    # force-included by absolute path and includes only system headers.
    libopenssh = static_library('openssh', openssh_src,
        include_directories: openssh_includes + [includes, smallclue_includes],
        implicit_include_directories: false,
        c_args: openssh_c_args)

    # See the note beside smallclue_excluded in deps/meson/smallclue: the four weak
    # pscal_openssh_*_main() here would otherwise beat the real ssh.c,
    # scp.c, sftp.c and ssh-keygen.c to the link.
    libopenssh_special += static_library('openssh_stubs',
        files('deps/smallclue/src/openssh_stubs.c'),
        include_directories: [includes, smallclue_includes] + openssh_includes,
        c_args: smallclue_c_args + [
            '-Dpscal_openssh_ssh_main=pscal_openssh_ssh_main_unavailable',
            '-Dpscal_openssh_scp_main=pscal_openssh_scp_main_unavailable',
            '-Dpscal_openssh_sftp_main=pscal_openssh_sftp_main_unavailable',
            '-Dpscal_openssh_ssh_keygen_main=pscal_openssh_ssh_keygen_main_unavailable',
        ])

    foreach base, extra_args : openssh_special
        if not openssh_special_src.has_key(base)
            # The file was excluded, or the tree moved under us. Silence
            # here would mean scp linking without its cleanup_exit rename.
            error('openssh_special names ' + base + ', which is not in the ' +
                  'source list -- reconcile it with openssh_excluded')
        endif
        libopenssh_special += static_library(
            'openssh_' + base.replace('.c', '').replace('-', '_'),
            openssh_special_src[base],
            include_directories: openssh_includes + [includes, smallclue_includes],
            implicit_include_directories: false,
            c_args: openssh_c_args + extra_args)
    endforeach
endif

subdir('deps/meson/bash')
libbash = []
if have_bash
    # mkbuiltins turns builtins/*.def into C. It runs on the BUILD machine,
    # so it is a native: true executable and is NOT compiled with the shim
    # -- it is a build tool reading files here, not a program that will run
    # inside the guest.
    mkbuiltins = executable('mkbuiltins',
        files(bash_dir / 'builtins/mkbuiltins.c'),
        native: true,
        include_directories: bash_includes,
        c_args: ['-DHAVE_CONFIG_H', '-DSHELL', '-w'])
    run_mkbuiltins = find_program('tools/run-mkbuiltins.sh')
    bash_def_dir = meson.current_source_dir() / bash_dir / 'builtins'

    bash_defs_files = []
    foreach d : run_command(python, '-c',
            'import glob, os, sys; print(" ".join(sorted(os.path.basename(p) for p in glob.glob(sys.argv[1] + "/*.def"))))',
            bash_def_dir, check: true).stdout().strip().split(' ')
        bash_defs_files += files(bash_dir / 'builtins' / d)
    endforeach

    # The dispatch table and its externs, from every .def at once. Every
    # .def goes in even where the builtin is compiled out: the #if guards
    # inside the generated table are what leave `complete` and friends out
    # of a build without readline.
    bash_builtins_tbl = custom_target('bash_builtins_table',
        output: ['bash_builtins.c', 'bash_builtext.h'],
        input: bash_defs_files,
        command: [run_mkbuiltins, 'table', mkbuiltins, bash_def_dir,
                  '@OUTPUT0@', '@OUTPUT1@', '@INPUT@'])

    # One .c per builtin, but for bash_builtins_unlinked (deps/meson/bash).
    bash_builtin_src = []
    foreach d : run_command(python, '-c',
            'import glob, os, sys; print(" ".join(sorted(os.path.basename(p) for p in glob.glob(sys.argv[1] + "/*.def"))))',
            bash_def_dir, check: true).stdout().strip().split(' ')
        if not bash_builtins_unlinked.contains(d)
            bash_builtin_src += custom_target('bash_builtin_' + d.split('.')[0],
                output: d.replace('.def', '.c'),
                input: files(bash_dir / 'builtins' / d),
                command: [run_mkbuiltins, 'one', mkbuiltins, bash_def_dir,
                          '@INPUT@', '@OUTPUT@'])
        endif
    endforeach

    libbash = static_library('bash',
        bash_src + bash_builtin_src + [bash_builtins_tbl],
        include_directories: [includes, bash_includes],
        c_args: bash_defs)
endif

subdir('deps/meson/zsh')
libzsh = []
if have_zsh
    # implicit_include_directories: false for the reason spelled out in
    # the OpenSSH block -- meson would otherwise put AOK's source root
    # ahead of everything here, and AOK's root has files whose names zsh
    # also uses.
    libzsh = static_library('zsh', zsh_src,
        include_directories: zsh_includes,
        implicit_include_directories: false,
        c_args: zsh_defs)
endif

subdir('deps/meson/dash')
libdash = []
libdash_aok = []
if have_dash
    libdash = static_library('dash', dash_src,
        include_directories: dash_includes,
        implicit_include_directories: false,
        c_args: dash_defs + ['-w'])  # vendored code, not ours to police
    # ...but AOK's own files in its tree are (deps/meson/dash/meson.build).
    libdash_aok = static_library('dash_aok', dash_aok_src,
        include_directories: dash_includes,
        implicit_include_directories: false,
        c_args: dash_defs)
endif

# link_whole, not link_with: this folds SmallCLUE's objects into libish.a
# itself. The Xcode project links the meson archives by name (libish.a,
# libish_emu.a, libfakefs.a), so a fourth archive would silently fail to
# link on iOS -- which is exactly what happened -- and would need adding to
# every app target by hand. Riding inside libish.a keeps the two build
# systems from diverging again.
# -DAOK_HAVE_OPENSSH is read by kernel/openssh_glue.c alone, and is passed
# here rather than decided in that file so that the archive and the glue
# cannot disagree: one `have_openssh` decides both.
ish_c_args = []
if have_openssh
    ish_c_args += '-DAOK_HAVE_OPENSSH'
endif
# Same contract for the checksums: one `have_checksums` decides both
# whether checksum_app.c is in the archive and whether smallclue_glue.c
# defines the refusals, so the two cannot disagree. They must not both be
# present -- the linker takes the first archive member defining a symbol
# and stops, which is how `ssh -V` once printed "unavailable" out of a
# binary containing all of OpenSSH.
if have_checksums
    ish_c_args += '-DAOK_HAVE_CHECKSUMS'
endif
# One flag decides both the archive and the registry entry, so the two
# cannot disagree -- the same contract as AOK_HAVE_OPENSSH above.
if have_rust_native
    ish_c_args += '-DISH_NATIVE_RUST'
endif
# One flag decides both the object and the registry entry, so the two
# cannot disagree -- the same contract as AOK_HAVE_OPENSSH.
if have_helix
    ish_c_args += '-DISH_NATIVE_HELIX'
endif
# /dev/dri/renderD128 (fs/virtgpu.c, #484): virglrenderer's Venus renderer
# over MoltenVK, both built here as subprojects (subprojects/virglrenderer
# and subprojects/MoltenVK link to the submodules in deps/) and merged into
# libish -- so the Xcode build carries them inside libish.a, and the app links
# only the frameworks they use (app/App.xcconfig). auto: on Darwin, when both
# submodules are checked out.
virgl_libs = []
virgl_deps = []
gpu_opt = get_option('gpu')
have_gpu = false
if not gpu_opt.disabled() and host_machine.system() == 'darwin'
    have_gpu = (fs_mod.exists('deps/virglrenderer/src/venus/vkr_renderer.c') and
                fs_mod.exists('deps/MoltenVK/meson.build'))
    if gpu_opt.enabled() and not have_gpu
        error('-Dgpu=enabled but deps/virglrenderer or deps/MoltenVK is not checked out')
    endif
endif
if have_gpu
    moltenvk = subproject('MoltenVK')
    # virglrenderer's Venus renderer links vkGetInstanceProcAddr directly
    # (vulkan-dload=false): MoltenVK is its Vulkan. Headers only -- MoltenVK
    # itself is merged into libish below, and a second copy on the link line
    # duplicates its Objective-C classes once -ObjC loads them.
    meson.override_dependency('vulkan', declare_dependency(
        include_directories: moltenvk.get_variable('vulkan_inc')))
    # render-server-mode=thread: fs/virtgpu.c calls vkr_renderer_* itself, so
    # the standalone virgl_render_server is never used, and it cannot link
    # (no Vulkan, and no MoltenVK for its pitch hook). Thread mode does not
    # build it; the macro it sets reaches only the proxy, which libish omits.
    virgl = subproject('virglrenderer', default_options: [
        'default_library=static', 'vrend=false', 'venus=true', 'vulkan-dload=false',
        'render-server-mode=thread', 'render-server-worker=thread',
        'tests=false', 'werror=false', 'warning_level=0',
    ])
    virgl_libs = [virgl.get_variable('libvirgl'), virgl.get_variable('libmesa'),
                  moltenvk.get_variable('libmoltenvk')]
    ish_c_args += '-DISH_VIRTGPU'
    if not meson.is_cross_build()
        # -ObjC: MoltenVK adds methods to Metal classes in categories, which a
        # static archive's members only bring in when asked (the app's link
        # has it already); without it the first sampler with a border colour
        # is an unrecognized selector, and an uncaught exception.
        virgl_deps = [moltenvk.get_variable('framework_deps'),
                      dependency('appleframeworks', modules: ['CoreFoundation']),
                      declare_dependency(link_args: ['-ObjC'])]
    endif
endif

# motepad is a native PROGRAM, so its libc calls have to reach the guest --
# its own archive purely so it can be compiled with the native_libc.h
# force-include that the rest of libish must not have. (kernel/native_libc.c
# implements that shim; it cannot be redirected onto itself.)
#
# Getting this wrong is not subtle in hindsight and was invisible at first:
# without the force-include the program compiled, linked, ran, and quietly
# used the HOST's filesystem and the HOST's stdin. It wrote its files to the
# Mac, and its reads raced the emulator's own reader on the same host
# descriptor -- which showed up as every other keystroke going missing.
libmotepad = static_library('motepad', 'kernel/native_motepad.c',
    include_directories: includes,
    c_args: ish_c_args + [
        '-include', meson.current_source_dir() / 'kernel/native_libc.h',
    ])

# wl-present (#484), on the same terms: host code reaching the guest's
# compositor through the shim, and the app through fs/virtgpu.h.
libwlpresent = static_library('wlpresent', 'kernel/native_wlpresent.c',
    include_directories: includes,
    c_args: ish_c_args + [
        '-include', meson.current_source_dir() / 'kernel/native_libc.h',
    ])

# transcode, on the same terms: host code doing the guest's file work through
# the shim. Its encoder is the app's (app/Transcode.m), reached through
# transcode_hook; kernel/native_transcode_glue.c, in src above, is the
# shim-free half that names a guest file's host path.
libtranscode = static_library('transcode', 'kernel/native_transcode.c',
    include_directories: includes,
    c_args: ish_c_args + [
        '-include', meson.current_source_dir() / 'kernel/native_libc.h',
    ])

# login-records, on the same terms. SmallCLUE's utmp_rec.c does its reading and
# writing, so the record layout is in one place.
libloginrecords = static_library('loginrecords', 'kernel/native_login_records.c',
    include_directories: [includes, smallclue_includes],
    c_args: ish_c_args + [
        '-include', meson.current_source_dir() / 'kernel/native_libc.h',
    ])

# ktop, on the same terms as motepad and from the SAME source file the guest
# gets at /AOK/tools/ktop/ktop.c -- compiled a second time as host code rather
# than copied, so /AOK/native/ktop cannot drift from the source the docs tell
# people to build. opt/AOK/tools/ktop keeps its Makefile, build.sh and prebuilt
# binaries; nothing there is replaced.
#
#  - -Dmain: ktop.c is a standalone program and keeps an ordinary main(), which
#    would collide with AOK's. kernel/ktop_glue.c supplies the native_program
#    entry point and calls the renamed one. Same arrangement as nextvi.
#
# _GNU_SOURCE needs no -D here: add_project_arguments at the top of this file
# already defines it for every C target, which is what matters -- ktop.c's own
# #define comes after the force-include and so would be too late to be the one
# that counts. (ktop.c guards its definition, so the two do not collide.)
libktop = static_library('ktop', 'opt/AOK/tools/ktop/ktop.c',
    include_directories: includes,
    c_args: ish_c_args + [
        '-Dmain=ktop_program_main',
        '-include', meson.current_source_dir() / 'kernel/native_libc.h',
    ])

# lwIP, the TCP/IP stack of fs/net_stack.c: into libish itself, so that the
# Xcode project, which links archives by name, needs to know nothing of it.
lwip_includes = include_directories('deps/lwip-shim', 'deps/lwip/src/include')
liblwip = static_library('lwip', files(
    'deps/lwip/src/core/def.c',
    'deps/lwip/src/core/inet_chksum.c',
    'deps/lwip/src/core/init.c',
    'deps/lwip/src/core/ip.c',
    'deps/lwip/src/core/ipv4/etharp.c',
    'deps/lwip/src/core/ipv4/icmp.c',
    'deps/lwip/src/core/ipv4/ip4.c',
    'deps/lwip/src/core/ipv4/ip4_addr.c',
    'deps/lwip/src/core/ipv4/ip4_frag.c',
    'deps/lwip/src/core/ipv6/ethip6.c',
    'deps/lwip/src/core/ipv6/icmp6.c',
    'deps/lwip/src/core/ipv6/inet6.c',
    'deps/lwip/src/core/ipv6/ip6.c',
    'deps/lwip/src/core/ipv6/ip6_addr.c',
    'deps/lwip/src/core/ipv6/ip6_frag.c',
    'deps/lwip/src/core/ipv6/nd6.c',
    'deps/lwip/src/core/mem.c',
    'deps/lwip/src/core/memp.c',
    'deps/lwip/src/core/netif.c',
    'deps/lwip/src/core/pbuf.c',
    'deps/lwip/src/core/raw.c',
    'deps/lwip/src/core/tcp.c',
    'deps/lwip/src/core/tcp_in.c',
    'deps/lwip/src/core/tcp_out.c',
    'deps/lwip/src/core/udp.c',
    'deps/lwip/src/netif/ethernet.c'),
    include_directories: lwip_includes,
    c_args: ['-w'])  # vendored code, not ours to police

libish = library('ish', src,
    objects: librustnative,
    link_whole: [libsmallclue, libnextvi, libbash, libzsh, libdash, libdash_aok, libopenssh, libmotepad, libktop, libwlpresent, libtranscode, libloginrecords, liblwip] + libopenssh_special + libcurlshim + liblibgit2 + virgl_libs,
    include_directories: [includes, lwip_includes], c_args: ish_c_args)
# SecureTransport, for libgit2's HTTPS (the app links it in app/App.xcconfig).
libgit2_deps = have_libgit2 and not meson.is_cross_build() ? \
    [dependency('appleframeworks', modules: ['Security', 'CoreFoundation'])] : []
ish = declare_dependency(
    link_with: [libish, libish_emu, libfakefs],
    dependencies: dependencies + virgl_deps + libgit2_deps,
    include_directories: includes)

if not meson.is_cross_build()
    executable('ish', ['main.c'], dependencies: ish,
        c_args: ['-DISH_SOURCE_ROOT="' + meson.project_source_root() + '"'])
endif

subdir('tools')

gdb_scripts = ['ish-gdb.gdb']
foreach script : gdb_scripts
    custom_target(script,
        output: script, input: script,
        command: ['ln', '-sf', '@INPUT@', '@OUTPUT@'],
        build_by_default: true)
endforeach

if not meson.is_cross_build()
    # test for floating point library
    float80_test = executable('float80_test', ['emu/float80.c', 'emu/float80-test.c'], dependencies: [libm])
    test('float80', float80_test)
    # The round-to-nearest fast paths against the general code, bit for bit.
    float80_fast_test = executable('float80_fast_test', ['emu/float80.c', 'emu/float80-fast-test.c'],
        include_directories: includes, dependencies: [libm])
    test('float80_fast', float80_fast_test, args: ['400000'])

    # The compressed-page pool holds guest memory the guest can no longer see,
    # so a bug in it is silent corruption. Host unit test rather than a guest
    # one because the pool has no guest-visible surface of its own.
    zpool_test = executable('zpool_test', ['kernel/zpool.c', 'kernel/zpool-test.c'],
        include_directories: includes)
    test('zpool', zpool_test)

    # util/list.h: a never-initialised head walks as empty, and a removed node
    # stays NULL. See the test's header for why each is load-bearing.
    list_test = executable('list_test', ['util/list-test.c'],
        include_directories: includes)
    test('list', list_test)

    # app/DisplayTilt.h: tilt steering's gravity-to-stick arithmetic (which
    # way each orientation steers, any holding angle, dead zone, full tilt).
    display_tilt_test = executable('display_tilt_test', ['tests/unit/display_tilt_test.c'],
        include_directories: include_directories('app'),
        link_args: cc.get_supported_link_arguments('-lm'))
    test('display_tilt', display_tilt_test)

    # Every thread-local of dash's is in the snapshot a second dash on one
    # thread is restored from (deps/dash/src/aok_heap.c): a global added to
    # dash without regenerating (tools/dash-tls-reset.py) fails here.
    if have_dash
        test('dash_tls_reset', find_program('python3'),
            args: [meson.project_source_root() / 'tools/dash-tls-reset.py', '--check',
                   '--objdir', meson.project_build_root() / 'libdash.a.p',
                   '--objdir', meson.project_build_root() / 'libdash_aok.a.p'],
            depends: [libdash, libdash_aok])
    endif

    # emu/fpu.c's m80 helpers touch the operand's 10 bytes and no more. An
    # x86_64-host build runs every x87 m80 load through them.
    fpu_m80_test = executable('fpu_m80_test',
        ['emu/fpu-m80-test.c', 'emu/fpu.c', 'emu/float80.c', 'emu/fpenv.c'],
        include_directories: includes, dependencies: [libm])
    test('fpu_m80', fpu_m80_test)

    # fakefs never hands out an inode number twice on a root -- the Files
    # extension names items by these numbers. See the test's header.
    fakefs_inode_reuse_test = executable('fakefs_inode_reuse_test', ['fs/fake-inode-reuse-test.c'],
        include_directories: includes, link_with: libfakefs)
    test('fakefs_inode_reuse', fakefs_inode_reuse_test)

    # A second mount of a root, the Files extension's for one, leaves alone what
    # the first one has open and deleted. See the test's header.
    fakefs_orphans_test = executable('fakefs_orphans_test', ['fs/fake-orphans-test.c'],
        include_directories: includes, link_with: libfakefs)
    test('fakefs_orphans', fakefs_orphans_test)

    # A fakefs write holds no SQLite lock across its host call, and the
    # suspension quiesce knows it. See the test's header.
    fakefs_write_lock_test = executable('fakefs_write_lock_test', ['fs/fake-write-lock-test.c'],
        include_directories: includes, link_with: libfakefs)
    test('fakefs_write_lock', fakefs_write_lock_test)

    # What fakefs remembers of its metadata database is never out of date: not
    # after a write of its own, of another process, or of several at once.
    # Again with every remembered answer compared with the database's.
    fakefs_cache_test = executable('fakefs_cache_test', ['fs/fake-cache-test.c'],
        include_directories: includes, link_with: libfakefs, dependencies: [sqlite3, threads])
    test('fakefs_cache', fakefs_cache_test)
    test('fakefs_cache_checked', fakefs_cache_test, env: ['ISH_FAKEFS_CACHE=check'])

    # riscv64 decode.h check: RVC expansion + immediate reassembly against
    # llvm-mc-derived vectors (tests/riscv64/decode_vectors.h, checked in).
    # SHA-crypt ($5$/$6$) against the published vectors. An implementation that
    # is subtly wrong is indistinguishable from a correct one by inspection --
    # see the header of the test.
    sha_crypt_test = executable('sha_crypt_test',
        ['kernel/sha_crypt.c', 'kernel/sha_crypt-test.c'],
        include_directories: includes)
    test('sha_crypt', sha_crypt_test)

    riscv64_decode_check = executable('riscv64_decode_check',
        ['tests/riscv64/decode_check.c'],
        include_directories: [includes, include_directories('tests/riscv64')])
    test('riscv64_decode', riscv64_decode_check)

    # No gadget may read a vector register across a call that can reach C:
    # save_c keeps general registers only, and on an A10X the TLB slow path
    # came back with v0 changed (a4e9b84fc). The checker reads the assembled
    # objects, Mach-O ones, so this is for an Apple silicon host.
    if host_machine.cpu_family() == 'aarch64' and host_machine.system() == 'darwin'
        gadget_vreg_audit = files('tools/gadget-vreg-audit.py')
        test('gadget_vreg_selftest', python, args: [gadget_vreg_audit, '--self-test'])
        test('gadget_vreg_audit', python,
            args: [gadget_vreg_audit, meson.current_build_dir() / 'libish_emu.a.p',
                meson.current_build_dir() / 'libish_emu_math.a.p'],
            depends: [libish_emu], timeout: 300)
    endif

    # The LLM Chat's tool permission rules decide what runs in the guest
    # without the user seeing it. Foundation only, so it needs a Mac.
    if host_machine.system() == 'darwin' and have_curl_shim
        llm_permissions_test = executable('llm_permissions_test',
            ['app/LLMChatPermissions.m', 'tests/unit/llm_permissions_test.m'],
            include_directories: include_directories('app'),
            objc_args: ['-fobjc-arc'],
            link_args: ['-framework', 'Foundation'])
        test('llm_permissions', llm_permissions_test)

        # The diff the chat shows for the model's file changes; patch(1) is
        # the oracle.
        llm_diff_test = executable('llm_diff_test',
            ['app/LLMChatDiff.m', 'tests/unit/llm_diff_test.m'],
            include_directories: include_directories('app'),
            objc_args: ['-fobjc-arc'],
            link_args: ['-framework', 'Foundation'])
        test('llm_diff', llm_diff_test, timeout: 180)

        # The Anthropic Messages API translation: tool turns, caching, replay.
        llm_anthropic_test = executable('llm_anthropic_test',
            ['app/LLMChatAnthropic.m', 'tests/unit/llm_anthropic_test.m'],
            include_directories: include_directories('app'),
            objc_args: ['-fobjc-arc'],
            link_args: ['-framework', 'Foundation'])
        test('llm_anthropic', llm_anthropic_test)

        # Streamed replies reassembled into the non-streaming message.
        llm_stream_test = executable('llm_stream_test',
            ['app/LLMChatStream.m', 'app/LLMChatAnthropic.m', 'tests/unit/llm_stream_test.m'],
            include_directories: include_directories('app'),
            objc_args: ['-fobjc-arc'],
            link_args: ['-framework', 'Foundation'])
        test('llm_stream', llm_stream_test)

        # MCP JSON-RPC framing and tool translation.
        llm_mcp_test = executable('llm_mcp_test',
            ['app/LLMChatMCPCore.m', 'tests/unit/llm_mcp_test.m'],
            include_directories: include_directories('app'),
            objc_args: ['-fobjc-arc'],
            link_args: ['-framework', 'Foundation'])
        test('llm_mcp', llm_mcp_test)

        # Agent Skills: where the chat looks, the lenient frontmatter, which
        # skill wins a name, and the list the model is given.
        llm_skills_test = executable('llm_skills_test',
            ['app/LLMChatSkills.m', 'tests/unit/llm_skills_test.m'],
            include_directories: include_directories('app'),
            objc_args: ['-fobjc-arc'],
            link_args: ['-framework', 'Foundation'])
        test('llm_skills', llm_skills_test)

        # Choose Model and /models: the model list, what counts as free, the
        # search.
        llm_models_test = executable('llm_models_test',
            ['app/LLMChatModels.m', 'tests/unit/llm_models_test.m'],
            include_directories: include_directories('app'),
            objc_args: ['-fobjc-arc'],
            link_args: ['-framework', 'Foundation'])
        test('llm_models', llm_models_test)
    endif
endif

e2e_test = find_program('tests/e2e/e2e.bash')
# First run builds the test filesystem: it downloads an Alpine rootfs and runs
# `apk add build-base ...` under emulation, then the qemu test compiles a large
# C file with guest gcc. 180s was nowhere near enough on CI runners.
test('e2e', e2e_test, args: ['-y'], timeout: 1800)
