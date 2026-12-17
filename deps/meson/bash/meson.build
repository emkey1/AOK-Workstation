# bash's sources, flags and include paths. Its targets (mkbuiltins, the
# builtins it generates, and libbash) are in the top-level meson.build; see
# deps/meson/smallclue/meson.build for why.
to_root = '../../..'  # include_directories() takes paths from this directory

# ------------------------------------------------------------------ bash
#
# GNU bash as a second native program (docs/bash_native_plan.md). Like
# Nextvi it is a submodule that a plain checkout does not populate, so the
# build works either way and says so when it does not:
#
#     git submodule update --init deps/bash
bash_dir = 'deps/bash'

if have_bash
    bash_includes = include_directories(
        # FIRST, and it holds two headers bash would otherwise find its own
        # copy of: <builtins/builtext.h> and <termcap.h>. See them for why.
        to_root / 'deps/bash-shim',
        to_root / bash_dir, to_root / bash_dir / 'generated',
        to_root / bash_dir / 'generated/builtins', to_root / bash_dir / 'include',
        to_root / bash_dir / 'builtins', to_root / bash_dir / 'lib',
        # NOT lib/termcap. Its termcap.h declares the bundled GNU termcap
        # that is no longer built (see the source list below), and having
        # both on the path would leave which one readline compiles against
        # a matter of directory order.
        to_root / bash_dir / 'lib/readline',
    )

    # What bash's own Makefile passes. -DHAVE_CONFIG_H above all: without it
    # most of bash does not include config.h at all, and the failures look
    # like missing headers rather than a missing define.
    #
    # CONF_* describe the GUEST rather than this Mac, because they are what
    # $MACHTYPE and $OSTYPE report to a script -- a shell inside AOK saying
    # "darwin" would be lying about the system its scripts are running on.
    bash_defs = [
        '-DHAVE_CONFIG_H', '-DSHELL',
        # NOT -DMACOSX, which bash's configure would set here. It turns on
        # HFS filename normalization (lib/sh/fnxform.c) -- and the
        # filesystem bash sees is the GUEST's fakefs, not the Mac's, so
        # decomposing names the way HFS wants would corrupt them.
        '-DPROGRAM="bash"',
        '-DCONF_HOSTTYPE="' + host_machine.cpu_family() + '"',
        '-DCONF_OSTYPE="linux-gnu"',
        '-DCONF_MACHTYPE="' + host_machine.cpu_family() + '-ish-linux-gnu"',
        '-DCONF_VENDOR="ish"',
        '-DLOCALEDIR="/usr/local/share/locale"', '-DPACKAGE="bash"',
        # The system-wide bashrc, which every distribution's bash is built
        # with and bash's own config-top.h leaves commented out. Without it
        # an interactive native bash silently skips /etc/bash.bashrc, so it
        # comes up with a different prompt, aliases and completion from the
        # guest's own /bin/bash in the same rootfs -- which is precisely the
        # comparison a user makes when deciding whether this shell works.
        '-DSYS_BASHRC="/etc/bash.bashrc"',
        # bash brings its own globbing, and macOS's <glob.h> shares the
        # include guard _GLOB_H_ with bash's -- see kernel/native_libc.h.
        '-DNATIVE_LIBC_OWN_GLOB',
        # NOT -DNATIVE_LIBC_OWN_TERMCAP, which bash carried while it still
        # built its own bundled GNU termcap (lib/termcap). That copy reads
        # /etc/termcap and nothing else, and no rootfs AOK supports ships
        # one -- Debian, Devuan and Alpine all moved to terminfo -- so
        # every capability readline asked for came back empty and its
        # editor erased with a bare space, which ADVANCES the cursor.
        # tgetent and friends route to kernel/native_termcap.c now, which
        # reads the GUEST's terminfo. The bundled files are out of the
        # source list below, so there are no DEFINITIONS left here for the
        # shim to rename into a collision.
        # fork by re-launch (deps/bash/aok_fork.c). Guards the two hooks in
        # bash's own sources so the vendor tree still builds without it.
        '-DAOK_NATIVE_FORK=1',
        # The two symbols that collide with libish, out of 1837 against
        # 1775. main is the obvious one; wait_for is bash's job-control
        # reaper against AOK's condition-variable wait (util/sync.h).
        '-Dmain=bash_main_entry',
        '-Dwait_for=bash_wait_for',
        '-include', meson.project_source_root() / 'kernel/native_libc.h',
        # Same reason smallclue_c_args carries it: bash reaches for wcswidth,
        # which glibc puts behind a feature-test macro and Darwin exposes by
        # default. Darwin ignores the macro, so it is unconditional.
        '-D_GNU_SOURCE',
        # mkbuiltins writes bash_builtext.h here; deps/bash-shim forwards
        # <builtins/builtext.h> to it.
        '-I' + meson.project_build_root(),
        '-w',  # vendored code, not ours to police
    ]

    # Builtins whose .c must not be LINKED, though their .def still feeds
    # the table (bash_builtins_tbl, in the top-level meson.build). Each needs
    # readline or history, which this build does not have, and each would
    # drag in rl_*/history_* that nothing defines.
    # bash itself gets away with compiling them because its builtins are a
    # static archive and nothing references them -- link_whole here would
    # pull them in regardless.
    # Every builtin is linked now that readline is in: bind and complete
    # were excluded only because READLINE being off made config-bot.h
    # undefine PROGRAMMABLE_COMPLETION, so the generated table left them
    # out and nothing referred to them.
    bash_builtins_unlinked = [# reserved.def documents the shell keywords
                              # and produces no C file at all.
                              'reserved.def']

    # The sources bash actually links, taken from its own build rather than
    # a glob: several top-level .c are build tools (mksignames, mksyntax),
    # and lib/readline contributes only the nine files bash uses whether or
    # not line editing is compiled in.
    bash_top = ['shell.c', 'eval.c', 'y.tab.c', 'general.c', 'make_cmd.c',
        'print_cmd.c', 'dispose_cmd.c', 'execute_cmd.c', 'variables.c',
        'copy_cmd.c', 'error.c', 'expr.c', 'flags.c', 'jobs.c', 'subst.c',
        'hashcmd.c', 'hashlib.c', 'mailcheck.c', 'trap.c', 'input.c',
        'unwind_prot.c', 'pathexp.c', 'sig.c', 'test.c', 'version.c',
        'alias.c', 'array.c', 'arrayfunc.c', 'assoc.c', 'braces.c',
        'bracecomp.c', 'bashhist.c', 'bashline.c', 'list.c', 'stringlib.c',
        'locale.c', 'findcmd.c', 'redir.c', 'pcomplete.c', 'pcomplib.c',
        'xmalloc.c',
        # AOK-Workstation's own: fork by re-launch. Not upstream.
        'aok_fork.c']
    bash_builtins_static = ['common.c', 'evalstring.c', 'evalfile.c',
        'getopt.c', 'bashgetopt.c']
    # lib/sh's exact list, from bash's own build rather than a glob. 22 of
    # its 75 sources are REPLACEMENTS configure compiles only where the
    # system lacks the function -- getcwd, strerror, times, strtoul and so
    # on -- and compiling those here would not merely be redundant, it
    # would define the very names kernel/native_libc.h rewrites and shadow
    # the routed versions with ones that talk to the host.
    bash_lib_sh = ['casemod', 'clktck', 'clock', 'eaccess', 'fmtullong',
        'fmtulong', 'fmtumax', 'fnxform', 'fpurge', 'getenv',
        'gettimeofday', 'input_avail', 'itos', 'mailstat', 'makepath',
        'mbscasecmp', 'mbschr', 'mbscmp', 'mktime', 'netconn', 'netopen',
        'oslib', 'pathcanon', 'pathphys', 'random', 'setlinebuf', 'shmatch',
        'shmbchar', 'shquote', 'shtty', 'snprintf', 'spell', 'stringlist',
        'stringvec', 'strnlen', 'strtoimax', 'strtrans', 'strvis', 'timers',
        'timeval', 'tmpfile', 'uconvert', 'ufuncs', 'unicode', 'utf8',
        'wcsdup', 'wcsnwidth', 'winsize', 'zcatfd', 'zgetline', 'zmapfd',
        'zread', 'zwrite']
    bash_lib_other = ['lib/glob/glob.c', 'lib/glob/gmisc.c',
        'lib/glob/smatch.c', 'lib/glob/strmatch.c',
        'lib/glob/xmbsrtowcs.c', 'lib/tilde/tilde.c',
        # readline in full. It was left out of the first cut as "a large
        # body of code doing its own terminal handling", and that turned
        # out to cost the two things a shell is judged by: `shopt -s
        # progcomp` fails without it, because config-bot.h undefines
        # PROGRAMMABLE_COMPLETION when READLINE is off, and \[ \] in PS1
        # print LITERALLY, because their handling in decode_prompt_string
        # sits inside #if defined (READLINE). A prompt full of \[\] and no
        # line editing is not a shell anyone would set as their default.
        'lib/readline/bind.c', 'lib/readline/callback.c',
        'lib/readline/colors.c', 'lib/readline/compat.c',
        'lib/readline/complete.c', 'lib/readline/display.c',
        'lib/readline/funmap.c', 'lib/readline/histexpand.c',
        'lib/readline/histfile.c', 'lib/readline/history.c',
        'lib/readline/histsearch.c', 'lib/readline/input.c',
        'lib/readline/isearch.c', 'lib/readline/keymaps.c',
        'lib/readline/kill.c', 'lib/readline/macro.c',
        'lib/readline/mbutil.c', 'lib/readline/misc.c',
        'lib/readline/nls.c', 'lib/readline/parens.c',
        'lib/readline/parse-colors.c', 'lib/readline/readline.c',
        'lib/readline/rltty.c', 'lib/readline/savestring.c',
        'lib/readline/search.c', 'lib/readline/shell.c',
        'lib/readline/signals.c', 'lib/readline/terminal.c',
        'lib/readline/text.c', 'lib/readline/tilde.c',
        'lib/readline/undo.c', 'lib/readline/util.c',
        'lib/readline/vi_mode.c', 'lib/readline/xfree.c',
        'lib/readline/xmalloc.c']
    # NOT lib/termcap/termcap.c and lib/termcap/tparam.c, which readline
    # used to get tgetent and friends from. Two reasons to drop the files
    # rather than keep compiling them with NATIVE_LIBC_OWN_TERMCAP:
    #
    #   * They resolve nothing. That termcap reads /etc/termcap only, and
    #     the rootfs images ship terminfo instead. Leaving a second, dead
    #     implementation in the binary under the standard names is a trap
    #     for the next unrouted call site, not a fallback.
    #   * Nothing outside them uses them. readline (terminal.c, display.c)
    #     is the only caller of the six functions, tparam has no callers at
    #     all, and bashline.c only DECLARED tputs.
    #
    # What went with them: PC, which lib/readline/terminal.c now defines
    # itself -- it is the only code that writes it -- and ospeed, which
    # nothing in bash references. deps/bash-shim/termcap.h holds the
    # declarations, and lib/termcap is off the include path above so it is
    # the only <termcap.h> bash can find.

    bash_src = []
    foreach f : bash_top
        bash_src += bash_dir / f
    endforeach
    foreach f : bash_builtins_static
        bash_src += bash_dir / 'builtins' / f
    endforeach
    foreach f : bash_lib_sh
        bash_src += bash_dir / 'lib/sh' / (f + '.c')
    endforeach
    foreach f : bash_lib_other
        bash_src += bash_dir / f
    endforeach
    bash_src += bash_dir / 'generated/syntax.c'

    # kernel/native.c declares native_bash_main weak, so the registry entry
    # resolves only when this file is in the build.
    src += 'kernel/bash_glue.c'
endif
