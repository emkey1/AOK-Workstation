# zsh's sources, flags and include paths; libzsh is declared in the
# top-level meson.build (see deps/meson/smallclue/meson.build for why).
to_root = '../../..'  # include_directories() takes paths from this directory

# ------------------------------------------------------------------- zsh
#
# zsh as a third native program, EXPERIMENTAL and default-off (see
# meson_options.txt). Unlike bash this is not a submodule: deps/zsh is a
# zsh source tree that has been CONFIGURED AND BUILT in place by
# tools/configure-zsh.sh, and this target compiles the result. zsh
# generates a lot of its own source -- config.h, Src/signames.c,
# Src/bltinmods.list, and for every module a .mdh, an .epro and a .pro --
# through mkmakemod.sh, makepro.awk and mkbltnmlst.sh, and reproducing
# that machinery in meson would be a second build system to keep honest.
# Compiling zsh's own generated files is the smaller commitment; the price
# is that deps/zsh must be configured before this build runs, which is
# what the check at the top of the top-level meson.build enforces.
#
# The generated headers include each other by RELATIVE path -- a module's
# .mdh does `#include "../../Src/zsh.mdh"` and that does `#include
# "../config.h"` -- so the tree layout is load-bearing and the include
# list below is smaller than zsh's own Makefile passes.
if have_zsh
    zsh_dir = 'deps/zsh'
    zsh_includes = include_directories(
        # FIRST, so <termcap.h> resolves to deps/zsh-shim/termcap.h on both
        # platforms. The iOS SDK ships libtermcap.tbd and libncurses.tbd but
        # no termcap.h, and zsh brings no termcap of its own -- so the
        # symbols link and only the declarations were missing. See that
        # header for why macOS uses it too rather than the system one.
        to_root / 'deps/zsh-shim',
        to_root / zsh_dir, to_root / zsh_dir / 'Src', to_root / zsh_dir / 'Src/Zle',
        to_root / zsh_dir / 'Src/Modules', to_root / zsh_dir / 'Src/Builtins')

    # The seven names zsh and libish both define, out of zsh's 1941
    # externals against libish's 5216. Renaming ZSH's side keeps each
    # rename inside one archive, which is the rule the OpenSSH block
    # (deps/meson/smallclue) follows for the same reason.
    #
    # Three come from bash (evalstring.c, evalfile.c, lib/sh/zgetline.c)
    # and four from OpenSSH (scp.c's `pwd` and `source`, and
    # openbsd-compat/bsd-setres_id.c). The setres* pair is the one worth a
    # word: zsh vendors OpenSSH's file too (Src/openssh_bsd_setres_id.c),
    # so both archives carry an implementation. They are NOT
    # interchangeable -- each is compiled with kernel/native_libc.h inside
    # its own archive, and the guest-vs-host question is settled by which
    # copy the call site reaches. Renaming keeps zsh's calls in zsh's copy.
    zsh_renames = [
        '-Dparse_string=zsh_parse_string',    # bash builtins/evalstring.c
        '-Dsourcelevel=zsh_sourcelevel',      # bash builtins/evalfile.c
        '-Dzgetline=zsh_zgetline',            # bash lib/sh/zgetline.c
        '-Dpwd=zsh_pwd',                      # OpenSSH scp.c
        '-Dsource=zsh_source',                # OpenSSH scp.c
        '-Dsetresuid=zsh_setresuid',          # OpenSSH bsd-setres_id.c
        '-Dsetresgid=zsh_setresgid',          # OpenSSH bsd-setres_id.c
    ]

    zsh_defs = [
        '-DHAVE_CONFIG_H',
        # The capability-code tables exist (kernel/native_termcap.c
        # exports them under ncurses's names, declared in the shim's
        # termcap.h), so zsh/termcap enumerates $termcap from THOSE rather
        # than from its own bundled ncurses-5-era fallback. Not cosmetic:
        # with the fallback, ${(k)termcap} listed 37 capabilities where
        # the guest's own zsh listed 50, for the same terminal.
        #
        # deps/zsh/config.h leaves these undefined because zsh's configure
        # ran without a curses library to find them in. They belong on the
        # command line rather than in that file: this is AOK supplying
        # them, and deps/zsh is a vendored tree.
        '-DHAVE_BOOLCODES', '-DHAVE_NUMCODES', '-DHAVE_STRCODES',
        # zsh brings its own globbing (Src/glob.c defines zglob and
        # friends) and never calls libc's. Same escape hatch bash uses --
        # see kernel/native_libc.h -- and here it is also what keeps
        # macOS's <glob.h> from being dragged in at all.
        '-DNATIVE_LIBC_OWN_GLOB',
        '-include', meson.project_source_root() / 'kernel/native_libc.h',
        # AFTER the shim, deliberately: it exists to take back the handful
        # of rewrites zsh cannot live with. See the header for the rule.
        '-include', meson.project_source_root() / 'deps/zsh-shim/aok_zsh_shim.h',
        # Same reason bash and smallclue carry it: zsh calls wcwidth, which
        # glibc puts behind a feature-test macro and Darwin exposes anyway.
        '-D_GNU_SOURCE',
        '-w',  # vendored code, not ours to police
    ] + zsh_renames

    # From zsh's own build (Src/stamp-modobjs), not a glob: several .c in
    # the tree belong to modules this build maps to link=no in
    # config.modules, and Src/main.c is a three-line wrapper around
    # zsh_main that would define a second main().
    zsh_top = [
        'builtin.c', 'compat.c', 'cond.c', 'context.c', 'exec.c', 'glob.c',
        'hashtable.c', 'hashnameddir.c', 'hist.c', 'init.c', 'input.c',
        'jobs.c', 'lex.c', 'linklist.c', 'loop.c', 'math.c', 'mem.c',
        'module.c', 'options.c', 'params.c', 'parse.c', 'pattern.c',
        'prompt.c', 'signals.c', 'signames.c', 'sort.c', 'string.c',
        'subst.c', 'text.c', 'utils.c', 'openssh_bsd_setres_id.c',
        # AOK's own, not upstream zsh's: fork by re-launch. It lives in the
        # zsh tree beside the code it patches, exactly as deps/bash's
        # aok_fork.c does, because only zsh can serialise zsh's state.
        'aok_fork.c']
    zsh_builtins = ['rlimits.c', 'sched.c']
    zsh_modules = [
        'attr.c', 'clone.c', 'datetime.c', 'files.c', 'hlgroup.c',
        'ksh93.c', 'langinfo.c', 'mapfile.c', 'mathfunc.c', 'nearcolor.c',
        'newuser.c', 'param_private.c', 'parameter.c', 'random.c',
        'random_real.c', 'regex.c', 'socket.c', 'stat.c', 'system.c',
        'errnames.c', 'tcp.c', 'termcap.c', 'watch.c', 'zftp.c', 'zprof.c',
        'zpty.c', 'zselect.c', 'zutil.c']
    zsh_zle = [
        'compctl.c', 'complete.c', 'compcore.c', 'compmatch.c',
        'compresult.c', 'complist.c', 'computil.c', 'deltochar.c',
        'zle_bindings.c', 'zle_hist.c', 'zle_keymap.c', 'zle_main.c',
        'zle_misc.c', 'zle_move.c', 'zle_params.c', 'zle_refresh.c',
        'zle_thingy.c', 'zle_tricky.c', 'zle_utils.c', 'zle_vi.c',
        'zle_word.c', 'termquery.c', 'textobjects.c', 'zleparameter.c']

    zsh_src = []
    foreach f : zsh_top
        zsh_src += zsh_dir / 'Src' / f
    endforeach
    foreach f : zsh_builtins
        zsh_src += zsh_dir / 'Src/Builtins' / f
    endforeach
    foreach f : zsh_modules
        zsh_src += zsh_dir / 'Src/Modules' / f
    endforeach
    foreach f : zsh_zle
        zsh_src += zsh_dir / 'Src/Zle' / f
    endforeach

    # kernel/native.c's registry entry is behind ISH_NATIVE_ZSH, so this
    # file and the define are decided by the same `have_zsh`.
    src += 'kernel/zsh_glue.c'

endif
