# SmallCLUE and the trees vendored inside it -- Nextvi, libgit2 and OpenSSH:
# which sources each one compiles, with which flags and include paths. The
# archives themselves are declared in the top-level meson.build, so that
# their objects keep the names and the order they have always had; this file
# only fills in the lists. Source paths are strings from the source root,
# because a target takes strings relative to where it is declared.
to_root = '../../..'  # include_directories() takes paths from this directory

# SmallCLUE, compiled in as HOST code so its applets run without being
# translated (kernel/native.h). Two things make this unlike an ordinary
# vendored dependency:
#
#  - src/main.c is excluded: it is a four-line shim around smallclueMain,
#    and its main() is the one symbol that collides with AOK's.
#  - Every file is force-included with kernel/native_libc.h, which
#    redirects the libc surface onto AOK's VFS. Without it a plain open()
#    in an applet resolves against the *iOS* filesystem and quietly reads
#    the wrong file; tools/check-native-libc.py is the gate that keeps
#    that honest.
#
# Excluded feature groups, entry points stubbed in kernel/smallclue_glue.c:
# integration.c is the WITH_EXSH path into PSCAL's VM.
smallclue_excluded = ['main.c', 'integration.c']
# AOK's own sources compiled into libsmallclue, so that they are built with
# smallclue_c_args and therefore with kernel/native_libc.h force-included.
smallclue_extra_src = []

# gzip_app and tar_app were excluded for a real reason, and it was never the
# link line. zlib is a system dylib built against the HOST libc, so the gz*
# file API does host I/O on whatever path or descriptor it is handed --
# invisibly correct wherever a path exists on both sides, and quietly
# operating on iOS's filesystem the whole time. See
# deps/smallclue-shim/zlib.h, which reimplements those six calls over the
# redirected open/read/write and leaves the compression itself to zlib,
# whose deflate/inflate touch nothing but the caller's buffers.
if zlib.found()
    smallclue_extra_src += 'deps/smallclue-shim/zlib_guest.c'
else
    smallclue_excluded += ['gzip_app.c', 'tar_app.c']
    warning('zlib not found -- tar and gzip will be stubs')
endif

# checksum_app.c (md5sum/sha1sum/sha256sum) was on that list too, for the
# same shape of reason and with a better answer: it wants OpenSSL's EVP,
# SmallCLUE has OpenSSL because libgit2 and OpenSSH pull it in, and AOK
# links neither -- so three working commands were stubbed over one
# #include. deps/smallclue-shim/openssl/evp.h supplies that #include from
# CommonCrypto, which is in libSystem on macOS and iOS, so unlike zlib this
# needs nothing added to the Xcode project.
#
# Apple-only on purpose: elsewhere there is no CommonCrypto, and the honest
# stub is better than a build that fails at the include.
have_checksums = host_machine.system() in ['darwin', 'ios']
if not have_checksums
    smallclue_excluded += 'checksum_app.c'
endif

# --------------------------------------------------------------- openssh
#
# ssh/scp/sftp/ssh-keygen/ssh-copy-id, from the OpenSSH tree vendored at
# deps/smallclue/third-party/openssh. Like Nextvi it is a tree a plain
# checkout does not populate, so the build works either way and says so.
#
# Two things have to be true before it can be built, and they are checked
# separately because the fixes differ:
#
#  - the tree is there at all (ssh.c), and
#  - it has been CONFIGURED (config.h), with:
#
#        cd deps/smallclue/third-party/openssh
#        ./configure --without-openssl --without-zlib --sysconfdir=/etc/ssh
#
# --without-openssl is not a shortcut, it is the whole reason this links:
# AOK ships no libcrypto and no zlib, and the Xcode app targets link the
# meson archives by name with nothing else on the line. Configured that way
# OpenSSH falls back to its own bundled crypto and the link line is just
# "-lresolv" -- no new libraries and no change to the app project.
#
# The price, and it is a real one someone will hit: without libcrypto the
# client supports ED25519 KEYS AND chacha20-poly1305 ONLY. RSA and ECDSA
# keys -- including most keys people already have -- will not work, and
# `ssh-keygen -t rsa` will refuse. That is a deliberate trade, not a bug.
#
# The tree also has to be the PATCHED one: smallclue's
# fetch_dependencies.sh renames ssh.c/scp.c/sftp.c/ssh-keygen.c's main()
# to pscal_openssh_*_main() with sed, which is what
# deps/smallclue/src/openssh_app.c calls. An unpatched tree links four
# main()s against AOK's own.
openssh_dir = 'deps/smallclue/third-party/openssh'
have_openssh_tree = run_command(python, '-c',
        'import os, sys; sys.exit(0 if os.path.exists(sys.argv[1]) else 1)',
        meson.project_source_root() / openssh_dir / 'ssh.c',
        check: false).returncode() == 0
have_openssh = have_openssh_tree and run_command(python, '-c',
        'import os, sys; sys.exit(0 if os.path.exists(sys.argv[1]) else 1)',
        meson.project_source_root() / openssh_dir / 'config.h',
        check: false).returncode() == 0

if not have_openssh
    # src/openssh_app.c is the launcher (setjmp around fatal()/exit(), pty
    # handling, the re-entry split); openssh_shim.c and openssh_stubs.c only
    # exist to feed it. None of them compile without the tree's headers, so
    # they drop out together and kernel/smallclue_glue.c's honest "not built
    # into this AOK-Workstation" stubs stay.
    smallclue_excluded += ['openssh_app.c', 'openssh_shim.c',
                           'openssh_stubs.c']
    if have_openssh_tree
        warning('deps/smallclue/third-party/openssh is present but has no ' +
                'config.h -- ssh/scp/sftp/ssh-keygen will report "not ' +
                'built into this AOK-Workstation". Configure it with: ./configure ' +
                '--without-openssl --without-zlib --sysconfdir=/etc/ssh')
    else
        warning('deps/smallclue/third-party/openssh is not checked out -- ' +
                'ssh/scp/sftp/ssh-keygen will report "not built into this ' +
                'AOK-Workstation"')
    endif
else
    # src/openssh_stubs.c does two jobs, and only one of them survives
    # contact with a real OpenSSH: it implements the exit-context helpers
    # openssh_app.c calls, AND it defines four WEAK pscal_openssh_*_main()
    # that print "OpenSSH integration unavailable in this build".
    #
    # Weak loses to strong within one link -- but NOT across static
    # archives. The linker takes the first archive member that defines a
    # symbol and stops looking, so the stub satisfied openssh_app.c and
    # ssh.o was never pulled in at all: `ssh -V` printed "OpenSSH
    # integration unavailable" out of a binary that contained every line of
    # OpenSSH. So the file is compiled on its own (libopenssh_stubs, in the
    # top-level meson.build), with those four
    # names renamed out of the way rather than left to lose a race.
    smallclue_excluded += 'openssh_stubs.c'
endif

# Nextvi -- the editor `vi` runs -- is a submodule OF a submodule and is not
# populated by a plain checkout, so the build has to work either way. With
# the tree present its single translation unit is compiled in (vi.c
# #includes the other eight sources) and src/nextvi_stubs.c drops out; with
# it absent the stub's weak nextvi_main_entry prints "editor unavailable in
# this build" and `vi` exits 127. Populate it with:
#
#     git -C deps/smallclue submodule update --init third-party/nextvi
#
# The result is fixed at configure time, so populating the submodule
# afterwards needs a `meson setup --reconfigure` before ninja sees it.
nextvi_dir = 'deps/smallclue/third-party/nextvi'
have_nextvi = run_command(python, '-c',
        'import os, sys; sys.exit(0 if os.path.exists(sys.argv[1]) else 1)',
        meson.project_source_root() / nextvi_dir / 'vi.c',
        check: false).returncode() == 0

# Nextvi runs `!!` and `:!cmd` with fork+dup2+execvp, and a native program
# cannot fork. Upstream Nextvi therefore reports "fork failed" for the shell
# escape; a Nextvi carrying the NEXTVI_PLATFORM_SPAWN seam in term.c calls
# kernel/nextvi_glue.c's nextvi_platform_spawn instead and it works.
#
# Detected rather than assumed, so that both are correct builds: without
# the seam nothing here is compiled in and the escape fails honestly, and
# nothing has to be remembered when the submodule moves either way.
have_nextvi_spawn = have_nextvi and run_command(python, '-c',
        'import sys; sys.exit(0 if "NEXTVI_PLATFORM_SPAWN" in open(sys.argv[1]).read() else 1)',
        meson.project_source_root() / nextvi_dir / 'term.c',
        check: false).returncode() == 0

smallclue_src = []
if have_nextvi
    smallclue_excluded += 'nextvi_stubs.c'
    # Starts the commands that Nextvi runs; see the file.
    src += 'kernel/nextvi_glue.c'
    if not have_nextvi_spawn
        warning('this Nextvi has no NEXTVI_PLATFORM_SPAWN seam in term.c, ' +
                'so `!!` and `:!cmd` inside vi will report "fork failed"')
    endif
else
    # Loudly, because the runtime symptom is not: the stub's diagnostic is
    # written and then erased by the terminal reset SmallCLUE emits on the
    # way out, and the editor's status is discarded, so `vi` on a stub build
    # simply vanishes and reports success. That was reported from a device
    # as "vi exits immediately", and it took a build to reproduce.
    warning('nextvi is not checked out -- `vi` will be a stub that exits ' +
            'silently. Populate it with: git -C deps/smallclue submodule ' +
            'update --init third-party/nextvi')
endif
# The glob runs at configure time only, so a source file added to SmallCLUE
# was invisible to an existing build directory -- ninja and Xcode's meson.sh
# both went straight to a link that lacked it (sed_app.c, 2026-09-30).
# SmallCLUE's sources.txt lists every source, so it changes whenever one is
# added; reading it makes it a regeneration dependency, and the next build
# re-runs this glob. (CMakeLists.txt held that list until 2026-12-31.)
fs_mod.read(meson.project_source_root() / 'deps/smallclue/sources.txt')
# Space-separated, not newline: meson interprets \n inside its own string
# literals, which would break the one-liner before python ever sees it.
foreach f : run_command(python, '-c',
        'import glob, os, sys; print(" ".join(sorted(os.path.basename(p) for p in glob.glob(sys.argv[1] + "/src/*.c"))))',
        meson.project_source_root() / 'deps/smallclue',
        check: true).stdout().strip().split(' ')
    if f != '' and not smallclue_excluded.contains(f)
        smallclue_src += 'deps/smallclue/src' / f
    endif
endforeach

smallclue_includes = include_directories(
    to_root / 'deps/smallclue-shim',
    # Headers that exist on Darwin and not here. Gated so the shipping
    # build never picks up a stand-in for a header it really has.
    host_machine.system() in ['darwin', 'ios'] ? [] : to_root / 'deps/smallclue-shim/linux',
    to_root / 'deps/smallclue',
    to_root / 'deps/smallclue/src',
    to_root / 'deps/smallclue/common',
    to_root / 'deps/smallclue/compat',
)

smallclue_c_args = [
    '-include', meson.project_source_root() / 'kernel/native_libc.h',
    '-DSMALLCLUE_PLATFORM_SPAWN',
    # SmallCLUE is written against BSD/Darwin header visibility, where
    # ptsname_r, strptime and FNM_CASEFOLD are simply there. glibc puts all
    # three behind feature-test macros, so on Linux they vanish and the
    # compiler reports them as implicit declarations -- with strptime that
    # then cascades into an int-to-pointer error, because an undeclared
    # function is assumed to return int.
    #
    # Darwin ignores the macro, so this is unconditional rather than
    # host-gated. It has to be a -D and not a #define in a header: the macro
    # only counts if it precedes the first libc header, and the force-include
    # above is itself a header.
    #
    # Not noticed until 21a2a4a8, because until then no Linux build got past
    # the iconv probe at configure time to compile any of this.
    '-D_GNU_SOURCE',
    # dmesg's real body sits behind a __linux__ test, which is false for a
    # native program (compiled for the HOST) even though the kernel it talks
    # to IS Linux -- AOK's own. The shim routes klogctl to the guest's
    # syslog(2), so say so rather than letting the #else claim dmesg is
    # unsupported on a system whose /usr/bin/dmesg works.
    '-DSMALLCLUE_HAVE_KLOGCTL',
    # su, sudo and passwd need to read the guest's /etc/shadow and a crypt(3)
    # that speaks $6$. Both exist for native code now (the getspnam in
    # kernel/native_libc/system.inc, and kernel/sha_crypt.c), so the gates in
    # core.c can stop asking whether the HOST is Linux -- which it never is on
    # an app build -- and ask whether the capability is present, which is what
    # they meant.
    '-DSMALLCLUE_HAVE_SHADOW_AUTH',
    # mount and umount, for the guest kernel, which is Linux whatever the host
    # is (src/mount_app.c; kernel/smallclue_glue.c supplies the two calls).
    # This is what lets a native-mode root reach a distro root beside it:
    # mount-root.sh needs mount --bind and umount.
    '-DSMALLCLUE_HOST_LINUX_MOUNT',
    # login's last resort when an account's shell does not exist, ahead of
    # /bin/sh -- which a native-mode root has only as a link into /AOK/native,
    # and which a user can break. The terminal's root prompt must survive a
    # broken /etc/passwd (docs/native_mode_plan.md 4b), so it ends in a shell
    # that is part of the app.
    have_zsh ? '-DSMALLCLUE_FALLBACK_SHELL="/AOK/native/zsh"'
             : '-DSMALLCLUE_FALLBACK_SHELL="/AOK/native/sh"',
    # `md` with no arguments lists the documents in this directory, and
    # `md native-programs` resolves a bare name against it. The default is
    # $HOME/Docs, which an AOK guest has no reason to have -- so md looked
    # broken rather than empty. /AOK/docs is compiled into the app
    # (fs/aok-docs.manifest) and is always there.
    '-DSMALLCLUE_MARKDOWN_DOCS_DIR="/AOK/docs"',
    # uname() here is the guest kernel's (kernel/native_libc/process.inc's nlibc_uname),
    # so SmallCLUE must not swap in the host's hw.machine -- `uname -m` said
    # "iPad17,3" where scripts expect "aarch64" (#622).
    '-DSMALLCLUE_UNAME_FROM_KERNEL',
    # A guest shell has already expanded every pattern: rm must not glob again.
    '-DSMALLCLUE_ARGS_EXPANDED',
    '-w',  # vendored code, not ours to police
]

# core.c reaches for <curl/curl.h> under this, and gets
# deps/smallclue-shim/curl/curl.h -- which is on the include path above,
# ahead of the SDK's own on the one platform that has one.
if have_curl_shim
    smallclue_c_args += '-DPSCAL_HAS_LIBCURL'
endif

# src/openssh_app.c and src/openssh_shim.c reach into the vendored tree
# (sshkey.h, pscal_runtime_hooks.h), so libsmallclue needs its headers too
# -- but only when it is there, since include_directories() on a missing
# directory is a configure error.
openssh_includes = []
if have_openssh
    # OpenSSH 10.5 includes <sys/tree.h>, <endian.h> and friends directly,
    # which Darwin does not have. Upstream's configure generates forwarding or
    # empty shims into openbsd-compat/include and puts that on CPPFLAGS; the
    # AOK tree commits them instead, because it is built from a
    # hand-maintained config.h rather than configured.
    openssh_includes = [include_directories(
        to_root / openssh_dir, to_root / openssh_dir / 'openbsd-compat')]
    # ... and an OpenSSH old enough not to need them does not have the
    # directory at all, which include_directories() treats as an error.
    if fs_mod.is_dir(meson.project_source_root() / openssh_dir / 'openbsd-compat' / 'include')
        openssh_includes += include_directories(
            to_root / openssh_dir / 'openbsd-compat' / 'include')
    endif
endif

# libgit2, for SmallCLUE's git applet (src/git_app.c, ~13k lines of porcelain
# over it). It used to be a stub in every AOK build -- "libgit2 support is not
# enabled in this build" -- because SmallCLUE's own builds configure libgit2
# with OpenSSL and AOK links none. On Apple platforms it needs none: HTTPS
# through SecureTransport, SHA-1 through libgit2's bundled collision-detecting
# implementation, SHA-256 through CommonCrypto, regcomp, and the zlib already
# linked. deps/libgit2-shim holds the two headers libgit2's CMake generates
# for exactly that configuration (git2_features.h, git2/experimental.h);
# regenerate them with its cmake and these -D options if libgit2 is bumped:
#   USE_HTTPS=SecureTransport USE_SHA1=CollisionDetection
#   USE_SHA256=CommonCrypto USE_HTTP_PARSER=builtin USE_REGEX=regcomp
#   USE_COMPRESSION=zlib USE_SSH=OFF USE_AUTH_NTLM=OFF USE_AUTH_NEGOTIATE=OFF
#   USE_I18N=OFF USE_NSEC=ON
#
# Compiled as a native program's code: the native_libc.h force-include routes
# its files, sockets and DNS to the guest, exactly as SmallCLUE's are, and
# NO_MMAP keeps it from mapping a guest descriptor through the host. The
# sources are the same globs libgit2's CMake compiles for that configuration
# (checked equal, 177 files). A missing submodule, or a non-Apple host, keeps
# the stub: `git -C deps/smallclue submodule update --init third-party/libgit2`.
libgit2_dir = 'deps/smallclue/third-party/libgit2'
have_libgit2 = host_machine.system() in ['darwin', 'ios'] and \
    fs_mod.is_file(meson.project_source_root() / libgit2_dir / 'include' / 'git2.h')
libgit2_includes = []
if have_libgit2
    libgit2_src = []
    foreach f : run_command(python, '-c',
            'import glob, sys; r = sys.argv[1]; print(" ".join(sorted(p[len(r) + 1:] for d in ("src/libgit2", "src/libgit2/streams", "src/libgit2/transports", "src/util", "src/util/allocators", "src/util/unix", "deps/xdiff", "deps/llhttp", "src/util/hash/sha1dc") for p in glob.glob(r + "/" + d + "/*.c"))))',
            meson.project_source_root() / libgit2_dir, check: true).stdout().strip().split(' ')
        if f != ''
            libgit2_src += libgit2_dir / f
        endif
    endforeach
    libgit2_src += [libgit2_dir / 'src/util/hash/collisiondetect.c',
                    libgit2_dir / 'src/util/hash/common_crypto.c']
    libgit2_includes = include_directories(to_root / libgit2_dir / 'include')
    smallclue_c_args += '-DPSCAL_HAS_LIBGIT2'
endif
summary({'git (libgit2)': have_libgit2 ? 'yes -- SecureTransport, no SSH transport'
                                       : 'stub (deps/smallclue/third-party/libgit2 missing, or not Apple)'},
        section: 'Native programs')

# Nextvi's own flags: see libnextvi in the top-level meson.build.
if have_nextvi
    # A copy of the editor's state for each thread: see kernel/nextvi_glue.c.
    nextvi_c_args = smallclue_c_args + ['-DNEXTVI_TLS=__thread']
    if have_nextvi_spawn
        nextvi_c_args += '-DNEXTVI_PLATFORM_SPAWN'
    endif
endif

# --------------------------------------------------------------- openssh
#
# OpenSSH is not built as a library upstream: it is five programs that
# share a pile of .c files, and the Makefile links a different subset into
# each. AOK links ONE binary, so the subset has to be chosen here -- and
# the choice is not obvious, because "client" and "server" are not
# separated by filename. What follows is ported from SmallCLUE's own
# CMakeLists.txt, where it was derived one link error at a time; the
# reasons are kept because re-deriving them costs a day.
#
# Start from every .c in the tree, then drop, in groups:
#
#  - Other programs. ssh-agent, ssh-add, ssh-keyscan, ssh-keysign,
#    ssh-sk-helper, ssh-pkcs11-helper, sftp-server(-main) and sshd* each
#    have their own main(); only ssh/scp/sftp/ssh-keygen got the
#    main() -> pscal_openssh_*_main() rename, so the rest collide with
#    AOK's main() at link time. contrib/ is GUI askpass helpers (also with
#    their own main()), regress/ is the test suite.
#
#  - The server. auth2-*, auth-passwd/rhosts/shadow, monitor*, servconf,
#    session, serverloop, sshlogin, loginrec/logintest, sandbox-*: sshd's
#    privsep monitor, its config parser, its select loop, its utmp/wtmp
#    accounting, its sandbox. auth.c/auth2.c/sshlogin.c/serverloop.c have
#    generic-sounding names and were missed by the patterns above -- they
#    are server-only all the same, and once their own callees are gone they
#    fail to link. No client source calls any of them.
#
#  - Duplicate symbols, which is where the surprises live:
#      * ssh-pkcs11.c is the dlopen-based provider meant to run INSIDE
#        ssh-pkcs11-helper; the client side is ssh-pkcs11-client.c, which
#        talks to it over IPC. Both define pkcs11_add_provider and friends.
#        Same story for ssh-sk-client.c against ssh-sk.c.
#      * cleanup.c's cleanup_exit() is the trivial default (_exit(i));
#        clientloop.c defines a client-specific one that restores the
#        terminal and kills the mux proxy, and no-ops those safely when ssh
#        never started them. One binary, one cleanup_exit: keep the fuller
#        one. scp.c has a THIRD (closing remin/remout) -- that one is
#        renamed rather than dropped (openssh_special, below).
#      * sftp-realpath.c's sftp_realpath(path, resolved) resolves a LOCAL
#        path for the sftp *server*; sftp-client.c's sftp_realpath(conn,
#        path) sends a REALPATH request to the remote. The client wants the
#        second.
#      * dns.c (VerifyHostKeyDNS via SSHFP records) collides with
#        src/openssh_shim.c's deliberate verify_host_key_dns() stub, and
#        wants getrrsetbyname() besides. SSHFP lookups stay off, so dns.c
#        and getrrsetbyname*.c both go rather than the stub.
#
# Three files the broad patterns catch by accident and the client needs:
# monitor_fdpass.c (fd passing, used by ssh's mux), sshsig.c (ssh-keygen
# -Y), platform-pledge.c (a no-op pledge() on everything but OpenBSD).
openssh_excluded = [
    # own main()
    'ssh-agent.c', 'ssh-add.c', 'ssh-keyscan.c', 'ssh-keysign.c',
    'ssh-sk-helper.c', 'ssh-pkcs11-helper.c',
    'sftp-server.c', 'sftp-server-main.c',
    # server
    'auth.c', 'auth2.c', 'auth-passwd.c', 'auth-rhosts.c', 'auth-shadow.c',
    'servconf.c', 'session.c', 'serverloop.c', 'sshlogin.c',
    'loginrec.c', 'logintest.c', 'gss-genr.c', 'platform-tracing.c',
    # duplicate symbols
    'ssh-pkcs11.c', 'ssh-sk-client.c', 'cleanup.c', 'sftp-realpath.c',
    'dns.c',
    # reaches the host, and cannot be redirected any other way.
    #
    # mktemp.c exists in this build only to define _ssh_mkstemp(), the
    # umask-clamping wrapper that openbsd-compat.h's UNCONDITIONAL
    # `#define mkstemp(x) _ssh_mkstemp(x)` points every caller at
    # (everything else in the file is behind !HAVE_MKDTEMP, which Darwin
    # has). That macro lands AFTER the force-included native_libc.h and
    # overwrites its `#define mkstemp nlibc_mkstemp`, and then mktemp.c
    # opens with `#ifdef mkstemp / #undef mkstemp / int mkstemp(char *);`
    # -- deliberately undoing any redirection, including a -D on the
    # command line. So the routed mkstemp was quietly bypassed and
    # hostfile.c and ssh-keygen.c created their temp files on the DEVICE,
    # with the host fd number then handed to the routed fchmod/write/close
    # as if it were a guest descriptor.
    #
    # Dropping the file is what makes the redirection stick: nothing else
    # defines _ssh_mkstemp, so native_libc.h's `#define _ssh_mkstemp
    # nlibc_mkstemp` catches the rescan of openbsd-compat.h's macro and
    # every call site lands on the guest's mkstemp -- which already applies
    # the 0600 the wrapper's umask dance was for.
    'mktemp.c',
]
# Whole families, matched on the leading name: auth2-* and sandbox-* and
# sshd* are server; monitor* is the privsep monitor (minus monitor_fdpass);
# getrrsetbyname* is dns.c's dependency.
openssh_excluded_prefixes = ['auth2-', 'sandbox-', 'sshd', 'monitor',
                             'getrrsetbyname']
openssh_readded = ['monitor_fdpass.c', 'sshsig.c', 'platform-pledge.c']

# Two sources need a compiler flag that must not reach any other, so each
# is compiled into a one-file archive of its own. Same reason Nextvi has its
# own: meson can only vary flags per target.
#
#  - scp.c defines a THIRD cleanup_exit(), closing the four remote fds it
#    owns, unrelated to the clientloop.c one everything else resolves to.
#    Renaming it is scoped here so scp's own call sites -- the only callers
#    -- move with it.
#  - smult_curve25519_ref.c has a file-static helper called select(), which
#    native_libc.h's `#define select nlibc_select` turns into a second,
#    wrongly-typed declaration of nlibc_select. A -D cannot undo that (the
#    header is included after the command line), so a second force-included
#    header undefines it afterwards. See that header for the rule.
openssh_special = {
    'scp.c': ['-Dcleanup_exit=pscal_openssh_scp_cleanup_exit'],
    'smult_curve25519_ref.c': ['-include',
        meson.project_source_root() / 'deps/smallclue-shim/openssh_local_names.h'],
}

if have_openssh
    openssh_src = []
    openssh_special_src = {}
    # Paths relative to the tree, so the directory tests below can see
    # contrib/ and regress/. Space-separated for the same reason as the
    # SmallCLUE glob above: meson eats \n in its own string literals.
    foreach p : run_command(python, '-c',
            'import glob, sys; print(" ".join(sorted(p[len(sys.argv[1]) + 1:] for p in glob.glob(sys.argv[1] + "/**/*.c", recursive=True))))',
            meson.project_source_root() / openssh_dir,
            check: true).stdout().strip().split(' ')
        if p == ''
            continue
        endif
        base = p.split('/')[-1]
        keep = true
        # (libasr is OpenBSD's own resolver, for configure --with-asr: names
        # are looked up by the guest's getaddrinfo here)
        if p.contains('contrib/') or p.contains('regress/') or p.contains('/libasr/')
            keep = false
        elif openssh_excluded.contains(base)
            keep = false
        else
            foreach prefix : openssh_excluded_prefixes
                if base.startswith(prefix)
                    keep = false
                endif
            endforeach
        endif
        if openssh_readded.contains(base)
            keep = true
        endif
        if keep
            if openssh_special.has_key(base)
                openssh_special_src += {base: openssh_dir / p}
            else
                openssh_src += openssh_dir / p
            endif
        endif
    endforeach

    # OpenSSH brings its own glob (openbsd-compat/glob.c) and has to: sftp
    # globs REMOTE paths through GLOB_ALTDIRFUNC, handing glob() its own
    # opendir/readdir/stat that speak the SFTP protocol. Routing glob() to
    # nlibc_glob would both collide with that definition and, if it linked,
    # glob the local filesystem for a remote pattern. The compat glob calls
    # the ordinary directory functions underneath, and those are routed, so
    # local globbing still sees the guest. Same escape hatch bash uses --
    # see kernel/native_libc.h.
    #
    # Two names collide with the native bash in the same binary, out of the
    # ~170 translation units on each side. Renaming OpenSSH's rather than
    # bash's keeps each rename inside one archive: these two are declared in
    # OpenSSH's own headers and used only by OpenSSH's own sources, and none
    # of deps/smallclue/src reaches for either.
    #  - xmalloc: both are "malloc or die", but bash's is the one its whole
    #    tree and its readline are built around.
    #  - tilde_expand: OpenSSH's takes a const char *, bash's does not, and
    #    they expand different syntax.
    openssh_c_args = smallclue_c_args + [
        '-DNATIVE_LIBC_OWN_GLOB',
        '-Dxmalloc=pscal_openssh_xmalloc',
        '-Dtilde_expand=pscal_openssh_tilde_expand',
    ]
endif
