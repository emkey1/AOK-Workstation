# The kernel's part of libish, in the order its objects go into the archive
# (see `src` in the top-level meson.build). The glue for the vendored native
# programs -- nextvi_glue.c, bash_glue.c, zsh_glue.c, dash_glue.c -- is added by
# deps/meson/*, behind the same switch as the program it glues.
kernel_src = files(
    'init.c',
    'errno.c',

    'calls.c',
    'checkpoint.c',
    'ish_accel_crypto.c',
    'ish_accel_aes.c',
    'ish_accel.c',
    'ish_accel_pix.c',
    'ish_accel_pix_kernels.c',
    'user.c',
    'vdso.c',
    'task.c',
    'guestprof.c',
    'group.c',
    'log.c',

    'fork.c',
    'exec.c',
    'native.c',
    'native_bench.c',
    'native_io.c',
    'native_root.c',
    'guest_sshd.c',
    'foreign_exec.c',
    'native_libc.c',
    'native_fnmatch.c',
    'native_tz.c',
    'sha_crypt.c',
    'native_kqueue.c',
    'native_termcap.c',
    'native_syscall.c',
    'smallclue_glue.c',
    'openssh_glue.c',
    'ktop_glue.c',
    'native_transcode_glue.c',
    'acct.c',
    'exit.c',
    'time.c',
    'binfmt_misc.c',
    'mmap.c',
    'memcomp.c', 'zpool.c', 'zswap.c', 'swap.c', 'cgroup.c',
    'uname.c',
    'tls.c',
    'futex.c',
    'getset.c',
    'signal.c',
    'resource.c',
    'random.c',
    'misc.c',
    'seccomp.c',
    'aio.c',
    'eventfd.c',
    'ntsync.c',
    'pidfd.c',
    'inotify.c',
    'ipc.c',
    'sysvmsg.c',
    'sysvsem.c',
    'memfd.c',
    'ptrace.c',

    'fs.c',
    'fs_info.c',
    'xattr.c',
    'posix_acl.c',
    'rseq.c',
    'ipc_ns.c',
    'mqueue.c',
    'missing_calls.c',
) + [
    # Generated: the vDSO images vdso.c embeds, the SmallCLUE version for
    # native_root.c, and native_syscall.c's syscall numbers. They produce no
    # objects, so where they sit in the list changes nothing.
    vdso, vdso_amd64, vdso_arm64, vdso_riscv64, vdso_ppc64,
    smallclue_version_h,
    native_syscall_nums,
]

# poll and epoll, which come after fs/ (they sit on fs/poll.c).
kernel_poll_src = files(
    'poll.c',
    'epoll.c',
)
