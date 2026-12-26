# The filesystem layer's part of libish, in the order its objects go into
# the archive (see `src` in the top-level meson.build). libfakefs, the
# metadata database, is a library of its own, declared there.
fs_src = files(
    'aok.c',
    'mount.c',
    'fd.c',
    'inode.c',
    'stat.c',
    'dir.c',
    'generic.c',
    'file_handle.c',
    'path.c',
    'net_route.c',
    'real.c',
    'fake.c',
    'mmap_cache.c',

    'proc.c',
    'proc/entry.c',
    'proc/ish.c',
    'proc/net.c',
    'proc/sys.c',
    'proc/root.c',
    'proc/pid.c',

    'dyndev.c',

    'adhoc.c',
    'sock/calls.c',
    'sock/ckpt.c',
    'sock/file.c',
    'sock/msg.c',
    'sock/nat.c',
    'sock/net_emul.c',
    'sock/netlink.c',
    'sock/rtnetlink.c',
    'sock/sockopt.c',
    'sock/unix.c',
    'sock/wait.c',
    'net_vif.c',
    'pipe.c',
    'fifo.c',
    'host_fifo.c',
    'sockrestart.c',
    'lock.c',

    'dev.c',
    'mem.c',
    'tty.c',
    'tty-real.c',
    'pty.c',
    'tmp.c',
    'fuse.c',
    'overlay.c',
    'quota.c',
    'virtgpu.c',
    'input.c',

    'poll.c',
) + [
    # Generated: the files aok.c serves under /AOK, from the manifests (see
    # aok_generated_* in the top-level meson.build). No objects of their own.
    aok_generated_libs, aok_generated_tests, aok_generated_tools,
    aok_generated_docs, aok_generated_book,
]
