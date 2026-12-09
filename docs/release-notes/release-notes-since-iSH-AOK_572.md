# Release Notes Since `builds/iSH-AOK_571`

47 commits. Mostly a conformance release: the Linux kernel issued over 2,300
security notices in two weeks, and we checked AOK's own kernel against the
mistakes they describe. Where AOK made the same one, it now follows Linux's rule;
about thirty of those changes are below. Also: arm64 programs built for newer CPUs
no longer stop with "Illegal instruction" (contributed by Mr-Drinking,
[#686](https://github.com/emkey1/AOK-Workstation/pull/686)), and the Workstation
location in the Files app no longer crashes on a link to a root.

## Before you update

**Saved sessions from 571 will not restore.** An image is tied to the build that
saved it. The guest boots fresh, and the resume picker marks such an image "can't be
restored".

## New

- **arm64 programs that use `LDAPR` run.** Compilers emit this load-acquire
  instruction (Armv8.3's RCpc) whenever the CPU they target has it, without asking
  first. Google's Antigravity CLI (`agy`) stopped with "Illegal instruction" at
  startup; it runs now. `/proc/cpuinfo` lists `lrcpc`, and `AT_HWCAP` and
  `ID_AA64ISAR1_EL1` say the same. Its offset form, `LDAPUR`, is not implemented
  and not reported. See [guest-cpus.md](../../opt/AOK/docs/guest-cpus.md).

## Fixed

- **The Files app's Workstation location no longer crashes on a link to a root.**
  A symlink that led to a root's `/` (`ln -s / x`, or enough `..`) ended the File
  Provider extension when its folder was listed, and Files asked again as soon as it
  was back, so every visit to that folder crashed. 570's 33 TestFlight crashes were
  this, on one device. New Folder and imports at the top level of a root failed too,
  with "Couldn't communicate with a helper application". A link to a root now shows
  as a folder and opens as the root. The fault was in every build from 566.

### Closer to Linux's rules

Most were measured against Linux 6.12 or 6.14 first, and they come with
regression tests.

- **Files and permissions**
  - A set-user-ID or set-group-ID bit goes when a file's contents change, whatever
    call changes them, and only then.
  - An `O_PATH` descriptor is refused by every call Linux refuses it to.
  - An empty `security.capability` attribute is refused.
  - A filesystem belongs to the user namespace that mounted it: only an
    administrator there may remount it.
  - `truncate`, `aio`, `inotify` and the FUSE listing calls refuse the arguments
    Linux refuses.
- **Memory**
  - A sealed `memfd` stays sealed: `mprotect` cannot make its shared mapping
    writable, and `MADV_REMOVE` cannot zero it.
  - `brk` keeps the page the break lands in, and a failed `munmap` or `mremap`
    leaves nothing changed.
  - `mincore`, `madvise`, `msync` and `process_madvise` over a huge range cost what
    is actually mapped there, not the size of the range.
- **Processes and signals**
  - Queued signals are bounded by `RLIMIT_SIGPENDING`.
  - `timer_create` with `SIGEV_THREAD_ID` names a thread of the caller's own
    process.
  - `clone(CLONE_PIDFD)` with an unwritable pointer fails with `EFAULT` instead of
    hanging.
  - `seccomp`'s `TSYNC` reaches a thread that was still being created.
  - `PR_SET_SECUREBITS` means what it says.
  - On amd64, `sigreturn` restores the flags a program may set, and no others. On
    riscv64, vector state from a signal frame or a debugger is checked before use.
  - A `/proc/<pid>` file stays with the process, and the program image, it was
    opened on.
- **Namespaces**
  - User-namespace id maps are judged by who opened `uid_map` or `gid_map`.
  - Joining a mount namespace refuses a shared root.
  - Setting up a new network namespace with no host interface to name no longer
    reads past the end of its interface list.
- **IPC and sockets**
  - SysV IPC: `semctl` and every `IPC_STAT` check the object's mode, and message
    queues have Linux's limits.
  - `mq_notify`: a registration goes when its process closes the queue or exits.
  - Descriptors in flight over an `AF_UNIX` socket count against their sender.
  - A message's credentials are its sender's real ids, and values a sender chooses
    with `SCM_CREDENTIALS` reach the reader, after the same checks Linux makes.
  - `bind` follows Linux's conflict rule across IPv4 and IPv6, for TCP and UDP.
  - An `SO_REUSEPORT` group belongs to the user who created its first socket.
  - A netlink request needs its capability of the socket's opener as well as of
    the sender, and a netlink socket queues no more than `SO_RCVBUF` allows.
  - A length a program hands a socket call is only a length: it sizes nothing in
    the app.

## Behind the scenes

- **The repository no longer tracks its own copies of the Devuan images.** The
  build reads the bundled aarch64 image from the `deps/rootfs-manifest` submodule,
  which takes 96 MB out of every checkout. The image in the app is unchanged.
- **The book's regression-suite appendix is current again**: 659 test programs.

## Tested

The guest regression suite on all five roots on an M5 MacBook Pro, at the commit
being released, and on an M4 iPad Pro at the commit before #686, booting each root
on the iPad:

| Root | Tests | Failures on the Mac | Failures on the iPad |
|---|---|---|---|
| i386 Alpine | 496 | 0 | 0 |
| amd64 Alpine | 516 | 0 | 0 |
| arm64 Alpine | 435 | 0 | 0 |
| riscv64 Alpine | 426 | 0 | 0 |
| arm64 Devuan (glibc) | 435 | 0 | 0 |

On the Mac the rest of the release gate passed too: amd64 Devuan (glibc), 516 tests
with no failures; the six runs of the tests that need the emulator started another way
(compressed memory, swap, the memory guard, rename across filesystems, and the crypto
and pixman accelerators); native mode, 115 checks; and Alpine 3.24 on arm64, 435
tests with no failures. The end-to-end test passed 7 of 7 on the MacBook Pro.

#686 itself was not run on a device: the iPad's cable link failed before that leg.
Its test fails on 571 and passes with it on both arm64 roots on the Mac.
