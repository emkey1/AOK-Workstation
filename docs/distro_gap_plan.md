# Finding kernel gaps with other distributions

A plan, 2026-12-25. **Steps 1 and 2 are done** (2026-12-25): `/proc/ish/missing`
and `tools/distro-gap.py`. **Step 3 is done as well** (2026-12-26): Debian 14, Ubuntu
26.10 and Fedora 45, arm64, against Linux 6.18 ("What Debian 14, Ubuntu 26.10
and Fedora 45 found"). Before them Debian 13 amd64 with systemd 257 ran, built
on camd from Docker's `debian:trixie` ("What Debian with systemd found").

**The idea.** AOK-Workstation supports Devuan and Alpine, and tests on them. Both
avoid systemd, and neither is quick to use new kernel features. Other
distributions ask AOK's kernel for things ours never do, so they find gaps
before our own users meet them. What prompted this: a user booted Ubuntu 26.10
(arm64) and reported it stable.

**What does not change.** Devuan and Alpine stay the only supported roots.
Nothing here blocks a release. A fix goes into AOK's kernel or engine, never
into another distribution's root.

## What we already know is missing

From reading the source and the systemd documentation, before any run:

| Gap | Who asks for it |
| --- | --- |
| We reported kernel **5.10** (5.14 since 2026-12-27). That is the oldest systemd accepts, and it marks anything below 5.14 "old-kernel" | every systemd distribution; the next rise leaves us below the minimum |
| `fanotify` answered ENOSYS (in since 2026-12-26) | udev; systemd 263 says it will become mandatory |
| cgroup2 has no `cgroup.kill` or `cgroup.freeze` (fixed 2026-12-25), and lists cpu, io, memory (fixed) and pids (fixed 2026-12-26) controllers without any of their files | systemd, container tools |
| No overlayfs (fixed 2026-12-25) | Docker and Podman, by default |
| No Landlock (fixed 2026-12-26) | pacman's download sandbox (`fix-pacman.sh` works around it) |
| No `io_uring`, and no `bpf` (the device programs of a cgroup since 2026-12-29) | mostly optional; programs fall back, but crun and runc do not |
| `systemctl poweroff` left the guest running, seen once (docs/TODO.md); Debian 13 powered off every time | every systemd distribution |

## What the script found on Devuan

Step 2 was only to prove the script, on Devuan 6 amd64, but a supported root has
gaps too. 39 checks pass on both AOK and Linux 6.12; these do not:

| Gap | Label |
| --- | --- |
| Programs built with AddressSanitizer stopped as they started, on arm64 and amd64 (fixed, see below) | Wrong |
| overlayfs (fixed); `unshare -C` and `-T` (cgroup and time namespaces); `cgroup.freeze` and `cgroup.kill` (all fixed) | Missing |

On the fuller test roots, by itself, it also found: `fanotify`; `chattr` and
`lsattr` ("Not a tty"; `lsattr` fixed, `chattr +i` kept and enforced since 2026-12-27); `chrt -p` on Alpine (`sched_getattr`, fixed); and the
loopback interface being called `lo0`, as the Mac calls it (fixed).
These have not been compared with Linux in the same root.

Planted faults were all caught: a kernel whose `flock` grants every lock, and a
root with a wrong mode, a wrong owner and a file missing.

## What Debian with systemd found

Debian 13 amd64, systemd 257, against Linux 6.12: 132 checks and units pass on
both, no file differs, 11 gaps were left, the last two rows here among them. Fixed so far:

| Fault | What it did |
| --- | --- |
| The guest's standard streams were the host's own descriptors. An init closes them, the next files the guest opened took the numbers 0 to 2, and AOK's console went on reading and writing them | the command-line AOK crashed, or stopped on a ^C it "read" out of a library, in about half the boots; Devuan's did it too. The app does not start this way |
| Mounting devtmpfs on `/dev` reported success and mounted nothing | systemd could not give any service its credentials: journald, resolved, sysctl, sysusers, tmpfiles and udev's loader all failed, 11 units here. Any systemd that is not told it is in a container makes the same call |
| `umount` of a filesystem with another mounted in it succeeded, and left that one at a point that named nothing | Linux says EBUSY |
| Root kept every privilege after its capabilities were dropped: every check took uid 0 for all of them | a service with `CapabilityBoundingSet=` was confined by nothing, and `setpriv` was a no-op for root |
| A device on a read-only filesystem could not be opened for writing | `> /dev/null` failed once `/` was read-only: Devuan's halt script, any read-only root |
| `sched_setattr` and `sched_getattr` were missing, and root was refused the realtime policies | any unit with `CPUSchedulingPolicy=` failed (e2scrub_reap did), and `chrt -p` in BusyBox |
| A 64-bit program's stack was just under 4 GiB, arm64's address space was a bit short, `CLONE_UNTRACED` was refused, and a large mapping used in places, or held over a fork, got page tables for all of it | programs built with AddressSanitizer, LeakSanitizer or (arm64) ThreadSanitizer did not start; past that, the first two took gigabytes of host memory a second at a fork, ThreadSanitizer at its first thread |
| Loopback was called `lo0`, the Mac's name for it, and an interface had no `ifindex` under `/sys/class/net` | `ip addr show lo` and anything that binds to `lo` failed: no such device |
| There were no POSIX ACLs: `setfacl` said "Operation not supported" | logind's device rules, systemd-tmpfiles' `a+` lines, backups that carry them. The root filesystem, tmpfs and `/dev` now keep and enforce them |
| `memory.max`, `cgroup.freeze` and `cgroup.kill` had no files, though the memory controller was listed | `MemoryMax=` was not kept, and `systemctl freeze` failed. What is still absent is in docs/TODO.md |
| `pids.max` and the files that go with it were missing, though the pids controller was listed | `TasksMax=` and a container's `--pids-limit` limited nothing |
| There was no overlayfs, and a FUSE daemon was offered no features | container tools had nowhere to put their layers; fuse-overlayfs, their other way, ended as it started, and then on its first delete |

What is left, in the order worth doing:

| Gap | Who meets it | Label |
| --- | --- | --- |
| fanotify | udev in future | In since 2026-12-26 |
| `unshare -C` and `-T` | containers | Missing (fixed) |
| `/sys/fs/fuse/connections`, hugetlbfs, `clone3` | systemd falls back or skips the unit | Missing, harmless (`open_tree`, `add_key` and `bpf` were here; fixed) |

## What Debian 14, Ubuntu 26.10 and Fedora 45 found

arm64, against Linux 6.18 in virtual machines (`--vm`), 2026-12-26. All three
import, install and remove packages, and the two with an init boot to their
target and power off. Differences at first, and after what is fixed here:

| Root | Pass on both | Gaps at first | Gaps now |
| --- | --- | --- | --- |
| Debian 14, systemd | 146 | 11 | 7 |
| Fedora 45, systemd | 169 | 15 | 9 |
| Ubuntu 26.10, the base image, with no init | 34 | 5 | 3 |

Four of what is gone were the comparison's own (a serial port, the machine's
kernel modules, cgroups nobody had mounted). The rest were faults:

| Fault | What it did |
| --- | --- |
| `tee(2)` answered ENOSYS | Ubuntu's `tee` is Rust's, which takes any error for a full pipe and aborts: `make | tee log` ended in a panic, and with it `apt-get update | tee` |
| `fstatfs` called a namespace, a pipe and a socket "anon_inodefs" | systemd takes a descriptor for a namespace only if it is on nsfs, so `systemd-machine-id-commit` failed at every first boot |
| Importing a root dropped extended attributes, and exporting one too | Fedora's `newuidmap`, `newgidmap`, `arping` and `clockdiff` have capabilities and no set-uid bit, so they did not work; a root carried to another device lost its ACLs |
| `/AOK/persist`, `roots` and `fakefs` could be opened and not listed when nothing was mounted there | a walk of the whole tree with `nftw`, as in `getcap -r /`, ended there. Only the command-line AOK |
| `capget` with no place for the answer was EFAULT, and of another process EPERM | libcap opens with the first; `getpcaps 1` said nothing |

What is left:

| Gap | Who meets it | Label |
| --- | --- | --- |
| `unshare -C` and `-T` | containers | Fixed (tests/manual/cgroup_namespace.c, time_namespace.c) |
| `cpu.max` | `CPUQuota=` limits nothing | Built 2026-12-26 (`cgroup_cpu`) |
| `add_key`, `keyctl` | systemd before every unit, `su`, `sudo` | Fixed 2026-12-27: real keyrings (kernel/keys.c), kept by saved sessions. Before, `keyctl` said yes and kept nothing |
| `clone3` with CLONE_INTO_CGROUP | systemd, which falls back | Fixed |
| `bpf` | systemd, which falls back; crun and runc, which do not | Device programs of a cgroup since 2026-12-29 (tests/manual/cgroup_devices.c); nothing else |
| `/dev/hugepages`, `/sys/kernel/debug`, `tracing` and `config`, `/sys/fs/fuse/connections` | systemd skips the mounts | Missing, harmless |
| `chattr +i` | kept and enforced (2026-12-27) | Fixed |
| No `/dev/tty0` | `systemd-vconsole-setup` is skipped | Right: there is no console to set up |

**Which kernel to say we are.** Everything a program can see that Linux gained
from 5.11 to 5.14 is in, since the same day (tests/manual/linux_5_14_calls.c has
the last of it: MADV_POPULATE_READ and _WRITE, PTRACE_GET_RSEQ_CONFIGURATION,
SO_NETNS_COOKIE, SO_PREFER_BUSY_POLL, PR_SCHED_CORE), but for the cgroup files
listed in docs/TODO.md and what io_uring and bpf gained: AOK has no io_uring, and of
bpf only the device programs of a cgroup.
So nothing found stood in the way of 5.14, the oldest kernel systemd does not
call old, and AOK says it is that since 2026-12-27 (the build after 579).

## What AlmaLinux 10, Void and Arch found

2026-12-27. AlmaLinux is amd64, beside Linux 6.12 in Docker; the other two are
arm64, beside Linux 6.18 in virtual machines.

| Root | Pass on both | Gaps at first | Gaps now |
| --- | --- | --- | --- |
| AlmaLinux 10, systemd | 135 | 4 | 4 |
| Void, musl and runit | 45 | 3 | 1 |
| Arch, systemd | 155 | 7 | 7 |

One fault:

| Fault | What it did |
| --- | --- |
| With no route to an address, `connect` and sends said EHOSTUNREACH, as Darwin does, and not ENETUNREACH | Void's `xbps` tries a server's IPv4 address after ENETUNREACH and gives up after anything else, so on a network without IPv6 it could not download a package. Fixed: tests/manual/sock_no_route.c |

What is left, beside the rows above for systemd's mounts:

| Gap | Who meets it | Label |
| --- | --- | --- |
| `mount -o loop` | disk images | Missing: AOK has no block devices and no ext4 |
| `/proc/sys/fs/binfmt_misc` | systemd skips the mount | Missing, harmless |
| `python3 -m venv` over the check's 60 seconds on amd64 | it takes 43 s alone, and 3 s on Linux | Speed, not a fault |
| `systemd-hostnamed` had ended when it was looked at | nobody: its socket starts it again | Harmless |
| AF_PACKET | Void's `dhclient`, which has nothing to do | In since 2026-12-30; iOS's own interfaces are reported as down, so there is still nothing for it to do |

Void's boot used to stop on both sides: the check held a file open for writing
on `/`, which runit remounts read-only first. It holds none now.

## How a failure is judged

The same tarball runs on real Linux, with the same checks, and the two results
are compared line by line. A failure that real Linux shares is dropped.

- amd64: camd, in Docker with the root's own init as process 1 (Linux 6.12). The
  container is not privileged, because camd runs other services.
- arm64: virtual machines on a Mac with QEMU (`--vm DIR`), each booting the root
  on a disk of its own, with Alpine's `linux-virt` kernel (6.18). Its init is
  then a machine's and not a container's.

Each difference that is left gets one label:

| Label | Meaning | What happens |
| --- | --- | --- |
| Wrong | AOK answers, and the answer is not Linux's | Fixed first: it can affect Devuan and Alpine too |
| Missing, needed | The program stops or a unit fails | Queued, ranked by how many distributions hit it |
| Missing, harmless | The program falls back | Listed, not queued |

Every fix adds a small C test to `fs/aok-tests.manifest`, so the normal suite
guards it on Alpine and Devuan, without needing the distribution again.

## Which distributions

Each is here for something the others do not cover. Sizes are the downloads.

| Order | Distribution | Guest | Size | What it adds |
| --- | --- | --- | --- | --- |
| 1 | Debian 14 "forky" | arm64 | 86 MB | Devuan's closest relative, with systemd: what breaks here is systemd, not the packages |
| 1 | Ubuntu 26.10 | arm64 | 35 MB | Rust coreutils, dbus-broker; what users actually import |
| 1 | Fedora 45 | arm64 | 125 MB | Newest glibc and compiler, dnf and rpm |
| 2 | Arch | arm64 | in our test roots | Rolling, so always the newest systemd; a user already runs it |
| 2 | AlmaLinux 10 | amd64 | 82 MB | An amd64 distribution built for newer processors |
| 2 | Void, musl | arm64 | 102 MB | musl without Alpine's BusyBox, and runit |
| 3 | openSUSE Tumbleweed | arm64 | 41 MB | zypper; a second rolling systemd |
| 3 | Gentoo | amd64 | 268 MB | Builds everything it installs: load on fork, exec and the compiler |

Ubuntu's comes from cdimage.ubuntu.com and the rest from
images.linuxcontainers.org. NixOS is left out for now: it ships only as a
squashfs image.

## What each one runs

One script, the same for every distribution and for real Linux:

1. **Import.** Owners, modes, links and capabilities match the tarball.
2. **Packages.** Refresh, install, upgrade everything, remove.
3. **Boot.** Reaches multi-user; list of failed units; a login and a user
   session; restart and power off.
4. **Use.** gcc, Python, Node, Go, Rust, Java, git, tmux, ssh; then bubblewrap
   and Podman.
5. **systemd's own tests.** Distributions package them (`systemd-tests`):
   small programs that call the kernel the way systemd does.

## Steps

1. **Make AOK report what it lacks. Done.** `/proc/ish/missing` has each
   unanswered call, which program made it and how often (`kernel/missing_calls.c`;
   for users, `opt/AOK/docs/proc-ish.md`).
2. **Write the script and prove it. Done.** `tests/distro/distro-check.sh` runs
   in the root; `tools/distro-gap.py` runs it on both sides and writes the
   report, in about 50 seconds:
   `tools/distro-gap.py all --tar ROOT.tar.xz --out build/distro/NAME --host camd`
3. **First three:** Debian, Ubuntu, Fedora. Label the differences, fix the
   "Wrong" ones, queue the rest. **Stop here and decide** whether the yield
   justifies the others.
4. **The rest**, in table order. Arch, AlmaLinux and Void are done; openSUSE and
   Gentoo are left.
5. **Linux Test Project.** The kernel community's own system call tests, which
   this project has never run. It needs no other distribution and may find more
   than all of them; it goes last only because its output needs the labelling
   worked out in step 3.
6. **Keep it going.** One sweep per release cycle, before the freeze. Pack the
   roots into `emkey1/aok-test-roots`, not into `build/`.

Runs go on the M6 Mac, with camd as the amd64 reference. An iPad runs only the
boot step, for one distribution, because memory limits and suspension differ
there.

## Decide after step 3: which kernel to claim

Moving from 5.10 to 5.14 would take us off systemd's minimum. The number is a
promise, though: software that reads it expects that release's features. The
sweep will show which 5.11 to 5.14 features programs really use. Claim 5.14
only once those are in.

## Sources

- systemd's [README](https://raw.githubusercontent.com/systemd/systemd/main/README)
  (kernel versions) and [NEWS](https://raw.githubusercontent.com/systemd/systemd/main/NEWS)
  (fanotify), read 2026-12-25.
- [Ubuntu 26.10 base images](https://cdimage.ubuntu.com/ubuntu-base/releases/26.10/release/)
  and [linuxcontainers.org images](https://images.linuxcontainers.org/), sizes
  read 2026-12-25.
- [Ubuntu 26.10 release coverage](https://phoronix.com/news/Ubuntu-26.10-Released)
  (Rust coreutils).
