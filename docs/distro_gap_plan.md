# Finding kernel gaps with other distributions

A plan, 2026-12-25. Nothing in it has been run yet.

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
| We report kernel **5.10**. That is the oldest systemd accepts, and it marks anything below 5.14 "old-kernel" | every systemd distribution; the next rise leaves us below the minimum |
| `fanotify` answers ENOSYS | udev; systemd 263 says it will become mandatory |
| cgroup2 has no `cgroup.kill` or `cgroup.freeze`, and lists cpu, io, memory and pids controllers without any of their files | systemd, container tools |
| No overlayfs | Docker and Podman, by default |
| No Landlock | pacman's download sandbox (`fix-pacman.sh` works around it) |
| No `io_uring` or `bpf` | mostly optional; programs fall back |
| `systemctl poweroff` left the guest running, seen once (docs/TODO.md) | every systemd distribution |

## How a failure is judged

The same tarball runs on real Linux, with the same checks, and the two results
are compared line by line. A failure that real Linux shares is dropped.

- amd64: camd, in Docker with systemd as process 1 (Linux 6.12).
- arm64: a Linux VM on a Mac (colima).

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

1. **Make AOK report what it lacks.** Today most unanswered calls are silent, so
   a program that falls back leaves no trace. Add `/proc/ish/missing`: each
   unanswered call, which program made it, how often. It also helps with
   ordinary bug reports.
2. **Write the script and prove it.** Run it on Devuan and on real Linux first.
   It must pass there, and must catch a fault planted on purpose.
3. **First three:** Debian, Ubuntu, Fedora. Label the differences, fix the
   "Wrong" ones, queue the rest. **Stop here and decide** whether the yield
   justifies the others.
4. **The rest**, in table order.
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
