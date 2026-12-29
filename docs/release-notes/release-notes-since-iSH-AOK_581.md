# Release Notes Since `builds/iSH-AOK_580`

Version 1.3.3, build 581. Not released yet: it waits for the Podman work. Containers run: Podman, with its network, as root or not, and from
native mode after `sudo apt install podman`.

## Before you update

**Saved sessions from 580 will not restore.** An image is tied to the build that saved
it. The guest boots fresh, and the resume picker marks such an image "can't be restored".

**Update if you use compressed memory or swap.** With either on, 580 could hang a program
that generates code; see Fixed. If you turned them off because of that, you can turn them on
again in Settings > Workstation, and restart the app.

## New

- **Containers with Podman**, tried on an A10X iPad and on a Mac, with Devuan's Podman 5.4
  and Alpine's.
  - `podman run`, `exec`, `logs`, `stop` and `build`, as root and as an ordinary user, with
    `crun` or `runc`.
  - **The network works as it comes**: a container reaches the Internet, `-p 8080:80` puts
    its port on the device, and containers on a network made with `podman network create`
    find each other by name.
  - **From native mode** too. `sudo apt install podman` puts it in the companion
    filesystem, and `podman` is there at the next login, as `sudo podman` is. How to use it, and what does not
    work, is in `/AOK/docs/native-companion.md`.
  - Images for arm64 run fastest. One for amd64 runs with `--platform linux/amd64`,
    under Podman's usual limits on system calls.
- **Bridges, NAT and packet filters.** `ip link add br0 type bridge`, `nft` and Alpine's
  and Debian's `iptables` work. A rule is asked about each new connection, not about each
  packet: `/AOK/docs/namespaces.md`.
- **A native root has control groups** at `/sys/fs/cgroup`, and each account has a
  `/run/user/<uid>` that is empty after every start (`XDG_RUNTIME_DIR`).

## Fixed

- **A program that generates code no longer hangs when that code has been compressed or
  swapped out.** Node, QEMU and other programs that write their own machine code could stop
  for good, with one thread at 100% of a processor, on arm64 and riscv64 guests. It needs
  compressed memory or swap, which are both off by default. The fault is older than 580, but
  580 compresses memory sooner, so it showed more.
- **A program that makes code while it runs no longer stops its own other threads** each
  time. A Linux machine in QEMU with two processors takes 59 seconds to start, fetch a file
  and stop, where it took 391 (M5 Max); with one, 122 where it took 190. Two are now the
  better choice.
- **riscv64: a function rewritten in place** could go on running as it was, because the
  call that announces new code (`riscv_flush_icache`) did nothing. The instruction for it,
  `fence.i`, took a tenth of a second each time.
- **A signal could break a 64-bit x86 program.** Coming back from a signal handler, two
  registers (`rcx` and `r11`) were sometimes overwritten, about once in some thousand
  signals. A program with a timer, such as one written in Go or a profiler, could crash or
  compute with a wrong value. A rarer form of it on 32-bit x86 is fixed too. arm64 and
  riscv64 guests were not affected. The fault is years old, and 580 has it.
- **A program for another processor was killed ("Bad system call") by a system-call filter
  that did not know its architecture.** A filter now sees such a program's calls as those
  of the processor the filter was written for, as on Linux with QEMU. Containers from amd64
  images were the ones that showed it.
- **Deleting one end of a `veth` pair** read a byte of memory that had been freed.
- **A companion filesystem set up with the first version of native mode** kept the DNS
  servers of the network it was set up on. It follows the device's now, from the next
  `sudo apt`.

## Known problems

- **A session with a running container cannot be saved.** Stop the container first.
- **Docker's own daemon** has not been tried.
