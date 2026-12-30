# Virtual machines: running Linux in QEMU, and the settings that make it usable

QEMU from a distribution's packages runs in AOK-Workstation, and boots a real
Linux kernel. It is slow: QEMU emulates the machine, and AOK emulates QEMU. Two
settings decide whether such a machine is usable on an older device at all. Give
a machine two processors only from build 581 on; before it, two were slower than
one.

For a virtual machine you mean to live in, use the sibling app, AOK VM, which
has the emulator built in. This page is for a kernel you want to try, or a test
that needs one.

Everything here was measured with arm64 machines on an arm64 filesystem.

## The two setups

Install QEMU with `apk add qemu-system-aarch64` (Alpine) or
`apt install qemu-system-arm` (Devuan, Debian). `vmlinuz` and `initrd.gz` are
the kernel and first filesystem you want to start.

**An older device** (measured on an A10X iPad Pro): one processor, and a clock
that follows the work done.

```sh
qemu-system-aarch64 -accel tcg -icount shift=3 -M virt -cpu cortex-a57 \
  -smp 1 -m 512 -nographic -no-reboot \
  -kernel vmlinuz -initrd initrd.gz -append "console=ttyAMA0 kpti=off"
```

**A fast one** (measured on a Mac with an M5 Max): two processors, and the
ordinary clock.

```sh
qemu-system-aarch64 -accel tcg -M virt -cpu cortex-a57 \
  -smp 2 -m 512 -nographic -no-reboot \
  -kernel vmlinuz -initrd initrd.gz -append "console=ttyAMA0 kpti=off"
```

We have not timed the devices in between: try both. `Ctrl-A` then `X` ends QEMU.

## What each setting does

**`kpti=off`** is a word for the machine's kernel, in `-append`. Linux can keep
its own memory apart from the programs' (kernel page-table isolation). Debian's
arm64 kernels turn that on in QEMU, because they load at a random address;
Alpine's `linux-virt` does not, and the word changes nothing there. With it on,
each time a program calls the kernel QEMU forgets where its translated code is
and looks memory up again. On the A10X one call took 6.4 ms with it and 0.16
without.

> **Leave it on when the machine runs programs you do not trust.** `kpti=off`
> takes away one layer between programs and the kernel *inside the virtual
> machine*. It changes nothing in AOK-Workstation or on the device.
> `mitigations=off` is no substitute: it left the isolation on.

To see which way a kernel went, look in the machine for:

```sh
dmesg | grep -i isolation
```

**`-icount shift=3`** ties the machine's clock to the instructions it has run.
Without it a kernel gets its clock interrupts in real time, 250 or 1000 a second
for each processor, and a slow device spends most of its time answering them.
It has two costs:

- the machine's processors take turns, so a second one brings nothing;
- its clock runs slow while it is busy, so times measured inside it are wrong,
  and so is its idea of the date after a while.

**A kernel with a slower clock** helps where `-icount` is not wanted. Debian's
arm64 kernels ask for 250 interrupts a second; Alpine's `linux-virt` asks for
1000. `grep CONFIG_HZ= /boot/config-*` tells.

## What to expect

One test: start Debian's 6.12 kernel for virtual machines, join a network, fetch
8 MB and send it back, stop.

| | `kpti` as it comes | `kpti=off` |
| --- | --- | --- |
| A10X, 1 processor, `-icount shift=3` | not measured | 202 s |
| A10X, 2 processors | over 600 s | 350 s |
| A10X, 1 processor | over 600 s | over 600 s |
| M5 Max, 2 processors | 66 s | 53 s |
| M5 Max, 1 processor | 80 s | 63 s |

Loading the kernel itself is not helped by `kpti=off`. Alpine's 6.18 kernel took
181 s on the A10X with `-icount shift=3`; without it, it did not finish in
1200 s with two processors.

## A network for it

As root, a `tap` interface joins the machine to AOK's network
([networking.md](networking.md)):

```sh
ip tuntap add dev tap0 mode tap
ip addr add 10.77.0.1/24 dev tap0
ip link set tap0 up
```

Add `-netdev tap,id=n0,ifname=tap0,script=no,downscript=no -device virtio-net-pci,netdev=n0`
to QEMU's command, and give the machine an address such as `10.77.0.2/24`.
