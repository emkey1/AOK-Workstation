# Release Notes Since `builds/iSH-AOK_576`

Version 1.3.2, build 577. 33 commits. A speed release for x86 programs,
32-bit games above all: x87 code at the precision Windows games use runs about
five times faster, and SSE code 1.3 to 1.6 times faster.

## Before you update

**Saved sessions from 576 will not restore.** An image is tied to the build that
saved it. The guest boots fresh, and the resume picker marks such an image "can't be
restored".

## Faster

One program doing a game's arithmetic (particles, skinning, transforms,
collision tests), in microseconds a frame on an M2 Pro Mac mini:

| build of the program | 576 | 577 | |
| --- | ---: | ---: | ---: |
| i386, x87 at double precision (Wine's default) | 4160 | 759 | 5.5x |
| i386, x87 at single precision (Direct3D 9) | 4202 | 872 | 4.8x |
| i386, x87 at extended precision (Linux's default) | 4089 | 3530 | 1.16x |
| i386, SSE | 1694 | 1038 | 1.6x |
| amd64, SSE | 1596 | 1222 | 1.3x |

- **x87 at single and double precision.** Registers are held as the host's own
  doubles for as long as their values fit, instead of in the 80-bit format, and
  runs of x87 instructions that compilers emit together execute as one step.
  The answers are the hardware's: a million random instruction sequences agree
  with an AMD Ryzen and two Intel processors. Linux programs start at extended
  precision, where the registers have to stay 80-bit, so they gain much less.
- **SSE and AVX arithmetic.** Each add, subtract, multiply or divide waited for
  the one before it, because it read the host's floating-point status first. It
  now reads it only when the result could need it.
- **More instructions run together** on i386 and amd64: two scalar SSE operations
  in a row, a load with the arithmetic after it, and a floating-point compare
  with its branch. On i386, SSE and x87 memory accesses work out their address
  in the same step.

How much of this a whole game gains is not measured yet. If you run one, please
say what you see (#692).

## New

- **`apt` in native mode can use a Devuan you already have.** The first
  `sudo apt` lists the Devuan arm64 filesystems installed and asks whether to use
  one, where it used to download another. One you also boot on its own is safe to
  pick: its services stay off while it is used this way, and start as usual when
  you boot it (#647).

## Fixed

- **i386 programs could take the wrong branch after a floating-point compare.**
  A signed condition (`jl`, `jge`, `jle`, `jg`, and `setcc` and `cmovcc` on them)
  straight after `COMISS`, `UCOMISS`, `COMISD` or `UCOMISD` read flags left from
  an earlier instruction. Compilers use the unsigned conditions there, so few
  programs would have met it.
- **x87 details that differed from the hardware**, on both x86 guests: `FFREE`
  left C1 set and `FCMOV` cleared it; `FPREM` and `FPREM1` cleared C0 and C3 for a
  NaN or an invalid operation, and set the denormal flag beside the invalid one;
  loading an empty register onto a full one reported an overflow, not the
  underflow; and a single-precision divide could drop an inexact flag pending
  in `MXCSR`.
- **A Ctrl+C with nothing to interrupt says so.** When a terminal has no
  foreground process group, Ctrl+C sends no signal, as on Linux, but left no
  trace. `dmesg` now has a line for it, which should help to find #687.

## Behind the scenes

- **Each new speed-up has a switch**, in `/proc/ish/i386_jit_fuse` and
  `/proc/ish/amd64_jit_fuse`, for ruling one out if a program misbehaves. They
  are listed in `/AOK/docs/proc-ish.md`.

## Tested

- **The full release gate** on an M5 MacBook Pro, on the code of this build: no
  failures on Alpine arm64 (446 tests), i386 (517), amd64 (535) and riscv64
  (436), Devuan arm64 (446) and amd64 (535), the seven configuration passes
  (zram, zswap, the memory guard, cross-device, crypto, pixman and a shared real
  filesystem) and the native-mode leg (121 checks). The end-to-end test passes.
- **On a 12.9-inch iPad Pro with an A10X** (iPadOS 17.7), each root booted under
  its own init, no failures: Alpine 3.23 i386 (517 tests) and x86_64 (535),
  Devuan 6 arm64 (446) and riscv64 (436), and Alpine 3.24 aarch64 (446).
- **x87 against real hardware**: `x87_held` holds 8,192 random sequences to an AMD
  Ryzen's answers, on both x86 guests, and on i386 with each new switch turned
  off in turn. A
  million more were compared between the i386 guest, the Ryzen, an Intel Arrow
  Lake and a Core i9-9980HK, all equal.

**Not run:** Need for Speed World or any other whole game, and anything on
iPadOS 27 or an iPhone.
