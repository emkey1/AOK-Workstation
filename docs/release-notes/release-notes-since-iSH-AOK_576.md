# Release Notes Since `builds/iSH-AOK_575`

Version 1.3.2, build 576. 6 commits. A quick release for 32-bit x86 games:
the i386 engine was missing six MMX-to-SSE conversion instructions, and a game
running through DXVK hit one of them tens of thousands of times a second.

## Before you update

**Saved sessions from 575 will not restore.** An image is tied to the build that
saved it. The guest boots fresh, and the resume picker marks such an image "can't be
restored".

## Fixed

- **32-bit x86 programs no longer stop on the MMX-to-SSE conversions.**
  `CVTPI2PS`, `CVTPI2PD`, `CVTPS2PI`, `CVTTPS2PI`, `CVTPD2PI` and `CVTTPD2PI`
  were missing from the i386 engine, so each ended the program with "Illegal
  instruction". Need for Speed World, through a modified DXVK, runs `CVTPI2PS`
  tens of thousands of times a second; it had only been running at all through a
  workaround that caught every one. They now run inline, on the same code the
  amd64 engine uses.
- **`CVTPS2PI` and `CVTTPS2PI` set wrong exception flags,** on amd64 guests as
  well as i386. They converted all four lanes of the source register and kept
  two, so whatever was in the other two could set the inexact or invalid flag in
  `MXCSR`. The results were always right; only the flags were wrong.

## Behind the scenes

- **The release script archives from a fresh clone.** `tools/release-aok.sh
  archive` configures dash itself first, which a new clone of a tag needs before
  Meson will build it.
- **Python on AOK, profiled.** Pure Python and `pip install` spend 82-99% of
  their time in the interpreter itself; the measurements are in
  `docs/guest_pc_sampling_2026_09.md`.

## Tested

- **The x86 legs of the release gate** on an M5 MacBook Air, on the code of
  this build: no failures on Alpine i386 (561 tests), Alpine amd64 (580) and
  Devuan amd64 (580). `netns_basic` failed once on i386 while all three legs
  ran at once, sharing the Mac's loopback, and passed three times out of three
  run alone. The arm64 and riscv64 guests, and native mode, are unchanged from
  575 apart from a test hook.
- **On an M4 iPad Pro**, on the Alpine 3.24 i386 and x86_64 roots each booted
  under its own init: `sse_mmx_cvt`, the SSE float and scalar suites checked
  against real hardware, and `x86_mmx_x87_alias`, with no failures.
- **The new test, `sse_mmx_cvt`, passes on an AMD Ryzen**, 32- and 64-bit, so
  its expectations are the hardware's. The build before this dies on it with
  "Illegal instruction" on i386, and it found the `MXCSR` flag bug on both
  guests.
