# Release Notes Since `builds/iSH-AOK_573`

Version 1.3.2, build 574. 145 commits. Most of them are a cleanup of the source code that changes nothing
you can see: the largest files are split into pieces and the copied code is
merged, with every move checked to leave the compiled code the same. Around it:
a System Console that could stop taking typing, `halt` and `shutdown -h` on
Devuan, a shell command for notifications, and a few system calls that now
answer as Linux's do.

## Before you update

**Saved sessions from 573 will not restore.** An image is tied to the build that
saved it. The guest boots fresh, and the resume picker marks such an image "can't be
restored".

## New

- **`/AOK/tools/notify.sh` posts a notification from the shell**, without
  writing the JSON `/dev/notification` takes. `notify.sh "make finished"` is a
  body alone, `notify.sh Build "make finished"` a title and a body, and options
  cover the rest: sound, delay, repeat, a link, an image, buttons, `--clear`.
  `-n` prints the JSON instead of posting it. `tail -1 log | notify.sh -t Build
  -b -` takes the body from standard input. See `/AOK/docs/notifications.md`.

- **An on-screen gamepad for Wayland games, with tilt steering.** The display
  menu's **On-Screen Gamepad** draws sticks, a d-pad, face buttons, bumpers
  and triggers over the desktop, and games find an Xbox-style pad at
  `/dev/input/event0`. **Tilt Steering** has
  tilting the device work the left stick, straight ahead with the top edge
  lifted 30 degrees as it is held to play; **Set Tilt Center Here** makes the
  way you hold it the centre, a **TILT** button on the pad turns it on and off
  (off for a game's menus), and **Tilt Left/Right** and **Tilt Up/Down**
  reverse each axis on its own. `/AOK/docs/gamepad.md` has the details.

## Fixed

- **iOS could close AOK-Workstation in the background while a file was being
  renamed.** A rename, delete, create or link held a lock on the filesystem's
  database for as long as iOS took to do the file operation itself, which in the
  background can be seconds, and iOS ends an app it suspends holding such a
  lock. The lock is now taken only after the file operation, for the moment it
  takes to record it. The Files app's renames and deletes changed the same way.
- **A killed native program's leftover output no longer turns up in a later
  program's.** A native program stopped by a signal (`seq | head -1` ends `seq`
  that way) could leave unwritten output behind, and a later native program
  would print it as if it were its own. Linux throws that output away, and now
  AOK-Workstation does too.
- **Waiting on four kinds of file never ended.** `poll` and `select` on the
  `/dev/pts` directory, an mqueue directory, a `/proc/<pid>/ns` file or an
  `fsopen` context waited for their whole timeout, where Linux says at once that
  they are readable and writable. And `epoll` now refuses the last two, as
  Linux does, rather than watching them for an event that never comes.
- **`exec` in the native `sh` kept the shell's pid only on paper.** The
  program it exec'd ran as a new process, so `sh -c 'echo $$; exec prog'` showed
  two pids, and a pid file written that way, or a supervisor waiting on the pid
  it started, followed the wrong process. `exec` now replaces the shell, as it
  does on Linux, and a native `sh` exec'd after it starts as a fresh shell. Each
  native `sh` also now gives its memory back when it ends.
- **A System Console that ignored the keyboard.** When two programs opened the
  same console at the same moment, each was given a terminal of its own, and the
  first of them to close left the one on screen connected to nothing: it showed
  `login:` and took no typing until the app was started again. init, the boot
  scripts and getty all open the console while the app is still launching, so it
  came and went with timing. An open now waits for the one before it, and both
  get the same terminal. It was reported from an iPhone as a terminal that did
  not respond while the rest of the app was fine; that report itself was not
  reproduced.
- **`halt` and `shutdown -h now` work on Devuan.** The guest went to runlevel 0,
  remounted its root read-only, and stayed there, because the kernel refused the
  `reboot()` call sysvinit and systemd make last. Halting, powering off and
  restarting now stop the machine, and the app shows its **System Halted**
  alert. AOK-Workstation cannot restart itself, so a restart halts too.
- **Programs that read an `/AOK` file through `poll` no longer wait for ever.**
  busybox `sh`'s `read` polls before reading, so `read x < /AOK/tests/README.txt`
  hung. These files are now always ready, as a Linux file is.
- **`recvmmsg` honours its timeout and waits for the rest of the batch**, as
  Linux does. It used to return after the first message whatever was asked, and
  ignored a bad or unreadable timeout.
- **i386: two old system calls answer.** The original `sigaction` (67), which a
  static binary from an older libc uses to install a signal handler, and
  `futimesat` (299) both failed with `ENOSYS`.
- **amd64: system calls 403 to 423 fail with `ENOSYS`**, as on x86_64 Linux.
  They are the 32-bit ABIs' `*_time64` calls, and fourteen of them had been
  answered on amd64, one with the wrong layout. Only a program probing for them
  could tell.

- **OpenGL programs on the GPU draw from client-side vertex arrays.** Mesa's
  glthread sends such a draw on as `DrawArraysInstancedBaseInstance`, which
  zink's OpenGL 2.1 / ES 2.0 context here does not have, so Mesa reported an
  error and drew nothing. `setup-gpu.sh` now installs a Mesa configuration
  rule that turns glthread off for zink; run `sudo sh /AOK/tools/setup-gpu.sh`
  again in a root set up before this build (the desktop setup page shows it as
  partly installed until then).

- **Triangle fans and triangle lists on the GPU no longer mix each other up.**
  Whether to convert a draw from a fan was decided from the topology a
  pipeline was first built with, but zink sets the topology per draw. After
  SuperTuxKart's menus drew their background images as fans, every string drew
  as a fan too, the letters smeared into wedges; a fan drawn after a list came
  out half drawn.

- **Programs on the GPU get OpenGL ES 3.0**, where zink had reported 2.0.
  `gpu-run`, the desktop menus' GPU-first launches and the GPU default now
  tell Mesa 3.0: all it lacks here is transform feedback, which few programs
  use and those would misdraw. SuperTuxKart runs its full renderer on the GPU
  rather than warning that the driver is too old. Run
  `sudo sh /AOK/tools/setup-gpu.sh` again to update `gpu-run` in a root set up
  before this build; set `MESA_GLES_VERSION_OVERRIDE` yourself to choose
  otherwise.

- **X programs find the desktop at `DISPLAY=:0` again.** Each session left its
  X display's lock in `/tmp`, which outlives the app here, and with the
  compositor getting the same process ID every launch those locks looked
  alive: Xwayland moved up a number each time (`:4` by the fifth launch), and a
  program told `:0` could not open a display. The desktop now clears locks
  left by earlier sessions before it starts, and keeps a running session's.

## Behind the scenes

- **The source cleanup** (Phases 0 to 5 of `docs/code_cleanup_plan.md`). Files
  of tens of thousands of lines are now directories of pieces: `fs/sock.c` became
  `fs/sock/`, and `jit/gen.c`, `jit/jit.c`, the gadget file `math.S`,
  `kernel/calls.c`, `kernel/signal.c`, `kernel/checkpoint.c`,
  `kernel/native_libc.c` and the big Objective-C controllers were split the same
  way. Each move was checked function by function to compile to the same machine
  code (`tools/check-same-code.sh`). The few real merges of copied code were
  checked with the full regression suite and, where the code is hot, a benchmark:
  the speed is the same within 2%. The run loops in `jit/jit.c` are not touched
  yet; they come last.
- **One list of tests.** Each test is one line in `fs/aok-tests.manifest`, which
  both publishes it to `/AOK/tests` and tells `setup-regressions.sh` to build and
  run it, on which guests and whether as root. Tests that were shipped but never
  run (`aio_basic`, `aio_threads`, `tty_hangup_reopen`, x86's `atomics32`) run
  now, and tests listed where they can only skip are listed only where they run.
- **`meson.build`** is split into a file per directory, with compile commands
  byte-identical to before.
- **Every checked-in generated file is checked against its generator**
  (`tools/check-generated.py`, 80 files). It found two stale; both are
  regenerated.
- **The book's regression-suite appendix is current**: 665 test programs, 615 of
  them listed.

## Tested

- **The full release gate** on an M5 MacBook Pro, on the code of this build: no
  failures on Alpine arm64 (410 tests), i386 (432), amd64 (433) and riscv64
  (399), Devuan arm64 (410) and amd64 (433), the seven configuration passes
  (zram, zswap, the memory guard, cross-device, crypto, pixman and a shared real
  filesystem) and the native-mode leg (115). `native_net_options` did not run:
  SmallCLUE's ping hears no reply on the command-line build.
- **On an M4 iPad Pro**, each root booted under its own init: no failures on
  Devuan 6 arm64 (437 tests), Alpine 3.24 aarch64 (437), x86_64 (519) and i386
  (500), and Alpine 3.23 riscv64 (427). Each skips the six tests a device cannot
  run (the forced-eviction swap controls, the memory guard's environment, and the
  ping above), and the riscv64 root also has no libpixman.
- **The System Console fix** in an iPhone simulator (iOS 27.0) with the Devuan
  arm64 root under its own init. The new test, `tty_open_race`, has eight
  programs open an unused console together. With the race held open for 20 ms,
  the build without the fix gave them separate terminals in 200 rounds of 200;
  the build with it, in none of 200.

**Not run:** the end-to-end test, and anything on an iPhone.
