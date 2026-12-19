# Release Notes Since `builds/iSH-AOK_574`

Version 1.3.2, build 575. 36 commits. Mostly Wayland games: an on-screen
gamepad with tilt steering, two-finger scrolling, and fixes that get
SuperTuxKart, SuperTux and Neverball drawing right on the GPU, with OpenGL ES
3.0. Around them: a fix for iOS closing the app in the background, `exec` in
the native `sh`, and an app that now builds without a single compiler warning.

## Before you update

**Saved sessions from 574 will not restore.** An image is tied to the build that
saved it. The guest boots fresh, and the resume picker marks such an image "can't be
restored".

## New

- **An on-screen gamepad for Wayland games, with tilt steering.** The display
  menu's **On-Screen Gamepad** draws sticks, a d-pad, face buttons, bumpers
  and triggers over the desktop, and games find an Xbox-style pad at
  `/dev/input/event0`. **Tilt Steering** has
  tilting the device work the left stick, straight ahead with the top edge
  lifted 30 degrees as it is held to play; **Set Tilt Center Here** makes the
  way you hold it the centre, a **TILT** button on the pad turns it on and off
  (off for a game's menus), and **Tilt Left/Right** and **Tilt Up/Down**
  reverse each axis on its own. `/AOK/docs/gamepad.md` has the details.

- **Two fingers scroll the desktop.** With fingers as the pointer (the
  default) nothing scrolled, so a launcher or a list longer than the screen
  could not be scrolled at all; only Touchpad Mode sent wheel events. Now a
  second finger turns the touch into a scroll at the first finger, before any
  click reaches the desktop, and a Magic Keyboard trackpad or a mouse wheel
  scrolls under the pointer. One finger still moves, clicks and drags as
  before.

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
- **SDL games started from the Wayfire desktop's menu no longer hang before
  their window appears.** Wayfire asked SDL to draw its own title bars, and
  SDL 2's answer, given while it waited for its window to be shown, left it
  waiting for good. Wayfire now draws them, as labwc and sway already did.
- **Programs started from the desktop's menus try the GPU first**, and run in
  software only when the GPU cannot take them. Neverball from Wayfire's menu
  crawled on the software renderer though it runs well on the GPU. A GL choice
  made in `/etc/aok-gpu.conf` still wins.
- **`ping` gets its replies.** A connected ping socket threw away every echo
  request it sent while reporting it sent, so SmallCLUE's `ping`, which
  connects, heard nothing back, from `127.0.0.1` too.
- **`apt update` in a native companion with i386 added no longer warns about
  the aok-apt repository.** Its source now says it has arm64 and amd64 only. A
  source written by an earlier `aok-apt.sh` is updated at the next `sudo apt`.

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

- **No compiler warnings.** The app built with 224; it builds with none.
  Deprecated iOS calls are replaced (the Files extension's file types, document
  pickers, location authorisation, hardware-keyboard commands), and vendored code
  (dash, virglrenderer, MoltenVK, two Rust crates) is quieted in its own build
  files while AOK's own files inside dash keep every warning. Two of them were
  real bugs: the MotePad's Find Next overrode the action iOS 16's system Find
  sends, with a different argument, and the header every native program is
  built with turned those programs' own `noreturn` attributes into ones clang
  ignores.
- **The source cleanup is finished** (Phase 6 of `docs/code_cleanup_plan.md`).
  The four copies of the JIT's run loop are one, still compiled once per guest,
  and the app's 946-line boot method is twelve functions in boot order. The
  speed is the same.
- **A jump to address 0 in the iOS simulator** no longer kills an amd64 guest;
  it is a fault like any other. (On a device iOS ends the app first, before any
  handler can run.)

## Tested

- **The full release gate** on an M5 MacBook Air, on the code of this build: no
  failures on Alpine arm64 (461 tests), i386 (484), amd64 (485) and riscv64
  (450), Devuan arm64 (461) and amd64 (485), the seven configuration passes
  (zram, zswap, the memory guard, cross-device, crypto, pixman and a shared real
  filesystem) and the native-mode leg (119).
- **On an M4 iPad Pro** (iPadOS 27.0), each root booted under its own init:
  Alpine 3.24 aarch64 (446 tests), x86_64 (529) and Alpine 3.23 riscv64 (436)
  with no failures; Devuan 6 arm64 (446) and Alpine 3.24 i386 (510) each with
  one, the same one: `inet_bind_conflict` found no free port for one of its
  2352 pairs, a failure of the test's own setup rather than of a bind. It passed
  every time run alone on both roots, and now says why when it happens.
- **The fixes each have a test that fails without them**: `fakefs_write_lock`
  (three checks), `native_dead_stream` (6 of 36 echoes carried stale output),
  `poll_default_mask` (a case per file type, checked against Linux) and
  `native_dash_exec_pid` (two pids, where there should be one).

**Not run:** the end-to-end test, and anything on an iPhone.
