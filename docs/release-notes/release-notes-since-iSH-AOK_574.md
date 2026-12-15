# Release Notes Since `builds/iSH-AOK_573`

3 commits, and one fix: a terminal that showed its prompt and took no typing.

## Before you update

**Saved sessions from 573 will not restore.** An image is tied to the build that
saved it. The guest boots fresh, and the resume picker marks such an image "can't be
restored".

## Fixed

- **A System Console that ignored the keyboard.** When two programs opened the
  same console at the same moment, each was given a terminal of its own, and the
  first of them to close left the one on screen connected to nothing: it showed
  `login:` and took no typing until the app was started again. init, the boot
  scripts and getty all open the console while the app is still launching, so it
  came and went with timing. An open now waits for the one before it, and both
  get the same terminal.

  It was reported from an iPhone as a terminal that did not respond while the
  rest of the app was fine. That phone was not at hand, so this is the defect
  that fits the report; the report itself was not reproduced.

## Behind the scenes

- **The book's regression-suite appendix is current**: 661 test programs.

## Tested

This build was made to have a build at Apple, and was tested as far as its one
change goes. The full release gate was **not** run.

- **The fix**, in an iPhone simulator (iOS 27.0) with the Devuan arm64 root booted
  under its own init. The new test, `tty_open_race`, has eight programs open an
  unused console together and checks that they share one terminal. With the race
  held open for 20 ms, the build without the fix gave them separate terminals in
  200 rounds of 200, as many as 8 at once; the build with the fix, in none of 200.
  Without that delay the race is too short for the test to hit while the app is
  idle: 400 rounds found nothing in either build. So the test passing says less
  than the test failing would.
- **Typing**, in the same simulator with the fixed build: the Session Shell ran
  what was typed, and the System Console's `login:` answered `root` with
  `Password:`.
- **The terminal tests** on an M5 MacBook Pro, all nine of them, on the six roots
  the gate uses (Alpine i386, amd64, arm64 and riscv64; Devuan arm64 and amd64):
  no failures.

**Not run:** the rest of the guest regression suite, the end-to-end test, and
anything on a device.
