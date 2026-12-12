# Release Notes Since `builds/iSH-AOK_572`

25 commits. `/dev/notification` takes the whole of a notification iOS can show:
buttons, images, your own sound, scheduling, links, and a way to clear them all.
That work was contributed by Khabat Abdullah
([#684](https://github.com/emkey1/AOK-Workstation/pull/684)). Also: arm64
programs built for newer CPUs with return-address signing, as Debian, Ubuntu and
Fedora build them, no longer die with a segmentation fault at their first
function return.

## Before you update

**Saved sessions from 572 will not restore.** An image is tied to the build that
saved it. The guest boots fresh, and the resume picker marks such an image "can't be
restored".

## New

### Notifications

- **Buttons, images, links and scheduling.** A notification written to
  `/dev/notification` can carry up to 10 buttons, each of which can open a link;
  an image, from an `https` URL or as base64; a `url` opened when it is tapped; a
  subtitle, a thread to group it with others, and an interruption level. It can
  be delivered at a time (`at`) as well as after a `delay`, and can repeat.
- **Your own sound.** `sound` takes the path of a CAF, AIFF or WAV file in the
  guest, as well as `true` for the default sound.
- **`{"clear":true}` removes every notification the app posted or scheduled**,
  sets the icon badge back to 0, and empties the Notifications applet's list.
- **A pretty-printed file can be piped in.** A document may arrive in pieces, so
  `cat notification.json > /dev/notification` works at any block size.
- **A failed write says why.** An incomplete `echo`, an unknown field value, a
  sound that is not a sound file, or an image fetch from a private network
  namespace each fails with its own error instead of doing nothing.

[notifications.md](../../opt/AOK/docs/notifications.md) has every field, its limits
and its errors.

### arm64

- **Programs built with return-address signing run.** GCC and Clang end every
  function with `RETAA` when they target Armv8.3 or later with
  `-mbranch-protection=standard`, which Debian, Ubuntu and Fedora build with.
  The guest jumped to address 0 there, and the program died of a segmentation
  fault with nothing in the kernel log to say why. `RETAA` and `RETAB` now return
  like `RET`, and `BRAAZ`/`BLRAAZ` branch like `BR`/`BLR`. Nothing signs a
  pointer in the guest, so `/proc/cpuinfo` still does not list `paca`.
- **`LDAPUR` and `STLUR` run.** Armv8.4's load-acquire and store-release with an
  offset were "Illegal instruction"; compilers use them once they target v8.4.
  `/proc/cpuinfo` lists `ilrcpc`, and `AT_HWCAP` and `ID_AA64ISAR1_EL1` say the
  same. See [guest-cpus.md](../../opt/AOK/docs/guest-cpus.md).
- **Encodings that are not instructions are "Illegal instruction"**, as on the
  hardware. In the register-branch group, any bit pattern used to run as a
  branch.

## Behind the scenes

- **The development build on GitHub is built on our own Mac now.** GitHub's
  hosted Mac runners twice failed to take the job, so `tools/dev-ipa.sh` builds
  the `dev-latest` IPA and publishes it by hand, with the same steps the workflow
  used. The workflow can still be started from the Actions tab.
- **The Deploy Site workflow is gone.** It called a Netlify hook the repository
  has no secret for, and had failed on every release since July.
- **The book's regression-suite appendix is current**: 660 test programs.

## Tested

The guest regression suite on all five roots on an M5 MacBook Pro, at the commit
with the arm64 fixes (`8d877b47e`; what follows it is documentation and the build
number):

| Root | Tests | Failures |
|---|---|---|
| i386 Alpine | 496 | 0 |
| amd64 Alpine | 516 | 0 |
| arm64 Alpine | 436 | 0 |
| riscv64 Alpine | 426 | 0 |
| arm64 Devuan (glibc) | 436 | 0 |

The rest of the release gate passed too: amd64 Devuan (glibc), 516 tests with no
failures; the six runs of the tests that need the emulator started another way
(compressed memory, swap, the memory guard, rename across filesystems, and the crypto
and pixman accelerators); native mode, 115 checks; and Alpine 3.24 on arm64, 436
tests with no failures. The end-to-end test passed 7 of 7.

The two new arm64 tests fail on 572 and pass with this build, and they pass on an
M4's own cores under Linux, which is how what they expect was checked against the
hardware. `/dev/notification` was tested in an iPad simulator with the Alpine arm64
root: 25 checks of whole and pieced-together documents, the 10-second limit, sounds,
images and `clear`, all as documented. The simulator could not be given notification
permission, so no notification was actually shown there.

**Not run on a device.** No iPad or iPhone was connected for this build, and the
device leg was skipped.
