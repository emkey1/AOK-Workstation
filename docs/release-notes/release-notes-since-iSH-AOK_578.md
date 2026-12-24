# Release Notes Since `builds/iSH-AOK_577`

Version 1.3.2, build 578. 32 commits. Wine 11 works on the 32-bit x86
guest, with its waits and signals in the kernel; a resumed session gets back its
shared memory, its mounts and its chroots; Wayland can have a Desktop of its own;
and 64-bit x86 programs run faster.

## Before you update

**Saved sessions from 577 will not restore.** An image is tied to the build that
saved it. The guest boots fresh, and the resume picker marks such an image "can't be
restored".

## New

- **`/dev/ntsync`, for Wine.** Linux's device for the semaphores, mutexes and
  events of Windows programs. Wine 10.15 and later uses it by itself; without it,
  every wait and signal is a request to wineserver. With Wine 11.0 on the i386
  guest, one signal and wait takes 4 to 5 us where it took 1060 to 1310.
- **Wayland on a Desktop of its own.** One of the Workspace's Desktops can be the
  Wayland desktop and nothing else, with no window frame, Dock or applet over it,
  while the others keep their windows. Choose **Wayland on Its Own Desktop** in the
  Workspace menu, or **Wayland** beside **New Desktop** in the Desktops applet. A
  running session moves there and back without ending.

## Faster

- **amd64.** Integer compares and their branches run as one step for all sixteen
  registers, instructions that read no memory no longer wait for the ones that do,
  and values stay in host registers across more instructions. How much it gives
  depends on the processor and the program:

  | | before | after |
  | --- | ---: | ---: |
  | Integer game kernel, M6: no more waiting (ns an entity) | 62.9 | 42.2 |
  | the same kernel, M6: then compare-and-branch | 41.6 | 34.3 |
  | the same kernel, M2: compare-and-branch | 70.6 | 56.7 |
  | SSE game kernel, M6: no more waiting (us a frame) | 802 | 642 |

  The waiting cost nothing on an M2, so that step gains nothing there. Whole
  programs gain less: 7-Zip and bzip2 2 to 3%.

## Fixed: Wine on the 32-bit guest

- **Wine 11 stopped with an assertion as it started.** A 32-bit program could map
  the last two pages below 4 GiB, which Linux never gives it.
- **It died with `SIGILL`** on the way out of a system call: `IRET` was missing.
- **It could not make a window,** and its first-time setup restarted itself for
  ever. A private mapping of a file did not show what was written to the file
  afterwards. On Linux it does, until the program writes to that page itself.
- **A program may map memory inside the room kept for its heap.** AOK refused, so
  Wine made 63,819 `mmap` calls to start. It makes 1,484 now, though starting takes
  about as long.

## Fixed: resuming a session

- **Shared memory is still shared.** After a resume each program had a copy of its
  own, and never saw what the others wrote. Files that were deleted while open come
  back too, up to 1 GB each.
- **Mounts come back, and a program in a `chroot` is still in it.** It used to come
  back in the machine's own root, with its mounts gone.
- **Smaller images.** Memory that is all zeroes takes no room: a Wine session's image
  went from 6.5 GB to between 121 and 214 MB.

## Fixed: elsewhere

- **Firefox crashed within a minute or two on arm64.** One instruction, `ands` of the
  zero register with a branch after it, tested the stack pointer.
- **A folder mounted from Files can be written by any guest user.** Only root and a
  user numbered 501 could, and `git` refused a repository there as somebody else's.
- **A second `/sys` can be unmounted** after it has been used, in a chroot for example.
  It stayed "busy" until AOK was restarted.
- **amd64 details that differed from the hardware:** an instruction that reads and
  writes memory and faults now changes nothing first, and reports a write; and a
  32-bit shift by zero clears the upper half of its register.
- **Full-screen Wayland:** the menu button no longer stays under the on-screen
  keyboard, and a session that fails with Maximize Screen Space on says why.

## Known limits

- A save is still refused while the Wayland desktop or a GPU program is running.
- System V semaphores and message queues, FUSE mounts, and whether a mount was shared
  do not survive a resume.
- Firefox is still slow: its WebGL is drawn in software, and its JavaScript is emulated.

## Tested

- **The full release gate** on Macs with Apple silicon, no failures: Alpine arm64,
  i386, amd64 (545 tests) and riscv64 (440), Devuan arm64 and amd64, the seven
  configuration passes and the native-mode leg. On Devuan amd64 one timing test,
  `rep_interruptible`, failed on a heavily loaded machine and passed 16 of 16 alone.
  The end-to-end test passes.
- **On an M4 iPad Pro**, each root booted by the app: Alpine i386 (523 tests), x86_64
  (545), aarch64 (451) and riscv64 (440), and Devuan 6 arm64 (451). One failure, on
  riscv64, was the test's own: `inet_bind_conflict` gave up looking for a free port
  inside a run of 84 that something else on the iPad holds. It now looks further, and
  passes there.
- **Suspend and resume on that iPad**, with Wine running in a `chroot`, programs sharing
  memory, and a program inside another installed root: all of them carried on.
- **The new tests for `mmap`, `/dev/ntsync` and the 32-bit limit pass on real Linux**,
  and the amd64 ones on AMD and Intel processors.
- **Ten tests of features that are off by default** (swap, compressed memory, the memory
  guard, the accelerators, a second mount) run in passes of their own, on Devuan arm64 on
  a Mac. The memory ones did not run on the iPad.

**Not run:** Wayland on its own Desktop on a device (simulator only), a whole game under
Wine, and anything on an iPhone.
