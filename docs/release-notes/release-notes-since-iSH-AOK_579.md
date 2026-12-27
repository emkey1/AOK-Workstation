# Release Notes Since `builds/iSH-AOK_578`

Version 1.3.3, build 579. 71 commits. File work on an iPad is several times faster and
threads no longer hold each other up; a security hole in opening files is closed; the
kernel gained overlayfs, Landlock, ACLs, keyrings and the rest of Linux 5.14's calls;
and a long list of crashes and freezes is gone.

## Before you update

**Saved sessions from 578 will not restore.** An image is tied to the build that saved
it. The guest boots fresh, and the resume picker marks such an image "can't be restored".

**Security: update if other people have accounts on your guest.** Since 30 August any
user of a guest could open any of its files, whatever its permissions, by setting one
stray bit in the flags of `open`. This never reached outside the guest. Two more:

- A set-id program no longer gains its rights when another process shares its working
  directory, as on Linux.
- A service that gives up root's capabilities has really lost them. Root was let
  through every check by its user number alone.

## Faster

- **Looking up files.** What a filesystem knows of its files is remembered in memory
  instead of being asked of its database each time. On an M4 iPad:

  | | before | after |
  | --- | ---: | ---: |
  | `ls -lR` of 55,000 files | 15 s | 3.8 s |
  | one `stat` | 70 us | 17 us |
  | opening and closing a file | 209 us | 46 us |

  A last step, counted separately, took an open from 28 us to 16 and `access` from 18
  to 2.4. On a Mac `stat` is about twelve times faster.
- **Threads that work at the same time no longer wait for each other** to make system
  calls, open files or look them up. With six threads on an M6, `clock_gettime` went
  from 0.28 times one thread's rate to 5.0, and opening files from 29,000 a second to
  76,000.
- **32-bit x86 programs with several threads**, such as games under Wine: eight threads
  calling through pointers got a third as much done as one alone. Now they get thirteen
  times what they did.
- **Programs that watch many files with `epoll`.** With 400 idle pipes a wait took 4.4 ms
  and takes 17 us. Wine without `/dev/ntsync` answers a request in 55 us instead of 680.
- **`poll` and `select`** are about seven times faster when something is ready.
- **SHA in the x86 guests** uses the device's own instructions: in the amd64 guest on an
  M6, SHA-256 went from 25 to 400 MB/s and SHA-1 from 62 to 610.
- **FUSE mounts** list directories with their attributes in one request, and keep names
  and attributes for as long as the daemon says.

## New in the app

- **One ssh host key for every filesystem.** Settings > sshd > Same Key in Every
  Filesystem. A device that boots another root no longer looks like another machine to
  `ssh`. Off until you turn it on.
- **A saved session comes back in the mode it was saved in**: shell, Workspace or Wayland
  display, whatever Startup Mode says.
- **The full-screen Wayland display's menu** has Save Session Now and Suspend and Exit,
  and Command-S saves there.
- **`motepad` is rewritten**: undo and redo, selection, cut, copy and paste with the
  device's clipboard, wide characters, and saves that keep a file's permissions, links
  and DOS line ends. Two open at once no longer mix.
- **Shortcuts' Run Command** says what went wrong when a boot failed or a question about
  a saved session is still open.
- **`/proc/ish/missing`** lists the system calls programs asked for that AOK does not have.

## New in the kernel

Much of this came from running other distributions beside a real Linux kernel and
comparing the answers.

- **overlayfs**, and fuse-overlayfs runs.
- **POSIX ACLs**, so `setfacl` and `getfacl` work, on FUSE mounts too.
- **Landlock**, the sandbox `xz` puts itself in.
- **fanotify, file handles and real keyrings.** inotify now hears of changes it was never
  told about.
- **Control groups that act**: memory, CPU and process limits, freeze and kill, and
  threaded groups (thanks to R0GUEEE, pull request 697). Cgroup and time namespaces.
- **All the system calls Linux had by 5.14**, except `io_uring` and `bpf`, and many later ones.
- **arm64 programs built for newer cores**: the v8.1 to v8.7 instructions AOK says it has
  are all there, half-precision arithmetic included.
- **AddressSanitizer, LeakSanitizer and ThreadSanitizer** programs start and run.
- **`chattr +i` and `+a`** are kept and enforced; `O_TMPFILE`; signal-driven I/O; memory
  that only its owner can read (`memfd_secret`); realtime policies are accepted and
  recorded.
- **More of `/proc`**: `ps` and `psutil` see processes whose main thread has ended, and
  `/proc/PID` has limits, locks, descriptor details, network tables and mapped files.
- **Networking**: loopback is called `lo`, `ip -6 route` works, UDP sends up to 65,507
  bytes, multicast works for Go programs, and urgent TCP data arrives.

## Saved sessions keep more

System V semaphores and message queues, which mounts were shared or read-only, tmpfs
files' attributes, keyrings, control groups, socket options, CPU time, and the time left
on a wait. A save is no longer refused because a program is forking or is waiting to
open a FIFO.

## Fixed: crashes and freezes

- **iOS closed the app in the background** while a program was writing files, when the
  app had been started there or no window had said that it left.
- **The whole app could stop** when a terminal or ssh connection closed as another
  process exited, when `ps` or `top` read a process taking signals, and in several rarer
  meetings of the same kind.
- **The app crashed** when a program closed a file one of its other threads was using,
  when an `epoll` set was closed at the wrong moment, when a closed terminal's device was
  asked about, and when an amd64 program read past the end of a shortened file.
- **Native zsh** could end the app while completing a word.

## Fixed: elsewhere

- **The audio player kept the app running in the background** after the music ended, at a
  cost in battery. It rests after three seconds now, and so does `/dev/dsp`.
- **A program that waits in one thread and adds in another**, as Go and Rust programs do,
  could hear of a ready connection up to a second late.
- **An address with no route is "network unreachable"**, so programs that try IPv6 first
  go on to IPv4.
- **Output to a full terminal was lost**, and a change of window size did not always
  reach a program.
- **Changing a deleted file through `/proc/self/fd`** could change another file that had
  taken its name.
- **Opening a filesystem in the Files app** no longer forgets the owner of files its
  guest has deleted but still uses.
- **Importing and exporting a filesystem** keeps capabilities and ACLs, so `ping` works in
  an imported one.
- **Compressed memory** gives its memory back, and works again after it has been full.
- **Native programs**: `su` takes its options on either side of the name, `cp -a` and `mv`
  keep attributes, `ps` has the usual options, and a zsh job that outlives its shell
  still has what it was handed.
- **Doom** starts without sound on fewer than four cores, where the sound took the time
  the game needed. `AOK_DOOM_SOUND=1` keeps it.
- **`tee` and `cat` in Ubuntu 26.10** work.

## Known limits

- A save is still refused while the Wayland desktop or a GPU program is running. FUSE
  mounts do not survive a resume.
- `io_uring`, `bpf` and `/dev/net/tun` are not there.
- pacman has not been tried with the new Landlock; its sandbox stays switched off.

## Tested

- **The full release gate** on a Mac with Apple silicon, no failures: Alpine arm64 (548
  tests), amd64 (641), i386 (619) and riscv64 (535), Devuan arm64 and amd64, native mode
  (121), and the end-to-end test.
- **On an M4 iPad Pro**, each root booted by the app, no failures: Alpine i386 (619),
  x86_64 (641), aarch64 (548) and riscv64 (535), and Devuan 6 arm64 (548).
- **No test is left out any more.** Those of features that are off by default (swap,
  compressed memory, the memory guard) run in passes of their own, now on the iPad too
  and on every root. One cannot run on iOS, `jit_null_dispatch`.
- **Saved sessions**: the save and restore tests on Devuan and Alpine, on a Mac.
- **These tests found two faults made since 578**, both corrected here: native programs
  could not lock files, and a program that made and removed files without a pause kept
  others from looking files up.
- **It builds** with gcc and clang on Linux.

**Not run:** anything on an iPhone, suspend and resume of this build on a device, and a
whole game under Wine.
