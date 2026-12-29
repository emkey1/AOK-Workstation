# Release Notes Since `builds/iSH-AOK_579`

Version 1.3.3, build 580. 71 commits. Programs that make a network interface of their
own run now, Tailscale among them; plain HTTP works again on devices with iCloud Private
Relay; an idle desktop takes 190 MB less memory; pipes are AOK's own, faster, and lose
nothing; and several ways to crash the app are gone.

## Before you update

**Saved sessions from 579 will not restore.** An image is tied to the build that saved
it. The guest boots fresh, and the resume picker marks such an image "can't be restored".

**Update from 579 if `apt` or `curl` stopped working with `http://` addresses.** On a
device with iCloud Private Relay on, 579 took every connection to port 80 for one that had
failed. 578 did not.

**Security, if other people have accounts on your guest.** A device, or a file of `/proc`,
`/sys` or the control groups, that was opened for reading could be written. An ordinary user
could so change the names and out-of-memory scores of root's processes. This never reached
outside the guest.

## New

- **`/dev/net/tun`.** A program can make a network interface and carry its packets.
  - **Tailscale runs inside AOK-Workstation**, tried on an M4 iPad and on a Mac: other
    machines of your tailnet reach the guest's services, and `ssh` and `curl` reach them
    by name or address. How to set it up, and what is not there yet, is in
    `/AOK/docs/networking.md`. iOS still suspends the app, and Tailscale with it, when it
    is in the background.
  - **`pasta`**, from the `passt` package of Alpine and Devuan, gives a private network
    namespace the device's network, and forwards ports into it: `/AOK/docs/namespaces.md`.
  - `ip rule`, routing tables and `ip route get` work, and `/proc/sys/net` belongs to each
    network namespace.
- **AOK says it is Linux 5.14**, where it said 5.10. It has had 5.14's system calls since
  579, except `io_uring` and `bpf`. 5.14 is the oldest kernel systemd does not call old.
- **`curl --cacert` and `wget --ca-certificate`** in the native programs, for a server with
  a certificate of your own.
- **`curl --data-urlencode`** in the native `curl`.
- **`F_SETPIPE_SZ`** sets a pipe's size, up to 1 MB.
- **`/proc/ish/gpu_memory`** says which program holds which GPU memory.
- **32-bit x86 programs have `statx`.**

## Less memory

iOS ends an app for its size, and most of AOK's was its own.

- **An idle Wayfire desktop on an M4 iPad** went from 806 MB to 614, and from 813 to 481
  once the app is off the screen.
- **Starting that desktop** peaks 100 MB lower: its wallpaper no longer fades in from
  itself. A `wf-shell.ini` you have edited is left alone; set `fade_duration` to 0 in it.
- **Compressed memory** starts before memory is short, and works faster when iOS warns or
  the app leaves the screen. An idle guest with 300 MB of text: 1,160 MB without it, 970
  with. Off the screen it reaches every program at once, where a full desktop's waited
  their turn, and a few pages coming back no longer stop it for ten seconds.
- **A program that ended left 22 KB behind** for as long as the app ran.

## Faster

- **Pipes**: a byte there and back between two threads takes 1.0 us instead of 2.65, and a
  stream of 4 KB writes goes at 6.2 GB/s instead of 2.9 (M5).
- **`poll` and `select`** remember what they waited with. Waiting on 100 quiet files took
  347 us of an M4 iPad's processor and takes 31; asking without waiting took 19 us and
  takes 0.8.
- **Threads no longer take turns** to use their descriptors, change their signal masks, wait
  on different locks or ask for their CPU time. With six threads the first two went from
  0.65 times one thread's rate to 4.8; four pairs of threads handing a word back and forth
  went from 240,000 rounds a second to 9 million.
- **`ls -l`** asks for each file's attributes in 1.5 us instead of 15, and opening
  `/dev/null` takes 4 us instead of 23 to 33, on an M4 iPad.

## Fixed: crashes and freezes

- **The native `curl` crashed the whole app** when it was given an option starting with
  `--data` that it did not know. `ytfzf`'s search does that with `--data-urlencode`
  (reported from TestFlight; thank you).
- **The app could crash as a program ended** and its pipe closed at the same moment, and,
  rarely, in 32-bit x86 programs making a call.
- **iOS ended the app** when the network changed just as it was being suspended.
- **Asking for a system call AOK does not have** killed a 64-bit program, where it should be
  told that there is none.
- **Some waits never ended**: opening a FIFO as if it were a directory, a pipe spliced into
  itself, `waitid` on a descriptor told not to wait, a read when another thread changed the
  file's flags, and a native shell started in a process namespace.
- **A signal handler with no room for its stack** is a `SIGSEGV` the program may handle, as
  on Linux.

## Fixed: elsewhere

- **Pipes** mixed the lines of several writers, and could lose part of a long write.
- **nginx**: as a proxy it answered 1 to 3 requests in a hundred with 502, and with
  `tcp_nopush` each answer came five seconds late.
- **Data could be lost** when a pipe or file was sent to a socket that was nearly full.
- **Copy in the terminal** did not always reach the clipboard on older versions of iOS.
  (Not yet confirmed on such a device.)
- **`epoll` with many ready files** told a server of the first few only, again and again.
- **Threads of one process** no longer undo each other's change: two that duplicated a
  descriptor could get the same number, and two that read one file the same bytes.
- **Servers on Unix datagram sockets**, such as `chronyd`, can answer their clients.
- **A program that is running cannot be overwritten** ("Text file busy"), so installers
  replace it the safe way.
- **`taskset` and `ionice`** settings are kept, and `nproc` goes by them. Where a thread
  runs is still for iOS to say.
- **`uname`** no longer hands programs bytes of AOK's own memory.
- **A script from the companion filesystem**, such as Debian's `nethack`, runs in native
  mode when its name is a link.
- **`ping`** no longer wakes for other programs' replies.
- **`curl --proto '=https'`**, as in Rust's install line, took the list for an address.
- **Native programs**: a download ends at once with Ctrl-C, `timeout` behaves as GNU's,
  a tool that runs out of memory says so, and `vi`, `micro`, `md`, `od`, `last`, `passwd`,
  `git`, `watch` and `openrsync` have fixes.
- **Some fifty system calls** give Linux's answer to a wrong argument, and many small rules
  are Linux's: file locks, long names, inotify's order, System V permissions, file size
  limits, sealed memory. They came from running the Linux Test Project here and on a real
  Linux kernel.

## Known limits

- **With compressed memory or swap turned on, a program that generates code can hang**, at
  100% of a processor: Node, QEMU and others like them. Both are off by default. The fault is
  older than 580, but 580 compresses sooner. Until the next build, turn both off in
  Settings > Workstation and restart the app.
- A save is still refused while the Wayland desktop or a GPU program is running. FUSE
  mounts do not survive a resume. Tuns do.
- `io_uring` and `bpf` are not there, nor are the firewall (`iptables`, `nftables`) and
  packet forwarding, so a guest cannot be a Tailscale subnet router or exit node, and
  `tailscale up` needs `--netfilter-mode=off`.
- pacman has not been tried with Landlock; its sandbox stays switched off.

## Tested

- **The release gate** on a Mac with Apple silicon, no failures: Alpine arm64 (603
  tests), amd64 (696), i386 (675) and riscv64 (590), Devuan arm64 (603) and amd64 (696),
  and native mode (128).
- **On an M4 iPad Pro**, each root booted by the app, no failures: Alpine i386 (675),
  x86_64 (696), aarch64 (603) and riscv64 (590), and Devuan 6 arm64 (603). Alpine's
  main runs came before the last change to compression; the passes that test it ran again
  after it.
- **No test is left out.** Those of features that are off by default ran in passes of
  their own on every root. One cannot run on iOS, `jit_null_dispatch`.
- **Saved sessions**: the save and restore tests, on a Mac.
- **These tests found two faults**, both corrected here: a few pages of memory coming back
  stopped compression for ten seconds, and on a full desktop it was slow to reach the
  largest programs, just when the app had left the screen.
- **It builds** with gcc and clang on Linux.

**Not run:** anything on an iPhone, suspend and resume of this build on a device, and a
whole game under Wine.
