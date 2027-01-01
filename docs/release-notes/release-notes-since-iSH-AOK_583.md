# Release Notes Since `builds/iSH-AOK_582`

Version 1.3.3, build 583. It ends several faults that could lose what a program wrote, and
makes system calls, starting a program, Java and ppc64le faster.

## Before you update

**Saved sessions from 582 will not restore.** An image is tied to the build that saved
it. The guest boots fresh, and the resume picker marks such an image "can't be restored".

## New

- **A filesystem that crashes the app at every launch no longer locks you out.** When
  AOK-Workstation closes before it finishes starting twice in a row, the next launch starts in
  Recovery Mode, without starting the filesystem, and says so. From there you can choose
  another filesystem, change the launch command, or look at Diagnostics, then tap Exit.
  Before, the way out was Recovery Mode in the iOS Settings app, which few knew was there.
- **iTerm2's inline images show without asking.** Images from `imgcat` or `chafa -f iterm`
  used to wait behind an Allow or Block question each time. File transfers sent the same
  way are refused, with a notice. See `/AOK/docs/terminal-images.md`.
- **More built-in commands**: `arch`, `cksum`, `column`, `expand`, `factor`, `groups`,
  `hd`, `hexdump`, `join`, `mktemp`, `nice`, `nproc`, `sha224sum`, `sha384sum`, `sha512sum`, `shuf`,
  `strings`, `sync`, `truncate`, `tsort`, `unexpand`, `uuidgen` and `xxd`. `patch` has `-R`,
  `--dry-run` and its other usual options, and reads git's diffs. `hexdump` takes formats of
  your own with `-e` and `-f`, as the one in util-linux does.
- **`stat` says when a file was made.** The `Birth` line was always `-`; `ls --time=birth` and
  `find -newerBt` work too. iOS keeps that time and has one rule of its own: a file whose
  modification time is set to before it, as `tar` and `cp -p` do, takes that as its birth too.
- **Programs can ask to be told before someone else opens a file** (file leases, `fcntl`'s
  `F_SETLEASE`). Samba uses them to keep its clients' copies right.
- **Pipes can keep each write apart** (`pipe2` with `O_DIRECT`), so that a read gets one
  message and no more. Programs that asked for it were refused.
- **Network bridges can be looked at and set.** `ip -d link`, `bridge link`, `bridge fdb`,
  BusyBox's `brctl` and `/sys/class/net/<bridge>/bridge` show what a container network's
  bridge and its ports are set to, and change it. Isolated ports stay apart, and a bridge
  takes its address from its ports, as on Linux. Its VLANs and its spanning tree can be set
  but do nothing.

## Fixed

- **A program with several threads could lose what it wrote, or take AOK-Workstation down.**
  In arm64, riscv64 and ppc64le programs, a value written across the end of a page just
  after another thread had touched new memory could go partly to the wrong place. It was
  rare. Every build since 559 has the fault, the App Store's too. amd64 and i386 programs
  were not affected.
- **Some text and data could come out wrong in arm64, riscv64 and ppc64 programs.** Appending
  to a string (`strcat`, `strncat`), or moving data within one buffer (`memmove`), could
  leave old bytes in the result when it ran over certain page boundaries soon after the
  program had started another one. It was rare and silent. amd64 and i386 programs were not
  affected.
- **Copying or filling much memory right after a fork** took far too long in arm64
  programs on Alpine, and in RISC-V and PowerPC ones: 64 MB took 3.3 seconds, and takes
  10 milliseconds now. The time grew with the square of the size, so small copies did
  not show it.
- **The terminal's cursor is what you chose.** A theme's Cursor Color was kept and never
  used. And after vim, fish or zsh had changed the cursor's shape and given it back, it was a
  blinking block, whatever Settings said; choosing the same shape again did nothing.
  `/proc/ish/defaults/cursor_style` and `color_scheme` can be written too, where every
  value was refused.
- **The Xfce desktop has the mouse pointer you choose.** Xfce's Mouse and Touchpad
  settings closed as soon as they opened, and the pointer stayed Adwaita's whatever Xfce had
  been told. The window opens, and a theme picked there shows at once. See
  `/AOK/docs/workspace.md` for the other desktops.
- **Built-in programs write seconds and time-zone offsets in the guest's time zone.** Where
  the guest's zone was not the iPad's, `ls --time-style=+%s` and zsh's `strftime %s` were out
  by the difference, and `stat` showed the iPad's offset beside the guest's time.
- **Built-in programs no longer follow a symlink they meant to refuse.** Started from an
  amd64, i386, riscv64 or ppc64le program, they told AOK so by arm64's number, which means
  something else there. `dd iflag=nofollow` followed it all the same.
- **A container's own temporary filesystem refuses files from users it does not know**, as
  Linux does, where AOK made them with an owner the container could not name.
- **`who` and `w` list the app's own terminal on Devuan.** The terminal opens while Devuan is
  still starting, and its boot scripts then empty the list of who is logged in, so you were
  missing from it until you logged in again. The app puts you back now.
- **`systemctl` and `git` show colours and links in the built-in `less`.** Both pass `less`
  its options in a form it did not know, so the page was full of `^[[0;1;32m` and
  `^[]8;;file://`, long lines wrapped and pushed the top away, and a page with room to
  spare still waited for `q`. `less` now has `-S`, which cuts long lines at the edge of the
  screen, and `-F`, which ends when everything fits, besides `-R`, and takes them from
  `$LESS` with or without the dash. A tester on an iPhone told us.
- **`less` and `md` no longer push the top of a page away when lines wrap.** A line that
  took several rows of the screen counted as one, so `git log` on a phone began somewhere
  in the middle. Pages are counted in rows now, and go on inside a line that is longer than
  the screen.
- **ppc64le programs no longer die with "Illegal instruction" in ordinary loops.** The
  processor lacked the AltiVec multiply-and-add instructions, which the compiler uses when
  a program sums an array, along with the 128-bit carries, `vpermxor` and the old pixel
  instructions. All 19 are there now.
- **Gamepads, `ntsync` and old terminal programs work on ppc64le.** That processor numbers its
  device requests its own way. AOK translated the gamepad's and `ntsync`'s twice, so they
  were refused, and did not have the older terminal calls (`TCGETA`) at all.
- **Programs that write their own code run the new code on ppc64le.** AOK ignored the
  instruction by which such a program (a JavaScript engine, say) announces that it wrote
  code over code, and went on running what was there before. Reading the processor's clock
  is also in order between threads now: one could see a time older than another had just
  passed it.
- **Function calls are twice as fast on ppc64le.** Every return and every call through a
  pointer went by way of AOK's slow path. They are level with the arm64 and riscv64 guests
  now, and a sort takes a fifth less time.
- **Java and other arm64 programs run faster.** What Java compiles as it goes was made of
  steps AOK took one at a time; about half of them now go several at once. Everyday Java takes
  about 16% less time on a Mac, `javac` and `awk` 12%, and `gzip`, Python and 7-Zip 6-7%. It is
  still far slower than on a real Linux machine.
- **Copying memory and handling text are faster on ppc64le.** AOK now does the work of the C
  library's `memcpy`, `strlen` and twenty more itself, as it did for arm64 and riscv64. Copies
  of up to 64 bytes are quicker on all three: a sort takes about a tenth less time on Alpine
  arm64 and riscv64.
- **ppc64le programs run about a quarter faster.** Two instructions that often follow each
  other now run as one step, as on arm64 and riscv64. Python and `gcc` take 25% less time,
  and a sort 23% less.
- **A crash near address zero is reported where it happened.** On arm64, riscv64 and
  ppc64le, a program that used a null pointer at an odd offset got a signal naming the wrong
  instruction and address, and one that catches such signals could be broken by it.
- **Encryption is up to 30 times faster on ppc64le.** That processor's own AES, SHA-2 and
  checksum instructions are there now, and OpenSSL uses them: AES-GCM, which most HTTPS
  connections use, went from 19 to 571 MB/s on a Mac, AES-CBC from 36 to 268, and SHA-256
  from 64 to 74. A program that used one of them used to die with "Illegal instruction".
- **The rest of a POWER8 processor's ordinary instructions on ppc64le.** A program that
  used 16-byte loads, stores or atomics (`lq`, `stq`, `lqarx`, `stqcx.`), a branch through
  TAR, or the PPR, DSCR or PVR register was killed with "Illegal instruction"; they all work
  now, and `gdb` can read and set the first three. The processor's record that a vector
  sum was clipped (VSCR's SAT bit) is kept too; it always read as "no".
- **`strace`, `gdb` and seccomp filters see the calls a ppc64le program makes.** Two calls
  that Alpine's C library uses for shared memory, semaphores, message queues and seeking
  (`ipc` and `_llseek`) were shown as other calls, and a filter that refused them did
  nothing. A tracer also saw another processor's flags from `fcntl(F_GETFL)`.
- **Single-precision multiply-and-add is exact on ppc64le.** Now and then the last bit of a
  sum was wrong, because it was rounded twice, and the negated forms rounded the wrong way
  in the modes that round up or down.
- **Programs are told how much stack a signal needs on every architecture.** arm64, riscv64
  and ppc64le programs were told nothing, and arm64 and ppc64le ones could set aside a signal
  stack too small to hold one, which then overwrote what was next to it. It is refused now,
  as on Linux.
- **`who`, `uptime`, `last` and zsh's `log` read login records on riscv64 and ppc64le.** The
  native ones took a Debian or Ubuntu system's records there for the longer kind that arm64
  has, and showed garbage or nobody.
- **Native `stty -g` prints ppc64le's own numbers on ppc64le.** Settings saved with it and
  with the system's own `stty` can be restored by either.
- **Programs that ask for a signal when arithmetic goes wrong now get it.** With glibc's
  `feenableexcept`, `gfortran -ffpe-trap` or the like, a division by zero, an overflow or an
  invalid operation should stop the program with "Floating point exception", or run its
  handler. In i386, amd64 and ppc64le programs nothing happened. Programs that don't ask are
  as fast as before.
- **Two floating-point records are right on ppc64le.** Rounding to an integer now records
  that the result was inexact, and `<` or `>` on a value that is not a number records that
  it was invalid.
- **The native `ssh`, `scp`, `sftp` and `ssh-keygen` are OpenSSH 10.7p2.** That is
  OpenSSH's release of 28 December, with its security fixes.
- **The native `ssh -L` and `ssh -D` work.** They signed in and then ended with
  "getaddrinfo: fatal error: name or service not known", unless the address to listen on was
  written out.
- **The native `scp` and `sftp` work without the distribution's own `ssh`.** They ended with
  "posix_spawnp: No such file or directory" where `openssh-client` was not installed.
- **The native `curl` reads options from a file (`-K`), takes `-Z`, and gives each URL its own
  `-o`.** `ytfzf` needs all three to show its thumbnails. With `-Z` the downloads are still
  made one after another. `--create-dirs`, which did nothing, now makes the directories, and
  `--output-dir` and `--remote-name-all` are there.
- **A download that fails no longer empties the file it was meant to replace.** The native
  `curl -o` and `wget -O` opened the file before they knew whether anything would come.
- **A lock in an arm64 program can no longer miss its wake-up.** A store and the read after
  it could change places where the program had asked for them in order, as Java does for
  every `volatile` field and C and C++ for `seq_cst`. Seen as a Minecraft server that stopped
  making its world, one thread waiting for another that was never told. Earlier builds have
  the fault too.
- **Stopping a timer stops it** when the program also said that its times are dates
  (`timerfd_settime` and `timer_settime` with `TIMER_ABSTIME`). It went off at once instead,
  and a program that kept stopping it was kept busy for ever.
- **A refused connection is always reported as an error by `poll`.** One time in six it was
  reported as ready only.
- **Memory that grows down as it is used** (`mmap` with `MAP_GROWSDOWN`) grows, where a
  program that went past its first pages was killed.
- **Nothing sent over a local socket is lost when one end stops reading.** After
  `shutdown(SHUT_RD)` or `SHUT_RDWR`, what had already arrived was thrown away, and the other
  program could go on sending to nobody. Now what arrived is still there to read, the sender
  gets "Broken pipe", and a program waiting on either end wakes up. A program whose peer
  closed without reading everything is told so ("Connection reset by peer"), as on Linux. A
  saved session remembers it all.
- **A program can drop a TCP connection and use the same socket again.** `connect` with an
  address of no family (AF_UNSPEC) resets the connection, or stops a listening socket, as on
  Linux. It was refused. It works in a container's network and through a `tun` device too.
- **A connection has the settings of the server socket it came in by,** as on Linux. One that
  was given a time limit for reading there had none, and could wait for ever.
- **A container's sockets keep the settings a program gives them.** `TCP_NODELAY`, the
  keep-alive times and about twenty more were taken and forgotten, so that a program that looked
  found something else.
- **A container has terminals of its own.** The `/dev/pts` a container mounts starts from 0
  and shows only what was opened in it, as on Linux; every one showed the whole machine's. The
  owner, mode and limit it was mounted with (`uid=`, `gid=`, `mode=`, `max=`) are followed, and
  a program holding one end of a terminal can open the other without its name (TIOCGPTPEER).
  Suspend and resume keep all of it.
- **The System V shared memory, semaphore and message limits can be set.** `sysctl -w
  kernel.shmmax=…`, `kernel.sem` and the rest were refused, which stopped a database's
  installer or `docker run --sysctl`. Each IPC namespace has its own, and
  `kernel.shm_rmid_forced` does what it says.
- **UDP, raw and ping sockets can have a filter** (`SO_ATTACH_FILTER`), as DHCP clients,
  some servers and Debian's `ping` put on theirs: only what the filter wants is received.
  `ping` warned that it had "failed to install socket filter" when it used a raw socket. A
  packet socket's filter and settings come back with a saved session.
- **A powerpc container's security profile, and a powerpc program under another's,**
  see device requests (`ioctl`) by the right numbers.
- **Looking at a device no longer opens it.** A program that only takes hold of a
  device's name (`O_PATH`), as runc does, used up a terminal number: `docker run -t` gave
  `/dev/pts/1` where Linux gives `/dev/pts/0`.
- **Multicast works in containers.** A program in a container's network can join a group,
  IPv4 or IPv6, and hears what the others on its bridge send there; joining was refused with
  "No such device", which stopped Avahi and programs that find each other that way. The
  time-to-live, the loop-back switch, sources to take or refuse, and the link to send by are
  followed, `/proc/net/igmp` and `ip maddr` list the members, and a saved session keeps them.
- **A UDP program in a container is told a datagram's time-to-live** when it asks
  (`IP_RECVTTL`), and a `/proc/net` file that is open stays about the network it was opened in.
- **Every network link has its own IPv6 address (`fe80::…`),** as on Linux, so a container
  and its neighbours can talk over IPv6 with nothing set up. The link is told with the
  address (`fe80::1%eth0`) in both directions, and `disable_ipv6` takes it away.
- **A container's UDP server is told who wrote to it even when the sender has already
  closed;** it read `127.0.0.1`, port 0.
- **Unix datagram sockets follow Linux where one is connected.** It takes messages from
  its peer alone, and can still send to others by name; when it turns to another peer, or
  finds its own gone, what was waiting is thrown away and the old peer is told.
- **Programs that talk over named local datagram sockets go on after a resume.** They lost
  each other: one that logs or reports to a service that way got an error, or nothing, until
  it was started again, and what a service had yet to read was gone. A program that had made
  a local socket and not used it yet can use it after a resume too, and a program that
  connects to a service then can ask whose it is.
- **busybox's `ping` says how far an IPv6 answer came** (`ttl=64`, where it said `ttl=-1`).
- **`traceroute` works inside containers and private networks**, out to the internet too. It
  saw only stars there. A router between two of them counts how often a packet is passed on
  and says so when that is too often, and a UDP port nobody has is answered: a program that
  asks a name server that is not running hears "Connection refused" at once, where it waited.
  `traceroute -I` no longer ends with "Socket is connected".
- **Programs that are not root see why a packet was lost** (`IP_RECVERR`, `IPV6_RECVERR`).
  The list of errors that a UDP or ping socket can ask for was always empty on IPv4, and on
  IPv6 named the wrong address.
- **`/proc/<pid>/pagemap`, `timers` and `clear_refs` are there**, for the memory tools and
  debuggers that read which pages a process has and which timers it set. Writing 5 to
  `clear_refs` starts `VmHWM`, the most memory it ever used, again from now.
- **`ping` and `traceroute` from a container work through a tunnel**, such as Tailscale's:
  the answers never found their way back into the container. A datagram from there to a
  port nobody has is refused at once too.
- **A program that asks how large a packet may be (`IP_MTU`) is told its link's own size**,
  over a tunnel or a container's network too. It was always 1500.
- **Native dash and zsh run a trap at once** when a script signals itself. After
  `kill -USR1 $$` the next command ran first.
- **Native `kill` takes process groups and real-time signals** (`kill -- -PGID`, `kill 0`,
  `RTMIN+3`), and `kill -l 9` says which signal that is. Native `ls` quotes names as GNU
  `ls` does in every `--quoting-style`, and native `find -newermt` reads "yesterday" and
  "2 days ago".
- **Native zsh: `wait` notices every trapped signal.** One sent by a job that then ended
  was missed now and then. `wait $a $b` waits for both when the first had failed, and a
  plain `wait` that a signal ended says so.
- **Two native `vi`s at once no longer crash the app**, in two terminals say. They shared
  one editor's state, so a second `vi` also began without the line that says what it
  opened. Each has its own now, and so has each `ktop`.
- **Native zsh starts a command itself.** A helper shell was between the two: a command that
  looked for its parent (`$PPID`), or sent it a signal to trap, found the helper. A command,
  or one in `$(...)`, takes 1.2 ms to start where it took 2.7, and the shell itself 3 where
  it took 6.
- **Native zsh, smaller things:** `set -x` shows your script's lines only; `$LINENO` and the
  line in an error are right inside `$(...)`; a read-only variable stays so there; nested
  backquotes work; `$(false)` as a whole command always has that command's status; `time`
  says how much processor time a command took, where it said 0; a pattern that matches
  nothing ends the command and not the script; `$OSTYPE` is `linux-gnu`; and the programs it
  starts are no longer given its own long list of function folders, which a distribution's
  zsh took up.
- **The Wayland Desktop's menu button no longer hides behind the key row.** With only the key
  row on screen on iOS 17, or after the keyboard had been hidden and shown again on iOS 27,
  the button, and the Launcher in its menu, could not be reached.
- **A program can ask which of its memory was written since it last asked**
  (`userfaultfd` with asynchronous write protection, and `PAGEMAP_SCAN`), as on Linux 6.7
  and later. Darling uses it to redraw only what changed.
- **System calls cost a third to almost half less**, on every architecture. Programs that
  read and write in small pieces gain the most.
- **Listing `/AOK` is twenty times faster.**
