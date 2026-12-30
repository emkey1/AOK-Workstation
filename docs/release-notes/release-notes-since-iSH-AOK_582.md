# Release Notes Since `builds/iSH-AOK_581`

Version 1.3.3, build 582. Docker runs, a saved session keeps its containers, and game
controllers work, for testing. It also ends a freeze that every build since July could run
into, when a program's threads passed signals on while its children ended.

## Before you update

**Saved sessions from 581 will not restore.** An image is tied to the build that saved
it. The guest boots fresh, and the resume picker marks such an image "can't be restored".

**Scripts that use signal numbers** with the native zsh, dash or tools: the numbers are
Linux's now; see Fixed.

## New

- **Game controllers, for testing.** Pair an Xbox, PlayStation, Switch Pro or MFi controller with
  the iPad or iPhone, or plug it in, and games in AOK-Workstation have it, with nothing to
  set up. Up to four can be connected, one a player. The first works the same gamepad as the
  on-screen controls, and both can be used at once; or make the on-screen
  one player 2 (**Gamepad Player** in the display menu), so that one controller is enough
  for two players. See `/AOK/docs/gamepad.md`.
  - **Not yet tried with a real controller**, only with iOS's virtual one: we have none. If
    you have one, please tell us which it is and how it does, at
    https://github.com/emkey1/AOK-Workstation/issues, with what `dmesg | grep gamepad` says.

- **Docker runs**, its own daemon and all: `sudo apt install docker.io docker-cli`, then
  `sudo service docker start` and `sudo docker run --rm alpine echo hello`. Images build, containers
  on one network find each other by name, ports can be published, and `docker-compose`
  works. Tried with Docker 26 on Devuan and Docker 29 on Alpine, with nginx, Redis,
  PostgreSQL and Python images. See `/AOK/docs/containers.md`, new, which covers Podman too.
- **A saved session has its containers in it.** With **Suspend to Disk** on, Docker and Podman
  containers go on where they were when the session is resumed, on the same networks and
  ports, and `docker` and `podman` still know them. The same goes for sandboxes
  (`bwrap`, `codex sandbox`) and for a systemd root whose services have private mounts. All
  of these were refused, or left out by **Save Anyway**. Open connections are closed, as
  before.

- **More container tools run**: containerd with `nerdctl`, and CRI-O with `crictl`, both from
  Alpine's packages, and WebAssembly images under Podman with `libwasmedge0`. `containers.md`
  has the commands.
- **Programs on amd64 may set their FS and GS bases themselves** (RDFSBASE, WRGSBASE and
  the two others, which Linux allows since 5.9). WebAssembly's `iwasm` ended with "Illegal
  instruction".

- **Programs that work with raw network packets can run** (`AF_PACKET` sockets, which were
  refused): DHCP clients, `arping`, and programs that capture packets. They see what
  passes on taps, tuns, and the links and bridges of containers. busybox's `udhcpc` gets
  an address across a bridge, and `arping` finds its neighbours; `tcpdump` itself has not
  been tried yet.
  - iOS does not show an app what passes on Wi-Fi or cellular, so those interfaces are
    reported as down to such programs.
  - TCP between two programs in AOK-Workstation is not shown.

## Fixed

- **`podman stats` and memory limits work without `sudo` in native mode.** Your logins are in a
  cgroup of your own, `/sys/fs/cgroup/user-1000`, as systemd arranges on Linux, so Podman can
  make one for each container. Before, `stats` could not tell a container's memory and
  processes from the machine's. A container made earlier gets one when it is next started.
- **`/dev/shm` is empty after a start**, as on Linux, unless a session is resumed. In native mode
  it is a directory on disk, and the first `podman` after a restart said "acquiring lock 0
  for container ...: file exists" of every container.
- **AOK-Workstation no longer freezes when a signal and the end of a program meet.** In a
  program that starts others from several threads, one thread passing a signal on to
  another while a child ended could stop everything for good: each held what the other
  waited for. It was rare, and has been there since July.
- **A resumed session keeps its files in `/run`.** Where `/run` is a directory of the root and
  not a tmpfs, as in native mode, it was emptied when the app started, also to resume a
  session. Podman then took the machine for restarted and its running containers for
  stopped, and pid files and the like were gone for other programs.
- **Programs that wait with an edge-triggered `epoll`** (nginx, Node, and all written in Go)
  no longer wait for ever for a connection to a container to be made.
- **An interface whose name has 15 characters is found by name.** `ip link show` listed it and
  then did not know it.
- **`iptables` in a container's network no longer aborts** when a rule names a UDP port. The
  cause, a UDP socket that kept its IPv6 address when it was connected to an IPv4 one,
  could abort anything that looks up a host name there.
- **What a server on 127.0.0.11 or another loopback address sends in a private network comes
  from that address**, and not from 127.0.0.1.
- **The first process of a container is not ended by a signal it has no handler for**, as on
  Linux: `docker stop` and `podman stop` of a plain `sleep` wait their ten seconds and then kill it.

- **`net.ipv4.ip_unprivileged_port_start` is there**, and holds: a program that is not root
  may bind the ports from there up. runc 1.4 sets it in every container's network and
  started none without it.
- **A cgroup has `cpu.weight`, and `/proc/irq/default_smp_affinity` can be read**, so CRI-O
  starts and `--cpu-shares` no longer ends a container. The weight is kept and has no effect,
  like `nice`: iOS decides which thread runs.
- **A program's stack is 128 KB from the start**, as on Linux, and not one page. Programs on Alpine
  that look for its end took what they were using for the guard below it; `iwasm` crashed.

- **`podman run --read-only` and `--tmpfs /run` work with crun**, Debian's default. They ended with
  "stat `run/lock`: No such file or directory". A directory that something is mounted over
  now stays what a program that has it open looks into, as on Linux.
- **`podman top` lists the container's processes**, and not all of the machine's. A `/proc`
  now shows the processes of the container it was mounted in, whoever looks at it.
- **The top cgroup has its `memory.stat`.** In a Devuan or Alpine root, a container started
  without root still has no figures of its own in `podman stats`, as on Linux without
  systemd.
- **A FIFO that is gone when a session is resumed no longer ends the resume.** Whoever had it
  open gets one without a name, with what was in it.
- **A server's socket is reachable after a resume when a client had just left.** It could lose
  its name to that client's connection, and then nobody could reach it.
- **What you compile in native mode runs.** `gcc hello.c -o hello && ./hello` in your home
  said "no such file or directory": `gcc` comes from the companion filesystem, and the
  program it made needs that filesystem's loader. It runs inside the companion now, as
  `gcc` did, and so does a script whose `#!` line names something only the companion has,
  such as `/usr/bin/python3`. In a folder the two do not share, `/opt` or `/root`, a program
  runs with the companion's libraries, and a script still does not run.
  - In 581, `/AOK/roots/Devuan/usr/bin/env ./hello` does it.
  - `gcc` called by its whole path, `/AOK/roots/Devuan/usr/bin/gcc`, finds its own parts.
- **Thousands of threads no longer use up the app's address space.** Every thread took 8 MB
  of it for its stack, used or not, and kept it until it was joined. An M4 iPad has
  some 60 GB, for all the app's programs together: `./bmt` of `/AOK/tools/iSH_benchmark.tgz` stopped at
  7,765 of its 10,000 threads, and while it held them no other program could start. A stack
  takes memory where it is used now. Making a thread is also about five times as fast.
- **Compressed memory no longer moves the same memory in and out all day.** An A10X iPad put
  away 4.5 GB in nine hours, and 89% of it came back. Memory that is wanted again within
  half a minute now has to lie unused for longer before it goes the next time. With a QEMU
  machine doing a little work every 20 seconds, four minutes put away 12 MB where build 581's
  code put away 190, and as much stayed compressed. Off the screen,
  and when iOS says memory is low, everything unused still goes at once.
- **The kernel's log no longer fills with "came straight back"**, twice a minute. It says so
  once; `/proc/ish/swap` counts how often, and has a new line, `back_too_soon`.
- **Threads that read or write different places of one file no longer take turns**, as
  databases do with `pread` and `pwrite`. Four threads now get 1.3 times the calls of one
  done, where they got a third.
- **`ulimit -f` holds for `pwrite` too**, and an append is measured at the end of the file. A
  program could write past the limit with either.
- **`bmm` measures floating point.** The float loop of `bmm2` and of `/AOK/native/bmm` spent
  most of its time moving the sum between two kinds of register. Its times are shorter now
  and do not compare with older ones; the integer times are as they were.
- **A DHCP server on a tap hears a machine that has no address yet**, such as a virtual
  machine asking for its first one, and can answer it. It is told which interface the
  question came by, and a program in a private network can bind to one
  (`SO_BINDTODEVICE`), which was refused. This is for servers such as `dnsmasq`.
- **A broadcast reaches everybody.** One sent to 255.255.255.255 or to a subnet's broadcast
  address went to a single program, and across a container bridge to nobody. Every
  program on the port hears it now, in every container on the bridge. As on Linux, a
  program has to ask for it first (`SO_BROADCAST`).
- **Firewall rules on `input` hold.** `nft add rule inet filter input tcp dport 2222 drop`
  was accepted and did nothing: the port still answered to the local network, over
  Tailscale and on the device itself. If you have such rules from an earlier build, the
  ports they name were open. Rules on `output` and `forward` worked. Two differences from
  Linux remain. A dropped TCP connection from outside is cut off at once instead of getting
  no answer, and pings to the device's own address are still answered, by iOS.
- **What one program sends another over loopback is no longer taken for a packet from
  elsewhere.** After many UDP packets from a tun or a tap, such as Tailscale's, a program
  could be given a port that had stood for a far machine, and for a minute what it sent
  seemed to come from there.
- **UDP over IPv6 with extension headers arrives** on a tun or a tap. It was lost.
- **Native mode's `git` can push to a server with a login.** It asks for the user name and
  password, as `git` does, where it failed without asking. It does not remember them;
  `GIT_USERNAME` with `GIT_PASSWORD`, or `GIT_TOKEN`, still save the typing.
  - `git config --global` works, and so does `git -c key=value`, which was ignored.
  - A commit with no `user.name` and `user.email` set is refused with git's own message. It was
    made in the name of "PSCAL User <pscal@example.com>". If you have such a commit,
    `git log` shows it.
  - `git push origin main` no longer reads the branch's name from memory that is out of use.
- **An answer by loopback in a private network is no longer lost** when an IPv4 program asks
  a server that listens on IPv6 and IPv4 with one socket.
- **A child's `SIGCHLD` is there when a wait returns the child.** It came a moment later, so on
  a busy device a handler could run for a child already dealt with, or a program that looked
  for the signal after `waitpid` did not find it. If the thread that started the child had
  ended by then, another thread's call was interrupted, or the signal was lost.
- **Signals have Linux's numbers in the native programs.** The native zsh, dash and tools used
  Apple's for some: `$?` of a program that `USR1` had ended was 158 instead of 138,
  `kill -19` continued a program instead of stopping it, and `trap ... 10` did not catch
  `USR1`. Names always worked. If a script of yours was written around the old numbers,
  it needs the usual ones now.
- **The native `timeout` ends the program it starts.** Given a program directly, as in
  `timeout 5 sleep 60`, it let it run to its end and then said the time was up. This came
  with build 580.
- **The native zsh works when it is started as `sh` or `ksh`**, by a link of your own. In
  `$(...)`, a pipe or a subshell it found no command by its name.
- **A UDP server that takes IPv6 and IPv4 with one socket hears IPv4** when it lets the system
  pick its port. iOS sometimes gave it a port that an IPv4 socket had already, and then
  that one got what was meant for it.
