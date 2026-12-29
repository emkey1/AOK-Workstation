# /dev/net/tun: plan

Asked for on 2026-12-25; order decided on 2026-12-28. **pasta first**, which gives
a private network namespace a way out to the machine's network; then the main
network, for Tailscale and wireguard-go. One design has to serve both.

## What is there, and what is missing

A socket of a private network namespace is not the host's TCP or UDP. It is a
host AF_UNIX socket, with its ports in a table of AOK's own
(fs/sock/net_emul.c), and links (veth, dummy) in another (fs/net_vif.c). Two
sockets of the namespace talk to each other, or across a veth, without a packet
ever being made.

A program that holds a tun reads and writes packets. So something has to turn
what those sockets say into packets, and packets into what they hear: a TCP/IP
stack, which AOK does not have.

## Where it stands (2026-12-28)

Parts 1 to 4 are done. pasta, as Alpine and Devuan package it, connects a private
network namespace to the machine's network: TCP, UDP and ping out, and ports
forwarded in both directions, over TCP at 4 to 6 Gbit/s on an M5 Mac. The tests
are tests/manual/tun_device.c, tun_tcp.c (a program that plays the far end),
netns_routes.c, netlink_strict.c, tcp_ends.c and ping_sockets.c, each of which
passes on Linux 6.12 as well. **Part 5, the main network, is not begun**, and
`TUNSETIFF` there is EOPNOTSUPP: with a link that comes up and carries nothing, a
VPN would say it is connected. What is still missing in a private namespace is in
[TODO.md](TODO.md).

Found by running pasta, and wrong for other programs too: a pipe spliced into a
non-blocking socket lost what did not fit (tests/manual/splice_short.c); a native
shell in a process namespace could not wait for its children (native_pidns.c); a
connection registered with epoll before its connect() was reported hung up; and a
socket's read or receive of nothing at all waited.

## The parts

### 1. The device (no stack needed)

fs/tun.c: the node (misc 10:200, mode 0666), `TUNSETIFF` with IFF_TUN, IFF_TAP,
IFF_NO_PI and IFF_TUN_EXCL, the other ioctls, read, write, poll, a queue of 500
packets, and persistence. The interface is a link in fs/net_vif.c of two new
kinds, so rtnetlink, the ioctls, /proc/net and /sys/class/net show it as they do
a veth. It goes with its descriptor unless it is persistent.

What Linux 6.12 answers to each call is recorded (the probe becomes
tests/manual/tun_device.c). Worth remembering: everything but TUNGETFEATURES is
EBADFD before TUNSETIFF, a write while the link is down is EIO, a read of a
packet too large for the buffer cuts it, a second TUNSETIFF is EEXIST, and
IFF_TUN with IFF_TAP is a tun.

### 2. The stack

lwIP 2.2.1: BSD licence, C, no threads or allocator of its own required, used
through its raw API under one lock. AOK would build its core, IPv4, IPv6 and
Ethernet (ARP, neighbour discovery), and none of its sockets layer.

One tun or tap is one lwIP `netif`. lwIP keeps one table of connections for the
whole program, and two namespaces may well have the same address, so every
connection is bound to its netif (`tcp_bind_netif`), which its input path
checks. Ports are given out by AOK's own table, as now.

### 3. Between the sockets and the stack

The guest's socket stays the AF_UNIX one it is. That keeps poll, epoll,
sendfile, splice, blocking and signals as they are.

- **connect, TCP.** When the route is a tun, the stack is told to connect, and
  the socket is "connecting": EINPROGRESS or a wait, not ready in poll, its
  error in SO_ERROR. When the far end answers, the stack joins the socket to an
  AF_UNIX socket of its own, and carries bytes between that and the connection.
- **listen, TCP.** The stack listens on that port of each tun of the namespace.
  Someone who connects is joined to the listening socket as a client of the
  namespace would be, from a binding that has the far end's address and port, so
  accept and getpeername say who it is.
- **UDP.** A datagram whose route is a tun is given to the stack; one that
  arrives goes to the binding of its port, from a binding with its sender's
  address.
- **ICMP.** Echo both ways.
- **Flow control.** The window is opened only as the socket is read, and the
  socket is read only as the connection has room.

One thread serves it all: it waits for the stack's timers, the tuns' writers and
its own ends of the sockets.

### 4. pasta itself

pasta reads the machine's addresses and routes over rtnetlink, sets up the
namespace's, and probes for a good many socket options. What it needs beyond the
above is found by running it, on Alpine and Devuan, beside the same run on
Linux.

### 5. The main network

There the sockets are the host's, and only those whose route is a tun are to go
to the stack. A TCP socket is decided at connect, before the host has been told
anything, so it can still be made an AF_UNIX one. A UDP socket may send to both
sides, and so needs both. What arrives for a listening socket is joined to it
through the host's loopback, and accept has to say who it really was. A program
that asks how the machine is connected has to see the tun and its routes.

Links in the initial namespace that carry traffic are refused today (veth); this
part lifts that for tun.

**As built (2026-12-29).** The UDP socket stays the host's, bound to the port it
has, and each far end is stood for by a socket of ours on the host's loopback,
whose names are kept beside it (`fs/sock/net_main.c`); a TCP socket stays the
host's too, and connects to a listener of ours there. So neither changes kind,
and `poll` and the rest see what they saw before. `ip rule`, route tables and
marks decide what goes by the tun, as `tailscaled` sets them up. A saved session
keeps the tuns of the machine's own network, with their addresses, routes, rules
and descriptors. tests/manual/tun_first.c, tun_tcp.c, checkpoint_tun.c.

Tailscale 1.98.10 runs plainly on it, with `--netfilter-mode=off`, there being no
netfilter: names, ping, connections both ways with the caller's own address, at
190 Mbit/s out and 390 in on an M5 Max.
[networking.md](../opt/AOK/docs/networking.md#tailscale) says how.

## Order

1. The device, with its test. Useful alone to a program that makes and answers
   its own packets.
2. lwIP in the build (meson and Xcode), one netif per tun, ping both ways.
3. TCP out, then in; UDP; the tests run against a small program that plays the
   far end, and against Linux for the answers.
4. pasta.
5. The main network, then Tailscale. (All five are done.)

A saved session: one with a private network namespace is refused already, so
parts 1 to 4 add nothing to it. Part 5 has to say what becomes of a connection
through a tun: it is over, as a connection to the outside is.
