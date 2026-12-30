# Networking: why your server needs a port ≥ 1024

If you are running anything meant to accept connections from other machines
— `sshd`, a web server, a dev server — **listen on a port at or above
1024.** A privileged port will appear to work and won't be reachable.

## The rule

AOK-Workstation never runs as root on iOS or macOS. Ports below 1024 are
privileged: the operating system refuses to let a non-root process bind
them. That refusal happens at the *host* level, underneath the emulated
kernel, so there is nothing the guest's own root account can do about it —
being `root` inside the guest doesn't make the app privileged outside it.
An unprivileged guest process — the UID 1000 user, an `ssh` login as a normal
user — is refused a step earlier still, by the emulated kernel itself; see
"What is *not* affected" below.

**Not every host refuses.** Everything below happens only when the host bind
fails; a recent iOS has been seen to let the app bind a privileged wildcard
port outright (an M4 iPad Pro in August 2026), and then the listener is real and
reachable like any other. Which one you got is not something to guess at, so a port ≥ 1024
stays the advice: it works the same everywhere.

When a guest daemon binds a privileged port on the IPv4 wildcard address
(`0.0.0.0`), AOK-Workstation doesn't fail the call. It quietly rebinds the socket to
`127.0.0.1` on an ephemeral port and reports success. The daemon starts
normally, `getsockname` still answers `0.0.0.0:22`, and nothing in the daemon's
own output looks wrong. `netstat` is the exception: its rows come straight from
the host socket, so a substituted listener shows there as
`127.0.0.1:<some high port>`.

The IPv6 wildcard (`::`) is *not* covered by that fallback — the substitution
only handles `AF_INET` — so a privileged `::` bind fails for real. A dual-stack
daemon therefore logs a permission-denied bind failure for its IPv6 half and is
left holding only the substituted IPv4 listener.

But that listener is only reachable through AOK-Workstation's internal guest-to-guest
loopback NAT. Not from your laptop. Not from another device on the same
Wi-Fi. Not from anything outside the app.

## What to do instead

Pick a port ≥ 1024 and the wildcard bind succeeds for real — no
substitution, genuinely reachable from the network.

For `sshd`, edit `/etc/ssh/sshd_config`:

```
Port 2222
```

then connect with `ssh -p 2222 user@<device-ip>`. Anything else follows the
same pattern: change the listen port in the service's own configuration.

## How to tell it happened to you

The kernel logs a warning the moment it substitutes the bind:

```
WARNING: 947(sshd) bound 0.0.0.0:22 but AOK-Workstation can't bind privileged ports as
non-root -- this socket is loopback-only, NOT reachable from the network.
Use a port >=1024 for anything meant to accept external connections.
```

If a service "starts fine but nothing can connect," run `dmesg` in the guest and
look for that line first — the emulated kernel's log goes into the ring buffer
your distro's own `dmesg` reads, so you do not need a Mac attached. `netstat
-ltn` is the other quick check: a listener the daemon believes is on
`0.0.0.0:22` that shows up there as `127.0.0.1:<some high port>` has been
substituted. It is the single most common cause.

## One host key for every root

*This needs build 579 (version 1.3.3) or later.*

An ssh server is recognised by its host key, and each root makes its own. Boot
another root and the same device, at the same address, shows another key, so
`ssh` on your laptop stops with "REMOTE HOST IDENTIFICATION HAS CHANGED".

**Settings > sshd > Same Key in Every Filesystem** gives them all one. It is
there whichever root is running, and off until you turn it on:

- Turning it on takes the key of the root that is running (and makes one if it
  has none), so whatever already knows this device keeps knowing it.
- Every other root gets that key the next time it boots. Its own is kept beside
  it, as `/etc/ssh/ssh_host_*_key.aok-own`.
- Turning it off gives each root its own key back the next time it boots. A root
  that had none keeps the shared one.

The first connection to a root that used to show another key still needs its old
line dropped once: `ssh-keygen -R '[host]:port'`.

The key is kept in the app's own storage, not in `/AOK/persist`, where every
user of every root could read it. In each root it is root's, mode 0600, as sshd
wants, so root of any of them has the key of all of them. Leave it off if you
run a root you do not trust.

A root's sshd that you start yourself in a `chroot` uses what was in that root
when it last booted.

## What is *not* affected

Binding a loopback address — `127.0.0.1`, or any `127.x.y.z` alias — is
fine at **any** port number, privileged or not, **as root inside the
guest**. Those binds are also substituted internally, but to something with
identical reachability: a loopback listener is only reachable locally either
way, so nothing changes for the guest and no warning is logged.

The "as root" is not decoration: the emulated kernel enforces
`CAP_NET_BIND_SERVICE` itself, the way Linux does. A guest process running as
root still gets the loopback substitution described above; an unprivileged one
— the UID 1000 user a session opened with "Open Everything as Default User"
runs as, an `ssh` login as a normal user — gets a real `EACCES` from `bind(2)`
on any port below 1024, loopback included, before the host is consulted at
all. `SO_REUSEPORT` carries the matching Linux rule: every socket in a
reuseport group must have been created by the same user, so an unprivileged
process can no longer join a root daemon's group and take its connections.
As on Linux, it is the user who called `socket()` that counts, not the one
who later calls `bind()`.

So a service you only talk to from inside the guest can use port 80 or 22
quite happily, as long as it runs as root. The port ≥ 1024 rule only matters
when you want the outside world to reach it.

## When the screen locks: connections that drop

iOS suspends the app when the screen locks or you switch away, and a locked
device takes back a suspended app's network connections. An `ssh` session left
idle across that comes back to a dead connection. Expect it rather than work
against it: keep anything long-running on the far end inside `tmux` or
`screen`, so the work outlives the connection and you can reattach when you
reconnect.

From build 559 such a connection reads as **reset** (`ECONNRESET`, "Connection
reset by peer"), which is what Linux says of a connection the network took and
what a client that reconnects is waiting for. Before, `ssh` and anything else
that had been waiting in `poll` were told "Bad file descriptor".

## Plain HTTP and iCloud Private Relay

With iCloud Private Relay on, iOS sends every connection an app makes to port 80
through the relay, AOK-Workstation's included; HTTPS and the other ports go
straight out. The server then sees one of the relay's addresses and not yours,
and connecting takes a little longer.

Build 579 took such a connection for a failed one: `apt` with `http://` sources
and the root's own `curl http://…` stopped at once with "Could not connect",
while HTTPS was fine. On that build use `https://` sources, or turn off
Settings > *your name* > iCloud > Private Relay.

## Port 62078 in the App Store version

From build 569, the App Store and TestFlight versions refuse every connection
to port 62078, at any address and from any program: `connect` fails with
"Operation not permitted" (`EPERM`), and `dmesg` says why. Port 62078 is
lockdown, the service through which an iPhone or iPad installs apps, debugs
and pairs, so tools that drive a device through it (libimobiledevice,
pymobiledevice3 and the like) cannot reach one from the App Store version.
Nothing else on the network is affected. The builds on GitHub, for
sideloading, leave the port open.

## Tailscale

From build 580 `tailscaled` runs as it does on any Linux machine: it makes its
`tailscale0` interface with `/dev/net/tun`, and every program in the guest
reaches the tailnet, by name too. As root:

```sh
apk add tailscale          # Alpine; Tailscale's own site has it for Devuan
mkdir -p /var/lib/tailscale /run/tailscale
tailscaled >/var/log/tailscaled.log 2>&1 &
tailscale up --hostname=my-ipad --netfilter-mode=off    # prints a link: open it to sign in
```

`--netfilter-mode=off` is needed once, and remembered: it keeps Tailscale from
adding firewall rules of its own, which has not been made to work here, and it
does not set up name resolution until that is settled. Rules you add yourself hold
for what comes over Tailscale; see [below](#a-firewall). (`tailscale set --netfilter-mode=off` does it
for a login you have already.)

On Devuan the package brings `iptables`, which cannot start here either, and
`tailscaled` stops with "could not get iptables version". Start it with
`TS_DEBUG_FIREWALL_MODE=nftables tailscaled …` instead.

What you get:

- **In:** whatever listens in the guest is reachable at its tailnet address, at
  its own port, and sees who is really calling. A service that listens on
  `127.0.0.1` alone is not reachable, as on Linux.
- **Out:** `ssh`, `curl`, `ping` and the rest work with tailnet names and
  addresses, with nothing to configure. The native `curl` and `wget` fetch
  through iOS and do not see the tailnet; use the root's own.
- `tailscale file cp`, `tailscale file get` and `tailscale serve --tcp` work.
- **Not** as a subnet router or an exit node: packets are not passed on between
  the tailnet and the device's own network.
- **Tailscale SSH:** after `tailscale set --ssh`, `ssh root@my-ipad` from another
  of your machines gets a shell, with no `sshd` and no key. The user has to exist
  in the root you are running, or it answers "tailnet policy does not permit you
  to SSH as user". Tailscale may ask you to approve the login in a browser.

Things worth knowing:

- **If the device itself runs the Tailscale app,** programs in the guest reach
  the tailnet through it already, with no proxy. `tailscaled` in the guest is for
  a device that does not, or to give the guest an address of its own.
- **After `tailscale logout` and a new sign-in, restart `tailscaled`** (seen with
  1.98.10). It does not tell the new login which relay it uses, and other
  machines then cannot open connections to it.
- **A large transfer leaves it big for a few minutes.** It keeps a 64 KB buffer
  for each packet on its way: 32 MB at rest was 480 MB after 360 MB of transfers
  at 300 Mbit/s, and 180 MB five minutes later, by itself.
- **Names follow the device's network.** Tailscale writes its own resolver into
  `/etc/resolv.conf`; while it does, AOK-Workstation keeps the device's
  nameservers in `/etc/resolv.pre-tailscale-backup.conf`, where Tailscale looks
  for them.
- It stops when iOS suspends the app, like everything else here, and goes on
  when you come back. A saved session keeps the interface with its addresses and
  routes; connections through it are over, as those to the outside are.

Its userspace mode needs no interface, and is the one for builds before 580:

```sh
tailscaled --tun=userspace-networking \
    --socks5-server=localhost:1055 --outbound-http-proxy-listen=localhost:1056 \
    >/var/log/tailscaled.log 2>&1 &
```

Services then see every caller as `127.0.0.1`, and a program has to be told of
the proxy: `ALL_PROXY=socks5h://localhost:1055` for those that read it, and
`ssh -o ProxyCommand='tailscale nc %h %p' user@host` for `ssh`.

## A firewall

`nft`, and the `iptables` of Alpine and Devuan, which is nftables underneath, set
rules for what comes in and goes out. As root:

```sh
nft add table inet filter
nft 'add chain inet filter input { type filter hook input priority 0; policy drop; }'
nft add rule inet filter input ct state established,related accept
nft add rule inet filter input iifname lo accept
nft add rule inet filter input tcp dport 2222 accept
```

Now only port 2222 can be reached, from the local network and over Tailscale. Your
own programs still get the answers to what they ask.

- **Up to build 581, `input` rules were accepted and did nothing** for what came
  from outside.
- **They are about the guest's programs.** The device's own services, and its answers
  to `ping`, are iOS's.
- **A dropped TCP connection is cut off at once.** On Linux the caller would wait for
  an answer that never comes; here iOS has already said hello.
- **They last until you leave the app for good.** Like on Linux, rules are gone after a
  restart; put them in a file and load it with `nft -f`.

## Raw packets

After build 581, programs that read and write network packets themselves
(`AF_PACKET` sockets) run: `arping`, DHCP clients such as busybox's `udhcpc`, and
programs that capture packets. They need root.

- **They see the interfaces made here**: a tun or a tap, such as Tailscale's, and the
  links and bridges of containers and sandboxes.
- **Not Wi-Fi or cellular.** iOS does not show an app what passes there, so to such a
  program those interfaces are down.
- **TCP between two programs in AOK-Workstation is not shown.** It never becomes packets.

## Sandboxes: a network of their own

A process in a private network namespace — `unshare -n`, a bubblewrap
sandbox, Codex CLI's — reaches none of this: not the device's network, not the
loopback NAT, not the DNS relay. It has its own `lo`, and the links you make to
other sandboxes or to the machine's network, by which it can be let out. Podman's
and Docker's containers are such sandboxes, and are. See [namespaces.md](namespaces.md)
and [containers.md](containers.md).

## The DNS relay at `127.0.0.53`

The `/etc/resolv.conf` AOK-Workstation writes lists `127.0.0.53` first, ahead of the
device's own nameservers — the address systemd-resolved's stub uses on Linux.
Behind it is a small relay in the app that passes each query, unchanged, to
the device's nameservers in turn and hands the reply straight back, whatever
it says:

```sh
head -3 /etc/resolv.conf     # nameserver 127.0.0.53 first
nslookup example.com         # answered from 127.0.0.53
```

Things worth knowing:

- **It exists because iOS knows the network and the guest does not.** The
  nameservers change as the device moves between Wi-Fi and cellular; the relay
  always asks the current ones.
- **A missing name is answered at once.** `NXDOMAIN` and empty answers come back
  as such, so glibc on Devuan moves on immediately instead of sitting out a
  five-second timeout per nameserver.
- **Port 53 on `127.0.0.1` is yours.** The relay listens on an ephemeral host
  port and the guest reaches it through the loopback NAT at `127.0.0.53:53`, so a
  guest resolver such as `dnsmasq` or `unbound` can bind `127.0.0.1:53` without
  colliding with it.

## Letting the guest own `/etc/resolv.conf`

By default AOK-Workstation rewrites the guest's `/etc/resolv.conf` on every DNS
refresh, which fires whenever the device's network path changes — on
cellular, that can be constantly. A guest resolver that polls the file's
modification time (some do) sees it change again and again, even though the
content is identical each time. From 566 a change to the DNS servers of the
Wi-Fi network you are already on is not such a change: it reaches the guest at
the next network change.

If that is causing trouble — a resolver logging repeated reopens, or you
simply want to manage `/etc/resolv.conf` yourself, by hand or with a guest
service like `dhclient` or `resolvconf` — **Settings → Custom DNS Servers**
has a **Don't Manage** choice, alongside the usual field for a list of
nameserver IPs. Choosing it shows "Off (guest manages)" and the periodic
refresh returns without touching the file at all from then on; it also stops
the DNS relay described above. Setting a custom server list and choosing
Don't Manage are mutually exclusive — saving one clears the other.

Both are also reachable from inside the guest through
[`/proc/ish/defaults`](proc-ish.md#your-settings-from-the-guest), as
`custom_dns_servers` and `disable_resolv_conf_rewrite`.
