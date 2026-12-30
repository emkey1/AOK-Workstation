# Namespaces: sandboxes inside the guest

From build 559 AOK's kernel has Linux's **user, mount, pid and network
namespaces**, beside the UTS and IPC ones it already had. That is what
sandboxing tools are built from — `unshare`, `nsenter`, bubblewrap (`bwrap`),
Flatpak-style launchers, systemd's `PrivateTmp=` and friends, and OpenAI's
Codex CLI, whose every shell command runs inside bubblewrap. They now start and
confine instead of failing with "Creating new namespace failed".

**This is new in 559 and experimental.** It reaches every permission check,
every pid lookup, the mount table and the socket layer, and has had days of
testing rather than months. Each behaviour was checked against Linux 6.12 first
and is covered by the guest test suite, but expect rough edges, and tell us
about them.

## Trying it

```sh
unshare -r id                                  # uid 0 -- root of a namespace of your own
unshare -m sh -c 'mount -t tmpfs none /mnt'    # a mount nobody outside sees
unshare -pf --mount-proc ps                    # ps sees itself as pid 1, and nothing else
unshare -n ip addr                             # one interface, lo, and it is down
bwrap --ro-bind / / --dev /dev --proc /proc --tmpfs /tmp --unshare-all sh
codex sandbox -- /bin/echo x                   # Codex CLI's sandbox: prints x
```

An ordinary user can do all of this, as on Linux: `unshare -r` (or `bwrap`
with `--unshare-user`) makes the user namespace first, and the others are made
inside it. `nsenter -t <pid> -U -m -p -n -u` joins a running sandbox.
`ls /proc/self/ns` lists the kinds there are.

## What each kind gives you

| namespace | what is private |
| --- | --- |
| user | your ids: uid 0 inside maps to your own uid outside, through `/proc/<pid>/uid_map` and `gid_map` |
| mount | the mount tree: mounts made inside stay inside, and `pivot_root` works — see [roots.md](roots.md) for propagation |
| pid | process numbers: the first process is 1, the rest count from 2, and nothing outside is visible or signalable |
| network | the network: `lo`, plus any `veth`, `bridge`, `dummy` and `tun`/`tap` links you add, and `nftables` or `iptables` rules |
| UTS, IPC | the hostname; System V IPC objects and POSIX message queues |
| cgroup | where the process stands in `/sys/fs/cgroup`: its own cgroup reads as the root |
| time | `CLOCK_MONOTONIC` and `CLOCK_BOOTTIME`, moved by what `/proc/<pid>/timens_offsets` says |

Cgroup and time namespaces are new in 579.

## Things worth knowing

- **Root in a user namespace is root of that namespace only.** It may change
  ids among the ones its maps cover, `chroot`, set the namespace's hostname,
  and mount `tmpfs`, `proc`, `sysfs`, `devpts`, `mqueue`, FUSE and `overlay` in a mount
  namespace it owns. Mounts it inherited are locked: it cannot unmount them or make a
  read-only one writable. Anything the machine itself guards — device nodes,
  sysctls, other people's files — stays refused. Where AOK is unsure, it
  refuses more than Linux would rather than less.
- **A private network namespace is not a second network.** Nothing in it
  reaches the internet or the device's network by itself — including the native `curl`
  and `wget`, which refuse from one. Inside it, once `lo` is up, servers
  listen, clients connect, and `ping 127.0.0.1` answers, all without touching
  the host. With iproute2 (`apk add iproute2` on Alpine; BusyBox's `ip` has no
  `veth`) you can link two sandboxes, or a sandbox to the machine:

  ```sh
  ip link add va type veth peer name vb netns <pid>   # vb goes to <pid>'s namespace
  ip link add d0 type dummy
  ```

- **Bridges, forwarding and address translation work** (from build 581, version 1.3.3). One end of a
  veth may be in the machine's own network, and as root you can put it in a bridge,
  set `net.ipv4.ip_forward`, and translate addresses with `nft` or `iptables`, so
  the sandbox reaches the internet by the device. This is what Podman and Docker
  do for a container ([containers.md](containers.md)). What to know:
  - Rules decide about new connections, as `ct state new` would. What belongs to
    a connection that was let through, answers included, is not asked about again,
    and a rule's counters count connections.
  - A connection that a rule drops, or that a machine without `ip_forward` would
    not pass on, fails at once with "Connection timed out".
  - TCP, UDP and ping pass. `ping` from a container does not come back when its way
    out is a VPN's tun.
  - `iptables` has to be the `nft` one, which it is on Alpine and Devuan.
- **pasta gives it a way out (from build 580).** `/dev/net/tun` works in a private
  network namespace, and `pasta`, from the `passt` package of Alpine and Devuan,
  uses it to pass connections on to the device's network, without root. As an
  ordinary user:

  ```sh
  pasta --config-net -- sh            # a shell with a network of its own
  pasta --config-net -t 8080 -- sh    # and port 8080 of the device leads into it
  ```

  Run by root, it changes to `nobody` and then may not finish; that is so on Linux
  too.
- **systemd sandboxes for real now.** Services with `PrivateTmp=`,
  `ProtectSystem=`, `PrivateUsers=`, `PrivateNetwork=` and the like get the
  namespaces they ask for; before 559 that setup was quietly skipped.
- **A sandbox counts against your process limit.** `RLIMIT_NPROC` (`ulimit
  -u`) is charged at every level up to the machine, against the limit the
  sandbox's creator had, so raising it inside buys nothing.
- **A sandbox is in a saved session**, from the build after 581: its processes, with
  their namespaces, mounts, network links and firewall rules, are as they were. That goes
  for containers, and for a systemd root whose services use private mounts. Up to 581 a
  plain save refused, and **Save Anyway** and the automatic save left such processes out
  (562). See [suspend.md](suspend.md).
- **`/AOK/fixes/codex` now undoes itself.** Before 559 it turned Codex's
  sandbox off; run on a newer build it takes that line out again. See
  [roots.md](roots.md).
