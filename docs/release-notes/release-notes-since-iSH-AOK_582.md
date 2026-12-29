# Release Notes Since `builds/iSH-AOK_581`

Not released yet. Containers run: Podman, with its network, as root or not, and from
native mode after `sudo apt install podman`.

## Before you update

**Saved sessions from 581 will not restore.** An image is tied to the build that saved
it. The guest boots fresh, and the resume picker marks such an image "can't be restored".

## New

- **Containers with Podman**, tried on an A10X iPad and on a Mac, with Devuan's Podman 5.4
  and Alpine's.
  - `podman run`, `exec`, `logs`, `stop` and `build`, as root and as an ordinary user, with
    `crun` or `runc`.
  - **The network works as it comes**: a container reaches the Internet, `-p 8080:80` puts
    its port on the device, and containers on a network made with `podman network create`
    find each other by name.
  - **From native mode** too. `sudo apt install podman` puts it in the companion
    filesystem, and `podman` is there at the next login, as `sudo podman` is. How to use it, and what does not
    work, is in `/AOK/docs/native-companion.md`.
  - Images for arm64 run fastest. One for amd64 needs
    `--platform linux/amd64 --security-opt seccomp=unconfined`.
- **Bridges, NAT and packet filters.** `ip link add br0 type bridge`, `nft` and Alpine's
  and Debian's `iptables` work. A rule is asked about each new connection, not about each
  packet: `/AOK/docs/namespaces.md`.
- **A native root has control groups** at `/sys/fs/cgroup`, and each account has a
  `/run/user/<uid>` that is empty after every start (`XDG_RUNTIME_DIR`).

## Known problems

- **A session with a running container cannot be saved.** Stop the container first.
- **Docker's own daemon** has not been tried.
