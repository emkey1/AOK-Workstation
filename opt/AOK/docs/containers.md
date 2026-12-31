# Containers: Docker and Podman

Docker and Podman run in AOK-Workstation from your filesystem's own packages, with nothing
to set up in AOK-Workstation itself. Podman needs build 581 (version 1.3.3) or later;
Docker needs build 582 or later.

They do the same work. **Podman** has no daemon and runs as yourself or as root.
**Docker** has a daemon that runs as root, and is what most instructions on the web are
written for.

## Docker

On Devuan or Debian, booted:

```sh
sudo apt install docker.io docker-cli
sudo service docker start
sudo docker run --rm alpine echo hello
sudo docker run -d --name web -p 8080:80 nginx:alpine
curl http://127.0.0.1:8080/
```

On Alpine, `apk add docker`, and start the daemon by hand:

```sh
dockerd > /var/log/dockerd.log 2>&1 &
```

What works: `run`, `exec`, `logs`, `cp`, `stats`, `pause`, `stop`, `commit`, `save` and
`load`; volumes and bind mounts; `build`, with BuildKit and without; networks you make, on
which containers find each other by name; IPv6 networks; `--network host`, `none` and
`container:`; the memory, CPU and process limits; health checks and restart policies.
`docker-compose` (the package of that name) works too. nginx, Redis, PostgreSQL and Python
images have been tried.

`docker` without `sudo` is for members of the `docker` group:
`sudo usermod -aG docker $USER`, and log in again. On any system, that is as good as
making them root.

What `dockerd` complains of and can be ignored: that there is no swap limit and no cpuset,
that `modprobe` is missing, that `bridge-nf-call-iptables` is disabled, and that it could
not read `stp_state` or send an "unsolicited ARP".

## Podman

```sh
sudo apt install podman
podman run --rm docker.io/library/alpine echo hello
sudo podman run -d --name web -p 8080:80 docker.io/library/nginx
curl http://127.0.0.1:8080/
```

It works with `sudo` and as yourself; each has its own images and containers. Give an
image's whole name, `docker.io/library/nginx`: Debian's Podman has no default registry,
only short names for a few images such as `alpine`. A warning that `"/" is not a shared
mount` is harmless.

**A container you start over ssh as yourself is lost when you log out**, on a system with
elogind, which a Devuan desktop has: as on any Linux, the end of your last login clears
`/run/user/UID`, where Podman keeps track of what runs. The program goes on, but `podman ps`
says it has exited and its published ports are closed. To keep it, once:

```sh
sudo loginctl enable-linger $USER
```

For Podman in native mode, see [native-companion.md](native-companion.md).

## containerd with nerdctl, and CRI-O

Alpine has packages of both. They need build 582 or later.

**nerdctl** takes Docker's commands and talks to containerd, without Docker's daemon:

```sh
apk add containerd nerdctl runc cni-plugins iptables
containerd > /var/log/containerd.log 2>&1 &
export CNI_PATH=/usr/libexec/cni
nerdctl run --rm alpine echo hello
nerdctl run -d --name web -p 8080:80 nginx:alpine
```

Networks, published ports, `exec`, and the memory and CPU limits work. `nerdctl build`
also wants `buildkit` installed and `buildkitd` running, and has not been tried. Debian
has containerd and no nerdctl.

**CRI-O** is what Kubernetes starts its containers with, and `crictl` drives it by hand
(`apk add cri-o cri-tools cni-plugins crun conmon`). Start it as
`crio --cgroup-manager cgroupfs --conmon-cgroup pod`, since there is no systemd, and give
it a network in `/etc/cni/net.d` first: until there is one, a pod waits for ever. Pods, their
containers, logs, `exec` and host ports work. Kubernetes itself has not been tried.

## WebAssembly

Three runtimes have been tried, with a small WASI program:

- **Wasmtime** and **iwasm** (WAMR): `apk add wasmtime iwasm`, then `wasmtime run hello.wasm`
  or `iwasm hello.wasm`. iwasm needs build 582 or later.
- **WasmEdge under Podman**, which runs a WebAssembly image as a container:
  `sudo apt install podman libwasmedge0`. An image is the program and nothing else:

```sh
printf 'FROM scratch\nCOPY hello.wasm /\nCMD ["/hello.wasm"]\n' > Containerfile
sudo podman build -t hello-wasm .
sudo podman run --rm --annotation run.oci.handler=wasm localhost/hello-wasm
```

Wasmtime turns a module into machine code first, so what computes a lot runs several times
faster than in iwasm, which interprets.

## Good to know

- **A published port has to be 1024 or higher**, for iOS's sake, and is open to other
  machines on your network, unless you publish it as `-p 127.0.0.1:8080:80`. See
  [networking.md](networking.md).
- **Everything in a container is emulated**, arm64 images fastest. An image for another
  processor runs too: `--platform linux/amd64`, `linux/386` or `linux/riscv64`. One image
  is kept of each name, so pulling one for `linux/amd64` takes the place of the arm64 one;
  name the platform again to go back.
- **Large images take a while.** Most of the time goes into unpacking. Those made on Alpine
  (`nginx:alpine`, `python:3-alpine`) are much smaller.
- **Containers stop with the app, unless the session is saved.** With
  [Suspend to Disk](suspend.md) on, a saved session has its containers in it: they go on
  where they were, on the same networks and ports, and `docker` and `podman` know them
  still. Connections that were open are closed. This needs build 582 or later; before that
  a session with a container running was not saved. Without it, `--restart always` starts
  one again with Docker's daemon.
- **`--cpu-shares` is taken and does nothing.** Which thread runs is for iOS to say.
  `--cpus` is kept.
- **Containers share the kernel**, AOK's, so nothing in one can load a kernel module or use
  `/dev/kvm`. Firecracker, Kata Containers and Cloud Hypervisor need that, and Firecracker
  ends at once. For a kernel of its own, see [virtual-machines.md](virtual-machines.md).
- **`docker stop` of a plain program such as `sleep` takes ten seconds**, as on Linux: the
  first process of a container only hears the signals it has a handler for. `--init` or
  `-t 1` helps.
