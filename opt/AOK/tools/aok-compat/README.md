# AOK kernel compatibility layer

A custom kernel/compatibility layer for **emkey1/AOK-Workstation** that adds
native overlayfs and completes cgroup2, installable into **any rootfs**
(Alpine, Devuan, Debian, Ubuntu, Arch, ...).

## Two pieces

| Piece | Lives in | Installs into |
| --- | --- | --- |
| Kernel patch | `kernel/aok-kcl-kernel.patch` (or `kernel/apply.sh`) | an AOK-Workstation source checkout, then rebuild the app |
| Rootfs layer | `rootfs/` (`install.sh`) | any rootfs, mounted (`--root /AOK/roots/name`) or offline |

Apply the kernel patch first for full Docker/Podman/systemd support: static
Go binaries call `mount(2)` directly and cannot use an `LD_PRELOAD` shim.
The rootfs layer then bootstraps cgroup2, provides `/sbin/mount.overlay`,
and (for unpatched kernels) provides a FUSE overlay fallback.

The fallback binaries are built from source with `make` in
`/AOK/tools/aok-compat` (or `rootfs/`); they are not committed as binaries.

## Kernel patch — what it fixes

Based on AOK `working` @ `b97ce2f` (2026-12-25); all modified translation
units compile cleanly with meson's exact flags.

### overlayfs (`fs/overlay.c`, 1146 lines)

A real stacking `overlay` filesystem registered in `filesystems[]`, so it
appears in `/proc/filesystems`, `fsopen("overlay")`, `mount(2)` and checkpoint
restore. Works with the legacy and new mount APIs (option vocabularies added).

- Multiple `lowerdir=` layers (colon-separated, `\:` escape), `upperdir=`,
  `workdir=`, read-only overlays with no upper, Linux-identical `EINVAL` for
  missing `lowerdir` / `upperdir` without `workdir` / unknown options.
- Copy-up on write, `O_CREAT|O_EXCL` across all layers, copy-up of parents,
  metadata preservation.
- Whiteouts: character device 0/0 and OCI `.wh.<name>` markers; opaque
  directories via `.wh..wh..opq`; merged `readdir` with dedup and shadowing.
- `.may_block = true` (VFS re-entry via `generic_*`), lock-free `stat("")`
  for `mount_dev()` under `mounts_lock`, unprivileged userns mounts allowed.
- Stable overlay inode numbers and a single anonymous `st_dev` per mount.

### cgroup2 (`kernel/cgroup.c`, `kernel/cgroup.h`, `kernel/fork.c`, `fs/proc/root.c`)

Closes the "advertised controller with no files" gap that breaks systemd and
container runtimes:

- **pids**: `pids.max`, `pids.current`, `pids.peak`, `pids.events`,
  `pids.events.local`, enforced in `copy_task()` with `EAGAIN` and event
  accounting; hierarchical `pids.events`.
- **memory**: `memory.high` (real throttling, never OOM), `memory.low`,
  `memory.min` (OOM victim protection), full Linux 6.12 `memory.stat` key
  set, real `low`/`high` event counters, root-level controller files.
- **cpu**: `cpu.max`, `cpu.weight`, `cpu.weight.nice`, `cpu.stat` (real
  per-task CPU time totals).
- **io**: `io.max`, `io.weight`, `io.stat`.
- **PSI**: `memory.pressure`, `cpu.pressure`, `io.pressure` and
  `/proc/pressure/{cpu,io,memory}`, with hierarchical stall totals counted
  from actual memory-limit waits.
- **cgroup namespaces**: `CLONE_NEWCGROUP` via `unshare(2)` and `clone3`,
  `/proc/<pid>/ns/cgroup`, `setns`, `/proc/<pid>/cgroup` relativized to the
  reader's namespace root, and cgroup2 mounts inside a namespace showing that
  cgroup as `/` (`kernel/cgroup_ns.c`, `fs/tmp/cgroup2.inc`).
- **Threaded cgroups**: `cgroup.type=threaded` / `domain threaded`, forced
  threaded descendants, per-thread cgroup membership via `cgroup.threads`
  (`cgroup_threads_move`), domain controllers refused in threaded subtrees,
  `cgroup.procs` refused for threaded cgroups, per-thread freezer, memory
  and pids accounting (`kernel/cgroup.c`, `kernel/task.h`, `fs/tmp/cgroup2.inc`).

- **`clone3(CLONE_INTO_CGROUP)`**: `cgroupfd` resolution, delegation
  permission check on the common ancestor's `cgroup.procs`, `pids.max`
  enforcement on the target hierarchy, and child placement in `copy_task`.
- Checkpoint save/restore of all new fields (`CKPT_VERSION 28`).
- Regression tests: `tests/manual/{overlayfs,cgroup_pids,cgroup_controllers,cgroup_ns,cgroup_threaded}.c`
  registered in `fs/aok-tests.manifest`.

**Honest limits** (AOK's host-driven scheduler has no CPU throttling or block
layer): `cpu.max`, `cpu.weight` and `io.max` store and report Linux's syntax
and values but are not enforced; `memory.low` acts only as OOM victim
protection because AOK has no page reclaim. Time namespaces remain absent.

## Rootfs layer — what it installs

```
sh /AOK/tools/aok-compat/install.sh --root /AOK/roots/<name>
# or, inside the booted root:
sh /AOK/tools/aok-compat/install.sh
```

Probes capabilities, never `uname -r` (which is a promise, not a feature
list). Installs into the target root's own filesystem, reversibly:

- `/usr/local/lib/aok-compat/`: `aok-compat` (`status`, `doctor`,
  `setup-cgroup2`, `mount-overlay`, `shim on|off`), `aok-compat-cgroup2`,
  `aok-compat-mount`, `detect.sh`, `aok-overlayfs` (FUSE fallback),
  `lib/libaokcompat.so` (optional LD_PRELOAD shim).
- `/usr/local/bin/aok-compat`, `/usr/local/sbin/aok-compat-cgroup2`,
  `/sbin/mount.overlay` (symlinks).
- `/etc/profile.d/30-aok-compat.sh` (PATH only, marker-delimited;
  **no** `/etc/ld.so.preload`, **no** global `LD_LIBRARY_PATH`).
- `/etc/systemd/system/aok-compat.service` or `/etc/init.d/aok-compat`
  when the root has systemd/OpenRC.
- `/etc/aok-compat/installed` stamp; `--remove` undoes only what was
  installed, restores `.bak` files and preserves user edits.

`aok-compat-cgroup2` mounts `/sys/fs/cgroup`, enables `cpu io memory pids`
via `cgroup.subtree_control`, creates systemd's `system.slice`, `user.slice`
and `init.scope`, and reports honestly if kernel controller files are missing.

Fallback path for unpatched kernels: `aok-overlayfs` speaks raw FUSE 7.31
to AOK's `/dev/fuse` with no libfuse dependency; `libaokcompat.so` redirects
`mount(2)` of type `overlay` to it and cleans up the daemon on `umount2`.
When `/dev/fuse` or the daemon is missing it fails with `EOPNOTSUPP`, never
silently pretending the mount succeeded. Prebuilt per-(libc,arch) binaries
for all 8 guest targets are committed under `opt/AOK/bundled/{glibc,musl}-<arch>/`
and listed in `fs/aok-bundled.manifest`; `install.sh` selects them
automatically and `tools/build-bundled.sh` rebuilds them.

## Verification

Built the patched standalone `ish` binary (clang integrated assembler for
`.req` AArch64 gadgets + gcc/musl for C) and booted Alpine 3.24.2 aarch64:

```
overlayfs          rc=0   (lowerdir/upperdir/workdir, copy-up, whiteouts, readdir)
cgroup_pids        rc=0   (pids.max/current/peak/events, EAGAIN on fork)
cgroup_controllers rc=0   (all new controller + PSI files)
cgroup_ns          rc=0   (unshare -C, ns/cgroup, setns, relative cgroup path,
                          namespaced cgroup2 mount, clone3 CLONE_INTO_CGROUP)
cgroup_threaded    rc=0   (cgroup.type=threaded, domain threaded, cgroup.threads,
                          refusal rules, per-thread membership)
cgroup2_live       rc=0
cgroup2_rmdir      rc=0
cgroup_freeze_kill rc=0
cgroup_memory      rc=1   (1 pre-existing failure also present on unpatched AOK:
                          "nor when read(2) is what uses it")
```

`aok-compat doctor` / `setup-cgroup2` were also verified inside the guest after
`install.sh`.

Distro sweep on Debian 13 (trixie) arm64 with util-linux 2.41.5
(`distro-check.sh one kernel`): `unshare-cgroup`, `mount-overlay`, `cgroup-freeze`
and all other checks whose tools were installed pass; `unshare-time` fails
(time namespaces intentionally absent). That sweep found and fixed two
overlayfs bugs: `overlayfs_getpath` doubled the mount point (breaking the
new mount API's `move_mount`), and relative option paths in a private mount
namespace were stored with AOK's internal `MOUNT_STAGING_DIR` prefix.

```sh
cd rootfs && make test       # option parser + installer scenario tests
python3 check-tu.py ...      # compile checks for patched AOK TUs
# inside an AOK guest with the rebuilt app:
aok-compat doctor
sh /AOK/tests/setup-regressions.sh --run --only overlayfs
sh /AOK/tests/setup-regressions.sh --run --only cgroup_pids
sh /AOK/tests/setup-regressions.sh --run --only cgroup_controllers
sh /AOK/tests/distro-check.sh # kernel mount-overlay, cgroup-freeze, TasksMax...
```
