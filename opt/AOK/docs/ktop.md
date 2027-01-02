# ktop: an htop-style process viewer that understands multiple guest architectures

`ktop` is a small, dependency-free process viewer, styled after `htop` but
written from scratch in plain C99 against `/proc` — no ncurses, no procps.
Source: `/AOK/tools/ktop/ktop.c` (also `Makefile`, `build.sh`,
`README.md`).

## Why AOK-Workstation needs its own

AOK-Workstation can run i386, amd64, arm64, riscv64 and ppc64le binaries side by side in
one booted session — most usefully by chrooting into another installed
root with [`mount-root.sh`](roots.md). Stock `top`/`htop` have no way to
show that architecture mix. `ktop`'s one real differentiator versus a
normal `top` clone is an **ARCH** column, read directly from each
process's ELF header via `/proc/<pid>/exe` — or, for a natively-dispatched
program, from the host's own architecture, since that is what it was compiled
for (see [below](#where-the-arch-column-actually-comes-from)).

`ktop` is purely `/proc`-based — it doesn't use taskstats or netlink
sockets (that's a separate mechanism, used by `iotop`-style tools; see the
regression test `taskstats_genl.c` if you're curious about that one).

The Workspace applets (File Manager, MotePad, Music and the rest) are not in
the list, and never will be: they are app interface, not processes, with no pid
to show or signal. `/proc/ish/applets` lists them instead; see
[workspace.md](workspace.md#procishapplets-what-is-open).

## Run it without building it

`ktop` is also compiled into AOK-Workstation as a [native program](native-programs.md):

```sh
/AOK/native/ktop
```

That needs no compiler, no build step and no install — it is there on every
build, on every guest architecture, and it is host code, so the emulator never
translates it (measured 2.7x faster per refresh than the same source built for
an i386 guest). It is the *same* `ktop.c` compiled a second time, not a
variant, so the two cannot disagree about behaviour.

`native-links.sh` puts it on `PATH` with the other native programs — the
provisioning scripts run that for you — so on a provisioned root `ktop` is
already this one. To link it by hand instead:

```sh
sudo ln -s /AOK/native/ktop /usr/local/bin/ktop   # or: sh /AOK/tools/native-links.sh
```

Beware if you already have one there: a symlink will not overwrite an existing
file (nor will `native-links.sh` without `--force`), and a `ktop` you built
earlier keeps winning until you replace it. See
[native-setup.md](native-setup.md) for how these symlinks are meant to be
managed.

Everything below still works and is unchanged — building from source is the
right move if you want to modify it, read it, or run it on a system where you
would rather not rely on the app's copy.

## Building it from source

`/AOK` is a read-only mount, so `ktop` can't be built in place — copy its source
out first. The bundled `build.sh` does that for you, on every guest architecture
(arm64, x86_64, x86, riscv64):

```sh
sh /AOK/tools/ktop/build.sh              # build only -> /tmp/ktop-build/ktop
sh /AOK/tools/ktop/build.sh install      # also installs to /usr/local/bin/ktop
```

Prebuilt aarch64 binaries (`ktop-aarch64-musl`, static, and `ktop-aarch64-glibc`,
dynamic, for glibc roots like Devuan/Debian) live in the AOK-Workstation source
repository under `opt/AOK/tools/ktop/prebuilt/`, and CI rebuilds them whenever
`ktop.c` changes — but they are **not** embedded in the app, so there is no
`/AOK/tools/ktop/prebuilt` on the device. Build from source here, on aarch64 too.

Or by hand: copy `ktop.c` and `Makefile` to a writable directory and run
`make` (`make install PREFIX=/usr/local` to install; `make clean` to
clean up).

Run it interactively with no arguments, or in batch mode for scripting:

```sh
ktop            # interactive, refreshing display
ktop -bn1        # one batch snapshot, plain text, good for logs/scripts
```

## What it shows

Interactive mode: colored per-CPU meter bars (two per row), a memory
meter, a swap and a compressed memory meter (each only if it is on; see
[below](#the-memory-bars)), load average, uptime, and a
scrollable process table with columns PID, USER, PR, NI, VIRT, RES, S
(state), **ARCH**, %CPU, %MEM, TIME+, and COMMAND.

Batch mode (`-bn1` and friends) prints the same columns as a plain table,
suitable for piping or logging — that is the interactive column set without `S`
and `TIME+`.

A command too wide for the terminal is cut and marked with a trailing `+`, the
way `top` does, so a shortened name is never mistaken for the real one, and the
cut always falls on a UTF-8 character boundary rather than mid-character. In
batch mode this applies only when stdout is a terminal: redirect or pipe
`ktop -bn1` and the full command is recorded uncut.

### The memory bars

```
Mem[||||||||||||||||||||                                        1.37G/3.00G]
Swp[||||||||||||||     331.3M/1.00G  331.3M compressed, 0K on storage]
Cmp[||||||                           72.5M/512.0M  83% saved, 6.1x]
```

- **Mem** is the memory in use. Green is programs, blue buffers, yellow cache.
- **Swp** is the memory that was put away, at its original size, out of the
  size of the swap area. Blue is held compressed in memory, red is written to
  storage (from build 584; before that the whole bar was red). A narrow window
  shows only what is on storage. With compressed memory but no swap there is no
  `Swp` bar.
- **Cmp** is what the blue part of `Swp` takes up once compressed, out of the
  size you gave compressed memory. "83% saved, 6.1x" is how well it compressed.

`Swp` and `Cmp` are two views of the same memory, so do not add them up. In the
example, 331.3 MB was put away, takes 72.5 MB, and none of it is on storage.
[swap.md](swap.md#why-swap-looks-full-when-nothing-is-on-storage) says why it is
counted this way.

### Where the ARCH column actually comes from

`ktop` reads [`/proc/ish/arch`](proc-ish.md#every-processs-architecture-and-who-may-ask)
once per refresh, before it walks `/proc`: one `<pid> <machine>` line for
every process, zombies included, with no ptrace check involved, because it comes from the
task's own record rather than from opening another process's `/proc/<pid>/exe`
— reading that path for a process that is not yours is gated since AOK's
`ptrace`/`/proc` hardening, and a normal user would otherwise see `?` next to
every root-owned process (`init`, `sshd`, `login`, ...). Falling back to an
ELF-header read of `/proc/<pid>/exe` only happens for a pid the table does not
have — a process that started after this refresh's table was read, or a real
Linux host, or an AOK-Workstation build old enough not to have the file.

AOK-Workstation's native programs — `zsh`, and SmallCLUE's applets (among them
`ssh`, `scp`, `sftp`, `ssh-keygen` and `vi`), all dispatched through
`/AOK/native` — are host code compiled into the app, not guest binaries, so
they have no guest ELF image of their own. `/proc/ish/arch` lists these as the
**host's** machine marked `(n)`, and `ktop` shows `arm64(n)` on every Apple
Silicon device, because that is what the code genuinely is. It does not
depend on which root is booted: a native `zsh` in an x86 root shows
`arm64(n)` while everything around it shows `x86`. That is the
honest label, and it doubles as the quickest way to see at a glance which
processes are running natively. See [native-programs.md](native-programs.md).

### Interactive keys

| Key | Action |
|---|---|
| Up / Down / PgUp / PgDn / Home / End | move cursor / scroll |
| `1` | collapse the per-CPU meter bars into a single average-load meter, and back |
| `P` | sort by %CPU |
| `M` | sort by %MEM |
| `T` | sort by TIME+ |
| `N` | sort by PID |
| `c` | toggle full command line vs. short name |
| `k` | send a signal to the selected process (Enter = SIGTERM, Esc = cancel) |
| `q` | quit |

Cursor selection follows the highlighted process across refreshes and
re-sorts, the same way it does in `htop`.

## Running it from inside a chroot

Because there's only one real kernel underneath every root and chroot,
running `ktop -bn1` from your **outer, booted** root shows every process
system-wide, correctly labeled by architecture, including anything running
inside a `mount-root.sh` chroot.

Running it *from inside* a chroot now works too, as long as `/proc` is
mounted there — which [`mount-root.sh`](roots.md) does for you — because
`/proc/ish/arch` is one global table, not something scoped to the reading
process's chroot. Before `/proc/ish/arch` existed, `ktop` resolved every
process's architecture from `/proc/<pid>/exe`'s ELF header, and that path
genuinely could not be `open()`ed from outside the calling process's own
chroot (unlike real Linux, where it can), so everything outside the chroot
showed `?`. Since 558 a `/proc` link to a file outside the chroot leads to that
file, as on Linux, so the fallback no longer has that limit either. It can
still show `?` for a process that `exec`'d after the current refresh's table
was read, or in a chroot with no `/proc` mounted in it at all — narrow cases,
not the common one.
