# /proc/ish: asking the app about itself

`/proc/ish` is where the guest can see the app it is running inside — the build,
the host device, your settings, the JIT's state. It is AOK's own addition to
procfs; nothing on real Linux has it.

```sh
cat /proc/ish/version        # AOK-Workstation 1.3 (564)
cat /proc/ish/host_info      # the Mac or iPad underneath: OS, release, hardware
cat /proc/ish/ips            # this device's network interfaces
cat /proc/ish/colors         # the 16 ANSI colours, drawn -- a quick theme check
cat /proc/ish/BAT0_capacity  # battery charge, 0-100
cat /proc/ish/BAT0_status    # Charging / Discharging / Full
cat /proc/ish/BAT0           # both of those plus low-power mode, one per line
cat /proc/ish/thermal_state  # nominal / fair / serious / critical
cat /proc/ish/timezone       # the device's time zone, e.g. Europe/London
cat /proc/ish/languages      # the device's languages, most preferred first (build 558)
cat /proc/ish/UIDevice       # the UIDevice the app sees: model, OS, orientation
cat /proc/ish/applets        # the Workspace applets that are open
cat /proc/ish/arch           # every process's guest architecture, one line each
cat /proc/ish/host_ports     # Mach port usage -- a leak diagnostic
cat /proc/ish/host_fds       # the host descriptors behind the guest's open files, and the host's limit (build 559)
cat /proc/ish/fault_reports  # which program faults dmesg reports: unhandled (default), all, none (build 559)
cat /proc/ish/missing        # system calls programs made that AOK does not have (build 579)
cat /proc/ish/host_vm        # where the app's own memory is -- GPU included
cat /proc/ish/gpu_memory     # which program holds which GPU memory (build 580)
cat /proc/ish/hle            # 1 when libc calls are run as host code
```

The Workspace applets are app interface, not processes, so `ps` and `top` do
not show them. `applets` lists them instead: see
[workspace.md](workspace.md#procishapplets-what-is-open).

## Every process's architecture, and who may ask

AOK runs four guest architectures plus native host code at once, and `arch`
says which is which:

```sh
$ cat /proc/ish/arch
PID ARCH
1 aarch64
842 aarch64(n)
917 x86_64
```

One line per process (the thread-group leader): the machine name
`uname` reports inside it; for a program compiled into AOK-Workstation and running as
host code, the host's machine marked `(n)` — `aarch64(n)` on every Apple
device (see [native-programs.md](native-programs.md)); or `-`
for a task caught without an address space. A zombie is listed with what it
ran when it began to exit, until it is reaped; before 557 zombies were left
out, and `ktop` showed `?` for them. This
exists because [ktop](ktop.md)'s ARCH column used to read the ELF header
behind `/proc/<pid>/exe`, and since another user's process became off-limits
to inspect (below), that returned "?" for anything not your own — real Linux
has no equivalent because it runs one architecture, so there was nowhere to
borrow the idea from.

**Another user's process is not yours to inspect**, the same way it is not on
Linux: `ptrace_may_access()` gates `/proc/<pid>/maps`, `smaps`, `mem`,
`environ`, `auxv`, `cwd`, `root`, `exe`, `fd`, `fdinfo` and `io`, and
`PTRACE_ATTACH`/`PTRACE_SEIZE`, on the caller's ids matching the target's real,
effective and saved ids, the target being dumpable, or the caller holding
`CAP_SYS_PTRACE` — a thread of your own process may always look. `status`,
`stat`, `cmdline` and `comm` stay public, which is what `arch` relies on. A
process that calls `PR_SET_DUMPABLE(0)` (as `ssh-agent` and `sshd` do, to keep
its memory away from the user's other processes) or that ran a set-id exec is
undumpable and gated even for its own uid.

`host_ports` is a different kind of diagnostic, for developers rather than
day-to-day use: the number of Mach ports this process holds and how many are
dead names (a right to something that no longer exists — a thread that already
exited, typically). iOS kills the app outright at a per-process port limit;
this file is how you catch a leak before that happens rather than after. A
host with no Mach ports (the Linux CLI build) says so.

`host_fds` is its neighbour. Every file, socket and pipe a guest process has
open is a descriptor of the one host process, for all guest processes
together, so the host's limit on open files is shared by the whole machine and
is nothing the guest's own `ulimit -n` shows. The file gives the count now
(`open`, and by kind: `files`, `dirs`, `sockets`, `pipes`, `other`), the
limits (`soft_limit`, `hard_limit`) and `started`, the soft limit the host
launched the process with. AOK raises the soft limit as far as the host allows
when it mounts the root -- to 10240 on an iPad that starts an app at 4864 --
so "Too many open files" with a count near `soft_limit` here is the host's
limit, and one near 1024 is the guest's own.

`fault_reports` chooses which faults of guest programs reach the kernel log
(`dmesg`). A report is long -- the fault line, the registers, the bytes around
the instruction, the stack -- and it is written only for a fault that kills
its program: no handler for the signal, or the signal blocked. Those are
limited to ten in any five seconds, with a line saying how many were dropped.
A fault the program catches itself (a Java or Go runtime does this routinely)
is not reported, as on Linux. When you are chasing a crash inside a program
that has its own crash handler, and want the registers at the fault:

```sh
echo all > /proc/ish/fault_reports        # every fault, unlimited
echo unhandled > /proc/ish/fault_reports  # back to the default
```

`none` silences them all. The second line of the file counts the reports the
limit has dropped. For the CLI, `ISH_FAULT_REPORTS=all` sets it from the start.

## What a program asked for and AOK does not have

*This needs build 579 (version 1.3.3) or later.*

A program that makes a system call AOK lacks is told so (`ENOSYS`), and most
programs then do without. `missing` lists those calls, so that a program which
misbehaves quietly can be explained:

```sh
cat /proc/ish/missing
# arm64 425 io_uring_setup 2 fio
# arm64 280 bpf 1 systemd
```

Each line is the architecture, the call's number and name, how many times it
was made, and the program. `native` in place of an architecture is a program
that runs as host code. A line here is not a fault by itself: libraries try
some of these calls in every program and expect to be refused. To see what one
program asks for, forget the rest first:

```sh
echo clear > /proc/ish/missing   # as root
the-program
cat /proc/ish/missing
```

It holds 512 lines, then counts what it had no room for as `untracked`. If you
report a program that does not work, this file is worth sending with it.

## Battery, heat and the time zone

The `BAT0` files are AOK's own, older than the standard ones, and they keep
their format: the charge has two decimals (`83.00`). With no battery to report
— a Mac without one, or the command-line build — the state reads `Unknown` and
the charge is negative.

**Linux tools look in `/sys/class/power_supply` instead**, and the battery is
there too: `BAT0` with `capacity`, `status`, `present`, `type` and `uevent`,
and an `AC` adapter whose `online` says whether it is plugged in. That is where
waybar's battery module and btop look for it. Only what iOS reports is
published — a percentage and a charging state. There are no energy, voltage,
current or time-left files, because iOS has no such figures, and a number made
up to fill a file is worse than no file; htop's battery meter needs one of them
and shows N/A. With no battery, the directory is empty, as it is on a Linux
machine without one.

`thermal_state` is iOS's own coarse reading of how hot the device is running:
`nominal`, `fair`, `serious` or `critical`. iOS gives no temperature, so there
is none here. The command-line build has nothing to ask and says `unknown`.

`timezone` is the device's IANA zone name — the name to find under
`/usr/share/zoneinfo`. The guest's clock follows it; see
[roots.md](roots.md#the-time-zone-following-the-device). The command-line build
reports the host's zone, read from its `/etc/localtime`, and an empty line if
it cannot tell.

`languages` is the device's preferred languages (Settings > General > Language
& Region), one BCP 47 tag per line, most preferred first: `zh-Hans-CN`, then
`en-GB`, and so on. It is read fresh each time, so a change in Settings shows at
once. `/AOK/tools/setup-locale.sh` turns the first one into the guest's default
locale (zh_CN.UTF-8 for `zh-Hans-CN`, generating it on glibc roots). The
command-line build has no such list and reports the language of its own
`LANG`, or nothing for C and POSIX.

## Your settings, from the guest

`/proc/ish/defaults/` is a directory, one entry per app preference:

```sh
cat /proc/ish/defaults/theme         # "Nord"
cat /proc/ish/defaults/font_size     # 15
cat /proc/ish/defaults/line_height   # 1
ls  /proc/ish/defaults               # everything available
```

Values come out as JSON: strings quoted, numbers bare, booleans as `true` or
`false`.

The entries are `0444 root:root`, so an ordinary user can read them and gets
`EACCES` on write. **Root can write them**, and the change takes effect live and
persists, exactly as though you had used Settings:

```sh
echo '"Nord"' > /proc/ish/defaults/theme    # a string value, so JSON-quoted
echo 16 > /proc/ish/defaults/font_size
```

The value goes through the same validation the Settings screen uses, so a
rejected value fails the write rather than wedging the app. Removing an entry
resets that preference to its default:

```sh
rm /proc/ish/defaults/font_size
```

If **Open Everything as Default User** is on you are not root, and these
become read-only unless you `sudo`. Reading is the common case anyway: a script
that needs to know how the app is configured — which theme is active, whether an
accelerator is on, what the font size is.

The names are lower-cased and underscored versions of the Settings labels, so
`hide_extra_keys_with_external_keyboard` is the switch of that name. **One
exception**: the switch above is still `login_as_default_user` here, because the
Settings label was renamed once its reach grew beyond the login shell and the
stored name stayed put. A few notable ones:

| entry | what it reflects |
|---|---|
| `theme`, `font_family`, `font_size`, `line_height` | [Appearance](themes.md) |
| `enable_hle`, `enable_crypto_accel`, `enable_pix_accel` | the accelerators — HLE on by default, the other two opt-in |
| `enable_multicore`, `enable_extralocking` | emulator behaviour |
| `shared_ssh_host_key` | Same Key in Every Filesystem — see [networking.md](networking.md#one-host-key-for-every-root); from build 579 |
| `share_library_addresses` | Same Address for Each Library — see [the JIT](#the-jit-from-the-guest) below; from build 584 |
| `enable_jit_cache` | Cache Translated Code — see [the JIT](#the-jit-from-the-guest) below |
| `terminal_bottom_padding` | Appearance → Bottom Padding, in points — see [themes.md](themes.md) |
| `launch_command`, `boot_command` | what a session starts |
| `llm_*` | the [LLM client](llm-chat.md) |

### Line Height

`line_height` is worth a note because it is the one appearance setting whose
purpose is not obvious. It is a multiplier from **0.70 to 1.30**, in steps of
0.05, default 1. It exists to close the one- or two-pixel band that can appear
above block glyphs — the characters box-drawing and TUI programs use — where a
row of blocks shows hairline gaps instead of a solid field. Nudging it just
below 1 usually removes them. Settings → Appearance → Line Height.

That 0.70-1.30 is what the stepper offers. Writing `line_height` directly
accepts anything above 0.5 and up to 2 -- the floor exists because below about
half the measured height even capitals are cut. The stepper is the range worth
using; the validator is only a guard against nonsense.

## Writable entries

Most of `/proc/ish` is read-only. The exceptions:

| entry | mode | what it does |
|---|---|---|
| `workspace` | `0666` | ask the app to open a [Workspace](workspace.md) tool; writable by an ordinary user, because opening a window is not an administrative act |
| `roots` | `0644` | the installed [root filesystems](roots.md); root-only, because switching them is |
| `foreign_exec` | `0644` | what a program from another root runs as when its loader is not here: `root`, `libs` or `off` — Settings → Other Filesystems → **Programs From Other Roots**; see [roots.md](roots.md#running-another-roots-programs-by-path) |
| `input` | `0644` | the input devices, one `eventN name` per line; root may `emit [N] TYPE CODE VALUE` to a [gamepad](gamepad.md); from build 575 |
| `checkpoint` | `0644` | save or suspend the whole session; see [suspend.md](suspend.md) |
| `snapshot` | `0644` | `echo <name>` clones the booted root to a sibling root; only with `ISH_GUEST_SNAPSHOT` set |
| `swap`, `mem_compress` | `0644` | the pager and the compression estimate below |
| `amd_jit`, `amd64_jit`, `<arch>_jit_fuse` | `0644` | JIT engine and instruction-fusion switches, per guest architecture |
| `hle`, `jit_inherit`, `jit_timing`, `arm64_mops`, `jit_cache`, `library_addresses`, `jit_idle` | `0644` | the JIT switches and the translation-time counter below |
| `i386_no_cache_comm`, `i386_single_step_comm` | `0644` | i386 debugging aids, named for the process they apply to |

The `*_jit_fuse` entries report which fusions are on and let you turn one off
while you are bisecting a suspected JIT bug:

```sh
cat /proc/ish/arm64_jit_fuse
# bcond on
# ldst on
# ...
# pair on
# fwd on
# stitch on
```

From 559 there are fused pairs — two adjacent instructions that
commonly go together run as one gadget with one dispatch (`pair` on arm64,
`fuse2` on riscv64, where `pair` is the older fused load and store pair) — and
`fwd` on both, which hands a pair's first result to its second half in a host
register rather than through the guest's register file.

From 577 the i386 and amd64 guests have them for floating-point code. `ssepair`
joins scalar SSE instructions that follow one another, and the load before
them; `comisjcc` joins a floating-point compare and the branch after it. On i386
only, `vaddr` and `x87addr` work out an SSE or x87 instruction's address in the
same gadget as the access, `x87pair` joins runs of x87 instructions, and
`x87top` finds x87 registers when code is translated. `x87dbl` holds x87
registers as doubles while a program runs at single or double precision, on
both guests; its switch is in `i386_jit_fuse`.

From 578 amd64 has `cmpjcc`, which joins an integer compare or test and the
branch after it, whichever registers they use.

From 571 there is `stitch` on arm64: a run of instructions that
real programs execute together — the runs come from a table built by profiling
a set of everyday workloads — runs as one stitched gadget with one dispatch,
and with `fwd` on each step of the run can take its operand from the step
before in a host register. It is on by default; on an M4 iPad it made 7-Zip's
benchmark about 8% faster and `md5sum` about 24% faster. `/proc/ish/arm64_stitch`
(read-only) counts what it has done since the app started:

```sh
cat /proc/ish/arm64_stitch
# entries 1071     runs in the table
# blocks 733       translated blocks that got at least one stitched run
# stitched 756     stitched runs placed in those blocks
# steps 2935       instructions those runs stand in for
echo stitch=0 > /proc/ish/arm64_jit_fuse      # blocks translated from now on are not stitched
```

## The JIT, from the guest

Six more files let you see and switch what the JIT does, live, without a
relaunch. Each takes `0` or `1`, and root may write it:

```sh
cat /proc/ish/hle                  # 1: hot libc functions run as host code (the default)
echo 0 > /proc/ish/hle             # off, for blocks translated from now on
cat /proc/ish/jit_inherit          # 1: a forked child reuses its parent's translations
cat /proc/ish/arm64_mops           # 1: arm64 programs are told about FEAT_MOPS
cat /proc/ish/jit_cache            # 0: translations are not kept across programs (the default)
cat /proc/ish/library_addresses    # 1: a library has one address in every program (the default, build 584)
cat /proc/ish/jit_idle             # 60: a program that has not run for 60 s gives its translations back (build 580)
echo drop > /proc/ish/jit_idle     # all of them now, to see what the app is without them
echo limit 256 > /proc/ish/jit_idle  # programs that are busy give back what they no longer run, above 256 MB (0: never)
echo 1 > /proc/ish/jit_timing      # zero the counters and start counting
make -j4                           # ...the workload you are asking about
cat /proc/ish/jit_timing           # blocks, ns and bytes translated, per guest architecture
```

- **`jit_idle` has a limit too.** All translations together are kept to about a
  sixteenth of the device's memory (192 MB at least, 1 GB at most; the `limit`
  line, in bytes). When more is needed, what has gone longest without running
  is freed, and what programs are using stays. `bytes` is what there is now, and
  `translated` all there has been, with what was freed: if that runs far ahead
  while you do the same things, a higher limit would help. `age` frees what was not
  run since the last `age`.
- **`hle` is on by default.** High-level emulation spots well-known libc
  functions (`memcpy`, `strlen`, `memcmp` and friends) in arm64 and riscv64
  programs by their exact code, and runs each call as one host function rather
  than translating it instruction by instruction. The app's HLE switch and the
  CLI's `ISH_HLE=0` set the same thing; i386 and amd64 programs never take the
  path.
- **`jit_inherit` makes subshells cheaper.** A forked child copies the blocks its
  parent already translated, where the memory under them is still the same,
  instead of translating them again — 5 to 20% off a `( : )` or `$(…)` loop.
  `ISH_JIT_INHERIT=0` starts it off.
- **`arm64_mops` changes what new programs see.** With it on, glibc's `memcpy`,
  `memmove` and `memset` use the FEAT_MOPS instructions, each one gadget.
  It takes effect at the next `exec`; `ISH_MOPS=0` starts it off.
- **`jit_cache` is Settings → Translated Code → Cache Translated Code
  (arm64).** With it on, code translated for one program is kept after it
  exits, so the next program that loads the same library or binary starts
  faster — about a tenth off scripts and builds that run many short programs,
  little for one long-running one. arm64 roots only, up to 48 MB. **It turns
  the guest's ASLR off**, because a cached translation is found by the address
  its code was at: `/proc/sys/kernel/randomize_va_space` reads 0 and refuses
  any other value while the cache is on, and gets its old value back when it
  goes off. That makes a memory-corruption bug in a program you run here — a
  network service above all — easier to exploit; iOS's protection of the app
  itself is unaffected. Off by default. Reading the file also gives the cache's
  `hits`, `misses`, `stored`, `refused` and `bytes`.
- **`library_addresses` is Settings → Translated Code → Same Address for Each
  Library.** Programs share the translation of code they have at the same
  address, so each library gets one address, the first time it is loaded, and
  has it in every program until AOK-Workstation ends. A script of many short
  programs ran two to three times as fast for it. The price is that a program
  knows where another's libraries are, which makes some memory-corruption bugs
  easier to exploit; the stack, the heap and the program itself still move, and
  set-user-ID programs are left out. `echo 0` has every program started
  afterwards lay its libraries out anew, as on Linux; `echo 1` turns it back on,
  with new addresses.
- **`jit_timing` answers "is it translating or running?"** It counts time spent
  turning guest code into gadget blocks, across every process, with an
  `inherited` line for the blocks a fork copied instead. Counting costs two
  clock reads per block, so turn it off again (`echo 0`) when you are done.

## Memory and swap

Four files describe what the emulator is doing about memory. They are read-only
diagnostics — nothing here changes behaviour except `swap`, and then only on a
build that offered guest control.

```sh
cat /proc/ish/swap          # the swap area: capacity, use, why it refuses
cat /proc/ish/mem_guard     # the jetsam guard: what it sees, what it refuses
cat /proc/ish/zswap         # compressed memory: what it holds, flash it saved
cat /proc/ish/mem_compress  # what compressing a given process would buy
```

`swap` is the pager's whole state in one screen. The lines worth knowing:

| line | what it tells you |
|---|---|
| `enabled` / `state` | whether there is an area at all, and why not if there isn't |
| `slots_total` / `slots_free` | capacity in 16 KiB slots, and how much is still free. Memory held compressed has a slot too, so a used slot does not mean something is on storage |
| `bytes_written` / `write_window` | what paging has cost so far, against the 24-hour budget |
| `budget_refusals` | evictions declined because that budget is spent |
| `kswapd` | the background sweeper: passes made, bytes reclaimed |
| `thrashing` | much of what went out was wanted again within ten seconds, so reclaim has paused itself for ten more; how often, and over how much the last time |
| `back_too_soon` | how much was wanted again after less than 30 seconds unused. Such memory is left alone for longer the next time |
| `background` | whether the app is off the screen, and its size when it last left and when iOS stopped it (from build 580) |
| `release_works` | whether releasing a page actually moves the memory the OS charges us for |
| `direct_reclaim` | bytes freed for an allocation that would otherwise have failed |
| `alloc_failures` / `no_area` | evictions refused because the area is full, or absent |
| `io_errors` | failed reads or writes against the area |

`zswap` is the compressed tier — see [swap.md](swap.md) for what it is and how
to turn it on. It answers "did it actually do anything", which a passing swap
test does not:

| line | what it tells you |
|---|---|
| `on` / `cap` | whether there is a pool, and how big you asked for |
| `objects` | frames held compressed right now |
| `pool` / `stored` / `original` | what it occupies, the compressed bytes in it, and what those frames used to occupy — `original` over `stored` is the ratio you are getting. `original` is also the part of "swap used" that is [not on storage](swap.md#why-swap-looks-full-when-nothing-is-on-storage) |
| `stores` / `loads` | frames kept in RAM, and faults served back out of it |
| `declined` | frames that would not compress to half their size, or arrived with the pool full. They stay in memory, or go to flash if memory is short |
| `flash NOT written` | the wear saving, and it comes off the 24-hour write budget |

`mem_compress` is a measurement rather than a report: write a pid to it and it
walks that process's resident pages and says what compressing them would save,
at what cost per page. It exists because the host already compresses idle
memory for free — but that does not move `phys_footprint`, the ledger iOS kills
on, so only compression AOK does itself can help.

```sh
echo $$ > /proc/ish/mem_compress && cat /proc/ish/mem_compress
```

`mem_guard` answers the question "why did that allocation fail?". It prints the
machine's memory, this process's own ceiling and headroom, the system pressure
level, and then two verdicts: whether a large growth is being refused right now,
and whether the throttle is engaged. A small growth is always allowed — see
[swap.md](swap.md) and the note in `mem_growth_refused`.

Two more exist for development and are of no use in normal running:
`swap_evict`, which forces eviction of a named pid's address space, and
`mem_release_probe`, which measures whether releasing pages moves the host's
ledger at all. Both are writable only on a build that offered guest control.

## Where the app's memory went

```sh
cat /proc/ish/host_vm
```

The files above describe guest memory. `host_vm` describes the app's own: its
footprint — what iOS kills it on — and the host's split of that, including
**graphics**, the GPU memory that no region shows; then the GPU stack's own
totals (the guest's GPU buffers, Vulkan device memory, MoltenVK's textures,
pipelines and temporary buffers); then every kind of host memory region with
its dirty, compressed, resident and virtual megabytes, largest first. When a
game or the Wayland desktop drives the app towards its memory limit, this is
the file that says which layer is holding it. A host without Mach VM (the Linux
command-line build) says `unsupported`.

Vulkan device memory is given in three parts, because they cost different
things. **Private** memory is the GPU's own and is part of graphics. **Shared**
memory is what a program can also map; on iOS it is backed by files, which are
not in the footprint. **Imported** memory is another allocation's shared memory
under a second name, and costs nothing more.

```sh
cat /proc/ish/gpu_memory
```

lists the allocations behind those totals, one per line: the GPU context and
program, the size it asked for, how much of a shared one is in memory, its kind
and memory flags, how many images and buffers were bound to it, and the size,
Vulkan format and usage of the last image. Many lines of the same screen-sized
image from one program mean it uploads the whole screen again for each frame.
A build without the GPU says `unsupported`.

## When something is not waking up

```sh
cat /proc/ish/wake_signals
```

A task parked in a blocking call is woken by a signal from the thread that wants
its attention. On Darwin that poke is occasionally swallowed in a way that
leaves the target permanently deaf, and this file counts how often that has been
detected and repaired — separately for a sleeping task and for one in
`poll`/`select`/`epoll`. It also reports the cap that bounds any wait, so a lost
wake costs at most that much latency rather than the rest of the process's life.

**Zero is the expected state, and a non-zero count is not by itself a fault** — a
repair means the mechanism worked. A number that *climbs* while guest processes
hang is the signal worth chasing.

## Things worth knowing

- **`/proc/ish` is the same in every root and every chroot.** There is one
  true kernel underneath everything — see [00-overview.md](00-overview.md).
  A process in a pid namespace of its own sees only that namespace's processes
  in `/proc`, as on Linux ([namespaces.md](namespaces.md)).
- **`documents` gives the app's Documents directory** as a host path, which is
  what the Files app and iTunes file sharing see.
- **`colors` is a rendering test, not a list.** Reading it prints the sixteen
  ANSI colours as coloured text, so you can see at a glance what the current
  [theme](themes.md) does to them.
