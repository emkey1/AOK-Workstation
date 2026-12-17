# Code cleanup and refactor: the same app, tidier source

Written 2026-12-16. Status: **decided 2026-12-16 (see "Decisions"); Phases 0,
1, 2, 3 and 4 done 2026-12-16, Phases 5 and 6 done 2026-12-17; development
resumed 2026-12-17, the maintainer: "The pause is over, back to normal
development".** It rests
on a survey of the tree at `bf1a35634` (build 574).

The goal is the maintainer's: "end up with a functionally identical app that is
cleaned up on the source code side". The complaint behind it was source files
tens of thousands of lines long, and a suspicion of redundant code.

## The short version

- **The files and functions are too big, and that is the real problem.** Six
  hand-written files are over 10,000 lines and hold a quarter of the product's
  source. One function is about 7,485 lines.
- **Copied code is a small part of it.** Blocks repeated word for word are 1 to
  3% of the code, and code that only looks alike takes that to 3 to 6%. There
  are real duplicates worth removing, and they are listed below, but removing
  all of them would shrink the tree by a few thousand lines, not by a third.
- **Unused code is smaller still.** The linker drops 855 of our own functions
  from the command-line build, 87 KB of code, and the app uses some of those.
- **So most of the work is moving code, not rewriting it**, and a move can be
  proven: compile before and after, and every function's machine code must be
  the same bytes. That check does not exist yet. Building it is the first step,
  and it is what lets the rest go quickly and safely.
- **The work that is not a move is small and is done separately**, one kind of
  change per commit, each with its own proof.

## What the survey measured

`tools/source-survey.py` produced the numbers here; run it again to see them
move. It reads text, so it ranks well and counts roughly (its header says where
it is wrong).

### Size

The product's own source is `app`, `kernel`, `fs`, `jit`, `emu`, `util`,
`platform`, `vdso`, `tools` and `main.c`: 587 files of C, Objective-C, assembly
and Swift, 445,186 lines. Seven of those files are generated and checked in
(45,246 lines; the big ones are `jit/guest-arm64/stitch.inc` at 25,747,
`jit/guest-riscv64/rcache.S` at 10,158 and `jit/guest-arm64/stitch.h` at 7,115).
They are not targets. That leaves 399,940 hand-written lines.

| Hand-written files of at least | Files | Lines | Share |
|---|---|---|---|
| 10,000 lines | 6 | 99,434 | 25% |
| 5,000 | 11 | 132,122 | 33% |
| 3,000 | 19 | 164,338 | 41% |
| 2,000 | 37 | 209,848 | 52% |
| 1,000 | 90 | 286,557 | 72% |

The twelve largest:

| File | Lines | What makes it big |
|---|---|---|
| `jit/gen.c` | 23,679 | The translators for all four gadget guests in one file |
| `app/WorkspaceViewController.m` | 17,997 | 31 classes |
| `jit/gadgets-aarch64/math.S` | 17,575 | Every x86 gadget family, in the order they were written |
| `fs/sock.c` | 15,061 | Sockets, netlink, namespaces, NAT, options, checkpoint |
| `emu/amd64_interp.c` | 14,619 | The amd64 interpreter, and 3,000 lines of debugging probes |
| `kernel/native_libc.c` | 10,503 | Every libc call the native programs are given |
| `kernel/calls.c` | 8,138 | Three system call tables, two native dispatchers, fault handling |
| `kernel/checkpoint.c` | 6,852 | Saving and restoring, in one file |
| `app/AppDelegate.m` | 6,445 | Boot, sessions, DNS, diagnostics, suspension |
| `emu/memory.c` | 5,764 | |
| `kernel/signal.c` | 5,489 | Signal frames for five guests beside the signal logic |
| `jit/jit.c` | 4,828 | Four copies of the run loop |

### Functions

About 11,555 functions. 320 are 100 lines or longer, 95 are 200 or longer, and
these are over 1,000:

| Function | Lines |
|---|---|
| `gen_step64` (`jit/gen.c:12566`), the amd64 translator | about 7,485 |
| `gen_step_arm64` (`jit/gen.c:2222`) | 4,448 |
| `amd64_step_to_interrupt` (`emu/amd64_interp.c:8900`) | 3,789 |
| the i386 decoder (`emu/decode.h`, included twice) | 2,251 |
| `amd64_jit_0f_vec_rm` (`emu/amd64_interp.c:12967`) | 1,461 |
| `handle_amd64_native_memory_syscall` (`kernel/calls.c:3448`) | 1,106 |
| `-[AppDelegate boot]` (`app/AppDelegate.m:4122`) | 1,019 |

Next come `gen_step_riscv64` (890), `ckpt_restore_task_` (862), `sys_ptrace_guest`
(833), `elf_exec` (740), `sys_setsockopt_guest_abi` (684), `sys_recvmsg_guest_abi`
(683) and `do_exit` (609).

### Repeated code

A window of consecutive code lines that occurs more than once, over 307,157
code lines (comments and blank lines dropped):

| Window | Word for word | Alike once names and numbers are ignored |
|---|---|---|
| 6 lines | 3.6% | 10.2% |
| 8 lines | 2.3% | 6.1% |
| 12 lines | 1.1% | 2.9% |
| 20 lines | 0.3% | 0.8% |
| 40 lines | 0.1% | under 0.1% |

The right-hand column over-counts at 6 lines: any two short runs of assignments
look alike. The one file that stands out is `jit/jit.c`, where 19% of the code
is in repeated 12-line blocks.

What is actually repeated, largest first. Each was read, not only counted:

- **The run loop, four times** (`jit/jit.c` 2835-4603): i386 453 lines, arm64
  331, riscv64 and ppc64 together 312, amd64 420. They share one skeleton; arm64
  and the riscv64/ppc64 one differ in about 129 lines, most of them comments.
  The two single-step functions differ in 26 lines.
- **Thin per-ABI system call wrappers.** `kernel` and `fs` define 778 `sys_`
  functions; 440 of them are four lines or shorter (1,379 lines in all), and
  259 names exist as both `sys_X` and `sys_X_guest`. Some are whole copies:
  `sys_execve` and `sys_execve_guest` are the same 36 lines; `pselect` has four
  copies of about 31 lines and `ppoll` four of about 23 (`kernel/poll.c`); the
  `stat` family repeats a 20-line preamble four times (`fs/stat.c`).
- **The TLB slow path, once per guest.** `jit/guest-riscv64/memory.S` 44-234
  and `jit/guest-ppc64/core.S` 126-324 are the same code under different names;
  arm64's copy differs in three places. About 200 lines each.
- **Three x86 decoders**: `emu/decode.h` for the i386 translator, `jit/gen.c`
  9126-9410 for the amd64 translator, `emu/amd64_interp.c` 3334-4170 for the
  interpreter. They are different programs that decode the same thing, not
  copies; `emu/avx.c` also mirrors the interpreter's VEX maps.
- **App helpers written two to four times**: running as the guest's pid 1
  (`withGuestTaskContext:`, the same 18 lines in `GuestFileBridge.m`,
  `MotePadDocumentStore.m` and `AudioLibrary.m`); the `/AOK/persist` lookups in
  the same three files; the guest file write path in `MotePadDocumentStore.m`
  and `GuestFileBridge.m` (seven methods of 30 to 60 lines); the diagnostics
  breadcrumb store in `AppDelegate.m` and the File Provider extension; three
  identical one-button alert methods; `BootExecutableExists` and
  `ISHGuestExecutableExists` (identical); the save-session flow in
  `TerminalViewController.m` and `WorkspaceViewController.m`; ten copies of an
  11-line device registration inside `-boot`.
- **Trace switches**: `static int enabled = -1; getenv("ISH_TRACE_...")` is
  written out 25 times in `kernel` and `fs`, and `amd64_jit_debug_enabled`
  exists three times.
- **Test helpers**: `tests/manual/test_common.h` has no `check()`, so 208 test
  programs define their own, in six common shapes.

### Unused code

- **By the linker** (command-line build on a Mac, `-dead_strip` with a link
  map): 855 of our own functions dropped, 86,543 bytes. The largest are
  `vec_avx32` (8.4 KB, used only on x86 hosts), parts of the native libc that no
  native program calls, and Mesa utility code in `util/`. The app's own link
  will differ, because the app calls into the kernel where the command line
  does not; that map has not been made.
- **By name**: 26 functions appear once in the whole tree, 306 lines. Eight are
  in `WorkspaceViewController.m`. `mem_coredump`, `dump_maps` and
  `getSystemUptime` have no callers.
- **Sixteen `sys_` functions are defined and never dispatched**, among them
  `sys_select_guest`, `sys_pselect_guest`, `sys_fcntl_guest` and
  `sys_writev_guest`.
- **Seven trace switches are hard-wired to `false`**, and the code they guard
  can never run.
- **Two `#if 0` blocks**, 49 lines. The tree is clean of commented-out code.

Not unused, but worth a decision (see "Decisions"): about 3,000 lines of
debugging probes at the top of `emu/amd64_interp.c` and 500 in `jit/jit.c`,
switched on by environment variables, and two test harnesses compiled into the
app (`WorkspaceTestHooks.m`, 780 lines, and a 510-line self-test in
`GuestFileBridge.m`).

### Around the product

- **Tests**: 757 C files, 730,000 lines, but 72 of the x86 ones are generated
  and those hold most of it. The names of the tests are kept in four lists
  (`need_file` and `all_tests` in `setup-regressions.sh`, `needs_root_tests`,
  and `fs/aok-tests.manifest`), and they have drifted: seven tests are run
  without a `need_file`, six are shipped and never run, and 50 test sources are
  in no list.
- **Build**: `meson.build` is 2,228 lines in one file. Adding one source file
  to the app is four hand edits to `project.pbxproj`.
- **Layout**: two plan documents and an empty file named `test` sit at the
  repository root; `docs/` has 13 plans, several for finished work.
- **Tooling**: there is no formatter configuration, no check that compares
  built output between two commits, and no stored performance baseline.

## What limits a split

These are why "just cut the file in two" can change the program.

- **There is no link-time optimisation.** A `static` helper that moves to
  another file stops being inlined into its callers. The translator's `gen()`
  is called 532 times from the arm64 front end alone; `jit_lookup` and the other
  loop helpers in `jit/jit.c` are in the hottest path there is. A split must
  either keep such code in one translation unit (the pieces become files that
  one `.c` includes) or move the helper into a header as `static inline`.
- **A variable used from another file is reached through the GOT**, an
  extra load, unless its declaration there is marked hidden. A function that
  moves away from a global it uses (or from a function whose address it takes)
  compiles to different code until the declaration it now sees carries
  `__attribute__((visibility("hidden")))`. Found by the check's own controls,
  2026-12-16; the check names the symbol when it happens.
- **Assembly calls C by name**, and C takes gadget addresses by name. Names
  must not change in a move.
- **Some includes depend on order**: `emu/decode.h` is included twice with
  different macros; the `pairs.h` files are included twice each; `x87.S`
  includes five files partway through; `math.S` ends by including `vex.inc` and
  `evex.inc`.
- **`math.S` is its own library** (`libish_emu_math`, built without debug
  information and linked whole), because Xcode links it by name. Its pieces
  must stay in that library.
- **`assert` is on in every build**, and it carries a line number and file
  name, as do `NSAssert` and the lock macros; two files carry `__DATE__` and
  `__TIME__`. The check builds both sides with those pinned
  (`tools/same-code-pins.h`), so they are the only thing it does not see.
- **Open work elsewhere follows these files**: the upstream iSH pull request
  branches, and any branch not yet merged, will need rebasing across a split.

## Method: three kinds of change, never mixed

Every commit in this project is one of these, and says which in its message.

**A. A move.** Code goes to another file, or a function's body is cut into
named pieces with no change to what runs. No token changes except what the move
needs (an `#include`, `static` becoming a hidden declaration in a private
header).

*Proof:* the object-code check. Build the commit before and the commit after
with the same flags; for every function, by name, the machine code and its
relocations must be identical, apart from assertion line numbers. A move that
passes needs no test run to show it changed nothing. A move that fails is not a
move, and is either redone or reclassified as B.

**B. A merge.** Two or more copies become one, or a repeated pattern becomes a
helper. The code that runs changes, even if only by a call.

*Proof:* the release gate for the area touched (the guest suite on the six
roots, the end-to-end test, the simulator suite for app changes), plus a read
of every call site by someone who did not write the merge. Where the code is
hot (anything in `jit/`, `emu/`, the system call entry), an interleaved
benchmark of before against after on the optimised build, with the bar set in
advance.

**C. A deletion.** Code nothing reaches is removed.

*Proof:* the linker's map from both the command-line build and the app says it
is dropped, a search finds no reference by name, text or selector, and the
other configurations still build (the Linux CI job, an x86 host, each
`guest_archs` setting). A function only reachable through an environment
variable is not dead.

Rules that go with them:

- **A bug found on the way is written down, not fixed in passing.** It goes to
  `docs/TODO.md` and is fixed in its own commit with its own test, before or
  after the cleanup of that file, never inside it. The survey already found some
  (see the last section).
- **No reformatting.** There is no formatter configuration today, and a
  whole-tree reformat would bury every line's history for no gain in structure.
- **Renaming only where a name is wrong** (decision 3), in its own commit.
  CLAUDE.md's rule on literal identifiers stands.
- **Generated files and vendored code are left alone.**
- **History follows the code**: a moved block keeps its history under
  `git log -C` and `git blame -C`, provided the move and any edit are separate
  commits. That is another reason for the first rule.

## Phases

Sizes are relative: S is a session or two, M several, L many. Risk is the risk
of changing behaviour or speed.

### Phase 0: the safety net (S to M, no risk)

Nothing else starts until these exist.

1. **The object-code check: done 2026-12-16.**
   `tools/check-same-code.sh BEFORE AFTER`, run from your checkout, sends
   both commits to MBP5 (to its own clone under `~/aok-same-code`, never to
   GitHub), builds each with the App Store app's Xcode Release settings, and
   compares every named function, gadget, table and Objective-C method list in
   the app, its File Provider and the meson libraries: 978 objects, about
   200,000 named things. It ends `SAME CODE` (exit 0) or names what was added,
   removed or changed. `tools/same-code.py` is the comparator; its header says
   what is compared and what is not (Rust, Metal, C++, debug information).
   The build pins `__LINE__`, `__FILE__`, `__DATE__` and `__TIME__` for C and
   Objective-C (`tools/same-code-pins.h`, through `AOK_FORCE_INCLUDE` in
   `xcode-meson.sh`, unset in every normal build).
   *Controls, all as expected on the real build:* comments added to four files
   that use `assert` (same); one token changed in a C and an Objective-C file
   (exactly those two functions named); two functions moved into a file
   included at the same spot (same); a commit against itself (same).
   `tools/check-same-code.sh --self-test` adds nine small cases: moves within
   and across files and into an Objective-C category pass; a changed token,
   lost inlining, a global reached through the GOT, `+load` moved into a
   category and a duplicated method fail.
   *Cost:* two incremental builds and a comparison, minutes once MBP5's tree
   is warm. The first build on a fresh tree is a full one.
2. **The app's link map: done 2026-12-16.** `tools/dead-code.py REPO MAP...`
   lists our own code that no link keeps, given the dead-stripping maps of
   every product. The maps came from MBP5: the app and the File Provider from
   the check's own build with `LD_GENERATE_MAP_FILE=YES` added to its
   xcodebuild line (both already link with `-dead_strip`), the command line by
   re-running `build-o2`'s link of `ish` with `-Wl,-map,FILE` to a scratch
   output. At 4ea79546e: **291 symbols, 44,374 bytes, in 76 files, kept by no
   link** -- a third of what the command line alone drops (855), because the
   app reaches code the command line does not. The largest are
   `kernel/native_libc.c` (10.9 KB: libc calls no native program makes, among
   them `getopt_long`'s internals), `emu/avx.c` (10.1 KB, used on x86 hosts),
   `jit/helpers.c` (2.2 KB), `emu/i386_sreg.c`, `emu/fpu.c` and `kernel/log.c`
   (about 1.6 KB each). No own file is wholly unloaded except the expected
   ones: tests, x86-host gadgets, the x87 pieces `x87.S` includes, the vdso
   (built apart), `bash_glue.c` (bash is off) and `platform/linux.c`. These
   are Phase 1's candidates, each still needing the C. proof.
3. **A speed baseline: done 2026-12-16**, on the command line and on bip. `tests/bench-ab/cli-baseline.sh ISH ROUNDS` runs 7-Zip's
   single-thread benchmark and `pybench.py` in each test root, round-robin,
   with guest address randomisation off; MBP5's numbers at 4ea79546e are in
   "Speed baseline" below. The device leg ran the kit's `bench.sh` on
   bip with build 574. A merge in hot code is measured by an
   interleaved A/B of its own before and after builds anyway; the stored
   numbers are for noticing drift across the whole project.
4. **The project-file script: done 2026-12-16.**
   `tools/pbxproj-add-file.py NEW --like EXISTING` puts a new file in its
   neighbour's group and, for a file of the same kind, in every build phase
   the neighbour is in; it refuses anything it cannot place exactly once and
   checks the project still parses. *Proof on the real build:* three methods
   of `AltIconViewController` moved into a category in a new file, its
   private properties into a new private header, both added by the script:
   `tools/check-same-code.sh` said SAME CODE (979 objects, three methods now
   in another one). An unquoted `+` in a name, its first version's mistake,
   made Xcode refuse the whole project; the parse check is there for that.
5. **The targets and the starting line: done 2026-12-16.** The targets are
   decision 1. `tools/source-survey.py` re-run at 4ea79546e gives this
   document's numbers unchanged (no product code moved since bf1a35634), so
   its tables are the starting line.

### Phase 1: sweep (S, low risk)

Kind C and the trivial B, to clear the ground.

- The functions nothing calls: the 26 named once, the 16 undispatched `sys_`
  functions, the code behind the seven hard-wired switches, the two `#if 0`
  blocks. Each checked against both link maps.
- Exact twins with one obvious home: `BootExecutableExists`, `ISHSuspendLog`,
  `amd64_jit_debug_enabled`, `ckpt_blob` in `inotify.c` and `memfd.c`,
  `host_fd_usage` in the two `platform` files, the ignored-segment-prefix twins.
- Layout: the two root plan documents into `docs/`, the empty `test` file gone,
  finished plans marked or moved to `docs/historical`, `build_55x_musts.md`
  beside their older siblings.
- The test lists: report the drift (it is a finding, and some of it is tests
  that should be running), then fix it under its own heading, not as cleanup.

**Done 2026-12-16**, 1,837 lines out and 189 in, each step proven by
`tools/check-same-code.sh` (every commit message gives its result):

- `075a73dd0`: fourteen undispatched `sys_` functions and the helpers named
  once. Of the sixteen, futimesat was a missing i386 table entry, not dead
  code, and is wired (`62f041014`); sys_pselect_amd64's 32-bit path is never
  run, but the amd64 and arm64 tables name it, so it stays. Kept as decision 2
  asks: `dump_maps` and `mem_coredump`; and `smallclueHostWasRestored` (a
  weak hook SmallCLUE calls) and the `hook.c` MIG handlers, which only look
  unused.
- `0c81bdd31`: the switches. There were ten, not seven, counted as functions
  returning a constant false; their trace code, and the helpers, macros and
  counters only it used, came out with them. sys_read_buf is the one
  function whose code changed: the same instructions, laid out differently
  once its gate lost an always-false term. Left: the store-trace ring in
  `struct cpu_state`, written and no longer read, waits for a phase that
  changes that struct anyway.
- `2410e02b5`: the two `#if 0` blocks (the same code).
- `f988a8e1d`, `0a72a7f18`, `0c5bb51bb`: the twins. The engine's three went
  to headers (`emu/modrm.h`, `jit/jit.h`, `kernel/anonfd_ckpt.h`) as static
  inline, with no change to the code; the app's two are exported from
  `AppDelegate.m`; `host_fd_usage` went to a new `platform/posix.c`.
- `919d182f1`: layout. The root plans are in `docs/`, `test` is gone, the
  musts of shipped builds (556-563) are in `docs/historical`, and five
  finished plans say so at the top.
- `2e7151d08`: the test lists (four shipped tests now run, seven gained a
  `need_file`, one duplicate gone).

### Phase 2: the app (L, low risk)

Objective-C has no inlining to lose, so this is the safest place to do the bulk
of the moving, and `WorkspaceViewController.m` is the largest single win.

- **`WorkspaceViewController.m` (17,997 lines, 31 classes).** First a private
  header, `WorkspaceInternal.h`, for what the tools share: the class extension
  at lines 53-132, the tool identifiers and notification names, and the static
  helpers the tools call (`ISHWorkspaceThemeFontSize` is used 28 times by them,
  `ISHWorkspaceToolScaledFontSize` 22). Then one move per unit: the theme engine
  (1950-2822), the text scaling functions (8562-8945, already exported), the
  contained window view, the terminal tabs controller, the `/proc` bridge
  (17710-17996), and each of the sixteen tools into its own file (MotePad is
  1,156 lines, Browser 867, Themes 833, Desktops 814). The main class, 5,042
  lines, becomes categories along the lines it already falls into: layout save
  and restore (about 1,240 lines), dock and utility placement (640), lifecycle
  (630), launcher menus (470), desktops (340), scenes (320), window geometry
  (280). Target: no file over about 1,500 lines.
- **`AppDelegate.m` (6,445).** `ISHDiagnosticsStore` and MetricKit to their own
  file (about 680 lines, and nine files already use the store through
  `Diagnostics.h`); the DNS relay with its packet helpers (750); sessions and
  the resume pickers (860); the suspend guard (400, and its variables are used
  nowhere else); sshd and native users (500). `-boot` is cut into its twelve
  phases as functions, which is a kind A change if each phase's code is moved
  whole. The ten device registrations become a table, which is kind B.
- **`TerminalViewController.m` (3,496)**: categories for the find bar, the
  session menu and save, the toolbar keys, the accessory bar and layout,
  sessions, and the switcher.
- **Files with several classes**: `AboutViewController.m` (6), `LLMChatSettings.m`
  (7), `Roots.m`, `GuestFileBridge.m` (its self-test to its own file).
- **Then the merges (kind B)**: one guest-task-context helper, one
  `/AOK/persist` lookup, one guest write path shared by `GuestFileBridge` and
  `MotePadDocumentStore`, one diagnostics breadcrumb file shared by the app and
  the extension, one alert helper, one save-session flow, the shared toolbar
  builders of the image and Markdown viewers, the POST and GET halves of
  `LLMChatSupport.m`.

Proof for the moves is the object-code check on the Xcode objects. For the
merges: the simulator suite, `tests/workspace/restore_test.py`, the LLM unit
tests, and a hand run of each screen touched.

**Done 2026-12-16**, `3ce3fe6c9` to `ba1b2525a`: 45 moves and 9 merges.

| File | Before | After |
|---|---|---|
| `WorkspaceViewController.m` | 17,872 | 1,296 |
| `AppDelegate.m` | 6,440 | 905 |
| `TerminalViewController.m` | 3,455 | 1,410 |
| `AboutViewController.m` | 2,727 | 1,201 |
| `Roots.m` | 2,617 | 1,937 |
| `GuestFileBridge.m` | 2,518 | 1,959 |

The largest file in `app/` is now `LLMChatViewController.m` (2,407 lines),
which Phase 2 did not touch; the goal of no file over about 1,500 lines is
met for every file it did. `app/` went from 97 to 151 `.m` files. The moves
added 1,623 lines (each new file's header, imports and the declarations the
private headers now carry); the merges removed 573.

- **Moves** (kind A): the Workspace into `WorkspaceInternal.h`, sixteen tool
  files, its window view, terminal tabs, theme engine, text scaling, tool base
  class and `/proc` bridge, and nine categories of the main class;
  `AppDelegate.m` into `Diagnostics.m`, `AppDelegate+DNS.m`, `Sessions.m`,
  `SuspendGuard.m`, `AppDelegate+GuestAccounts.m`, `GuestProvisioning.m`,
  `BootInit.m` and `AppDelegate+Boot.m`; `TerminalViewController.m` into six
  categories; About's and LLM Settings' other pages, `/proc/ish/roots`
  (`RootsControl.m`) and the file bridge's self-test into their own files.
  Each commit gives its check's result. Most are SAME CODE; the rest differ
  only in ways the compiler chooses by file, each named in its commit:
  constants folded into a callee that is in the same file (interprocedural
  constant propagation), a call no longer inlined because caller and callee
  are now in different files, block byref helpers emitted once per file (same
  hash), ARC's release placement, the outliner, and nounwind and dead-store
  differences. Where a difference could be avoided it was: tiny factories stay
  in their caller's file, and a global is defined in the file that reads it,
  so no GOT load appears.
- **Merges** (kind B): `-boot`'s ten device registrations as a table
  (`b7eec78aa`); one guest-init helper and one `/AOK/persist` lookup, shared
  with the File Provider (`80e01fe60`); MotePad saving through
  `GuestFileBridge`'s write path (`be4e71e41`); one breadcrumb writer for the
  app and the extension (`6af5a697c`); one plain-alert helper (`17a6500e0`);
  one save-session flow behind the four Save buttons (`2cc5b3438`); one
  toolbar row for the file manager and the two viewers (`5fac5cf65`); one
  raw-socket HTTP exchange for the LLM POST and GET (`a8a3b9ce7`); and the
  file manager's own alert copy, which the review below found
  (`ba1b2525a`). Each built in Xcode with no new warning. Proof, on a
  simulator build of `a8a3b9ce7` on MBP5: the simulator suite on the five
  roots, 2,289 passed and one test failed on every root (below);
  `tests/workspace/restore_test.py`, every check, once its suspend half was
  fixed (`2e104efd2`: it waited for an exit the app stopped making on
  2026-11-18, so the resume half had not run since); the seven LLM unit
  tests; and a hand run on the same harness (`hand_test.py`, not kept): the
  ten `/dev` nodes with their modes and numbers and the `/dev/rtc` link, Save
  Session from the root menu, the breadcrumb file, and the LLM chat's `/models`
  GET and fallback POST against a local fake server, request headers checked.
  MotePad's save has no hook to drive it and was not run; the review read it
  line for line against the bridge's write path. A review by a second agent
  of every call site of all eight found no change of behaviour beyond what
  the commits say, and one wording slip: `b7eec78aa` says `/dev/snd` is made
  after its device registers, but it is made before the loop.
- **The one failure**, `tty_hangup_reopen`, was Phase 1's: it put the test in
  the suite on the CLI's evidence. In the app every root boots under its own
  init, whose inittab runs a getty on tty5, the tty the test used, so the
  child could not take it as its controlling terminal. A simulator build of
  `197e1fcb3` (before Phase 2) failed it the same way. The test now uses a
  node of its own on tty61 (`d77ba73e1`) and passes in the app (Devuan
  arm64, Alpine amd64) and on the CLI on all five roots; with the sticky
  hangup 7ce86e801 fixed put back, it fails as it should (EIO).
- **Warnings**: the split made two kinds of new warning, both fixed with the
  check saying SAME CODE: `AppDelegate.h`'s incomplete nullability, which
  more files now include (190 warnings before, 460 after; `4b0192f8c`), and
  238 from one annotation copied into `TerminalViewControllerInternal.h`
  (`1071af032`). The app's other warnings are older than the cleanup and are
  listed in `docs/TODO.md`.

### Phase 3: kernel and filesystems (L, low to medium risk)

- **`fs/sock.c` (15,061)** already has dividers that match its sections. It
  becomes `fs/sock/`: rtnetlink (1-2268), waiting and interface helpers,
  namespaces and loopback emulation, the netlink core, AF_UNIX, the NAT table,
  the per-call entry points, socket options, ancillary data and
  `sendmsg`/`recvmsg`, the file operations, and checkpoint. `peer_lock` is used
  in 38 places across all of them, and several helpers are called across
  sections, so a private `sock_internal.h` comes first. None of this is in a
  path where one lost inline matters, but the check will say.
- **`kernel/calls.c` (8,138)**: one file per system call table (i386 380
  entries, amd64 350, arm64 324), the two native dispatchers, the arity tables,
  the fault and trap handlers, and the tracers.
- **`kernel/native_libc.c` (10,503)** by the families its dividers already
  name: files and directories, stdio, process and exec, termios, threads,
  networking and the resolver, signals, identity, the rest.
- **`kernel/checkpoint.c` (6,852)**: format and status, the freezer, save,
  restore, terminals. `kernel/signal.c` (5,489): the per-guest frame code
  (2964-3654) apart from the logic.
- **Then the merges.** The per-ABI wrappers are the big one: 259 pairs and 440
  functions of four lines or fewer. The aim is one body per call and wrappers
  that are generated or macro-made, with the suffixes meaning one thing (today
  `_guest` passes the i386 ABI in `sys_readv_guest` and the amd64 ABI in
  `sys_preadv_guest`). This changes no behaviour if done right, and it is where
  doing it wrong is easiest, so it goes one family at a time behind the full
  gate. Smaller: one trace-switch helper for the 25 copies, one path preamble
  for the `*at` calls, one struct-conversion table where `getsockopt`,
  `sigaction` and the native libc each roll their own.
- **The long functions** (`sys_ptrace_guest`, `elf_exec`, `do_exit`,
  `ckpt_restore_task_`, the two native dispatchers) are cut into named parts
  last, each as a kind A change where the compiler inlines the parts back, and
  kind B where it does not.

**Splits done 2026-12-16**, `909a6b66e` to `311bb485e`.

| File | Before | After |
|---|---|---|
| `fs/sock.c` | 15,061 | 12 files in `fs/sock/`, largest `calls.c` 2,796 |
| `kernel/native_libc.c` | 10,503 | 193, and 9 pieces, largest 2,096 |
| `kernel/calls.c` | 8,138 | 1,816, and 8 pieces, largest 1,760 |
| `kernel/checkpoint.c` | 6,851 | 822, and 8 pieces, largest 1,690 |
| `kernel/signal.c` | 5,535 | 876, and 8 pieces, largest 998 |
| `kernel/fs.c` | 4,212 | 409, and 5 pieces, largest 1,166 |
| `fs/mount.c` | 3,901 | 661, and 4 pieces, largest 1,033 |
| `kernel/task.c` | 3,662 | 440, and 4 pieces, largest 1,005 |
| `kernel/exec.c` | 3,621 | 931, and 4 pieces, largest 987 |

No file in `kernel/` or `fs/` is over 3,000 lines now; the largest is
`kernel/time.c` (2,934).

- **Pieces, not separate files**, for all but `fs/sock.c`: each `.inc` is
  `#include`d by its old file where its lines stood, so the file stays one
  translation unit (the `jit/hle-table.inc` pattern from "What limits a
  split"). All eight of those commits are SAME CODE. A real split of
  `kernel/native_libc.c` was tried first and was not: it made static helpers
  external and lost folds such as `nlibc_fail(_EBADF)` through a static
  `nlibc_host_errno`.
- **`fs/sock/` is separate files**, with `sock_internal.h` declaring 115
  helpers hidden. Its commit (`f4dcc5d1b`) lists every difference the check
  found: helpers that lost `static`, their callers, and three lock helpers
  emitted in more objects; no GOT loads added. The 45 socket tests pass.
- **Tools that read these files** follow them: meson's native syscall list
  reads `kernel/calls/table_arm64.inc`, `tools/difftest-native-getopt.sh`
  reads `kernel/native_libc/options.inc`.
- **One defect** (decision 8), fixed in its own commit with a test:
  `ad9ecbc31`, amd64 answered system calls 403-423, which x86_64 Linux does
  not have. The full gate passed with it (amd64 513, i386 494, no failures).
- **Comments only**: `f7123518a` (references to `fs/sock.c`) and `8b4ba1fc2`
  (`ckpt_save_task`'s comment was 900 lines from it, twice).

**Merges done 2026-12-16**, `1dcba35b0` to `07567b343`.

- **The per-ABI wrappers.** Of the 259 `sys_X`/`sys_X_guest` pairs, 144 already
  forwarded one to the other and 68 shared a `_common` body. The rest were
  read one by one; the ones that were whole copies now forward: `execve`,
  `execveat`, `getresuid`, `getresgid` (`f8c393dda`), `select`, `poll`,
  `pselect` and `ppoll` (`db7ae9c23`, two `*_timed(abi, ...)` bodies),
  `clock_settime` (`6ef3e9dd9`). Two `_time64_guest` functions nothing called
  went (`1dcba35b0`, kind C).
  Left as they are, with their reasons: the `sendfile`, `splice`, `vmsplice`
  and `copy_file_range` wrappers differ only in their STRACE (already one
  body); i386's `sys_pselect` and `sys_pselect_time64` read different timeout
  formats. The suffixes still do not mean one thing (`_amd64_guest` is "the
  64-bit layout" for every 64-bit guest); renaming 259 pairs is churn this
  plan does not buy.
- **Trace switches**: `ENV_SWITCH(name)` in `debug.h` for 22 of the 25
  (`81ae51a08`, SAME CODE). The other five are not that switch: two read the
  variable's value, two use atomics, one reads a level.
- **The `*at` path preamble**: `stat_path_begin` for the four path stat bodies
  (`fa82ffeaa`) and `at_path_read` for the calls that read one name
  (`07567b343`: `faccessat`, `readlinkat`, `unlinkat`, `mkdirat` and
  `stat_path_begin` itself). The other `*at` calls differ by design: two
  names, or checks interleaved with the reads.
- **No struct-conversion table**, by choice. The three places convert
  different things: `sigaction_from_user`/`_to_user` the three guest layouts
  of struct sigaction from and to guest memory; `getsockopt` and
  `netlink_timeo_get`/`_set` a timeval into a kernel buffer, which the guest
  memory helpers in `kernel/time.c` cannot write; the native libc a host
  struct into a guest one. Each is 10 to 40 lines on one struct with comments
  on its fields' widths and signs (compat_timeval's sign extension); a field
  table would be more code than it replaces and lose those comments.

**Long functions cut 2026-12-16**, `60b3fa946` to `8a444252f`. No function in
`kernel/` or `fs/` is over 500 lines now.

| Function | Before | After | Kind |
|---|---|---|---|
| `handle_amd64_native_memory_syscall` | 1,046 | 6, and three switches by subject of 306 to 380 | B |
| `ckpt_restore_task_` | 863 | 481, and `ckpt_restore_fd` | B |
| `sys_ptrace_guest` | 833 | 493, and six `ptrace_req_*` | B |
| `elf_exec` | 740 | 466 | B |
| `sys_setsockopt_guest_abi` | 685 | 494, and six cases | B |
| `sys_recvmsg_guest_abi` | 684 | 490, and three parts | B |
| `do_exit` | 609 | 490, and `exit_reparent_children` | A |
| `ckpt_save_task` | 581 | 477, and two parts | B |
| `sys_sendmsg_guest_abi` | 509 | 425, and three parts | B |

Kind B mostly because a part returns its error where the code jumped to a
label, or because the compiler inlines the parts back but not to the same
bytes. `elf_exec`'s 32- and 64-bit stack-table writers became one
(`exec_put_tables`, `ed3df2898`). `handle_asm_generic_native_syscall`, the
other dispatcher, was already under 500.
An independent review of the eight kind B cuts
before the amd64 one found no change of behaviour on any path, and two
things their messages leave out: `elf_exec`'s AT_HWCAP comment moved with
its part too, and `sendmsg`'s scm-send printk now gets its `%zu` length as a
`size_t` (it was Darwin's 32-bit `socklen_t`), which changes only the log.

### Phase 4: translator and emulator (L, highest risk)

Speed matters here, and the JIT is still being worked on, so this phase goes
last, when the method is proven, and each step is benchmarked.

- **`jit/gen.c` (23,679).** The arm64 front end (1412-6684) and the riscv64 one
  (6704-9124) need only `gen()`, one macro and the headers from the rest of the
  file, and nothing calls into them but `gen_step_*` and `gen_start_*`. They
  can leave as files that `gen.c` includes, which keeps one translation unit
  and so identical code. `gen_ppc64.c` shows the other way (its own file, a
  call per emitted word) and what that costs. The fusion and stitching code
  (20456-21125), the VEX and EVEX tables and planners (10048-12483) and the
  i386 vocabulary (20164-23660) follow the same way. `gen_step64` and
  `gen_step_arm64` are sequences of independent arms, each ending in a return:
  they are cut along the seams already there (for arm64: immediate data
  processing, register data processing, load and store pairs, loads and
  stores, SIMD and FP, branches, system).
- **`jit/gadgets-aarch64/math.S` (17,575)** splits by instruction family along
  its own banners (about two dozen sections, from register moves through SSE to per-register ALU), each piece keeping the shared
  macros and the `AMD64_NF` switch, all still built into `libish_emu_math`. The
  proof is the same bytes for every gadget.
- **`emu/amd64_interp.c` (14,619)**: the probes (46-3030) to their own file
  whatever is decided about keeping them; the VEX maps, x87 and string code
  likewise. `amd64_step_to_interrupt` must stay in the file with its one caller.
  `vdso_clock_ns` lives here by accident and is called from two guests' gadgets.
- **The merges**, in rising order of risk: one TLB slow path for the three
  guests as a shared macro file (the riscv64 and ppc64 copies are already
  identical); the two single-step functions; and the file split. The four run loops
  stay four until the end of the project (decision 4).
- **Left alone**: the three x86 decoders. Making them one would be a rewrite of
  three working programs, not a cleanup.

**Done 2026-12-16**, `a4e1be701` to `f3cbe3426`.

| File | Before | After |
|---|---|---|
| `jit/gen.c` | 23,667 | 2,692, and 15 pieces in `jit/gen/`, largest 2,439 |
| `jit/gadgets-aarch64/math.S` | 17,574 | 30, and 9 pieces in `math/`, largest 2,616 |
| `emu/amd64_interp.c` | 13,623 | 2,538, and 7 pieces, largest 2,819 |
| `emu/memory.c` | 5,756 | 2,592, and 6 pieces, largest 890 |
| `jit/jit.c` | 4,817 | 2,748, and 4 pieces, largest 610 |

No hand-written C, Objective-C or header file in the tree is over 3,000
lines now, and no hand-written assembly file over 5,000; what is over is
generated (`jit/guest-arm64/stitch.inc` and `stitch.h`,
`jit/guest-riscv64/rcache.S`). `emu/memory.c` was in no phase's list; it
was the one file over the line in `jit/` and `emu/` once the named splits
were in.

- **Pieces, all of them**, SAME CODE each: the translator, the interpreter
  and the gadgets are hot, so every file stays one translation unit (or one
  assembly) and `gen()`, the gadget macros and the static helpers still
  inline. `math.S`'s seams are outside every `.macro`, `.irp`, `.rept`, `.if`
  (`gadgets.h`'s `.ifin` too) and `#if`.
- **`gen_step64` and `amd64_step_to_interrupt`** are the two decoders'
  dispatch switches, exempt from the 500-line rule. Their arms are files
  `#include`d inside the function (five for `gen_step64`, two for
  `amd64_step_to_interrupt`), which keeps every shared local, the `&insn`
  updates and the jumps to `amd64_bridge_step` as they were, and the
  interpreter's step function in the file with its one caller.
- **`gen_step_arm64`**, 4,448 lines, is eleven functions by family now
  (`a4e1be701`, kind B): each returns `ARM64_NOT_MINE` for an instruction
  that is not its own, and `gen_step_arm64` tries them in the old order in
  77 lines. Its object code halved (26,648 bytes to 12,664). The families
  of 700-790 lines (`gen_arm64_simd_b`, `_moves_arith`, `_simd_a`) are
  arms of that dispatch, as are `amd64_jit_0f_vec_rm`, the three VEX maps,
  `gen_step_riscv64`, `gen_riscv64_vector` and `vec_avx32`, the other
  functions over 500 in `jit/` and `emu/`.
- **The single-step merge** (`fa969e3c2`, kind B, not hot):
  `cpu_single_step_jit64` for arm64, riscv64 and ppc64. The two copies
  differed in five lines of 88, not 26: the pc field, the compile function
  and two comments.
- **The TLB slow path** (`ea9b501fb`): two gas macros in
  `jit/guest-tlb-helpers.h`, which the three 64-bit guests expand where their
  copies stood. SAME CODE: two macros, not one, so that arm64's two gadgets
  between the halves stay there and every branch keeps its length. arm64's
  store-watchpoint stash is the `watch_ip` argument.
- **Comments only**: `02527353e` (`gen_try_fuse_addr`'s comment was 840 lines
  from it).
- **Speed**, the bar set before the run: arm64's 7-Zip and every pybench
  column no more than 2% worse, and no other root moving by more than 2%.
  `d54c33bf2` (before Phase 4) against `f3cbe3426`, both `-O2` command-line
  builds on MBP5, six rounds interleaved with the order alternating
  (`tests/bench-ab/cli-baseline.sh ISH 1` each). Medians of 6, before to after:

  | root | 7-Zip | fib | method | dict | str |
  |---|---|---|---|---|---|
  | alpine-amd64 | 760 to 769 | 95 to 94 | 400 to 398 | 1034 to 1030 | 499 to 497 |
  | alpine-arm64 | 1715 to 1722 | 53 to 54 | 227 to 229 | 590 to 582 | 304 to 306 |
  | alpine-i386 | 708 to 702 | 110 to 110 | 465 to 457 | 1056 to 1036 | 802 to 808 |
  | alpine-riscv64 | (no 7z) | 72 to 71 | 350 to 345 | 836 to 842 | 403 to 404 |

  Every change is under 2% either way; arm64's worst is +0.9% (`method`).
  Raw rounds: MBP5 `~/ish-suite/bench-p4/ab.txt`.
- **The full gate on `f3cbe3426`**, which holds Phase 3's commits too: every
  leg without a failure (arm64 410, i386 432, amd64 433, riscv64 399,
  devuan-arm64 410, devuan-amd64 433, six configuration passes, native 115).
  It still reported 8, none from the code. Seven are tests that never ran:
  five registered for an architecture they skip on (`arm64_mops`,
  `riscv64_ldst_pair`, `ptrace_pokeuser`, `time64_nsec_padding`, and
  `mmap_lazy_sparse` on i386), `realfs_shared_owner` with no shared mount,
  and `native_net_options` with no ping to 127.0.0.1. The last two and
  `mmap_lazy_sparse` skip the same way on the pre-cleanup build (`4ea79546e`).
  They are Phase 5's one list of tests. The eighth was the gate folder, which
  lacked `tools/gadget-vreg-audit.py`; run by hand on the same build, it
  reports nothing.
- **An independent review** of the two kind B commits found no change of
  behaviour. In `gen_step_arm64`'s cut no arm was edited, none jumps, none
  can return -1 (they return 0, 1 or the undefined path, which is 0), and the
  locals the arms share are only read, except through `state`. The merged
  single step gives each guest the pc and the compile function it had.

### Phase 5: tests, tools and build (M, low risk)

- **One list of tests.** `setup-regressions.sh` reads its names from
  `fs/aok-tests.manifest` (with a column for architecture and for "needs
  root") in place of 600 `need_file` lines and six one-line lists.
- **`check()` in `test_common.h`**, in the two or three shapes the tests
  already use, adopted by new tests; the existing 208 are converted only when
  touched, because a test that has been changed has to be shown to still fail
  when it should.
- **`meson.build`** into per-directory files (`kernel`, `fs`, `jit`, `emu`,
  each vendored shell).
- **Generators**: a freshness check for every generator whose output is
  checked in (only the licences one has it today).
- **`tools/`**: the unreferenced ones (`float80_x87_diff.c`,
  `gen-rv-rcache-test.py`, the `vk*.c` probes) kept or dropped by decision.

**As done (2026-12-17):**

- **One list of tests** (`e8fa107d1`). Each line of `fs/aok-tests.manifest`
  is `<file> [mode] [run | run=ARCHES] [root]`; `setup-regressions.sh` builds
  its list, in the manifest's order, from the copy served at
  `/AOK/tests/aok-tests.manifest`, and `tools/gen-aokfs.py` refuses a line the
  suite would misread (an unknown guest, `root` without `run`, a duplicate
  name). 1,364 lines of script became about 760. Proof: the suite script run
  under a fake compiler for all five guests made the same compiler calls as
  before, and runners differing only in the order of the root list; then real
  guests on MBP5. `e3bd4b3b6` narrows the five tests the Phase 4 gate found
  registered where they skip, and gives `realfs_shared_owner` its shared
  mount in a gate pass of its own.
- **`test_check`, `test_check_eq`, `test_check_errno`** (`5afa19689`): a
  condition with a printf message, a labelled got/want, and a call that must
  fail with one errno, the three shapes most of the 208 local `check()`s
  take. New names, so no test's own `check()` collides. Controls: each fails
  when made wrong, and passes otherwise.
- **`meson.build`** (`04d9160d5`, kind A): 2,240 lines to 1,118. The source
  lists are in `kernel/`, `fs/`, `util/`, `platform/`, `emu/` and `jit/`, and
  each vendored tree's configuration in `deps/meson/<tree>/` (their own trees
  are submodules, and their shim directories are include paths, where a
  `meson.build` adds an `-I`). Every target stays at the top, because where a
  target is declared decides where its archive goes and what its objects are
  called. Proof: in four configurations (macOS defaults, macOS with
  everything on, the iOS Release cross build, and a reduced one) the compile
  commands are byte-identical and `build.ninja` differs only in the list of
  files meson watches.
- **Generators** (`2627b4ca4`): `tools/check-generated.py` regenerates
  every checked-in generated file it can into a scratch directory and
  compares (80 files, about 10 s, in `check-all.py`). It found two stale:
  `x87_kat.c` (`b12829b7f`, the same tests) and the book's appendices
  (`4d8c63217`), whose generator the Phase 3 and 4 splits had broken.
- **`tools/`**: all kept. None is dead: `gen-rv-rcache-test.py` is now run by
  `check-generated.py`; `float80_x87_diff.c` is the x87 oracle, run by hand
  on an x86 host; the `vk*.c` probes are the render node's guest probes,
  cited in Chapter 41 and the roadmap.
- **`_GNU_SOURCE`** (`b22213b25`, kind A): three files, not six: `exec.c`,
  `task.c` and `native_tz.c` were already guarded.
- **Found on the way**: busybox's `read` polls first, and aokfs had no
  `.poll`, so the suite hung reading its own manifest; aokfs files now poll
  readable and writable as Linux's do (`0ef667678`, with a case in
  `poll_default_mask.c`). Five other fd types have no `.poll`, and
  SmallCLUE's native ping gets EAGAIN on the Mac command-line build (so
  `native_net_options` never runs there): both are in `docs/TODO.md`, not
  fixed here. One thing the one list made visible: `x86_unaligned_lock` was
  registered for every guest and printed PASS where it can only skip; it runs
  on the x86 guests only now (`d2f1ed32f`).
- **The same-code check** (`tools/check-same-code.sh`) on the meson split:
  the binaries differ only in the embedded documentation (the book's
  Chapter 34 gained a paragraph on the split) and the padding after it.
- **The full gate on `04d9160d5`**, all of Phase 5: every leg without a
  failure (arm64 410, i386 432, amd64 433, riscv64 399, devuan-arm64 410,
  devuan-amd64 433, seven configuration passes, native 115). Of the eight
  tests that never ran at Phase 4, one is left: `native_net_options`, which
  needs a ping the command-line build cannot make (in `docs/TODO.md`). The
  other failure it reported was the gate folder again: it lacked the object
  directories the gadget audit reads, and run on the same build's objects
  the audit reports nothing. Test compiles all missed the suite cache this
  time (`test_common.h` changed), so devuan-amd64 took an hour, not twelve
  minutes.
- **On the M4 iPad** (build 574 from `04d9160d5`, each root booted, not
  chrooted): no failure on any of the five release roots. Devuan6-arm64 437
  tests, Alpine aarch64 437, x86_64 519, i386 500, riscv64 427. Each skips
  the six tests a device cannot run (the swap controls are CLI-only, the
  memory guard needs its environment, and ping cannot reach 127.0.0.1);
  riscv64's root (Alpine 3.23.3) also has no libpixman, so the two pixman
  tests skip there. dmesg holds only what the fault and trap tests cause on
  purpose. Logs: `~/ish-device-logs/574-p5/` on the Air.

### Phase 6: the run loops (M, highest risk)

The last step (decision 4): the four run loops in `jit/jit.c` become one body
with per-guest hooks. It is the most valuable merge in the tree and the most
dangerous: the hottest C there is, and the four differ in ways that were each
a bug fix. Each difference is listed and accounted for before the merge, and it
lands only with the speed baseline, the full gate on six roots and a device
run.

**Started 2026-12-17.** The merge (kind B): `jit_loop`, one always-inlined
body taking the guest as a constant, inlined into a small `noinline` function
per guest, so each guest still gets its own copy with the other guests'
branches folded away. The crash-recovery `sigsetjmp`, the scratch frame and
the jetsam read lock stay in `jit_run_to_interrupt`, which calls the guest's
loop from a switch, because a function that calls `sigsetjmp` cannot be
inlined. A first version inlined all five loops into `jit_run_to_interrupt`;
the compiler then stopped inlining `lock()` and `unlock()` into them, and one
benchmark round ran 6 to 18% slower on every root. `jit/jit.c` goes
from 2,748 lines to 2,146. Without comments the four loops were 279 (i386),
210 (arm64), 217 (riscv64 and ppc64) and 284 (amd64) lines; arm64 and
riscv64/ppc64 differed in 37 of them, i386 and arm64 in 131, i386 and amd64
in 361.

The differences, and what became of each:

| difference | guests | in the merge |
|---|---|---|
| pc field; compile function; `jit_enter` or `jit_enter_amd64` | all | kept (`jit_loop_pc`, `jit_loop_compile`) |
| code-write check (`jit_code_write_prepare`, `jit_insert_checked`) | i386, amd64 | kept; the others `jit_insert` |
| shared-table lookup before `jit->lock` | not amd64 | kept |
| `jit->lock` taken through the crash-tracked pair | amd64 | kept (`jit_loop_lock`) |
| yield checks around compiling, before and after | not amd64 | kept |
| last block and return cache cleared before compiling | amd64 | kept |
| a block that will not compile | amd64: its interpreter, or `INT_GPF`; i386: free the invalidated blocks, then flush everything; arm64, riscv64, ppc64: flush everything | kept (`jit_loop_oom_flush`) |
| null `code[0]` check | amd64 before chaining, also `used == 0`, then its interpreter; the others after, then recompile | kept |
| chain-word test | i386 32 bits; the others a bit-63 tag over 48 bits; amd64 asks `ISH_AMD64_NOCHAIN` per slot | kept (`jit_loop_chain_matches`) |
| chaining switches (`ISH_I386_NOCHAIN`, `NOBACKCHAIN`) | i386 | kept |
| return-cache publish | arm64, riscv64, amd64 | kept (`jit_loop_publishes_ret_cache`) |
| cc1 trace, and which interrupt it records | i386 (after the timer checks), amd64 (straight after the block) | kept |
| ppc64 trace file | ppc64 | kept |
| timer | amd64 counts blocks per call; the others `cpu.cycle`, kept across calls | kept |
| `force_no_jit_cache` boundary break | not amd64 | kept |
| `INT_GPF` retry (`jit_x86_gpf_looks_retryable`) | i386 | kept |
| poke pointer, TLB refresh and an early poke on entry | amd64 | kept |
| `i386_cache`; `assert(jit->mmu == cpu->mmu)` | i386; not amd64 | kept |
| debug output (`amd64_jit_debug`, the `apk` and zero-rip printks) | amd64 | kept |
| crash state (`jit_crash_interrupt`, `jit_crash_addr`) set again at `rearm` | i386, amd64 | kept: the review found it observable, because `app/hook.c`'s PC=0 path wrote those thread-locals on the exception server's thread, so after an unmapped-fault retry the others reported the retried fault's address 0. That path is gone since the fix for it (2026-12-17), so every way into the unwind sets both on the faulting thread and the difference no longer shows; unifying it is now only tidying |
| `jit_crash_mutex_lock` cleared on the way out | amd64 | unified: no other guest's loop sets it |
| `jit_host_fault_thread_init` before or after the scratch frame | | unified, after; neither touches the other |
| return-cache store before or after the `force_no_jit_cache` poke | | unified, before; both are this thread's stores, and only its gadgets read the cache |
| publish flag read once per entry, before or after the crash setup | | unified, after the lock, so again after a crash retry; the setting does not change while running |
| amd64's block count across a crash retry | amd64 | restarts; it was a non-volatile local across the `longjmp`, so its value there was indeterminate |
| i386's printk and TRACE formats; its OOM message's `current->pid` | i386 | unified to the 64-bit formats and arm64's NULL check; the same output for a 32-bit address |

Kept differences that look worth a second look once the project is over, none
of them changed here (decision 7): amd64 has no OOM ladder and no shared-table
lookup, and clears its return cache on every compile; the gadget-only guests do
not check translated code against later writes; amd64's timer restarts on
every call where the others' carries over; and i386, arm64, riscv64 and ppc64
chain into a block before the null-`code[0]` check rejects it. They are in
`docs/TODO.md`.

- **An independent review** read each guest's old loop against the merged one
  with the guest substituted in. It found one difference the first version
  had called unobservable (the crash state at `rearm`, above), now kept, and
  confirmed the rest; a second read of the amendment found nothing new.
- **The full gate**, on the merge's `-O2` command-line build (`cli-o2`, with
  assertions on): no failure on any leg. arm64 409, i386 432, amd64 433,
  riscv64 398, devuan-arm64 409, devuan-amd64 433, the seven configuration
  passes, native 115; the gadget register audit reports nothing. The gate
  still says FAILED for one test that never ran, `native_net_options`, which
  skips the same way on every build (SmallCLUE's ping, in `docs/TODO.md`).
  arm64, riscv64 and devuan-arm64 have one test fewer than at Phase 5's gate,
  which ran before `x86_unaligned_lock` was registered for x86 only
  (`d2f1ed32f`). Logs: MBP5
  `~/ish-suite/p6-after/logs`.
- **On the M4 iPad**, a Release build of the merge (so the guests' loops are
  the inlined, folded ones the App Store build runs), each root booted: no
  failure on any of the five release roots. Devuan6-arm64 436, Alpine
  aarch64 436, x86_64 519, i386 500, riscv64 426 (the arm64 and riscv64 roots
  one fewer than Phase 5's, for the same reason), with the same skips as
  Phase 5, and dmesg the same as Phase 5's on every root (five JIT crash
  recoveries each from the fault tests, and the same rejected encodings on
  arm64 and riscv64 from the illegal-instruction tests). Logs:
  `~/ish-device-logs/p6-851f5d3c9/` on the Air.
- **Speed**, the bar set before the run, as for Phase 4: no column on any root
  more than 2% worse. `120d14ec5` (before) against the merge, both `-O2`
  command-line builds (`~/aok-same-code/cli-o2` on MBP5), six rounds
  interleaved with the order alternating, on m6 (an idle M6 Mac mini; MBP5
  was busy with other work, and six rounds there swung 20% from round to
  round). Medians, `tests/bench-ab/cli-baseline.sh` (7-Zip in MIPS, higher is
  better; the Python columns in ms, lower is better; riscv64's root has no
  7-Zip):

  | root | 7z | fib | method | dict | str |
  |---|---|---|---|---|---|
  | amd64 | 784 → 784 | 94 → 94 | 391.5 → 391.5 | 968 → 968 | 470.5 → 472 (+0.3%) |
  | arm64 | 1819 → 1822 | 57 → 57 | 249.5 → 248 | 587 → 586.5 | 301 → 297.5 |
  | i386 | 689.5 → 700 | 108 → 107.5 | 441 → 435 | 1037.5 → 1038.5 (+0.1%) | 851.5 → 847.5 |
  | riscv64 | | 69 → 69 | 339.5 → 338 | 807 → 815.5 (+1.1%) | 390 → 391 (+0.3%) |

  The worst column is 1.1% worse, inside the bar; the rest are level or
  better. Rows: `ab-m6.txt`, kept with the earlier MBP5 runs in
  `~/ish-suite/bench-p6/` on MBP5.

**Done 2026-12-17**, the last phase. `tools/source-survey.py` at the merge,
against the done line (decision 1):

- **Files**: met. No hand-written C or Objective-C file is over 3,000 lines,
  and no assembly file over 5,000 (the largest, `jit/gadgets-aarch64/evex.inc`,
  is 4,539); the three over are the generated `stitch.inc`, `rcache.S` and
  `stitch.h`.
- **Functions**: met once `-boot` was cut (below). Over 500 lines are the
  i386 decoder (`emu/decode.h`, 2,251) and `vec_avx32` (515), both dispatch
  switches the line allows, and `main` in `tools/ppc64-termios-values.c`
  (527), a list of `#ifdef`s written by a shell loop, which counts as
  generated. `jit_loop` is 484.
- About 9,552 functions (11,555 at the survey), 240 of 100 lines or more (320)
  and 61 of 200 or more (95).

**`-boot` cut into its phases** (`e485ba741`, kind B; the maintainer asked
for it once the survey above found it the one function still over the line).
Phase 2 had moved `-[AppDelegate boot]` to `app/AppDelegate+Boot.m` and made
its device registrations a table, but left it 946 lines. It is now 80 that
call twelve static functions in boot order, each one phase's code unchanged:
`BootCheckRootToBoot`, `BootMountRoot`, `BootRepairCoreNodes`,
`BootRegisterAppDevices`, `BootMountAOK`, `BootMountPersist`,
`BootMountOtherRoots`, `BootMountSharedFakefs`, `BootMountKernelFilesystems`,
`BootInstallHostHooks`, `BootResumeSuspendedSession` (229 lines, the
longest) and `BootStartInit` (with `BootStartSwap`). A phase that can stop
the boot returns 0 or the failure `RecordBootFailure` recorded, which is
always negative; the resume phase returns `BootNotResumed` (1) when the
launch boots fresh, so its own returns stay as they were.

- **Kind B, not A.** The compiler inlines every phase back into `-boot`, but
  with the phases small it now also inlines three helpers `-boot` used to
  call (the external swap file's opener, the Workspace launcher writer and
  the shared fakefs path), so the same-code check reports `-boot` changed
  (17,392 bytes to 17,920) and nothing else.
- **Review**: an independent read of every hunk found no change in what
  runs, its order, the values each phase gets, or the return paths, and
  every return still leaves through `-boot`'s `@finally`. It found one
  comment pointing "above" at code that is now below it, reworded in the
  commit (comments only, after the builds below).
- **Simulator suite** (`tools/sim-suite.sh`, MBP5, the cut's app at
  `43719d850`, five roots at once): no failure on amd64 (514), i386 (495),
  riscv64 (421) or devuan-arm64 (431). alpine-arm64 failed
  `chroot_mountinfo` once (430 passed) and passed all 431 run alone straight
  after; that test passes on every other leg here and on the device, so it
  is in `docs/TODO.md`, not counted against the cut.
- **On the M4 iPad**, the cut's Release build, each root booted through the
  new `-boot`: no failure on any of the five release roots (Devuan6-arm64
  436, Alpine aarch64 436, x86_64 519, i386 500, riscv64 426, the same as
  Phase 6), and dmesg the same as Phase 6's on every root. Logs:
  `~/ish-device-logs/boot-43719d850/` on the Air.
- **Not exercised** by any of these: a native root's boot, resuming a
  suspended session, and the boot's failure alerts. Those phases'
  code is unchanged apart from where it sits, which is what the review
  checked.

## Speed baseline

Taken at 4ea79546e (the product code of build 574), before any cleanup, so
drift across the project shows. A merge in hot code is still judged by an
interleaved A/B of its own before and after builds.

**Command line, MBP5** (M5 Max, `build-o2/ish`, guest address randomisation
off; `tests/bench-ab/cli-baseline.sh ~/ish-suite/4ea79546e/ish 5`; median of 5
rounds, range in brackets; 7-Zip in MIPS, higher is better; Python in ms,
lower is better):

| root | 7-Zip | fib | method | dict | str |
|---|---|---|---|---|---|
| alpine-amd64 | 750 (735-764) | 96 | 409 | 1056 | 509 |
| alpine-arm64 | 1662 (1491-1701) | 54 | 233 | 604 | 312 |
| alpine-i386 | 681 (674-688) | 112 | 466 | 1059 | 832 |
| alpine-riscv64 | (no 7z) | 73 | 358 | 847 | 407 |

Raw rounds: MBP5 `~/bench-cleanup/baseline-4ea79546e.txt`.

**Device, bip (A10X, iOS 17.7):** build 574 (the same product code) from its
archive, booted into Devuan6-arm64, other roots entered with `mount-root.sh`;
`tests/bench-ab/bench.sh` three times, 2026-12-16 12:09-12:46 London, battery
40-60% on a wall charger. Median of 3, range in brackets. Rounds 1 and 2 ran
at thermal "nominal"; round 3 ended "fair" on amd64, i386 and riscv64 and was
about 10% slower there, so compare against the median, and against round 1-2
figures only with the device cool.

| root | 7-Zip | fib | method | dict | str |
|---|---|---|---|---|---|
| arm64 (Devuan6-arm64) | 400 (391-404) | 175 | 1053 | 3009 | 1205 |
| amd64 (Alpine3.23.3-x86_64_2) | 206 (188-211) | 345 | 2008 | 7312 | 3393 |
| i386 (Alpine3.23.3) | 183 (173-192) | 346 | 2014 | 8509 | 3263 |
| riscv64 (Devuan6-riscv64) | 359 (332-363) | 217 | 1689 | 4107 | 1858 |

Raw lines: bip `~mke/bench558/results.txt`, labels `cleanup-574-r1` to `-r3`.

## Working rules while this runs

- **Development is paused for this project.** The maintainer, 2026-12-16: no
  features and no bug fixes while it runs ("the app is fairly mature and can
  deal with a brief development pause"). So no other work competes for these
  files, and a split never waits on one.
- **Begin each split from a clean tree** and push it the same day, so the tree
  is never left half moved.
- **Small commits on `working`**, each building and each passing its proof. No
  long-lived refactor branch.
- **The numbers are re-run at the end of each phase**, and this document's
  tables updated, so progress is measured and not asserted.

## Decisions

Made by the maintainer on 2026-12-16, each as recommended here except where
it says otherwise.

1. **Done means:** no hand-written C or Objective-C file over 3,000 lines, no
   assembly file over 5,000, no function over 500 lines except the decoders'
   dispatch switches, and every duplicate named in this document removed or
   listed with the reason it stays.
2. **The debugging probes and the test harnesses compiled into the app stay,
   and keep doing what they do.** They move out of the hot files. Deleting
   them, or building them only into Debug, is a separate decision for later.
3. **Internal C names may be renamed where the name is wrong** (`_guest`
   meaning one ABI here and another there; `amd64_jit_0f_vec_rm`, which only
   the interpreter calls), each rename in its own commit. Never the literal
   identifiers CLAUDE.md protects, and never a name assembly or the gadget
   tables use.
4. **`jit/jit.c` is split in Phase 4, and its four run loops are merged into
   one at the very end of the project**, as the last step, with the speed
   baseline, the full gate on six roots and a device run behind it.
5. **The test tree is in scope only for one list of tests and a shared
   `check()` for new tests.** Existing tests keep their own helpers unless
   touched for another reason.
6. **Order as planned:** the app, then kernel and filesystems, then the
   translator and emulator.
7. **No features and no bug fixes while this runs** (see "Working rules").
8. **The possible defects below are checked first**: each is confirmed or
   refuted against Linux, and a real one is fixed in its own commit with its
   own test before the cleanup reaches that part of the tree. That is the one
   exception to decision 7, and it exists so that no cleanup commit carries a
   fix.

## Found on the way: to check before their area is cleaned

The survey read a lot of code and noticed things that may be defects. Four
were confirmed in the source on 2026-12-16 (that `recvmmsg` drops its timeout,
that i386 slot 67 is the stub, that `socket_set_recvpktinfo` does not exist,
that `time_conformance` is in `all_tests` twice); none has been checked against
Linux or run. Under decision 8 each gets an oracle, a test and a fix if real,
in its own commit, before the cleanup reaches its file.

- `kernel/poll.c`: `sys_pselect_amd64` reads the signal-mask argument as a
  32-bit address where the `_guest` copies read 64 bits, and the amd64 and
  arm64 tables dispatch the 32-bit one. **Not a defect (checked 2026-12-16):**
  both guests reach the full-width `sys_pselect_amd64_guest` through the
  native switches before the tables are consulted (lldb, a mask mapped at
  0x7f0000000100 passed); the 32-bit copy is never run and goes with the dead
  code.
- `fs/sock.c:13237`: `recvmmsg` ignores its timeout. **Real, fixed
  2026-12-16** with `tests/manual/recvmmsg_timeout.c`: it also always behaved
  as if MSG_WAITFORONE were set, so flags 0 returned one message where Linux
  waits for the rest. Found with it: the amd64 table, and the amd64 native
  switch, answer 417 (`recvmmsg_time64`, i386 only on Linux; x86_64 has no
  syscall 417) with the i386 message layout. **Real, fixed 2026-12-16**
  (`ad9ecbc31`) with `tests/manual/x86/amd64_time64_enosys.c`: x86_64 Linux
  answers ENOSYS for all of 403-423, and amd64 had fourteen of them, copied
  from i386's table in April. ppc64, on amd64's table, maps nothing there.
- `kernel/calls.c`: i386 slot 67 (`sigaction`) points at the stub although
  `sys_sigaction` exists. **Real, fixed 2026-12-16** with
  `tests/manual/x86/i386_old_sigaction.c`: Linux answers it, with its own
  struct old_sigaction, and `sys_sigaction` could not have been wired as it
  was (it asked rt_sigaction for a 1-byte sigset, always EINVAL).
- `setup-regressions.sh`: `time_conformance` is listed twice; `aio_basic`,
  `aio_threads`, `atomics32`, `checkpoint_lazy_reservation`, `jit_bench` and
  `tty_hangup_reopen` are shipped and never run by the suite; seven tests are
  run with no `need_file` line. **Fixed 2026-12-16:** the duplicate is gone; `aio_basic`, `aio_threads`,
  `tty_hangup_reopen` and (x86) `atomics32` are now run, and pass on all four
  test roots; the seven have their `need_file` lines.
  `checkpoint_lazy_reservation` and `jit_bench` stay out: `checkpoint_restore.sh`
  and the JIT benchmark scripts run them. `aio_basic` passes on Linux but for
  one check that is AOK's own rule, as its comment now says.
- Found in the sweep, 2026-12-16: `sys_futimesat`, one of the undispatched
  `sys_` functions, was not dead but unwired: i386 slot 299 was empty, so
  futimesat answered ENOSYS where Linux implements it. **Real, fixed** with
  `tests/manual/x86/i386_futimesat.c`. The other fourteen are leftovers whose
  dispatched twins do the work.
- `fs/sock.h:572` names a function, `socket_set_recvpktinfo`, that does not
  exist. **Not a defect:** it is systemd's (`socket-util.c`), the caller the
  comment describes; the comment now says "systemd's".
- `emu/amd64_interp.c`: `amd64_cc1_trace_record_enabled` is consulted on every
  interpreted instruction. **Not a defect (measured 2026-12-16):** it is a
  deliberate flight recorder for cc1, dumped on a cc1 fault, and with the JIT
  on the interpreter barely runs: the same amd64 `cc1 -O2` compile took
  11.73-11.77 s as `cc1` (recording) and 11.73-11.79 s as a copy named `dd1`,
  five interleaved rounds. Left alone; the diagnostics phase can decide
  whether it should stay always-on.
- Found in Phase 4, 2026-12-16: `emu/memory.c`, `kernel/exec.c`,
  `kernel/task.c`, `kernel/time.c`, `kernel/resource.c` and
  `kernel/native_tz.c` `#define _GNU_SOURCE` on top of the build's own
  `-D_GNU_SOURCE`, and clang warns (`-Wmacro-redefined`) whenever one of them
  recompiles. The warning is the only effect; it belongs to the Phase 5 build
  work (an `#ifndef` guard, or the lines dropped). **Fixed 2026-12-17** (`b22213b25`):
  three of the six were unguarded.
