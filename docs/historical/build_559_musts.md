# build 559 musts

Work that must be done, or explicitly decided, before 559 is tagged. Each
entry says what is **established**, what the **next step** is, and how to
**prove** it afterwards.

Started 2026-10-11, after `752bbdddb` (build: 558). Supersedes
[docs/build_558_musts.md](build_558_musts.md). The detail behind each entry is
in [docs/TODO.md](../TODO.md)'s queue; this file is the list and its state.

**Status, 2026-10-11:**

| § | item | state |
|---|---|---|
| 1 | Vector registers held across a call that can reach C | **DONE** (2026-10-11): no other gadget has it; a checker now reads the built objects in `meson test` and the gate |
| 2 | RUNNINGBOARD 0xdead10cc under heavy fakefs writes | **DONE** (2026-10-11): the gate was lifted before the next assertion was taken; now only under one with time left. The kill itself did not reproduce on demand |
| 3 | The 557 crash in `sockrestart_on_resume` | **DONE** (2026-10-11): poll_wait left a task listed after its exit; one registration per wait now, and a backstop where a task is freed |
| 4 | Caching translated code across exec and across runs | **in as a setting, off by default** (2026-10-12): "Cache Translated Code (arm64)" in Settings; on turns the guest's ASLR off, and the setting says so. -21..-26% on short processes |
| 5 | The RISC guests at the threaded-code floor | **frozen for 559, rest to 560** (2026-10-14); in hand since 2026-10-11: arm64 on the M4 is ~18% faster on 7-Zip and 15-45% on Python than 558, the A10X ~9% and 15-25%; the dispatch, the memory probe and fused pairs are in; riscv64 has all three and forwarding too (M4: 7-Zip ~20%, Python 8-45% faster than 558; A10X timed for the pair pass and forwarding) |
| 6 | `timer_thread_cpu_early` on the A10X and the A9 | **DONE on the A10X** (2026-10-11): a thread's reading of its own CPU time was stale there; the A9 is not to hand to confirm |

Order: corruption and crashes first (1-3), then the two speed items (4, 5),
which share their measuring kit, then 6.

**Release pass, 2026-10-14.**

- *Decided (maintainer):* §5 is frozen at what has landed; its four next
  steps go to 560. §4 ships as it is, a setting off by default.
  External display (#540) is deferred again. Veth ends in the initial
  namespace, forwarding and bridges are not in 559 -- creating such a link
  is EOPNOTSUPP, and namespaces.md says what a private network reaches.
- *Done:* Linux CI compiles again (256e1a363, `IFF_*` since a541ea3aa);
  #643's Chinese "Build" (5d8bd130c); both Dependabot alerts (1824adf1e);
  the four bot PRs, translated (e459ac19f); README, /AOK/docs, the book's
  chapters and appendices (c08a10e04, 98581a4c0, de094082b).
- *Suite, MBP5, 5d8bd130c:* five roots, 380-469 passes each, two failures
  on every root -- uts_namespace and sysfs_dev_ns still required the
  ns/cgroup and ns/time files efc529ba7 rightly removed. Tests fixed
  (a03718b23); to run again on the candidate, with e2e and the device legs.
- *Organizer, downloaded 2026-10-14:* two 558 signatures. The helix tokio
  abort is "Done beside the musts". The other is RUNNINGBOARD 0xdead10cc on
  an iPad17,4 (2026-10-12), a guest thread inside `fakefs_inode_orphaned`'s
  transaction and the main thread idle -- 558 had no §2 fix, so likely that,
  but the log does not show §2's moment (the main thread taking an
  assertion). Watch for it on 559. TestFlight feedback: nothing after 556.
- *Issues to close on release, each answered "fixed in 559":* #577, #616,
  #620 (the two games), #625, #628, #631 (the misleading error), #639, #640,
  #643.

---

## 1. Vector registers held across a call that can reach C

**Why.** 558's blocker (a4e9b84fc): the arm64 MOPS SET gadget kept its fill
pattern in v0 across `a64_xlate_w`, and on an A10X host the TLB slow path now
and then came back with v0 changed -- gcc died one compile in five, Wayfire at
boot, and Python spun for hours on the iPhone 12. No M-series host showed it.
`save_c`/`restore_c` keep x0-x18 and lr only, and the AAPCS64 lets a callee
change all of v0-v7 and v16-v31 and the high halves of v8-v15, so any gadget
with the same shape is the same bug waiting for a host that exercises it.

**Established:** `a64_xlate_r/w`'s other caller (`a64_vldst`) holds no vector
register, and the MOPS copies load and store with no call between.

**Done 2026-10-11:** `tools/gadget-vreg-audit.py` reads the assembled gadget
objects rather than the macro sources. It disassembles every `jit_*.S.o`,
builds the control flow (in-gadget jump tables included), and carries "a C
call may have changed this half" forward over v0-v31, low and high halves
apart -- a callee keeps v8-v15's low halves, and two 64-bit lane writes make a
whole register. A call to another assembly routine goes through a summary of
that routine, so the C call is found wherever it sits.

- **Result: nothing else has the bug.** 1,968,006 instructions in 31 objects,
  40,525 gadgets, 126 calls straight into C, 102 assembly routines, 28 jump
  tables: no read of a changed register, in the Mac build and in 558's own
  Release-iphoneos archive objects. The x86 VEX/EVEX, x87, riscv64 vector and
  arm64 SIMD/FP gadgets all rebuild or reload around their slow paths.
- **Positive control:** with `jit/guest-arm64/control.S` from before a4e9b84fc
  it reports `_gadget_arm64_mops+0x2a8: calls mops_fill, which reads v0`, from
  `bl a64_xlate_w` at `+0x29c` -- the 558 blocker, by name.
- **Self-test** (`--self-test`): sixteen small gadgets, ten with the hazard in
  a different shape each (straight call, through a helper, handed to a reader,
  tail call, `blr`, v8's high half, a destructive op, one lane rewritten,
  behind a jump table, round a loop) and six sound ones it must leave alone.
- **No gadget hands vector state to the next one:** no gadget reads a vector
  register before writing it on its straight-line entry. (`--entry-reads` lists
  the may-reads; they are pairs of branches on one flag, load-if/use-if.)
- **Kept as a check:** `meson test gadget_vreg_selftest gadget_vreg_audit` on
  an Apple silicon host (16 s), and a leg of `tools/run-guest-gate.sh`.
- The host backend for x86_64 (`jit/gadgets-x86_64`, Linux CI only) uses no
  vector register at all.

Not chased: which callee changes v0 on the older cores only. The rule holds
whatever the answer, and the checker enforces the rule.

## 2. RUNNINGBOARD 0xdead10cc under heavy fakefs writes

**Why.** The commonest crash signature in the Organizer over 549-555, and the
558 candidate still died of it on the iPhone 12 (2026-10-10): the phone locked
while a suite compiled and a cache push wrote into /AOK/fakefs, and iOS killed
the app in `ISHQuiesceForSuspension -> ISHRearmSuspendGuardIfBackgrounded ->
ISHBeginSuspendGuardAssertion`.

**Done 2026-10-11.** The crash log names both halves. Thread 27 is a guest
`tar` in `fakefs_open -> db_commit -> sqlite3_step -> pwrite`, a transaction
open; the main thread is in `beginBackgroundTask`, called by the re-arm that
the quiesce's five-second look dispatches. So the gate had just been lifted,
the guest was writing again, and the assertion that should hold iOS off was
still being asked for.

That look (`ISHQuiesceForSuspension`'s `dispatch_after`) lifted the gate from
a background queue and only then, on the main thread, took the next assertion.
Between the two nothing held off the suspension. It runs when the app is
still running five seconds after it quiesced -- or straight away when a
suspended app is resumed in the background, since a block that came due while
frozen fires on wake.

The fix (`ISHQuiesceHoldElapsed`, app/AppDelegate.m) keeps one rule: the gate
is open only in the foreground, while something keeps the app alive, or under
an assertion with time left on it. It takes the assertion first, and lifts
the gate only if `backgroundTimeRemaining` is at least ten seconds (the
expiration handler has to quiesce again, up to two seconds each for fakefs and
the pager). With no time to be had it stays quiesced and looks again in five
seconds. A look scheduled by an earlier quiesce does nothing.

**Seen on the iPhone 12** (a loop of 510 creates and 510 unlinks a pass in
fakefs, the app sent to the background by launching Settings from the Mac,
60 s, eleven times; the app's own log read with idevicesyslog):
- 558's build: suspended inside the five seconds every time it was watched,
  so the look ran only on return. Eight of eight survived: the kill needs the
  suspension to land after the look, and it did not.
- The new build, first trial: `quiesced for suspension` at 10:11:56.50, then
  at 10:12:01.75 `still running after 5s quiesced, with 0.0s of background
  time: staying quiesced`. That is the 558 crash's moment -- running, past
  the five seconds, no background time, the write loop going -- and where the
  old code lifted the gate. The other two were suspended first; all three
  lifted on return `under a new assertion`.

**Not shown:** the kill before and its absence after, as a rate. It did not
reproduce on demand in eight tries; what is shown is the window opening and
the new code holding the gate through it.

## 3. The 557 crash in `sockrestart_on_resume`

**Why.** A field crash (Organizer, 2026-10-07): fs/sockrestart.c:521 writes
`task->sockrestart.punt` through a `listen_tasks` node whose `next` is NULL.

**Done 2026-10-11.** The cause was in `poll_wait` (fs/poll.c). It listed the
waiting task once per socket in the set before the wait and unlisted it once
per socket after, and the wait itself unlocks the set: another thread's
`epoll_ctl` in between left the count wrong for good.

- One socket **removed** during the wait: the count stayed at one, so the
  task stayed on `listen_tasks` after the call, after its exit and after its
  memory was freed. The resume then walked into whatever that memory had
  become -- zeroed, it is the crash in the Organizer (`next` NULL, the write
  at -4); reused by a new task, it is a node linked to itself and a resume
  that never returns. Its neighbours on the list also wrote to the freed node
  whenever they came and went. Any multi-threaded server that edits its epoll
  set from one thread while another sleeps on it does this (Go's netpoller
  does it constantly).
- One socket **added**: the count went negative and the task was never listed
  again, so a resume did not wake it.

The fix: one registration per wait if the set holds a socket
(`sockrestart_begin_wait`/`_end_wait`), which also takes the global
`sockrestart_lock` twice per wait instead of twice per socket. And
`sockrestart_task_gone`, called where a task is freed, unlists a task that is
somehow still listed and says so in the kernel log.

**Proved:** `tests/manual/sockrestart_listeners.sh`'s new `epoll-change` case
(a sleeper on two listeners, one removed by another thread, the sleeper exits,
64 threads take its memory, then the suspend/resume cycle).
- 558's binary: hangs 3 of 3; a host sample shows the resume thread in
  `sockrestart_on_resume` calling `pthread_kill` without end.
- The backstop alone (the old pairing put back): no hang, and the kernel log
  has "pid 3 was freed still listed as waiting on a socket (count 1)", which
  fails the case.
- The fix: passes 3 of 3; all 34 cases of the script pass; 50 poll, epoll and
  socket tests pass on the Devuan arm64 root.

## 4. Caching translated code across exec and across runs

**Why.** Every exec starts with no translations, so each process re-translates
ld.so, libc and its program. Measured 2026-10-01: translation is ~19-23% of
CPU for `sh -c true` and fork+exec loops, ~8-10% for configure scripts and
Python start-up, ~3-5% for compiles. Fork inheritance (9e28a5f9) took the
fork-without-exec share; only a cache keyed by file reaches the rest.

**Established:** a cached block must still be found, copied and rebased
(gadget addresses change per launch, guest addresses per ASLR): maybe 50-100 ns
against 250 ns (M4) to 1 us (A10X) to translate, so the cache recovers roughly
60-90% of those shares. [docs/jit_code_cache_plan.md](../jit_code_cache_plan.md) is the July Phase 0.

**Prototype 2026-10-11** (`ISH_JIT_XCACHE=1`, jit/jit.c "The exec cache";
arm64 guest only, in memory, for the life of the emulator). A translated block
is a function of the guest bytes it came from and the address they sit at --
jit/gen.c reads nothing of the task -- so the cache is keyed by address and a
hit is confirmed by comparing the bytes (the block's own and eight beyond, in
case the translator looked ahead to a fusion it did not take). HLE blocks and
profiled blocks are left out. A hit is a clone, as fork inheritance's is.

Measured on the Mac, -O2 CLI, Devuan arm64 root, cache off and on alternated
five times each, each workload run once to warm and once timed, with
`ISH_RANDOMIZE_VA_SPACE=0` so that a file lands where it did before:

| workload | off (ms) | on (ms) | change |
|---|---|---|---|
| 100 x `/bin/true` | 144 | 111 | -23% |
| 100 x `dash -c :` | 175 | 129 | -26% |
| 30 x `perl -e 1` | 174 | 138 | -21% |
| 3 x gcc compile and link | 1130 | 985 | -13% |
| 100 x `echo x \| sed q \| tr a b` | 653 | 593 | -9% (noisy) |
| 5 x `gcc -O1 -c` | 1208 | 1271 | no change (ranges overlap) |

97% of the blocks of the 100 `/bin/true` run were hits (174,834 of 180,390),
from 2.4 MB of cache. The Devuan arm64 suite passes with the cache on (363,
less `aslr_layout`, which is the test of the ASLR that was turned off for it).

**The decision it waits on.** The stream holds absolute guest addresses, so a
block is reusable only where its code is mapped at the same address, and the
guest's ASLR moves every image on every exec. Three ways on:

1. **One base per file per boot.** The kernel puts a given file at the same
   address in every process until the app restarts; stack, heap and anonymous
   mappings stay random per exec. Small (exec.c's PIE and ld.so placement, and
   mmap's choice for a file mapping with no hint), and the cache then works as
   it is, for every guest. The cost is ASLR's: a library's address leaked from
   one process is its address in the others. It is what Windows does for
   images and what iOS does for its own shared cache.
2. **Rebase the blocks.** Every emitter that puts a guest address in the
   stream tags it (the July plan's `gen_addr`), per backend, with a paranoid
   mode that translates and compares. Keeps ASLR as it is; weeks of work in
   15,000 lines of emitters, and a missed site is silently wrong code.
3. **Leave it as an option** for roots run with `randomize_va_space` 0.

Recommended: 1, behind a setting, measured on the devices before it is the
default. Then the other three guests (riscv64's translation also depends on
the vector type in force; x86's on mode and segment state -- each needs the
"function of bytes and address" claim checked before its blocks are shared), a
bound and eviction, and a flush when what the translator emits is changed at
run time (`/proc/ish/arm64_jit_fuse`, `hle`).

**Decided 2026-10-12 (the maintainer): the third, as a setting, off by
default.** Settings has a "Translated Code" section with one switch, "Cache
Translated Code (arm64)", and a footer that says what it costs: while it is
on the Linux system's ASLR is off, what ASLR is for, and that iOS's own
protection of the app is not involved. The switch is
`UserPreferences.shouldEnableJITCache` (`/proc/ish/defaults/enable_jit_cache`),
which calls `jit_xcache_set_enabled` (jit/jit.c): on sets
`/proc/sys/kernel/randomize_va_space` to 0, holds it there -- the file
refuses any other value with EPERM while the cache is on, so a
distribution's own `sysctl kernel.randomize_va_space=2` at boot cannot undo
the setting unnoticed -- and starts caching; off puts randomize_va_space
back, makes it writable again, and frees the cache. `/proc/ish/jit_cache` is the same switch from inside the
guest, with the cache's counters. Programs already running keep the layout
they were given.

- **Seen on the M4** through the preference: off, cache 0, randomize_va_space
  2; on, cache 1, randomize_va_space 0, 28,679 hits after five `ls`; off again,
  2 and empty.
- **Proved:** tests/manual/jit_cache_switch.c -- the layout moves with it
  off and does not with it on, the same program again is served from the
  cache (arm64), randomize_va_space takes no other value while it is on and
  does again after, and off restores what was there. All five roots. Both arm64 roots also ran
  the whole suite with the cache on and ASLR off (see the commit).
- **Still open, as before:** it is the arm64 guest only; it has a bound (96 MB)
  and no eviction; a run-time change of what the translator
  emits does not flush it. One base per file per boot (the first way) would
  give most of the gain with most of ASLR, and is what to do if the setting
  proves popular.

## 5. The RISC guests at the threaded-code floor

**Why.** 557 -> 558 took x86_64 from 165 to 817 on the M4's 7-Zip and left
arm64 (997 -> 979) and riscv64 (913 -> 886) where they were: ~1.5-2 ns a guest
instruction, the cost of a dispatch.

**Next step, in the queue's order:** (1) the small slips that held across every
round (riscv64 7-Zip -3%, arm64 Python str +7%, riscv64 method +8%) -- they may
name one gadget change; (2) profile-driven superinstructions from the hottest
gadget pairs and triples; (3) cheaper block transitions (measure first: the
lost-poke history, c5692489); (4) guest registers resident across chained
blocks.

**Prove:** tests/bench-ab on the M4 and the A10X, builds alternated; the
arm64 and riscv64 suites.

**Profiled 2026-10-11** (ISH_JIT_PROFILE, arm64 guest, Alpine 3.24, the Mac's
-O2 CLI; tools/jitprof-report.py). What is fused today: cmp + b.cond, load +
cmp, load/store pairs, the return cache (`/proc/ish/arm64_jit_fuse`).

- **7-Zip** (`7z b 1 -mmt1 -md22`, 27.3G instructions, 27.9 a block): 48%
  register data processing, 21% immediate, 17% loads and stores, 14% branches.
  The commonest pairs are ALU on ALU, none of them fused: add -> eor 7.5% and
  eor -> add 7.5%, add -> add 2.7%, mul -> cmp 2.3%, sub -> sub 1.4%, lsr ->
  lsl 1.4%, lsl -> mul 1.4%, add -> sub 1.3%. cmp + b.cond, already fused, is
  9.4%. So the first superinstruction to try is a pair of register ALU ops in
  one gadget, operands fed as the ospec gadgets take them.
- **Python** (tests/bench-ab/pybench.py, 4.0G instructions): 37% loads and
  stores, 27% immediate, 20% branches, and **8.1 instructions a block** -- a
  block transition every eighth instruction. Pairs: ldr -> ldr 4.6%, adrp ->
  ldr 2.2%, mov -> mov 2.2%, ldr -> cmp 2.0% (fused), str -> str 2.0%. Here
  the lever is the transition itself (the queue's item 3: chain_ip's poke
  check and the chain-budget load and store on every chained branch), then
  ldr pairs.

Not done yet: the 557 -> 558 slips (item 1 of the order above), which need the
two app builds alternated on the devices, and the riscv64 guest's own profile.

**Where the databases and a build put it** (2026-10-11, MBP, arm64 guest;
docs/TODO.md has the baselines): guest code is 61-72% of a 4-job gcc build's
busy time, 87% of SQLite's, 78-88% of MariaDB's, 79% of PostgreSQL's. The two
symbols at the top every time are `arm64_chain` (about 12% of SQLite's guest
time) and `gadget_arm64_load64_fast`. A chained transition today is: load the
poke flag's address and the flag, test it; load, decrement and store the chain
budget, test it; compute and store the last block; `dmb ishld`; then the next
gadget's load and branch. MariaDB also loses 7% at 4 threads, and falls from
267 to ~240 tps between 4 and 8, waiting for the per-address-space JIT lock
inside `cpu_step_to_interrupt_arm64`. Those two -- the transition, and that
lock -- are the next things to do here.

**The lock, done 2026-10-11 (c84b26cf3).** A debug-build sample at eight
clients put 2243 of 2923 lock-wait samples at one line: `lock(&jit->lock)`
around `jit_lookup` when a thread's own 1024-entry block cache misses. The
hash's buckets now have locks of their own in 64 stripes, and the i386, arm64
and riscv64 run loops look there first, taking `jit->lock` only to translate.
MariaDB on the MBP, before -> after, repeated: 115 -> 116 tps at 1 thread,
271 -> 268 at 4, 234-240 -> 265-284 at 8, 161 -> 207 at 16. It still falls
past 8 threads; what waits now is `task_run_current` (task.c:1875 and 1890,
on every return from a syscall) and `jit_cleanup_jetsam_after_interrupt`. The
amd64 run loop's miss path has another shape and was not converted.

**The hot gadgets, 2026-10-11: what was tried, and what the devices said.**
The MBP was busy that day (wall time and cycles moved by up to 60% between
identical runs), so the counts below are host instructions retired, which do
not move, and the times are app builds alternated three times on the M4 iPad
and the A10X (tests/bench-ab).

| change (arm64 guest) | host instructions | M4: 7-Zip, Python dict | verdict |
|---|---|---|---|
| look at the poke flag on 1 transition in 64 | -1% | **-4.1%, +11.9% slower** | dropped |
| TLB index in 4 instructions, no multiply | -2% | +0.7%, +1.7% (noise) | kept |
| each branch gadget dispatches for itself | 0 | -0.5%, +0.9% (noise) | kept |
| page-crossing test folded into the TLB compare | -4% | with the index: -0.8%, -1.0% | kept |
| the three kept, together | -7 to -8% | **+1.5%, -3.8%**; method -4.3% | b755b8ee1 |

On the A10X the three together gave 7-Zip +1.9%, fib -6.7%, method -6.3%,
dict -8.5%, str -4.7% (three rounds). The riscv64 guest got the index and the folded test: M4
7-Zip +0.8%, fib -3.1%, method -4.8%, dict -4.3%.

Two things to take from it. **Instructions are not time on an M-series
core:** 8% fewer bought 1.5-4%, and 1% fewer cost 4-12% -- a branch taken
every 64th time is one the predictor cannot learn. So nothing here is judged
by count again; only by the devices. And **this vein is nearly worked out:**
what a guest instruction costs on the M4 is not the length of its gadget but
the round trip of every guest register through memory (a dependent `add` is
~9 cycles of which the add is one). The riscv64 register cache showed that
within straight runs (2.28 -> 0.99 ns for a dependent add) and lost it at the
runs' edges. Guest registers held in host registers for as long as the JIT
runs -- no edges -- is the remaining large step, and it is the size of the
amd64 work of the last cycle: gadgets specialised by host register, a spill
on every way out to C, signal and ptrace state read from the spill. In these
two profiles the eight busiest guest registers take 70-77% of operand
references and 52-66% of instructions use no other, but they are not the same
eight (Python: x0-x4, sp, x29, x30; 7-Zip: x0, x2-x4, x8, x15, x17, sp).

**The dispatch, same day.** The two things that paid were both in `gret`,
the three or four instructions every gadget ends with.

- **One update of the stream pointer a gadget, not two** (41d8d5260 arm64,
  54f2b2279 the other three guests). Every gadget reads its operands through
  `_ip`, so `_ip` is one dependency chain through the whole stream; `gret`
  loaded with write-back and then added 8. M4, each guest's Alpine root, three
  alternated rounds -- 7-Zip / Python fib, method, dict, str, all faster:
  arm64 5.7% / 9.8, 8.1, 7.1, 11.9%; x86_64 4.3% / 10.1, 8.7, 3.9, 4.3%; i386
  4.2% / 12.4, 6.1, 6.6, 3.5%; riscv64 5.5% / 5.4, 3.8, 8.8, 4.3%. A10X, arm64:
  1.2% / 3.5, 7.8% faster, dict 2.3% slower, str flat.
- **The same for the fast loads and stores** (`gret_ahead`): they have to move
  `_ip` before the access, for the fault paths, and so still made two updates.
  They now make one, past the next gadget's word, and the slow paths are
  called with `_ip` put back. M4: 7-Zip 0.9%, fib 1.2%, method 2.2%, dict 0.9%
  faster. A10X, three rounds: 7-Zip 0.6% slower (inside the spread), fib
  6.7%, method 3.8% and dict 1.3% faster, str flat.

**Tried and NOT kept: one taken branch a dispatch.** `gret` hops over a
`b jit_ret` to reach its `br` -- two taken branches a gadget. Three ways of
making it one (falling through a `cbz`; no null test at all; the test, the
add, then the branch) all did the same on the M4 over 3-7 rounds: 7-Zip
3.0-4.6% faster, method 2-6.7% and dict 1.5-3.8% faster, and **Python str
12-21% slower**, every round. Not kept: a fifth off one workload is not a
price for a twentieth on the others. The likely reason is worth more than the
change: on an M-series Mac, as the dispatch got faster a *dependent* guest
`add` got slower (0.53 -> 0.73 -> 0.90 ns) while an independent one got faster
(0.53 -> 0.36), so with a faster dispatch the round trip of a guest register
through memory stops being hidden and starts to cost -- and string code is
dependent chains (a pointer, a count, a byte). That revises the note above:
resident registers would do nothing for the M4 *as the dispatch is*, and are
what a faster dispatch needs. The two belong together.

**Fused pairs, same day -- the largest step.** Two guest instructions that
run one after the other become one gadget that does both and dispatches once
(jit/guest-arm64/frag.h has the how; the `pair` bit of
/proc/ish/arm64_jit_fuse turns it off). It is not a set of hand-written
fusions: the gadget bodies are macros, a pair gadget is the first body, the
second, and the dispatch, and the translator replaces two adjacent gadget
words with the pair's when jit/guest-arm64/pairs.h lists them. Each body
still reads its own parameters and commits its result before the next
starts, so faults and signals see what they always saw.

- **Which pairs is measured, not chosen.** ISH_JIT_PROFILE now also records
  each block as the gadgets it became, and tools/jitprof-gadget-pairs.py
  --fuse writes the list: every adjacent pair of fusable gadgets that is at
  least 0.03% of the gadgets run, averaged over Python, sqlite, gcc and 7-Zip.
  405 pairs from 200 gadgets; they remove 32% of Python's dispatches, 33% of
  sqlite's, 29% of gcc's and 32% of 7-Zip's.
- **What a pair is made of:** loads and stores (offset, register-offset,
  pairs, the prologue's and epilogue's writeback pairs), add/sub/logic with
  a constant or a register, register moves, constants, bitfields and shifts;
  and as the second half only, anything that ends a block: b, bl, ret,
  cbz/cbnz, tbz/tbnz, b.cond, and the compare-and-branch gadgets.
- **Found on the way, each a gadget that ran far more than it looked:**
  UBFM/SBFM (lsl, lsr, asr, ubfx, sxtw... 3% of Python's gadgets, 10% of
  7-Zip's) decoded five fields and took four branches to do two shifts, and
  now has slot-fed gadgets; ADR/ADRP unpacked a register and an address from
  one word and is now the constant store it always was; a store's fast path
  jumped over its own slow path on every execution.
- **Numbers.** M4, arm64 Alpine, one build, the pass switched off and on in
  alternation, four rounds: 7-Zip 8.8% faster, Python fib 0.6%, method 3.4%,
  dict 5.9%, str 28.5% faster. A10X, three rounds: 7-Zip 6.0%, fib 4.7%,
  method 2.7%, dict 11.9%, str 6.5% faster. Nothing slower on either.
- **Proved:** tests/manual/arm64/pair_fusion.c -- the values when the second
  half uses the first's result, a fault in either half (register state and
  the reported address), branches as the second half. Its control: with a
  fused load's fault path made to name the wrong instruction, it fails.
- **Seen while counting instructions, and fixed the same day:** about one
  start in five of the same Python loop retired 7.5% more host instructions
  (one in a dozen, 26% more; 3.6% in an optimised build, in a third of
  starts), with the pass on or off, and never with guest ASLR off. Two pages
  the loop uses in turn shared an entry of the direct-mapped TLB: nine
  million trips to `tlb_handle_miss` where the other starts made sixty
  thousand, 420 host instructions each. The last two pages evicted are now
  kept (emu/tlb.h, `TLB_VICTIMS`), and one found there changes places with
  the page in its entry: in the arm64 and riscv64 miss helpers in assembly
  for the newest, in `tlb_handle_miss` for both and for every guest. The
  first probe is unchanged. Twenty starts after: nineteen within 1% of each
  other, the worst 1.9% more.
  *Two versions were wrong first, and the second was committed for an hour
  (4b2f214be):* keeping the evicted page at a second table index. Without a
  swap the page in the wrong place paid on every access (up to 17% more);
  with one, every real miss paid a probe of a cold line 12 KB away and pushed
  a useful entry out, and 7-Zip -- 55 million real misses in a 4 MB
  dictionary, 8% of its time -- was 1.6% slower on the M4, four rounds of
  four. The list costs a real miss four instructions and a copy: M4, four
  alternated rounds against no second chance at all, 7-Zip 0.1% faster,
  Python within 1% either way. So the device benchmarks do not show the gain
  (one start a run); the instruction counts over many starts do.
  tests/manual/tlb_collide.c picks pages by the hash and narrows, unmaps and
  replaces them while displaced. The i386 and amd64 miss helpers go to C for
  it (docs/TODO.md).

**Forwarding inside a pair, 2026-10-12 (arm64 guest).** A guest instruction
that uses what the one before it produced is the common case, and through
the register file each such step waits out a store and a load of the same
slot -- the reason a dependent guest `add` cost 2.5 times an independent one
on the M4 once the dispatch was fast. In a pair the first half's result is
still in a host register when the second half starts (x12 for the ALU,
bitfield, move and constant bodies, x17 for the loads). So where the second
half has operands it could take from one, the pair exists again with its
first operand (f2n_) or its second (f2m_) taken from that register, and the
translator picks that gadget when the operand's slot IS the first half's
destination (the `fwd` bit of /proc/ish/arm64_jit_fuse). Operands covered:
both sources of the ALU forms, a load's base and index, a store's value and
base, a pair's base, what cbz/tbz test, both sides of a compare-and-branch,
the target of br/blr/ret. The first half still stores: the register file is
always current, and faults see what they did. 826 gadgets from the 405
pairs, 207 KB.

- **Numbers.** M4, arm64 Alpine, one build, forwarding off and on, five
  rounds: 7-Zip 3.8% faster, Python fib 5.0%, method 4.3%, dict 3.3%, str
  5.2% faster. A10X, seven rounds: 7-Zip 1.1%, fib 3.5%, method 0.6%, dict
  2.6%, str 1.4% faster.
- **Proved:** tests/manual/arm64/pair_fusion.c grew cases for the second
  operand, a store's base, a load's index, a compare's right side, the
  32-bit move and an indirect branch through a loaded pointer; it passes with
  `fwd=0` and `fwd=1`. Handing the second-operand gadgets a wrong register
  does not fail the test: the guest does not reach a shell.

**Carry and multiply, and a wider profile, 2026-10-12 (arm64 guest).** The
pair list came from four workloads. Three more -- perl, a shell script
driving find/grep/sed/awk/tar/gzip, and openssl (digests, AES, an RSA key) --
were profiled to see how it travels. Perl and the shell script were covered
as well as the four it was made from (30% and 29% of dispatches removed).
openssl was not (7%), and showed why: 37% of the gadgets an RSA key
generation runs were `adcsbc` and `dp3src`, the generic add-with-carry and
multiply gadgets, each decoding six fields from one word and taking a
branch tree to do one instruction.

- **Slot-fed gadgets for them** (alu_spec.S, the `ospec` bit): ADC, ADCS,
  SBC, SBCS in both widths; MUL, MADD, MSUB, UMULH, SMULH, UMULL, SMULL. The
  carry ones come in two kinds: one reloads the guest's flags (a serialising
  `msr nzcv`), one runs on the host's flags as the gadget before left them --
  which is the whole of a carry chain after its first instruction.
- **The pair list from all seven workloads**, at 0.02% of gadgets run: 499
  pairs, 1034 gadgets with the forwarding ones. Dispatches removed: Python
  33%, sqlite 33%, gcc 30%, 7-Zip 34%, perl 34%, shell 34%, openssl 31%.
- **Numbers.** M4, the booted Devuan arm64 root, `openssl speed`, builds
  alternated, three rounds: RSA-2048 signing 101 -> 192 a second (90%
  faster), verifying 3,878 -> 7,811 (twice as fast); ECDSA P-256 signing
  3,919 -> 5,424 (38% faster), verifying 1,183 -> 1,849 (56%); SHA-256
  unchanged. A10X, the same (with the returns change below; three rounds
  against two): RSA-2048 signing 34.2 -> 62.9 a second (84% faster),
  verifying 1,297 -> 2,469 (90%); ECDSA P-256 signing 53% and verifying 67%
  faster; SHA-256 unchanged. The usual benchmarks, four rounds: 7-Zip 2.1% faster, Python
  within 1.3% either way.
- **Proved:** tests/manual/arm64/adc_mul_ospec.c against C's 128-bit
  arithmetic: every carry form with the carry live and not, edge values of
  carry, overflow and sign, 256-bit add and subtract chains, every multiply.
  It passes with ospec, pair and fwd each off. Control: always taking the
  no-reload carry gadget fails it 3,136 times.

- **And the returns.** `ret`, `br` and `blr` (ret_cached and the others: 2.6%
  of the gadgets Python and gcc run) masked a register number out of their
  word, compared it with 31 and branched twice before loading it. They take
  the register's slot now; a branch through XZR keeps the plain gadget. M4,
  builds alternated, five rounds: 7-Zip 0.8% faster, Python method 8.6% and
  dict 1.9% faster, fib and str within 1.6% either way.

**Rotates and shifted operands, later the same day (arm64 guest).** The
method that found the carry gadgets, pointed at hashing: the coreutils
digests, more of openssl (digests and ciphers), and awk, sort and gzip were
profiled. The digests were the outlier: the pair list removed 8.6% of their
dispatches against 29-36% everywhere else, because 17.8% of the gadgets
they run were `extr` -- the generic gadget behind `ror`, which is all a
BLAKE2 or an MD5 round is made of -- with shifted-operand logic
(`logical_reg`) and add-with-carry of zero (`adcsbc` again: `adc x, x, xzr`,
how a carry is collected) behind it.

- **102 more slot-fed gadgets** (alu_spec.S, the `ospec` bit): ROR by a
  constant (EXTR with both sources the same); AND, ORR, EOR and their
  inverted forms BIC, ORN, EON with the second operand shifted any of the
  four ways, and unshifted for the inverted three; MVN; ADD and SUB with an
  LSR or ASR operand; ADD and SUB with a zero- or sign-extended operand
  (UXTB to SXTW); and the four carry instructions with XZR as an operand,
  in both the flag-reloading and the host-flags kind.
- **The pair list from ten workloads**, at 0.015% of gadgets run: 592 pairs,
  1,242 gadgets with the forwarding ones. Dispatches removed, before and
  after: Python 32.8 -> 33.1%, sqlite 33.2 -> 34.5, gcc 30.0 -> 30.6, 7-Zip
  34.1 -> 35.6, perl 33.5 -> 34.0, shell 33.5 -> 33.8, openssl speed 31.1 ->
  33.0, openssl digests and ciphers 36.4 -> 40.0, awk/sort/gzip 29.3 ->
  33.2, and the coreutils digests 8.6 -> 34.1.
- **Numbers.** M4, builds alternated. The coreutils digests over 48 MB in
  the booted Devuan arm64 root (tests/bench-ab/digestab.sh, three rounds):
  b2sum 475 -> 371 ms (22% less time), md5sum 428 -> 387 (10% less);
  sha1sum, sha256sum, sha512sum and cksum unchanged -- Devuan's are
  openssl's, which uses the SHA instructions the guest is given. `openssl
  speed`, three rounds: ECDSA P-256 signing 6% and verifying 4% faster,
  RSA-2048 signing 1-3% faster. The usual benchmarks, five rounds: 7-Zip
  2.5% faster, Python fib and dict 1.3% faster, method 0.6% faster, str
  unchanged. Nothing slower. A10X the same evening (Arch arm64, three
  rounds, the last of this build cut short; the device warm and one of the
  old build's rounds throttled): 7-Zip about 10% faster than the morning's
  build before the carry gadgets, and level with the build after them;
  Python within the device's noise that day (2-8% either way).
- **Proved:** tests/manual/arm64/alu_shift_ospec.c, every new form against
  the same operation computed in C, at edge shifts and values, each feeding
  a fused pair and not. It passes with ospec, pair and fwd each off.
  Control: mapping the EON shift forms to the EOR ones fails it 5,066 times.

**What is left of this on arm64, by simulation (2026-10-12).** The pair pass
removes 34.2% of dispatches, mean of the ten workloads. Giving bodies to the
gadget families that still have none -- compares with CSEL/CSET, writeback
loads and stores, the SP-relative stores, MOVK, the generic add/sub
immediate -- would make it 36.5%; with every gadget fusable, 39.6%. At what
a point of dispatches has been worth on the M4 (0.27% of time), that is
under 1% for all three families together. The pairs are done; what remains
is longer sequences (TODO: triples and quads).

**Tried the same day and NOT kept.**

- *Checks only on backward links.* A chained transition looks at the poke
  flag and counts down the chain budget; a thread can only stay in
  translated code by going round, so a bit in the link word could confine
  both to backward links. 6.8% fewer host instructions on a Python loop; M4,
  build against build, four rounds: 7-Zip 0.4%, fib 1.9%, dict 1.2% faster,
  method and str unchanged. Not worth changing when a poke is noticed.
  (Inside one build, off against on, it looked like 2.5-3.9%: the off arm
  paid for the test of the bit. A switch that costs something when off
  flatters what it switches.)
- *The riscv64 register cache on by default* (`rcache`, register-only runs
  kept in host registers). M4: 7-Zip 0.7%, method 3.2% faster, dict and str
  in the noise; A10X: 2-6% faster across the five. And a gcc compile on the
  M4, five rounds: 3.3% slower. It stays off.

**The riscv64 guest, the same evening: the three arm64 steps in one.** Its
gadgets had the dispatch change and the memory probe, and not the rest. Now:

- **Fused pairs** (jit/guest-riscv64/frag.h, pairs.h; the `fuse2` bit of
  /proc/ish/riscv64_jit_fuse -- `pair` was taken by the hand-written ld+ld).
  The same scheme, with the bodies named for their gadgets and defined where
  the gadgets are. 332 pairs from 95 gadgets, by the gadget-level profiles
  of Python, gcc and gzip/bzip2: they remove 38%, 34% and 38% of those
  workloads' dispatches. In a pair: every load and store, the OP and OP-IMM
  families and their W forms, the Zba adds, constants, addi; second only:
  the branches in all their layouts, j, jal, jalr.
- **Loads and stores move the stream pointer once** (gret_ahead), and a
  store's fast path no longer jumps over its slow one.
- **Each branch gadget dispatches for itself** (branch_dispatch), instead of
  every block transition in the guest leaving by riscv64_chain's one `br`.
- **Numbers.** M4, riscv64 Alpine. The pair pass off and on inside one
  build, four rounds: 7-Zip 9.3% faster, Python fib flat, method 4.4%, dict
  3.3%, str 37.6% faster. All three against the build before, three
  alternated rounds: 7-Zip 9.9%, fib 1.1%, method 5.4%, dict 9.4%, str 36.1%
  faster. Mac, host instructions for a Python loop: 5.3% fewer. **Not timed
  on the A10X:** it was locked.
- **A10X, the morning after** (Devuan riscv64, the pair pass off and on,
  three rounds): 7-Zip 8.7%, fib 1.3%, method 4.3%, dict 20.1%, str 15.7%
  faster.
- **Forwarding, 2026-10-12** (the `fwd` bit; see the arm64 paragraph above).
  The bodies here compute in the registers the next body's parameters land
  in, so a first half copies its result to x12 -- only in the gadgets that
  forward. 711 gadgets from the 332 pairs. M4, off and on, five rounds:
  7-Zip 3.4%, fib 3.6%, method 0.7%, dict 3.2%, str 1.1% faster. A10X,
  four rounds: 7-Zip 0.4%, fib 2.7%, method 7.2%, dict 4.3%, str 3.0%
  faster.
- **The list from seven workloads, 2026-10-12** (committed after the A10X
  timing at the end of this paragraph; 535 pairs, 1,173 gadgets)**.** The same look the arm64 guest had,
  with digests and Python big numbers: this guest has no generic gadgets to
  find (its hot ones in a digest are xor, addw, add, srlw, sllw: one
  instruction each already), only pairs its three-workload list lacked. A
  list from Python, gcc, gzip/bzip2, 7-Zip, digests, a shell script and
  awk/sort at 0.015% is 535 pairs and removes, by simulation, 7-Zip 31.3 ->
  39.1% of dispatches, digests 32.4 -> 47.0, shell 31.6 -> 39.7, awk 29.5 ->
  36.2, the first three within a point. M4, builds alternated: 7-Zip 0.7%
  faster, Python within 1.3% either way (five rounds); busybox digests over
  48 MB, six rounds in two runs: md5sum 4-11% less time, sha512sum 5% MORE,
  sha1sum 3% more, sha256sum and cksum unchanged. The same list assembled in
  reverse order gave the same sha512sum and sha1sum, so it is the pairs and
  not where they landed. On the Mac the same binaries are equal or faster on
  every digest. What the profile says (`jitprof-gadget-pairs.py --fused`,
  new the same day): in sha1sum the new list fuses 40.2% of gadgets where
  the old fused 25.8%, and forwards exactly as many results (16.5% of
  gadgets either way) -- but not the same ones. Fourteen points of
  dispatches bought nothing on the M4, and which results are forwarded
  moved the time by 3-5%: on that host a result handed over in a register
  is worth at least what a dispatch is, and on a dependent chain more. The
  A10X has always got more from a dispatch than from a forward (pairs 6-9%,
  forwarding 0.4-1%), and it wants this list. A10X, Devuan riscv64, builds
  alternated, the device cool (25 C) and every run completing: the usual
  benchmarks, three rounds: 7-Zip 2.6% faster, Python fib 1.3%, method
  0.4%, dict 0.8% and str 2.5% faster; the coreutils digests over 48 MB,
  two rounds: md5sum 13.6%, sha1sum 12.7%, sha256sum 10.4% and sha512sum
  3.8% less time, b2sum and cksum 1-2% less. Nothing slower there. Kept:
  the slow device gains on everything timed, against two digests 3-5%
  slower on the fast one.
  (A first A10X timing an hour earlier said 6-7% on the Python benchmarks.
  It was two rounds on a device that was warm, discharging -- a Mac port
  gives an iPad 7 W, less than that one uses with its screen on and a core
  busy -- and throttling between rounds; two of its runs lost their
  connection, which was the Mac's route to the cable address and not the
  build. The numbers above replace it.)
- **Proved:** tests/manual/riscv64/riscv64_pair_fusion.c, the arm64 test for
  this guest, with the same control (a fused load's fault path naming the
  wrong instruction fails it); the standalone ALU gadgets are byte for byte
  what they were.

**The transition itself.** Three ways to make `arm64_chain` cheaper,
smallest first: keep the chain budget in a host register instead of loading,
decrementing and storing it (x19-x27 are all in use as gadget scratch, so one
has to be freed); store the last block only on the way out to C, by giving
each block-ending branch its block's address as a stream word, instead of on
every chained transition; and find out what the `dmb ishld` costs against an
acquire load. Each touches the lost-poke and chain-patching history
(c5692489), so each wants its own A/B on the M4 and the A10X.

## 6. `timer_thread_cpu_early` on the A10X and the A9

**Why.** A red test in every device leg on two devices, on 557 and 558 alike:
a CLOCK_THREAD_CPUTIME_ID timer armed for 5.0 ms of CPU fires with 0.5-4.8 ms
used by the thread's own clock.

**Done 2026-10-11.** The suspicion in the queue (two clocks that disagree) was
half right, and a probe on bip said which half. Three views of one thread's
CPU time, side by side over a burst-and-nap loop: its own
CLOCK_THREAD_CPUTIME_ID, its own `thread_info` (getrusage RUSAGE_THREAD), and
`thread_info` asked from another thread while it naps.

- The view from another thread agrees with the thread's clock: 0.01-0.26 ms
  apart, the same total over 3 s. So the timer thread's samples were fine.
- The thread's `thread_info` of ITSELF leaves out the run on the CPU it is in
  the middle of: 4.06 ms behind its clock after a 4 ms burst, 6.9 ms after a
  9 ms one. The M4 (iPadOS 26) and macOS read the same from both.
- A timer takes "now" on the arming thread. The test spins 1-9 ms and arms, so
  the anchor was that much in the past and the 5 ms timer fired that early.

The fix (kernel/task.c `host_thread_cpu_ns_self`): a thread's reading of its
own CPU time is topped up to its own clock, in `task_thread_cpu_time_ns` (the
timer's anchor) and in `cpu_usage_self` (getrusage, times(), the process
clock's share for the calling thread).

**Proved on bip (A10X):** `timer_thread_cpu_early` passes 10 runs of 10 (it
failed 27-30 rounds of 30 on 557 and 558); the probe now shows the thread's
own two views 0.004-0.024 ms apart after a 9 ms burst. The M4 iPad still
passes it, 3 runs of 3. The Mac passes it with
timeout_and_cpu_timer, rusage_monotonic, proc_pid_stat_cputime, itimer_prof_rate
and getrusage_group. **Not run:** the A9 (ip5), which was not connected -- the
same kernel generation and the same symptom, so expected to follow.

**Found beside it, queued in docs/TODO.md:** a POSIX timer on
CLOCK_PROCESS_CPUTIME_ID runs on the whole emulator's CPU clock. It is why
`timer_missed_periods` fails on bip whenever its process-clock case is not
skipped, and it fails on the Mac on 558 too once another guest process is busy.

---

## Wanted if there is room

Not musts. Each is in docs/TODO.md's queue: nullDescriptor in the MoltenVK fork
(GL on the GPU for Mesa 25.2+, and Wayfire on Alpine 3.24); guest fault reports
flooding the kernel log (done 2026-10-13, /proc/ish/fault_reports); GH #631, ssh sessions dropping when the device idles;
a CLOCK_PROCESS_CPUTIME_ID timer running on the whole emulator's CPU (found
with §6).

## Done beside the musts

- **Task switching** (2026-10-11, from a look at where builds and databases
  spend their time). A blocking pipe read made seven host calls where one
  would do, and went to sleep at once when its answer was microseconds away.
  A wait now tries again for up to 25 us first (util/wait_spin.h), with a
  back-off when that finds nothing. Two tasks passing a byte each way: on the
  M4 iPad a pipe round trip went 9.4 -> 2.4 us, a unix socket 11.3 -> 2.7, a
  condition variable 9.0 -> 2.9; on the A10X 39.5 -> 24.8, 53.1 -> 19.4 and
  29.2 -> 9.9. Databases and compiles did not move: they are bound by guest
  code (79-88% of their busy time), which is item 5's subject.

- **A native program's abort() is its own, and tokio's reactor shim was
  wrong four ways** (2026-10-13, from build 558's one new crash signature:
  native helix on an iPad, a tokio panic -- "unexpected error when polling the
  I/O driver" -- that was the app's abort, the Rust crate being
  `panic = "abort"`).
  - *abort().* It and Darwin's assert handler were the two libc calls left
    to the host on the grounds that it is "a crash either way". They are
    routed: the program dies of SIGABRT and its shell says "Aborted".
    `tests/manual/native_abort.c` asks rust-probe to panic, to panic on a
    second thread and to abort, and reads SIGABRT in the wait status each
    time; with abort() left to the host the emulator dies at the first.
  - *The reactor.* tokio on Apple is kqueue, which here is a shim over the
    guest's ppoll (kernel/native_kqueue.c). Running its probe found: queues
    looked up by descriptor number across every program in the app, so two
    tokio programs at once used each other's; a descriptor that had been
    reported left out of the wait until a later call saw it drained, so a
    reactor that went back to sleep first never saw the next data (the
    probe's TCP round trip hung every time); a descriptor registered while
    the reactor slept never added to the sleeper's set; and two threads of
    one program collecting one pending signal at once, which is an assertion
    in the kernel. A queue belongs to its program run now, the shim's read
    and write paths re-arm a drained descriptor, registering wakes the
    sleeper, and one thread at a time collects a program's signals.
  - *tokio* (the emkey1/tokio fork) retries a failed poll with a doubling
    pause for about two seconds before it panics.
  - `tests/manual/native_tokio_poll_error.sh`, on a CLI built with
    `-Dnative_rust_features=tokio-probe`: the probe alone, eight pairs at
    once, five injected poll failures, and failures without end (the program
    dies of SIGABRT, the shell goes on). Each fix has its control: number-
    only lookup hangs the pairs, tokio without the retry dies at five
    failures, and before the re-arm the probe alone hung. 360 pairs in a loop
    ran clean on two roots.
  - *Not shown:* which of these the reported panic was. *Not fixed:* a
    native program's own threads share its one task and are not stopped when
    it ends (docs/TODO.md).

- **The native applet that ran under the wrong name** (2026-10-11). It
  happened a second time, on the same host and the same line, during this
  cycle's own suite run. Darwin's `basename()` answers from one buffer for the
  whole process, native programs are threads of that process, and SmallCLUE
  picks its applet with `basename(argv[0])`: an applet starting beside another
  could read the other's name. `tests/manual/native_applet_race.c` starts
  `true` and `false` together 4000 times: one wrong in every run of three
  before, none in 12,000 after. basename, dirname, strtok, gmtime and asctime
  are per thread for native programs now (kernel/native_libc.c), and so are
  the shim's own static buffers.
- **Native `passwd`** said "not supported on this platform" (reported
  2026-10-11): the one shadow-auth applet still compiled for a Linux host
  only. Fixed in SmallCLUE; native_coreutils checks it is there.
- **iPhone 18 Pro and Pro Max** in kernel/hostinfo.m, and
  `tools/check-device-table.py`, which compares the table with Xcode's device
  database (nothing else was missing).
