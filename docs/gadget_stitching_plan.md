# Gadget stitching: a hot run of gadgets as one gadget

Started 2026-12-04. Status: **on by default** since step 5's first form,
forwarding between adjacent bodies (2026-12-04). It is correct on the arm64
suite and on its own test, and on the Mac CLI it is 5-10% faster than the pairs
alone on 7-Zip, Python, gzip and the digests, and flat on gcc (see
"Forwarding inside a stitched gadget"). On the M4 iPad, in an Xcode build, it
is 8.3% faster on 7-Zip, 15-24% on three of the five digests and 1-6% on
Python (2026-12-05). Step 5's second form, a body taking a result from up to 15
bodies back (2026-12-05), takes the Mac CLI to 10-16% faster than the pairs
alone on the same four, 4-6% beyond the first form, and gcc still flat (see
"Forwarding from further back"). Neither iPad has timed the second form, and
the A10X neither. The C library is where a table's reach past the programs it
was trained on comes from, and it is tied to the library's release (2026-12-05,
"The C library"). Since 2026-12-31 the table has 2048 runs, trained on Java as
well, and nearly every gadget Java's compiled code uses has a body: 16% off
Java's time on the Mac CLI, 12% off javac's, 6-12% off awk, gzip, Python and
7-Zip ("Java"). No iPad has timed that. docs/TODO.md has the entry.

## The idea

A guest instruction under the gadget JIT costs a dispatch plus the gadget's body.
The fused pairs (jit/guest-arm64/frag.h, pairs.h; 993c2bb77) already make two
gadgets that always run together into one: the first body, the second, one
dispatch. Stitching takes that from two bodies to N. A stitched gadget is a run
of bodies, all but the last with `last` 0, the last with `last` 1, then the one
dispatch. It is chosen from profiles and assembled into the app, so nothing
executable is made at run time. app_store_assessment.md's claim (no `MAP_JIT`,
no page made executable) stays true.

The prompt was Open Minis' "AOJIT" (announced 2026-10-08): JIT output for hot
code recorded on a Mac and shipped compiled into the app, about 2.5x on agent
tasks on an iPhone. That is keyed on guest code. Stitching is keyed on the
**gadget sequence**. Each body still reads its operands (register slots,
immediates, addresses) from the stream, so one stitched gadget serves every
block that translates to the same sequence, in any build of any program. The
measurements below are about what that key buys and what it does not.

## Measured 2026-12-04

MBP5, build-o2 at 97d03ab82, arm64 guest. Profiles come from
`tools/jitprof-stitch-workloads.sh`, 21 workloads in three roots:
- **A:** Alpine 3.24.0 (musl).
- **P:** Alpine 3.24.2: the same programs a point release later (Python 3.14.5
  → 3.14.7; busybox and cc1 rebuilt; musl's loader unchanged).
- **D:** Devuan (glibc).

The analysis is `tools/jitprof-stitch.py --frag`. Every share is of the
dispatches the blocks would take with no fusion at all.

A **run** is a maximal stretch of a block's gadgets that all have a body in
frag.h, with a block-ending gadget allowed only last. The **ceiling** stitches
every run. A **table** is the K runs that save the most beyond the pairs. A run
is stitched if its sequence is in the table, or with `--frag`, piece by piece
from table entries.

### 1. Trained on the program it serves, stitching reaches the ceiling, about twice what pairs remove. Trained on other programs, it barely beats pairs.

15 profiles (A and D), K = 4096:

| profile | pairs today | ceiling | table includes it | table without it | table from the other distro |
|---|---|---|---|---|---|
| a-py (pybench) | 33.1 | 64.3 | 63.8 | 37.7 | 37.3 |
| a-7z (`7z b`) | 35.6 | 74.9 | 74.7 | 37.0 | 36.8 |
| a-gcc (8 files, -O2) | 29.2 | 61.0 | 49.9 | 39.8 | 39.1 |
| a-gzip (busybox) | 22.0 | 57.5 | 57.4 | 39.5 | 26.7 |
| a-ssl (openssl speed) | 31.9 | 70.0 | 69.3 | 61.3 | 61.2 |
| a-dig (busybox digests) | 23.2 | 64.4 | 64.3 | 46.2 | 27.9 |
| a-node (JSON) | 28.1 | 65.5 | 63.6 | 35.2 | 34.2 |
| a-sh (ash loop, awk, sort) | 27.6 | 59.2 | 58.5 | 44.0 | 34.8 |
| d-gcc | 30.6 | 63.0 | 51.7 | 40.7 | 41.3 |
| d-gzip (GNU) | 12.9 | 65.4 | 65.4 | 16.5 | 15.8 |
| d-ssl | 34.1 | 69.9 | 69.1 | 62.7 | 62.8 |
| d-dig (coreutils, b2sum) | 27.0 | 69.0 | 68.9 | 32.8 | 28.9 |
| d-sql (sqlite3) | 31.6 | 66.4 | 65.9 | 40.6 | 39.9 |
| d-perl | 32.8 | 66.3 | 65.6 | 43.3 | 41.1 |
| d-awk (gawk, sort) | 29.8 | 59.9 | 59.9 | 39.2 | 38.4 |

Notes on the table:
- **openssl is the exception.** Its hot code is perlasm assembly, the same in
  every build, so a table that never saw it still removes 61–63%.
- **gcc needs a larger K.** Its code is broad (1.7 million blocks ran), and
  K = 4096 reaches 50–52% of a 61–63% ceiling.

This confirms (5) of the "after the fused pairs" TODO entry (2026-10-12): longer
fusions are particular to the program.

### 2. A table survives the program's own upgrades

12 profiles (A and P). Each P profile is scored against a table trained only on
the A profiles, which include the older build of the same program. The table
trained on all 12 is shown in brackets:

| profile | pairs | ceiling | K=1024, from A | K=4096, from A |
|---|---|---|---|---|
| p-py | 33.1 | 64.4 | 60.9 (61.4) | 63.3 (64.2) |
| p-7z | 35.6 | 74.9 | 73.9 (73.8) | 74.9 (74.9) |
| p-gcc | 29.2 | 61.0 | 42.7 (42.7) | 56.2 (56.2) |
| p-gzip | 22.0 | 57.5 | 57.4 (57.4) | 57.4 (57.4) |
| p-dig | 23.2 | 64.4 | 64.2 (64.1) | 64.4 (64.4) |
| p-sh | 27.6 | 59.2 | 57.1 (57.0) | 58.9 (59.1) |

### 3. Why: gadget keys survive a rebuild, guest-code keys do not

`tools/jitprof-key-survival.py OLD NEW` reports the share of NEW's executed guest
instructions that are in blocks whose key also occurs in OLD. Keyed on guest
instruction words, as an ahead-of-time cache of guest code must be; keyed on the
gadget sequence, as a stitch table is:

| OLD → NEW | guest code | gadget sequence |
|---|---|---|
| Python 3.14.5 → 3.14.7 | 39.6% | 97.4% |
| busybox ash, awk, sort (rebuilt) | 82.7% | 99.2% |
| busybox gzip | 93.9% | 100.0% |
| busybox digests | 99.1% | 100.0% |
| cc1 15.2.0 (rebuilt) | 93.6% | 100.0% |
| 7-Zip 26.01 (apparently the same build) | 100.0% | 100.0% |
| gcc, Alpine → Devuan | 5.0% | 45.6% |
| gzip, busybox → GNU | 0.3% | 16.4% |
| openssl 3.5.7 → 3.5.6 | 77.6% | 81.1% |
| digests, busybox → coreutils | 0.0% | 7.7% |

A point release moves code, so every PC-relative instruction changes its bytes.
It barely changes which instructions run in which order. Operands are
parameters, so a register-allocation change does not change the key either.

### 4. Size

Estimated from the gadgets' symbol spacing, less a 20-byte dispatch per body:
the 15-profile table is about 173 KiB at K = 256, 453 KiB at K = 1024 and
1.45 MiB at K = 4096. Its runs average 18.4, 10.0 and 7.3 gadgets; the longest
is 897.

## What it means

- **Train on the programs that matter, from both distros.** The table ships
  with each app release, built from fresh profiles of the programs AOK users
  run: Python, gcc, busybox and coreutils, sqlite, perl, node, git, openssl,
  apk/apt. Point upgrades of those programs keep their coverage (§2, §3). A
  program the table never saw keeps the pairs it has today (§1).
- **Likely gain: about what the pairs gave, again.** Pairs removed about a
  third of the dispatches, and their measured gain was 0.6–28.5% on the M4 and
  2.7–11.9% on the A10X (993c2bb77). Stitching a covered program removes about
  half of the dispatches the pairs leave. So expect the same order of gain
  again on covered code. That is single digits to low tens of percent, not
  AOJIT's 2.5x: a dispatch is about a third of an instruction (~1.0 ns of a
  dependent add's 2.3 ns on the A10X), and the body is the rest. This is an
  estimate to be measured, not a result: on these cores fewer instructions
  is not less time, and only builds alternated on the M4 and the A10X count.
- **What reaches past the dispatch.** A stitched gadget knows, when it is
  assembled, where every body's parameters are. That opens two levers the pairs
  do not have; see the prototype's steps 4 and 5.

## The prototype as built (2026-12-04)

Steps 1-3 of the plan below; step 5's first form is the next section.

**Files.**
- `jit/guest-arm64/stitch.tab`: the table, the 1024 runs that save the most
  across the 21 profiles of §1-2 (`jitprof-stitch.py --emit 1024`).
- `jit/guest-arm64/stitch-test.tab`: the runs tests/manual/arm64/stitch_run.c
  makes (28; 39 since step 5), from a profile of the test (`jitprof-stitch.py --test-runs`), so the
  test tests stitched gadgets whatever the profiles chose.
- `tools/gen-stitch.py` builds both into `stitch.inc` (assembler, included at
  the end of control.S: per entry `.gadget stitch_<i>`, its bodies from frag.h
  by way of pairs.h's `F_` lines, then their stubs) and `stitch.h` (what gen.c
  matches: per entry its gadget and its run, per element the words its step
  takes). Both are generated and checked in, like pairs.h.

**Translator** (jit/gen.c, `arm64_block_fuse`, called from gen_end). With the
`stitch` bit on, each step's place in the stream is recorded as it is made,
instead of the step-by-step pairing. At the block's end:
1. Left to right, the longest run the table has is stitched. The lookup is a
   trie over gadget words (since step 5, with each step's forwarding choice),
   built at first use. A run is taken only if every
   element's step is its gadget and exactly NP_ parameters, because a body
   falls through with `_ip` at the next one's parameters.
2. What is left is paired as `jit_pair_fuse` pairs it, forwarding included.
3. The stream is closed up in place, and `jump_ip` moves with it.

Other rules:
- A step that put nothing (NOP, BTI) neither ends a run nor joins a pair.
- `single_step` turns the pass off.
- `/proc/ish/arm64_stitch` gives the table's size, the blocks with a stitched
  gadget, the stitched gadgets made, and the steps they took in.

**Correctness.**
- `tests/manual/arm64/stitch_run.c`:
  - 19 value cases (each family, a 48-instruction run, and a conditional
    branch, call, return or indirect branch as the last body), each checked
    against the same instructions with a separator after every one;
  - 8 fault cases (in the first, a middle and the last body, a store, ldp,
    a register offset, ten bodies deep, and a pre-index writeback), each run
    twice;
  - each case's first translation must make its stitched gadget, whole.
- **Controls:**
  - against a build without stitch-test.tab: 27 cases "not stitched";
  - with `stitch=0`: values only, and they pass;
  - with the test's long runs assembled from wrong bodies (add as sub): 32
    failures, among them the state seen at the fault ten bodies in.
- **The arm64 suite with the bit on** (1024 entries): Alpine 3.24.2 and
  Devuan, 396 PASS each.
- **Workload outputs identical with the bit off and on.** Alpine: busybox
  digests and gzip, gcc's object file, Python, openssl, 7-Zip, node. Devuan:
  coreutils digests and b2sum, GNU gzip -n, perl, gawk, sort, sqlite3, gcc,
  Python.

**Cost.**
- 711 KiB of code for 1052 entries. That is bodies and their stubs; §4's
  estimate left the stubs out.
- About 100 KiB of tables, plus a 512 KiB hash table made at the first block.
- The generated files are 800 KB and 410 KB. control.S and gen.c rebuild in
  about 6 s on MBP5.

**Timing, first: not a win, so the bit shipped off.** Mac CLI, MBP5,
build-o2, alpine-arm64-test, wall times. `stitch=0` and `stitch=1` were
alternated in one binary, 4 rounds; medians:

| workload | stitch off | stitch on | |
|---|---|---|---|
| 7-Zip (`7z b 1 -mmt1 -md22`) | 20.98 s | 22.91 s | 9% slower |
| busybox digests | 2.44 | 2.35 | 4% faster |
| busybox gzip | 5.50 | 5.39 | 2% faster |
| gcc, 8 files at -O2 | 17.31 | 17.27 | flat |
| pybench | 4.14 | 4.13 | flat |

**Why 7-Zip is slower: forwarding.** Its hottest block, 17% of what it runs,
is 130 alternating 32-bit `add` and `eor`: one dependency chain, which the
table stitches whole (entry 0).
- Paired, each `eor` takes the `add`'s result from a host register (fuse2's
  f2n/f2m).
- Stitched, every body reads its operands from cpu_state, so each link of the
  chain waits on a store and a load.

Three arms, 3 rounds, medians:

| | 7-Zip | pybench |
|---|---|---|
| pairs with forwarding (today's default) | 21.18 s | 4.17 s |
| pairs without forwarding (`fwd=0`) | 23.61 | 4.37 |
| stitched, no forwarding | 23.72 | 4.21 |

So on this core, taking out about 60% of the dispatches the pairs leave in
7-Zip bought nothing on its chain: stitched is no faster than paired without
forwarding. What pays there is
keeping results in host registers.

That made step 5 the next work, and the bit started off until it was done.

## Forwarding inside a stitched gadget (2026-12-04)

Step 5's first form, the pairs' own: each body may take one operand from the
body just before it, in the host register that body left its result in (x12
for what computes, x17 for what loads), as the second of a pair does (fuse2's
f2n/f2m). Which operand, if any, is the step's **choice**; a run's choices are
its **shape**. A body that does not forward is always correct.

- **jitprof** records the choice for every step after a block's first, for any
  two gadgets: the step token's ten-thousands digit, 1 the first operand, 2 the
  second (`jitprof_note_chain`, from gen.c's `arm64_chain_note`). It is
  `jit_pair_forwards`' test, made from each gadget's R_, K_ and OPS_ in pairs.h
  (gen-stitch.py writes them into stitch.h as `arm64_chain_info`).
- **jitprof-stitch.py** keys runs on (gadget, choice): `g+n`, `g+m` in
  stitch.tab for the steps after a run's first. `--no-shape` keys on the
  gadgets alone.
- **gen-stitch.py** builds a `+n` body with `fn` (`+m`: `fm`) set to the
  previous gadget's R_, as fuse2_one does. It refuses a choice the previous
  gadget's R_ or this one's K_ does not allow.
- **gen.c**: the trie's key is the gadget word with the choice in its low bits
  (a gadget is 4-aligned; `arm64_stitch_init` refuses the table otherwise). At
  each step the walk tries the step's own choice first
  (`arm64_chain_fw`, under the `fwd` bit), then the same gadget without one.
  (The second form replaced this: the choice became the shape, in a field of
  its own; see "Forwarding from further back".)

**What it costs in coverage: nothing to speak of.** The same 15-profile
analysis as §1 (`--frag`), keyed with and without shapes: every share moves by
0.7 points or less (7-Zip self 69.5 against 69.6 at K=1024; gcc loo 33.8
against 33.9). A sequence almost always runs with one shape.

**How much could forward.** Of the steps executed, the share whose operand is
the previous step's result: 7-Zip 35%, Python 20%, gzip 25%, the digests 18%,
sqlite3 16%, perl 17%, node 23%, openssl 3.5%. 7-Zip's
hottest block, the 130-instruction add/eor chain (17% of its run), is stitched
whole, and 126 of its bodies forward.

**Correctness.**
- stitch_run.c gained five value cases and two fault cases:
  - the same two gadgets forwarding into the first operand, the second, and
    neither (the table has all three, and the third must not forward);
  - a 32-bit result read as 64 bits and the reverse, and a store between,
    which leaves nothing to forward;
  - a load's result into an immediate, an extended and a shifted operand, and
    into a load's base;
  - into stores: the value and the base, a register offset's value from x12
    and from x17, a byte store, a pre-index pair's base;
  - mul and madd, the multiplies long and high, and mvn, which no pair
    forwards to;
  - the carry-in from a load, flags made from forwarded operands, a load into
    cbz;
  - faults in a body that took its base, or its value, from the one before.
  - Register 31 never reaches a body that forwards (the translator sends it to
    the generic gadgets), so there is no xzr case.
- **Controls:**
  - against a build without stitch-test.tab: all 34 cases "not stitched";
  - with every forwarded test body built to take the other operand: values
    wrong in six cases, then a segfault, a store's value used as its base;
  - with gen.c claiming a forward wherever the gadgets allow one: 18
    failures, the shape case's values among them;
  - with `stitch=0`: values only, and they pass.
- **The arm64 suite with the bit on** (1063 entries): Alpine 3.24.2 and
  Devuan, 397 PASS each, no failures (1.69 and 1.36 million stitched gadgets
  made).
- **Workload outputs identical with the bit off and on**, the same list as the
  prototype's (cmp.sh): 73,153 stitched gadgets made on Alpine, 41,583 on
  Devuan.

**Cost.** 714 KiB of code for 1063 entries (the prototype: 700 KiB for its
1024 profile entries).

**Timing: a win, so the bit is on.** Mac CLI, MBP5, build-o2,
alpine-arm64-test. `stitch=0` (the pairs, forwarding) and `stitch=1`
alternated in one binary, 4 rounds; medians:

| workload | stitch off | stitch on | |
|---|---|---|---|
| 7-Zip (`7z b 1 -mmt1 -md22`) | 21.06 s | 19.25 s | 8.6% faster |
| busybox digests | 2.49 | 2.23 | 10.3% faster |
| busybox gzip | 5.56 | 5.08 | 8.7% faster |
| pybench | 4.16 | 3.94 | 5.3% faster |
| gcc, 8 files at -O2 | 17.22 | 17.23 | flat |

7-Zip went from 9% slower to 8.6% faster. gcc is flat, likely because it has
the lowest coverage in §1 (37% self at K=1024 against a 61% ceiling): its time
is spread over more blocks than a 1024-entry table holds.

**On the M4 iPad (2026-12-05).** An Xcode build of beaee7a18
(Debug-ApplePleaseFixFB19282108, built on MBP5 and signed on the Air), M4 iPad
Pro, the Alpine3.24.2-aarch64 root through mount-root.sh. `stitch=0` and
`stitch=1` alternated in the one app (tests/bench-ab/benchf.sh, 6 rounds; the
digests 4 rounds with digest.sh, 48 MB each), battery 95% and charging,
thermal nominal throughout; medians:

| workload | stitch off | stitch on | |
|---|---|---|---|
| 7-Zip (`7z b 1 -mmt1 -md22`), MIPS | 1314 | 1423 | 8.3% faster |
| pybench fib, ms | 73.5 | 69.0 | 6.1% faster |
| pybench method | 318.5 | 314.0 | 1.4% faster |
| pybench dict | 860.5 | 830.0 | 3.5% faster |
| pybench str | 429.0 | 422.0 | 1.6% faster |
| md5sum, ms | 377.5 | 285.5 | 24.4% faster |
| sha1sum | 492.5 | 491.0 | flat |
| sha256sum | 1104.5 | 902.5 | 18.3% faster |
| sha512sum | 646.5 | 546.5 | 15.5% faster |
| cksum | 358.0 | 357.5 | flat |

The off and on ranges do not overlap for 7-Zip (1288-1331 against 1414-1431),
fib, md5, sha256 and sha512. The device agrees with the Mac on 7-Zip (8.3%
against 8.6%); the digests gain more on the device in the three that gain at
all.

## Forwarding from further back (2026-12-05)

Step 5's second form. A body may take either of its first two operands from
the result of any body up to 15 before it in the run, not only the one just
before. 7-Zip's second-hottest block was the case for it: 9 steps, of which the
first form forwarded 2, because the other operands came from two or more bodies
back.

**The shape.** For each of a step's two operands, how many steps back the step
is whose result it reads, 0 for none. That step must be the **last** to write
the operand's slot, and must leave what it wrote in a host register (R_). So
the translator has to know everything each body writes:
- an ALU body or a load: the slot its first parameter names;
- a store: no register;
- ldp: the two slots packed in its first parameter; with write-back, also the
  base's slot, its second; stp with write-back: the base's slot;
- a gadget with no body, or a branch: anything.

gen-stitch.py's `WR` table says which, by family, and refuses a family it does
not know. A pair load or a write-back leaves no result to forward, so a result
from before it in the same register is not forwarded either: its readers read
the slot. The shape is a property of the steps' parameters and is independent
of the guest register numbers, as the first form's choice was. It is counted
inside the run: a result from before the run's first body is read from its
slot.

**Holding a result.** The body just before leaves its result in x12 or x17,
as in the first form. A result read further on is copied, by a `mov` after the
body that made it, into one of six registers that no body writes:
- x3-x6: the slow paths' calls into C go through save_c, which saves them;
- x20 and x26: callee-saved, so the C keeps them, and jit_enter saves them for
  its own caller.

x27 is not one of them: the slow paths' helpers use it for their own state,
as one of the controls below shows. gen-stitch.py allocates the six in order
of the producers, each held until its last reader, and a register is free again
for a result made by that reader or later. When all six are taken, the result
is not held and its readers read the slot. In the table below that happens to
73 results.

**Pieces.**
- **jitprof** records each step's shape against the block, as hundred
  thousands of the step's count (`jitprof_note_shape`). The ten-thousands
  digit stays, for the tools that read only that.
- **jitprof-stitch.py** writes tokens `g+n<d>+m<d>` (`+n` for d 1), cutting
  each run's shapes at its start, and a piece's at the piece's start under
  `--frag`. Two new options: `--depth D` keys only on forwards from up to D
  back (1 is the first form), and `--fwd-stats` reports the share of operands
  each distance could give.
- **gen-stitch.py** parses the shapes, allocates the registers and writes the
  `mov`s. stitch.h gets `arm64_stitch_shape` (n's distance in the low four
  bits, m's in the high four), and every gadget with a body gets an
  `arm64_chain_info` entry with what it writes.
- **gen.c** computes the shape with `arm64_chain_shape`, over a ring of the
  block's last 15 steps:
  - for the profile, as each step is made;
  - for the pass, once per block before matching.
  
  The trie's key is (gadget, parent, shape), the shape in a field of its own,
  so a gadget's alignment no longer matters. At each step the walk tries the
  whole shape first, then parts of it: what comes from the step just before,
  each operand alone, and so on, then nothing. Any part is correct, since what
  is not forwarded is read from its slot.

**How much could forward.** Of the operands that executed steps inside runs
read, the share a result in the run could give, by how far back it is
(`--fwd-stats`, the 21 profiles):

| profile | d=1 | d=2 | d=3 | d=4-7 | d=8-15 | any |
|---|---|---|---|---|---|---|
| 7-Zip | 19.2% | 6.3 | 1.4 | 2.3 | 0.7 | 29.9 |
| Python | 11.7 | 5.1 | 2.5 | 2.6 | 0.5 | 22.4 |
| gzip (busybox) | 15.4 | 3.6 | 1.0 | 1.0 | 0.2 | 21.2 |
| digests (busybox) | 11.1 | 4.6 | 2.7 | 2.9 | 1.2 | 22.6 |
| digests (coreutils, b2sum) | 10.0 | 12.3 | 3.6 | 10.2 | 6.4 | 42.4 |
| openssl (Alpine) | 2.2 | 2.1 | 0.7 | 11.1 | 3.4 | 19.6 |
| gcc (Alpine) | 10.6 | 4.4 | 1.4 | 1.4 | 0.2 | 17.9 |
| sqlite3 | 9.3 | 6.3 | 1.7 | 1.9 | 0.4 | 19.6 |

Further back roughly doubles what forwards on 7-Zip, Python and gcc. It
quadruples it on the coreutils digests and reaches openssl at all: its perlasm
rounds keep values four to fifteen instructions apart.

**What it costs in coverage: nothing.** The 15-profile analysis of §1 at
K = 1024 (`--frag`), keyed with full shapes and with `--depth 1`: every share
is within 0.2 points. Full shapes split no sequence into variants that matter.

**The table.** 1024 runs from the 21 profiles, re-profiled with shapes, plus
stitch-test.tab's 47:
- 1071 entries, 733 KiB of code (the first form: 714 KiB for 1063);
- 2557 forwards from the body just before, 4246 from further back, 73 results
  not held.

**Correctness.**
- stitch_run.c has seven new value cases and one new fault case:
  - results read two to eight bodies on, into either operand, while the
    bodies between make others;
  - a later writer of the same register is the one read;
  - a pair load, a write-back pair's base and a write-back load's leave
    nothing to forward;
  - loads' results, 64 and 32 bits, read further on;
  - more results at once than six registers (two are not held);
  - into a cbz and a compare-and-branch;
  - results held while a body between takes a slow path that calls out: the
    first touch of fresh pages (a TLB miss), a store to them, and a load
    across into the next page. Their pages are compared too;
  - a fault between results and their readers.
- **Controls:**
  - x27 as the first save register: fwmiss fails (all six inputs, values
    and pages), and so does fwkill, whose write-back store takes a slow path;
  - each further-back reader given the next save register: values wrong from
    the first cases on, then a segfault on a wrong base;
  - gen.c not counting what ldp and the write-backs write, and the test's
    table made under that: fwkill and fwstore fail.
- **The arm64 suite** with this build: Devuan 397 PASS. Alpine 3.24.2 396
  PASS and timer_missed_periods failing under the two legs' load; alone it
  passes 3 of 3.
- **Workload outputs** with the bit off and on are identical, on cmp.sh's
  list: 72,282 stitched gadgets made on Alpine, 41,660 on Devuan.

**Timing.** Mac CLI, MBP5, build-o2, alpine-arm64-test, 4 rounds, the arms
rotated, medians. Two binaries from the same code and the same profiles:
- `ish-d1`, its table emitted with `--depth 1`;
- `ish-deep`, the full shapes.

`off` is ish-deep with `stitch=0`.

| workload | off | depth 1 | deep | deep vs depth 1 | deep vs off |
|---|---|---|---|---|---|
| 7-Zip (`7z b 1 -mmt1 -md22`) | 21.75 s | 19.88 | 18.76 | 5.7% faster | 13.7% |
| busybox digests | 2.52 | 2.25 | 2.11 | 6.1% | 16.4% |
| busybox gzip | 5.59 | 5.20 | 5.00 | 3.9% | 10.5% |
| pybench | 4.30 | 4.02 | 3.78 | 6.0% | 12.1% |
| gcc, 8 files at -O2 | 18.13 | 18.17 | 17.99 | flat | flat |

The ranges of depth 1 and deep do not overlap for 7-Zip (19.53-20.07 against
18.13-19.00), the digests and gzip. pybench's do, by one depth-1 round
(5.93 s). gcc is flat for the reason it was before: coverage. Depth 1 against
off reproduces the first form's result (8.6% on 7-Zip both times).

`echo stitch=0 > /proc/ish/arm64_jit_fuse` turns it off; `fwd=0` turns off
forwarding in stitched gadgets as in pairs.

## The C library (2026-12-05)

Mike's question: the C library's busiest routines run under every program and
change little from release to release, so could runs from them serve programs
a table never saw? Three measurements, on MBP5, with the 15 [ad] profiles above
and 12 new ones.

**Which blocks are the library's.** `tools/jitprof-libc.py` takes the library's
files from the root: musl's ld-musl-aarch64.so.1; glibc's libc.so.6,
ld-linux-aarch64.so.1 and libm.so.6. A block is the library's when its
instruction words are the library's bytes at the place its address falls. The
load address is found per process, voted for by the profile's own blocks.
Controls: glibc's files find nothing in a musl profile, and musl's file finds
under 0.05% of the dispatches in a glibc one.

### How much runs there

The share of the dispatches with no fusion that are in the C library's blocks:

| workload | Alpine, musl 1.2.6 | Devuan, glibc 2.41 |
|---|---|---|
| 7-Zip | 0.0% | |
| openssl speed | 0.8% | 0.6% |
| node | 1.4% | |
| Python | 1.5% | |
| sqlite | | 1.6% |
| gcc | 4.9% | 4.5% |
| perl | | 11.5% |
| gawk | | 16.6% |
| gzip | 46.8% | 0.6% |
| shell loop, awk, sort | 49.4% | |
| digests | 70.1% | 3.9% |

Alpine's three large shares are not gzip's or the digests'. Those workloads
make their input with busybox `seq`, which formats every number through musl's
floating-point printf. Devuan's GNU `seq` spends far less there.

Twelve small text tools that no profile above ran (busybox on Alpine; GNU's,
and mawk, on Devuan; the na- and nd- workloads):

| tool | Alpine | Devuan |
|---|---|---|
| `find /usr -type f \| sort` | 40.8% | 42.7% |
| `ls -lR /usr` | 76.2% | 36.0% |
| `grep -r -c -E` over /usr/include | 89.9% | 3.5% |
| `tar cf - /usr/include` | 23.5% | 29.7% |
| `sed s/[0-9]/N/g` | 87.4% | 70.6% |
| an awk `printf` loop | 73.9% | 59.3% |

busybox grep and both seds run the C library's regex; GNU grep has its own
matcher. So programs that compute spend 0-5% in the C library, and the small
tools that shell scripts are made of spend a quarter to nine tenths.

### Room for it in the table

K = 1024, `--frag`, each profile scored with the table trained on the other 14
(loo). +R keeps the table's first R entries for the runs that save the most in
the C library's blocks across the training profiles, and fills the rest as
usual:

| profile | in libc | loo | +256 | +512 |
|---|---|---|---|---|
| a-sh | 49.4% | 36.8% | 39.2% | 44.9% |
| a-dig | 70.1% | 40.4% | 43.4% | 45.6% |
| a-gzip | 46.8% | 36.3% | 37.4% | 38.0% |
| d-perl | 11.5% | 37.8% | 38.2% | 40.9% |
| a-ssl | 0.8% | 58.4% | 58.2% | 57.3% |
| d-ssl | 0.6% | 60.6% | 60.4% | 59.5% |
| the other nine | | | within 0.5 points | |

+128 changes nothing: the library's best 128 runs are in the table already.
The first three overstate the gain, because all three start with the same
`seq`, so each one's loo still trains on the other two's.

### Programs no table saw

The twelve tools, scored with tables trained on the 15 profiles
(`--unseen na,nd`). The last column is how much of what the table saves
beyond the pairs is in the C library's blocks (rounded to 5%: derived from
the run's other columns, `--libc` now prints it):

| tool | pairs | table | +512 | ceiling | of the table's saving, in libc |
|---|---|---|---|---|---|
| busybox find | 28.7% | 54.1% | 57.0% | 58.8% | ~45% |
| busybox tar | 25.7% | 50.9% | 50.9% | 52.7% | ~40% |
| busybox awk | 28.2% | 51.4% | 52.4% | 57.7% | ~80% |
| busybox ls | 27.5% | 48.5% | 50.0% | 56.0% | ~80% |
| busybox sed | 23.0% | 41.4% | 48.5% | 57.8% | ~95% |
| busybox grep | 26.4% | 34.8% | 38.6% | 57.5% | ~95% |
| GNU find | 32.6% | 46.2% | 49.6% | 63.7% | ~35% |
| GNU sed | 30.7% | 38.5% | 39.7% | 62.2% | ~70% |
| GNU tar | 27.7% | 35.9% | 38.4% | 58.1% | ~55% |
| mawk | 27.9% | 34.0% | 37.1% | 59.6% | ~55% |
| GNU ls | 26.3% | 33.4% | 35.7% | 58.0% | ~50% |
| GNU grep | 22.8% | 24.5% | 26.9% | 71.0% | ~20% |

This is the measurement that answers the question. §1 found that a table adds
1-5 points to a program it never saw. For these tools it adds 2-25, and on
Alpine it reaches most of the ceiling on find, tar, awk and ls. Much of that
is the C library: a fifth (GNU grep) to nine tenths (busybox sed and grep) of
what the table saves on them is in its blocks.
The rest of busybox's is busybox's own: it is one binary, so the training
set's `seq`, `sort` and `awk` share helpers with find and tar. Reserving 512
entries adds up to 7 points (busybox sed) and 2-3 on most of the others, and
costs openssl about a point.

### Release to release

The same workloads on other releases' roots, with only the library's blocks
kept (`jitprof-libc.py --split`). Key survival, as in §3: of the new release's
executed instructions in the library, the share in blocks whose guest words,
or gadget sequence, the old release's profile has:

| old → new | guest words | gadget sequence |
|---|---|---|
| musl 1.2.5-r9 (Alpine 3.21) → 1.2.5-r10 (3.22) | 100% | 100% |
| musl 1.2.5-r10 (3.22, GCC 14.2) → 1.2.6-r2 (3.24, GCC 15.2) | 2.0-6.5% | 39.6-44.2% |
| glibc 2.41 (Devuan's) → 2.43 (Arch's, GCC 16.1) | 0.6-2.5% | 30.0-63.0% |

Within a release, the library's code stays byte for byte the same across
rebuilds. A new release changes most of it. Busybox, 1.37 → 1.38 in the same
step, kept 58-99% by gadget sequence, and Python's point release in §3 kept
97.4%.

Tables of the library's runs alone (K = 512, `--frag`), trained on the old
release and scored on the new one. Shares here are of the library's own
dispatches:

| new release, workload | pairs | old release's table | new release's, other workloads | ceiling |
|---|---|---|---|---|
| musl 1.2.6, digests | 23.0% | 35.7% | 53.9% | 53.9% |
| musl 1.2.6, gzip | 23.2% | 36.9% | 54.6% | 54.6% |
| musl 1.2.6, shell | 22.2% | 34.0% | 50.3% | 55.7% |
| glibc 2.43, gcc | 29.6% | 38.7% | 59.0% | 63.5% |
| glibc 2.43, openssl | 28.4% | 33.6% | 65.1% | 65.8% |
| glibc 2.43, digests | 33.7% | 45.8% | 60.6% | 62.6% |
| glibc 2.43, sqlite | 30.6% | 41.1% | 54.6% | 60.1% |
| glibc 2.43, gzip | 31.2% | 40.6% | 59.1% | 60.7% |
| glibc 2.43, gawk | 26.1% | 45.5% | 31.5% | 58.4% |

The old release's table gets between a seventh (openssl) and three fifths
(gawk) of the way from the pairs to the ceiling, most near a third. The new
release's own table, made from other programs, gets nearly all of it. gawk is
the exception: no other program ran its paths through glibc. In both
comparisons the compiler changed with the release, so these do not say which
of the two moved the code.

### What it means

- **The idea holds where a shell spends its time.** Every program runs the
  same library code, so the library is where a table's reach past its own
  programs comes from: much of what it saves on tools it never saw. Programs
  that compute (7-Zip, Python, openssl, gcc) spend 0-5% there, so it does
  little for them.
- **A reserve is not worth it at K = 1024.** The library's best runs already
  win entries on merit. Reserving half the table adds 1-7 points to the
  library-heavy tools and costs openssl about a point.
- **The table belongs to the library release it was profiled on.** Rebuilds
  within a distro release change nothing. A new release, with its new
  compiler, keeps 30-63% by gadget sequence, and an old table recovers a
  seventh to three fifths of what the new one would. So the shipped table
  should be re-profiled when Alpine or Devuan moves to a new C library: with
  their yearly releases, not with `apk upgrade` inside one.

## Java (2026-12-31)

A Minecraft server ran 14 times slower than on real Linux (docs/TODO.md, "Java
on the arm64 guest"), and 88% of a warmed-up JVM's time is in what HotSpot's C2
has compiled. Profiled, 24% of that code's dispatches were saved by the table
of 1024 and the pairs together, against 37-71% for the programs the table was
trained on. Two reasons, and training the table answers only the first:

- the table had seen no Java;
- **a quarter of the steps were gadgets with no body**, so no table could have
  taken them in: all scalar floating point (`fmul_d` alone 3.9%), conversions,
  conditional selects, divides and variable shifts, compares that no branch
  follows, one-register loads and stores with writeback, literals, compares of
  a loaded value, everything with register 31 in it.

Three things changed.

**Bodies.** 700 gadgets more have one (frag.h, "One-operand, compares, selects"
and after). The generic ones that decoded an operation, a condition or
registers at run time (dp2src, dp1src, csel and ccmp behind a `cond_*`, the
scalar FP ones) are slot-fed gadgets now, one for each operation and, for the
selects, each condition. 1% of Java's steps are left without a body.
- An FP result stays in v30, and only the body straight after it may take it
  from there: the slow path of a load keeps no vector register. UMOV reads one
  too, which `f_src` has to know (register number 30 is v30, never x30; the
  first build had that wrong and stitch_run's `fp32` case found it).
- CCMP is branchless, and leaves the host's flags as anything.
- Register 31 has slots of its own, `arm64_zero` and `arm64_sink` (jit/frame.h),
  so XZR needs no gadget of its own kind. Writes to it that do nothing else
  are dropped: HotSpot puts a NOP and two `movk xzr` after every call.

**Training.** Three Java profiles joined the 21: everyday Java (strings, sorts,
maps, virtual calls, matrices, streams), javac, and a Minecraft server making
chunks. A fourth, a noise and a HashMap loop, was held out. Steps saved, in %:

| | pairs | table before | 2048 | 4096 | ceiling |
|---|---|---|---|---|---|
| Minecraft | 24 | 24 | 51 | 60 | 76 |
| everyday Java | 22 | 21 | 55 | 64 | 76 |
| javac | 27 | 28 | 47 | 57 | 73 |
| held out | 9 | 8 | 17 | 20 | 85 |

("Before" is on the gadgets as they were. The pairs' column is on the new ones.)
The programs trained on before gain too, from the bodies and the room: Python 56
to 72, 7-Zip 71 to 82, perl 49 to 64, gcc 38 to 47.

**The barrier between blocks is gone.** `branch_dispatch` and `arm64_chain` had
a `dmb ishld` after they loaded a chain link; every read it ordered is
addressed through what the link holds, which orders it already (gadgets.h,
"WHERE the barrier is needed"). It was worth 5% on Java and 8% on javac by
itself. The one thing that leaned on it was the guest's own LDAXR and LDAXP,
plain loads whose acquire was that barrier; they have one of their own now.
tests/manual/arm64/stlr_ldar_publish.c catches it: without the gadgets' barrier
LDAXR reads out of order in three runs of three, with it in none. riscv64,
ppc64 and x86 still have theirs.

**LDAR passed an earlier STLR (found 2027-01-01, timing this on the M4).** Not
from this work: the build before does it too. The pair was a barrier and a plain
store, then a plain load and a barrier, with nothing between the two, and the
architecture promises an order there; a Dekker-style handshake (a Java volatile
store then a volatile load: every lock and future) can then lose a wake-up. A
Minecraft server stopped twice on the new build, once on the M4 and once on the
MBP5; the second had its threads dumped: a worker in CompletableFuture.join, and
every IO worker idle. LDAR, LDAPR, STLR and LDXR now run the host's own ldar and
stlr (gadgets.h, `ordered_access`), with barriers on both sides only for an
address that is not aligned. tests/manual/arm64/seqcst_order.c: 7% of rounds
on the build before, none now. With it 16 worlds on the MBP5 and six on the M4
ran through, where two in nine had stopped.

Time against the build before, the MBP5's CLI (-O2), four interleaved rounds,
medians:

| | bodies and barrier, old table | 2048 | 4096 |
|---|---|---|---|
| everyday Java (8 parts, geomean) | -9% | **-16%** | -18% |
| javac | -8% | **-12%** | -13% |
| held out: noise, HashMap | -21, -22% | **-18, -20%** | -20, -20% |
| awk | -9% | **-12%** | -11% |
| gzip | -6% | **-7%** | -5% |
| Python (pybench) | -4% | **-6%** | -9% |
| 7-Zip | -4% | **-6%** | -5% |

On the M4 iPad (2027-01-01; both builds the Xcode Release app, installed in
turn, six rounds of each, cool throughout), with LDAR put right as below:
everyday Java -16%, javac -16%, noise and HashMap -18 and -11%, gzip -10%, awk
-8%, 7-Zip -7%, Python -5%; 128 chunks in 71 and 56 s against 83 and 69. Without
that fix it was 1-4 points better on most of them.

A Minecraft server, two runs of each build on a Mac busy with the suites, so
roughly: 128 chunks in 48 s against 62, 256 in 69 against 101.

(The first column is from three of the rounds.) 2048 is what ships: 4096 is
2% better on Java, no better on half of the rest, and 1.5 MB more code, on
top of the 0.9 MB this adds. Neither closes the gap to real Linux: a chain of
dispatches became a shorter one, and each guest register still lives in memory.
The held-out line is what to expect from a program no table saw.

A table past 1 MB of code needs the way out to the poke path by way of a
branch, since a conditional one does not reach it (control.S, branch_dispatch).

## The prototype, in order

1-3. **Generator, translator, contract: built** (see "The prototype as
   built"). Where it differs from what was planned here:
   - the generator writes `stitch.inc`, which control.S includes, not a
     `stitch.S` of its own (the bodies' macros live in control.S's
     assembly);
   - the translator matches the longest entry from the left. It does not cut
     maximal runs first;
   - the control made the test's runs from wrong bodies, rather than giving a
     load a fault path that names the wrong instruction. The generator can do
     the first alone, and it fails the fault cases too.
4. **Static parameter offsets.** Bodies read `[_ip, #offset]` at offsets known
   at assembly time, and `_ip` moves once per stitched gadget instead of once
   per body. The update of `_ip` is the one chain no core overlaps. With two updates a
   gadget, a guest `add` took 2.4 cycles on an M4 whatever it depended on
   (gadgets.h, `gret`). It is one a gadget since 559; this makes it one a run. A
   slow path sets `_ip` for the instruction it serves first, which is the
   `ahead` mechanism read_prep/write_prep already have. This needs a frag.h
   change, one family at a time, each measured.
5. **Forwarding across the run. First form built** (see "Forwarding inside a
   stitched gadget"): without it a stitched dependent chain was slower than
   paired. A pair
   hands its first result to the second in a register (fuse2). Across a run,
   which operand reads which earlier result is the run's dataflow **shape**.
   That is independent of the guest register numbers, so a key of (sequence,
   shape) still survives rebuilds.

   The first form is the pairs' own: each body may take one operand from the
   body just before it (f2n/f2m), chosen at translation time as
   `jit_pair_forwards` chooses it. A non-forwarding body is always correct, so
   a table entry without a shape is the fallback.
   - jitprof already records that choice (the `insns` field's thousands
     digit: 1 none, 2 the first operand, 3 the second), but only for the
     592 pairs pairs.h lists. It needs it for every two adjacent bodies, from
     each gadget's R_/OPS_ in pairs.h.
   - Then re-profile, key jitprof-stitch.py's runs on (gadget, choice), and
     count the shapes per sequence and what the table covers.
   - gen-stitch.py passes the choice to the body as fuse2_one does (`fn`/`fm`
     = the previous body's R_); gen.c's trie keys on (gadget word, choice).

   All three are done. **The second form reaches further back, built
   2026-12-05** (see "Forwarding from further back"). 7-Zip's second hottest
   block (3.7%) has 9 steps, of which the first form forwarded two, because
   each operand comes from two or more bodies back. Now each operand reads
   the result of any body up to 15 back, the shape says which, and results are
   held in six registers no body writes.
6. **Timing.** The `stitch` bit off and on, alternated: done on the Mac CLI
   for the prototype and for both forms of step 5, and on the M4 iPad for the
   first form (2026-12-05). Then:
   - tests/bench-ab on the A10X, and on both iPads for each later lever (the
     second form of step 5, then 4);
   - pybench, 7-Zip, the digests and a gcc compile.
7. **riscv64.** The same machinery: its frag.h, pairs.h and gen.c pass already
   mirror arm64's. i386 and amd64 have no frag.h bodies, so they are not in
   reach yet.

## Reproduce

On a Mac with the CLI built (`ninja -C build-o2 ish`) and the three roots:

```sh
bash tools/jitprof-stitch-workloads.sh            # ~5 min; profiles in ~/stitch/prof (~0.8 GB)
#   (A=, D=, P= name the roots when they are not in build/)
python3 tools/jitprof-stitch.py --frag --k 256,1024,4096 ~/stitch/prof/[ad]-*.prof
python3 tools/jitprof-stitch.py --frag --k 256,1024,4096 ~/stitch/prof/[ap]-*.prof
python3 tools/jitprof-key-survival.py ~/stitch/prof/a-py.prof ~/stitch/prof/p-py.prof
```

The 15-profile analysis takes about 7 minutes; the gcc profiles dominate.
`--fwd-stats` reports what could forward from how far back; `--depth 1` keys
runs as the first form of step 5 did.
`--sizes` takes `nm -n` of the same `ish` for the byte estimate.

The C library ("The C library"). L names its files in the two roots:

```sh
G=build/devuan-arm64-db/data/usr/lib/aarch64-linux-gnu
L=build/alpine-arm64-test/data/lib/ld-musl-aarch64.so.1,$G/libc.so.6,$G/ld-linux-aarch64.so.1,$G/libm.so.6
python3 tools/jitprof-libc.py $(echo $L | tr , ' ') -- ~/stitch/prof/*.prof     # the share in it
python3 tools/jitprof-stitch.py --frag --k 1024 --unseen na,nd --libc $L --reserve 256,512 \
    ~/stitch/prof/[ad]-*.prof ~/stitch/prof/n[ad]-*.prof                      # ~9 min
# another release: profile its root, keep the library's blocks, compare
STITCH=~/stitch-old A=build/arm64-pristine bash tools/jitprof-stitch-workloads.sh a-gzip a-dig a-sh
python3 tools/jitprof-libc.py --split ~/old-lib build/arm64-pristine/data/lib/ld-musl-aarch64.so.1 -- ~/stitch-old/prof/*.prof
python3 tools/jitprof-libc.py --split ~/new-lib build/alpine-arm64-test/data/lib/ld-musl-aarch64.so.1 -- ~/stitch/prof/a-{gzip,dig,sh}.prof
python3 tools/jitprof-key-survival.py ~/old-lib/a-dig.prof ~/new-lib/a-dig.prof
#   for the tables, copy the old ones to o-<name>.prof and the new to n-<name>.prof, then
#   python3 tools/jitprof-stitch.py --frag --k 128,512 --unseen n o-*.prof n-*.prof
```

The tables and the generated files. stitch-test.tab comes from a profile of the
test itself, compiled in a root (ISH_REAL_MNT mounts tests/manual at /realmnt):

```sh
# J: the Java profiles, from ISH_JIT_PROFILE runs in an Alpine root with openjdk25:
# j-t is tests/bench-ab/StitchTrain.java (`java -cp . StitchTrain 12`), j-javac is javac on that
# file three times, j-mc a vanilla Minecraft server making 8 areas of 16 chunks
python3 tools/jitprof-stitch.py --emit 2048 jit/guest-arm64/stitch.tab ~/stitch/prof/[adp]-*.prof $J
ISH_REAL_MNT=$PWD/tests/manual ./build-o2/ish -f build/alpine-arm64-test /bin/sh -c \
    "cc -O2 -I/realmnt -o /tmp/stitch_run /realmnt/arm64/stitch_run.c"
ISH_JIT_PROFILE=/tmp/t.prof ./build-o2/ish -f build/alpine-arm64-test /tmp/stitch_run --ranges
#   -> "stitch_run: cases LO HI" (its failures here are expected: the profile turns the pass off)
python3 tools/jitprof-stitch.py --test-runs LO HI jit/guest-arm64/stitch-test.tab /tmp/t.prof
python3 tools/gen-stitch.py jit/guest-arm64/pairs.h jit/guest-arm64/stitch.inc \
    jit/guest-arm64/stitch.h jit/guest-arm64/stitch.tab jit/guest-arm64/stitch-test.tab
```
