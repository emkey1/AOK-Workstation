# iSH-AOK benchmarks: build 557 vs build 558

Measured 2026-10-10. The two apps were installed alternately on each device
(557, 558, 557, 558, ...), and each figure is the median of 2-3 runs per build.

- **7-Zip**: `7z b 1 -mmt1 -md22`, single-thread total rating in MIPS. Higher is better.
- **Python**: a microbenchmark's four loops (recursive `fib`, method calls,
  dict insert/lookup, string building), best of 3, in ms. Lower is better.

## 7-Zip (MIPS, higher is better)

| Device | Guest | 557 | 558 | Change |
|---|---|---:|---:|---:|
| M4 iPad Pro | x86_64 | 165 | 817 | **4.95x** |
| M4 iPad Pro | i386 | 349 | 599 | **1.72x** |
| M4 iPad Pro | arm64 | 997 | 979 | 0.98x |
| M4 iPad Pro | riscv64 | 913 | 886 | 0.97x |
| A10X iPad Pro (2017) | x86_64 | 69 | 211 | **3.07x** |
| A10X iPad Pro (2017) | i386 | 119 | 187 | **1.57x** |
| A10X iPad Pro (2017) | arm64 | 318 | 323 | 1.02x |
| A10X iPad Pro (2017) | riscv64 | 290 | 288 | 0.99x |
| iPhone 12 (A14) | x86_64 | 110 | 418 | **3.80x** |
| iPhone 12 (A14) | i386 | 220 | 341 | **1.55x** |
| iPhone 12 (A14) | arm64 | 529 | 514 | 0.97x |
| iPhone 12 (A14) | riscv64 | 501 | 496 | 0.99x |

## Python microbenchmark (ms, lower is better; 557 → 558)

| Device | Guest | fib | method | dict | str |
|---|---|---:|---:|---:|---:|
| M4 iPad Pro | x86_64 | 338 → 87 | 1338 → 373 | 3366 → 1064 | 1965 → 554 |
| M4 iPad Pro | i386 | 182 → 119 | 764 → 510 | 1800 → 1264 | 1582 → 1232 |
| M4 iPad Pro | arm64 | 90 → 93 | 397 → 404 | 1058 → 1078 | 615 → 658 |
| M4 iPad Pro | riscv64 | 95 → 95 | 469 → 469 | 1297 → 1368 | 905 → 919 |
| A10X iPad Pro (2017) | x86_64 | 787 → 336 | 4689 → 1939 | 13716 → 6886 | 5647 → 3207 |
| A10X iPad Pro (2017) | i386 | 446 → 330 | 2831 → 2010 | 10319 → 8509 | 3780 → 3161 |
| A10X iPad Pro (2017) | arm64 | 226 → 226 | 1289 → 1355 | 5702 → 5623 | 2524 → 2561 |
| A10X iPad Pro (2017) | riscv64 | 253 → 264 | 1857 → 2016 | 5661 → 5692 | 2346 → 2367 |
| iPhone 12 (A14) | x86_64 | 574 → 175 | 2287 → 739 | 4634 → 2051 | 2252 → 905 |
| iPhone 12 (A14) | i386 | 389 → 280 | 1519 → 1146 | 3350 → 2448 | 2343 → 1897 |
| iPhone 12 (A14) | arm64 | 149 → 155 | 600 → 637 | 1351 → 1409 | 640 → 643 |
| iPhone 12 (A14) | riscv64 | 166 → 169 | 804 → 823 | 2112 → 2199 | 1368 → 1412 |

## Python speed-up (557 time / 558 time)

| Device | Guest | fib | method | dict | str |
|---|---|---:|---:|---:|---:|
| M4 iPad Pro | x86_64 | 3.9x | 3.6x | 3.2x | 3.5x |
| M4 iPad Pro | i386 | 1.5x | 1.5x | 1.4x | 1.3x |
| A10X iPad Pro (2017) | x86_64 | 2.3x | 2.4x | 2.0x | 1.8x |
| A10X iPad Pro (2017) | i386 | 1.4x | 1.4x | 1.2x | 1.2x |
| iPhone 12 (A14) | x86_64 | 3.3x | 3.1x | 2.3x | 2.5x |
| iPhone 12 (A14) | i386 | 1.4x | 1.3x | 1.4x | 1.2x |

arm64 and riscv64 are within about ±8% of 557 on every loop.

## How to read these

- **Compare builds within a row, not rows with each other.** Each device's
  roots are different distributions with different 7-Zip and Python versions
  (Alpine 3.23/3.24, Arch, Devuan), so the absolute numbers are not comparable
  across devices or architectures.
- **The x86 guests got this cycle's speed work**; arm64 and riscv64 did not, so
  flat is expected there. A few small slips repeated across rounds and may be
  real: riscv64 7-Zip −3% on the M4, M4 arm64 Python `str` +7%, A10X riscv64
  `method` +8%.
- **Run-to-run spread**: the iPads repeated within about 1-3%. The iPhone heats
  up under sustained load and throttles, so each of its runs waited for the
  thermal state to return to nominal first; its figures are noisier (about ±5%).
- **Which 558**: the iPad figures were taken on the 558 candidate before its
  last two fixes (the arm64 memset fix and a zsh wait fix); the iPhone figures
  on the candidate with the memset fix. Neither fix touches the code these
  benchmarks spend their time in, but the shipped build itself was not re-measured.
- The kit is in the repo at `tests/bench-ab/`.
