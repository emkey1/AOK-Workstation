**iSH-AOK 557 → 558: 7-Zip** — `7z b 1 -mmt1 -md22`, single-thread MIPS, higher is better
```
Device         Guest      557   558  Change
M4 iPad Pro    x86_64     165   817   4.95x
M4 iPad Pro    i386       349   599   1.72x
M4 iPad Pro    arm64      997   979   0.98x
M4 iPad Pro    riscv64    913   886   0.97x

A10X iPad Pro  x86_64      69   211   3.07x
A10X iPad Pro  i386       119   187   1.57x
A10X iPad Pro  arm64      318   323   1.02x
A10X iPad Pro  riscv64    290   288   0.99x

iPhone 12      x86_64     110   418   3.80x
iPhone 12      i386       220   341   1.55x
iPhone 12      arm64      529   514   0.97x
iPhone 12      riscv64    501   496   0.99x
```
x86_64 is 3-5x faster and i386 about 1.6-1.7x; arm64 and riscv64 are unchanged. Apps were alternated on each device, medians of 2-3 runs. Compare builds within a row: each device's roots carry different 7-Zip versions.
