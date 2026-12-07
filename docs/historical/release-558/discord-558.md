@everyone
**iSH-AOK build 558** — 199 commits since 557.

The x86 guests got a new engine room: every instruction is a gadget now, AVX through AVX-512 are advertised (glibc rates it x86-64-v4), and x86_64 runs about 4-5x faster. Plus a root with no distro at all, and RVA23 on riscv64.

**New**
• **Native mode** — a root made of iSH-AOK's own programs (zsh, ~140 commands, ssh, git, curl), nothing to download: pick **iSH-AOK Native** in Filesystems
• **x86_64 speed** — 7-Zip 165 → 817 on the M4 iPad, 69 → 211 on the 2017 A10X, 110 → 418 on an iPhone 12; Python 2-4x faster. i386 is 1.6-1.7x
• **AVX, AVX2, FMA, AVX-512** on both x86 guests; x87 exact to hardware
• **riscv64: RVA23 + the V vector unit** — Ubuntu 25.10 runs
• **Wayfire and Xfce desktops** — `setup-wayfire.sh`, `setup-xfce.sh`, `select-desktop.sh`
• **`git` works** (libgit2 built in; HTTPS clones)
• **The app in nine more languages**, and Chinese/Japanese input composes at the cursor
• Run a program from another root by path: `/AOK/roots/<name>/usr/bin/…`
• `who`, `users`, `last` — real login records

**Fixed**
• Native zsh crash from 557's crash reports — a blocked signal was delivered anyway
• `Argument list too long` at 128 KB — `execve` now takes 2 MB, as Linux
• systemd boots on Arch again; PI futexes; FUSE via `fsmount`
• Sockets: `accept` at the descriptor limit no longer drops the client or the app
• Provisioning gave new accounts a sudo they could not use — passwordless by default now

Sessions saved by 557 won't restore — finish anything that lives only in one first.
Known: ssh sessions drop when the screen idles (#631).
Full notes: https://github.com/emkey1/ish-AOK/releases/tag/builds/iSH-AOK_558
