# Native Python: what a trial showed

2026-12-22. CPython 3.14.11 built on the Mac as a native program (`python3`
in /AOK/native) and run in a Devuan arm64 root. Nothing is in the build yet.
The changes to CPython and the loader are in
[python_native_trial.patch](python_native_trial.patch); they are trial code.

**Verdict: practical.** It starts, runs `pip` against PyPI, runs commands with
`subprocess`, and several run at once. Not tried on a device.

## Speed

M5 Air, milliseconds, best of three. The guest's own is Python 3.13.5, so the
versions differ.

| | in the guest today | native | macOS |
| --- | --- | --- | --- |
| integer loop | 532 | 18 | 16 |
| objects, dict, sort | 230 | 11 | 10 |
| JSON round trip | 192 | 6.5 | 6.0 |
| regex | 76 | 3.0 | 2.4 |
| `python3 -c pass` | 193 | 11 | |

About 18 MB of memory for each running Python that has loaded asyncio.

## How it runs more than once

CPython is full of globals and uses threads itself, so the shells' answer
(every global thread-local) does not work. Instead Python is a loadable image,
and each running instance uses its own COPY of the file: dyld gives every copy
its own globals. A copy whose program has ended is used again after its
`__DATA` is put back to what it was when loaded. 40 runs in a row and 60 in
parallel (six at a time, four threads each) were all right, and ten
`kill -9`s of a threaded Python left the next one working.

On iOS each copy has to be a signed framework in the app. One is 13 MB, 5.4 MB
compressed; the standard library is 2.8 MB zipped. The number of copies is the
number of Pythons that can run at once: the trial had 8 and refused the ninth.

## What the shim needed

Forcing `kernel/native_libc.h` into every file gave 14 compile errors in all.
Changes that mattered:

- `sys.platform` is `linux`. As `darwin` the standard library looks for macOS
  proxy settings, and nothing agrees with `uname`. pip then finds no binary
  wheels that fit, which is right: there is no ELF loader here.
- `subprocess`: `fork_exec` is written over the shim's `posix_spawn`.
  `preexec_fn`, `user=` and `group=` are refused, `start_new_session` only
  makes a process group, and `cwd=` moves the whole program for a moment (the
  shim's spawn needs a chdir action).
- OpenSSL has to be built through the shim as well, or it reads the host's
  certificate files and sockets. 3.6.5 built with three name clashes to fix
  (`err_local`, `B0`, and `write` pasted into `PEM_ASN1_write`).
- `mmap` of a file for reading is a snapshot. Shared and writable is refused.

## Left to do for a real one

1. **A device.** The copies as signed frameworks, the shim's symbols exported
   from the app, and the privacy manifests and App Store patch CPython's own
   iOS build uses.
2. **Host calls still reaching the host**, from `tools/check-native-libc.py
   --report`: `rewinddir`, `sem_*`, `shm_*`, `getpriority`, `lockf`,
   `if_nameindex`, `proc_regionfilename`, `mach_vm_*` and a few dozen more.
   The trial switched many off in pyconfig.h.
3. **Libraries to build through the shim:** sqlite, ncurses and readline (the
   prompt has no history or editing without them), xz, zstd.
4. **`multiprocessing`** needs semaphores and shared memory. `os.fork` stays
   refused.
5. **A crash inside Python ends the app**, as in any native program, and
   Python makes that easier to reach: `ctypes.string_at(0)` does it. Leave
   ctypes out, or decide it is acceptable.
6. **Suspend.** Python cannot describe itself to a checkpoint, so a save is
   refused while one runs.
7. A running thread of a killed Python can still be in an image when it is
   handed out again. It did not go wrong in ten tries; it needs a real wait.

Packages with compiled parts (numpy) cannot be installed: iOS loads no
unsigned code. A distribution's Python remains the answer for those.

BeeWare's Python-Apple-support was the prompt for this. Its prebuilt framework
cannot be used, since it is bound to Apple's libc and would see the app's
sandbox. Its packaging of extension modules is a good model for item 1.
