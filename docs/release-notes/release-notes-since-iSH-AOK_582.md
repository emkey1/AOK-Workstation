# Release Notes Since `builds/iSH-AOK_581`

## Fixed

- **What you compile in native mode runs.** `gcc hello.c -o hello && ./hello` in your home
  said "no such file or directory": `gcc` comes from the companion filesystem, and the
  program it made needs that filesystem's loader. It runs inside the companion now, as
  `gcc` did, and so does a script whose `#!` line names something only the companion has,
  such as `/usr/bin/python3`. In a folder the two do not share, `/opt` or `/root`, a program
  runs with the companion's libraries, and a script still does not run.
  - In 581, `/AOK/roots/Devuan/usr/bin/env ./hello` does it.
  - `gcc` called by its whole path, `/AOK/roots/Devuan/usr/bin/gcc`, finds its own parts.
- **Compressed memory no longer moves the same memory in and out all day.** An A10X iPad put
  away 4.5 GB in nine hours, and 89% of it came back. Memory that is wanted again within
  half a minute now has to lie unused for longer before it goes the next time. With a QEMU
  machine doing a little work every 20 seconds, four minutes put away 12 MB where build 581's
  code put away 190, and as much stayed compressed. Off the screen,
  and when iOS says memory is low, everything unused still goes at once.
- **The kernel's log no longer fills with "came straight back"**, twice a minute. It says so
  once; `/proc/ish/swap` counts how often, and has a new line, `back_too_soon`.
