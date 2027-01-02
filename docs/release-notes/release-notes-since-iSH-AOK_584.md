# Release Notes Since `builds/iSH-AOK_583`

## New

- **Browsers need much less memory.** AOK-Workstation kept its translation of every piece of
  code a program had run until that program had been idle for a minute, and a browser never
  is. LibreWolf with one page open needed 2.6 GB, more than half of it translations it would
  not use again. They are now kept to a sixteenth of the device's memory, and what is in use
  stays, so a page opens about as fast as before. `/proc/ish/jit_idle` shows and sets the
  limit. Each translation also takes about a quarter less memory, in every program.
- **Programs that run the same code share its translation.** Each used to have its own, as
  if every program had its own copy of every library. A program and those it starts now use
  one. LibreWolf going through five pages had up to 970 MB of translations and now has 540,
  and the whole app needs about 400 MB less at its highest. Starting a program from a shell
  script is a little quicker too. A program that changes its code, or whose file changes, is
  on its own from then on.
- **Shell scripts that start many programs run two to three times as fast.** Programs
  started separately now share the translation of their libraries too, because a library has
  one address in every program until AOK-Workstation restarts, as on macOS and Windows. A
  script of short commands took 1.06 seconds in Devuan (arm64) and now takes 0.41; the same
  in Devuan (amd64) took 2.26 and now takes 0.64. A browser is many programs, and LibreWolf
  needs about 300 MB less at its highest. It does mean a program can tell where
  another's libraries are, which makes some memory-corruption bugs easier to exploit.
  Everything else still moves each time, set-user-ID programs such as `sudo` are left out,
  and Settings > Translated Code > Same Address for Each Library turns it off.
- **Each thread takes 143 KB less of the app's memory.** A thread kept its own copy of every
  variable of the built-in shells and tools, used or not. It now has only the parts it
  changes. A browser has some 250 threads, so for it that is about 35 MB.
- **`ktop` shows how much swap is really on storage.** Memory AOK-Workstation compresses
  counts as swap in use, as on Linux, so the `Swp` bar could be a third full and red with
  nothing written to the device. It is now blue for what is held compressed and red for what
  is on storage, and says both. The swap guide explains the figures.
- **The page tables take two fifths less memory.** AOK-Workstation keeps a record of each
  4 KB a program has mapped, used or not. LibreWolf's came to 73 MB and are now 42. It also
  makes starting a subshell a little quicker.

## Fixed

- **The built-in `top` cuts long command lines at the edge of the screen.** They wrapped over
  several rows, and a few of them pushed the busiest processes off the top. A cut line ends
  in `+`, and `top -b` still shows commands whole.
- **Unmounting while something looks a file up no longer ends the app.** `umount -l`, moving
  a mount, or `pivot_root`, at the same moment as another process opened or looked at a file
  there, could take the whole app down. Rare, and in 583 and earlier builds.
- **The `pivot_root` command works in a shell script.** It moves every process that was at
  the old root, as Linux does, so the script is at the new root afterwards and can unmount
  the old one. Before, only the command itself moved.
- **A failed `read` no longer loses what was in a pipe or socket.** Reading into memory that
  is not there left the data to be read again, except when the memory was a file's mapping
  past the file's end, or only part of a packet fitted. And a pipe with nothing in it is now
  waited for, or says that it is empty or at its end, before the memory is looked at.
- **Saving a session no longer makes the app larger.** As the app left the screen, the save
  brought back every page that compressed memory or swap had put away, and gave real memory
  to everything programs had mapped and never used. It reads what is there and leaves it so.
- **A restored session keeps memory a program had made unreadable for the moment.** Programs
  that take a page's protection away and give it back later found zeros there after a restore.
- **Compressed memory and swap take more.** What a program once shared with one it started,
  its own copies of its libraries' data, and partly used 16 KB blocks used to stay in memory
  whatever happened. In LibreWolf that was 74 MB on top of 460.
- **Idle memory is compressed sooner as the app leaves the screen.** When what had just been
  in use was wanted back at once, compression stopped for ten seconds, and iOS may not give
  the app that long. Off the screen it is now two.
