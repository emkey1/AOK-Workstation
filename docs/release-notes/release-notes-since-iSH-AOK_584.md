# Release Notes Since `builds/iSH-AOK_583`

## Fixed

- **Unmounting while something looks a file up no longer ends the app.** `umount -l`, moving
  a mount, or `pivot_root`, at the same moment as another process opened or looked at a file
  there, could take the whole app down. Rare, and in 583 and earlier builds.
- **The `pivot_root` command works in a shell script.** It moves every process that was at
  the old root, as Linux does, so the script is at the new root afterwards and can unmount
  the old one. Before, only the command itself moved.
