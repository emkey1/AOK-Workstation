# Release Notes Since `builds/iSH-AOK_582`

## New

- **A filesystem that crashes the app at every launch no longer locks you out.** When
  AOK-Workstation closes before it finishes starting twice in a row, the next launch starts in
  Recovery Mode, without starting the filesystem, and says so. From there you can choose
  another filesystem, change the launch command, or look at Diagnostics, then tap Exit.
  Before, the way out was Recovery Mode in the iOS Settings app, which few knew was there.
- **iTerm2's inline images show without asking.** Images from `imgcat` or `chafa -f iterm`
  used to wait behind an Allow or Block question each time. File transfers sent the same
  way are refused, with a notice. See `/AOK/docs/terminal-images.md`.
