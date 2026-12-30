# Keyboard shortcuts: every key combination the app and its tools answer to

Everything here needs a hardware keyboard. On an iPad, **hold Command** to see
the shortcuts that apply to whatever has focus: iPadOS lists them, and the list
changes as focus moves between a terminal, a file manager and MotePad.

One rule explains most of what follows. **Command belongs to the app; Control
and Option belong to Linux.** Command chords are app actions (zoom, find,
switch desktops) and never reach a program in the guest, so Command-C can never
turn into Control-C and interrupt something. Control and Option go to the
terminal, or to the Wayland desktop, as they would on a Linux machine.

In the tables, ⌘ is Command, ⌥ is Option, ⌃ is Control and ⇧ is Shift.

## Workspace: desktops and windows

These work anywhere in Workspace, whatever window has focus.

| Keys | Action |
|---|---|
| ⌘← / ⌘→ | previous / next desktop |
| ⌃⌥← / ⌃⌥→ | previous / next desktop |
| ⌃⌥1 … ⌃⌥9 | go to desktop 1 to 9 |
| ⌃Tab | next window on this desktop |
| ⌃⇧Tab | previous window on this desktop |
| ⌘+ (or ⌘=) / ⌘- / ⌘0 | larger / smaller / default text in the focused window |

Two exceptions:

- In a text view you are **editing** (MotePad, a prompt), ⌘← and ⌘→ move to the
  start and end of the line instead, as they do in every iPad text editor. ⌃⌥←
  and ⌃⌥→ still switch desktops there.
- Inside a **Wayland desktop** (from build 578, version 1.3.2), in a window or on its own Desktop, ⌃⌥ with an
  arrow or a digit goes to the Linux desktop and switches *its* desktops (see
  below). Outside it, the same keys switch Workspace's; ⌘← and ⌘→ do so from
  either. One habit, two levels.

In a Settings, Filesystems or Diagnostics window, ⌘+ and ⌘- scale that page's
text. Shown full screen instead — on an iPhone, or an iPad outside Workspace —
those pages follow the system's text size, Larger Text included, from 567.

## The terminal

The same keys in Workspace's terminal windows and in the full-screen terminal.

| Keys | Action |
|---|---|
| ⌘+ (or ⌘=) / ⌘- / ⌘0 | larger / smaller / default font |
| ⌘F | find in scrollback |
| ⌘G / ⌘⇧G | find next / previous |
| Esc | close the find bar (while it is open) |
| ⌘⇧K | clear the scrollback |
| ⌘B | file browser ([file-browser.md](file-browser.md)) |
| ⌘J | snippets ([snippets.md](snippets.md)) |
| ⌘S | save the session to disk ([suspend.md](suspend.md)) |
| ⌘, | Settings |
| ⌘⌥⇧1 … ⌘⌥⇧6 | switch to tty1 to tty6 |
| ⌘⌥⇧7 | switch back to the session shell |

Workspace's terminal window also has tabs:

| Keys | Action |
|---|---|
| ⌘T | new tab |
| ⌘W | close the tab |
| ⌘⇧] / ⌘⇧[ | next / previous tab (also ⌘} / ⌘{) |
| ⌘1 … ⌘9 | go to tab 1 to 9 |

### What the terminal sends to Linux

Control with a letter sends that control character (⌃C is interrupt, ⌃D end of
input, ⌃Z suspend, and so on). The arrows, Home, End, Page Up, Page Down,
Insert and F1 to F12 send the escape sequences an xterm sends, with any mix of
Shift, Option and Control encoded as xterm encodes it (⌃← is `ESC [1;5D`, ⌥F1
`ESC [1;3P`, ⌃⇧Page Up `ESC [5;6~`), so ⌃← and ⌃→ move by word in shells and
editors that expect them, and tmux and vim tell every combination apart (571;
before, some combinations sent nothing and ⌥F1 to ⌥F4 sent a sequence no
terminfo entry knows). In Workspace, ⌃⌥← and ⌃⌥→ switch desktops instead
(above); ⌃⌥↑ and ⌃⌥↓ still reach the program.

### Scrolling in full-screen programs

A swipe on the terminal scrolls back through what it printed, except in a
program that handles scrolling itself: one that turned on mouse reporting (vim
or tmux with the mouse on), or one on the alternate screen with the cursor keys
in application mode (less, man). There a swipe, a trackpad or a mouse wheel goes
to the program, as wheel reports naming the cell under your finger or as Up and
Down arrows, and the scrollback stays put until the program exits (571).

### Tapping in programs that use the mouse

A tap on the terminal brings up the on-screen keyboard. In a program that turned
on mouse reporting (htop, mc, vim with `mouse=a`) the tap is also a click, and
the keyboard can cover what you meant to click. **Settings → Keep Keyboard
Hidden** makes such a tap only a click: the keyboard stays down. Tap with two
fingers to bring it up. With a hardware keyboard the setting does nothing, since
there is no on-screen keyboard to keep away. Off by default; from Linux it is
`/proc/ish/defaults/keep_keyboard_hidden_in_mouse_mode` (571).

**Settings → External Keyboard** changes a few of these:

| Setting | Effect |
|---|---|
| Map Caps Lock: Control / Escape / None | Caps Lock acts as Control, or as Escape. Since iOS 13.4 the same can be done for every app in iOS Settings → General → Keyboard → Hardware Keyboard → Modifier Keys |
| Option → Meta | Option-letter sends Escape then the letter, which is what Emacs, readline (⌥B, ⌥F, ⌥D) and most terminal programs expect as Meta. Off, Option types the accented characters it types everywhere else |
| Backtick → Escape | the ` key sends Escape, for keyboards without one |
| Send ctrl-space to terminal | ⌃Space reaches the terminal (Emacs's set-mark) instead of switching keyboard layouts |
| Extra keys: Hide with external keyboard | hides the key row above the keyboard; ⌘, still opens Settings |

The key row above the on-screen keyboard is configurable too: see
[keyboard-toolbar.md](keyboard-toolbar.md).

### Input methods: Chinese, Japanese, Korean

*This needs build 558 (version 1.3) or later.*

The terminal takes typing through an input method — Pinyin and the other
Chinese keyboards, Japanese — on the on-screen keyboard and on a hardware
keyboard. The text being composed is drawn underlined at the cursor,
in the terminal's font, and nothing reaches Linux until a candidate is chosen
(or Return commits the letters as typed); with a hardware keyboard the
candidate window opens next to it. While something is being composed, the
arrows, Tab, Esc and Return belong to the input method; ⌘ and ⌃ chords still
reach the app and the terminal. The Korean keyboard composes differently: it
types each jamo and then replaces it (Backspace, then the combined syllable),
so the line editor sees the syllable being built; shells and editors end up
with the right text. Wide characters take two cells, as in every Linux
terminal. To have programs answer in your language too, see
[roots.md](roots.md#your-own-language-setup-localesh).

## MotePad (the Workspace editor)

| Keys | Action |
|---|---|
| ⌘N | new |
| ⌘O | open |
| ⌘S | save |
| ⌘⇧S | save as |
| ⌘P | print |
| ⌘⇧P | page setup |
| ⌘W | close |
| ⌘Q | quit MotePad |
| ⌘F | find |
| ⌘G | find next |
| ⌘⇧F | replace |
| ⌘L | go to line |
| ⌘D | insert the date and time |
| ⌘⌥W | word wrap on / off |
| ⌘T | fonts |
| ⌘⌥S | status bar on / off |
| ⌘⌥L | line numbers on / off |
| ⌘? | MotePad help |
| ⌘Z / ⌘⇧Z, ⌘X / ⌘C / ⌘V, ⌘A | undo / redo, cut / copy / paste, select all |
| ⌃⌥F / ⌃⌥E / ⌃⌥O / ⌃⌥V / ⌃⌥H | open the File / Edit / Format / View / Help menu |

## motepad (the terminal editor)

*The keys as listed are those of build 579 (version 1.3.3) and later.*

The terminal half of MotePad uses Control keys, since Command never reaches a
program in the terminal ([motepad.md](motepad.md)):

| Keys | Action |
|---|---|
| ⌃S | save |
| ⌃Z / ⌃Y | undo / redo |
| ⇧ with the arrows, Home or End | select; or ⌃T and then the plain arrows |
| ⌃X / ⌃C / ⌃V | cut / copy / paste, with the device's clipboard; without a selection, the line |
| ⌃Q | quit; with unsaved changes the first press asks, the second discards |
| ⌃F | find (forward from the cursor, wrapping) |
| ⌃G | go to line |
| ⌃K | cut the current line |
| ⌃← / ⌃→ | a word back / forward |
| ⌃A, Home / ⌃E, End | start / end of line |
| Esc | end a selection, or cancel a prompt |

## File manager

| Keys | Action |
|---|---|
| ⌘↑ | enclosing folder |
| ⌘[ / ⌘] | back / forward |
| ⌘⇧. | show / hide hidden files |
| ⌘R | refresh |
| ⌘N | new file manager window here |

## Image viewer

| Keys | Action |
|---|---|
| ← / → | previous / next image in the folder |

## LLM Chat

| Keys | Action |
|---|---|
| Return | send the prompt |
| ⇧Return | new line in the prompt |

## The Wayland desktop

A Wayland desktop window passes every key to Linux except Command chords, so
labwc and the programs on it get Control, Option (as Alt) and Shift as they
would on a PC. The window's own key row has a ❖ key for Super, which a Mac
keyboard has no key for.

Any keyboard layout works (from build 566, version 1.3): the desktop gets the character a key types, not
where the key is, so a Danish keyboard's æ, ø and å, accented letters and other
scripts all arrive as typed. The symbols other layouts put on Option, such as a
Danish keyboard's { (⌥8), @ and $, arrive as those symbols, not as Alt
shortcuts. Option stays Alt for everything else, and is always Alt when
**Option → Meta** (in External Keyboard settings) is on.

⌘+ (or ⌘=), ⌘- and ⌘0 are the one exception: they are passed on as ⌃+, ⌃- and
⌃0, the zoom keys of foot and most Linux programs. No other Command chord is
translated, so ⌘C stays copy and never becomes ⌃C.

These are labwc's keys as `start-wayland.sh` sets them up (in
`~/.config/labwc/rc.xml`, yours to change). Alt is Option:

| Keys | Action |
|---|---|
| ⌥Return | new terminal (foot) |
| ⌥Tab | next window |
| ⌥⇧Q | close the window |
| ⌥ and a drag inside a window | move the window |
| ⌥⇧D | application launcher |
| ⌃⌥← / ⌃⌥→ | previous / next desktop (four, wrapping) |
| ⌃⌥⇧← / ⌃⌥⇧→ | move the window to the previous / next desktop |
| ⌃⌥1 … ⌃⌥4 | go to desktop 1 to 4 |
| ⌥⇧R | reload labwc's configuration |
| ⌥⇧E | leave the desktop |

The other desktops `select-desktop.sh` offers keep the same Alt keys, with
small differences. **Wayfire** (`~/.config/wayfire.ini`) has ⌥Return, ⌥Tab
(⌥⇧Tab goes back), ⌥⇧Q, ⌥⇧D, ⌥⇧E and the ⌃⌥ arrows, but no ⌃⌥ digits and no
⌥⇧R; it adds ⌥⇧W for expo (every desktop at once), ⌃⌥ with a drag to turn the
desktop cube, and ⌥ with a right drag to resize a window.
**Xfce** runs labwc with its own config (`~/.config/xfce4/labwc/rc.xml`): the
table above less the ⌃⌥ digits and ⌥⇧R.

In foot, the terminal, ⌃⇧C and ⌃⇧V copy and paste, as foot does everywhere.

## Programs with their own keys

- **ktop** — `P` `M` `T` `N` sort, `k` sends a signal, `q` quits: the full
  table is in [ktop.md](ktop.md).
- **vi** (Nextvi), **hx** (Helix) and the distro's own editors and pagers keep
  their usual keys; nothing in the app changes them, apart from the terminal
  options above (Option → Meta, Caps Lock).
