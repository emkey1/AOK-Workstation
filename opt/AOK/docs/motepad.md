# motepad: a text editor that does not ask you to learn it first

```sh
/AOK/native/motepad notes.txt
```

To type plain `motepad`, run `sh /AOK/tools/native-links.sh` once per root — it
links the standalone native programs as well as SmallCLUE's applets, so
`motepad` lands in `/usr/local/native-bin` and `/usr/local/bin` along with
`zsh` (and `bash`, in a build configured with `-Dnative_bash=enabled` — not the
default since 556). The provisioning scripts run it for you. See
[native-setup.md](native-setup.md). The rest of this page writes it bare on the
assumption you have.

`motepad` is the terminal half of Workspace's MotePad editor, and it is
deliberately **modeless**. MotePad is a plain editor with a line-number gutter,
and a terminal counterpart that made you learn vi before you could type a
sentence would not have been the same program. Here you type and the characters
appear; the commands are control keys. If you *want* a modal editor, Nextvi is
already in the app as `vi` — see [native-programs.md](native-programs.md).

It is a [native program](native-programs.md), which has two consequences worth
knowing. There is nothing to install, and it costs the same under an i386 root
as under an arm64 one, because it is host code with no guest image to translate.
And unlike `bash` or `zsh` it has **no build switch** — it is a single C file
with no dependency beyond the native-libc shim, so it is in every build rather
than being something you have to check for.

## Keys

*The keys as listed are those of build 579 (version 1.3.3) and later.*

| key | what it does |
|---|---|
| `Ctrl-S` | save; without a filename it asks for one |
| `Ctrl-Q` | quit — with unsaved changes the first press asks, the second discards |
| `Ctrl-Z`, `Ctrl-Y` | undo, redo |
| Shift and the arrows, Home or End | select |
| `Ctrl-T` (or `Ctrl-Space`) | start selecting with the plain arrows; again, or Esc, to stop |
| `Ctrl-X`, `Ctrl-C`, `Ctrl-V` | cut, copy, paste; with nothing selected, cut and copy take the line |
| `Ctrl-K` | cut the current line; several in a row are pasted back together |
| `Ctrl-F` | find; searches forward from the cursor and wraps to the top. Enter alone repeats the last one |
| `Ctrl-G` | go to line |
| `Ctrl-A`, Home | start of line |
| `Ctrl-E`, End | end of line |
| arrows, PgUp, PgDn | move; `Ctrl` with Left or Right goes a word at a time, with Home or End to the ends of the file |
| Backspace, Del | delete before the cursor / at it, or the selection |
| Enter, Tab | insert a newline, insert a literal tab |
| Esc | end a selection, or cancel a prompt |

Undo takes back a word of typing at a time, and a run of Backspace or Del at
once. It goes back to how the file was opened, saves in between included, up to
64 MB of changes.

**The clipboard** is the device's: what you cut or copy can be pasted in another
app, and the other way round (iOS may ask before letting AOK-Workstation read
what another app copied). It goes through `/dev/clipboard`; where there is none,
in the command-line build, motepad keeps the text itself while it runs.
`MOTEPAD_CLIPBOARD=` (empty) in the environment asks for that everywhere, and
`MOTEPAD_CLIPBOARD=file` uses a file instead. Text pasted by the terminal itself
(⌘V, or the toolbar) comes in whole too, as one undo.

Any key other than `Ctrl-Q` clears a pending quit confirmation, so a stray
`Ctrl-Q` followed by more typing cannot throw the buffer away several minutes
later.

Control characters that are not in that table are dropped rather than inserted.
That matters more than it sounds: a terminal delivers a mouse report or an
unrecognised function key as an escape sequence, and an editor that took those
literally would quietly write them into your file.

## Under Workspace, the file goes to the applet

If the session is hosted by [Workspace](workspace.md), `motepad file` does not
open an editor in the terminal — it hands the file to the GUI MotePad applet and
returns, telling you that is what happened:

```sh
motepad notes.txt
# motepad: opened /root/notes.txt in the Workspace applet (-t edits here instead)

motepad -t notes.txt      # edit in the terminal regardless (--terminal too)
```

It works that out by reading `/proc/ish/workspace` (see
[workspace.md](workspace.md)) and resolving your path to an absolute one first,
because the app does not share your working directory. Outside Workspace — a
plain terminal session, or the command-line build — that file says `hosted=0`
and `motepad` simply edits in the terminal. You do not need `-t` for the
ordinary case; it exists for when you are *in* Workspace and want the terminal
editor anyway.

`motepad` with no filename starts an empty buffer, and a filename that does not
exist is how you create one, the way every editor does. A path that exists but
cannot be read is an error rather than a new empty file, so you are never
offered the chance to overwrite something you could not see.

## Saving, and what it changes

The text is first written in full to `<file>.motepad.tmp` beside the file, which
then takes the file's name, so an interrupted or failed write cannot leave you
with half a file. The new file has the old one's permissions and owner. Where
that swap would lose something, because the file has other names (hard links),
attributes such as an ACL, an owner you may not give files to, or a directory you
may not write in, the file itself is written over instead. A symlink stays one:
the file it leads to is what is saved.

- **A file changed by something else** while you had it open is not written over
  at once: the first `Ctrl-S` says so, a second one straight after it goes ahead.
- **Line ends are kept.** A file whose lines all end in CR LF is saved that way,
  new lines included. In one that mixes them a CR shows as `^M` and stays.
- **A file without a newline at its end** is saved without one.
- **If the terminal goes away**, or motepad is told to end, text that was not
  saved goes to `<file>.motepad.save` (`motepad.save` for one with no name), and
  the next `motepad` on that file tells you.

## What it does not do

- **No mouse.** Selecting is done with the keys above; dragging over the text
  selects in the terminal, as it does everywhere.
- **No line wrapping.** A long line runs off the right edge and follows the
  cursor.
- **Joined emoji** (a family, a flag, one with a skin tone) are drawn and counted
  as their parts, which some terminals put together, so on such a line the cursor
  can sit a few cells off. Double-width characters and combining accents are
  placed right.
- **It is a text editor**, not a binary or hex one.

## When it behaves oddly

`motepad` refuses to run when stdin or stdout is not a terminal, rather than
scribbling escape sequences into a pipe:

```
motepad: not a terminal (use the Workspace applet, or redirect nothing)
```

If the *editing* seems wrong — characters landing in the wrong place, a save
producing something unexpected — there is a check that removes the terminal from
the question entirely:

```sh
motepad --selftest
# selftest: lines=2 save=ok (wrote ..., then removed) l1="hello" l2="world"
```

It drives insert, newline, backspace, delete, undo, redo and the save with no tty
involved. `l1` and `l2` are what the document model ended up holding; `save=`
is whether the write-and-rename went through *and* the file read back as the
document. If those are right and interactive editing still misbehaves, the
problem is in the terminal path rather than in the editor — which is exactly
the distinction that is hard to make by eye.

The save half needs somewhere to write, and no root is obliged to have any
particular directory — an earlier version hardcoded `/realmnt`, a development
mount, and so reported `save=FAILED` on every root without one for an editor
that was perfectly healthy. It now takes the first of `$TMPDIR`, `/tmp`,
`/var/tmp` and the current directory that it can actually create in, makes a
private directory there, and removes it again on the way out — the check leaves
nothing behind. Pass a path to override it (`motepad --selftest ~/mp.txt`); a
path you name is yours, and is left in place to look at.

The three answers are meant to be told apart, by eye and by exit status:

| `save=` | exit | means |
| --- | --- | --- |
| `ok` | 0 | the document saved and read back correctly |
| `FAILED` | 1 | the save path is broken — as is a wrong `l1`/`l2` |
| `skipped` | 3 | nothing was writable, so the save was never exercised |

`skipped` is a fact about the root, not about the editor: the `l1`/`l2` half of
the line is still the answer you came for.
