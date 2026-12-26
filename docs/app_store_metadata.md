# App Store metadata

Draft copy for the App Store Connect fields, with Apple's limits noted. Written
2026-11-14.

**Live on App Store Connect since 2026-11-24** (sent through the API from this
file, en-US, version 1.3; build 567 attached since 2026-11-27, in place of 566): the name, subtitle,
promotional text, keywords, description, privacy policy URL and both screenshot
sets -- four each (terminal, Workspace, Files, LLM Chat). The Wayland desktop
shot was taken out of both: the desktop runs on a companion Devuan filesystem,
and the listing does not point at other distributions. The files stay in
`build/app-store-screenshots/`. The support URL there is still the repository's home page, not `/issues`.
Edit here first, then send, so the two stay the same. The revised subtitle, promotional
text, keywords and description were sent the same day, after the user read them.

**Also set 2026-11-24, at the user's word:** categories Developer Tools
(primary) and Utilities; the age-rating questionnaire, every content question
"none" and unrestricted web access "yes" -- 16+ on Apple's current tiers (the
API's old-scale field reports it as SEVENTEEN_PLUS); price Free, base territory
USA; available in 174 of 175 territories and new ones automatically, **France
left out** -- by choice since 2026-11-26: no ANSSI declaration will be filed
(assessment item 7); copyright
`2026 Mike Miller`. Content rights set 2026-11-25, at the user's word: "Yes,
it contains, shows or accesses third-party content" (`USES_THIRD_PARTY_CONTENT`)
-- the browser, curl and the AI chat reach sites the user picks, the catalogue
offers others' distributions, and the binary carries open-source code, whose
notices are on the app's Licences screen. **Still for the user, on the
website:** the App Privacy label ("Data Not Collected") and EU trader status. The App
Review notes (docs/app_store_review_notes.md, 3,174 characters) were sent too.
**Submitted for review 2026-11-27:** version 1.3, build 567; App Store Connect
reads WAITING_FOR_REVIEW. Build 567 is attached. Its encryption answer is NO
(`ITSAppUsesNonExemptEncryption`, decided 2026-11-26: the encryption is exempt
from export documentation, and France stays off), which the assessment's
"Export compliance" explains. Everything here is a starting point to edit, not something to paste
unread -- marketing copy is the author's voice, not a generated one.

**Renamed 2026-11-26: the app is AOK-Workstation.** The user moved off
"AOK-iSH" so that the store name no longer carries "iSH" (see the assessment's
"Name and branding"). The name, the description and the review notes were sent
to App Store Connect again the same day, at the user's word; the live text was
checked first and differed from this file only in the name. The privacy and
accessibility pages were republished too. So were the five screenshots that showed the
old name (the iPad `uname -a` line, both Workspace shots, both Files shots),
retaken the same way and put in the same places; the old files are in
`build/app-store-screenshots/old-aok-ish/`. TestFlight's beta app description
and beta review notes, which still said "iSH-Shell" and named distributions,
were rewritten and sent the same day, after the user read them. The description keeps "a fork of
the iSH project": stating where the app came from is how people who search for
iSH find it, and it puts no one else's name in the name or the keywords.

---

## Name (30 characters)

```
AOK-Workstation
```

15 characters. On the Home Screen the app is "Workstation"
(`CFBundleDisplayName`), because about 12 characters fit under an icon. Store
names must be unique and Home Screen names need not be. Searched on 2026-11-26:
no app in the US store (iPhone, iPad or Mac) is called "AOK-Workstation". An
iPhone app by Locstatt is called "Workstation", which does not stop us using
that as the Home Screen name.

## Subtitle (30 characters)

```
A Unix-style shell on device
```
28 characters. Revised 2026-11-24: not "Linux", which is the kernel, and AOK-Workstation
runs no Linux kernel -- it implements a useful subset of its interface.

## Promotional text (170 characters, changeable without a review)

```
A shell and about 140 commands built into the app, ssh and git among them, and a
windowed Workspace with a file manager, an editor and media tools.
```
147 characters. Changed on 1.3.2, the version on sale, on 2026-12-26: the AI chat is
optional and off by default, and is played down (issue #693). This field can be changed between releases without review, so
it is the right place for whatever the current release added.

## Keywords (100 characters, comma-separated, no spaces after commas)

```
shell,terminal,ssh,sftp,git,zsh,command,cli,unix,linux,developer,console,coreutils,posix
```

Revised 2026-11-24: no distribution names (`alpine`, `devuan` are gone) and no
`emulator` -- the listing leads with the native root and does not point at
other distributions. `linux` stays as a search term only: keywords are not
shown, and the description says plainly that no Linux kernel runs. `unix`,
`linux` and `git` are other people's names; 2.3.7 is where an objection would
come from, and they are the ones to drop if Apple raises it.

## Description (4000 characters)

```
AOK-Workstation puts a Unix-style command line on your iPhone or iPad.

Open it and you have a shell and about 140 everyday commands -- ssh, scp, sftp,
git, curl, editors and most of coreutils -- compiled into the app itself, so
they run at full speed and there is nothing to download. Nothing leaves your
device unless you send it.

HOW IT WORKS

AOK-Workstation is not a remote terminal and not a virtual machine. It implements a
useful subset of the Linux system interface -- processes, files, pipes,
signals, terminals and networking -- inside the app, so familiar command-line
tools behave the way you expect.

A WORKSPACE, NOT JUST A TERMINAL

Arrange windows on desktops of their own: terminals with tabs, a file manager,
the MotePad editor, a web browser, music and video players, an image viewer, a
Markdown reader and a system monitor, all working on the same files.

CONVERT VIDEO AND AUDIO

The Media Converter re-encodes video on the hardware encoder the Camera app
uses, and converts audio to AAC, ALAC or WAV with the system's own codecs, from
Photos, the Files app or the app's own folders.

BUILT FOR REAL USE

- Files app integration, so your files are a location in Files
- A built-in ssh server, so you can work from your computer
- Apple Shortcuts actions, including a headless Run Command
- Images drawn in the terminal with kitty's graphics protocol
- Suspend to disk: processes, open files and terminals survive the app being
  killed
- On iPhone, an external display shows the terminal full size while the phone
  keeps the keyboard

IN YOUR LANGUAGE

The app speaks English, Simplified and Traditional Chinese, Japanese, Korean,
Spanish, French, German, Brazilian Portuguese and Russian, and the terminal
takes Chinese, Japanese and Korean input.

OPTIONAL AI CHAT

Off until you turn it on. It can run on-device with Apple's Foundation Models,
or with a provider you set up, and it asks before the first message of a chat
leaves the device.

PRIVACY

AOK-Workstation collects nothing. There is no account, no analytics, no advertising and
no tracking of any kind. What your programs send is your business, and we never
see it.

AOK-Workstation is open source, a fork of the iSH project, and is developed in the open
at github.com/emkey1/AOK-Workstation.
```

**Not sent yet:** the AI chat's shorter section (2026-12-26, issue #693). A
description changes only with a new version, so it goes in with the next one;
1.3.2 has the longer text.

About 2,300 characters, inside the 4,000 limit. The lines are wrapped here for
reading only: the App Store keeps line breaks, so join each paragraph (and each
list item) into one line before it goes into App Store Connect.

Revised 2026-11-24 at the user's word, after a first version had been sent:

- It leads with what ships -- the native root and the commands built into the
  app -- and does not spotlight other Linux distributions: no apk or apt, no
  Alpine or Devuan, no guest architectures, and no desktop or FUSE, which need
  a distribution.
- It does not claim to be Linux, which is the kernel. AOK-Workstation runs no Linux
  kernel; it implements a useful subset of its interface, and says so.
- It does not mention jailbreaking, even to deny it: App Review has rejected
  metadata for the word alone, and "built into the app" already says it.
- It promises no performance beyond the native commands', and carries no
  TestFlight link.

1.3 (567) went to review with the `ish-AOK` forms of the four URLs below and
of the description's last line, from before the repository was renamed on
2026-11-27. They still work: GitHub redirects the repository, and
`emkey1/emkey1.github.io` forwards the old Pages paths. Enter these forms with
the next version.

## What's New in 1.3.2 (4000 characters)

Written 2026-12-24 for build 578, the build 1.3.2 is to ship with. It covers 574
to 578: everything since 1.3.1 (573). **Sent 2026-12-24**, after the user read it.
Plain ASCII, for the reason given under 1.3.1.

Left out, because each needs a distribution or a guest architecture the listing
does not mention: the Wayland desktop and its Workspace Desktop, the on-screen
gamepad and tilt steering, the GPU fixes, Wine and /dev/ntsync, the faster x86
programs, Firefox, `apt` in native mode, and halt and shutdown under sysvinit.

```
Thank you for using AOK-Workstation. New in this update:

- Notifications from the shell: /AOK/tools/notify.sh "make finished" posts an iOS notification, with no JSON to write. Options add a title, sound, delay, repeat, link, image and buttons.
- Resuming a session brings back more: programs that share memory still share it, folders you mounted are mounted again, and a program running in a chroot stays in it.
- Saved sessions take less space when programs hold memory they have not used.
- Many system calls now follow the Linux kernel's own rules more closely.

Fixed:
- The System Console no longer stops taking typing after some launches.
- iOS should no longer close the app in the background while a file is being renamed or deleted.
- A folder mounted from Files can be written by your own user, not only root, and git works there.
- ping gets its replies.
- In sh, exec replaces the shell and keeps its process ID, so pid files and supervisors follow the right program.
- Output left behind by a program that was stopped no longer turns up in the next one's.
- Reading a file in /AOK from a shell script no longer waits for ever.

Sessions suspended by 1.3.1 won't restore; the app starts fresh.
```

## What's New in 1.3.1 (4000 characters)

Redrafted 2026-12-12 for 573, which replaces 572 as 1.3.1's build, so it
covers 568 to 573: everything since 1.3 (567). The 2026-11-29 draft covered 568
only, the 2026-12-07 one 568 to 571, the 2026-12-09 one 568 to 572. **Not sent**; show it to the user first. It goes on the 1.3.1 version in
App Store Connect, beside the three tips that version submits. Plain text, as
the field shows no Markdown.

Plain ASCII on purpose. On 2026-12-07 TestFlight's What to Test refused 571's
first note with "You have one or more errors on this page" and an empty
bullet, naming nothing. That note had `>` ("Settings > ..."), a quoted
`echo '{"title":...}'` example, `☰`, `•` bullets and an en dash; which of them
App Store Connect refused is not known, so this text has none of them.

Left out: the faster arm64 programs and the Wayland keys on a Mac, which need a
distribution, and 569's refusal of port 62078 in App Store builds. The user
decides whether that last one belongs here.

```
Thank you for using AOK-Workstation. New in this update:

- Sound: programs can play and record through /dev/snd, and read the microphone from /dev/mic. iOS asks for permission the first time.
- Notifications: a program can post an iOS notification by writing JSON to /dev/notification, with buttons, an image, its own sound, a link, a time to deliver it, and a way to clear them all. Notify When Done, in a terminal's menu, sends one when its command finishes.
- Workspace: new Sound and Notifications applets.
- Keep Keyboard Hidden, in Settings: in programs that use the mouse, a tap is only a click. A two-finger tap brings the keyboard up.
- Shift, Option and Control with the arrows, Home, End, Page Up/Down and F1-F12 send what an xterm sends.
- A swipe scrolls less, man and programs that use the mouse, instead of the terminal's history.
- LLM Chat: Choose Model lists every model a server offers, with a search, and a Free filter where the server marks free models. A reply is saved while it arrives.
- Leave a Tip, in Settings, if you would like to support development. A tip unlocks nothing; every feature stays free.
- arm64 programs built for newer CPUs, such as Google's Antigravity CLI and programs built with return-address signing, no longer stop with Illegal instruction or a segmentation fault.
- Many system calls now follow the Linux kernel's own rules for permissions, limits and namespaces more closely.

Fixed:
- Tapping the terminal no longer puts the keyboard away.
- iPhone: the Create Your Account question at first launch shows its Create button.
- iPad: Suspend and Exit no longer crashes the app after the session is saved.
- A crash when the keyboard moved, on iPads with a hardware keyboard, should be gone.
- The Workstation location in Files no longer crashes on a folder holding a link to a root, and New Folder works at the top of a root.
- A long reply in LLM Chat no longer uses up memory.
- git add no longer hangs in a folder mounted with mount -t ios.
- /dev/clipboard returns all of a text with accents, CJK characters or emoji, not just its beginning.
- A failed filesystem import or export no longer leaks memory.
- Dragging a Workspace shortcut below the last row puts it at the end.

Sessions suspended by 1.3 won't restore; the app starts fresh.
```

## TestFlight What to Test, 574 (4000 characters)

Written 2026-12-15 for build 574. Plain ASCII, for the same reason. If 574
becomes 1.3.1's build, What's New above wants one more line under Fixed: "The
System Console no longer stops taking typing after some launches."

```
Build 574. One fix since 573:

- A System Console that showed its login prompt and took no typing, after some launches, until the app was started again. If a terminal ever stops taking typing while the rest of the app works, please send feedback saying which terminal it was.

Sessions saved by 573 won't restore; the app starts fresh.
```

## TestFlight What to Test, 573 (4000 characters)

Written 2026-12-12 for build 573. Plain ASCII, for the same reason.

```
Build 573. New since 572:

- Notifications: /dev/notification takes buttons (up to 10, each can open a link), an image from an https URL or base64, your own sound file (CAF, AIFF or WAV), a link opened on tap, a subtitle, a thread, a time to deliver it (at) and repeating. {"clear":true} removes them all and resets the badge. A pretty-printed JSON file can be piped in with cat. See /AOK/docs/notifications.md.
- arm64: programs built for Armv8.3 or later with return-address signing (as Debian, Ubuntu and Fedora build) no longer die of a segmentation fault at their first function return. Armv8.4's LDAPUR and STLUR run; /proc/cpuinfo lists ilrcpc.

Sessions saved by 572 won't restore; the app starts fresh.
```

## TestFlight What to Test, 572 (4000 characters)

Written 2026-12-09 for build 572. Plain ASCII, for the same reason.

```
Build 572. New since 571:

- arm64 programs built for newer CPUs, such as Google's Antigravity CLI (agy), no longer stop with Illegal instruction. /proc/cpuinfo now lists lrcpc.
- About thirty system calls now follow the Linux kernel's own rules more closely: file permissions, memory, signals, namespaces, SysV IPC and sockets. Please tell us if a program that worked in 571 now gets an error it did not.

Fixed:
- The Workstation location in Files no longer crashes on a folder holding a link to a root, and New Folder works at the top of a root.

Sessions saved by 571 won't restore; the app starts fresh.
```

## TestFlight What to Test, 571 (4000 characters)

Given to the user 2026-12-07 for build 571, after the first version was refused
(above). Plain ASCII, for the same reason.

```
Build 571. New since 570:

- Sound: programs can play and record through /dev/snd, and read the microphone from /dev/mic. iOS asks for permission the first time.
- Notifications: write one line of JSON, with a title and a body, to /dev/notification to post an iOS notification.
- Workspace: new Sound and Notifications applets, and Notify When Done in a terminal's menu.
- Keep Keyboard Hidden, in Settings: in programs that use the mouse, a tap is only a click. A two-finger tap brings the keyboard up.
- Shift, Option and Control with the arrows, Home, End, Page Up/Down and F1-F12 now send what an xterm sends.
- A swipe scrolls less, man and programs that use the mouse, instead of the terminal's history.

Fixed:
- Tapping the terminal no longer puts the keyboard away.
- git add no longer hangs in a folder mounted with mount -t ios.
- A crash when the keyboard moved, on iPads with a hardware keyboard, should be gone. Please tell us if you still see it.

Sessions saved by 570 won't restore; the app starts fresh.
```

## Support URL

```
https://github.com/emkey1/AOK-Workstation/issues
```
The assessment already settled that this will do.

## Marketing URL (optional)

```
https://github.com/emkey1/AOK-Workstation
```

## Privacy policy URL

```
https://emkey1.github.io/AOK-Workstation/privacy/
```
GitHub Pages, from the `gh-pages` branch; `tools/publish-pages.sh` (once
`tools/publish-privacy-policy.sh`, which still runs it) republishes it after
any change to `docs/privacy-policy.md`.

## Accessibility URL (optional)

```
https://emkey1.github.io/AOK-Workstation/accessibility/
```
`docs/accessibility.md`, published by the same `tools/publish-pages.sh`. Shown
on the product page beside the Accessibility Nutrition Label.

## Accessibility Nutrition Label (2026-11-25, for 567)

The same on iPhone and iPad: **yes** to Dark Interface, Larger Text,
Differentiate Without Color Alone and Reduced Motion; **no** to VoiceOver,
Voice Control, Sufficient Contrast, Captions and Audio Descriptions. The
reasons, and what would change each "no", are in `docs/accessibility.md` and
the TODO entry "Accessibility Nutrition Label". Larger Text and Differentiate
Without Color rest on 567 (fd918053b, 94e1e305b), not on 566.

## Copyright

```
2026 Mike Miller
```

---

## Screenshots

Required: **iPhone 6.9"** and **iPad 13"**. Apple accepts one set per device
family and scales down, so those two sizes cover the listing.

Suggested set, in order, because the first two are what most people see:

1. The terminal, with something recognisable on screen (`uname -a`, a build
   running, `htop`).
2. The Workspace with several windows, which is the thing screenshots of other
   terminal apps cannot show.
3. The Wayland desktop.
4. LLM Chat mid-task, with a permission prompt visible -- it shows both the
   feature and that it asks.
5. Files app, with Workstation as a location (Files uses the Home Screen name).

`fastlane/Snapfile` already exists for automating these, though it drives the
simulator and the desktop and GPU shots may be easier taken on a device.

**Not done.** These have to be taken and chosen by hand; a generated set would
be worse than none.
