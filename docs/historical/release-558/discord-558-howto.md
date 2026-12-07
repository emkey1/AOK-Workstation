**Running iSH-AOK's native programs from your PATH**
`/AOK/native` holds programs compiled into the app — zsh, dash, SmallCLUE's ~140 commands (ssh, git, curl, sed, grep, find, tar…), helix (`hx`), ktop — that run as the device's own code, on every guest architecture.
• `sh /AOK/tools/native-links.sh` — link them into `/usr/local/native-bin` and `/usr/local/bin`, first on PATH (the Alpine, Devuan and Arch provisioning scripts run it for you)
• `--no-sh` keeps `sh` as your distro's; `--no-path` links without touching PATH; `--remove` takes every link back
• Re-run it after an app update, so new programs get their links

**The ws- launchers**
Your own scripts and the `ws-` workspace launchers live in `/AOK/persist/bin`, which survives root switches and app updates.
• `sh /AOK/tools/persist-links.sh` links them into `/usr/local/bin`, so ssh logins, cron and services find them too; re-run it in a freshly installed root
