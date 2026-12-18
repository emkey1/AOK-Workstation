#!/bin/sh
# start-wayland.sh clears X display locks an earlier session left in /tmp,
# which outlives the app here. Guest pids restart at 1 every boot and Wayfire
# gets the same pid each time, so every old /tmp/.X<n>-lock named Wayfire
# itself: wlroots took them for live displays, skipped :0 to :3 (seen
# 2026-12-18 on the M4), and DISPLAY=:0 reached nothing. This runs the clean-up
# out of start-wayland.sh against locks in a scratch directory.
S=${START_WAYLAND:-/AOK/tools/start-wayland.sh}
T=/tmp/x_stale_locks
rm -rf "$T"; mkdir -p "$T/.X11-unix"
bad=0
check() { if [ "$2" = "$3" ]; then echo "x_locks_$1: PASS"; else bad=$((bad + 1)); echo "x_locks_$1: FAIL want [$2] got [$3]"; fi; }
present() { [ -e "$T/.X$1-lock" ] && [ -e "$T/.X11-unix/X$1" ] && echo kept || { [ -e "$T/.X$1-lock" ] || [ -e "$T/.X11-unix/X$1" ] && echo half || echo cleared; }; }

fn=$(awk '/^aok_clear_stale_x_locks\(\) \{/{f=1} f{print} f&&/^\}/{exit}' "$S")
if [ -z "$fn" ]; then
    check function_present yes no
    rm -rf "$T"; exit 1
fi
eval "$fn"

lock() { # N PID [EPOCH]
    printf '%10s\n' "$2" > "$T/.X$1-lock"
    : > "$T/.X11-unix/X$1"
    [ -n "${3:-}" ] && touch -t "$(date -d "@$3" +%Y%m%d%H%M.%S)" "$T/.X$1-lock"
}
now=$(date +%s)
up=$(cut -d. -f1 /proc/uptime)
boot=$((now - up))
hz=$(getconf CLK_TCK 2>/dev/null || echo 100)
# A live process of our own, started now, to stand for a running compositor.
sleep 60 & live=$!
sleep 1
live_start=$((boot + $(awk '{ print $22 }' "/proc/$live/stat") / hz))
dead=$((live + 100000))
lock 0 "$dead"                              # its process is gone
lock 1 "$live"                              # a live session's display
lock 2 "$live" $((live_start - 300))        # written before that process began: a reused pid
lock 3 "$live" $((boot - 3600))             # from before this boot
lock 4 "junk"                               # no pid in it
printf '%10s\n' "$dead" > "$T/.Xtmp-lock"   # not a display's lock

X_TMP=$T aok_clear_stale_x_locks
check dead_pid_cleared cleared "$(present 0)"
check live_session_kept kept "$(present 1)"
check reused_pid_cleared cleared "$(present 2)"
check before_boot_cleared cleared "$(present 3)"
check no_pid_cleared cleared "$(present 4)"
check other_files_kept yes "$([ -e "$T/.Xtmp-lock" ] && echo yes || echo no)"
# It runs before the compositor starts, so wlroots picks from what is left.
call=$(grep -n '^aok_clear_stale_x_locks$' "$S" | cut -d: -f1)
start=$(grep -n '^COMPOSITOR_START_MARK=' "$S" | cut -d: -f1)
check runs_before_compositor yes "$([ -n "$call" ] && [ -n "$start" ] && [ "$call" -lt "$start" ] && echo yes || echo no)"

kill "$live" 2>/dev/null
rm -rf "$T"
[ "$bad" = 0 ]
