#!/bin/sh
# The desktop's menus start programs through aok-gl-launch, which
# start-wayland.sh writes. With AOK_GL_MENU=auto a program gets the GPU
# (zink) first and, if it fails on it within seconds, software GL. Before it,
# every menu launch got software GL: Neverball crawled on llvmpipe. This runs
# the wrapper out of start-wayland.sh against stub programs, and checks that
# the menus are wired to it.
S=${START_WAYLAND:-/AOK/tools/start-wayland.sh}
T=/tmp/gl_launch_fallback
rm -rf "$T"; mkdir -p "$T"
bad=0
check() { if [ "$2" = "$3" ]; then echo "gl_launch_$1: PASS"; else bad=$((bad + 1)); echo "gl_launch_$1: FAIL want [$2] got [$3]"; fi; }

awk "/<<'GL_LAUNCH_EOF'/{f=1;next} /^GL_LAUNCH_EOF/{f=0} f" "$S" > "$T/aok-gl-launch"
chmod 755 "$T/aok-gl-launch"
L=$T/aok-gl-launch
if [ ! -s "$L" ]; then
    check wrapper_present yes no
    rm -rf "$T"; exit 1
fi

# A program that says how it was started: its GL environment, whether
# GIO_LAUNCHED_DESKTOP_FILE_PID is its own pid, and its arguments. MODE says
# when it fails: on the GPU (as a program needing OpenGL 3 does), always, or
# never; SLEEP how long it runs first.
cat > "$T/prog" <<'PROG_EOF'
#!/bin/sh
own=no; [ "${GIO_LAUNCHED_DESKTOP_FILE_PID:-}" = "$$" ] && own=yes
echo "sw=${LIBGL_ALWAYS_SOFTWARE:-} drv=${MESA_LOADER_DRIVER_OVERRIDE:-} gles=${MESA_GLES_VERSION_OVERRIDE:-} pid=$own args=$*" >> "$LOG"
[ -n "${SLEEP:-}" ] && sleep "$SLEEP"
case "$MODE" in
    gpu-fails) [ "${MESA_LOADER_DRIVER_OVERRIDE:-}" = zink ] && exit 1 ;;
    fails) exit 3 ;;
esac
exit 0
PROG_EOF
chmod 755 "$T/prog"
run() { # MODE [env...] -- runs the stub through the wrapper; prints the log
    LOG=$T/log; : > "$LOG"
    env LOG="$LOG" LIBGL_ALWAYS_SOFTWARE=1 "$@" "$L" "$T/prog" "one arg" two > /dev/null 2>&1
    echo "rc=$? $(tr '\n' '|' < "$LOG")"
}

check auto_gpu_ok "rc=0 sw=0 drv=zink gles=3.0 pid=yes args=one arg two|" \
    "$(run MODE=ok AOK_GL_MENU=auto)"
check auto_gpu_fails_falls_back "rc=0 sw=0 drv=zink gles=3.0 pid=yes args=one arg two|sw=1 drv= gles= pid=yes args=one arg two|" \
    "$(run MODE=gpu-fails AOK_GL_MENU=auto)"
# Failing in software too: tried once there, its status kept.
check auto_fails_twice "rc=3 sw=0 drv=zink gles=3.0 pid=yes args=one arg two|sw=1 drv= gles= pid=yes args=one arg two|" \
    "$(run MODE=fails AOK_GL_MENU=auto)"
# A failure after the program has run a while is its own business.
check auto_late_failure_kept "rc=3 sw=0 drv=zink gles=3.0 pid=yes args=one arg two|" \
    "$(run MODE=fails SLEEP=2 AOK_GL_FALLBACK_SECS=1 AOK_GL_MENU=auto)"
# The GPU attempt is told ES 3.0 (zink alone says 2.0; 3.0 lacks only
# transform feedback); the software run is not, llvmpipe being 3.2. A
# caller's own setting wins on both.
check auto_caller_gles_kept "rc=0 sw=0 drv=zink gles=3.1 pid=yes args=one arg two|sw=1 drv= gles=3.1 pid=yes args=one arg two|" \
    "$(run MODE=gpu-fails AOK_GL_MENU=auto MESA_GLES_VERSION_OVERRIDE=3.1)"
# Without auto: the environment as it is, once, as gio-launch-desktop would.
check plain_passes_through "rc=0 sw=1 drv= gles= pid=yes args=one arg two|" \
    "$(run MODE=gpu-fails)"
check plain_status_kept "rc=3 sw=1 drv= gles= pid=yes args=one arg two|" \
    "$(run MODE=fails)"

# With the GPU as the desktop's default (/etc/aok-gpu.conf), programs are
# told ES 3.0 too.
gpu_default=$(sed -n '/AOK_GL=gpu. \/etc\/aok-gpu.conf/,/^fi$/p' "$S")
got=no
printf '%s\n' "$gpu_default" | grep -q 'export MESA_GLES_VERSION_OVERRIDE="\${MESA_GLES_VERSION_OVERRIDE-3.0}"' && got=yes
check gpu_default_gles_3 yes "$got"

# The menus go through it.
got=no
grep -q '^export GIO_LAUNCH_DESKTOP="\$AOK_SESSION_BIN/aok-gl-launch"' "$S" && got=yes
check glib_launcher_wired yes "$got"
got=no
grep -q 'execline = "aok-gl-launch " execline' "$S" && got=yes
check labwc_menu_wired yes "$got"
got=no
grep -q 'fuzzel --terminal=foot --launch-prefix=aok-gl-launch' "$S" && got=yes
check fuzzel_wired yes "$got"
got=no
grep -q '^exec aok-gl-launch sh -c "\$exec_line"' "$S" && got=yes
check sway_launcher_wired yes "$got"

rm -rf "$T"
[ "$bad" = 0 ]
