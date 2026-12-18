#!/bin/sh
# gpu-run, which setup-gpu.sh installs, puts one program on the GPU: zink,
# and OpenGL ES 3.0. zink here says ES 2.0 by itself, though 3.0 lacks only
# transform feedback (MoltenVK has none); told 2.0, SuperTuxKart ran its
# reduced renderer behind a "driver too old" dialog. This runs gpu-run out
# of setup-gpu.sh against a stub program.
S=${SETUP_GPU:-/AOK/tools/setup-gpu.sh}
T=/tmp/gpu_run_env
rm -rf "$T"; mkdir -p "$T"
bad=0
check() { if [ "$2" = "$3" ]; then echo "gpu_run_$1: PASS"; else bad=$((bad + 1)); echo "gpu_run_$1: FAIL want [$2] got [$3]"; fi; }

awk "/<<'GPU_RUN_EOF'/{f=1;next} /^GPU_RUN_EOF/{f=0} f" "$S" > "$T/gpu-run"
chmod 755 "$T/gpu-run"
if [ ! -s "$T/gpu-run" ]; then
    check present yes no
    rm -rf "$T"; exit 1
fi
cat > "$T/prog" <<'PROG_EOF'
#!/bin/sh
echo "sw=${LIBGL_ALWAYS_SOFTWARE:-} drv=${MESA_LOADER_DRIVER_OVERRIDE:-} gles=${MESA_GLES_VERSION_OVERRIDE-unset} args=$*"
PROG_EOF
chmod 755 "$T/prog"

check gpu_and_es3 "sw=0 drv=zink gles=3.0 args=one arg two" \
    "$(env -u MESA_GLES_VERSION_OVERRIDE LIBGL_ALWAYS_SOFTWARE=1 "$T/gpu-run" "$T/prog" "one arg" two)"
# A caller's own setting wins, an empty one included.
check caller_gles_kept "sw=0 drv=zink gles=3.1 args=x" \
    "$(env MESA_GLES_VERSION_OVERRIDE=3.1 "$T/gpu-run" "$T/prog" x)"
check caller_empty_kept "sw=0 drv=zink gles= args=x" \
    "$(env MESA_GLES_VERSION_OVERRIDE= "$T/gpu-run" "$T/prog" x)"
"$T/gpu-run" > /dev/null 2>&1
check no_program_is_usage 2 "$?"

# A root whose gpu-run predates this shows as partly installed, so the app's
# desktop page offers to set it up again; and the check says so.
has() { printf '%s\n' "$1" | grep -q -- "$2" && echo yes || echo no; }
check status_counts_it yes "$(has "$(grep -A1 -- '-x "$GPU_RUN" \] && \[ -f "$DRIRC" \]' "$S")" 'grep -q MESA_GLES_VERSION_OVERRIDE "$GPU_RUN"')"
check check_reports_it yes "$(has "$(cat "$S")" 'gpu-run gives OpenGL ES 3.0')"

rm -rf "$T"
[ "$bad" = 0 ]
