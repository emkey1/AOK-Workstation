#!/bin/sh
# setup-gpu.sh installs a drirc rule turning Mesa's glthread off on zink.
# Under glthread a draw from client-side vertex arrays reaches the driver as
# DrawArraysInstancedBaseInstance, which zink's OpenGL 2.1 / ES 2.0 context
# here lacks: Mesa drew nothing (SuperTuxKart's text, 2026-12-18). The GPU
# check itself is tests/manual/gles2_texture_upload.c, which needs the GPU
# drivers; this checks the rule setup-gpu.sh writes, and that --status and the
# check count it.
S=${SETUP_GPU:-/AOK/tools/setup-gpu.sh}
bad=0
check() { if [ "$2" = "$3" ]; then echo "gpu_drirc_$1: PASS"; else bad=$((bad + 1)); echo "gpu_drirc_$1: FAIL want [$2] got [$3]"; fi; }
has() { printf '%s\n' "$1" | grep -q -- "$2" && echo yes || echo no; }

rule=$(awk "/<<'DRIRC_EOF'/{f=1;next} /^DRIRC_EOF/{f=0} f" "$S")
path=$(sed -n 's/^DRIRC=//p' "$S")
check written yes "$([ -n "$rule" ] && echo yes || echo no)"
# Mesa reads every *.conf in its datadir's drirc.d, after its own 00- files.
check path_in_drirc_d yes "$(has "$path" '^/usr/share/drirc\.d/[1-9][0-9]-[a-z0-9-]*\.conf$')"
check for_zink yes "$(has "$rule" '<device driver="zink">')"
check every_program yes "$(has "$rule" 'executable_regexp="\.\*"')"
check glthread_off yes "$(has "$rule" '<option name="mesa_glthread_app_profile" value="0" */>')"
check ends_driconf yes "$(has "$rule" '^</driconf>$')"
# A root set up before the rule shows as partly installed, so the app's
# desktop page offers to set it up again.
check status_counts_it yes "$(has "$(grep -- '-x "$GPU_RUN"' "$S")" '-f "$DRIRC"')"
check check_reports_it yes "$(has "$(cat "$S")" 'glthread off on zink')"
exit "$bad"
