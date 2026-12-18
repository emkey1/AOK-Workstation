#!/bin/sh
# Wayfire must tell windows to take server-side title bars. With its own
# default, client, SDL 2 games hung before their window appeared: SDL remaps
# the window with libdecor from inside the loop in Wayland_ShowWindow that
# waits for the first configure, then waits on the wrong flag for ever.
# start-wayland.sh writes the mode into a new wayfire.ini and adds it to one
# kept from before; this runs that code against files made here.
S=${START_WAYLAND:-/AOK/tools/start-wayland.sh}
T=/tmp/wayfire_decoration_mode
rm -rf "$T"; mkdir -p "$T"
n=0; bad=0
check() { n=$((n + 1)); if [ "$2" = "$3" ]; then echo "wayfire_$1: PASS"; else bad=$((bad + 1)); echo "wayfire_$1: FAIL want [$2] got [$3]"; fi; }

# The default wayfire.ini start-wayland.sh writes.
awk "/<<'WAYFIRE_INI_EOF'/{f=1;next} /^WAYFIRE_INI_EOF/{f=0} f" "$S" > "$T/default.ini"
got=$(awk '/^\[/{sec=$0} sec=="[core]" && /^preferred_decoration_mode = server$/{print "server"}' "$T/default.ini")
check default_server server "$got"

# The function that fixes an existing one.
awk '/^wayfire_decoration_mode_server\(\) \{/{f=1} f{print} f&&/^\}/{exit}' "$S" > "$T/fn.sh"
. "$T/fn.sh" 2>/dev/null
command -v wayfire_decoration_mode_server > /dev/null 2>&1 && got=yes || got=no
check function_present yes "$got"
if [ "$got" = yes ]; then
    printf '# mine\n[core]\nplugins = cube\nxwayland = true\n\n[wobbly]\nfriction = 3.0\n' > "$T/edited.ini"
    wayfire_decoration_mode_server "$T/edited.ini"
    got=$(awk '/^\[/{sec=$0} /^preferred_decoration_mode/{print sec, $0}' "$T/edited.ini")
    check edited_gets_server "[core] preferred_decoration_mode = server" "$got"
    got=$(grep -c '^plugins = cube$' "$T/edited.ini"):$(grep -c '^friction = 3.0$' "$T/edited.ini")
    check edited_rest_kept 1:1 "$got"
    wayfire_decoration_mode_server "$T/edited.ini"
    check added_once 1 "$(grep -c '^preferred_decoration_mode' "$T/edited.ini")"
    printf '[core]\npreferred_decoration_mode = client\n' > "$T/chosen.ini"
    wayfire_decoration_mode_server "$T/chosen.ini"
    check choice_respected "preferred_decoration_mode = client" "$(grep '^preferred_decoration_mode' "$T/chosen.ini")"
    printf '[wobbly]\nfriction = 3.0\n' > "$T/nocore.ini"
    wayfire_decoration_mode_server "$T/nocore.ini"
    got=$(awk '/^\[/{sec=$0} /^preferred_decoration_mode/{print sec, $0}' "$T/nocore.ini")
    check no_core_section "[core] preferred_decoration_mode = server" "$got"
    # An old default kept as it was comes out the same as the new default.
    grep -v -e '^preferred_decoration_mode' -e 'Title bars drawn by Wayfire' -e 'before their window appears' "$T/default.ini" > "$T/old.ini"
    wayfire_decoration_mode_server "$T/old.ini"
    cmp -s "$T/old.ini" "$T/default.ini" && got=same || got=differs
    check old_default_matches_new same "$got"
fi
rm -rf "$T"
[ "$bad" = 0 ]
