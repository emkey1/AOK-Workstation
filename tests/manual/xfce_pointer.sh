#!/bin/sh
# The mouse pointer chosen in Xfce's Mouse settings is the one the desktop shows.
# labwc draws it, from XCURSOR_THEME in its environment file, and Xfce's sample of
# that file names Adwaita: the theme picked in the settings window did nothing.
# start-wayland.sh carries the choice over; this runs that code against files made
# here.
S=${START_WAYLAND:-/AOK/tools/start-wayland.sh}
T=/tmp/xfce_pointer.$$
rm -rf "$T"; mkdir -p "$T"
bad=0
check() { if [ "$2" = "$3" ]; then echo "xfce_$1: PASS"; else bad=$((bad + 1)); echo "xfce_$1: FAIL want [$2] got [$3]"; fi; }

awk '/^xfce_(saved_setting|pointer|mouse_settings_x11)\(\) \{/{f=1} f{print} /^\}/{f=0}' "$S" > "$T/fn.sh"
. "$T/fn.sh" 2>/dev/null
if ! command -v xfce_pointer > /dev/null 2>&1 || ! command -v xfce_saved_setting > /dev/null 2>&1 ||
        ! command -v xfce_mouse_settings_x11 > /dev/null 2>&1; then
    check functions_present yes no
    rm -rf "$T"
    exit 1
fi

# What Xfce saves: nothing chosen, a choice, and a name XML has to spell out.
saved() { printf '<channel name="xsettings" version="1.0">\n  <property name="Gtk" type="empty">\n    <property name="CursorBlink" type="bool" value="true"/>\n%s\n  </property>\n</channel>\n' "$1" > "$T/xsettings.xml"; }
saved '    <property name="CursorThemeName" type="empty"/>'
check none_chosen "" "$(xfce_saved_setting CursorThemeName "$T/xsettings.xml")"
check no_file "" "$(xfce_saved_setting CursorThemeName "$T/nothing.xml")"
saved '    <property name="CursorThemeName" type="string" value="Bibata-Modern-Ice"/>
    <property name="CursorThemeSize" type="int" value="32"/>'
check chosen_theme Bibata-Modern-Ice "$(xfce_saved_setting CursorThemeName "$T/xsettings.xml")"
check chosen_size 32 "$(xfce_saved_setting CursorThemeSize "$T/xsettings.xml")"
saved '    <property name="CursorThemeName" type="string" value="Black &amp; White"/>'
check name_in_xml "Black & White" "$(xfce_saved_setting CursorThemeName "$T/xsettings.xml")"

# Into the file: in place of the sample's theme, the rest kept, once.
sample() { printf '# Set keyboard layout\nXKB_DEFAULT_LAYOUT=us\n\n# Set cursor theme\nXCURSOR_THEME=Adwaita\n' > "$T/env"; }
sample; cp "$T/env" "$T/before"
xfce_pointer "$T/env" "" "" && got=changed || got=kept
check no_choice_no_change kept "$got"
xfce_pointer "$T/env" "" 0 && got=changed || got=kept
check size_0_is_no_choice kept "$got"
cmp -s "$T/env" "$T/before" && got=same || got=differs
check file_untouched same "$got"
xfce_pointer "$T/env" "Black & White" 32 && got=changed || got=kept
check choice_changes_it changed "$got"
check theme_and_size "XKB_DEFAULT_LAYOUT=us XCURSOR_THEME=Black & White XCURSOR_SIZE=32" "$(grep -v '^#' "$T/env" | grep . | paste -s -d ' ' -)"
xfce_pointer "$T/env" "Black & White" 32 && got=changed || got=kept
check again_no_change kept "$got"
xfce_pointer "$T/env" Bibata-Modern-Ice 32
check another_theme "XCURSOR_THEME=Bibata-Modern-Ice" "$(grep '^XCURSOR_THEME' "$T/env")"
xfce_pointer "$T/new" Bibata-Modern-Ice ""
check no_file_before "XCURSOR_THEME=Bibata-Modern-Ice" "$(cat "$T/new")"
check nothing_left_behind "" "$(ls "$T" | grep 'new\.')"

# The settings window, which refuses to run under Wayland: an entry that runs it
# in Xwayland, where it does refuse and the user has none.
printf '[Desktop Entry]\nName=Mouse and Touchpad\nName[de]=Maus\nExec=xfce4-mouse-settings\nX-XfcePluggable=true\n' > "$T/mouse.desktop"
echo 'Mouse settings are only available on X11' > "$T/refuses"; echo 'Mouse settings' > "$T/runs"
xfce_mouse_settings_x11 "$T/runs" "$T/mouse.desktop" "$T/apps/one.desktop"
[ -e "$T/apps/one.desktop" ] && got=written || got=none
check runs_on_wayland none "$got"
xfce_mouse_settings_x11 "$T/refuses" "$T/mouse.desktop" "$T/apps/one.desktop"
check window_in_xwayland "Name[de]=Maus Exec=env GDK_BACKEND=x11 xfce4-mouse-settings X-XfcePluggable=false" "$(tail -n 3 "$T/apps/one.desktop" | paste -s -d ' ' -)"
echo mine > "$T/apps/one.desktop"
xfce_mouse_settings_x11 "$T/refuses" "$T/mouse.desktop" "$T/apps/one.desktop"
check users_entry_kept mine "$(cat "$T/apps/one.desktop")"
rm -rf "$T"
[ "$bad" = 0 ]
