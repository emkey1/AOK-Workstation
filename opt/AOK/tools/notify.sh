#!/bin/sh
# notify.sh -- post an iOS notification from the shell, without writing JSON.
#
#     /AOK/tools/notify.sh "make finished"               a body alone
#     /AOK/tools/notify.sh Build "make finished"         a title and a body
#     make && /AOK/tools/notify.sh -t make -b done -S    with the default sound
#     /AOK/tools/notify.sh -t Tea -b Ready -d 180        in three minutes
#     tail -1 build.log | /AOK/tools/notify.sh -t Build -b -   the body from stdin
#     /AOK/tools/notify.sh --clear                       remove them all
#
# It builds the JSON object /dev/notification takes, quoting every string, and
# writes it there. /AOK/docs/notifications.md describes each field; the options
# below are named after them. Anything it cannot express, write as JSON
# yourself -- or start from what --dry-run prints.
#
# OPTIONS
#   -t, --title TEXT        the title
#   -s, --subtitle TEXT     a smaller line under the title
#   -b, --body TEXT         the text (also: the words after the options);
#                           "-" reads it from standard input
#   -S, --sound             play the default sound
#       --sound-file PATH   play a CAF, AIFF or WAV file instead
#   -d, --delay SECONDS     show it that long from now
#   -r, --repeat            repeat every --delay seconds (at least 60)
#   -a, --at TIME           deliver at an ISO 8601 time or a unix timestamp
#   -u, --url URL           opened when the notification is tapped
#   -i, --id ID             a later notification with the same id replaces it
#   -B, --badge N           the app icon's badge number; 0 clears it
#   -l, --level LEVEL       passive, active or timeSensitive
#   -T, --thread NAME       group notifications together
#   -I, --image URL         an https image to attach
#       --button ID:TITLE[:URL]
#                           a button (up to 10; repeat the option)
#   -c, --clear             remove every notification this app posted
#   -n, --dry-run           print the JSON instead of posting it
#   -h, --help              this text
#
# With one word or phrase after the options it is the body; with two or more,
# the first is the title and the rest are the body.
#
# A failed post says why, as the device does: "Invalid argument" for a value
# it refuses, "Operation not permitted" when notifications are not allowed.
# The device exists only in the app, not in the command-line build.

DEVICE=/dev/notification

usage() {
    sed -n '2,/^# The device exists/p' "$0" | sed 's/^# \{0,1\}//'
}

die() {
    printf 'notify.sh: %s\n' "$*" >&2
    exit 2
}

# A JSON string, quotes included: backslash, double quote and every control
# character escaped, everything else (UTF-8 too) passed through as bytes. A
# value with several lines keeps its inner line breaks; trailing ones go.
json_string() {
    printf '%s' "$1" | awk '
        function rep(s, c, r,    out, p) {
            out = ""
            while ((p = index(s, c)) > 0) {
                out = out substr(s, 1, p - 1) r
                s = substr(s, p + length(c))
            }
            return out s
        }
        {
            s = rep($0, "\\", "\\\\")
            s = rep(s, "\"", "\\\"")
            s = rep(s, "\t", "\\t")
            s = rep(s, "\r", "\\r")
            for (i = 1; i < 32; i++)
                if (i != 9 && i != 13)
                    s = rep(s, sprintf("%c", i), sprintf("\\u%04x", i))
            line[NR] = s
        }
        END {
            n = NR
            while (n > 0 && line[n] == "")
                n--
            out = ""
            for (i = 1; i <= n; i++)
                out = out (i > 1 ? "\\n" : "") line[i]
            printf "\"%s\"", out
        }'
}

is_number() {
    case $1 in
        ''|*[!0-9.]*|*.*.*|.) return 1 ;;
    esac
    return 0
}

is_integer() {
    case $1 in
        ''|*[!0-9]*) return 1 ;;
    esac
    return 0
}

title= subtitle= body= have_body= sound= sound_file= delay= repeat= at=
url= id= badge= level= thread= image= clear= dry_run= buttons= nbuttons=0

need() {
    [ $# -ge 2 ] || die "$1 needs a value"
}

while [ $# -gt 0 ]; do
    case $1 in
        -t|--title)      need "$@"; title=$2; shift ;;
        -s|--subtitle)   need "$@"; subtitle=$2; shift ;;
        -b|--body)       need "$@"; body=$2; have_body=1; shift ;;
        -S|--sound)      sound=1 ;;
        --sound-file)    need "$@"; sound_file=$2; shift ;;
        -d|--delay)      need "$@"; delay=$2; shift
                         is_number "$delay" || die "--delay takes a number of seconds, not '$delay'" ;;
        -r|--repeat)     repeat=1 ;;
        -a|--at)         need "$@"; at=$2; shift ;;
        -u|--url)        need "$@"; url=$2; shift ;;
        -i|--id)         need "$@"; id=$2; shift ;;
        -B|--badge)      need "$@"; badge=$2; shift
                         is_integer "$badge" || die "--badge takes a whole number, not '$badge'" ;;
        -l|--level)      need "$@"; level=$2; shift
                         case $level in
                             passive|active|timeSensitive) ;;
                             *) die "--level is passive, active or timeSensitive, not '$level'" ;;
                         esac ;;
        -T|--thread)     need "$@"; thread=$2; shift ;;
        -I|--image)      need "$@"; image=$2; shift ;;
        --button)        need "$@"
                         spec=$2; shift
                         bid=${spec%%:*}
                         rest=${spec#*:}
                         [ "$rest" != "$spec" ] && [ -n "$bid" ] && [ -n "$rest" ] ||
                             die "--button takes ID:TITLE or ID:TITLE:URL, not '$spec'"
                         btitle=${rest%%:*}
                         burl=
                         # A URL has colons of its own: everything after the
                         # second colon is the URL.
                         [ "$btitle" != "$rest" ] && burl=${rest#*:}
                         nbuttons=$((nbuttons + 1))
                         [ "$nbuttons" -le 10 ] || die "at most 10 buttons"
                         b="{\"id\":$(json_string "$bid"),\"title\":$(json_string "$btitle")"
                         [ -n "$burl" ] && b="$b,\"url\":$(json_string "$burl")"
                         buttons="${buttons:+$buttons,}$b}" ;;
        -c|--clear)      clear=1 ;;
        -n|--dry-run)    dry_run=1 ;;
        -h|--help)       usage; exit 0 ;;
        --)              shift; break ;;
        -?*)             die "unknown option '$1' (try --help)" ;;
        *)               break ;;
    esac
    shift
done

if [ -n "$clear" ]; then
    [ $# -eq 0 ] && [ -z "$title$subtitle$have_body$sound$sound_file$delay$repeat$at$url$id$badge$level$thread$image$buttons" ] ||
        die "--clear goes alone: it removes notifications rather than posting one"
    json='{"clear":true}'
else
    # The words after the options: one is the body, more are a title and a body.
    if [ $# -gt 0 ]; then
        if [ -z "$title" ] && [ $# -ge 2 ]; then
            title=$1
            shift
        fi
        [ -n "$have_body" ] && die "a body given with --body and as words too"
        body=$*
        have_body=1
    fi
    # Standard input only when asked for: a title-only call from a cron job or
    # an ssh script must not sit waiting on an input nobody will close.
    [ -n "$have_body" ] && [ "$body" = - ] && body=$(cat)
    [ -n "$title$body" ] || die "nothing to say: give a title or a body (try --help)"
    [ -z "$sound" ] || [ -z "$sound_file" ] || die "--sound and --sound-file are one or the other"
    [ -z "$repeat" ] || [ -n "$delay" ] || die "--repeat needs --delay (of at least 60 seconds)"
    [ -z "$at" ] || [ -z "$delay" ] || die "--at and --delay are one or the other"

    json=
    add() { json="${json:+$json,}\"$1\":$2"; }
    [ -n "$title" ]      && add title "$(json_string "$title")"
    [ -n "$subtitle" ]   && add subtitle "$(json_string "$subtitle")"
    [ -n "$body" ]       && add body "$(json_string "$body")"
    [ -n "$sound" ]      && add sound true
    [ -n "$sound_file" ] && add sound "$(json_string "$sound_file")"
    [ -n "$delay" ]      && add delay "$delay"
    [ -n "$repeat" ]     && add repeat true
    if [ -n "$at" ]; then
        if is_integer "$at"; then add at "$at"; else add at "$(json_string "$at")"; fi
    fi
    [ -n "$url" ]        && add url "$(json_string "$url")"
    [ -n "$id" ]         && add id "$(json_string "$id")"
    [ -n "$badge" ]      && add badge "$badge"
    [ -n "$level" ]      && add level "$(json_string "$level")"
    [ -n "$thread" ]     && add thread "$(json_string "$thread")"
    [ -n "$image" ]      && add image "$(json_string "$image")"
    [ -n "$buttons" ]    && add actions "[$buttons]"
    json="{$json}"
fi

if [ -n "$dry_run" ]; then
    printf '%s\n' "$json"
    exit 0
fi

[ -e "$DEVICE" ] || die "$DEVICE is not here: notifications need the app, not the command-line build"
# One write, so the device sees the whole object at once.
printf '%s\n' "$json" > "$DEVICE"
