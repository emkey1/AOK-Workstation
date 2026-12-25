#!/bin/sh
# stdio_closed_console.sh -- the console after a guest closes its standard
# streams, when the command-line AOK was not started on a terminal.
#     tests/manual/stdio_closed_console.sh [root]
#
# The guest's descriptors 0, 1 and 2 used to be the host's own. systemd closes
# them as it starts; the next files the guest opened then got the host's
# numbers 0, 1 and 2, which the console driver goes on reading and writing. So
# console output went into a guest file, and a guest file was read as typing: a
# boot died of a ^C found in a library, or crashed.
#
# The guest closes all three, opens files until they would have taken those
# numbers, and writes to the console. The files must keep their contents and
# their offsets, and the text must reach AOK's standard output.
set -e
REPO=$(cd "$(dirname "$0")/../.." && pwd)
ISH=${ISH:-$REPO/build/ish}
ROOT=${1:-$REPO/build/alpine-arm64-test}
D=/root/stdio-closed.$$
# Standard input stays open and silent: at its end AOK hangs the console up.
out=$(sleep 8 | "$ISH" -f "$ROOT" /bin/sh -c '
D='"$D"'; mkdir $D; cd $D
i=0; while [ $i -lt 200 ]; do echo "line $i"; i=$((i + 1)); done > in
cp in a; cp in b; cp in c
exec <&- >&- 2>&-
exec 3<>a 4<>b 5<>c
exec 6<>/dev/console
echo CONSOLE-TEXT >&6
sleep 1
for f in 3 4 5; do cat <&$f > got$f; done
r=OK
for f in a b c got3 got4 got5; do cmp -s in $f || r="$r $f-differs"; done
echo "RESULT $r" >&6
rm -r $D
sleep 0.2' 2>&1) || { echo "stdio_closed_console: FAIL: AOK ended with $? $out"; exit 1; }
case $out in
    *CONSOLE-TEXT*"RESULT OK"*) echo "stdio_closed_console: PASS" ;;
    *) echo "stdio_closed_console: FAIL: ${out:-the console text went nowhere}"; exit 1 ;;
esac
