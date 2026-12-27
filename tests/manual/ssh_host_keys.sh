#!/bin/bash
# One ssh host key for every filesystem (Settings -> sshd, guest_host_keys_* in
# kernel/guest_sshd.c), over boots of three roots: turned on in one, seen in the
# others, their own keys put aside, and back once it is off.
#
#     tests/manual/ssh_host_keys.sh [root]
#
# Works in copies of the root (default build/alpine-arm64-324), which nothing
# may be running from.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
ISH=${ISH:-$REPO/build/ish}
SRC=${1:-$REPO/build/alpine-arm64-324}
W=$(mktemp -d "${TMPDIR:-/tmp}/aokhostkeys.XXXXXX")
pass=0 fail=0
ok() { if [ "$2" = "$3" ]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want [$3] got [$2]"; fi; }
# boot ROOT SETTING COMMAND
boot() { ISH_SSH_HOST_KEYS=$2 perl -e 'alarm 60; exec @ARGV' "$ISH" -f "$W/$1" /bin/sh -c "$3" < /dev/null 2>&1; }
KEYGEN='/AOK/native/smallclue ssh-keygen'
E=/etc/ssh/ssh_host_ed25519_key
R=/etc/ssh/ssh_host_rsa_key
for r in a b c; do
    cp -cR "$SRC" "$W/$r" 2>/dev/null || cp -a "$SRC" "$W/$r" || exit 2
    boot $r "" "rm -f /etc/ssh/ssh_host_*" > /dev/null
done
mkdir -m 700 "$W/store" "$W/none"
sum() { boot "$1" "$2" "cat $3 | sha256sum | cut -c1-16"; }
mode() { boot "$1" "$2" "stat -c '%a %u:%g' $3"; }

# Without the setting nothing is touched, and there is nothing to share yet.
ok nothing-without   "$(boot a "" "ls /etc/ssh 2>/dev/null | grep -c host_")" 0
ok nothing-to-share  "$(boot a "share:$W/store" true)" "ISH_SSH_HOST_KEYS: cannot apply (-2)"
ok store-still-empty "$(ls "$W/store" | wc -l | tr -d ' ')" 0

# A has ed25519 alone, as a native root does; B has its own, and an "rsa" one.
boot a "" "mkdir -p /etc/ssh; $KEYGEN -q -t ed25519 -N '' -f $E" > /dev/null
boot b "" "mkdir -p /etc/ssh; $KEYGEN -q -t ed25519 -N '' -f $E; echo b-rsa > $R; echo b-rsa-pub > $R.pub; chmod 600 $R" > /dev/null
# (And A the key of two halves OpenSSH also makes since ML-DSA.)
boot a "" "echo a-pq > /etc/ssh/ssh_host_mldsa44_ed25519_key; echo a-pq-pub > /etc/ssh/ssh_host_mldsa44_ed25519_key.pub" > /dev/null
A=$(sum a "" $E) AP=$(sum a "" $E.pub) B=$(sum b "" $E) BP=$(sum b "" $E.pub)
[ "$A" != "$B" ]; ok keys-differ $? 0

boot a "share:$W/store" true
ok a-keeps-its-key   "$(sum a "$W/store" $E)" "$A"
ok a-nothing-aside   "$(boot a "$W/store" "ls /etc/ssh | grep -c aok-own")" 0
ok store-mode        "$(ls -l "$W/store/ssh_host_ed25519_key" | cut -c1-10)" "-rw-------"

ok b-gets-it         "$(sum b "$W/store" $E)" "$A"
ok b-public-half     "$(sum b "$W/store" $E.pub)" "$AP"
ok b-mode            "$(mode b "$W/store" $E)" "600 0:0"
ok b-own-aside       "$(sum b "$W/store" $E.aok-own)" "$B"
ok b-own-mode        "$(mode b "$W/store" $E.aok-own)" "600 0:0"
ok b-key-is-good     "$(boot b "$W/store" "$KEYGEN -y -f $E | cut -d' ' -f2 | cmp - /dev/stdin 2>&1; $KEYGEN -y -f $E | cut -d' ' -f2 > /tmp/y; cut -d' ' -f2 $E.pub | cmp - /tmp/y && echo same" | tail -1)" same
ok b-again           "$(sum b "$W/store" $E.aok-own)" "$B"
ok b-two-halves      "$(boot b "$W/store" "cat /etc/ssh/ssh_host_mldsa44_ed25519_key /etc/ssh/ssh_host_mldsa44_ed25519_key.pub" | tr '\n' ' ')" "a-pq a-pq-pub "
# What A had none of came from B, and stays B's own.
ok b-rsa             "$(boot b "$W/store" "cat $R; ls $R.aok-own 2>/dev/null")" b-rsa
ok a-gets-rsa        "$(boot a "$W/store" "cat $R $R.pub" | tr '\n' ' ')" "b-rsa b-rsa-pub "
# A root that never had ssh has the key before it has the program.
ok c-gets-it         "$(sum c "$W/store" $E)" "$A"
ok c-nothing-aside   "$(boot c "$W/store" "ls /etc/ssh | grep -c aok-own")" 0
# A key made since is put aside too, not lost.
boot b "$W/store" "rm $E $E.pub; $KEYGEN -q -t ed25519 -N '' -f $E" > /dev/null
B2=$(sum b "" $E)
ok b-new-key-again   "$(sum b "$W/store" $E)" "$A"
ok b-new-key-aside   "$(sum b "$W/store" $E.aok-own)" "$B2"

# Off: its own back, once, and those who have no other keep what they have.
ok off-b             "$(sum b off $E)" "$B2"
ok off-b-tidy        "$(boot b off "ls /etc/ssh | grep -c aok-own")" 0
ok off-b-again       "$(sum b off $E)" "$B2"
ok off-a             "$(sum a off $E)" "$A"
ok off-c             "$(sum c off $E)" "$A"

# On again, from B this time: B's is everyone's, and nothing is left of A's.
boot b "share:$W/store" true
ok on-from-b         "$(sum a "$W/store" $E)" "$B2"
ok on-from-b-aside   "$(sum a "$W/store" $E.aok-own)" "$A"
# A store that cannot be read changes nothing.
ok no-store          "$(sum a "$W/none/missing" $E | tail -1)" "$B2"

if [ $fail -eq 0 ]; then rm -r "${W:?}"; else echo "roots left in $W"; fi
echo "ssh_host_keys: $pass passed, $fail failed"
[ $fail -eq 0 ]
