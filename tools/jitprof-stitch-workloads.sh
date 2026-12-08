#!/bin/bash
# jitprof-stitch-workloads.sh [name...] -- the gadget-level JIT profiles behind
# docs/gadget_stitching_plan.md: one CLI run per workload under ISH_JIT_PROFILE
# (jit/jitprof.c), the profile written at exit to $STITCH/prof/<name>.prof.
# Run from the checkout, with no names for all of them; then
#     python3 tools/jitprof-stitch.py --frag $STITCH/prof/*.prof
#
# Three arm64 roots: A (Alpine, musl), P (the same programs one Alpine release
# apart from A: the "apk upgrade" test) and D (Devuan, glibc). The defaults are
# MBP5's (2026-12-04: A = 3.24.0, Python 3.14.5; P = 3.24.2, Python 3.14.7).
# Devuan's /usr/local/bin can hold native SmallCLUE links, which never reach
# the JIT, so every Devuan command names /usr/bin.
set -u
ISH=${ISH:-./build-o2/ish}
STITCH=${STITCH:-$HOME/stitch}
OUT=$STITCH/prof
LOG=$STITCH/log
mkdir -p "$OUT" "$LOG"
A=${A:-build/alpine-arm64-test}
D=${D:-build/devuan-arm64-db}     # not kept in build/: tools/test-root.sh devuan-arm64-db
P=${P:-build/alpine-arm64-324}
PYBENCH=${PYBENCH:-tests/bench-ab/pybench.py}
SRCS="native_coreutils fuse_basic socket_kill fakefs_inode_alias sock_timeo_eintr mount_lazy_detached fs_chown_kills_privs proc_net_socket_ids"

w() { # name root script [stdin-file]
    local name=$1 root=$2 script=$3 in=${4:-/dev/null}
    case " ${ONLY:-$name} " in *" $name "*) ;; *) return ;; esac
    local t0=$(date +%s)
    ISH_JIT_PROFILE=$OUT/$name.prof $ISH -f "$root" /bin/sh -c "$script" > "$LOG/$name.out" 2>&1 < "$in"
    local rc=$?
    echo "$name rc=$rc $(( $(date +%s) - t0 ))s $(wc -l < "$OUT/$name.prof" 2>/dev/null) lines" | tee -a "$LOG/summary.txt"
}

gcc_script() { # gcc path
    echo "cd /tmp; for f in $SRCS; do $1 -O2 -c -o /tmp/st-gcc.o /AOK/tests/\$f.c || echo FAIL \$f; done; rm -f /tmp/st-gcc.o"
}
gzip_script() { # seq gzip
    echo "$1 1 2000000 > /tmp/st.txt; $2 -6 -c /tmp/st.txt > /tmp/st.gz; $2 -dc /tmp/st.gz | wc -c; rm -f /tmp/st.txt /tmp/st.gz"
}
ssl_script() { # openssl
    echo "$1 speed -seconds 1 -bytes 16384 sha256 sha512 aes-128-cbc 2>&1 | tail -4; $1 speed -seconds 1 rsa2048 ecdsap256 2>&1 | tail -4"
}
dig_script() { # seq, then digest programs
    local seq=$1; shift
    local s="$seq 1 1500000 > /tmp/st.txt;"
    for d in "$@"; do s="$s $d /tmp/st.txt;"; done
    echo "$s rm -f /tmp/st.txt"
}

ONLY="${*:-}"
[ -n "$ONLY" ] || unset ONLY

# A: Alpine (musl)
w a-py   $A "/usr/bin/python3 -" "$PYBENCH"
w a-7z   $A "/usr/bin/7z b 1 -mmt1 -md22"
w a-gcc  $A "$(gcc_script /usr/bin/gcc)"
w a-gzip $A "$(gzip_script /usr/bin/seq /bin/gzip)"
w a-ssl  $A "$(ssl_script /usr/bin/openssl)"
w a-dig  $A "$(dig_script /usr/bin/seq /usr/bin/sha256sum /usr/bin/sha512sum /usr/bin/md5sum)"
w a-node $A "/usr/bin/node -e 'let a=[];for(let i=0;i<200000;i++)a.push({id:i,name:\"n\"+(i*7919%100003),v:i%97});let s=JSON.stringify(a);let b=JSON.parse(s);let m=new Map();for(const o of b)m.set(o.v,(m.get(o.v)||0)+o.id);let t=0;for(const [k,v] of m)t+=v%1000;console.log(s.length,t)'"
w a-sh   $A 'i=0; n=0; while [ $i -lt 20000 ]; do i=$((i+1)); case $i in *7) n=$((n+i));; esac; done; echo $n; /usr/bin/seq 1 200000 | /usr/bin/awk "{s+=\$1%7} END{print s}"; /usr/bin/seq 1 200000 | /usr/bin/sort -r | head -1'

# D: Devuan (glibc)
w d-gcc  $D "$(gcc_script /usr/bin/gcc)"
w d-gzip $D "$(gzip_script /usr/bin/seq /usr/bin/gzip)"
w d-ssl  $D "$(ssl_script /usr/bin/openssl)"
w d-dig  $D "$(dig_script /usr/bin/seq /usr/bin/sha256sum /usr/bin/sha512sum /usr/bin/md5sum /usr/bin/b2sum)"
w d-sql  $D "/usr/bin/sqlite3 :memory: \"CREATE TABLE t(a INTEGER PRIMARY KEY, b TEXT, c INTEGER); WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM r WHERE x<200000) INSERT INTO t SELECT x, printf('row%08d', x*7919 % 1000003), x % 97 FROM r; CREATE INDEX tb ON t(b); SELECT c, count(*), sum(a), max(b) FROM t GROUP BY c ORDER BY 2 DESC LIMIT 3; SELECT count(*) FROM t WHERE b LIKE 'row00%'; SELECT count(*) FROM t t1 JOIN t t2 ON t1.a = t2.c WHERE t1.c < 50;\""
w d-perl $D "/usr/bin/perl -e 'my %h; for my \$i (1..300000) { my \$k = \"k\" . (\$i * 7919 % 100003); \$h{\$k} .= \"x\"; } my \$s = 0; for (sort keys %h) { \$s += length(\$h{\$_}) if /k1\\d+3\$/ } my \$t = join(\",\", 1..50000); my @p = split /,/, \$t; \$t =~ s/(\\d)(\\d)/\$2\$1/g; print \"\$s \", scalar(@p), \" \", length(\$t), \"\\n\"'"
w d-awk  $D '/usr/bin/seq 1 400000 | /usr/bin/gawk "{k=\$1%1009; s[k]+=\$1; n[k]++} END{for(k in s) t+=s[k]/n[k]; print t}"; /usr/bin/seq 1 300000 | /usr/bin/sort -r | /usr/bin/head -1'

# P: the same programs as A, a point release apart -- the "apk upgrade" test
w p-py   $P "/usr/bin/python3 -" "$PYBENCH"
w p-7z   $P "/usr/bin/7z b 1 -mmt1 -md22"
w p-gcc  $P "$(gcc_script /usr/bin/gcc)"
w p-gzip $P "$(gzip_script /usr/bin/seq /bin/gzip)"
w p-dig  $P "$(dig_script /usr/bin/seq /usr/bin/sha256sum /usr/bin/sha512sum /usr/bin/md5sum)"
w p-sh   $P 'i=0; n=0; while [ $i -lt 20000 ]; do i=$((i+1)); case $i in *7) n=$((n+i));; esac; done; echo $n; /usr/bin/seq 1 200000 | /usr/bin/awk "{s+=\$1%7} END{print s}"; /usr/bin/seq 1 200000 | /usr/bin/sort -r | head -1'

# NA, ND: small text tools that no table is trained on (groups na and nd, which
# [adp]-* does not match), for the C library check: jitprof-stitch.py --unseen
# na,nd. busybox in A; GNU tools and mawk in D.
for r in A D; do
    [ $r = A ] && root=$A || root=$D
    [ $r = A ] && awk=/usr/bin/awk || awk=/usr/bin/mawk
    n=n$(echo $r | tr AD ad)
    w $n-find $root '/usr/bin/find /usr -type f | /usr/bin/sort | /usr/bin/wc -l'
    w $n-ls   $root '/bin/ls -lR /usr | /usr/bin/wc -l'
    w $n-grep $root '/bin/grep -r -c -E "static|inline" /usr/include | /usr/bin/wc -l'
    w $n-tar  $root '/bin/tar cf - /usr/include | /usr/bin/wc -c'
    w $n-sed  $root '/usr/bin/yes abc123def | /usr/bin/head -n 300000 | /bin/sed "s/[0-9]/N/g" | /usr/bin/wc -c'
    w $n-awk  $root "$awk \"BEGIN{for(i=0;i<200000;i++) printf \\\"%d %s %x\\\\n\\\", i, \\\"k\\\" i, i*7}\" | /usr/bin/wc -c"
done
echo ALL-DONE >> "$LOG/summary.txt"
