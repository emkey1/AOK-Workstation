#!/bin/bash
# cli-baseline.sh ISH ROUNDS [root ...] -- guest speed on the command-line ish
#
# The code cleanup's speed baseline (docs/code_cleanup_plan.md, Phase 0) and
# its later comparisons: run from a checkout with the test roots in build/
# (MBP5's ~/git/ish-AOK), with ISH an optimised build (build-o2/ish, never
# build/, which is -O0). Each round runs every root once, in turn, so drift
# lands on all of them alike: 7-Zip's single-thread benchmark (Tot MIPS,
# higher is better) where the root has 7z, and pybench.py (ms, lower is
# better; min of 3 inside) where it has python3. Guest address randomisation
# is off, because it alone moves timings by several percent.
#
# One line per root per round on stdout; the median of each column per root at
# the end. Two builds compare by running this for each, interleaved by round
# (ROUNDS=1, alternating), not one after the other.
set -euo pipefail
ish=$1 rounds=$2; shift 2
roots=("$@")
[[ ${#roots[@]} -gt 0 ]] || roots=(alpine-amd64-test alpine-arm64-test alpine-i386-test alpine-riscv64-test)
here=$(cd "$(dirname "$0")" && pwd)
export ISH_RANDOMIZE_VA_SPACE=0
out=$(mktemp)
trap 'rm -f "$out"' EXIT
for r in $(seq 1 "$rounds"); do
    for root in "${roots[@]}"; do
        d=build/$root
        line="r$r $root"
        if [[ -e $d/data/usr/bin/7z ]]; then
            sz=$("$ish" -f "$d" /usr/bin/7z b 1 -mmt1 -md22 < /dev/null 2>&1 | awk '/^Tot:/{print $NF}' | tail -1)
            line="$line 7z=${sz:-FAIL}"
        fi
        if [[ -e $d/data/usr/bin/python3 ]]; then
            py=$("$ish" -f "$d" /usr/bin/python3 - < "$here/pybench.py" 2>&1 | tail -1)
            line="$line $py"
        fi
        echo "$line" | tee -a "$out"
    done
done
python3 - "$out" <<'EOF'
import collections, statistics, sys
cols = collections.defaultdict(lambda: collections.defaultdict(list))
for line in open(sys.argv[1]):
    f = line.split()
    for kv in f[2:]:
        k, _, v = kv.partition('=')
        if v.isdigit():
            cols[f[1]][k].append(int(v))
print('\nmedian per root')
for root, c in cols.items():
    print('%-22s %s' % (root, ' '.join('%s=%g' % (k, statistics.median(v)) for k, v in c.items())))
EOF
