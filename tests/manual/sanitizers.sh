#!/bin/sh
# sanitizers.sh -- gcc's sanitizers run, and find what they are for.
#     tests/manual/sanitizers.sh [root]     (needs gcc with libsanitizer: Devuan)
#
# None of the first three started before 2026-12-25: each works out a map of
# the whole address space from where the stack is (tests/manual/
# address_layout.c), and AddressSanitizer ends by starting LeakSanitizer's
# inspector (clone_untraced.c). A program with nothing wrong has to pass and
# one with a fault has to be told of it, since one that never got going
# prints no fault either.
#
# They reserve terabytes, and AOK has twice built page tables for that, at
# gigabytes of host memory a second: for a fork (fork_reservation.c) and for
# many scattered touches (mmap_lazy_sparse.c). So this watches what the run
# takes and kills it past MAX_MB. Do not run one without that.
set -e
MAX_MB=${MAX_MB:-3072}
REPO=$(cd "$(dirname "$0")/../.." && pwd)
ISH=${ISH:-$REPO/build/ish}
ROOT=${1:-$REPO/build/devuan-amd64-test}
WORK=$(mktemp -d "${TMPDIR:-/tmp}/aok-sanitizers.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

cat > "$WORK/p.c" <<'C'
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
static int shared;
static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
static void *locked(void *a) { for (int i = 0; i < 1000; i++) { pthread_mutex_lock(&m); shared++; pthread_mutex_unlock(&m); } return a; }
static void *racy(void *a) { for (int i = 0; i < 1000; i++) shared++; return a; }
static void two(void *(*f)(void *)) {
    pthread_t t[2];
    for (int i = 0; i < 2; i++) pthread_create(&t[i], NULL, f, NULL);
    for (int i = 0; i < 2; i++) pthread_join(t[i], NULL);
}
static __attribute__((noinline)) int past(volatile int *a, int n) { return a[n]; }
static __attribute__((noinline)) void lose(void) { char *volatile p = malloc(77); p = NULL; }
int main(int argc, char **argv) {
    const char *what = argc > 1 ? argv[1] : "";
    volatile int big = INT_MAX;
    if (!strcmp(what, "clean")) {
        char *p = malloc(1 << 20); memset(p, 1, 1 << 20); free(p);
        two(locked);
        pid_t pid = fork();
        if (pid == 0) _exit(0);
        int st; waitpid(pid, &st, 0);
        printf("clean %d %d\n", shared, st);
    } else if (!strcmp(what, "heap")) { char *p = malloc(8); p[0] = 1; int r = ((volatile char *) p)[7 + argc]; free(p); return r;
    } else if (!strcmp(what, "stack")) { volatile int a[4] = {0}; return past(a, 3 + argc);
    } else if (!strcmp(what, "free")) { char *volatile p = malloc(8); free(p); return p[0];
    } else if (!strcmp(what, "leak")) { lose();
    } else if (!strcmp(what, "overflow")) { big += argc; printf("%d\n", big);
    } else if (!strcmp(what, "race")) two(racy);
    return 0;
}
C
cat > "$WORK/go.sh" <<'G'
cd /tmp || exit 1
D=$(mktemp -d /tmp/sanitizers.XXXXXX) && cd "$D" || exit 1
echo 'int main(void) { return 0; }' > a.c
gcc -fsanitize=address -o a a.c 2>/dev/null || { echo NOSAN; exit 0; }
for s in address leak undefined thread; do
    gcc -g -O1 -fsanitize=$s -o $s /realmnt/p.c -lpthread || { echo "BUILD $s"; exit 1; }
done
t() { # sanitizer, what to do, what it must say
    out=$(timeout -s KILL 20 ./$1 $2 2>&1); rc=$?
    case $out in *"$3"*) echo "ok $1 $2";; *) echo "WRONG $1 $2 rc=$rc: $(echo "$out" | head -c 600 | tr '\n' '|')";; esac
}
for s in address leak undefined thread; do t $s clean 'clean 2000 0'; done
t address heap 'heap-buffer-overflow'
t address stack 'stack-buffer-overflow'
t address free 'heap-use-after-free'
t address leak '77 byte(s) leaked'
t leak leak '77 byte(s) leaked'
t undefined overflow 'signed integer overflow'
t thread race 'data race'
cd /tmp && rm -f "$D"/a "$D"/a.c "$D"/address "$D"/leak "$D"/undefined "$D"/thread && rmdir "$D"
echo DONE
G
# MiB resident and compressed: footprint on a Mac, whose resident figure leaves
# out what was compressed; ps elsewhere.
used_mb() {
    if command -v footprint > /dev/null 2>&1; then
        footprint -p "$1" 2>/dev/null | awk '/Footprint:/ { for (i = 1; i < NF; i++) if ($i == "Footprint:") {
            m = $(i + 1); u = $(i + 2); if (u == "KB") m /= 1024; if (u == "GB") m *= 1024; if (u == "TB") m *= 1048576; printf "%d", m; exit } }'
    else
        ps -o rss= -p "$1" 2>/dev/null | awk '{ printf "%d", $1 / 1024 }'
    fi
}
ISH_REAL_MNT=$WORK "$ISH" -f "$ROOT" /bin/sh /realmnt/go.sh < /dev/null > "$WORK/out" 2>&1 &
PID=$!
SECS=0
while kill -0 "$PID" 2>/dev/null; do
    MB=$(used_mb "$PID" || true)
    if [ "${MB:-0}" -gt "$MAX_MB" ] || [ "$SECS" -ge 180 ]; then
        echo "WRONG killed at ${MB:-0} MB after $SECS s" >> "$WORK/out"
        kill -9 "$PID"
        break
    fi
    sleep 1
    SECS=$((SECS + 1))
done
wait "$PID" 2>/dev/null || true
sed 's/^/  /' "$WORK/out"
if grep -q '^NOSAN' "$WORK/out"; then echo "sanitizers: SKIP (this gcc has no sanitizers)"; exit 0; fi
! grep -q '^WRONG killed' "$WORK/out" || { echo "sanitizers: FAIL (killed)"; exit 1; }
grep -q '^DONE' "$WORK/out" || { echo "sanitizers: FAIL (did not finish)"; exit 1; }
! grep -q '^WRONG' "$WORK/out" || { echo "sanitizers: FAIL"; exit 1; }
[ "$(grep -c '^ok ' "$WORK/out")" -eq 11 ] || { echo "sanitizers: FAIL (not 11 checks)"; exit 1; }
echo "sanitizers: PASS"
