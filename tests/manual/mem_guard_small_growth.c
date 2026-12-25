// The jetsam headroom guard must never refuse a SMALL growth.
//
// kernel/mmap.c refuses guest address-space growth when the app is close to its
// iOS memory limit, so a runaway guest gets clean ENOMEMs instead of the app
// being jetsammed. That guard used to ignore how much was being asked for, and
// the difference between those two answers is the difference between a
// constrained guest and a dead one.
//
// MEASURED on a device, 2026-09-07, after `stress --vm-bytes 5.5G`:
//
//     WARNING: 744(stress) mmap refused, low iOS memory headroom (len=0x140001000)
//     WARNING: 745(zsh) mmap refused, low iOS memory headroom (len=0x100000)
//
// The first is the guard working. The second is a shell denied a MEGABYTE nine
// seconds later, with stress already dead and 1228 MB of the app's own headroom
// free -- and it is fatal, because a guest that cannot get a megabyte cannot
// start a process, cannot exec, and cannot run the command that would fix it.
// Every command after it failed; the guest was bricked until the app restarted.
//
// Refusing a small request buys almost nothing: anonymous growth here is a lazy
// reservation that costs the app nothing until the pages are touched, and
// touching them is policed separately by mem_fault_backpressure, which throttles
// and ultimately OOM-kills on evidence of sustained growth. See
// mem_growth_refused in kernel/mmap.c.
//
// The guard is off unless the build is told what ceiling to defend, so this test
// SKIPS rather than passing vacuously. To run it for real:
//
//     ISH_GUEST_MEM_BUDGET_MB=512 ISH_GUEST_MEM_HEADROOM_MB=256 \
//         ./build/ish -f <root> /AOK/tests/mem_guard_small_growth
//
// The test takes the footprint past the floor itself, by as much as
// /proc/ish/mem_guard says is left. The app on a device needs a larger budget:
// it holds about 1.1 GB before the guest does anything. Swap and compressed memory
// must both be off (ISH_GUEST_SWAP_MB=0 ISH_GUEST_ZSWAP_MB=0 on a device, whose
// Settings may have them on): with either, a mapping makes room before it is
// refused, and it is refused only when there is none left to make.
#define _GNU_SOURCE
#include <errno.h>
#include <sys/mman.h>

#include "test_common.h"

// Comfortably under any exemption the guard computes, and the size a shell
// actually asks for -- the device log above shows zsh refused at exactly this.
#define SMALL_GROWTH (1024 * 1024)
// Comfortably over it, and over any headroom a phone has. This one SHOULD be
// refused: a test that only proved small allocations succeed would also pass
// against a guard that had been removed entirely.
// A 32-bit guest gets 1 GiB: 3 never fits there, with a guard or without one.
#define LARGE_GROWTH ((sizeof(void *) == 4 ? 1ull : 3ull) * 1024 * 1024 * 1024)
// The most this will touch to push the footprint past the floor. More than that
// to go means nobody set a budget, and a test should not eat a machine's memory
// to find out.
#define HOG_MAX_MB 1536
// The guard's smallest exemption, so that no step is itself refused.
#define HOG_STEP_MB 2
// How far past the reported distance to go: the app's own use moves meanwhile.
#define HOG_SLACK_MB 256

// A "  name    123 MB" line of /proc/ish/mem_guard, or -1.
static long guard_mb(const char *name) {
    FILE *f = fopen("/proc/ish/mem_guard", "r");
    if (f == NULL)
        return -1;
    char line[256], word[32];
    long value, found = -1;
    while (found < 0 && fgets(line, sizeof(line), f) != NULL)
        if (sscanf(line, " %31s %ld MB", word, &value) == 2 && strcmp(word, name) == 0)
            found = value;
    fclose(f);
    return found;
}

static int guard_is_engaged(void) {
    FILE *f = fopen("/proc/ish/mem_guard", "r");
    if (f == NULL)
        return 0;
    char line[256];
    int engaged = 0;
    while (fgets(line, sizeof(line), f) != NULL) {
        if (strstr(line, "growth refused now") != NULL && strstr(line, "YES") != NULL)
            engaged = 1;
    }
    fclose(f);
    return engaged;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "-v") == 0)
        test_verbose = 1;

    // Take the footprint up so the guard has something to refuse, and hold it
    // until the end: the guard has to be ENGAGED while the assertions run, which
    // is the whole point -- the first attempt at this test let the hog exit
    // first, and then it passed against the broken code too.
    long floor_mb = guard_mb("floor"), headroom_mb = guard_mb("headroom");
    long limit = headroom_mb - floor_mb + HOG_SLACK_MB;
    if (floor_mb <= 0 || headroom_mb < 0 || limit > HOG_MAX_MB) {
        printf("mem_guard_small_growth: SKIP (no floor within reach: headroom %ld MB, floor "
               "%ld MB; needs ISH_GUEST_MEM_BUDGET_MB and ISH_GUEST_MEM_HEADROOM_MB -- see "
               "the header)\n", headroom_mb, floor_mb);
        return 0;
    }
    long held = 0;
    int engaged = 0, wrongly_allowed = 0, refused = 0;
    // Engaging the guard is not the end of it: the app's own use moves by tens of
    // MB, and the footprint can be back under the mark a moment later. So a large
    // mapping that was allowed counts against the guard only if the guard was
    // engaged after it as well as before, and otherwise the footprint goes on up.
    while (!refused && wrongly_allowed < 3 && failures_total == 0 && held < limit) {
        if (!guard_is_engaged()) {
            char *hog = mmap(NULL, (size_t) HOG_STEP_MB * 1024 * 1024, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (hog == MAP_FAILED) {
                printf("FAIL: a %d MiB mapping was refused (%s)\n", HOG_STEP_MB, strerror(errno));
                failures_total++;
                break;
            }
            for (size_t i = 0; i < (size_t) HOG_STEP_MB * 1024 * 1024; i += 4096)
                hog[i] = 1;
            held += HOG_STEP_MB;
            continue;
        }
        engaged++;

        errno = 0;
        void *small = mmap(NULL, SMALL_GROWTH, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (small == MAP_FAILED) {
            printf("FAIL: a %d MiB mapping was refused while the guard was engaged (%s); "
                   "a guest that cannot get this cannot start a process\n",
                   SMALL_GROWTH / (1024 * 1024), strerror(errno));
            failures_total++;
            break;
        }
        // Touch it: a reservation that faults on first use would be the same
        // failure wearing a success.
        memset(small, 1, SMALL_GROWTH);
        munmap(small, SMALL_GROWTH);

        int before = guard_is_engaged();
        errno = 0;
        void *large = mmap(NULL, LARGE_GROWTH, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (large == MAP_FAILED) {
            refused = 1;
            if (test_verbose)
                printf("large growth refused, as it must be (%s)\n", strerror(errno));
        } else {
            wrongly_allowed += before && guard_is_engaged();
            munmap(large, LARGE_GROWTH);
        }
    }
    if (test_verbose)
        printf("held %ld MB (headroom was %ld, floor %ld), guard engaged %d times\n",
               held, headroom_mb, floor_mb, engaged);
    if (wrongly_allowed >= 3) {
        printf("FAIL: a %llu GiB mapping was allowed while the guard was engaged; "
               "the guard is not refusing anything\n",
               (unsigned long long) (LARGE_GROWTH / (1024 * 1024 * 1024)));
        failures_total++;
    } else if (!refused && failures_total == 0) {
        printf("mem_guard_small_growth: SKIP (the guard did not stay engaged: held %ld MB, "
               "headroom %ld MB, floor %ld MB)\n", held, guard_mb("headroom"), floor_mb);
        return 0;
    }
    return finish_suite("mem_guard_small_growth");
}
