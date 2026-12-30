// Memory that is used again soon after it was compressed is left alone for longer the next time.
//
// Two sweeps unused, some seconds, make memory cold, and nothing remembered what
// had come back. So what a program uses every ten seconds or every minute went
// out and came back each time, for good: an A10X iPad compressed 4.5 GB in nine
// hours, 89% of it came back, and 24 MB was compressed at the end.
//
//   1. 4 MB used every 15 s goes out once or twice, and then stays.
//   2. 16 MB nobody uses goes out, and is out at the end.
//   3. Off the screen the first goes out too: there it is the app's size that
//      counts, and there may be seconds.
//
// Each round has 8 MB more that is used once and never again. By itself the 4 MB
// proves nothing: with little else going out, its coming back is over half, the
// thrash guard stops reclaim for ten seconds, and an old kernel leaves it alone too.
//
// It takes compressed memory, and root for the third:
//     ISH_GUEST_MEM_BUDGET_MB=1200 ISH_GUEST_MEM_HEADROOM_MB=100 ...
//     ISH_GUEST_SWAP_MB=0 ISH_GUEST_ZSWAP_MB=128 ./build/ish ...
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#include "test_common.h"

#define USED_KB   (4 * 1024)
#define IDLE_KB   (16 * 1024)
#define ONCE_KB   (8 * 1024)
#define EVERY_SECS 15
#define MAX_ROUNDS 9        // until it has gone out, and then some
#define STAYS       3       // rounds in a row it has to have stayed

static int says(const char *path, const char *text) {
    char line[256];
    int found = 0;
    FILE *f = fopen(path, "r");
    if (f == NULL)
        return 0;
    while (!found && fgets(line, sizeof line, f) != NULL)
        found = strstr(line, text) != NULL;
    fclose(f);
    return found;
}

// How much of the mapping at `p` is out, in KB.
static long out_kb(const void *p) {
    char line[512];
    long n = -1;
    int here = 0;
    FILE *f = fopen("/proc/self/smaps", "r");
    if (f == NULL)
        return -1;
    while (fgets(line, sizeof line, f) != NULL) {
        unsigned long long from, to;
        if (sscanf(line, "%llx-%llx ", &from, &to) == 2)
            here = (uintptr_t) p >= from && (uintptr_t) p < to;
        else if (here && strncmp(line, "Swap:", 5) == 0)
            n = atol(line + 5);
    }
    fclose(f);
    return n;
}

static int command(const char *word) {
    FILE *f = fopen("/proc/ish/swap", "w");
    if (f == NULL)
        return errno;
    fprintf(f, "%s\n", word);
    return fclose(f) == 0 ? 0 : errno;
}

static unsigned char *region(size_t kb) {
    size_t size = kb * 1024;
    // A page nobody may touch on either side, so that it is a line of its own in smaps.
    unsigned char *p = mmap(NULL, size + 128 * 1024, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (!test_check(p != MAP_FAILED, "mapping %zu KB: %s", kb, strerror(errno)))
        exit(finish_suite("swap_learns"));
    p = (unsigned char *) (((uintptr_t) p + 65536) & ~(uintptr_t) 65535);
    if (!test_check(mmap(p, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == p,
                    "mapping %zu KB: %s", kb, strerror(errno)))
        exit(finish_suite("swap_learns"));
    for (size_t at = 0; at < size; at++)
        p[at] = (unsigned char) (at / 64);
    return p;
}

static size_t wrong(const unsigned char *p, size_t kb) {
    size_t bad = 0;
    for (size_t at = 0; at < kb * 1024; at += 64)
        bad += p[at] != (unsigned char) (at / 64);
    return bad;
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(300));

    if (!says("/proc/ish/zswap", "cap ")) {
        printf("swap_learns: SKIP (compressed memory is off; set ISH_GUEST_ZSWAP_MB)\n");
        return 0;
    }
    int err = command("foreground");
    if (err != 0) {
        printf("swap_learns: SKIP (writing /proc/ish/swap takes root: %s)\n", strerror(err));
        return 0;
    }
    unsigned char *idle = region(IDLE_KB), *used = region(USED_KB);
    size_t bad = 0;
    int went = 0, stayed = 0;
    for (int round = 0; round < MAX_ROUNDS && stayed < STAYS; round++) {
        unsigned char *once = region(ONCE_KB);
        sleep(EVERY_SECS);
        long out = out_kb(used);
        test_logf("round %d: %ld KB of %d out, %ld of the idle %d\n", round, out, USED_KB, out_kb(idle), IDLE_KB);
        if (out > USED_KB / 8) {
            went++;
            stayed = 0;
        } else if (went > 0) {
            stayed++;
        }
        bad += wrong(used, USED_KB);
        munmap(once, ONCE_KB * 1024);
    }
    test_check(went > 0, "the %d KB used every %d s never went out, so nothing was tried", USED_KB, EVERY_SECS);
    test_check(went == 0 || stayed >= STAYS, "%d KB used every %d s went out %d times and did not learn to stay",
               USED_KB, EVERY_SECS, went);
    long out = out_kb(idle);
    test_check(out >= IDLE_KB * 3 / 4, "%ld KB of the %d nobody uses are out", out, IDLE_KB);

    err = command("background");
    test_check(err == 0, "going off the screen: %s", strerror(err));
    for (int i = 0; i < 40 && (out = out_kb(used)) < USED_KB * 3 / 4; i++)
        usleep(500 * 1000);
    test_check(out >= USED_KB * 3 / 4, "off the screen %ld KB of the %d went out in 20 s", out, USED_KB);
    command("foreground");
    bad += wrong(used, USED_KB) + wrong(idle, IDLE_KB);
    test_check(bad == 0, "%zu places did not read back", bad);
    return finish_suite("swap_learns");
}
