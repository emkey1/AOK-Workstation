// The thrash guard stops background reclaim for ten seconds when what it put away comes straight back, and only then.
//
// It compared what came back with what had gone out in one 500 ms pass, however
// little that was. On an M4 iPad 144 KB back of 240 KB out stopped reclaim, two
// seconds after the app had left the screen, and iOS ends an app off the screen
// for its size: 16 MB of 128 was compressed in the time instead of all of it.
//
//   1. 128 KB that is used again each time it has gone out must not stop it.
//   2. 64 MB used the same way must.
//
//   3. The log says so once, however often it happens. An iPad's had 334 lines
//      of it after nine hours.
//
// "backoffs" in /proc/ish/swap counts the pauses, and says how much the last was
// over: on a device other programs use memory again too, and a pause over a
// megabyte of theirs is as it should be. Both parts run as off the screen, where
// reclaim is quick. It takes compressed memory or a swap file:
//     ISH_GUEST_MEM_BUDGET_MB=1200 ISH_GUEST_MEM_HEADROOM_MB=100 ...
//     ISH_GUEST_SWAP_MB=256 ISH_GUEST_ZSWAP_MB=128 ./build/ish ...
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "test_common.h"

#define FEW_KB      128
#define FEW_SECS    25
#define MANY_KB     (64 * 1024)
#define MANY_SECS   60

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

// How often reclaim has paused itself: "thrashing  no  (12 backoffs)".
static long pauses(void) {
    char line[256];
    long n = -1;
    FILE *f = fopen("/proc/ish/swap", "r");
    if (f == NULL)
        return -1;
    while (fgets(line, sizeof line, f) != NULL)
        if (strncmp(line, "thrashing", 9) == 0 && strchr(line, '(') != NULL)
            n = atol(strchr(line, '(') + 1);
    fclose(f);
    return n;
}

// How much the last of them was over: "(12 backoffs, the last over 1024 KB put away)".
static long last_pause_kb(void) {
    char line[256], *at;
    long n = 0;
    FILE *f = fopen("/proc/ish/swap", "r");
    if (f == NULL)
        return -1;
    while (fgets(line, sizeof line, f) != NULL)
        if (strncmp(line, "thrashing", 9) == 0 && (at = strstr(line, "the last over ")) != NULL)
            n = atol(at + strlen("the last over "));
    fclose(f);
    return n;
}

// Lines about it in the kernel's log.
static int log_lines(void) {
    static char log[1 << 20];
    long n = syscall(SYS_syslog, 3 /* SYSLOG_ACTION_READ_ALL */, log, (int) sizeof log - 1);
    log[n > 0 ? n : 0] = '\0';
    int lines = 0;
    for (char *p = log; (p = strstr(p, "background reclaim")) != NULL; p++)
        lines++;
    return lines;
}

static long swapped_kb(void) {
    char line[256];
    long n = 0;
    FILE *f = fopen("/proc/self/status", "r");
    if (f == NULL)
        return 0;
    while (fgets(line, sizeof line, f) != NULL)
        if (strncmp(line, "VmSwap:", 7) == 0)
            n = atol(line + 7);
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

static double now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double) ts.tv_sec + (double) ts.tv_nsec / 1e9;
}

// Keeps `kb` of memory that is used again as soon as half of it has gone out,
// for `secs`, or until reclaim has paused if `until_pause`. Returns how much
// came back, in KB.
static long use_again(size_t kb, double secs, int until_pause, long before) {
    size_t size = kb * 1024;
    unsigned char *p = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (!test_check(p != MAP_FAILED, "mapping %zu KB: %s", kb, strerror(errno)))
        return 0;
    for (size_t at = 0; at < size; at++)
        p[at] = (unsigned char) (at / 64);
    long base = swapped_kb(), came_back = 0;
    size_t bad = 0;
    double end = now() + secs;
    while (now() < end && !(until_pause && pauses() > before)) {
        long out = swapped_kb() - base;
        if (out >= (long) kb / 2) {
            for (size_t at = 0; at < size; at += 64)
                bad += p[at] != (unsigned char) (at / 64);
            came_back += out;
            base = swapped_kb();
        }
        struct timespec ts = { .tv_nsec = 50 * 1000000 };
        nanosleep(&ts, NULL);
    }
    test_check(bad == 0, "%zu places of the %zu KB did not read back", bad, kb);
    munmap(p, size);
    return came_back;
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(200));

    if (!says("/proc/ish/zswap", "cap ")) {
        printf("swap_thrash_guard: SKIP (compressed memory is off; set ISH_GUEST_ZSWAP_MB "
               "with ISH_GUEST_SWAP_MB)\n");
        return 0;
    }
    int err = command("background");
    if (err != 0) {
        printf("swap_thrash_guard: SKIP (writing /proc/ish/swap takes root: %s)\n", strerror(err));
        return 0;
    }
    // Let what the tests before left behind go out first.
    sleep(3);

    long before = pauses();
    test_check(before >= 0, "/proc/ish/swap says how often reclaim paused");
    long back = use_again(FEW_KB, FEW_SECS, 0, 0);
    long after = pauses();
    test_check(back >= FEW_KB, "%ld KB of %d came back in %d s, so nothing was tried", back, FEW_KB, FEW_SECS);
    test_check(after == before || last_pause_kb() >= 1024, "reclaim paused %ld times in %d s, the last over "
               "%ld KB, and %ld KB came back here", after - before, FEW_SECS, last_pause_kb(), back);

    before = pauses();
    back = use_again(MANY_KB, MANY_SECS, 1, before);
    after = pauses();
    test_check(after > before, "reclaim did not pause, though %ld MB came straight back", back / 1024);
    int lines = log_lines();
    test_check(lines <= 1, "the log has %d lines about reclaim pausing", lines);

    command("foreground");
    return finish_suite("swap_thrash_guard");
}
