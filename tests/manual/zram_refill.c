// A compressed pool that has been full must work again once it is empty.
//
// The pool kept every slab it had ever made, so its size only went up, and
// background reclaim in RAM-only mode stopped once that size reached the cap.
// One program filling the pool therefore switched compression off for every
// program after it, for the rest of the launch, and left the whole pool resident
// with nothing in it. Measured on an M4 iPad: 307 MB held for 784 KB of live
// data (2026-12-25).
//
// So: a child fills the pool and exits. Then (1) the pool's memory must have been
// given back, and (2) memory this process leaves idle must be compressed with
// nothing forcing it. (2) is read from this process's own VmSwap, because the
// `stores` counter moves for every other process too.
//
//     ISH_GUEST_MEM_BUDGET_MB=1200 ISH_GUEST_MEM_HEADROOM_MB=100 \
//     ISH_GUEST_SWAP_MB=0 ISH_GUEST_ZSWAP_MB=128 \
//         ./build/ish -f <root> /AOK/tests/zram_refill
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "test_common.h"

#define MB             (1024ull * 1024)
#define IDLE_MB        64
#define SETTLE_SECONDS 60

// The first number on the line that starts with `name`.
static unsigned long long field(const char *path, const char *name, int *ok) {
    *ok = 0;
    unsigned long long value = 0;
    char line[256];
    size_t len = strlen(name);
    FILE *f = fopen(path, "r");
    if (f == NULL)
        return 0;
    while (fgets(line, sizeof line, f) != NULL) {
        const char *p = line + strspn(line, " \t");
        if (strncmp(p, name, len) != 0 || strchr(" \t:", p[len]) == NULL)
            continue;
        p += len;
        while (*p != '\0' && (*p < '0' || *p > '9'))
            p++;
        *ok = *p != '\0';
        value = strtoull(p, NULL, 10);
        break;
    }
    fclose(f);
    return value;
}

static int ram_only(void) {
    char line[256];
    int yes = 0;
    FILE *f = fopen("/proc/ish/swap", "r");
    if (f == NULL)
        return 0;
    while (fgets(line, sizeof line, f) != NULL)
        if (strncmp(line, "backing", 7) == 0 && strstr(line, "NO file") != NULL)
            yes = 1;
    fclose(f);
    return yes;
}

static void nap(void) {
    struct timespec ts = { .tv_sec = 1, .tv_nsec = 0 };
    nanosleep(&ts, NULL);
}

// `noise` bytes of every 4096 do not compress, so a frame costs the pool at least
// that fraction of itself. The rest is one value.
static unsigned char *region(size_t size, size_t noise) {
    unsigned char *p = mmap(NULL, size, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED)
        return NULL;
    uint32_t x = 1;
    for (size_t at = 0; at < size; at += 4) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        uint32_t word = at % 4096 < noise ? x : 0x5a5a5a5a;
        memcpy(p + at, &word, 4);
    }
    return p;
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(300));

    int ok;
    unsigned long long cap_mb = field("/proc/ish/zswap", "on", &ok);
    if (!ok || !ram_only()) {
        printf("zram_refill: SKIP (needs compressed memory with no swap file: "
               "ISH_GUEST_SWAP_MB=0 with ISH_GUEST_ZSWAP_MB)\n");
        return 0;
    }
    // Over half of each frame is noise, so a frame takes a slab to itself and a
    // region a quarter over the cap is more than the pool can hold.
    size_t fill = (size_t) (cap_mb * MB / 4 * 5);
    unsigned long long headroom_mb = field("/proc/ish/mem_guard", "headroom", &ok);
    if (!ok || headroom_mb < 2 * cap_mb + fill / MB) {
        printf("zram_refill: SKIP (%llu MB of headroom is not enough to fill a "
               "%llu MB pool)\n", headroom_mb, cap_mb);
        return 0;
    }

    int ready[2];
    if (pipe(ready) != 0) {
        perror("pipe");
        return 1;
    }
    pid_t child = fork();
    if (child == 0) {
        char c = region(fill, 2400) != NULL ? 'y' : 'n';
        if (write(ready[1], &c, 1) != 1)
            _exit(1);
        for (;;)
            pause();
    }
    char c = 'n';
    if (child < 0 || read(ready[0], &c, 1) != 1 || c != 'y') {
        printf("zram_refill: FAIL (the child could not map %zu MB)\n", fill / (size_t) MB);
        return 1;
    }

    // Forced, because filling a pool at the housekeeping rate takes minutes.
    unsigned long long full_kb = 0;
    for (int i = 0; i < 30 && full_kb < cap_mb * 1024 * 95 / 100; i++) {
        FILE *ev = fopen("/proc/ish/swap_evict", "w");
        int err = ev == NULL ? errno : 0;
        if (ev != NULL) {
            fprintf(ev, "%d\n", (int) child);
            if (fclose(ev) != 0)
                err = errno;
        }
        if (err == EPERM || err == EACCES) {
            printf("zram_refill: SKIP (forcing an eviction needs root: %s)\n",
                   strerror(err));
            kill(child, SIGKILL);
            waitpid(child, NULL, 0);
            return 0;
        }
        nap();
        full_kb = field("/proc/ish/zswap", "pool", &ok);
    }
    // One more pass of the background sweep, so that it has met the full pool.
    for (int i = 0; i < 5; i++)
        nap();
    kill(child, SIGKILL);
    waitpid(child, NULL, 0);
    if (full_kb < cap_mb * 1024 * 95 / 100) {
        printf("zram_refill: FAIL (the pool only reached %llu KB of its %llu MB, so "
               "the case under test was not set up)\n", full_kb, cap_mb);
        return 1;
    }

    unsigned long long left_kb = full_kb;
    for (int i = 0; i < 10 && left_kb > full_kb / 4; i++) {
        nap();
        left_kb = field("/proc/ish/zswap", "pool", &ok);
    }
    test_logf("pool %llu KB with the child, %llu KB without it\n", full_kb, left_kb);
    test_check(left_kb <= full_kb / 4,
               "the pool still occupies %llu KB of %llu KB after its owner exited",
               left_kb, full_kb);

    unsigned char *idle = region(IDLE_MB * MB, 1400);
    if (!test_check(idle != NULL, "could not map %d MB: %s", IDLE_MB, strerror(errno)))
        return finish_suite("zram_refill");
    // More than a stray frame or two of the program's own.
    unsigned long long swapped_kb = 0;
    int waited = 0;
    for (; waited < SETTLE_SECONDS && swapped_kb < 1024; waited++) {
        nap();
        swapped_kb = field("/proc/self/status", "VmSwap", &ok);
    }
    test_logf("%llu KB of this process compressed after %d s idle\n", swapped_kb, waited);
    test_check(swapped_kb >= 1024,
               "%d MB left idle for %d s and only %llu KB of it was compressed: "
               "background reclaim did not resume after the pool had been full",
               IDLE_MB, waited, swapped_kb);
    munmap(idle, IDLE_MB * MB);
    return finish_suite("zram_refill");
}
