// Compressed memory shrinks the app before anything is short, with a swap file
// or without, and quickly once the app is off the screen.
//
// iOS ends an app for its size, often for the machine's sake with the app far
// from its own limit. With a swap file the pool used to wait until the app was
// near that limit, so on an M4 iPad it held nothing after a whole session.
//
//   1. Every process is reached. A pass visits a few address spaces, and each
//      began at the top of the task list, so the later processes of a desktop
//      were never swept. Sixteen children leave memory idle; all must shrink.
//   2. Memory that does not compress stays where it is. A frame that needs more
//      than half a slab gets one to itself, and saves nothing.
//   3. None of it reaches the swap file.
//   4. Off the screen it goes fast: 128 MB in 20 s, where the steady pace moves
//      80 at most. With ISH_GUEST_MEM_PRESSURE=warn, as when iOS has said memory
//      is low, the same is asked without leaving the screen. 2 and 3 are not:
//      the throttle on a process that is growing may use the file then.
//      A hundred and twenty more processes stand by, as many on a desktop do: a
//      pass that visited 32 came to this one every fourth or fifth time.
//   5. It all reads back as it was.
//
//     ISH_GUEST_MEM_BUDGET_MB=1200 ISH_GUEST_MEM_HEADROOM_MB=100 ...
//     ISH_GUEST_SWAP_MB=512 ISH_GUEST_ZSWAP_MB=128 ./build/ish ...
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

#define MB        (1024ull * 1024)
#define CHILDREN  16
#define CHILD_MB  4
#define NOISE_MB  32
#define FAST_MB   128
#define FAST_SECS 20
#define CROWD     120

// The first number on the line that starts with `name`, blanks before it or not.
static unsigned long long field(const char *path, const char *name) {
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
        value = strtoull(p, NULL, 10);
        break;
    }
    fclose(f);
    return value;
}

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

static unsigned long long swapped_kb(pid_t pid) {
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/status", (int) pid);
    return field(path, "VmSwap");
}

static int command(const char *word) {
    FILE *f = fopen("/proc/ish/swap", "w");
    if (f == NULL)
        return errno;
    fprintf(f, "%s\n", word);
    return fclose(f) == 0 ? 0 : errno;
}

static void nap(void) {
    struct timespec ts = { .tv_sec = 1, .tv_nsec = 0 };
    nanosleep(&ts, NULL);
}

// `noise` bytes of every 4096 are random, and the rest one value that depends
// on where it is. Filling and checking are one walk, so they cannot disagree.
static size_t walk(unsigned char *p, size_t size, size_t noise, uint32_t seed, int check) {
    size_t bad = 0;
    uint32_t x = seed;
    for (size_t at = 0; at < size; at += 4) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        uint32_t want = at % 4096 < noise ? x : (uint32_t) (at / 4096) * 0x01010101u + seed;
        if (!check)
            memcpy(p + at, &want, 4);
        else if (memcmp(p + at, &want, 4) != 0)
            bad++;
    }
    return bad;
}

static unsigned char *region(size_t size) {
    unsigned char *p = mmap(NULL, size, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return p == MAP_FAILED ? NULL : p;
}

// A child that fills its memory, says so, leaves it alone until `go` closes,
// and exits 0 if it all reads back.
static pid_t sleeper(size_t size, size_t noise, uint32_t seed, int ready, const int go[2]) {
    pid_t pid = fork();
    if (pid != 0)
        return pid;
    close(go[1]);
    unsigned char *p = region(size);
    char c = p != NULL ? 'y' : 'n';
    if (p != NULL)
        walk(p, size, noise, seed, 0);
    if (write(ready, &c, 1) != 1 || p == NULL)
        _exit(2);
    if (read(go[0], &c, 1) != 0)
        _exit(3);
    _exit(walk(p, size, noise, seed, 1) == 0 ? 0 : 1);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(300));

    if (!says("/proc/ish/zswap", "cap ")) {
        printf("zswap_early: SKIP (compressed memory is off; set "
               "ISH_GUEST_ZSWAP_MB with ISH_GUEST_SWAP_MB)\n");
        return 0;
    }
    unsigned long long floor_mb = field("/proc/ish/mem_guard", "floor");
    unsigned long long headroom_mb = field("/proc/ish/mem_guard", "headroom");
    unsigned long long need_mb = 2 * floor_mb + CHILDREN * CHILD_MB + NOISE_MB + FAST_MB + 64;
    if (headroom_mb < need_mb) {
        printf("zswap_early: SKIP (%llu MB of headroom; under %llu the app would be "
               "short of memory, and then reclaim proves nothing)\n", headroom_mb, need_mb);
        return 0;
    }
    int warned = says("/proc/ish/mem_guard", "WARN");
    unsigned long long written = field("/proc/ish/swap", "bytes_written");

    int ready[2], go[2];
    if (pipe(ready) != 0 || pipe(go) != 0) {
        perror("pipe");
        return 1;
    }
    pid_t child[CHILDREN + 1];
    // First, so that it is swept as often as any of those it is compared with.
    child[CHILDREN] = sleeper(NOISE_MB * MB, 2600, 77, ready[1], go);
    for (int i = 0; i < CHILDREN; i++)
        child[i] = sleeper(CHILD_MB * MB, 512, 100 + i, ready[1], go);
    for (int i = 0; i <= CHILDREN; i++) {
        char c = 'n';
        if (child[i] < 0 || read(ready[0], &c, 1) != 1 || c != 'y') {
            printf("zswap_early: FAIL (a child could not fill its memory)\n");
            return 1;
        }
    }

    int reached = 0, waited = 0;
    for (; waited < 90 && reached < CHILDREN; waited++) {
        nap();
        reached = 0;
        for (int i = 0; i < CHILDREN; i++)
            reached += swapped_kb(child[i]) >= CHILD_MB * 1024 / 2;
    }
    test_check(reached == CHILDREN,
               "%d of %d idle processes were compressed in %d s", reached, CHILDREN, waited);
    unsigned long long noise_kb = swapped_kb(child[CHILDREN]);
    test_check(noise_kb < 1024 || warned,
               "%llu KB of %d MB that does not compress was put in the pool", noise_kb, NOISE_MB);

    // Before this process has the memory, or they would share it.
    pid_t crowd[CROWD];
    for (int i = 0; i < CROWD; i++) {
        char c = 'n';
        crowd[i] = sleeper(64 * 1024, 512, 1000 + i, ready[1], go);
        if (crowd[i] < 0 || read(ready[0], &c, 1) != 1 || c != 'y') {
            printf("zswap_early: FAIL (process %d of %d more could not start)\n", i, CROWD);
            return 1;
        }
    }

    unsigned char *mine = region(FAST_MB * MB);
    if (!test_check(mine != NULL, "mapping %d MB: %s", FAST_MB, strerror(errno)))
        return finish_suite("zswap_early");
    walk(mine, FAST_MB * MB, 512, 5, 0);
    int err = warned ? 0 : command("background");
    if (err == EPERM || err == EACCES) {
        printf("  not checked: the pace off the screen, which needs root (%s)\n", strerror(err));
    } else {
        test_check(err == 0, "writing to /proc/ish/swap: %s", strerror(err));
        unsigned long long gone = 0;
        for (waited = 0; waited < (warned ? 30 : FAST_SECS) && gone < FAST_MB * 1024 * 9 / 10; waited++) {
            nap();
            gone = swapped_kb(getpid());
        }
        test_check(gone >= FAST_MB * 1024 * 9 / 10, "%llu MB of %d compressed in %d s %s",
                   gone / 1024, FAST_MB, waited, warned ? "under a memory warning" : "off the screen");
        if (!warned)
            command("foreground");
    }
    unsigned long long now = field("/proc/ish/swap", "bytes_written");
    test_check(now == written || warned, "%llu KB went to the swap file with nothing short",
               (now - written) / 1024);

    test_check(walk(mine, FAST_MB * MB, 512, 5, 1) == 0, "this process's memory reads back");
    close(go[0]);
    close(go[1]);
    for (int i = 0; i <= CHILDREN; i++) {
        int status = -1;
        waitpid(child[i], &status, 0);
        test_check(status == 0, "child %d's memory reads back (status %#x)", i, status);
    }
    for (int i = 0; i < CROWD; i++) {
        int status = -1;
        waitpid(crowd[i], &status, 0);
        test_check(status == 0, "process %d of the others reads back (status %#x)", i, status);
    }
    return finish_suite("zswap_early");
}
