// checkpoint_memory.c -- a save reads memory without using any. Driven by
// checkpoint_memory.sh: it needs ISH_GUEST_CHECKPOINT=1 and compressed memory, and its
// second life is a separate ish run from the image (ISH_RESTORE). Deliberately does not
// include test_common.h, which would enlist it in suites that run it without either.
//
//     checkpoint_memory <image path>
//
// An app is saved as it leaves the screen, which is when iOS looks hardest at what it
// holds. A save that brought back every compressed page, or gave a page of zeros to all
// that was mapped and never used, made the app as large as it can be just then. So:
//
//   - a region that is compressed when the save begins, and is so when it is over
//   - one that was mapped and never touched
//   - the stacks of threads that have used little of them
//   - and one with its protection taken away for now, whose contents are still its
//     contents, and have to be there when the protection is given back
//
// Prints "life: original" or "life: restored", then RESULT: PASS or FAIL <n>.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define MB (1024 * 1024)
#define SIZE (32 * MB)
#define THREADS 8

static int failures;
static void check(int ok, const char *what, long long value) {
    printf("%s %s %lld\n", ok ? "OK" : "FAIL", what, value);
    if (!ok)
        failures++;
}

// A number for each 64 bytes: it compresses, and a page in another's place shows.
static unsigned value_at(size_t at, unsigned seed) {
    return (unsigned) (at / 64 * 2654435761u) ^ seed;
}
static void fill(char *m, unsigned seed) {
    for (size_t at = 0; at < SIZE; at += 64)
        memcpy(m + at, &(unsigned) {value_at(at, seed)}, sizeof(unsigned));
}
static long wrong(const char *m, unsigned seed) {
    long count = 0;
    for (size_t at = 0; at < SIZE; at += 64) {
        unsigned value;
        memcpy(&value, m + at, sizeof(value));
        count += value != value_at(at, seed);
    }
    return count;
}

static long long field(const char *name) {
    static char text[8192];
    int fd = open("/proc/ish/swap_evict", O_RDONLY);
    ssize_t got = read(fd, text, sizeof(text) - 1);
    close(fd);
    text[got > 0 ? got : 0] = '\0';
    char *at = strstr(text, name);
    return at == NULL ? -1 : atoll(at + strlen(name));
}

static void tell(const char *path, const char *what) {
    int fd = open(path, O_WRONLY);
    if (fd < 0 || write(fd, what, strlen(what)) < 0)
        printf("note: %s: %s\n", path, strerror(errno));
    close(fd);
}

static void *sleeper(void *arg) {
    for (;;)
        pause();
    return arg;
}

int main(int argc, char **argv) {
    if (argc != 2)
        return 2;
    char *packed = mmap(NULL, SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    char *hidden = mmap(NULL, SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    char *unused = mmap(NULL, SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    fill(packed, 1);
    for (int i = 0; i < THREADS; i++) {
        pthread_attr_t attr;
        pthread_t thread;
        pthread_attr_init(&attr);
        pthread_attr_setstacksize(&attr, 8 * MB);
        pthread_create(&thread, &attr, sleeper, NULL);
    }
    usleep(200000);
    char text[4096];
    snprintf(text, sizeof(text), "%d\n", getpid());
    for (int sweep = 0; sweep < 4; sweep++)     // it has to look unused for a few
        tell("/proc/ish/swap_evict", text);
    long long out = field("bytes_out ");
    check(out >= SIZE / 2, "COMPRESSED", out);
    fill(hidden, 2);
    mprotect(hidden, SIZE, PROT_NONE);
    long long in = field("bytes_in "), footprint = field("footprint_live ");
    printf("A-BEFORE-SAVE\n");
    fflush(stdout);

    snprintf(text, sizeof(text), "save %s\n", argv[1]);
    tell("/proc/ish/checkpoint", text);

    long long in_now = field("bytes_in "), footprint_now = field("footprint_live ");
    int fd = open("/proc/ish/checkpoint", O_RDONLY);
    ssize_t got = read(fd, text, sizeof(text) - 1);
    close(fd);
    text[got > 0 ? got : 0] = '\0';
    char *line = strstr(text, "restored ");
    int restored = line != NULL && strncmp(line + 9 + strspn(line + 9, " "), "yes", 3) == 0;
    printf("life: %s\n", restored ? "restored" : "original");
    if (!restored) {
        // A few pages come back for what runs after the save.
        check(in_now - in < 2 * MB, "STAYED-COMPRESSED", in_now - in);
        // The save has buffers of its own. (Not told apart on Linux: both are 0.)
        check(footprint_now - footprint < 16 * MB, "GREW", footprint_now - footprint);
    }
    check(wrong(packed, 1) == 0, "PACKED-CONTENTS", wrong(packed, 1));
    check(mprotect(hidden, SIZE, PROT_READ) == 0, "UNHIDE", errno);
    check(wrong(hidden, 2) == 0, "HIDDEN-CONTENTS", wrong(hidden, 2));
    long used = 0;
    for (size_t at = 0; at < SIZE; at += 4096)
        used += unused[at] != 0;
    check(used == 0, "UNUSED-IS-ZERO", used);
    printf(failures ? "RESULT: FAIL %d\n" : "RESULT: PASS\n", failures);
    return failures != 0;
}
