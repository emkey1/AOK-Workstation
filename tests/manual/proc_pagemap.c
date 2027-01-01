// /proc/<pid>/pagemap, clear_refs and timers.
//
// pagemap says in 64 bits what is behind each page: 63 that it is there, 61 that it is a
// file's or shared, 56 that nobody else has it. (55, soft-dirty, is for kernels built
// with it, and is not looked at.) "5" to clear_refs puts VmHWM back to what there is now.
// timers lists the POSIX timers. None of the three was there. Expectations from Linux
// 6.12 (x86-64, and -m32).
#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define NAME "proc_pagemap"
#define HERE (UINT64_C(1) << 63)
#define FILED (UINT64_C(1) << 61)
#define ALONE (UINT64_C(1) << 56)
#define BITS (HERE | (UINT64_C(1) << 62) | FILED | ALONE)

static int failures;
#define CHECK(ok, ...) do { if (!(ok)) { printf(NAME ": " __VA_ARGS__); printf("\n"); failures++; } } while (0)

static int map;
static size_t page;

static uint64_t at(const void *p) {
    uint64_t is = 0xee;
    const ssize_t n = pread(map, &is, 8, (off_t) ((uintptr_t) p / page * 8));
    return n == 8 ? is & BITS : (uint64_t) -1;
}

static long status_kb(const char *what) {
    char line[200];
    long kb = -1;
    FILE *f = fopen("/proc/self/status", "r");
    while (f != NULL && fgets(line, sizeof(line), f) != NULL)
        if (strncmp(line, what, strlen(what)) == 0)
            kb = atol(line + strlen(what));
    if (f != NULL)
        fclose(f);
    return kb;
}

static int put(int fd, const char *text) {
    return write(fd, text, strlen(text)) < 0 ? -errno : 0;
}

static void pages(void) {
    char *a = mmap(NULL, 8 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    a[0] = a[3 * page] = 1;
    CHECK(at(a) == (HERE | ALONE), "a written page: %#llx", (unsigned long long) at(a));
    CHECK(at(a + page) == 0, "one not touched: %#llx", (unsigned long long) at(a + page));
    uint64_t some[4];
    CHECK(pread(map, some, sizeof(some), (off_t) ((uintptr_t) a / page * 8)) == (ssize_t) sizeof(some) &&
            (some[0] & HERE) && !(some[1] & HERE) && !(some[2] & HERE) && (some[3] & HERE), "four at once");
    munmap(a + 6 * page, page);
    CHECK(at(a + 6 * page) == 0, "a hole: %#llx", (unsigned long long) at(a + 6 * page));

    char *s = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    s[page] = 1;
    CHECK(at(s) == 0 && at(s + page) == (HERE | FILED | ALONE), "shared memory: %#llx %#llx",
            (unsigned long long) at(s), (unsigned long long) at(s + page));

    char name[] = "/tmp/pagemapXXXXXX";
    const int f = mkstemp(name);
    CHECK(f >= 0 && ftruncate(f, (off_t) (2 * page)) == 0, "a file: %s", strerror(errno));
    unlink(name);
    char *m = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE, f, 0);
    (void) *(volatile char *) m;
    m[page] = 1;
    CHECK((at(m) & (HERE | FILED)) == (HERE | FILED), "a file's page that was read: %#llx", (unsigned long long) at(m));
    CHECK(at(m + page) == (HERE | ALONE), "and one that was written: %#llx", (unsigned long long) at(m + page));

    // The child has the same pages until one of them writes.
    int go[2], told[2];
    CHECK(pipe(go) == 0 && pipe(told) == 0, "pipes");
    fflush(stdout);
    const pid_t child = fork();
    if (child == 0) {
        char c;
        a[3 * page] = 2;
        (void) !write(told[1], "x", 1);
        (void) !read(go[0], &c, 1);
        _exit(0);
    }
    char c;
    CHECK(read(told[0], &c, 1) == 1, "the child");
    CHECK(at(a) == HERE, "a page a child has too: %#llx", (unsigned long long) at(a));
    // (Alone on Linux. AOK knows that of a whole mapping only.)
    CHECK(at(a + 3 * page) & HERE, "and one it wrote: %#llx", (unsigned long long) at(a + 3 * page));
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/pagemap", (int) child);
    const int own = map;
    map = open(path, O_RDONLY);
    CHECK(map >= 0 && at(a + 3 * page) == (HERE | ALONE) && at(a + page) == 0, "the child's, by its number (%s)", strerror(errno));
    (void) !write(go[1], "x", 1);
    waitpid(child, NULL, 0);
    CHECK(pread(map, some, 8, 0) == 0, "nothing once it has ended");
    close(map);
    map = own;
    CHECK(at(a) == (HERE | ALONE), "its own again: %#llx", (unsigned long long) at(a));
}

static void edges(void) {
    char b[16];
    struct stat st;
    CHECK(stat("/proc/self/pagemap", &st) == 0 && st.st_mode == (S_IFREG | 0400), "its mode: %o", (unsigned) st.st_mode);
    CHECK(pread(map, b, 7, 0) < 0 && errno == EINVAL, "an odd length");
    CHECK(pread(map, b, 8, 4) < 0 && errno == EINVAL, "an odd place");
    CHECK(read(map, b, 0) == 0, "no length");
    CHECK(pread(map, b, 8, (off_t) 1 << 58) == 0, "past the end");
    CHECK(lseek(map, 16, SEEK_SET) == 16 && read(map, b, 8) == 8 && lseek(map, 0, SEEK_CUR) == 24, "read() goes on from where it is");
    CHECK(access("/proc/self/task/self/timers", F_OK) < 0, "no such thread");
    snprintf(b, sizeof(b), "%d", (int) getpid());
    char path[80];
    snprintf(path, sizeof(path), "/proc/self/task/%s/pagemap", b);
    CHECK(access(path, F_OK) == 0, "a thread has pagemap");
    snprintf(path, sizeof(path), "/proc/self/task/%s/timers", b);
    CHECK(access(path, F_OK) < 0 && errno == ENOENT, "and not timers");
}

static void peak(void) {
    const size_t size = 32 << 20;
    char *big = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    memset(big, 1, size);
    munmap(big, size);
    const long before = status_kb("VmHWM:");
    const int fd = open("/proc/self/clear_refs", O_WRONLY);
    CHECK(fd >= 0, "clear_refs: %s", strerror(errno));
    CHECK(put(fd, "4") == 0, "4: %s", strerror(errno));
    CHECK(put(fd, "0") == -EINVAL && put(fd, "6") == -EINVAL && put(fd, "x") == -EINVAL, "what it is not");
    CHECK(put(fd, "5\n") == 0, "5: %s", strerror(errno));
    const long after = status_kb("VmHWM:"), now = status_kb("VmRSS:");
    CHECK(before >= 32 << 10 && after <= before - (28 << 10) && after >= now - 1024, "VmHWM %ld kB, then %ld (VmRSS %ld)", before, after, now);
    close(fd);
    CHECK(open("/proc/self/clear_refs", O_RDONLY) < 0 || geteuid() == 0, "it is not to be read");
}

static void timers(void) {
    char got[2000], want[2000];
    const int pid = getpid(), tid = (int) syscall(SYS_gettid);
    timer_t t;
    int fd = open("/proc/self/timers", O_RDONLY);
    CHECK(fd >= 0 && read(fd, got, sizeof(got)) == 0, "no timers: %s", strerror(errno));
    struct sigevent ev = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGUSR1, .sigev_value.sival_ptr = (void *) 0x1234};
    CHECK(timer_create(CLOCK_MONOTONIC, &ev, &t) == 0, "a timer");
    ev.sigev_notify = SIGEV_NONE;
    CHECK(timer_create(CLOCK_REALTIME, &ev, &t) == 0, "one that says nothing");
    ev.sigev_notify = SIGEV_THREAD_ID;
    ev.sigev_signo = SIGUSR2;
    memcpy((char *) &ev + sizeof(union sigval) + 2 * sizeof(int), &tid, sizeof(tid));
    CHECK(timer_create(CLOCK_PROCESS_CPUTIME_ID, &ev, &t) == 0, "one for a thread");
    const ssize_t n = pread(fd, got, sizeof(got) - 1, 0);
    got[n > 0 ? n : 0] = '\0';
    snprintf(want, sizeof(want),
            "ID: 2\nsignal: %d/%016x\nnotify: signal/tid.%d\nClockID: %d\n"
            "ID: 1\nsignal: %d/%016x\nnotify: none/pid.%d\nClockID: 0\n"
            "ID: 0\nsignal: %d/%016x\nnotify: signal/pid.%d\nClockID: 1\n",
            SIGUSR2, 0x1234, tid, -6, SIGUSR1, 0x1234, pid, SIGUSR1, 0x1234, pid);
    // (A 32-bit program's are as long as its pointers.)
    char *from, narrow[2000] = "";
    if (sizeof(void *) == 4 && strcmp(got, want) != 0) {
        for (from = want; *from != '\0'; from++)
            if (strncmp(from, "/00000000", 9) == 0)
                strcat(narrow, "/"), from += 8;
            else
                strncat(narrow, from, 1);
        strcpy(want, narrow);
    }
    CHECK(strcmp(got, want) == 0, "timers:\n%s-- want:\n%s", got, want);
    close(fd);
}

int main(void) {
    page = (size_t) sysconf(_SC_PAGESIZE);
    map = open("/proc/self/pagemap", O_RDONLY);
    if (map < 0) {
        printf(NAME ": pagemap: %s\n" NAME ": FAIL\n", strerror(errno));
        return 1;
    }
    timers();
    pages();
    edges();
    peak();
    printf(NAME ": %s\n", failures ? "FAIL" : "PASS");
    return failures != 0;
}
