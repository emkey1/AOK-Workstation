// mmap(MAP_GROWSDOWN): memory that grows onto the addresses below it as they
// are used, as the main stack does. AOK took the flag and ignored it, so the
// mapping stayed the size it was made. Darling (macOS programs on Linux) makes
// its programs' main stack this way, 16 pages of it, and the first of them
// was killed by SIGSEGV as soon as it had used those.
//
// Every expectation here was checked on Linux 6.18 (arm64).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#include "test_common.h"

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

static size_t pg;
#define ROOM (64u << 20)

static void check(int cond, const char *what) {
    if (cond) {
        test_logf("ok: %s\n", what);
    } else {
        printf("FAIL: %s (errno=%d %s)\n", what, errno, strerror(errno));
        failures_total++;
    }
}

// `pages` pages ending at a fixed top, with ROOM less them of nothing below.
static char *grows(size_t pages, int extra) {
    char *room = mmap(NULL, ROOM, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (room == MAP_FAILED)
        return NULL;
    munmap(room, ROOM);
    char *p = mmap(room + ROOM - pages * pg, pages * pg, PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE | extra, -1, 0);
    return p == MAP_FAILED ? NULL : p;
}

// 0 if a child could write there, the signal that killed it if not.
static int writing(char *at) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        struct rlimit none = {0, 0};
        setrlimit(RLIMIT_CORE, &none);
        *(volatile char *) at = 1;
        _exit(0);
    }
    int status = -1;
    if (pid < 0 || waitpid(pid, &status, 0) != pid)
        return -1;
    return WIFSIGNALED(status) ? WTERMSIG(status) : WEXITSTATUS(status);
}

static int is_mapped(char *at) {
    unsigned char vec;
    return mincore(at, pg, &vec) == 0;
}

// The /proc/self/maps line that holds `at`.
static int maps_line(char *at, unsigned long long *start, unsigned long long *end, char *rest, size_t size) {
    FILE *f = fopen("/proc/self/maps", "r");
    char line[512];
    int found = 0;
    while (f != NULL && !found && fgets(line, sizeof(line), f) != NULL) {
        if (sscanf(line, "%llx-%llx", start, end) == 2 &&
                (uintptr_t) at >= *start && (uintptr_t) at < *end) {
            snprintf(rest, size, "%s", line);
            found = 1;
        }
    }
    if (f != NULL)
        fclose(f);
    return found;
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    pg = (size_t) sysconf(_SC_PAGESIZE);
    struct rlimit limit;
    getrlimit(RLIMIT_STACK, &limit);
    limit.rlim_cur = 4u << 20;
    check(setrlimit(RLIMIT_STACK, &limit) == 0, "a 4 MB stack limit");

    char *plain = grows(4, 0);
    check(plain != NULL && writing(plain - 8) == SIGSEGV, "memory mapped without it does not grow");

    char *p = grows(4, MAP_GROWSDOWN);
    check(p != NULL, "mmap(MAP_GROWSDOWN)");
    if (p == NULL)
        return finish_suite("mmap_growsdown");
    char *top = p + 4 * pg;
    memset(p, 0x5a, 4 * pg);
    check(writing(p - 8) == 0, "a child grows its own copy");
    check(!is_mapped(p - 8 * pg), "nothing is mapped below before the parent does");
    for (int i = 1; i <= 40; i++) {
        char *page = p - i * pg;
        if (page[pg - 1] != 0 || page[0] != 0) {
            check(0, "a new page is zero");
            break;
        }
        memset(page, i, pg);
    }
    int kept = p[0] == 0x5a;
    for (int i = 1; i <= 40; i++)
        kept = kept && p[-(ptrdiff_t) (i * pg)] == i;
    check(kept, "it grew a page at a time, and kept what was written");

    // A big step takes what it steps over as well.
    char *low = p - 200 * pg;
    low[0] = 7;
    check(is_mapped(p - 120 * pg), "a step of many pages maps those between");
    check(p[-(ptrdiff_t) (120 * pg)] == 0, "which are zero");

    // The kernel's own writes grow it too.
    int fd = open("/dev/zero", O_RDONLY);
    char *deeper = low - 30 * pg;
    check(read(fd, deeper, 64) == 64, "read() into the memory below it");
    close(fd);

    unsigned long long start, end;
    char rest[512] = "";
    check(maps_line(deeper, &start, &end, rest, sizeof(rest)) &&
            start <= (uintptr_t) deeper && end == (uintptr_t) top, "one region in /proc/self/maps");
    check(strstr(rest, "[stack]") == NULL, "which is not [stack]");
    int here;
    check(maps_line((char *) &here, &start, &end, rest, sizeof(rest)) &&
            strstr(rest, "[stack]") != NULL, "the main stack still is");

    check(writing(top - (4u << 20) + 2 * pg) == 0, "it grows to the stack limit");
    check(writing(top - (4u << 20) - 8 * pg) == SIGSEGV, "and no further");

    // No nearer than 256 pages to what is below it.
    char *q = grows(4, MAP_GROWSDOWN);
    char *floor = q == NULL ? NULL : q - 600 * pg;
    check(q != NULL && mmap(floor, pg, PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0) == floor, "a mapping below another");
    if (q != NULL && floor != NULL) {
        check(writing(floor + 300 * pg) == 0, "growing to 300 pages above it");
        check(writing(floor + 100 * pg) == SIGSEGV, "but not to 100");
    }

    // A new protection is the new pages' too.
    char *r = grows(4, MAP_GROWSDOWN);
    check(r != NULL && mprotect(r, pg, PROT_READ) == 0 && writing(r - 8) == SIGSEGV,
            "below a read-only page it grows read-only");

    errno = 0;
    check(mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS | MAP_GROWSDOWN, -1, 0) == MAP_FAILED &&
            errno == EINVAL, "shared memory cannot");
    fd = open("/proc/self/exe", O_RDONLY);
    errno = 0;
    check(mmap(NULL, pg, PROT_READ, MAP_PRIVATE | MAP_GROWSDOWN, fd, 0) == MAP_FAILED &&
            errno == EINVAL, "nor can a file");
    close(fd);
    return finish_suite("mmap_growsdown");
}
