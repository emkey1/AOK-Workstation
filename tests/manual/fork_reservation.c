// fork of a process with a large, mostly untouched mapping.
//
// Fork gave every page of the parent's untouched mappings a page-table entry,
// in both processes. AddressSanitizer reserves 15 TiB of shadow on amd64, so
// its programs took gigabytes of host memory a second at their first fork. The
// size here is one an unfixed build survives, and VmPTE is what tells: Linux's
// page tables cover what was touched, not what was mapped.
//
// And what the child sees has to be right either way: the parent's bytes where
// it wrote, zeros where nobody did, its own copy of a private page, the same
// page of a shared one, and no access where there was none.
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test_common.h"

#define MiB ((size_t) 1 << 20)
#if defined(__LP64__)
#define BIG (8192 * MiB)
#else
#define BIG (1024 * MiB)
#endif
#define SHARED (64 * MiB)

static long vm_pte_kb(void) {
    FILE *f = fopen("/proc/self/status", "r");
    char line[256];
    long kb = -1;
    while (f != NULL && fgets(line, sizeof line, f) != NULL)
        if (sscanf(line, "VmPTE: %ld", &kb) == 1)
            break;
    if (f != NULL)
        fclose(f);
    return kb;
}

// Whether the kernel can read a byte there.
static int readable(int fd, const volatile char *p) {
    return write(fd, (const char *) p, 1) == 1;
}

static void check_pte(const char *who) {
    long kb = vm_pte_kb();
    test_check(kb >= 0, "%s: no VmPTE in /proc/self/status", who);
    test_check(kb < 8192, "%s: %ld KiB of page tables, wanted what was touched", who, kb);
}

int main(int argc, char **argv) {
    (void) argc;
    (void) argv;
    size_t page = (size_t) sysconf(_SC_PAGESIZE);
    int fds[2];
    test_check(pipe(fds) == 0, "pipe: %s", strerror(errno));
    char *big = mmap(NULL, BIG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    char *shared = mmap(NULL, SHARED, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (!test_check(big != MAP_FAILED && shared != MAP_FAILED, "mmap: %s", strerror(errno)))
        return finish_suite("fork_reservation");
    volatile char *first = big + page, *middle = big + BIG / 2, *last = big + BIG - page;
    volatile char *none = big + BIG / 4;
    *middle = 11;
    test_check(mprotect((void *) none, 16 * MiB, PROT_NONE) == 0, "mprotect: %s", strerror(errno));

    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        check_pte("the child");
        test_check(*middle == 11, "the child reads %d where the parent wrote 11", *middle);
        test_check(*first == 0 && *last == 0, "the child reads %d and %d where nobody wrote", *first, *last);
        test_check(!readable(fds[1], none + page), "the child can read a PROT_NONE part");
        *first = 21;
        *middle = 22;
        *last = 23;
        shared[SHARED / 2] = 24;
        // A grandchild gets the child's.
        fflush(stdout);
        pid_t g = fork();
        if (g == 0)
            _exit(!(*first == 21 && *middle == 22 && *last == 23 && big[3 * page] == 0));
        int st = -1;
        test_check(waitpid(g, &st, 0) == g && st == 0, "the grandchild: status %#x", st);
        fflush(stdout);
        _exit(failures_total != 0);
    }
    int st = -1;
    test_check(waitpid(pid, &st, 0) == pid && st == 0, "the child: status %#x", st);
    test_check(*middle == 11 && *first == 0 && *last == 0, "the parent reads %d, %d, %d, wanted 11, 0, 0",
            *middle, *first, *last);
    test_check(shared[SHARED / 2] == 24, "the parent reads %d in shared memory, wanted 24", shared[SHARED / 2]);
    test_check(!readable(fds[1], none + page), "the parent can read a PROT_NONE part");
    munmap(shared, SHARED);
    check_pte("the parent");
    return finish_suite("fork_reservation");
}
