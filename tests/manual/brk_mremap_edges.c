// brk_mremap_edges.c -- the edges of brk, munmap and mremap: what stays
// mapped when the break comes down to the middle of a page, and what a call
// that fails leaves behind, which is everything. Each answer was measured on
// Linux 6.12.
//
//  - The break lowered across a page boundary to the middle of a page keeps
//    that page: the bytes below the break are still the program's. The pages
//    wholly above it go.
//  - munmap of a range that runs off the end of the address space is EINVAL
//    and unmaps nothing, and so is an mremap(MREMAP_FIXED) whose destination
//    does.
//  - mremap with an old length of 0 makes a second mapping of shared pages.
//    Its destination may be unmapped space, may not straddle the source, and
//    the new mapping counts against RLIMIT_AS like any other.
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include "test_common.h"

static void bad(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    printf("FAIL ");
    vprintf(fmt, ap);
    printf("\n");
    va_end(ap);
    failures_total++;
}

#define PG 4096UL

static uintptr_t raw_brk(uintptr_t to) {
    return (uintptr_t) syscall(SYS_brk, to);
}

// whether the page at p is mapped
static int mapped(void *p) {
    unsigned char v;
    return mincore(p, PG, &v) == 0;
}

// In a child, with no library call between the first brk and the last: the
// allocator may own the break too.
static void brk_child(void) {
    uintptr_t b0 = raw_brk(0);
    uintptr_t top = (b0 + PG - 1) & ~(PG - 1);
    // three pages and a bit past an aligned start
    if (raw_brk(top + 3 * PG + 0x100) != top + 3 * PG + 0x100)
        _exit(20);
    volatile unsigned char *base = (volatile unsigned char *) top;
    for (unsigned long i = 0; i < 3 * PG + 0x100; i++)
        base[i] = 0xa5;
    // down across two page boundaries, to the middle of the second page
    uintptr_t mid = top + PG + 0xf00;
    if (raw_brk(mid) != mid)
        _exit(21);
    int page1 = mapped((void *) (top + PG));
    int page2 = mapped((void *) (top + 2 * PG));
    int page3 = mapped((void *) (top + 3 * PG));
    if (!page1)
        _exit(22);          // the page holding the break was taken away
    if (base[PG] != 0xa5 || base[PG + 0xeff] != 0xa5)
        _exit(23);          // or lost what it held
    if (page2 || page3)
        _exit(24);          // pages wholly above the break are still there
    // up again: what comes back is new
    if (raw_brk(top + 3 * PG) != top + 3 * PG)
        _exit(25);
    if (base[2 * PG] != 0 || base[2 * PG + 0x80] != 0 || base[3 * PG - 1] != 0)
        _exit(26);
    if (base[PG] != 0xa5)
        _exit(27);
    raw_brk(b0);
    _exit(0);
}

static void brk_part(void) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0)
        brk_child();
    int status = 0;
    waitpid(pid, &status, 0);
    static const char *const why[] = {
        [20] = "growing the break failed",
        [21] = "lowering the break failed",
        [22] = "the page holding the lowered break was unmapped",
        [23] = "the page holding the lowered break lost its contents",
        [24] = "a page wholly above the lowered break is still mapped",
        [25] = "raising the break again failed",
        [26] = "pages that came back with the break are not zero",
        [27] = "the kept page changed when the break was raised",
    };
    if (WIFSIGNALED(status))
        bad("brk: killed by signal %d reading the heap below a lowered break", WTERMSIG(status));
    else if (WEXITSTATUS(status) != 0)
        bad("brk: %s", WEXITSTATUS(status) < 28 && why[WEXITSTATUS(status)] ? why[WEXITSTATUS(status)] : "?");
    test_logf("brk: status %#x\n", status);
}

static void out_of_range_part(void) {
    const size_t span = 64UL << 20;
    unsigned char *res = mmap(NULL, span, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    unsigned char *one = mmap(NULL, PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (res == MAP_FAILED || one == MAP_FAILED) {
        bad("out of range: mmap: %s", strerror(errno));
        return;
    }
    one[0] = 0x5a;
    // From the reservation to a page past the top of the address word: no
    // address space of this word size holds it. (A page or two short of the
    // top would be in range for a 32-bit process, and take the stack.)
    size_t off_end = (size_t) 0 - (uintptr_t) res + PG;
    errno = 0;
    int r = munmap(res, off_end);
    test_logf("munmap past the end: %d errno %d\n", r, errno);
    if (r != -1 || errno != EINVAL)
        bad("munmap of a range running off the address space: %d errno %d, want -1 EINVAL", r, errno);
    if (mprotect(res, span, PROT_READ) < 0)
        bad("after the refused munmap the reservation is not whole: mprotect says %s", strerror(errno));
    mprotect(res, span, PROT_NONE);

    errno = 0;
    // (the call itself: musl's mremap answers ENOMEM for a length this size
    // without asking)
    void *m = (void *) syscall(SYS_mremap, one, PG, off_end, MREMAP_MAYMOVE | MREMAP_FIXED, res);
    test_logf("mremap to a destination past the end: %p errno %d\n", m, errno);
    if (m != MAP_FAILED || errno != EINVAL)
        bad("mremap(MREMAP_FIXED) to a destination running off the address space: %p errno %d, want EINVAL",
                m, errno);
    if (mprotect(res, span, PROT_READ) < 0)
        bad("after the refused mremap the destination's reservation is not whole: mprotect says %s",
                strerror(errno));
    if (!mapped(one) || one[0] != 0x5a)
        bad("after the refused mremap the source is gone or changed");
    munmap(res, span);
    munmap(one, PG);
}

static void alias_part(void) {
    const size_t n = 4 * PG;
    unsigned char *src = mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    // room for a destination: reserve, then give it back so it is a hole
    unsigned char *hole = mmap(NULL, 4 * n, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (src == MAP_FAILED || hole == MAP_FAILED) {
        bad("alias: mmap: %s", strerror(errno));
        return;
    }
    munmap(hole, 4 * n);
    memset(src, 0x11, n);

    errno = 0;
    unsigned char *alias = mremap(src, 0, n, MREMAP_MAYMOVE | MREMAP_FIXED, hole + n);
    test_logf("alias into unmapped space: %p errno %d\n", (void *) alias, errno);
    if (alias != hole + n) {
        bad("mremap(old_len 0, MREMAP_FIXED) into unmapped space: %p errno %d, want %p",
                (void *) alias, errno, (void *) (hole + n));
    } else {
        src[PG + 5] = 0x77;
        if (alias[PG + 5] != 0x77 || alias[0] != 0x11)
            bad("the alias does not show the source's pages");
        alias[2 * PG] = 0x33;
        if (src[2 * PG] != 0x33)
            bad("the source does not show a write through the alias");
        munmap(alias, n);
    }

    // a destination that begins below the source and runs into it
    unsigned char *pair = mmap(NULL, 3 * n, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (pair == MAP_FAILED) {
        bad("alias: mmap: %s", strerror(errno));
        return;
    }
    unsigned char *src2 = mmap(pair + n, n, PROT_READ | PROT_WRITE,
            MAP_SHARED | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (src2 != pair + n) {
        bad("alias: mmap fixed: %s", strerror(errno));
        return;
    }
    memset(src2, 0x22, n);
    errno = 0;
    void *m = mremap(src2, 0, n, MREMAP_MAYMOVE | MREMAP_FIXED, pair + n / 2);
    test_logf("alias straddling its source: %p errno %d\n", m, errno);
    if (m != MAP_FAILED || errno != EINVAL)
        bad("mremap(old_len 0) to a destination straddling the source: %p errno %d, want EINVAL", m, errno);
    if (!mapped(src2) || src2[0] != 0x22 || src2[n - 1] != 0x22)
        bad("after the refused alias the source is gone or changed");
    munmap(pair, 3 * n);
    munmap(src, n);
}

// The alias is new address space, and RLIMIT_AS has to allow it.
static void alias_limit_part(void) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        const size_t n = 8UL << 20;
        unsigned char *src = mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (src == MAP_FAILED)
            _exit(30);
        unsigned long vm_pages = 0;
        FILE *f = fopen("/proc/self/statm", "r");
        if (f == NULL || fscanf(f, "%lu", &vm_pages) != 1)
            _exit(31);
        fclose(f);
        struct rlimit rl = {vm_pages * PG + (2UL << 20), vm_pages * PG + (2UL << 20)};
        if (setrlimit(RLIMIT_AS, &rl) < 0)
            _exit(32);
        errno = 0;
        void *m = mremap(src, 0, n, MREMAP_MAYMOVE);
        if (m != MAP_FAILED)
            _exit(33);
        _exit(errno == ENOMEM ? 0 : 34);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    test_logf("alias under RLIMIT_AS: status %#x\n", status);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
        bad("mremap(old_len 0) of 8 MB with 2 MB of RLIMIT_AS left: %s (status %#x), want ENOMEM",
                WIFEXITED(status) && WEXITSTATUS(status) == 33 ? "it succeeded" : "wrong result", status);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    brk_part();
    out_of_range_part();
    alias_part();
    alias_limit_part();
    return finish_suite("brk_mremap_edges");
}
