// mm_huge_ranges.c -- mincore, madvise, process_madvise and msync over ranges
// far larger than anything resident. Reserving address space costs nothing
// until it is touched, and a call that walks a reservation or the gap where
// one was has to cost what is in the range, not what the range spans: a
// program asks about a terabyte it reserved a moment ago as freely as about
// a megabyte. Every answer here was measured on Linux 6.12; the time allowed
// is generous, Linux taking microseconds for each.
#define _GNU_SOURCE
#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>
#include "test_common.h"

#ifndef MADV_COLD
#define MADV_COLD 20
#endif
#ifndef MADV_NOHUGEPAGE
#define MADV_NOHUGEPAGE 15
#endif
#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef SYS_process_madvise
#define SYS_process_madvise 440
#endif

static void bad(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    printf("FAIL ");
    vprintf(fmt, ap);
    printf("\n");
    va_end(ap);
    failures_total++;
}

static long long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

#define LIMIT_MS 2000

// r is what the call returned, e its errno
#define TIMED(what, want_r, want_e, call) do { \
    long long t0_ = now_ms(); \
    errno = 0; \
    long long r_ = (long long) (call); \
    int e_ = errno; \
    long long ms_ = now_ms() - t0_; \
    test_logf("%-44s %lld errno %d, %lld ms\n", what, r_, e_, ms_); \
    if (r_ != (long long) (want_r) || (r_ < 0 && e_ != (want_e))) \
        bad("%s: returned %lld errno %d, want %lld errno %d", what, r_, e_, \
                (long long) (want_r), (want_e)); \
    if (ms_ > LIMIT_MS) \
        bad("%s: took %lld ms", what, ms_); \
} while (0)

int main(int argc, char **argv) {
    test_init(argc, argv);
    const size_t page = (size_t) sysconf(_SC_PAGESIZE);
    // sixteen terabytes where the address space has them to spare, less where
    // it has not, a gigabyte in 32 bits
    size_t span = sizeof(void *) > 4 ? (size_t) 1 << 44 : (size_t) 1 << 30;
    unsigned char *base = MAP_FAILED;
    for (; span >= ((size_t) 1 << 28); span >>= 1) {
        base = mmap(NULL, span, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        if (base != MAP_FAILED)
            break;
    }
    if (base == MAP_FAILED) {
        printf("SKIP mm_huge_ranges: no room to reserve address space (%s)\n", strerror(errno));
        return 0;
    }
    test_logf("reserved %zu MB at %p\n", span >> 20, (void *) base);

    // one page of answer, and nothing after it
    unsigned char *vec = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (vec == MAP_FAILED || mprotect(vec + page, page, PROT_NONE) < 0) {
        bad("setting up the answer buffer: %s", strerror(errno));
        return finish_suite("mm_huge_ranges");
    }

    // The whole reservation: none of it is resident, and the answer stops
    // where the buffer does.
    memset(vec, 0xff, page);
    TIMED("mincore of the reservation, short buffer", -1, EFAULT, mincore(base, span, vec));
    {
        size_t set = 0;
        for (size_t i = 0; i < page; i++)
            set += vec[i] != 0;
        if (set != 0)
            bad("mincore of an untouched reservation: %zu of the first %zu pages reported resident", set, page);
    }
    TIMED("madvise MADV_NORMAL of the reservation", 0, 0, madvise(base, span, MADV_NORMAL));
    TIMED("madvise MADV_DONTNEED of the reservation", 0, 0, madvise(base, span, MADV_DONTNEED));
    TIMED("madvise MADV_COLD of the reservation", 0, 0, madvise(base, span, MADV_COLD));
    TIMED("msync MS_SYNC of the reservation", 0, 0, msync(base, span, MS_SYNC));
    TIMED("mprotect of the reservation", 0, 0, mprotect(base, span, PROT_READ));
    TIMED("mprotect of the reservation, back", 0, 0, mprotect(base, span, PROT_NONE));
    {
        int pidfd = (int) syscall(SYS_pidfd_open, getpid(), 0);
        if (pidfd < 0) {
            bad("pidfd_open: %s", strerror(errno));
        } else {
            struct iovec iov = {base, span};
            // (one call advises at most 0x7ffff000 bytes, as one read reads)
            TIMED("process_madvise MADV_COLD of the reservation", span > 0x7ffff000UL ? 0x7ffff000UL : span, 0,
                    syscall(SYS_process_madvise, pidfd, &iov, 1UL, MADV_COLD, 0U));
            close(pidfd);
        }
    }

    // A stretch of it made usable and touched here and there: the answer
    // covers many buffers' worth, and each page's has to land in its place.
    {
        const size_t n = 40000;
        static const size_t touched[] = {0, 4095, 4096, 16383, 16384, 20000, 32767, 32768, 39999};
        const size_t ntouched = sizeof(touched) / sizeof(touched[0]);
        unsigned char *answer = malloc(n);
        if (answer == NULL || mprotect(base, n * page, PROT_READ | PROT_WRITE) < 0) {
            bad("making %zu pages usable: %s", n, strerror(errno));
        } else {
            madvise(base, n * page, MADV_NOHUGEPAGE);
            for (size_t i = 0; i < ntouched; i++)
                base[touched[i] * page] = 0x5a;
            memset(answer, 0xff, n);
            TIMED("mincore of 40000 pages", 0, 0, mincore(base, n * page, answer));
            for (size_t i = 0; i < ntouched; i++)
                if (!(answer[touched[i]] & 1))
                    bad("mincore: touched page %zu reported not resident", touched[i]);
            // pages well away from any that were touched
            static const size_t far[] = {2048, 8000, 12000, 18000, 26000, 36000};
            for (size_t i = 0; i < sizeof(far) / sizeof(far[0]); i++)
                if (answer[far[i]] & 1)
                    bad("mincore: untouched page %zu reported resident", far[i]);
            for (size_t i = 0; i < ntouched; i++)
                if (base[touched[i] * page] != 0x5a)
                    bad("page %zu lost its contents", touched[i]);
        }
        free(answer);
    }

    // All of it given back but the first page: the range is now one page and
    // a gap, which is ENOMEM for each of them, and the advice still reaches
    // the page that is there.
    TIMED("munmap of all but a page", 0, 0, munmap(base + page, span - page));
    base[0] = 0x5a;
    memset(vec, 0xff, page);
    TIMED("mincore across the gap", -1, ENOMEM, mincore(base, span, vec));
    TIMED("msync across the gap", -1, ENOMEM, msync(base, span, MS_ASYNC));
    TIMED("madvise MADV_NORMAL across the gap", -1, ENOMEM, madvise(base, span, MADV_NORMAL));
    if (base[0] != 0x5a)
        bad("MADV_NORMAL changed the page");
    TIMED("madvise MADV_DONTNEED across the gap", -1, ENOMEM, madvise(base, span, MADV_DONTNEED));
    if (base[0] != 0)
        bad("MADV_DONTNEED across a gap left the mapped page holding %#x, want it discarded", base[0]);
    {
        int pidfd = (int) syscall(SYS_pidfd_open, getpid(), 0);
        if (pidfd >= 0) {
            struct iovec iov = {base, span};
            TIMED("process_madvise across the gap", -1, ENOMEM,
                    syscall(SYS_process_madvise, pidfd, &iov, 1UL, MADV_COLD, 0U));
            close(pidfd);
        }
    }

    munmap(base, page);
    munmap(vec, 2 * page);
    return finish_suite("mm_huge_ranges");
}
