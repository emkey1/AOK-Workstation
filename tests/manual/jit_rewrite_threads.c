// A thread that rewrites its code must not hold up the others.
//
// A program that makes code as it goes, as QEMU, Node and Java do, has AOK drop
// what it translated from the bytes that were there. The dropped blocks are
// freed once no thread of the process is in translated code, and whoever came
// by first used to ask the others to come out for it, then look whether they
// had once every 5 ms. For all of that time each of them ran one block and came
// out again. A Linux virtual machine in QEMU took 391 s to start and stop with
// two processors, and 190 s with one.
//
// Counted here: how much a thread computes in a third of a second alone, and
// how much beside two that rewrite a function, call it and check what it says;
// and how often one rewrites its function alone, and beside another. Any of
// several tries will do, since a loaded machine can spoil one.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "test_common.h"

#define SLOTS 32               // functions in a page, 128 bytes apart
#define TRIES 6

static _Atomic int stop;
static _Atomic long wrong;

// int f(void) { return n; } for n below 2048
static size_t make(unsigned char *p, unsigned n) {
#if defined(__x86_64__) || defined(__i386__)
    unsigned char code[] = {0xb8, n & 0xff, n >> 8, 0, 0, 0xc3};
#elif defined(__aarch64__)
    uint32_t code[] = {0x52800000u | n << 5, 0xd65f03c0u};
#elif defined(__riscv)
    uint32_t code[] = {n << 20 | 0x513u, 0x00008067u};
#elif defined(__powerpc64__)
    uint32_t code[] = {0x38600000u | n, 0x4e800020u};
#else
#error "no code for this processor"
#endif
    memcpy(p, code, sizeof code);
    return sizeof code;
}

// Say that code was written there. gcc's __builtin___clear_cache makes nothing
// at all on powerpc, so there it is what the Power ISA asks for.
static void code_written(unsigned char *p, size_t size) {
#ifdef __powerpc64__
    __asm__ volatile("dcbst 0,%0\n\tsync\n\ticbi 0,%0\n\tsync\n\tisync" : : "r" (p) : "memory");
    (void) size;    // less than a cache block, and the slots are aligned to one
#else
    __builtin___clear_cache((char *) p, (char *) p + size);
#endif
}

static void *rewrite(void *arg) {
    unsigned char *page = arg;
    long done = 0;
    while (!stop) {
        unsigned n = (unsigned) (done * 7 % 2047);
        unsigned char *p = page + done % SLOTS * 128;
        size_t size = make(p, n);
        code_written(p, size);
        int (*volatile f)(void) = (int (*)(void)) (uintptr_t) p;
        if (f() != (int) n)
            wrong++;
        done++;
    }
    return (void *) (intptr_t) done;
}

static void *compute(void *arg) {
    uint32_t x = (uint32_t) (uintptr_t) arg;
    long done = 0;
    while (!stop) {
        for (int i = 0; i < 100; i++)
            x = x & 1 ? x * 3 + 1 : x / 2 + 0x40000001u;
        done++;
    }
    __asm__ volatile("" : : "r" (x));
    return (void *) (intptr_t) done;
}

static unsigned char *pages[2];

#ifdef __riscv
// The two ways to say that code changed, on the function a call has just run:
// riscv_flush_icache, which __builtin___clear_cache is, did nothing, and
// FENCE.I took a tenth of a second.
static int riscv_ways(void) {
    unsigned char *p = pages[0];
    int (*volatile f)(void) = (int (*)(void)) (uintptr_t) p;
    make(p, 1);
    __asm__ volatile("fence.i" : : : "memory");
    int ok = test_check(f() == 1, "a new function");
    make(p, 2);
    ok &= test_check_eq("riscv_flush_icache", syscall(259, p, p + 8, 0L), 0);
    ok &= test_check(f() == 2, "riscv_flush_icache with a range");
    make(p, 3);
    ok &= test_check_eq("riscv_flush_icache for this thread", syscall(259, 0L, 0L, 1L), 0);
    ok &= test_check(f() == 3, "riscv_flush_icache without a range");
    ok &= test_check_errno("riscv_flush_icache with an unknown flag", syscall(259, p, p + 8, 2L), EINVAL);
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    for (int i = 4; i < 104; i++) {
        make(p, i);
        __asm__ volatile("fence.i" : : : "memory");
        ok &= test_check(f() == i, "fence.i, time %d", i);
    }
    clock_gettime(CLOCK_MONOTONIC, &b);
    long ms = (b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000;
    ok &= test_check(ms < 1000, "a hundred fence.i took %ld ms", ms);
    return ok;
}
#endif

// What each did in a third of a second: rounds of the first rewriter, and of
// the computing thread.
static int run(int rewriters, int computing, double *rewrote, double *computed) {
    pthread_t t[3];
    int n = 0;
    stop = 0;
    for (int i = 0; i < rewriters; i++)
        if (pthread_create(&t[n++], NULL, rewrite, pages[i]) != 0)
            return 0;
    if (computing && pthread_create(&t[n++], NULL, compute, (void *) 27) != 0)
        return 0;
    nanosleep(&(struct timespec) {.tv_nsec = 333000000}, NULL);
    stop = 1;
    for (int i = 0; i < n; i++) {
        void *done;
        pthread_join(t[i], &done);
        if (i == 0 && rewriters)
            *rewrote = (double) (intptr_t) done;
        if (computing && i == n - 1)
            *computed = (double) (intptr_t) done;
    }
    return 1;
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    for (int i = 0; i < 2; i++) {
        pages[i] = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (pages[i] == MAP_FAILED) {
            printf("jit_rewrite_threads: FAIL: mmap\n");
            return 1;
        }
    }
#ifdef __riscv
    if (!riscv_ways()) {
        printf("jit_rewrite_threads: FAIL\n");
        return 1;
    }
#endif
    double calm = 0, beside = 0, one = 0, two = 0, unused;
    int ok = 0;
    for (int try = 0; try < TRIES && !ok; try++) {
        if (!run(0, 1, &unused, &calm) || !run(2, 1, &two, &beside) || !run(1, 0, &one, &unused)) {
            printf("jit_rewrite_threads: FAIL: pthread_create\n");
            return 1;
        }
        test_logf("computing %.0f, beside two that rewrite %.0f; rewriting %.0f, beside others %.0f\n",
                calm, beside, one, two);
        ok = beside * 2 >= calm && two * 8 >= one;
    }
    if (wrong != 0) {
        printf("jit_rewrite_threads: FAIL: %ld calls ran what was there before\n", (long) wrong);
        return 1;
    }
    printf("jit_rewrite_threads: %s (computing: %.0f rounds alone, %.0f beside two that rewrite code; "
            "rewriting: %.0f alone, %.0f beside others)\n", ok ? "PASS" : "FAIL", calm, beside, one, two);
    return !ok;
}
