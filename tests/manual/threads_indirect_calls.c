// Threads that call through pointers must not wait for each other. The
// translator keeps a small table of targets for each thread; a program with
// more code than that goes through the dispatcher often, and on i386 the
// dispatcher took the one lock all of a process's threads share, though it had
// nothing to change: eight threads together made a third of the calls one made
// alone.
//
// One thread is timed, then four at once doing the same each: together they
// must make at least as many calls a second as the one. Any of several tries
// will do, since a loaded machine can spoil one.
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

#define THREADS 4
#define CALLS 1000000
#define F(n) __attribute__((noinline)) static uint32_t f##n(uint32_t x) { \
    return (x ^ (n + 1u) * 2654435761u) * 16777619u + (x >> (n % 13 + 3)); }
#define TEN(X, n) X(n##0) X(n##1) X(n##2) X(n##3) X(n##4) X(n##5) X(n##6) X(n##7) X(n##8) X(n##9)
#define ALL(X) \
    TEN(X, 1) TEN(X, 2) TEN(X, 3) TEN(X, 4) TEN(X, 5) TEN(X, 6) TEN(X, 7) TEN(X, 8) TEN(X, 9) TEN(X, 10) \
    TEN(X, 11) TEN(X, 12) TEN(X, 13) TEN(X, 14) TEN(X, 15) TEN(X, 16) TEN(X, 17) TEN(X, 18) TEN(X, 19) TEN(X, 20) \
    TEN(X, 21) TEN(X, 22) TEN(X, 23) TEN(X, 24) TEN(X, 25) TEN(X, 26) TEN(X, 27) TEN(X, 28) TEN(X, 29) TEN(X, 30) \
    TEN(X, 31) TEN(X, 32) TEN(X, 33) TEN(X, 34) TEN(X, 35) TEN(X, 36) TEN(X, 37) TEN(X, 38) TEN(X, 39) TEN(X, 40) \
    TEN(X, 41) TEN(X, 42) TEN(X, 43) TEN(X, 44) TEN(X, 45) TEN(X, 46) TEN(X, 47) TEN(X, 48) TEN(X, 49) TEN(X, 50) \
    TEN(X, 51) TEN(X, 52) TEN(X, 53) TEN(X, 54) TEN(X, 55) TEN(X, 56) TEN(X, 57) TEN(X, 58) TEN(X, 59) TEN(X, 60)
ALL(F)
#define P(n) f##n,
static uint32_t (*const volatile table[])(uint32_t) = {ALL(P)};
#define NFUNC (sizeof table / sizeof table[0])

static void *calls(void *arg) {
    uint32_t x = (uint32_t) (uintptr_t) arg;
    for (int i = 0; i < CALLS; i++)
        x = table[x % NFUNC](x);
    return (void *) (uintptr_t) x;
}

// Calls a second, all threads together, in millions.
static double rate(int threads) {
    pthread_t t[THREADS];
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    for (int i = 0; i < threads; i++)
        if (pthread_create(&t[i], NULL, calls, (void *) (uintptr_t) (i * 7919 + 1)) != 0)
            return -1;
    for (int i = 0; i < threads; i++)
        pthread_join(t[i], NULL);
    clock_gettime(CLOCK_MONOTONIC, &b);
    double s = (double) (b.tv_sec - a.tv_sec) + (double) (b.tv_nsec - a.tv_nsec) / 1e9;
    return threads * (CALLS / 1e6) / s;
}

int main(void) {
    double one = 0, all = 0;
    rate(1);                           // translated, whatever comes next
    for (int try = 0; try < 8; try++) {
        one = rate(1);
        all = rate(THREADS);
        if (one < 0 || all < 0) {
            printf("threads_indirect_calls: FAIL: pthread_create\n");
            return 1;
        }
        if (all >= one) {
            printf("threads_indirect_calls: PASS (million calls a second: one thread %.1f, %d threads %.1f)\n",
                    one, THREADS, all);
            return 0;
        }
    }
    printf("threads_indirect_calls: FAIL: %d threads make %.1f million calls a second between them, one alone %.1f\n",
            THREADS, all, one);
    return 1;
}
