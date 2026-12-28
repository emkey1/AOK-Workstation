// Futexes that have nothing to do with each other are kept apart, and what
// ties two of them together still holds.
//
// AOK had one lock for every futex of the machine until 2026-12-28; now a word's
// own lock guards it, as Linux's hash buckets do. A requeue moves a sleeping
// thread from one word to another, so from one lock to another, while others
// wake it, signal it, or its time runs out; and a futex_waitv sleeps on many
// words at once. So: no wake is lost, none is counted that nobody got, and a
// requeue lands where it says. How much faster it is: parallel_calls.c.
#define _GNU_SOURCE
#include <limits.h>
#include <linux/futex.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include "test_common.h"

#ifndef SYS_futex
#define SYS_futex SYS_futex_time64
#endif
#ifndef SYS_futex_waitv
#define SYS_futex_waitv 449
#endif
#define PRIVATE 128
#define U32 2

struct waitv {
    uint64_t val, uaddr;
    uint32_t flags, reserved;
};

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static long wake(atomic_uint *w, int count) {
    long r = syscall(SYS_futex, w, FUTEX_WAKE | PRIVATE, count, NULL, NULL, 0);
    return r < 0 ? -errno : r;
}
static long requeue(atomic_uint *from, atomic_uint *to, int wakes, int moves) {
    long r = syscall(SYS_futex, from, FUTEX_REQUEUE | PRIVATE, wakes, (long) moves, to, 0);
    return r < 0 ? -errno : r;
}
static long wait_on(atomic_uint *w, unsigned val, const struct timespec *left) {
    return syscall(SYS_futex, w, FUTEX_WAIT | PRIVATE, val, left, NULL, 0) < 0 ? -errno : 0;
}

static void ck(const char *label, long got, long want) {
    if (got != want)
        failf(label, (uint64_t) got, 0, 0, (uint64_t) want, 0, 0);
    test_logf("  %-60s got=%ld want=%ld\n", label, got, want);
}

// A word to a cache line, and enough that they are under many locks.
#define WORDS 64
static struct word {
    _Alignas(128) atomic_uint w;
} words[WORDS];

// ---- everybody at once: each wake that says it woke somebody did

static atomic_int stop;
static int several; // some wait on several words at once
static atomic_long woken, answered, timed_out, signalled, moved;

static void on_signal(int sig) {
    (void) sig;
}

static unsigned next(unsigned *seed) {
    *seed = *seed * 1103515245u + 12345u;
    return *seed >> 16;
}

static void *waiter(void *arg) {
    unsigned seed = (unsigned) (uintptr_t) arg * 7919u + 1;
    while (!stop) {
        struct timespec left = {.tv_nsec = 1000 * (20 + next(&seed) % 3000)};
        long r;
        if (several && next(&seed) % 4 == 0) {
            struct waitv v[5] = {0};
            for (int i = 0; i < 5; i++) {
                v[i].uaddr = (uintptr_t) &words[next(&seed) % WORDS].w;
                v[i].flags = U32 | PRIVATE;
            }
            // (An absolute time, and 64-bit fields on every architecture.)
            struct timespec at;
            clock_gettime(CLOCK_MONOTONIC, &at);
            int64_t t[2] = {at.tv_sec, at.tv_nsec + left.tv_nsec};
            if (t[1] >= 1000000000)
                t[0]++, t[1] -= 1000000000;
            r = syscall(SYS_futex_waitv, v, 5, 0, t, CLOCK_MONOTONIC);
            r = r < 0 ? -errno : 0;
        } else {
            r = wait_on(&words[next(&seed) % WORDS].w, 0, &left);
        }
        if (r == 0)
            answered++;
        else if (r == -ETIMEDOUT)
            timed_out++;
        else if (r == -EINTR)
            signalled++;
        else
            ck("a wait in the crowd", r, 0);
    }
    return NULL;
}

static void *waker(void *arg) {
    unsigned seed = (unsigned) (uintptr_t) arg * 104729u + 3;
    while (!stop) {
        long n = wake(&words[next(&seed) % WORDS].w, 1 + next(&seed) % 3);
        if (n < 0)
            ck("a wake in the crowd", n, 0);
        else
            woken += n;
    }
    return NULL;
}

// Moves, and wakes none, so that what it counts is only moves.
static void *mover(void *arg) {
    unsigned seed = (unsigned) (uintptr_t) arg * 15485863u + 5;
    while (!stop) {
        long n = requeue(&words[next(&seed) % WORDS].w, &words[next(&seed) % WORDS].w, 0, INT_MAX);
        if (n < 0)
            ck("a requeue in the crowd", n, 0);
        else
            moved += n;
    }
    return NULL;
}

static void crowd(int with_waitv) {
    enum { WAITERS = 12, WAKERS = 2, MOVERS = 2 };
    pthread_t w[WAITERS], k[WAKERS], m[MOVERS];
    // No SA_RESTART: an interrupted wait says so rather than starting over.
    struct sigaction sa = {.sa_handler = on_signal};
    sigaction(SIGUSR1, &sa, NULL);
    several = with_waitv;
    stop = 0;
    woken = answered = timed_out = signalled = moved = 0;
    for (uintptr_t i = 0; i < WAITERS; i++)
        pthread_create(&w[i], NULL, waiter, (void *) i);
    for (uintptr_t i = 0; i < WAKERS; i++)
        pthread_create(&k[i], NULL, waker, (void *) i);
    for (uintptr_t i = 0; i < MOVERS; i++)
        pthread_create(&m[i], NULL, mover, (void *) i);
    unsigned seed = 11;
    for (double end = now() + 1; now() < end; usleep(200))
        pthread_kill(w[next(&seed) % WAITERS], SIGUSR1);
    stop = 1;
    for (int i = 0; i < WAKERS; i++)
        pthread_join(k[i], NULL);
    for (int i = 0; i < MOVERS; i++)
        pthread_join(m[i], NULL);
    // Every wait has a deadline, so they leave by themselves.
    for (int i = 0; i < WAITERS; i++)
        pthread_join(w[i], NULL);
    test_logf("  woken %ld, answered %ld, timed out %ld, signalled %ld, moved %ld\n", (long) woken,
            (long) answered, (long) timed_out, (long) signalled, (long) moved);
    // (A futex_waitv can be woken on more than one of its words, and answers once.)
    if (several)
        ck("no wait answered that was not woken", answered <= woken, 1);
    else
        ck("each wake counted was a wait's answer", answered, woken);
    ck("some were woken", woken > 100, 1);
    ck("some were moved", moved > 100, 1);
    ck("nothing is left on a word", ({ long n = 0; for (int i = 0; i < WORDS; i++) n += wake(&words[i].w, INT_MAX); n; }), 0);
}

// ---- moved, then woken where it went, straight away

static atomic_int asleep, back;
static int use_waitv;

static void *moves(void *arg) {
    int rounds = (int) (intptr_t) arg;
    for (int i = 0; i < rounds; i++) {
        atomic_uint *here = &words[i % WORDS].w;
        long r;
        asleep = i + 1;
        if (use_waitv) {
            struct waitv v[2] = {
                {.uaddr = (uintptr_t) &words[(i + 9) % WORDS].w, .flags = U32 | PRIVATE},
                {.uaddr = (uintptr_t) here, .flags = U32 | PRIVATE},
            };
            r = syscall(SYS_futex_waitv, v, 2, 0, NULL, CLOCK_MONOTONIC);
            ck("futex_waitv says which word", r < 0 ? -errno : r, 1);
        } else {
            r = wait_on(here, 0, NULL);
            ck("a moved wait is woken", r, 0);
        }
        back = i + 1;
    }
    return NULL;
}

static void moved_then_woken(int waitv) {
    enum { ROUNDS = 1500 };
    pthread_t t;
    use_waitv = waitv;
    asleep = back = 0;
    pthread_create(&t, NULL, moves, (void *) (intptr_t) ROUNDS);
    int slow = 0;
    for (int i = 0; i < ROUNDS; i++) {
        atomic_uint *from = &words[i % WORDS].w, *to = &words[(i * 7 + 3) % WORDS].w;
        if (to == from || to == &words[(i + 9) % WORDS].w)
            to = &words[(i + 20) % WORDS].w;
        while (asleep != i + 1)
            sched_yield();
        if (i % 3 == 0)
            usleep(60); // past the moment it only watches, and asleep
        while (requeue(from, to, 0, 1) != 1)
            sched_yield();
        ck("nobody is left where it was", wake(from, 1), 0);
        double start = now();
        ck("it is where it was moved to", wake(to, 1), 1);
        while (back != i + 1)
            sched_yield();
        slow += now() - start > 0.04;
    }
    pthread_join(t, NULL);
    // One whose wake went astray would sleep on until AOK looks again, 50 ms later.
    test_logf("  %d of %d took over 40 ms\n", slow, ROUNDS);
    ck(waitv ? "a moved futex_waitv wakes at once" : "a moved wait wakes at once", slow < ROUNDS / 20, 1);
}

// ---- one that looked at a word already changed, after an entry was woken

static void waitv_changed(void) {
    words[1].w = 5;
    struct waitv v[2] = {
        {.uaddr = (uintptr_t) &words[0].w, .flags = U32 | PRIVATE},
        {.uaddr = (uintptr_t) &words[1].w, .flags = U32 | PRIVATE},
    };
    long r = syscall(SYS_futex_waitv, v, 2, 0, NULL, CLOCK_MONOTONIC);
    ck("futex_waitv on a word that changed", r < 0 ? -errno : r, -EAGAIN);
    ck("and leaves nothing on the first", wake(&words[0].w, 1), 0);
    words[1].w = 0;
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(90));
    waitv_changed();
    moved_then_woken(0);
    moved_then_woken(1);
    crowd(0);
    crowd(1);
    return finish_suite("futex_apart");
}
