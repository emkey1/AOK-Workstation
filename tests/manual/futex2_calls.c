// futex_waitv, futex_wake, futex_wait and futex_requeue (449, 454 to 456): the
// futex calls that name each word's size, and can wait for several at once.
//
// AOK answered ENOSYS; Wine's fsync and Rust's newer runtimes ask for these and
// fall back. Every answer here is what Linux 6.18 gave (this passes there).
//
// The timeouts are the kernel's 64-bit timespec on every architecture.
#define _GNU_SOURCE
#include <pthread.h>
#include <signal.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include "test_common.h"

#define PRIVATE 128
#define U32P (2 | PRIVATE)
#define ANY 0xffffffffUL
#define BAD ((void *) 8)

struct waiter {
    uint64_t val, uaddr;
    uint32_t flags, reserved;
};
struct ts64 {
    int64_t sec, nsec;
};

static uint32_t x, y, z, many[130];

static long wait_(void *addr, unsigned long val, unsigned long mask, unsigned flags, void *ts, int clock) {
    return syscall(455, addr, val, mask, flags, ts, clock);
}
static long wake(void *addr, unsigned long mask, int nr, unsigned flags) {
    return syscall(454, addr, mask, nr, flags);
}
static long waitv(void *w, unsigned nr, unsigned flags, void *ts, int clock) {
    return syscall(449, w, nr, flags, ts, clock);
}
static long requeue(void *w, unsigned flags, int nr_wake, int nr_requeue) {
    return syscall(456, w, flags, nr_wake, nr_requeue);
}

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e3 + t.tv_nsec / 1e6;
}
static struct ts64 in_ms(int ms) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    int64_t ns = t.tv_sec * 1000000000LL + t.tv_nsec + ms * 1000000LL;
    return (struct ts64) {ns / 1000000000, ns % 1000000000};
}
static void ok(const char *what, long got, long want) {
    test_check(got == want, "%s: %ld (%s), wanted %ld", what, got, got < 0 ? strerror(errno) : "", want);
}
#define no test_check_errno

// A waiting thread, and what its wait returned.
struct thread {
    pthread_t id;
    struct waiter *v;
    int nr;
    unsigned long mask;
    long result;
};
static void *waits(void *arg) {
    struct thread *t = arg;
    t->result = t->v ? waitv(t->v, t->nr, 0, NULL, 0) : wait_(&x, 0, t->mask, U32P, NULL, 0);
    if (t->result < 0)
        t->result = -errno;
    return NULL;
}
static void start(struct thread *t) {
    pthread_create(&t->id, NULL, waits, t);
}
// Wakes until `want` have been: the threads may not all be waiting yet.
static void wakes(const char *what, void *addr, unsigned long mask, int nr, unsigned flags, long want) {
    long woken = 0;
    for (double end = now() + 10000; woken < want && now() < end;) {
        long r = wake(addr, mask, nr, flags);
        if (r > 0)
            woken += r;
        else
            usleep(1000);
    }
    test_check(woken == want, "%s: woke %ld, wanted %ld", what, woken, want);
}
static void ends(const char *what, struct thread *t, long want) {
    pthread_join(t->id, NULL);
    test_check(t->result == want, "%s: %ld, wanted %ld", what, t->result, want);
}

static void on_alarm(int sig) {
    (void) sig;
}
static void alarm_in_ms(int ms) {
    struct itimerval it = {.it_value = {ms / 1000, ms % 1000 * 1000}};
    setitimer(ITIMER_REAL, &it, NULL);
}

static void test_wait(void) {
    no("another value", wait_(&x, 1, ANY, U32P, NULL, 0), EAGAIN);
    no("another value, shared", wait_(&x, 1, ANY, 2, NULL, 0), EAGAIN);
    no("no mask", wait_(&x, 0, 0, U32P, NULL, 0), EINVAL);
    no("an 8-bit word", wait_(&x, 0, 1, 0, NULL, 0), EINVAL);
    no("a 16-bit word", wait_(&x, 0, 1, 1, NULL, 0), EINVAL);
    no("a 64-bit word", wait_(&x, 0, 1, 3, NULL, 0), EINVAL);
    no("an unknown flag", wait_(&x, 1, ANY, 2 | 0x40, NULL, 0), EINVAL);
    no("not aligned", wait_((char *) &x + 1, 0, ANY, U32P, NULL, 0), EINVAL);
    no("a bad address", wait_(BAD, 0, ANY, U32P, NULL, 0), EFAULT);
    if (sizeof(long) == 8) {
        unsigned long high = 1UL << (sizeof(long) * 4);
        no("a value over 32 bits", wait_(&x, high, ANY, U32P, NULL, 0), EINVAL);
        no("a mask over 32 bits", wait_(&x, 0, high, U32P, NULL, 0), EINVAL);
    }
    double from = now();
    struct ts64 t = in_ms(50);
    no("a timeout", wait_(&x, 0, ANY, U32P, &t, CLOCK_MONOTONIC), ETIMEDOUT);
    double took = now() - from;
    test_check(took >= 49 && took < 5000, "it took %.0f ms of 50", took);
    no("one that has passed", wait_(&x, 0, ANY, U32P, &t, CLOCK_MONOTONIC), ETIMEDOUT);
    no("and another value", wait_(&x, 1, ANY, U32P, &t, CLOCK_MONOTONIC), EAGAIN);
    no("a clock it does not have", wait_(&x, 0, ANY, U32P, &t, 2), EINVAL);
    no("which does not matter without a timeout", wait_(&x, 1, ANY, U32P, NULL, 77), EAGAIN);
    no("a bad timeout pointer", wait_(&x, 0, ANY, U32P, BAD, CLOCK_MONOTONIC), EFAULT);
    no("before the value", wait_(&x, 1, ANY, U32P, BAD, CLOCK_MONOTONIC), EFAULT);
    t = (struct ts64) {1, 0};
    no("the real clock", wait_(&x, 0, ANY, U32P, &t, CLOCK_REALTIME), ETIMEDOUT);
    t.nsec = 2000000000;
    no("too many nanoseconds", wait_(&x, 0, ANY, U32P, &t, CLOCK_REALTIME), EINVAL);
}

static void test_wake(void) {
    ok("nobody waits", wake(&x, ANY, 1, U32P), 0);
    ok("wake none", wake(&x, ANY, 0, U32P), 0);
    ok("wake -1", wake(&x, ANY, -1, U32P), 0);
    no("no mask", wake(&x, 0, 1, U32P), EINVAL);
    no("an 8-bit word", wake(&x, ANY, 1, 0), EINVAL);
    no("not aligned", wake((char *) &x + 2, ANY, 1, U32P), EINVAL);
    ok("a bad address, private", wake(BAD, ANY, 1, U32P), 0);
    no("a bad address, shared", wake(BAD, ANY, 1, 2), EFAULT);

    struct thread t = {.mask = 2};
    start(&t);
    usleep(30000);
    ok("a mask it does not have", wake(&x, 1, 1, U32P), 0);
    ok("none of them", wake(&x, 2, 0, U32P), 0);
    wakes("its mask", &x, 2, 5, U32P, 1);
    ends("the waiter", &t, 0);

    // The old call wakes the new one's waiter.
    t.mask = ANY;
    start(&t);
    long r = 0;
    for (double end = now() + 10000; r == 0 && now() < end; usleep(1000))
        r = syscall(SYS_futex, &x, 1 | 128, 1, NULL, NULL, 0);
    ok("FUTEX_WAKE", r, 1);
    ends("the waiter", &t, 0);
}

static void test_waitv(void) {
    struct waiter w[3] = {
        {0, (uintptr_t) &x, U32P, 0}, {0, (uintptr_t) &y, U32P, 0}, {0, (uintptr_t) &z, 2, 0},
    };
    struct thread t = {.v = w, .nr = 3};
    start(&t);
    wakes("the second word", &y, ANY, 5, U32P, 1);
    ends("waitv says which", &t, 1);
    start(&t);
    wakes("the third, shared", &z, ANY, 5, 2, 1);
    ends("waitv says which", &t, 2);

    no("no words", waitv(w, 0, 0, NULL, 0), EINVAL);
    no("flags", waitv(w, 3, 1, NULL, 0), EINVAL);
    no("no array", waitv(NULL, 1, 0, NULL, 0), EINVAL);
    no("a bad array", waitv(BAD, 1, 0, NULL, 0), EFAULT);

    static struct waiter v[129];
    for (int i = 0; i < 129; i++)
        v[i] = (struct waiter) {0, (uintptr_t) &many[i], U32P, 0};
    struct ts64 ts = in_ms(30);
    no("129 words", waitv(v, 129, 0, &ts, CLOCK_MONOTONIC), EINVAL);
    no("128 words", waitv(v, 128, 0, &ts, CLOCK_MONOTONIC), ETIMEDOUT);
    v[127].val = 1;
    no("the last has another value", waitv(v, 128, 0, NULL, 0), EAGAIN);
    no("even when the time has passed", waitv(v, 128, 0, &ts, CLOCK_MONOTONIC), EAGAIN);
    v[127].val = 0;
    t = (struct thread) {.v = v, .nr = 128};
    start(&t);
    wakes("the last of 128", &many[127], ANY, 1, U32P, 1);
    ends("waitv says which", &t, 127);

    w[1].reserved = 1;
    no("the reserved field", waitv(w, 3, 0, NULL, 0), EINVAL);
    w[1].reserved = 0, w[1].flags = PRIVATE;
    no("one 8-bit word", waitv(w, 3, 0, NULL, 0), EINVAL);
    w[1].flags = U32P, w[1].val = 1ULL << 32;
    no("one value over 32 bits", waitv(w, 3, 0, NULL, 0), EINVAL);
    w[1].val = 0, w[1].uaddr = 8;
    no("one bad address", waitv(w, 3, 0, NULL, 0), EFAULT);
    w[1].uaddr = (uintptr_t) &y + 1;
    no("one not aligned", waitv(w, 3, 0, NULL, 0), EINVAL);
    w[1].uaddr = (uintptr_t) &x;
    ts = in_ms(20);
    no("the same word twice", waitv(w, 2, 0, &ts, CLOCK_MONOTONIC), ETIMEDOUT);
    w[1].uaddr = (uintptr_t) &y;

    double from = now();
    ts = in_ms(40);
    no("a timeout", waitv(w, 3, 0, &ts, CLOCK_MONOTONIC), ETIMEDOUT);
    double took = now() - from;
    test_check(took >= 39 && took < 5000, "it took %.0f ms of 40", took);
    no("a clock it does not have", waitv(w, 3, 0, &ts, 5), EINVAL);
    no("a bad timeout pointer", waitv(w, 3, 0, BAD, CLOCK_MONOTONIC), EFAULT);
    ts.nsec = -1;
    no("negative nanoseconds", waitv(w, 3, 0, &ts, CLOCK_MONOTONIC), EINVAL);
}

static void test_signals(void) {
    struct waiter w[2] = {{0, (uintptr_t) &x, U32P, 0}, {0, (uintptr_t) &y, U32P, 0}};
    struct sigaction sa = {.sa_handler = on_alarm}, old;
    sigaction(SIGALRM, &sa, &old);
    alarm_in_ms(30);
    no("a signal ends waitv", waitv(w, 2, 0, NULL, 0), EINTR);
    alarm_in_ms(30);
    no("and wait", wait_(&x, 0, ANY, U32P, NULL, 0), EINTR);
    // With SA_RESTART it goes on, to the time it was given.
    sa.sa_flags = SA_RESTART;
    sigaction(SIGALRM, &sa, NULL);
    for (int i = 0; i < 2; i++) {
        alarm_in_ms(30);
        double from = now();
        struct ts64 ts = in_ms(100);
        no("SA_RESTART", i ? wait_(&x, 0, ANY, U32P, &ts, 1) : waitv(w, 2, 0, &ts, 1), ETIMEDOUT);
        double took = now() - from;
        test_check(took >= 99 && took < 5000, "it took %.0f ms of 100", took);
    }
    sigaction(SIGALRM, &old, NULL);
    alarm(test_watchdog_secs(60));
}

static void test_requeue(void) {
    struct waiter w[2] = {{0, (uintptr_t) &x, U32P, 0}, {0, (uintptr_t) &y, U32P, 0}};
    ok("nobody waits", requeue(w, 0, 1, 1), 0);
    no("flags", requeue(w, 1, 1, 1), EINVAL);
    no("no words", requeue(NULL, 0, 1, 1), EINVAL);
    no("a bad pointer", requeue(BAD, 0, 1, 1), EFAULT);
    no("wake -1", requeue(w, 0, -1, 1), EINVAL);
    no("requeue -1", requeue(w, 0, 1, -1), EINVAL);
    w[0].val = 1;
    no("the first has another value", requeue(w, 0, 1, 1), EAGAIN);
    w[0].val = 0, w[1].val = 7;
    ok("the second's is not looked at", requeue(w, 0, 1, 1), 0);
    w[1].val = 0, w[1].flags = 2;
    no("one private, one shared", requeue(w, 0, 1, 1), EINVAL);
    w[1].flags = U32P;

    struct thread t[4];
    for (int i = 0; i < 4; i++) {
        t[i] = (struct thread) {.mask = ANY};
        start(&t[i]);
    }
    // One woken and two moved, however late the threads come to wait: a first
    // call that found fewer is made up for by the next.
    long moved = 0;
    for (double end = now() + 10000; moved < 3 && now() < end;) {
        long r = requeue(w, 0, 0, 3 - moved);
        if (r > 0)
            moved += r;
        else
            usleep(1000);
    }
    ok("three moved", moved, 3);
    wakes("the three", &y, ANY, 9, U32P, 3);
    wakes("the one left", &x, ANY, 9, U32P, 1);
    for (int i = 0; i < 4; i++)
        ends("a waiter", &t[i], 0);

    for (int i = 0; i < 3; i++)
        start(&t[i]);
    usleep(100000);
    long r = requeue(w, 0, 1, 1);
    test_check(r >= 1 && r <= 2, "one woken, one moved: %ld", r);
    wakes("the rest", &x, ANY, 9, U32P, 3 - r);
    if (r == 2)
        wakes("the moved one", &y, ANY, 9, U32P, 1);
    for (int i = 0; i < 3; i++)
        ends("a waiter", &t[i], 0);
    w[1].uaddr = (uintptr_t) &x;
    ok("onto itself", requeue(w, 0, 1, 1), 0);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(60));
    test_wait();
    test_wake();
    test_waitv();
    test_signals();
    test_requeue();
    return finish_suite("futex2_calls");
}
