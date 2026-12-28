// Threads of one program make system calls at the same time.
//
// Every guest thread took one lock of its address space, and another of the
// JIT's, once per call, and counted itself in and out under a mutex: six
// threads asking for the time got a third of the calls done that one did
// alone. A futex wake that wakes nobody, the way most mutexes are let go of,
// took a lock of the whole machine as well. On Linux both go up with the
// threads; here it is enough that four do not get less done than one.
//
// Looking a descriptor up, asking for the parent's pid, changing the signal mask
// and writing took one of the process's locks each until 2026-12-28, or the
// whole machine's: six threads did less of each than one.
//
// And futex wakes with a waiter just arriving, since a wake no longer takes
// that lock when it sees nobody waiting: a wake that is lost hangs this.
#define _GNU_SOURCE
#include <fcntl.h>
#include <limits.h>
#include <linux/futex.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#ifndef SYS_futex
#define SYS_futex SYS_futex_time64
#endif
#ifndef FUTEX_PRIVATE_FLAG
#define FUTEX_PRIVATE_FLAG 128
#endif

static int failures;

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static long futex(atomic_int *w, int op, int val) {
    return syscall(SYS_futex, w, op | FUTEX_PRIVATE_FLAG, val, NULL, NULL, 0);
}

static atomic_int go, done;
static atomic_long total;

static void one_clock(void) {
#ifdef SYS_clock_gettime
    struct timespec t;
#else
#define SYS_clock_gettime SYS_clock_gettime64
    int64_t t[2];
#endif
    syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &t);
}

static void one_wake(void) {
    static __thread atomic_int nobody;
    futex(&nobody, FUTEX_WAKE, 1);
}

static int zero_fd, null_fd;

static void one_read(void) {
    char c;
    if (read(zero_fd, &c, 1) != 1)
        failures++;
}

static void one_write(void) {
    if (write(null_fd, "", 1) != 1)
        failures++;
}

static void one_getppid(void) {
    syscall(SYS_getppid);
}

static void one_mask(void) {
    static const unsigned long long usr1 = 1ull << (10 - 1);
    syscall(SYS_rt_sigprocmask, 0 /* SIG_BLOCK */, &usr1, NULL, 8);
    syscall(SYS_rt_sigprocmask, 1 /* SIG_UNBLOCK */, &usr1, NULL, 8);
}

static void *calls(void *arg) {
    void (*one)(void) = arg;
    long n = 0;
    while (!go)
        sched_yield();
    while (!done) {
        for (int i = 0; i < 50; i++)
            one();
        n += 50;
    }
    total += n;
    return NULL;
}

static double rate(void (*one)(void), int threads) {
    pthread_t t[8];
    go = done = 0;
    total = 0;
    for (int i = 0; i < threads; i++)
        pthread_create(&t[i], NULL, calls, (void *) one);
    double start = now();
    go = 1;
    usleep(80000);
    done = 1;
    double took = now() - start;
    for (int i = 0; i < threads; i++)
        pthread_join(t[i], NULL);
    return total / took;
}

static void check_rate(const char *what, void (*one)(void), double least) {
    // The best of several, one against four each time: others use the machine.
    double best = 0;
    for (int i = 0; i < 12 && best < least; i++) {
        double alone = rate(one, 1), four = rate(one, 4);
        if (four / alone > best)
            best = four / alone;
    }
    printf("  %s: four threads make %.2f times the calls of one\n", what, best);
    if (best < least) {
        printf("FAIL %s: threads wait for each other\n", what);
        failures++;
    }
}

// ---- a wake and a wait at once

#define ROUNDS 20000
static atomic_int turn[4];

static void *answer(void *arg) {
    atomic_int *w = arg;
    for (int i = 0; i < ROUNDS; i++) {
        while (*w != 2 * i + 1)
            futex(w, FUTEX_WAIT, 2 * i);
        *w = 2 * i + 2;
        futex(w, FUTEX_WAKE, 1);
    }
    return NULL;
}

static void *ask(void *arg) {
    atomic_int *w = arg;
    for (int i = 0; i < ROUNDS; i++) {
        *w = 2 * i + 1;
        futex(w, FUTEX_WAKE, 1);
        while (*w != 2 * i + 2)
            futex(w, FUTEX_WAIT, 2 * i + 1);
    }
    return NULL;
}

int main(void) {
    alarm(100); // a lost wake
    if (sysconf(_SC_NPROCESSORS_ONLN) >= 4) {
        // Beside a watch on something else, as every desktop has a dozen: each
        // read and write looked for somebody to tell, one thread at a time.
        int watch = inotify_init();
        if (inotify_add_watch(watch, "/etc", IN_ALL_EVENTS) < 0)
            failures++;
        zero_fd = open("/dev/zero", O_RDONLY);
        null_fd = open("/dev/null", O_WRONLY);
        check_rate("clock_gettime", one_clock, 0.8);
        check_rate("futex wake", one_wake, 0.8);
        // (0.6 to 0.9 with the locks.)
        check_rate("read", one_read, 1.2);
        check_rate("write", one_write, 1.2);
        check_rate("getppid", one_getppid, 1.2);
        check_rate("rt_sigprocmask", one_mask, 1.2);
    } else {
        printf("  too few processors to compare\n");
    }
    pthread_t a[4], b[4];
    for (int i = 0; i < 4; i++) {
        pthread_create(&a[i], NULL, answer, &turn[i]);
        pthread_create(&b[i], NULL, ask, &turn[i]);
    }
    for (int i = 0; i < 4; i++) {
        pthread_join(a[i], NULL);
        pthread_join(b[i], NULL);
    }
    if (failures != 0) {
        printf("parallel_calls: FAIL (%d)\n", failures);
        return 1;
    }
    printf("parallel_calls: PASS\n");
    return 0;
}
