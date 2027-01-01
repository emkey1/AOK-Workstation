// A thread waiting on a futex uses no CPU, with a timeout or without one.
//
// In AOK's Linux build the host wait behind it was given a deadline on one
// clock and read it on another, so it ended at once and was begun again for as
// long as the guest waited: a third of a CPU for every waiting thread. Found
// with Darling, whose idle daemons used nearly three CPUs.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "test_common.h"

#define WAITERS 4
#define WAIT_MS 1000

static int word;
static int timed;
static int wrong;

static long ms_of(clockid_t clock) {
    struct timespec ts;
    clock_gettime(clock, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000;
}

static void *waiter(void *unused) {
    (void) unused;
    struct timespec limit = {.tv_sec = WAIT_MS / 1000};
    long begun = ms_of(CLOCK_MONOTONIC);
    long r = syscall(SYS_futex, &word, FUTEX_WAIT_PRIVATE, 0, timed ? &limit : NULL, NULL, 0);
    int err = errno;
    long took = ms_of(CLOCK_MONOTONIC) - begun;
    if (timed ? (r != -1 || err != ETIMEDOUT || took < WAIT_MS - 1)
              : (r != 0 && !(r == -1 && err == EAGAIN)))
        __atomic_fetch_add(&wrong, 1, __ATOMIC_RELAXED);
    return NULL;
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(30));
    for (timed = 0; timed < 2; timed++) {
        pthread_t threads[WAITERS];
        word = 0;
        long cpu = ms_of(CLOCK_PROCESS_CPUTIME_ID);
        for (int i = 0; i < WAITERS; i++)
            if (pthread_create(&threads[i], NULL, waiter, NULL) != 0) {
                perror("pthread_create");
                return 2;
            }
        if (!timed) {
            usleep(WAIT_MS * 1000);
            __atomic_store_n(&word, 1, __ATOMIC_SEQ_CST);
            syscall(SYS_futex, &word, FUTEX_WAKE_PRIVATE, WAITERS, NULL, NULL, 0);
        }
        for (int i = 0; i < WAITERS; i++)
            pthread_join(threads[i], NULL);
        cpu = ms_of(CLOCK_PROCESS_CPUTIME_ID) - cpu;
        const char *what = timed ? "with a timeout" : "without one";
        test_log_if(1, "%d threads waiting %d ms %s: %ld ms of CPU\n", WAITERS, WAIT_MS, what, cpu);
        // The broken wait used 300 ms a thread and more.
        if (cpu > WAITERS * WAIT_MS / 10) {
            printf("FAIL: %d threads waiting %d ms %s used %ld ms of CPU\n", WAITERS, WAIT_MS, what, cpu);
            failures_total++;
        }
    }
    if (wrong != 0) {
        printf("FAIL: %d waits ended wrongly\n", wrong);
        failures_total++;
    }
    return finish_suite("futex_wait_idle_cpu");
}
