// Signals sent while their thread is changing its mask.
//
// A thread changes its mask without the lock a sender holds, as long as it sees
// nothing queued. The sender queues its signal first and reads the mask second,
// the thread writes the mask first and looks at the queue second, so one of
// them sees the other. If neither did, the signal would sit in the queue of a
// thread that has it unblocked and is asleep: the wait below would not end.
// And no handler may run once the call that blocks its signal has returned.
//
// Sent to the thread, and to the process with every other thread blocking it;
// a standard signal and a real-time one, of which none may be lost.
#define _GNU_SOURCE
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define ROUNDS 15000

static atomic_int taken, sent, over, gone, tid, early;
static volatile sig_atomic_t blocked_now;
static int failures;

static void handler(int sig) {
    (void) sig;
    if (blocked_now)
        early++;
    taken++;
}

static void *target(void *arg) {
    int sig = *(int *) arg;
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, sig);
    tid = (int) syscall(SYS_gettid);
    while (!over) {
        // Changing it back and forth, which is when the signal comes ...
        for (int i = 0; i < 3; i++) {
            pthread_sigmask(SIG_BLOCK, &set, NULL);
            blocked_now = 1;
            for (volatile int spin = 0; spin < 20; spin++)
                ;
            blocked_now = 0;
            pthread_sigmask(SIG_UNBLOCK, &set, NULL);
        }
        // ... then asleep with it unblocked: a signal that is queued by now has
        // to have been taken, and one that comes has to end this.
        if (taken == sent)
            poll(NULL, 0, 3000);
    }
    gone = 1;
    return NULL;
}

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static void run(const char *what, int sig, int to_thread) {
    taken = sent = over = gone = tid = early = 0;
    pthread_t t;
    pthread_create(&t, NULL, target, &sig);
    while (tid == 0)
        usleep(100);
    double start = now(), slowest = 0;
    int n, late = 0;
    for (n = 0; n < ROUNDS && now() - start < 6; n++) {
        sent = n + 1;
        if (to_thread)
            syscall(SYS_tgkill, getpid(), (int) tid, sig);
        else
            kill(getpid(), sig);
        double at = now();
        while (taken < n + 1 && now() - at < 3)
            ;
        double took = now() - at;
        if (took > slowest)
            slowest = took;
        // A wait that misses its signal can still see it at some later look.
        if (took > 0.5)
            late++;
        if (taken != n + 1) {
            printf("FAIL %s: %d sent, %d taken\n", what, n + 1, (int) taken);
            failures++;
            break;
        }
    }
    over = 1;
    while (!gone) {
        syscall(SYS_tgkill, getpid(), (int) tid, sig);
        usleep(1000);
    }
    pthread_join(t, NULL);
    if (late > 1) {
        printf("FAIL %s: %d of %d taken only after half a second\n", what, late, n);
        failures++;
    }
    printf("  %s: %d sent and taken, the slowest after %.1f ms\n", what, n, slowest * 1e3);
    if (early != 0) {
        printf("FAIL %s: the handler ran %d times with the signal blocked\n", what, (int) early);
        failures++;
    }
}

int main(void) {
    alarm(60);
    int rt = SIGRTMIN + 3;
    struct sigaction act = {.sa_handler = handler};
    sigaction(SIGUSR1, &act, NULL);
    sigaction(rt, &act, NULL);
    run("a signal to the thread", SIGUSR1, 1);
    run("a real-time signal to the thread", rt, 1);
    // With this thread blocking them, only the other can take one.
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    sigaddset(&set, rt);
    pthread_sigmask(SIG_BLOCK, &set, NULL);
    run("a signal to the process", SIGUSR1, 0);
    run("a real-time signal to the process", rt, 0);
    printf(failures != 0 ? "sigmask_race: FAIL (%d)\n" : "sigmask_race: PASS\n", failures);
    return failures != 0;
}
