/*
 * wake_while_child_exits.c -- a thread hands a signal to a sibling that sleeps
 * in wait4 while a child of the same process is on its way out.
 *
 * Both wake the same process: the thread, because it was told to take a signal
 * sent to the process and then blocked it, so that a sibling has to; the child,
 * because its parent is owed a SIGCHLD. The one waited for the lock the
 * sleeping sibling waits under, which the other held, and held what the other
 * waited for. That lock is the one every fork, exit, wait and kill takes, so
 * nothing in the machine moved again: found when a suite had stood still for
 * two hours, in native_applet_race.
 *
 * So eight threads fork children that end at once and wait for them, two more
 * block and unblock every signal, as a C library does around a fork, and one
 * sends the process signals. All it has to do is finish. AOK that has the bug
 * does not say FAIL here, it stops: no alarm is delivered either.
 *
 * Linux passes it.
 *
 * Exits 0 and prints "wake_while_child_exits: PASS" on success.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "test_common.h"

#define PARENTS 8
#define MASKERS 2
#define SECONDS 6

static atomic_int stop, taken;
static atomic_long children, sent, wrong;

static void on_signal(int sig) {
    (void) sig;
    atomic_fetch_add(&taken, 1);
}

static void *parent(void *arg) {
    (void) arg;
    while (!atomic_load(&stop)) {
        pid_t pid = fork();
        if (pid == 0)
            _exit(7);
        if (pid < 0) {
            usleep(1000);
            continue;
        }
        int status = 0;
        pid_t got;
        while ((got = waitpid(pid, &status, 0)) < 0 && errno == EINTR)
            ;
        if (got != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 7)
            atomic_fetch_add(&wrong, 1);
        atomic_fetch_add(&children, 1);
    }
    return NULL;
}

static void *masker(void *arg) {
    (void) arg;
    sigset_t all, old;
    sigfillset(&all);
    while (!atomic_load(&stop)) {
        pthread_sigmask(SIG_BLOCK, &all, &old);
        pthread_sigmask(SIG_SETMASK, &old, NULL);
    }
    return NULL;
}

static void *sender(void *arg) {
    (void) arg;
    /* Not one of those that take it. */
    sigset_t all;
    sigfillset(&all);
    pthread_sigmask(SIG_BLOCK, &all, NULL);
    while (!atomic_load(&stop)) {
        kill(getpid(), atomic_fetch_add(&sent, 1) & 1 ? SIGUSR1 : SIGUSR2);
        struct timespec moment = {.tv_nsec = 50000};
        nanosleep(&moment, NULL);
    }
    return NULL;
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(60));
    struct sigaction sa = {.sa_handler = on_signal, .sa_flags = SA_RESTART};
    sigaction(SIGUSR1, &sa, NULL);
    sigaction(SIGUSR2, &sa, NULL);
    /* A handler, so that SIGCHLD wakes somebody. */
    sigaction(SIGCHLD, &sa, NULL);

    pthread_t threads[PARENTS + MASKERS + 1];
    int count = 0;
    for (int i = 0; i < MASKERS; i++)
        pthread_create(&threads[count++], NULL, masker, NULL);
    for (int i = 0; i < PARENTS; i++)
        pthread_create(&threads[count++], NULL, parent, NULL);
    pthread_create(&threads[count++], NULL, sender, NULL);

    struct timespec until, now;
    clock_gettime(CLOCK_MONOTONIC, &until);
    until.tv_sec += SECONDS;
    do {
        usleep(20000);
        clock_gettime(CLOCK_MONOTONIC, &now);
    } while (now.tv_sec < until.tv_sec ||
             (now.tv_sec == until.tv_sec && now.tv_nsec < until.tv_nsec));
    atomic_store(&stop, 1);
    for (int i = 0; i < count; i++)
        pthread_join(threads[i], NULL);

    test_logf("%ld children, %ld signals sent, %d taken\n", atomic_load(&children),
              atomic_load(&sent), atomic_load(&taken));
    if (atomic_load(&children) < 100 || atomic_load(&taken) < 100) {
        printf("FAIL too little happened: %ld children, %d signals taken\n",
               atomic_load(&children), atomic_load(&taken));
        failures_total++;
    }
    if (atomic_load(&wrong) != 0) {
        printf("FAIL %ld children were not waited for as they ended\n", atomic_load(&wrong));
        failures_total++;
    }
    return finish_suite("wake_while_child_exits");
}
