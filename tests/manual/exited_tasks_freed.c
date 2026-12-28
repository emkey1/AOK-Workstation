// A process that ended, and a thread, leave nothing behind in the emulator.
//
// do_exit_group took a reference on the task that called it and gave it back
// after the call to do_exit, which does not return. So the struct of no process
// was ever freed, nor its group's: 22 KB for each that had run since the app was
// started, some 45 MB once a desktop was up and more for every build.
//
// /proc/ish/task_structs counts them. Ended here in the ways that take different
// paths: exit_group, a plain exit of the only thread, a signal, with threads
// still running, reaped late, and by a parent that never waits.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "test_common.h"

#define EACH 120
#define SPARE 40    // other programs come and go beside this

static long structs(void) {
    long n = -1;
    FILE *f = fopen("/proc/ish/task_structs", "r");
    if (f == NULL)
        return -1;
    if (fscanf(f, "%ld", &n) != 1)
        n = -1;
    fclose(f);
    return n;
}

static void *forever(void *arg) {
    for (;;)
        pause();
    return arg;
}
static void *briefly(void *arg) { return arg; }

enum { EXIT_GROUP, EXIT_THREAD, SIGNALLED, WITH_THREADS, KILLED_WITH_THREADS, UNREAPED, THREADS, WAYS };
static const char *const names[WAYS] = {
    "exit_group", "exit of the only thread", "a signal", "exit with threads running",
    "a signal with threads running", "never waited for", "threads that end",
};

static void child(int way) {
    pthread_t t;
    switch (way) {
    case EXIT_THREAD:
        syscall(SYS_exit, 0);
        break;
    case SIGNALLED:
        kill(getpid(), SIGKILL);
        break;
    case WITH_THREADS:
    case KILLED_WITH_THREADS:
        for (int i = 0; i < 3; i++)
            pthread_create(&t, NULL, forever, NULL);
        if (way == KILLED_WITH_THREADS)
            kill(getpid(), SIGKILL);
        break;
    case THREADS:
        for (int i = 0; i < 3; i++)
            if (pthread_create(&t, NULL, briefly, NULL) == 0)
                pthread_join(t, NULL);
        break;
    }
    _exit(0);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    if (structs() < 0) {
        printf("exited_tasks_freed: SKIP (no /proc/ish/task_structs)\n");
        return 0;
    }
    alarm(test_watchdog_secs(120));
    for (int way = 0; way < WAYS; way++) {
        long before = structs();
        signal(SIGCHLD, way == UNREAPED ? SIG_IGN : SIG_DFL);
        for (int i = 0; i < EACH; i++) {
            pid_t pid = fork();
            if (pid == 0)
                child(way);
            if (pid < 0) {
                test_check(0, "fork: %s", strerror(errno));
                return finish_suite("exited_tasks_freed");
            }
            // Half at once, and half when they have been zombies for a while.
            if (way != UNREAPED && i % 2 == 0)
                waitpid(pid, NULL, 0);
        }
        while (wait(NULL) > 0 || errno == EINTR)
            ;
        // The rest are freed two seconds later, by the next that needs to wait.
        long after = 0;
        for (int tries = 0; tries < 12; tries++) {
            after = structs();
            if (after <= before + SPARE)
                break;
            sleep(1);
            for (int i = 0; i < 5; i++) {
                pid_t pid = fork();
                if (pid == 0)
                    _exit(0);
                waitpid(pid, NULL, 0);
            }
        }
        test_check(after <= before + SPARE, "%d processes, %s: %ld task structs before, %ld after",
                EACH, names[way], before, after);
    }
    return finish_suite("exited_tasks_freed");
}
