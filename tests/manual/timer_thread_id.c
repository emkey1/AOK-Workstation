// timer_thread_id.c -- timer_create(SIGEV_THREAD_ID) names a thread of the
// caller's own process. Linux takes the calling thread or a sibling and
// answers EINVAL for any other task: a child process, init, a number nobody
// has. A timer made for a sibling fires on that sibling. Measured on Linux
// 6.12.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "test_common.h"

#ifndef sigev_notify_thread_id
#define sigev_notify_thread_id _sigev_un._tid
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

// timer_create for a tid; the timer is deleted again. (The C library's
// calls: it passes SIGEV_THREAD_ID through, and a 32-bit guest has no one
// timer_settime system call to name.)
static int create_for(pid_t tid, int *err) {
    struct sigevent sev;
    memset(&sev, 0, sizeof(sev));
    sev.sigev_notify = SIGEV_THREAD_ID;
    sev.sigev_signo = SIGUSR1;
    sev.sigev_notify_thread_id = tid;
    timer_t id;
    errno = 0;
    int r = timer_create(CLOCK_MONOTONIC, &sev, &id);
    *err = errno;
    if (r == 0)
        timer_delete(id);
    return r;
}

static volatile pid_t sibling_tid;
static volatile int sibling_go, sibling_hits;
static volatile pid_t hit_tid;
static void on_usr1(int sig) {
    (void) sig;
    hit_tid = (pid_t) syscall(SYS_gettid);
    sibling_hits++;
}
static void *sibling(void *arg) {
    (void) arg;
    sibling_tid = (pid_t) syscall(SYS_gettid);
    while (!sibling_go)
        usleep(1000);
    return NULL;
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(30));
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_usr1;
    sigaction(SIGUSR1, &sa, NULL);
    int err;

    if (create_for((pid_t) syscall(SYS_gettid), &err) != 0)
        bad("own tid: errno %d, want success", err);

    pthread_t t;
    pthread_create(&t, NULL, sibling, NULL);
    while (sibling_tid == 0)
        usleep(1000);
    if (create_for(sibling_tid, &err) != 0)
        bad("a sibling thread's tid: errno %d, want success", err);

    // and a timer made for the sibling fires on the sibling
    {
        struct sigevent sev;
        memset(&sev, 0, sizeof(sev));
        sev.sigev_notify = SIGEV_THREAD_ID;
        sev.sigev_signo = SIGUSR1;
        sev.sigev_notify_thread_id = sibling_tid;
        timer_t id;
        if (timer_create(CLOCK_MONOTONIC, &sev, &id) != 0) {
            bad("timer for the sibling: errno %d", errno);
        } else {
            struct itimerspec its = {.it_value = {.tv_nsec = 20 * 1000 * 1000}};
            timer_settime(id, 0, &its, NULL);
            for (int i = 0; i < 3000 && sibling_hits == 0; i++)
                usleep(1000);
            if (sibling_hits != 1 || hit_tid != sibling_tid)
                bad("sibling timer: %d signals, taken by tid %d, sibling is %d", sibling_hits, hit_tid, sibling_tid);
            timer_delete(id);
        }
    }
    sibling_go = 1;
    pthread_join(t, NULL);

    // another process: a child, parked until told to go
    int pfd[2];
    if (pipe(pfd) < 0) {
        bad("pipe: %s", strerror(errno));
        return finish_suite("timer_thread_id");
    }
    pid_t child = fork();
    if (child == 0) {
        char c;
        close(pfd[1]);
        (void) !read(pfd[0], &c, 1);
        _exit(0);
    }
    close(pfd[0]);
    if (create_for(child, &err) != -1 || err != EINVAL)
        bad("a child process's tid: errno %d, want EINVAL", err);
    // (init, unless this is init: a shell that execs its last command)
    if (getpid() != 1 && (create_for(1, &err) != -1 || err != EINVAL))
        bad("tid 1: errno %d, want EINVAL", err);
    if (create_for(0x3ffffff0, &err) != -1 || err != EINVAL)
        bad("a tid nobody has: errno %d, want EINVAL", err);
    close(pfd[1]);
    int st = 0;
    waitpid(child, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0)
        bad("the child ended with status %#x", st);
    return finish_suite("timer_thread_id");
}
