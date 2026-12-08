// sigqueue_limit.c -- RLIMIT_SIGPENDING bounds what one process can leave
// queued. Realtime signals queue, one entry per send, and the limit is what
// keeps a process that blocks one and keeps sending from growing the queue
// for ever: past it sigqueue() answers EAGAIN. A signal sent with kill() is
// never refused for that -- it is still made pending, once, without its
// entry -- and draining the queue makes room again. Linux counts per user
// and AOK per queue, so this asks for a bound, not a count; measured on
// Linux 6.12.
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>
#include "test_common.h"

static void bad(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    printf("FAIL ");
    vprintf(fmt, ap);
    printf("\n");
    va_end(ap);
    failures_total++;
}

#define LIMIT 64
#define TRIES 4096

// Runs in a child, so the lowered limit and the blocked signals are its own.
static int in_child(void) {
    int fails = 0;
#define CBAD(...) do { printf("FAIL "); printf(__VA_ARGS__); printf("\n"); fails++; } while (0)
    struct rlimit rl = {LIMIT, LIMIT};
    if (setrlimit(RLIMIT_SIGPENDING, &rl) < 0) {
        CBAD("setrlimit(RLIMIT_SIGPENDING): %s", strerror(errno));
        return 1;
    }
    int rt = SIGRTMIN + 3, rt2 = SIGRTMIN + 4;
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, rt);
    sigaddset(&set, rt2);
    sigaddset(&set, SIGUSR1);
    sigprocmask(SIG_BLOCK, &set, NULL);

    // fill the queue
    int queued = 0, err = 0;
    for (int i = 0; i < TRIES; i++) {
        union sigval v = {.sival_int = i};
        if (sigqueue(getpid(), rt, v) < 0) {
            err = errno;
            break;
        }
        queued++;
    }
    test_logf("queued %d before errno %d (limit %d)\n", queued, err, LIMIT);
    if (queued == TRIES)
        CBAD("%d realtime signals queued under a limit of %d", TRIES, LIMIT);
    else if (err != EAGAIN)
        CBAD("sigqueue past the limit: errno %d, want EAGAIN", err);
    if (queued == 0)
        CBAD("no signal could be queued at all");
    if (queued > LIMIT)
        CBAD("%d signals queued, the limit is %d", queued, LIMIT);

    // kill() is not refused: the signal becomes pending all the same
    sigset_t pend;
    if (kill(getpid(), rt2) < 0)
        CBAD("kill of a realtime signal with the queue full: %s", strerror(errno));
    if (kill(getpid(), SIGUSR1) < 0)
        CBAD("kill of SIGUSR1 with the queue full: %s", strerror(errno));
    sigpending(&pend);
    if (!sigismember(&pend, rt2))
        CBAD("the realtime signal kill() sent is not pending");
    if (!sigismember(&pend, SIGUSR1))
        CBAD("SIGUSR1 is not pending");
    // and a second sigqueue is still refused
    {
        union sigval v = {0};
        if (queued < TRIES && (sigqueue(getpid(), rt, v) != -1 || errno != EAGAIN))
            CBAD("sigqueue with the queue still full: errno %d, want EAGAIN", errno);
    }

    // what was queued comes back in order, values intact
    sigset_t one;
    sigemptyset(&one);
    sigaddset(&one, rt);
    struct timespec zero = {0, 0};
    int got = 0;
    for (;;) {
        siginfo_t si;
        if (sigtimedwait(&one, &si, &zero) < 0)
            break;
        if (si.si_value.sival_int != got) {
            CBAD("entry %d carries value %d", got, si.si_value.sival_int);
            break;
        }
        got++;
    }
    if (got != queued)
        CBAD("%d signals taken back of %d queued", got, queued);

    // the two kill() left take one wait each
    sigemptyset(&one);
    sigaddset(&one, rt2);
    sigaddset(&one, SIGUSR1);
    siginfo_t si;
    int a = sigtimedwait(&one, &si, &zero);
    int b = sigtimedwait(&one, &si, &zero);
    int c = sigtimedwait(&one, &si, &zero);
    if (!((a == rt2 && b == SIGUSR1) || (a == SIGUSR1 && b == rt2)) || c != -1)
        CBAD("the two kill() signals came back as %d %d %d", a, b, c);

    // room again
    for (int i = 0; i < 3; i++) {
        union sigval v = {.sival_int = 100 + i};
        if (sigqueue(getpid(), rt, v) < 0)
            CBAD("sigqueue after draining: %s", strerror(errno));
    }
    sigemptyset(&one);
    sigaddset(&one, rt);
    for (int i = 0; i < 3; i++)
        if (sigtimedwait(&one, &si, &zero) != rt || si.si_value.sival_int != 100 + i)
            CBAD("after draining, entry %d did not come back", i);
    return fails;
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        int f = in_child();
        fflush(stdout);
        _exit(f ? 1 : 0);
    }
    int st;
    if (pid < 0 || waitpid(pid, &st, 0) != pid)
        bad("fork/waitpid: %s", strerror(errno));
    else if (!WIFEXITED(st) || WEXITSTATUS(st) != 0)
        bad("child status %#x", st);
    return finish_suite("sigqueue_limit");
}
