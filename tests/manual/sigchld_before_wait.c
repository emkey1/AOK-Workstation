// A child's SIGCHLD is there by the time a wait returns the child: Linux makes the child
// waitable and sends the signal under one lock. AOK sent it after, so a program could have
// its child and then, a little later, the signal: a handler ran that had just been taken
// for finished, sigpending() did not show it, and when the thread that forked the child had
// ended by then, a sibling's call failed with EINTR, or nobody was told at all.
//
// Every scenario makes many children, one after another, that end at once:
//   - handler: it has run when waitpid returns.
//   - polled: the same, for one that asks again and again with WNOHANG.
//   - blocked: SIGCHLD is pending when waitpid returns, and sigtimedwait has it.
//   - put back: a handler that is set after waitpid is not run for the child it returned.
//   - thread: each child is forked and waited for by a thread that then ends. The handler
//     runs once for each, and not in a sibling that sleeps, whose sleep is not cut short.
//   - tracer: one that is told of a traced child's end has the signal of it too.
//
// Many of these run at once: on an idle machine the signal was hardly ever late enough to
// be seen. Checked against Linux 6.12. VERBOSE=1 tells the counts of all.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define ROUNDS 150
#define COPIES 24

static int failures;
static volatile sig_atomic_t ran, elsewhere;
static __thread volatile sig_atomic_t sleeps;

static void check(const char *what, int wrong) {
    if (wrong != 0 || getenv("VERBOSE") != NULL)
        printf("%s %s: %d of %d\n", wrong != 0 ? "FAIL" : "ok  ", what, wrong, ROUNDS);
    failures += wrong != 0;
}

static void handler(int sig) {
    (void) sig;
    ran++;
    elsewhere += sleeps;
}

static void handle(void (*how)(int)) {
    struct sigaction act = {.sa_handler = how};
    sigaction(SIGCHLD, &act, NULL);
}

static pid_t child(void) {
    pid_t pid = fork();
    if (pid == 0)
        _exit(7);
    if (pid < 0) {
        perror("fork");
        exit(1);
    }
    return pid;
}

static void reap(pid_t pid, int flags) {
    int status;
    pid_t got;
    while ((got = waitpid(pid, &status, flags)) == 0 || (got < 0 && errno == EINTR))
        ;
    if (got != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 7) {
        printf("FAIL: waitpid: %d, status %#x\n", (int) got, status);
        failures++;
    }
}

static void handled(const char *what, int flags) {
    int late = 0;
    handle(handler);
    for (int i = 0; i < ROUNDS; i++) {
        ran = 0;
        reap(child(), flags);
        const int then = ran;
        late += then != 1;
        // (So that a late one is not taken for the next child's.)
        for (int j = 0; j < 100 && ran == 0; j++)
            usleep(1000);
    }
    check(what, late);
}

static void blocked(void) {
    int missing = 0, untaken = 0;
    sigset_t set, old, pending;
    sigemptyset(&set);
    sigaddset(&set, SIGCHLD);
    sigprocmask(SIG_BLOCK, &set, &old);
    for (int i = 0; i < ROUNDS; i++) {
        const pid_t pid = child();
        reap(pid, 0);
        sigpending(&pending);
        missing += !sigismember(&pending, SIGCHLD);
        siginfo_t info;
        struct timespec none = {0}, soon = {.tv_nsec = 100000000};
        int got = sigtimedwait(&set, &info, &none);
        untaken += got != SIGCHLD || info.si_pid != pid;
        if (got != SIGCHLD)
            sigtimedwait(&set, &info, &soon);
    }
    sigprocmask(SIG_SETMASK, &old, NULL);
    check("blocked: not pending after waitpid", missing);
    check("blocked: not there for sigtimedwait", untaken);
}

static void put_back(void) {
    int late = 0;
    for (int i = 0; i < ROUNDS; i++) {
        ran = 0;
        const pid_t pid = child();
        reap(pid, 0);
        handle(handler);
        usleep(300);
        late += ran != 0;
        handle(SIG_DFL);
    }
    check("put back: a handler heard of a child from before it", late);
}

static volatile int stop;
static int cut_short;
static void *sleeper(void *arg) {
    (void) arg;
    sleeps = 1;
    while (!stop) {
        struct timespec some = {.tv_nsec = 20000000};
        if (nanosleep(&some, NULL) < 0)
            cut_short++;
    }
    return NULL;
}

static void *forker(void *arg) {
    (void) arg;
    // (A libc's fork() blocks every signal while it runs, and one sent then is rightly
    // another thread's: the child waits until it is over.)
    int go[2];
    if (pipe(go) < 0) {
        perror("pipe");
        exit(1);
    }
    const pid_t pid = fork();
    if (pid == 0) {
        char byte;
        _exit(read(go[0], &byte, 1) == 1 ? 7 : 8);
    }
    if (write(go[1], "", 1) != 1)
        perror("write");
    reap(pid, 0);
    close(go[0]), close(go[1]);
    return NULL;
}

static void threads(void) {
    pthread_t sleeping[3], thread;
    ran = elsewhere = 0;
    handle(handler);
    for (int i = 0; i < 3; i++)
        pthread_create(&sleeping[i], NULL, sleeper, NULL);
    for (int i = 0; i < ROUNDS; i++) {
        pthread_create(&thread, NULL, forker, NULL);
        pthread_join(thread, NULL);
    }
    usleep(50000);
    stop = 1;
    for (int i = 0; i < 3; i++)
        pthread_join(sleeping[i], NULL);
    check("thread: the handler ran in a sleeping sibling", elsewhere);
    check("thread: a sibling's sleep was cut short", cut_short);
    check("thread: signals that never came", ROUNDS - ran);
}

static void traced(void) {
    int late = 0;
    handle(handler);
    for (int i = 0; i < ROUNDS; i++) {
        int status;
        ran = 0;
        const pid_t pid = fork();
        if (pid == 0) {
            ptrace(PTRACE_TRACEME, 0, NULL, NULL);
            raise(SIGSTOP);
            _exit(7);
        }
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
            ;
        // (The stop's own signal may come after its wait, on Linux too.)
        for (int j = 0; j < 100 && ran == 0; j++)
            usleep(1000);
        ran = 0;
        ptrace(PTRACE_CONT, pid, NULL, NULL);
        reap(pid, 0);
        late += ran != 1;
        for (int j = 0; j < 100 && ran == 0; j++)
            usleep(1000);
    }
    check("tracer: not run when waitpid returned the end", late);
}

static int run(void) {
    alarm(100);
    handled("handler: not run when waitpid returned", 0);
    handled("polled: not run when waitpid returned", WNOHANG);
    handle(SIG_DFL);
    blocked();
    put_back();
    threads();
    traced();
    return failures != 0;
}

int main(void) {
    int failed = 0, status;
    setvbuf(stdout, NULL, _IOLBF, 0);
    for (int i = 0; i < COPIES; i++) {
        const pid_t pid = fork();
        if (pid == 0)
            exit(run());
        failed += pid < 0;
    }
    while (wait(&status) > 0)
        failed += status != 0;
    printf(failed ? "sigchld_before_wait: FAIL failures=%d\n" : "sigchld_before_wait: PASS\n", failed);
    return failed != 0;
}
