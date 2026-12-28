// What sigaction(2) does besides setting a handler: a signal that is ignored from
// now on is dropped where it waits, blocked or not, on the process and on each of
// its threads; SIGKILL's and SIGSTOP's action can be read; flags nobody knows are
// cleared; the last signal, 64, is one like the others; and a program started by
// execve finds none of the flags and masks of the one before.
//
// The first was missing, so a signal the program had decided to ignore reached its
// next handler.
//
// Passes on Linux 6.12.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;
static void expect(const char *what, long got, long want) {
    if (got != want) {
        printf("FAIL %s: %ld, not %ld\n", what, got, want);
        failures++;
    }
}

static volatile sig_atomic_t got;
static void on_signal(int sig) {
    (void) sig;
    got++;
}

static int waits(int sig) {
    sigset_t set;
    sigpending(&set);
    return sigismember(&set, sig);
}

static void block(int how, int sig) {
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, sig);
    pthread_sigmask(how, &set, NULL);
}

static void dropped(int sig, int by, void (*to)(int)) {
    char what[80];
    snprintf(what, sizeof(what), "signal %d, sent to %s, now %s", sig, by ? "the thread" : "the process",
             to == SIG_IGN ? "SIG_IGN" : "SIG_DFL");
    block(SIG_BLOCK, sig);
    signal(sig, on_signal);
    got = 0;
    for (int i = 0; i < 2; i++)
        by ? raise(sig) : kill(getpid(), sig);
    expect(what, waits(sig), 1);
    signal(sig, to);
    expect(what, waits(sig), 0);
    signal(sig, on_signal);
    block(SIG_UNBLOCK, sig);
    expect(what, got, 0);
    // And it still comes once it is wanted.
    raise(sig);
    expect(what, got, 1);
    signal(sig, SIG_DFL);
}

static pthread_barrier_t step;
static void *other(void *arg) {
    int sig = *(int *) arg;
    block(SIG_BLOCK, sig);
    raise(sig);
    expect("on another thread", waits(sig), 1);
    pthread_barrier_wait(&step);
    pthread_barrier_wait(&step);
    expect("on another thread, ignored by the first", waits(sig), 0);
    block(SIG_UNBLOCK, sig);
    expect("on another thread, afterwards", got, 0);
    return NULL;
}

static void after_exec(void) {
    struct sigaction act;
    for (int i = 0; i < 2; i++) {
        sigaction(i ? SIGUSR2 : SIGUSR1, NULL, &act);
        expect("after execve, ignored", act.sa_handler == SIG_IGN, i);
        expect("after execve, flags", act.sa_flags, 0);
        expect("after execve, mask", sigismember(&act.sa_mask, SIGTERM), 0);
    }
}

int main(int argc, char **argv) {
    setbuf(stdout, NULL);
    if (argc > 1) {
        after_exec();
        return failures != 0;
    }
    int sigs[] = {SIGUSR1, SIGTERM, SIGRTMIN, SIGRTMAX};
    for (int i = 0; i < 4; i++) {
        dropped(sigs[i], 0, SIG_IGN);
        dropped(sigs[i], 1, SIG_IGN);
    }
    // Whose default is to be ignored.
    int quiet[] = {SIGCHLD, SIGWINCH, SIGURG};
    for (int i = 0; i < 3; i++) {
        dropped(quiet[i], 0, SIG_DFL);
        dropped(quiet[i], 1, SIG_IGN);
    }
    // One whose default is not stays, and so does one sent while it is ignored,
    // if it is blocked.
    block(SIG_BLOCK, SIGUSR1);
    signal(SIGUSR1, on_signal);
    raise(SIGUSR1);
    signal(SIGUSR1, SIG_DFL);
    expect("at its default, which is not to be ignored", waits(SIGUSR1), 1);
    signal(SIGUSR1, SIG_IGN);
    raise(SIGUSR1);
    expect("sent while ignored and blocked", waits(SIGUSR1), 1);
    got = 0;
    signal(SIGUSR1, on_signal);
    block(SIG_UNBLOCK, SIGUSR1);
    expect("which a handler then gets", got, 1);

    got = 0;
    int sig = SIGUSR2;
    signal(sig, on_signal);
    pthread_barrier_init(&step, NULL, 2);
    pthread_t thread;
    pthread_create(&thread, NULL, other, &sig);
    pthread_barrier_wait(&step);
    signal(sig, SIG_IGN);
    signal(sig, on_signal);
    pthread_barrier_wait(&step);
    pthread_join(thread, NULL);

    struct sigaction act;
    for (int i = 0; i < 2; i++) {
        int fixed = i ? SIGSTOP : SIGKILL;
        memset(&act, 0xff, sizeof(act));
        expect("reading what cannot be changed", sigaction(fixed, NULL, &act), 0);
        expect("which is the default", act.sa_handler == SIG_DFL, 1);
        act.sa_handler = SIG_DFL;
        expect("setting it", sigaction(fixed, &act, NULL), -1);
        expect("EINVAL", errno, EINVAL);
    }
    memset(&act, 0, sizeof(act));
    act.sa_handler = on_signal;
    act.sa_flags = 0x400 | 0x01000000 | SA_NODEFER | SA_RESTART;
    sigaction(SIGUSR2, &act, NULL);
    sigaction(SIGUSR2, NULL, &act);
    expect("flags", act.sa_flags & ~0x04000000, SA_NODEFER | SA_RESTART);

    pid_t child = fork();
    if (child == 0) {
        act.sa_flags = SA_RESTART | SA_NODEFER;
        sigaddset(&act.sa_mask, SIGTERM);
        sigaction(SIGUSR1, &act, NULL);
        act.sa_handler = SIG_IGN;
        sigaction(SIGUSR2, &act, NULL);
        execv("/proc/self/exe", (char *[]) {argv[0], (char *) "again", NULL});
        _exit(9);
    }
    int status = -1;
    waitpid(child, &status, 0);
    expect("the program after execve", status, 0);

    printf("sigaction_rules: %s\n", failures ? "FAIL" : "PASS");
    return failures != 0;
}
