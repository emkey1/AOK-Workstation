// mq_notify_owner_exit.c -- a message queue takes one notification
// registration, and it belongs to the process that made it: Linux drops it
// when that process closes a descriptor for the queue, or exits
// (mqueue_flush_file runs at every close, not at the last one). The
// descriptor here is shared with a parent that keeps it open, which is the
// case where "closed" and "last reference gone" differ: the registration of
// a child that has exited, or has closed its copy, must not stay behind
// holding the queue's one slot. Measured on Linux 6.12.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <mqueue.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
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

static int reg(mqd_t q, int sig) {
    struct sigevent sev = {0};
    sev.sigev_notify = SIGEV_SIGNAL;
    sev.sigev_signo = sig;
    return mq_notify(q, &sev);
}

// A child that registers for SIGUSR2 on the inherited descriptor and then
// leaves as `how` says: 0 exits with the descriptor open, 1 closes it first
// and waits to be told to exit. Returns once the child has done that much.
static pid_t child_registers(mqd_t q, int how, int *release_fd) {
    int ready[2], release[2];
    if (pipe(ready) < 0 || pipe(release) < 0)
        return -1;
    pid_t pid = fork();
    if (pid == 0) {
        close(ready[0]);
        close(release[1]);
        char c = reg(q, SIGUSR2) == 0 ? 'y' : 'n';
        if (how == 1)
            mq_close(q);
        (void) !write(ready[1], &c, 1);
        if (how == 1)
            (void) !read(release[0], &c, 1);
        _exit(0);
    }
    close(ready[1]);
    close(release[0]);
    char c = 0;
    if (read(ready[0], &c, 1) != 1 || c != 'y')
        bad("the child could not register: %c", c ? c : '?');
    close(ready[0]);
    *release_fd = release[1];
    return pid;
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    char name[64];
    snprintf(name, sizeof(name), "/mq_notify_owner_exit.%d", (int) getpid());
    struct mq_attr attr = {.mq_maxmsg = 4, .mq_msgsize = 16};
    mqd_t q = mq_open(name, O_RDWR | O_CREAT | O_EXCL, 0600, &attr);
    if (q == (mqd_t) -1) {
        if (errno == ENOSYS) {
            printf("SKIP no POSIX message queues\n");
            return finish_suite("mq_notify_owner_exit");
        }
        bad("mq_open: %s", strerror(errno));
        return finish_suite("mq_notify_owner_exit");
    }
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    sigaddset(&set, SIGUSR2);
    sigprocmask(SIG_BLOCK, &set, NULL);
    int st, rel;

    // while the child that registered is there, the slot is taken
    pid_t pid = child_registers(q, 1, &rel);
    // (it has closed its copy by now: gone already)
    if (reg(q, SIGUSR1) < 0)
        bad("registering after the registered child closed its descriptor: %s", strerror(errno));
    else if (mq_notify(q, NULL) < 0)
        bad("withdrawing: %s", strerror(errno));
    close(rel);
    waitpid(pid, &st, 0);

    // a child that registers and exits
    pid = child_registers(q, 0, &rel);
    close(rel);
    waitpid(pid, &st, 0);
    if (reg(q, SIGUSR1) < 0)
        bad("registering after the registered child exited: %s", strerror(errno));

    // and the registration that is there now is the one that is told
    if (mq_send(q, "m", 1, 0) < 0)
        bad("mq_send: %s", strerror(errno));
    struct timespec wait = {2, 0};
    siginfo_t si;
    int sig = sigtimedwait(&set, &si, &wait);
    test_logf("notified with signal %d code %d\n", sig, sig > 0 ? si.si_code : 0);
    if (sig != SIGUSR1)
        bad("a message arrived and the registered process was sent %d (errno %d), want SIGUSR1", sig, errno);
    else if (si.si_code != SI_MESGQ)
        bad("si_code %d, want SI_MESGQ", si.si_code);
    wait = (struct timespec) {0, 0};
    if (sigtimedwait(&set, &si, &wait) > 0)
        bad("a second signal, %d, for one message", si.si_signo);

    // a registration that stands while its process does is still exclusive
    if (reg(q, SIGUSR1) < 0)
        bad("registering again after the notification: %s", strerror(errno));
    pid = fork();
    if (pid == 0)
        _exit(reg(q, SIGUSR2) == -1 && errno == EBUSY ? 0 : 1);
    waitpid(pid, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0)
        bad("a second process registered over a standing registration");
    // (and that child's exit took nothing of its parent's away)
    char buf[16];
    if (mq_receive(q, buf, sizeof(buf), NULL) != 1 || mq_send(q, "n", 1, 0) < 0)
        bad("refilling the queue: %s", strerror(errno));
    wait = (struct timespec) {2, 0};
    if (sigtimedwait(&set, &si, &wait) != SIGUSR1)
        bad("the parent's registration did not survive its child's exit");

    mq_close(q);
    mq_unlink(name);
    return finish_suite("mq_notify_owner_exit");
}
