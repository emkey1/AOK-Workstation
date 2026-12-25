// clone with CLONE_UNTRACED, and which event a tracer gets for which clone.
//
// CLONE_UNTRACED was refused, EINVAL. LeakSanitizer starts the process that
// looks through its caller's memory with it, so every AddressSanitizer program
// ended in "LeakSanitizer has encountered a fatal error". That shape first: a
// child sharing the caller's memory attaches to the caller, reads its
// registers and lets it go.
//
// Then a tracer that follows children: a clone that ends with SIGCHLD is a
// fork to it, any other a PTRACE_EVENT_CLONE, thread or not (it was a fork
// unless it was a thread), and with CLONE_UNTRACED there is no event at all.
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <sched.h>
#include <signal.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test_common.h"

#define EVENT_FORK 1
#define EVENT_CLONE 3

static char stack[65536] __attribute__((aligned(16)));
static volatile int phase, reg_bytes;
static volatile int child_errno;

static int inspector(void *arg) {
    pid_t target = (pid_t) (long) arg;
    if (ptrace(PTRACE_ATTACH, target, 0, 0) != 0) {
        child_errno = errno;
        return 10;
    }
    int st;
    if (waitpid(target, &st, __WALL) != target || !WIFSTOPPED(st)) {
        child_errno = errno;
        return 11;
    }
    unsigned long regs[128];
    struct iovec iov = {regs, sizeof regs};
    if (ptrace(PTRACE_GETREGSET, target, (void *) NT_PRSTATUS, &iov) != 0) {
        child_errno = errno;
        return 12;
    }
    reg_bytes = (int) iov.iov_len;
    phase = 1;
    if (ptrace(PTRACE_DETACH, target, 0, 0) != 0) {
        child_errno = errno;
        return 13;
    }
    return 0;
}

static void check_inspector(void) {
    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
    pid_t pid = clone(inspector, stack + sizeof stack,
            CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_UNTRACED, (void *) (long) getpid());
    if (!test_check(pid > 0, "clone(CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_UNTRACED): %s", strerror(errno)))
        return;
    int st = 0;
    pid_t got;
    do
        got = waitpid(pid, &st, __WALL);
    while (got == -1 && errno == EINTR);
    test_check(got == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0, "the inspector: status %#x, %s", st,
            strerror(child_errno));
    test_check(phase == 1 && reg_bytes >= 64, "it shared no memory, or read no registers (%d bytes)", reg_bytes);
}

static int quiet(void *arg) {
    (void) arg;
    return 0;
}

// The event a tracer following forks and clones gets for a clone with
// `flags`, 0 for none.
static int event_for(int flags) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        signal(SIGUSR1, SIG_IGN);
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        raise(SIGSTOP);
        pid_t c = clone(quiet, stack + sizeof stack, flags, NULL);
        if (c < 0)
            _exit(9);
        waitpid(c, NULL, __WALL);
        _exit(0);
    }
    int st, event = 0, first = 1;
    for (;;) {
        pid_t p = waitpid(-1, &st, __WALL);
        if (p < 0)
            return -1;
        if (WIFEXITED(st) || WIFSIGNALED(st)) {
            if (p != pid)
                continue;
            return WIFEXITED(st) && WEXITSTATUS(st) == 0 ? event : -2;
        }
        if (p == pid && first) {
            first = 0;
            ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_TRACEFORK | PTRACE_O_TRACECLONE);
        } else if (p == pid && (st >> 16) != 0) {
            event = st >> 16;
        }
        int sig = WSTOPSIG(st);
        ptrace(PTRACE_CONT, p, 0, (void *) (long) (sig == SIGSTOP || sig == SIGTRAP ? 0 : sig));
    }
}

int main(int argc, char **argv) {
    (void) argc;
    (void) argv;
    check_inspector();
    test_check_eq("a clone that ends with SIGCHLD", event_for(SIGCHLD), EVENT_FORK);
    test_check_eq("a clone that ends with no signal", event_for(0), EVENT_CLONE);
    test_check_eq("a clone that ends with SIGUSR1", event_for(SIGUSR1), EVENT_CLONE);
    test_check_eq("the same with SIGCHLD, CLONE_UNTRACED", event_for(SIGCHLD | CLONE_UNTRACED), 0);
    return finish_suite("clone_untraced");
}
