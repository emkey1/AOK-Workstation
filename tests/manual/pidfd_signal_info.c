// pidfd_send_signal: the siginfo it is given, and /proc/<pid> in place of a pidfd.
//
// AOK took no notice of the siginfo, so a value sent with a signal was lost, and
// refused the descriptor of a /proc directory, which is what programs older than
// pidfd_open use.
//
// Build: gcc -O2 -o pidfd_signal_info pidfd_signal_info.c
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SYS_pidfd_send_signal
#define SYS_pidfd_send_signal 424
#endif
#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif

static int failures;
static volatile sig_atomic_t came, code, value, sender;

static void on_signal(int sig, siginfo_t *info, void *context) {
    (void) context;
    came = sig;
    code = info->si_code;
    value = info->si_value.sival_int;
    sender = info->si_pid;
}

static void expect(int line, const char *what, int fd, int sig, siginfo_t *info, unsigned flags, int want) {
    errno = 0;
    int got = syscall(SYS_pidfd_send_signal, fd, sig, info, flags) == 0 ? 0 : errno;
    if (got != want) {
        printf("  FAIL: line %d: %s: %s, not %s\n", line, what, strerror(got), strerror(want));
        failures++;
    }
}
#define E(what, fd, sig, info, flags, want) expect(__LINE__, what, fd, sig, info, flags, want)

static siginfo_t info_of(int sig, int code_, int value_) {
    siginfo_t info;
    memset(&info, 0, sizeof(info));
    info.si_signo = sig;
    info.si_code = code_;
    info.si_pid = 4242;
    info.si_uid = getuid();
    info.si_value.sival_int = value_;
    return info;
}

static void took(int line, int want_code, int want_value, int want_sender) {
    if (came != SIGUSR1 || code != want_code || value != want_value || sender != want_sender) {
        printf("  FAIL: line %d: signal %d code %d value %d from %d\n", line, came, code, value, sender);
        failures++;
    }
    came = 0;
}

static void check(int fd, int child) {
    siginfo_t info = info_of(SIGUSR1, SI_QUEUE, 777);
    E("with a value", fd, SIGUSR1, &info, 0, 0);
    took(__LINE__, SI_QUEUE, 777, 4242);
    E("with none", fd, SIGUSR1, NULL, 0, 0);
    if (came != SIGUSR1 || code != SI_USER || sender != getpid()) {
        printf("  FAIL: with no siginfo: signal %d code %d from %d\n", came, code, sender);
        failures++;
    }
    E("another signal's", fd, SIGUSR2, &info, 0, EINVAL);
    E("flags", fd, SIGUSR1, &info, 99999, EINVAL);
    E("a bad pointer", fd, SIGUSR1, (siginfo_t *) 16, 0, EFAULT);
    E("no such signal", fd, 65, NULL, 0, EINVAL);
    E("signal 0", fd, 0, NULL, 0, 0);
    // A code of the kernel's is only for oneself.
    info = info_of(SIGUSR1, SI_USER, 0);
    E("as if from kill, to itself", fd, SIGUSR1, &info, 0, 0);
    E("as if from kill, to another", child, SIGUSR1, &info, 0, EPERM);
    info = info_of(SIGUSR1, SI_TKILL, 0);
    E("as if from tkill, to another", child, SIGUSR1, &info, 0, EPERM);
}

int main(void) {
    alarm(60);
    struct sigaction act = {.sa_sigaction = on_signal, .sa_flags = SA_SIGINFO};
    sigaction(SIGUSR1, &act, NULL);
    pid_t pid = fork();
    if (pid == 0) {
        signal(SIGUSR1, SIG_IGN);
        for (;;)
            pause();
    }
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d", (int) pid);
    int self = (int) syscall(SYS_pidfd_open, getpid(), 0), dir = open("/proc/self", O_DIRECTORY | O_RDONLY);
    int child = (int) syscall(SYS_pidfd_open, pid, 0), child_dir = open(path, O_DIRECTORY | O_RDONLY);
    int file = open("/dev/null", O_RDWR), proc = open("/proc", O_DIRECTORY | O_RDONLY),
        inside = open("/proc/self/status", O_RDONLY), fds = open("/proc/self/fd", O_DIRECTORY | O_RDONLY);
    check(self, child);
    check(dir, child_dir);
    E("a file", file, SIGUSR1, NULL, 0, EBADF);
    E("/proc", proc, SIGUSR1, NULL, 0, EBADF);
    E("/proc/self/status", inside, SIGUSR1, NULL, 0, EBADF);
    E("/proc/self/fd", fds, SIGUSR1, NULL, 0, EBADF);
    E("nothing", 999, SIGUSR1, NULL, 0, EBADF);

    E("to a child, by /proc", child_dir, SIGKILL, NULL, 0, 0);
    siginfo_t ended;
    waitid(P_PID, pid, &ended, WEXITED | WNOWAIT);
    E("to one that has ended", child, SIGUSR1, NULL, 0, 0);
    E("to one that has ended, by /proc", child_dir, SIGUSR1, NULL, 0, 0);
    int status;
    waitpid(pid, &status, 0);
    if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
        printf("  FAIL: the child's status is %#x\n", status);
        failures++;
    }
    E("to one that is gone", child, SIGUSR1, NULL, 0, ESRCH);
    E("to one that is gone, by /proc", child_dir, SIGUSR1, NULL, 0, ESRCH);
    printf("pidfd_signal_info: %s\n", failures ? "FAIL" : "PASS");
    return failures != 0;
}
