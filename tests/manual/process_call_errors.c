// What the calls about processes say of a bad argument, and that what they are given
// is kept: an I/O priority, and which processors to run on.
//
// AOK took both and forgot them, so `ionice` and `taskset` had no effect to see, and
// `taskset -c 0 nproc` said there were as many as ever.
//
// Build: gcc -O2 -pthread -o process_call_errors process_call_errors.c
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/timex.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

static void expect(int line, const char *what, long got, int err, long want) {
    if (got == -1)
        got = -err;
    if (got == want)
        return;
    printf("  FAIL: line %d: %s: %ld (%s), not %ld\n", line, what, got, got < 0 ? strerror((int) -got) : "", want);
    failures++;
}
#define E(call, want) do { errno = 0; long r_ = (long) (call); int e_ = errno; expect(__LINE__, #call, r_, e_, want); } while (0)

enum { NONE, RT, BE, IDLE };
#define PRIO(class, level) ((class) << 13 | (level))
static long io_set(int which, int who, int prio) { return syscall(SYS_ioprio_set, which, who, prio); }
static long io_get(int which, int who) { return syscall(SYS_ioprio_get, which, who); }

#ifdef SYS_futex
#define FUTEX SYS_futex
#else
#define FUTEX SYS_futex_time64
#endif
static long futex(void *at, int op, int n, long n2, void *at2, int val) {
    return syscall(FUTEX, at, op, n, n2, at2, val);
}

static void in_child(void (*what)(void)) {
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        failures = 0;
        what();
        fflush(stdout);
        _exit(failures != 0);
    }
    int status;
    waitpid(child, &status, 0);
    failures += status != 0;
}

static void *thread_io(void *arg) { (void) arg; return (void *) io_get(1, 0); }

static void io_priority(void) {
    E(io_set(1, 0, PRIO(BE, 4)), 0);
    E(io_get(1, 0), PRIO(BE, 4));
    E(io_get(1, getpid()), PRIO(BE, 4));
    E(io_set(1, 0, PRIO(NONE, 4)), -EINVAL);
    E(io_set(1, 0, PRIO(4, 0)), -EINVAL);
    E(io_get(1, 0), PRIO(BE, 4));
    E(io_set(1, 0, PRIO(IDLE, 0)), 0);
    E(io_get(1, 0), PRIO(IDLE, 0));
    E(io_set(0, 0, PRIO(BE, 1)), -EINVAL);
    E(io_set(4, 0, PRIO(BE, 1)), -EINVAL);
    E(io_get(4, 0), -EINVAL);
    E(io_set(1, 0x3ffffff0, PRIO(BE, 1)), -ESRCH);
    E(io_get(1, 0x3ffffff0), -ESRCH);
    E(io_set(1, 0, PRIO(BE, 2)), 0);
    // It goes with a fork, and with a thread.
    fflush(stdout);
    pid_t child = fork();
    if (child == 0)
        _exit(io_get(1, 0) != PRIO(BE, 2));
    int status;
    waitpid(child, &status, 0);
    E(status, 0);
    pthread_t thread;
    void *got;
    pthread_create(&thread, NULL, thread_io, NULL);
    pthread_join(thread, &got);
    E((long) got, PRIO(BE, 2));
    // The whole group's, and the best in it.
    setpgid(0, 0);
    E(io_set(2, 0, PRIO(BE, 6)), 0);
    E(io_get(1, 0), PRIO(BE, 6));
    E(io_get(2, 0), PRIO(BE, 6));
    if (geteuid() == 0) {
        E(io_set(1, 0, PRIO(RT, 0)), 0);
        E(io_get(1, 0), PRIO(RT, 0));
    }
}

static int count(void) {
    cpu_set_t set;
    CPU_ZERO(&set);
    return sched_getaffinity(0, sizeof(set), &set) == 0 ? CPU_COUNT(&set) : -1;
}

static void allowed(char *line, size_t size) {
    char at[256], what[64];
    line[0] = '\0';
    FILE *f = fopen("/proc/self/status", "r");
    while (f != NULL && fgets(at, sizeof(at), f) != NULL)
        if (sscanf(at, "Cpus_allowed_list: %63s", what) == 1)
            snprintf(line, size, "%s", what);
    if (f != NULL)
        fclose(f);
}

static void affinity(void) {
    cpu_set_t all, one, none, got;
    char list[64];
    CPU_ZERO(&all);
    CPU_ZERO(&one);
    CPU_ZERO(&none);
    E(sched_getaffinity(0, sizeof(all), &all), 0);
    if (!CPU_ISSET(1, &all))
        return;
    CPU_SET(1, &one);
    E(sched_setaffinity(0, sizeof(none), &none), -EINVAL);
    E(sched_setaffinity(0, sizeof(one), (cpu_set_t *) 16), -EFAULT);
    E(sched_setaffinity(0x3ffffff0, sizeof(one), &one), -ESRCH);
    E(sched_setaffinity(0, 1, &one), 0);
    E(sched_getaffinity(0, sizeof(got), &got), 0);
    E(CPU_EQUAL(&got, &one), 1);
    allowed(list, sizeof(list));
    E(strcmp(list, "1"), 0);
    // Ones there are none of are left out.
    CPU_SET(CPU_SETSIZE - 1, &one);
    E(sched_setaffinity(0, sizeof(one), &one), 0);
    E(count(), 1);
    CPU_CLR(1, &one);
    E(sched_setaffinity(0, sizeof(one), &one), -EINVAL);
    E(count(), 1);
    // A child starts with it.
    fflush(stdout);
    pid_t child = fork();
    if (child == 0)
        _exit(count() != 1);
    int status;
    waitpid(child, &status, 0);
    E(status, 0);
    E(sched_setaffinity(0, sizeof(all), &all), 0);
    E(count(), CPU_COUNT(&all));
    if (geteuid() == 0) {
        E(seteuid(1234), 0);
        E(sched_setaffinity(getppid(), sizeof(all), &all), -EPERM);
        E(seteuid(0), 0);
    }
}

static void unprivileged(void) {
    if (geteuid() == 0 && (setgid(1234) != 0 || setuid(1234) != 0))
        return;
    E(syscall(SYS_vhangup), -EPERM);
    void *head;
    size_t len;
    E(syscall(SYS_get_robust_list, 1, &head, &len), -EPERM);
    E(io_set(1, 0, PRIO(RT, 0)), -EPERM);
    E(io_set(1, 1, PRIO(BE, 0)), -EPERM);
    E(io_get(1, 1) >= 0, 1);
    struct timex t = {.modes = 0x8000};
    E(adjtimex(&t), -EINVAL);
    t.modes = ADJ_OFFSET;
    E(adjtimex(&t), -EPERM);
}

#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif

static void on_alarm(int signal) { (void) signal; }

// A sleep a signal ends, with nowhere to say how much of it was left.
static void sleeper(void) {
    struct sigaction action = {.sa_handler = on_alarm};
    struct timespec second = {1, 0};
    struct itimerval soon = {.it_value = {0, 50000}};
    sigaction(SIGALRM, &action, NULL);
    // (Straight to the kernel: a libc may copy it from a buffer of its own. The time is
    // 32 bits in the call of that name on a 32-bit machine, the seconds first in both.)
#ifdef SYS_nanosleep
    long short_second[2] = {1, 0};
    setitimer(ITIMER_REAL, &soon, NULL);
    E(syscall(SYS_nanosleep, sizeof(second) == sizeof(short_second) ? (void *) &second : short_second, (void *) 16), -EFAULT);
    setitimer(ITIMER_REAL, &soon, NULL);
    E(syscall(SYS_nanosleep, sizeof(second) == sizeof(short_second) ? (void *) &second : short_second, NULL), -EINTR);
#endif
}

// setsid while a process group has this one's number, though it left it.
static void leader(void) {
    setpgid(0, 0);
    pid_t member = fork();
    if (member == 0) {
        pause();
        _exit(0);
    }
    E(getpgid(member), getpid());
    E(setpgid(0, getppid()), 0);
    E(setsid(), -EPERM);
    kill(member, SIGKILL);
    waitpid(member, NULL, 0);
    E(setsid(), getpid());
}

int main(void) {
    alarm(60);
    long page = sysconf(_SC_PAGESIZE);
    in_child(io_priority);
    in_child(affinity);
    in_child(unprivileged);

    int *word = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    char *gone = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0),
         *none = mmap(NULL, page, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    munmap(gone, page);
    // One that others may share is known by what is there, so something must be.
    E(futex(gone, FUTEX_WAKE, 1, 0, NULL, 0), -EFAULT);
    E(futex(none, FUTEX_WAKE, 1, 0, NULL, 0), -EFAULT);
    E(futex(gone, FUTEX_WAKE_PRIVATE, 1, 0, NULL, 0), 0);
    E(futex(none, FUTEX_WAKE_PRIVATE, 1, 0, NULL, 0), 0);
    E(futex(word, FUTEX_WAKE, 1, 0, NULL, 0), 0);
    E(futex(word, FUTEX_CMP_REQUEUE, 1, 1, gone, 0), -EFAULT);
    E(futex(word, FUTEX_CMP_REQUEUE, 1, 1, none, 0), -EFAULT);
    E(futex(word, FUTEX_CMP_REQUEUE_PRIVATE, 1, 1, gone, 0), 0);
    E(futex(word, FUTEX_CMP_REQUEUE, 1, -1, word + 1, 0), -EINVAL);
    E(futex(word, FUTEX_CMP_REQUEUE, -1, 1, word + 1, 0), -EINVAL);
    E(futex(word, FUTEX_REQUEUE, -1, 1, word + 1, 0), -EINVAL);
    E(futex(word, FUTEX_CMP_REQUEUE, 1, 1, word + 1, 1), -EAGAIN);
    E(futex(word, FUTEX_CMP_REQUEUE, 1, 1, word + 1, 0), 0);

    struct { unsigned version; int pid; } header = {0, 0};
    unsigned data[6];
    E(syscall(SYS_capget, &header, data), -EINVAL);
    E(header.version, 0x20080522);
    syscall(SYS_capget, &header, data);
    header.version = 0;
    E(syscall(SYS_capset, &header, data), -EINVAL);
    E(header.version, 0x20080522);

    E(prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 1, 0, 0), -EINVAL);
    E(prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, 0, 1, 0), -EINVAL);
    E(prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, 0, 0, 0) >= 0, 1);
    E(prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0), 0);
    if (geteuid() == 0) {
        struct timex t = {.modes = ADJ_TICK, .tick = 8999};
        E(adjtimex(&t), -EINVAL);
        t.tick = 11001;
        E(adjtimex(&t), -EINVAL);
    }

    // A page of a file mapping that is past the file's end is no page.
    char name[] = "/tmp/pceXXXXXX";
    int file = mkstemp(name);
    unlink(name);
    if (ftruncate(file, page) != 0)
        return 1;
    void *filed = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_SHARED, file, 0);
    E(futex(filed, FUTEX_WAKE, 1, 0, NULL, 0), 0);
    if (ftruncate(file, 0) != 0)
        return 1;
    E(futex(filed, FUTEX_WAKE, 1, 0, NULL, 0), -EFAULT);
    E(futex(filed, FUTEX_WAKE_PRIVATE, 1, 0, NULL, 0), 0);

    struct rlimit files, most;
    long nr_open = 0;
    FILE *f = fopen("/proc/sys/fs/nr_open", "r");
    if (f != NULL && fscanf(f, "%ld", &nr_open) == 1 && geteuid() == 0) {
        getrlimit(RLIMIT_NOFILE, &files);
        most = files;
        most.rlim_max = (rlim_t) nr_open + 1;
        E(setrlimit(RLIMIT_NOFILE, &most), -EPERM);
        most.rlim_max = RLIM_INFINITY;
        E(setrlimit(RLIMIT_NOFILE, &most), -EPERM);
        most.rlim_max = (rlim_t) nr_open;
        E(setrlimit(RLIMIT_NOFILE, &most), 0);
    }

    // No process has the number 0 or less.
    E(syscall(SYS_pidfd_open, -1, 0), -EINVAL);
    E(syscall(SYS_pidfd_open, 0, 0), -EINVAL);

    // A non-blocking pidfd is not waited for. (AOK waited.)
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        pause();
        _exit(0);
    }
    int pidfd = (int) syscall(SYS_pidfd_open, child, O_NONBLOCK), blocks = (int) syscall(SYS_pidfd_open, child, 0);
    if (pidfd >= 0) {
        siginfo_t info;
        memset(&info, 0, sizeof(info));
        E(waitid((idtype_t) 3, (id_t) pidfd, &info, WEXITED), -EAGAIN);
        E(waitid((idtype_t) 3, (id_t) pidfd, &info, WEXITED | WNOHANG), 0);
        E(info.si_pid, 0);
        kill(child, SIGKILL);
        E(waitid((idtype_t) 3, (id_t) blocks, &info, WEXITED | WNOWAIT), 0);
        E(waitid((idtype_t) 3, (id_t) pidfd, &info, WEXITED), 0);
        E(info.si_pid, child);
        E(waitid((idtype_t) 3, (id_t) pidfd, &info, WEXITED), -ECHILD);
    } else {
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
    }

    setpgid(0, 0);
    in_child(leader);
    in_child(sleeper);

    // Sealed memory that cannot be written cannot be emptied either.
    char *sealed = mmap(NULL, page, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (syscall(462, sealed, page, 0) == 0)
        E(madvise(sealed, page, MADV_DONTNEED), -EPERM);
    // Nor from a page before it, in a mapping small or large, and what is in it
    // stays. Of a file it can: what is there then is the file's.
    char image[] = "/tmp/process_call_errors.XXXXXX";
    int image_fd = mkstemp(image);
    unlink(image);
    E(ftruncate(image_fd, 8 * page), 0);
    for (int kind = 0; kind < 3; kind++) {
        size_t size = kind == 1 ? 64 << 20 : 8 * page;
        sealed = mmap(NULL, size, PROT_READ | PROT_WRITE, kind == 2 ? MAP_PRIVATE : MAP_PRIVATE | MAP_ANONYMOUS,
                kind == 2 ? image_fd : -1, 0);
        if (kind != 1)
            memset(sealed, 'x', size);
        E(mprotect(sealed, size, PROT_READ), 0);
        if (syscall(462, sealed + 2 * page, page, 0) != 0)
            break;
        E(madvise(sealed, size, MADV_DONTNEED), kind == 2 ? 0 : -EPERM);
        E(sealed[page], 0);
        E(sealed[2 * page], kind == 0 ? 'x' : 0);
        E(sealed[3 * page], kind == 0 ? 'x' : 0);
        E(madvise(sealed, 2 * page, MADV_DONTNEED), 0);
        E(madvise(sealed + 3 * page, size - 3 * page, MADV_DONTNEED), 0);
        E(sealed[3 * page], 0);
    }
    close(image_fd);
#ifdef SYS_arch_prctl
    // The CPUID instruction may be used, and that cannot be turned off here.
    E(syscall(SYS_arch_prctl, 0x1011, 0), 1);
#endif

    // Linux says how much is swapped out, none being an answer.
    char line[256];
    int swap = 0;
    f = fopen("/proc/self/status", "r");
    while (f != NULL && fgets(line, sizeof(line), f) != NULL)
        swap += strncmp(line, "VmSwap:", 7) == 0;
    E(swap, 1);

    printf("process_call_errors: %s\n", failures ? "FAIL" : "PASS");
    return failures != 0;
}
