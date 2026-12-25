// /proc/ish/missing counts the system calls AOK answered with ENOSYS, by
// architecture, call and program.
//
// Most calls AOK lacks are left out of the kernel log, because libc probes for
// some of them in every process, so what a program wanted and did not get was
// recorded nowhere. Each case makes its calls in a child under a name of its
// own, and reads the lines that name has afterwards:
//
//   a number no kernel has, three times       one line, count 3, name "?"
//   landlock_create_ruleset, once             one line, with that name
//   getpid, and a call refused with EBADF     no line (the control)
//   ENOSYS from a seccomp filter              no line: the filter said it
//   20,000 unknown calls with a signal        20,000 exactly: rt_sigreturn can
//     handled every 200 us                    put -ENOSYS back in the register
//   a program name with a space and a         one line, the newline shown
//     newline                                 as "?"
//   more names than there is room for         "untracked" counts the rest, and
//                                             writing the file empties it
//
// Needs root, to empty the file. It leaves it empty.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define FILE_NAME "/proc/ish/missing"
#define NR_UNKNOWN 5000
#define NR_LANDLOCK 444 // the same on every architecture

static int failures;
#define CHECK(cond, ...) do { if (!(cond)) { printf("missing_calls: " __VA_ARGS__); printf("\n"); failures++; } } while (0)

static char text[256 * 1024];

static void read_file(void) {
    int fd = open(FILE_NAME, O_RDONLY);
    size_t have = 0;
    ssize_t n;
    while (fd >= 0 && have < sizeof(text) - 1 && (n = read(fd, text + have, sizeof(text) - 1 - have)) > 0)
        have += (size_t) n;
    text[have] = '\0';
    if (fd >= 0)
        close(fd);
}

// The lines for program `comm`: how many, and the last one's fields.
static int lines_for(const char *comm, long *nr, char name[64], unsigned long *count) {
    int found = 0;
    read_file();
    for (char *line = text; *line != '\0';) {
        char *end = strchr(line, '\n');
        if (end == NULL)
            break;
        *end = '\0';
        char arch[16], call[64];
        long n;
        unsigned long c;
        int at = 0;
        if (sscanf(line, "%15s %ld %63s %lu %n", arch, &n, call, &c, &at) == 4 && at != 0 &&
                strcmp(line + at, comm) == 0) {
            found++;
            *nr = n;
            *count = c;
            strcpy(name, call);
        }
        line = end + 1;
    }
    return found;
}

static void run(const char *comm, void (*body)(void)) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        prctl(PR_SET_NAME, comm);
        body();
        _exit(0);
    }
    int status = -1;
    CHECK(pid > 0 && waitpid(pid, &status, 0) == pid && status == 0, "the child for %s ended with %#x", comm, status);
}

static void unknown_thrice(void) {
    for (int i = 0; i < 3; i++)
        if (syscall(NR_UNKNOWN, 1, 2, 3) != -1 || errno != ENOSYS)
            _exit(1);
}

static void landlock_once(void) {
    if (syscall(NR_LANDLOCK, 0, 0, 1) != -1 || errno != ENOSYS)
        _exit(1);
}

static void answered(void) {
    if (syscall(SYS_getpid) <= 0)
        _exit(1);
    if (syscall(SYS_close, -1) != -1 || errno != EBADF)
        _exit(2);
}

static void filtered(void) {
    // sched_yield answers ENOSYS, everything else runs.
    struct sock_filter code[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_sched_yield, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = {sizeof(code) / sizeof(code[0]), code};
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0)
        _exit(1);
    if (syscall(SYS_sched_yield) != -1 || errno != ENOSYS)
        _exit(2);
}

static volatile sig_atomic_t handled;
static void on_alarm(int sig) {
    (void) sig;
    handled = 1;
}
static void interrupted(void) {
    struct sigaction sa = {.sa_handler = on_alarm};
    sigaction(SIGALRM, &sa, NULL);
    // A handler entered as the call returns finds -ENOSYS in the register, and
    // its return puts it back.
    int hits = 0;
    ualarm(200, 200);
    for (int i = 0; i < 20000; i++) {
        handled = 0;
        if (syscall(NR_UNKNOWN, 1, 2, 3) != -1 || errno != ENOSYS)
            _exit(1);
        hits += handled;
    }
    ualarm(0, 0);
    if (hits == 0)
        _exit(2);
}

static void flood(void) {
    char comm[16];
    for (int i = 0; i < 600; i++) {
        snprintf(comm, sizeof(comm), "flood%d", i);
        prctl(PR_SET_NAME, comm);
        syscall(NR_UNKNOWN);
    }
}

static int clear(void) {
    int fd = open(FILE_NAME, O_WRONLY);
    int ok = fd >= 0 && write(fd, "clear\n", 6) == 6;
    if (fd >= 0)
        close(fd);
    return ok;
}

int main(void) {
    if (access(FILE_NAME, F_OK) != 0) {
        printf("missing_calls: SKIP (no " FILE_NAME ")\n");
        return 0;
    }
    if (geteuid() != 0) {
        printf("missing_calls: SKIP (needs root: to empty " FILE_NAME ")\n");
        return 0;
    }
    long nr = 0;
    unsigned long count = 0;
    char name[64] = "";
    int lines;
    CHECK(clear(), "cannot clear " FILE_NAME ": %s", strerror(errno));

    run("mc-unknown", unknown_thrice);
    lines = lines_for("mc-unknown", &nr, name, &count);
    CHECK(lines == 1 && nr == NR_UNKNOWN && count == 3 && strcmp(name, "?") == 0,
            "an unknown call made three times: %d lines, %ld %s %lu", lines, nr, name, count);

    run("mc-landlock", landlock_once);
    lines = lines_for("mc-landlock", &nr, name, &count);
    CHECK(lines == 1 && nr == NR_LANDLOCK && count == 1 && strcmp(name, "landlock_create_ruleset") == 0,
            "landlock_create_ruleset: %d lines, %ld %s %lu", lines, nr, name, count);

    run("mc-answered", answered);
    lines = lines_for("mc-answered", &nr, name, &count);
    CHECK(lines == 0, "calls AOK has: %d lines, %ld %s %lu", lines, nr, name, count);

    run("mc-filtered", filtered);
    lines = lines_for("mc-filtered", &nr, name, &count);
    CHECK(lines == 0, "a filter's ENOSYS: %d lines, %ld %s %lu", lines, nr, name, count);

    run("mc-signal", interrupted);
    lines = lines_for("mc-signal", &nr, name, &count);
    CHECK(lines == 1 && nr == NR_UNKNOWN && count == 20000, "20000 calls with signals among them: %d lines, %ld %s %lu",
            lines, nr, name, count);

    run("mc a\nb", unknown_thrice);
    lines = lines_for("mc a?b", &nr, name, &count);
    CHECK(lines == 1 && count == 3, "a name with a space and a newline: %d lines, count %lu", lines, count);

    run("mc-flood", flood);
    read_file();
    char *rest = strstr(text, "\nuntracked ");
    CHECK(rest != NULL && strtoul(rest + 11, NULL, 10) > 80, "600 names over the limit: %s",
            rest ? rest + 1 : "no untracked line");
    CHECK(clear(), "cannot clear " FILE_NAME);
    lines = lines_for("mc-unknown", &nr, name, &count);
    CHECK(lines == 0 && strstr(text, "untracked") == NULL, "cleared, but %d lines remain", lines);

    printf("missing_calls: %s\n", failures ? "FAIL" : "PASS");
    return failures != 0;
}
