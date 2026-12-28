// Which of its errors setpgid gives, where more than one is true.
//
// Whose process it is comes first, then where it is to go. A child that has exec'd is
// EACCES, whatever group is named; AOK looked at the group first and said EPERM. And
// "myself" is the process, from any of its threads.
//
// Build: gcc -O2 -pthread -o setpgid_order setpgid_order.c
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

static void expect(int line, const char *what, int r, int err, int want) {
    int got = r < 0 ? err : 0;
    if (got == want)
        return;
    printf("  FAIL: line %d: %s: %s, not %s\n", line, what, strerror(got), strerror(want));
    failures++;
}
#define E(call, want) do { errno = 0; int r_ = (call); int e_ = errno; expect(__LINE__, #call, r_, e_, want); } while (0)

static int go[2], ready[2];

// A child that has done `setsid` or exec'd, or neither, and waits to be let go.
static pid_t child_that(int sessions, int execs) {
    if (pipe2(go, O_CLOEXEC) != 0 || pipe2(ready, O_CLOEXEC) != 0)
        return -1;
    pid_t child = fork();
    if (child == 0) {
        char c;
        close(go[1]);
        close(ready[0]);
        if (sessions)
            setsid();
        if (execs) {
            // The write end closes as the program starts.
            dup2(go[0], 0);
            execl("/bin/cat", "cat", (char *) NULL);
            _exit(1);
        }
        close(ready[1]);
        _exit(read(go[0], &c, 1) != 0);
    }
    char c;
    close(go[0]);
    close(ready[1]);
    if (read(ready[0], &c, 1) != 0)
        failures++;
    close(ready[0]);
    return child;
}
static void let_go(pid_t child) {
    close(go[1]);
    waitpid(child, NULL, 0);
}

static void *from_a_thread(void *arg) {
    pid_t tid = (pid_t) syscall(SYS_gettid);
    (void) arg;
    E(setpgid(tid, 0), EINVAL);
    E(setpgid(0, 0), 0);
    if (getpgid(0) != getpid()) {
        printf("  FAIL: a thread put its process in group %d, not %d\n", (int) getpgid(0), (int) getpid());
        failures++;
    }
    // The parent is the process, not the thread that forked.
    pid_t child = child_that(0, 0);
    E(setpgid(child, child), 0);
    let_go(child);
    return NULL;
}

int main(void) {
    alarm(60);
    pid_t none = 0x3ffffff0;
    // Not to be a session's leader.
    pid_t worker = fork();
    if (worker != 0) {
        int status;
        waitpid(worker, &status, 0);
        printf("setpgid_order: %s\n", status ? "FAIL" : "PASS");
        return status != 0;
    }

    pid_t child = child_that(0, 1);
    E(setpgid(child, child), EACCES);
    E(setpgid(child, 1), EACCES);
    E(setpgid(child, none), EACCES);
    E(setpgid(child, -1), EINVAL);
    let_go(child);

    child = child_that(1, 0);
    E(setpgid(child, child), EPERM);
    E(setpgid(child, none), EPERM);
    let_go(child);
    child = child_that(1, 1);
    E(setpgid(child, child), EPERM);
    let_go(child);

    child = child_that(0, 0);
    E(setpgid(child, none), EPERM);
    E(setpgid(child, 0), 0);
    E(setpgid(0, child), 0);
    E(setpgid(0, 0), 0);
    let_go(child);

    E(setpgid(none, 0), ESRCH);
    E(setpgid(getppid(), 0), ESRCH);
    E(setpgid(getppid(), none), ESRCH);

    pthread_t thread;
    child = child_that(0, 0);
    setpgid(child, child);
    setpgid(0, child);
    int keep = go[1];
    pthread_create(&thread, NULL, from_a_thread, NULL);
    pthread_join(thread, NULL);
    close(keep);
    waitpid(child, NULL, 0);

    if (setsid() < 0 && errno == EPERM) {
        // it leads a group: from a child, then
        pid_t leader = fork();
        if (leader == 0) {
            setsid();
            E(setpgid(0, 0), EPERM);
            E(setpgid(0, none), EPERM);
            fflush(stdout);
            _exit(failures != 0);
        }
        int status;
        waitpid(leader, &status, 0);
        failures += status != 0;
    }
    fflush(stdout);
    _exit(failures != 0);
}
