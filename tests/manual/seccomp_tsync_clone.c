// seccomp_tsync_clone.c -- SECCOMP_FILTER_FLAG_TSYNC reaches every thread of
// the process, including one that was being created while it ran. Once the
// call has returned there is no thread without the filter, and none can
// appear: a thread starts with what its creator has at the moment it joins
// the process (Linux's copy_seccomp, under the lock TSYNC holds).
//
// Each round runs in a process of its own: one thread creates threads as
// fast as it can while the main thread, a moment later, installs a filter
// with TSYNC that makes getpriority fail with ENOTTY. Every thread then
// calls getpriority, and all must be refused, as must a child forked
// afterwards.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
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

#define MAX_THREADS 120
#define AFTER 6             // threads still made once the filter is in

static atomic_int done, unfiltered, made;

static int refused(void) {
    errno = 0;
    long r = syscall(SYS_getpriority, PRIO_PROCESS, 0);
    return r == -1 && errno == ENOTTY;
}

static void *worker(void *arg) {
    (void) arg;
    while (!atomic_load(&done))
        usleep(200);
    if (!refused())
        atomic_fetch_add(&unfiltered, 1);
    return NULL;
}

static void *spawner(void *arg) {
    pthread_t *threads = arg;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 128 * 1024);
    int after = 0;
    for (int i = 0; i < MAX_THREADS && after < AFTER; i++) {
        if (atomic_load(&done))
            after++;
        if (pthread_create(&threads[i], &attr, worker, NULL) != 0)
            break;
        atomic_fetch_add(&made, 1);
    }
    return NULL;
}

// One round; returns the number of threads found without the filter.
static int trial(unsigned delay_us) {
    static pthread_t threads[MAX_THREADS];
    pthread_t sp;
    if (pthread_create(&sp, NULL, spawner, threads) != 0)
        return -1;
    usleep(delay_us);
    struct sock_filter insns[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getpriority, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOTTY),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = {.len = sizeof(insns) / sizeof(insns[0]), .filter = insns};
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0)
        return -2;
    long r = syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &prog);
    if (r != 0)
        return -3;
    atomic_store(&done, 1);
    pthread_join(sp, NULL);
    int n = atomic_load(&made);
    for (int i = 0; i < n; i++)
        pthread_join(threads[i], NULL);
    int loose = atomic_load(&unfiltered);
    if (!refused())
        loose++;
    // and so does a child forked now
    for (int i = 0; i < 4; i++) {
        pid_t pid = fork();
        if (pid == 0)
            _exit(refused() ? 10 : 11);
        int status = 0;
        if (pid > 0 && waitpid(pid, &status, 0) == pid &&
                !(WIFEXITED(status) && WEXITSTATUS(status) == 10))
            loose++;
    }
    return loose;
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    if (syscall(SYS_seccomp, SECCOMP_GET_ACTION_AVAIL, 0, NULL) < 0 && errno == ENOSYS) {
        printf("SKIP seccomp_tsync_clone: no seccomp\n");
        return 0;
    }
    const int rounds = 60;
    int loose_rounds = 0, loose_threads = 0, broken = 0;
    for (int i = 0; i < rounds; i++) {
        fflush(stdout);
        pid_t pid = fork();
        if (pid == 0) {
            int loose = trial((unsigned) (i * 137 % 2500));
            _exit(loose < 0 ? 100 - loose : loose > 90 ? 90 : loose);
        }
        int status = 0;
        if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) {
            broken++;
            continue;
        }
        int code = WEXITSTATUS(status);
        if (code > 100) {
            broken++;
            test_logf("round %d: setup step %d failed\n", i, code - 100);
        } else if (code != 0) {
            loose_rounds++;
            loose_threads += code;
            test_logf("round %d: %d thread(s) without the filter\n", i, code);
        }
    }
    test_logf("%d rounds: %d with a thread the filter missed (%d threads), %d that could not run\n",
            rounds, loose_rounds, loose_threads, broken);
    if (loose_rounds != 0)
        bad("in %d of %d rounds a thread or child was left without the filter TSYNC installed (%d in all)",
                loose_rounds, rounds, loose_threads);
    if (broken != 0)
        bad("%d of %d rounds could not run", broken, rounds);
    return finish_suite("seccomp_tsync_clone");
}
