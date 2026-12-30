// Threads of one program make system calls at the same time.
//
// Every guest thread took one lock of its address space, and another of the
// JIT's, once per call, and counted itself in and out under a mutex: six
// threads asking for the time got a third of the calls done that one did
// alone. A futex wake that wakes nobody, the way most mutexes are let go of,
// took a lock of the whole machine as well. On Linux both go up with the
// threads; here it is enough that four do not get less done than one.
//
// Looking a descriptor up, asking for the parent's pid, changing the signal mask
// and writing took one of the process's locks each until 2026-12-28, or the
// whole machine's: six threads did less of each than one.
//
// Waiting for a futex and waking somebody took a lock of the whole machine too:
// four pairs of threads, each pair with a word of its own, handed it over a
// twentieth as often as one pair did. So did asking for a process's CPU time,
// with the lock every fork and exit needs: four processes got a third of the
// answers one got.
//
// And futex wakes with a waiter just arriving, since a wake no longer takes
// that lock when it sees nobody waiting: a wake that is lost hangs this.
#define _GNU_SOURCE
#include <fcntl.h>
#include <limits.h>
#include <linux/futex.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef SYS_futex
#define SYS_futex SYS_futex_time64
#endif
#ifndef FUTEX_PRIVATE_FLAG
#define FUTEX_PRIVATE_FLAG 128
#endif

static int failures;

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static long futex(atomic_int *w, int op, int val) {
    return syscall(SYS_futex, w, op | FUTEX_PRIVATE_FLAG, val, NULL, NULL, 0);
}

static atomic_int go, done;
static atomic_long total;

static void one_clock(void) {
#ifdef SYS_clock_gettime
    struct timespec t;
#else
#define SYS_clock_gettime SYS_clock_gettime64
    int64_t t[2];
#endif
    syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &t);
}

static void one_wake(void) {
    static __thread atomic_int nobody;
    futex(&nobody, FUTEX_WAKE, 1);
}

// An open file each. The use count of one they share goes from core to core
// with every call, on Linux too: on an iPad with an M4 four threads reading one
// file, the fourth of them on a core of the slower kind, did 1.2 times what one
// did, and 3.3 times with a file each.
static int zero_fds[4], null_fds[4];
static int shared_fd, shared_zero;
static atomic_int next_file;
static __thread int my_file;

static void one_read(void) {
    char c;
    if (read(zero_fds[my_file], &c, 1) != 1)
        failures++;
}

static void one_write(void) {
    if (write(null_fds[my_file], "", 1) != 1)
        failures++;
}

// One open file and a place in it for each thread, as a database has.
static void one_pread(void) {
    char c;
    if (pread(shared_fd, &c, 1, my_file * 65536) != 1)
        failures++;
}
static void one_pwrite(void) {
    if (pwrite(shared_fd, "", 1, my_file * 65536) != 1)
        failures++;
}
static void one_pread_zero(void) {
    char c;
    if (pread(shared_zero, &c, 1, my_file) != 1)
        failures++;
}

static void one_getppid(void) {
    syscall(SYS_getppid);
}

static void one_mask(void) {
    static const unsigned long long usr1 = 1ull << (10 - 1);
    syscall(SYS_rt_sigprocmask, 0 /* SIG_BLOCK */, &usr1, NULL, 8);
    syscall(SYS_rt_sigprocmask, 1 /* SIG_UNBLOCK */, &usr1, NULL, 8);
}

static void *calls(void *arg) {
    void (*one)(void) = arg;
    long n = 0;
    my_file = next_file++;
    while (!go)
        sched_yield();
    while (!done) {
        for (int i = 0; i < 50; i++)
            one();
        n += 50;
    }
    total += n;
    return NULL;
}

static double rate(void (*one)(void), int threads) {
    pthread_t t[8];
    go = done = next_file = 0;
    total = 0;
    for (int i = 0; i < threads; i++)
        pthread_create(&t[i], NULL, calls, (void *) one);
    double start = now();
    go = 1;
    usleep(80000);
    done = 1;
    double took = now() - start;
    for (int i = 0; i < threads; i++)
        pthread_join(t[i], NULL);
    return total / took;
}

// ---- pairs of threads, each pair handing a word of its own back and forth

static struct pair {
    _Alignas(256) atomic_int turn;
    long rounds;
} pairs[4];

static void *hand_over(void *arg) {
    int me = (int) (intptr_t) arg;
    struct pair *p = &pairs[me / 2];
    long n = 0;
    while (!done) {
        int seen = p->turn;
        if (seen % 2 != me % 2) {
            struct timespec soon = {.tv_nsec = 20000000};
            syscall(SYS_futex, &p->turn, FUTEX_WAIT | FUTEX_PRIVATE_FLAG, seen, &soon, NULL, 0);
            continue;
        }
        p->turn = seen + 1;
        futex(&p->turn, FUTEX_WAKE, 1);
        n++;
    }
    if (me % 2 == 0)
        p->rounds = n;
    return NULL;
}

static double pair_rate(void (*unused)(void), int count) {
    (void) unused;
    pthread_t t[8];
    done = 0;
    double start = now();
    for (int i = 0; i < 2 * count; i++)
        pthread_create(&t[i], NULL, hand_over, (void *) (intptr_t) i);
    usleep(80000);
    done = 1;
    double took = now() - start;
    long rounds = 0;
    for (int i = 0; i < 2 * count; i++)
        pthread_join(t[i], NULL);
    for (int i = 0; i < count; i++)
        rounds += pairs[i].rounds;
    return rounds / took;
}

// ---- processes, each asking for its own CPU time

static double usage_rate(void (*unused)(void), int count) {
    (void) unused;
    long *asked = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    fflush(stdout);
    for (int i = 0; i < count; i++) {
        if (fork() == 0) {
            struct rusage usage;
            long n = 0;
            for (double end = now() + 0.08; now() < end; n += 20)
                for (int j = 0; j < 20; j++)
                    getrusage(RUSAGE_SELF, &usage);
            asked[i * 32] = n;
            _exit(0);
        }
    }
    while (wait(NULL) > 0)
        continue;
    long n = 0;
    for (int i = 0; i < count; i++)
        n += asked[i * 32];
    munmap(asked, 4096);
    return n / 0.08;
}

static void check(const char *what, const char *who, double (*rate_of)(void (*)(void), int),
        void (*one)(void), double least) {
    // The best of several, one against four each time: others use the machine.
    double best = 0;
    for (int i = 0; i < 12 && best < least; i++) {
        double alone = rate_of(one, 1), four = rate_of(one, 4);
        if (four / alone > best)
            best = four / alone;
    }
    printf("  %s: four %s make %.2f times the calls of one\n", what, who, best);
    if (best < least) {
        printf("FAIL %s: %s wait for each other\n", what, who);
        failures++;
    }
}

static void check_rate(const char *what, void (*one)(void), double least) {
    check(what, "threads", rate, one, least);
}

// ---- a wake and a wait at once

#define ROUNDS 20000
static atomic_int turn[4];

static void *answer(void *arg) {
    atomic_int *w = arg;
    for (int i = 0; i < ROUNDS; i++) {
        while (*w != 2 * i + 1)
            futex(w, FUTEX_WAIT, 2 * i);
        *w = 2 * i + 2;
        futex(w, FUTEX_WAKE, 1);
    }
    return NULL;
}

static void *ask(void *arg) {
    atomic_int *w = arg;
    for (int i = 0; i < ROUNDS; i++) {
        *w = 2 * i + 1;
        futex(w, FUTEX_WAKE, 1);
        while (*w != 2 * i + 2)
            futex(w, FUTEX_WAIT, 2 * i + 1);
    }
    return NULL;
}

int main(void) {
    alarm(100); // a lost wake
    if (sysconf(_SC_NPROCESSORS_ONLN) >= 4) {
        // Beside a watch on something else, as every desktop has a dozen: each
        // read and write looked for somebody to tell, one thread at a time.
        int watch = inotify_init();
        if (inotify_add_watch(watch, "/etc", IN_ALL_EVENTS) < 0)
            failures++;
        for (int i = 0; i < 4; i++) {
            zero_fds[i] = open("/dev/zero", O_RDONLY);
            null_fds[i] = open("/dev/null", O_WRONLY);
        }
        check_rate("clock_gettime", one_clock, 0.8);
        check_rate("futex wake", one_wake, 0.8);
        // (0.6 to 0.9 with the locks.)
        check_rate("read", one_read, 1.2);
        check_rate("write", one_write, 1.2);
        char path[] = "parallel_calls.XXXXXX";
        shared_fd = mkstemp(path);
        unlink(path);
        shared_zero = open("/dev/zero", O_RDONLY);
        if (shared_fd < 0 || ftruncate(shared_fd, 4 * 65536) != 0 || shared_zero < 0)
            failures++;
        // (0.35 with the file's lock; the host shares one file less well: 1.3 on
        // an M6 without it, 0.83 on an M4 iPad.)
        check_rate("pread of one file", one_pread, 0.6);
        check_rate("pwrite of one file", one_pwrite, 0.6);
        check_rate("pread of one /dev/zero", one_pread_zero, 1.2);
        check_rate("getppid", one_getppid, 1.2);
        check_rate("rt_sigprocmask", one_mask, 1.2);
        check("getrusage", "processes", usage_rate, NULL, 1.2);
        check("futex hand-over", "pairs", pair_rate, NULL, 0.7);
    } else {
        printf("  too few processors to compare\n");
    }
    pthread_t a[4], b[4];
    for (int i = 0; i < 4; i++) {
        pthread_create(&a[i], NULL, answer, &turn[i]);
        pthread_create(&b[i], NULL, ask, &turn[i]);
    }
    for (int i = 0; i < 4; i++) {
        pthread_join(a[i], NULL);
        pthread_join(b[i], NULL);
    }
    if (failures != 0) {
        printf("parallel_calls: FAIL (%d)\n", failures);
        return 1;
    }
    printf("parallel_calls: PASS\n");
    return 0;
}
