// What a thread waits on may be gone as soon as its wait is over, and a signal
// that arrives at that very moment must not touch it.
//
// A reader waits in read(2) of an eventfd, or of a pipe. Then, together, the
// other side ends the wait and a third thread sends the reader a signal; the
// reader closes the file, which frees it. The signal's sender used to go to
// sleep on the file's own lock, so that it woke with a lock in freed memory:
// AOK itself crashed a while later, on whatever that memory had become. A shell's
// `$(...)` does this at every turn, since the child closes the pipe and sends
// SIGCHLD as it exits, and that is the third part.
//
// There is nothing to compare: the machine is still up at the end, and every
// read gave what was written.
//
// Build: gcc -O1 -static -pthread -o wait_object_freed wait_object_freed.c

#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define SETS 4

static atomic_int failed;
static atomic_long rounds, signals;
static double seconds = 2;

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static void on_signal(int sig) {
    (void) sig;
    atomic_fetch_add_explicit(&signals, 1, memory_order_relaxed);
}

struct set {
    int use_pipe;
    pthread_t reader;
    atomic_int round;   // the reader has files for this round, and reads
    atomic_int go;      // and both others may act on it
    atomic_int done;    // how many of them have, in all
    atomic_int end;
    int rfd, wfd;
};

static void *reader(void *arg) {
    struct set *s = arg;
    double until = now() + seconds;
    for (int i = 1; now() < until; i++) {
        if (s->use_pipe) {
            int p[2];
            if (pipe(p) != 0) { perror("pipe"); atomic_store(&failed, 1); break; }
            s->rfd = p[0], s->wfd = p[1];
        } else {
            s->rfd = s->wfd = eventfd(0, 0);
            if (s->rfd < 0) { perror("eventfd"); atomic_store(&failed, 1); break; }
        }
        atomic_store(&s->round, i);
        uint64_t got = 0;
        ssize_t n;
        do
            n = read(s->rfd, &got, sizeof(got));
        while (n < 0 && errno == EINTR);
        int rfd = s->rfd, wfd = s->wfd;
        close(rfd);
        if (n != sizeof(got) || got != 1) {
            printf("  FAIL: %s read %zd, value %llu, errno %d\n", s->use_pipe ? "pipe" : "eventfd",
                    n, (unsigned long long) got, errno);
            atomic_store(&failed, 1);
        }
        while (atomic_load(&s->done) != 2 * i)
            sched_yield();
        if (wfd != rfd)
            close(wfd);
        atomic_fetch_add(&rounds, 1);
    }
    atomic_store(&s->end, 1);
    return NULL;
}

static int next_round(struct set *s, int i) {
    while (atomic_load(&s->round) != i) {
        if (atomic_load(&s->end))
            return 0;
        sched_yield();
    }
    return 1;
}

static void *writer(void *arg) {
    struct set *s = arg;
    for (int i = 1; next_round(s, i); i++) {
        // Long enough for the reader to be asleep, and not the same every time.
        usleep(20 + i % 7 * 10);
        atomic_store(&s->go, i);
        uint64_t one = 1;
        if (write(s->wfd, &one, sizeof(one)) != sizeof(one))
            atomic_store(&failed, 1);
        atomic_fetch_add(&s->done, 1);
    }
    return NULL;
}

static void *signaller(void *arg) {
    struct set *s = arg;
    for (int i = 1; next_round(s, i); i++) {
        while (atomic_load(&s->go) != i)
            ;
        for (volatile int pause = 0; pause < i % 16 * 40; pause++)
            ;
        pthread_kill(s->reader, SIGUSR1);
        atomic_fetch_add(&s->done, 1);
    }
    return NULL;
}

static void shells(void) {
    // One process at a time in each of a few, as in a script full of $(...).
    pid_t pids[SETS];
    for (int k = 0; k < SETS; k++) {
        if ((pids[k] = fork()) != 0)
            continue;
        double until = now() + seconds;
        while (now() < until) {
            int p[2];
            if (pipe(p) != 0)
                _exit(1);
            pid_t child = fork();
            if (child == 0) {
                close(p[0]);
                _exit(write(p[1], "x", 1) == 1 ? 0 : 1);
            }
            close(p[1]);
            char buf[8];
            ssize_t n, total = 0;
            while ((n = read(p[0], buf, sizeof(buf))) > 0 || (n < 0 && errno == EINTR))
                total += n > 0 ? n : 0;
            close(p[0]);
            int status = -1;
            while (waitpid(child, &status, 0) < 0 && errno == EINTR)
                ;
            if (n != 0 || total != 1 || status != 0)
                _exit(2);
        }
        _exit(0);
    }
    for (int k = 0; k < SETS; k++) {
        int status = -1;
        if (pids[k] < 0 || waitpid(pids[k], &status, 0) != pids[k] || status != 0) {
            printf("  FAIL: a reader of children's pipes ended with %#x\n", status);
            atomic_store(&failed, 1);
        }
    }
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1)
        seconds = atof(argv[1]);
    struct sigaction act = {.sa_handler = on_signal, .sa_flags = SA_RESTART};
    sigaction(SIGUSR1, &act, NULL);

    static struct set sets[SETS];
    pthread_t others[SETS][2];
    for (int k = 0; k < SETS; k++) {
        sets[k].use_pipe = k % 2;
        if (pthread_create(&sets[k].reader, NULL, reader, &sets[k]) != 0 ||
                pthread_create(&others[k][0], NULL, writer, &sets[k]) != 0 ||
                pthread_create(&others[k][1], NULL, signaller, &sets[k]) != 0) {
            printf("wait_object_freed: FAIL (pthread_create)\n");
            return 1;
        }
    }
    for (int k = 0; k < SETS; k++) {
        pthread_join(sets[k].reader, NULL);
        pthread_join(others[k][0], NULL);
        pthread_join(others[k][1], NULL);
    }
    printf("  %ld waits ended with a signal on the way, %ld handled\n",
            atomic_load(&rounds), atomic_load(&signals));
    if (atomic_load(&rounds) == 0 || atomic_load(&signals) == 0)
        atomic_store(&failed, 1);
    shells();
    printf("wait_object_freed: %s\n", atomic_load(&failed) ? "FAIL" : "PASS");
    return atomic_load(&failed);
}
