// checkpoint_forking.c -- helper for checkpoint_forking.sh: threads and processes made
// as fast as they can be, so that a save's freeze meets some half made, and each one
// living long enough to be found running by the save that missed it. Exits when the
// file named by its second argument appears, and says how many children it made and
// whether every one of them came back.
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define FORKERS 24
// Tasks that only wait: the freeze lists every task under the lock a new one needs to
// be listed, so the more there are, the more clones it holds up half way.
#define WAITERS 40
#define CHILD_MS 3

static atomic_int stopping;
static atomic_uint made, lost;

static long long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
}

// Work, not a sleep: a task in a sleep is parked by the freeze's wake or is not
// running either way.
static void busy(void) {
    volatile unsigned long n = 0;
    for (long long end = now_ms() + CHILD_MS; now_ms() < end; )
        for (int i = 0; i < 2000; i++)
            n += i;
}

static void *waiter(void *arg) { for (;;) pause(); return arg; }
static void *thread_child(void *arg) { busy(); return arg; }

static void *forker(void *arg) {
    int threads = (int) (long) arg & 1;
    while (!atomic_load(&stopping)) {
        if (threads) {
            pthread_t t;
            if (pthread_create(&t, NULL, thread_child, NULL) != 0)
                continue;
            atomic_fetch_add(&made, 1);
            pthread_join(t, NULL);
        } else {
            pid_t p = fork();
            if (p == 0) {
                busy();
                _exit(0);
            }
            if (p < 0)
                continue;
            atomic_fetch_add(&made, 1);
            int status;
            if (waitpid(p, &status, 0) != p || status != 0)
                atomic_fetch_add(&lost, 1);
        }
    }
    return arg;
}

int main(int argc, char **argv) {
    if (argc < 3)
        return 2;
    setvbuf(stdout, NULL, _IOLBF, 0);
    pthread_attr_t small;
    pthread_attr_init(&small);
    pthread_attr_setstacksize(&small, 65536);
    for (int i = 0; i < WAITERS; i++) {
        pthread_t w;
        pthread_create(&w, &small, waiter, NULL);
    }
    pthread_t t[FORKERS];
    for (long i = 0; i < FORKERS; i++)
        pthread_create(&t[i], NULL, forker, (void *) i);
    usleep(200000);
    close(open(argv[1], O_CREAT | O_WRONLY, 0644));
    while (access(argv[2], F_OK) != 0)
        usleep(50000);
    // A child a save left parked for good is one its forker never gets back.
    atomic_store(&stopping, 1);
    alarm(20);
    for (int i = 0; i < FORKERS; i++)
        pthread_join(t[i], NULL);
    printf("DONE %u made, %u lost\n", atomic_load(&made), atomic_load(&lost));
    fflush(stdout);
    _exit(atomic_load(&lost) != 0);
}
