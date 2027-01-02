// What a thread costs the app, past its own stack: a guest thread is a host thread, and
// the host's keeps buffers and variables of AOK's beside it.
//
// On Darwin each had its own copy of every __thread variable in the app, the native
// shells' and editors' among them, 178 KB, for the few it used (util/thread-locals.c). A
// browser has 250 threads. Here 400 do nothing at once, and what the app grew by is
// shared among them; and as many again come and go, which has to leave nothing.
//
// Only where the kernel tells the app's size (/proc/ish/host_vm, on Darwin). A
// kernel built with a sanitizer keeps whole copies, and fails this.
#define _GNU_SOURCE
#include <pthread.h>
#include <semaphore.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

#include "test_common.h"

#define THREADS 400
#define MOST_KB 250     // 326 before and 183 after, the 128 KB thread stack's used part with it

static long footprint_kb(void) {
    char line[256];
    long mb = 0;
    FILE *f = fopen("/proc/ish/host_vm", "r");
    if (f == NULL)
        return 0;
    while (mb == 0 && fgets(line, sizeof(line), f) != NULL)
        sscanf(line, "footprint %ld MB", &mb);
    fclose(f);
    return mb * 1024;
}

static sem_t ready, leave;
static void *wait_here(void *arg) {
    sem_post(&ready);
    while (sem_wait(&leave) != 0)
        ;
    return arg;
}
static void *pass(void *arg) {
    return arg;
}

static pthread_t threads[THREADS];
static pthread_attr_t small;
static int start(void *(*body)(void *)) {
    int made = 0;
    while (made < THREADS && pthread_create(&threads[made], &small, body, NULL) == 0)
        made++;
    return made;
}
static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e6 + t.tv_nsec / 1e3;
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    if (footprint_kb() == 0) {
        puts("thread_memory: SKIP (this kernel does not tell the app's size)");
        return 77;
    }
    sem_init(&ready, 0, 0);
    sem_init(&leave, 0, 0);
    pthread_attr_init(&small);
    pthread_attr_setstacksize(&small, 128 * 1024);

    // Once for what is kept for the next time, in the guest and in the app.
    double started = now();
    int made = start(pass);
    for (int i = 0; i < made; i++)
        pthread_join(threads[i], NULL);
    double each = (now() - started) / THREADS;

    long before = footprint_kb();
    made = start(wait_here);
    if (!test_check(made == THREADS, "%d threads of %d", made, THREADS))
        return finish_suite("thread_memory");
    for (int i = 0; i < made; i++)
        sem_wait(&ready);
    usleep(300000);
    long with = footprint_kb();
    for (int i = 0; i < made; i++)
        sem_post(&leave);
    for (int i = 0; i < made; i++)
        pthread_join(threads[i], NULL);
    test_check((with - before) / THREADS <= MOST_KB, "a thread that waits costs %ld KB, at most %d wanted",
            (with - before) / THREADS, MOST_KB);

    for (int round = 0; round < 5; round++) {
        made = start(pass);
        for (int i = 0; i < made; i++)
            pthread_join(threads[i], NULL);
    }
    usleep(300000);
    long after = footprint_kb();
    test_check((after - with) < 16 * 1024, "%d threads that came and went left %ld KB", 5 * THREADS, after - with);
    test_logf("a thread that does nothing: %.1f us; the app %ld, %ld, %ld KB\n", each, before, with, after);
    return finish_suite("thread_memory");
}
