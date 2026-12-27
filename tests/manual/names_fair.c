// Looking a file up gets its turn while other threads make and remove files
// without a pause. AOK keeps names under one lock, which lookups share; for a
// day it let whoever wanted to change a name go first, always, so three threads
// that did nothing else kept a stat() out for good: fakefs_type_race went from
// four seconds to more than twenty minutes on an iPad.
//
// Three threads make and remove a file each, and this one asks about a fourth.
// The least that passes is far below what any build gets that takes turns. Who
// falls into step with whom differs from one start to the next, so it is asked
// several times, of threads made anew.
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/stat.h>
#include <time.h>
#include "test_common.h"

#define THREADS 3
#define ROUNDS 5
#define MILLISECONDS 500
#define LEAST 100

static atomic_int stop;
static atomic_long changes;
static char dir[64];

static void *change(void *arg) {
    char path[96];
    snprintf(path, sizeof(path), "%s/%ld", dir, (long) arg);
    while (!atomic_load(&stop)) {
        int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);
        if (fd >= 0)
            close(fd);
        unlink(path);
        atomic_fetch_add(&changes, 1);
    }
    return NULL;
}

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void one_round(const char *path) {
    pthread_t threads[THREADS];
    atomic_store(&stop, 0);
    atomic_store(&changes, 0);
    for (long i = 0; i < THREADS; i++)
        if (pthread_create(&threads[i], NULL, change, (void *) i) != 0) {
            perror("names_fair: pthread_create");
            exit(1);
        }
    while (atomic_load(&changes) < THREADS * 5)
        usleep(1000);

    long looked = 0, longest = 0, from = now_ms(), last = from, before = atomic_load(&changes);
    while (last - from < MILLISECONDS) {
        struct stat st;
        if (stat(path, &st) != 0) {
            perror("names_fair: stat");
            failures_total++;
            break;
        }
        long now = now_ms();
        if (now - last > longest)
            longest = now - last;
        last = now;
        looked++;
    }
    long changed = atomic_load(&changes) - before;
    atomic_store(&stop, 1);
    for (int i = 0; i < THREADS; i++)
        pthread_join(threads[i], NULL);

    test_logf("names_fair: %ld lookups beside %ld changes, the longest %ld ms\n", looked, changed, longest);
    if (looked < LEAST) {
        printf("names_fair: %ld lookups in %d ms beside %ld changes (the longest took %ld ms), expected %d or more\n",
               looked, MILLISECONDS, changed, longest, LEAST);
        failures_total++;
    }
    // and the other way round
    if (changed < 10) {
        printf("names_fair: %ld changes beside %ld lookups\n", changed, looked);
        failures_total++;
    }
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(120));
    char path[96];
    snprintf(dir, sizeof(dir), "/tmp/names_fair.%d", (int) getpid());
    snprintf(path, sizeof(path), "%s/still", dir);
    int fd;
    if (mkdir(dir, 0700) != 0 || (fd = open(path, O_CREAT | O_WRONLY, 0600)) < 0) {
        perror("names_fair: set-up");
        return 1;
    }
    close(fd);

    for (int i = 0; i < ROUNDS && failures_total == 0; i++)
        one_round(path);
    unlink(path);
    rmdir(dir);
    printf("names_fair: %s\n", failures_total ? "FAIL" : "PASS");
    return failures_total != 0;
}
