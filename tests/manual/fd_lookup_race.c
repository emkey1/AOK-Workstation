// A descriptor looked up by one thread while others close it, put another file
// in its place, and make the table grow.
//
// f_get looks a descriptor up without the table's lock (util/read_marks.h), so
// whoever takes a file out of the table, or replaces the table's array with a
// longer one, has to wait for the lookups that may still see it before letting
// go of it. Freed too early, the app ends, or a read gets something that is in
// neither file. So: every answer is one file's or the other's, or EBADF, and a
// descriptor nobody touches is always there.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define SPOT 20     // a and b by turns, or nothing
#define STEADY 21   // a, always

static atomic_int done, failures;
static atomic_long seen_a, seen_b, seen_none, grown;
static int a, b;

static void fail(const char *what, long got, int err) {
    if (failures++ < 10)
        printf("FAIL %s: %ld, %s\n", what, got, err != 0 ? strerror(err) : "no error");
}

static void *look(void *arg) {
    (void) arg;
    while (!done) {
        char c = 0;
        errno = 0;
        ssize_t n = pread(SPOT, &c, 1, 0);
        if (n == 1 && c == 'a')
            seen_a++;
        else if (n == 1 && c == 'b')
            seen_b++;
        else if (n == -1 && errno == EBADF)
            seen_none++;
        else
            fail("a read of the changing descriptor", n == 1 ? c : n, errno);

        struct stat st;
        errno = 0;
        if (fstat(STEADY, &st) != 0 || st.st_size != 1)
            fail("fstat of the steady descriptor", st.st_size, errno);
        if (pread(STEADY, &c, 1, 0) != 1 || c != 'a')
            fail("a read of the steady descriptor", c, errno);
        if (fcntl(SPOT, F_GETFL) == -1 && errno != EBADF)
            fail("fcntl of the changing descriptor", -1, errno);
    }
    return NULL;
}

static void *change(void *arg) {
    (void) arg;
    while (!done) {
        // Descriptors of their own, so that the last reference goes with the
        // close: the case where what a lookup saw is freed.
        int own = open("/dev/zero", O_RDONLY);
        dup2(a, SPOT);
        dup2(b, SPOT);
        close(SPOT);
        if (own >= 0)
            close(own);
        int path = open("race_b", O_RDONLY);
        if (path >= 0 && path != SPOT) {
            dup2(path, SPOT);
            close(path);
            close(SPOT);
        }
    }
    return NULL;
}

// A table only ever grows, so each round is a table of its own: a fork's child,
// which shares nothing with its parent, with threads that look while it grows.
static void *grow(void *arg) {
    int top = *(int *) arg;
    for (int n = 32; n < top && !done; n += 7) {
        if (dup2(a, n) != n) {
            fail("dup2 past the end of the table", n, errno);
            break;
        }
        grown++;
    }
    done = 1;
    return NULL;
}

static void put_files(void) {
    a = open("race_a", O_RDWR | O_CREAT | O_TRUNC, 0600);
    b = open("race_b", O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (a < 0 || b < 0 || write(a, "a", 1) != 1 || write(b, "b", 1) != 1 || dup2(a, STEADY) != STEADY) {
        perror("setup");
        exit(2);
    }
}

int main(void) {
    char dir[] = "/tmp/fdraceXXXXXX";
    if (mkdtemp(dir) == NULL || chdir(dir) != 0)
        return 2;
    alarm(60);
    put_files();

    pthread_t t[5];
    for (int i = 0; i < 3; i++)
        pthread_create(&t[i], NULL, look, NULL);
    for (int i = 3; i < 5; i++)
        pthread_create(&t[i], NULL, change, NULL);
    sleep(2);
    done = 1;
    for (int i = 0; i < 5; i++)
        pthread_join(t[i], NULL);
    printf("  the changing descriptor: a %ld times, b %ld, none %ld\n",
            (long) seen_a, (long) seen_b, (long) seen_none);
    if (seen_a + seen_b == 0 || seen_none == 0)
        fail("never seen both there and gone", 0, 0);

    struct rlimit limit;
    getrlimit(RLIMIT_NOFILE, &limit);
    int top = limit.rlim_cur < 1000 ? (int) limit.rlim_cur : 1000;
    fflush(stdout);
    for (int round = 0; round < 20 && failures == 0; round++) {
        pid_t child = fork();
        if (child == 0) {
            done = 0;
            for (int i = 0; i < 3; i++)
                pthread_create(&t[i], NULL, look, NULL);
            pthread_create(&t[3], NULL, grow, &top);
            for (int i = 0; i < 4; i++)
                pthread_join(t[i], NULL);
            fflush(stdout);
            _exit(failures != 0 ? 1 : grown > 100 ? 0 : 3);
        }
        int status;
        if (child < 0 || waitpid(child, &status, 0) != child || status != 0)
            fail("a table that grows while threads look", status, 0);
    }

    unlink("race_a");
    unlink("race_b");
    if (chdir("/") == 0)
        rmdir(dir);
    printf(failures != 0 ? "fd_lookup_race: FAIL (%d)\n" : "fd_lookup_race: PASS\n", (int) failures);
    return failures != 0;
}
