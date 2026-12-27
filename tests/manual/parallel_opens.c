// Threads open files at the same time.
//
// One lock of the whole machine was held from looking a name up to counting
// its file as open, so opens and stats waited for each other wherever the
// files were: six threads opened no more files a second than one. Opens now
// share it, and only what makes, removes or moves a name has it alone.
//
// So what the lock was for has to hold with the opens side by side: O_CREAT by
// many makes one file, O_EXCL succeeds for one, a name is never seen as half of
// one file and half of another, and a file that lost its name -- to unlink, to
// rename, or never having had one -- keeps what it is until it is closed.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#ifndef O_TMPFILE
#define O_TMPFILE (020000000 | O_DIRECTORY)
#endif

enum { THREADS = 6 };

static atomic_int failures;
static char dir[] = "/tmp/parallel_opens.XXXXXX";

#define FAIL(...) do { \
    if (atomic_fetch_add(&failures, 1) < 12) { \
        printf("  FAIL: "); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static void run(void *(*f)(void *), int threads) {
    pthread_t t[THREADS];
    for (int i = 0; i < threads; i++)
        pthread_create(&t[i], NULL, f, (void *) (intptr_t) i);
    for (int i = 0; i < threads; i++)
        pthread_join(t[i], NULL);
}

// ---- everybody wants the same new file

enum { ROUNDS = 150 };
static pthread_barrier_t together;
static atomic_int winners;
static ino_t got[THREADS];

static void *same_file(void *arg) {
    int me = (int) (intptr_t) arg;
    for (int r = 0; r < ROUNDS; r++) {
        char name[16];
        snprintf(name, sizeof(name), "s%d", r);
        pthread_barrier_wait(&together);
        int fd = open(name, O_CREAT | O_RDWR, 0640);
        struct stat st = {0};
        if (fd < 0 || fstat(fd, &st) < 0)
            FAIL("O_CREAT by %d at once: errno %d", THREADS, errno);
        else if ((st.st_mode & 07777) != 0640 || st.st_nlink != 1)
            FAIL("a file made by %d at once has mode %o and %d links", THREADS,
                    st.st_mode & 07777, (int) st.st_nlink);
        got[me] = st.st_ino;
        close(fd);
        pthread_barrier_wait(&together);
        if (me == 0)
            for (int i = 1; i < THREADS; i++)
                if (got[i] != got[0]) {
                    FAIL("O_CREAT by %d at once gave out inodes %lu and %lu", THREADS,
                            (unsigned long) got[0], (unsigned long) got[i]);
                    break;
                }
        pthread_barrier_wait(&together);
        if (me == 0)
            unlink(name);

        // The same with O_EXCL, for one of them.
        snprintf(name, sizeof(name), "x%d", r);
        pthread_barrier_wait(&together);
        fd = open(name, O_CREAT | O_EXCL | O_RDWR, 0600);
        if (fd >= 0) {
            atomic_fetch_add(&winners, 1);
            close(fd);
        } else if (errno != EEXIST) {
            FAIL("O_EXCL by %d at once: errno %d", THREADS, errno);
        }
        pthread_barrier_wait(&together);
        if (me == 0) {
            int n = atomic_exchange(&winners, 0);
            if (n != 1)
                FAIL("O_EXCL by %d at once succeeded for %d", THREADS, n);
            unlink(name);
        }
        pthread_barrier_wait(&together);
    }
    return NULL;
}

// ---- a name that is a file, then a directory, then a symlink, then a FIFO

static atomic_int stop;
static atomic_long seen[5];

static void *changes(void *arg) {
    (void) arg;
    double end = now() + 3;
    for (unsigned n = 0; now() < end; n++) {
        int err = 0;
        switch (n % 4) {
        case 0: {
            int fd = open("kind", O_CREAT | O_EXCL | O_WRONLY, 0604);
            err = fd;
            if (fd >= 0)
                close(fd);
            break;
        }
        case 1: err = mkdir("kind", 0705); break;
        case 2: err = symlink("nowhere", "kind"); break;
        case 3: err = mkfifo("kind", 0606); break;
        }
        if (err < 0)
            FAIL("making a name that was just removed: errno %d", errno);
        if ((n % 4 == 1 ? rmdir("kind") : unlink("kind")) < 0)
            FAIL("removing it: errno %d", errno);
    }
    atomic_store(&stop, 1);
    return NULL;
}

static void whole(const struct stat *st, const char *how) {
    mode_t type = st->st_mode & S_IFMT, perm = st->st_mode & 07777;
    int i = type == S_IFREG ? 0 : type == S_IFDIR ? 1 : type == S_IFLNK ? 2 : type == S_IFIFO ? 3 : 4;
    static const mode_t right[] = {0604, 0705, 0777, 0606};
    if (i == 4 || perm != right[i])
        FAIL("%s: type %o with mode %o", how, type, perm);
    atomic_fetch_add(&seen[i], 1);
}

static void *looks(void *arg) {
    for (unsigned n = (unsigned) (intptr_t) arg; !atomic_load(&stop); n++) {
        struct stat st;
        if (n % 2) {
            if (lstat("kind", &st) == 0)
                whole(&st, "lstat");
            else if (errno != ENOENT)
                FAIL("lstat: errno %d", errno);
            continue;
        }
        int fd = open("kind", O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
        if (fd >= 0) {
            if (fstat(fd, &st) < 0)
                FAIL("fstat of a file whose name is going: errno %d", errno);
            else
                whole(&st, "open and fstat");
            close(fd);
        } else if (errno != ENOENT && errno != ELOOP) {
            FAIL("open: errno %d", errno);
        }
    }
    return NULL;
}

static void *names(void *arg) {
    return arg == NULL ? changes(NULL) : looks(arg);
}

// ---- a file with no name left stays what it is while it is open

static int marked;  // whether the filesystem keeps user attributes

static void still_itself(int fd, const char *how, mode_t mode) {
    struct stat st;
    char value[16];
    if (fstat(fd, &st) < 0)
        FAIL("%s: fstat: errno %d", how, errno);
    else if ((st.st_mode & 07777) != mode || !S_ISREG(st.st_mode) || st.st_nlink != 0)
        FAIL("%s: mode %o, %d links", how, st.st_mode, (int) st.st_nlink);
    if (marked && (fgetxattr(fd, "user.mark", value, sizeof(value)) != 4 || memcmp(value, "mark", 4) != 0))
        FAIL("%s: its attribute is gone, errno %d", how, errno);
}

static void *nameless(void *arg) {
    int me = (int) (intptr_t) arg;
    char a[16], b[16];
    snprintf(a, sizeof(a), "a%d", me);
    snprintf(b, sizeof(b), "b%d", me);
    for (int r = 0; r < 60; r++) {
        mode_t mode = r % 2 ? 0751 : 0640;
        // One descriptor that sees the name go, another opened meanwhile.
        int fd = open(a, O_CREAT | O_EXCL | O_RDWR, 0600), other = -1;
        if (fd < 0) {
            FAIL("open: errno %d", errno);
            return NULL;
        }
        fchmod(fd, mode);
        if (marked)
            fsetxattr(fd, "user.mark", "mark", 4, 0);
        if (r % 3 == 0)
            other = open(a, O_RDONLY);
        const char *how;
        if (r % 4 < 2) {
            how = "unlinked while open";
            unlink(a);
        } else {
            how = "replaced by a rename while open";
            close(open(b, O_CREAT | O_EXCL | O_WRONLY, 0600));
            if (rename(b, a) < 0)
                FAIL("rename: errno %d", errno);
        }
        still_itself(fd, how, mode);
        if (other >= 0) {
            close(fd);
            fd = other;
            still_itself(fd, how, mode);
        }
        // A new file of the old name has nothing of the old one's.
        int next = open(a, O_CREAT | O_RDWR, 0600);
        char value[16];
        struct stat st;
        if (next < 0 || fstat(next, &st) < 0 || (st.st_mode & 07777) != 0600)
            FAIL("the file that has the name now: errno %d", errno);
        if (marked && fgetxattr(next, "user.mark", value, sizeof(value)) >= 0)
            FAIL("the file that has the name now has the old one's attribute");
        still_itself(fd, how, mode);
        close(fd);
        close(next);
        unlink(a);

        // And one that never had a name, given one at last.
        fd = open(".", O_TMPFILE | O_RDWR, 0600);
        if (fd < 0) {
            if (errno != EOPNOTSUPP && errno != EISDIR && errno != ENOENT)
                FAIL("O_TMPFILE: errno %d", errno);
            continue;
        }
        fchmod(fd, mode);
        if (marked)
            fsetxattr(fd, "user.mark", "mark", 4, 0);
        still_itself(fd, "O_TMPFILE", mode);
        char proc[32];
        snprintf(proc, sizeof(proc), "/proc/self/fd/%d", fd);
        if (linkat(AT_FDCWD, proc, AT_FDCWD, b, AT_SYMLINK_FOLLOW) == 0) {
            close(fd);
            if (stat(b, &st) < 0 || (st.st_mode & 07777) != mode)
                FAIL("an O_TMPFILE with a name, once closed: errno %d, mode %o", errno, st.st_mode);
            if (marked && getxattr(b, "user.mark", value, sizeof(value)) != 4)
                FAIL("an O_TMPFILE with a name has lost its attribute: errno %d", errno);
            unlink(b);
        } else {
            if (errno != ENOENT) // no /proc
                FAIL("linkat of an O_TMPFILE: errno %d", errno);
            close(fd);
        }
    }
    return NULL;
}

// ---- and more threads open more files

static atomic_int go, done;
static atomic_long total;

static void *opens(void *arg) {
    char name[16];
    snprintf(name, sizeof(name), "o%d", (int) (intptr_t) arg);
    close(open(name, O_CREAT | O_WRONLY, 0600));
    while (!atomic_load(&go))
        ;
    long n = 0;
    for (; !atomic_load_explicit(&done, memory_order_relaxed); n++) {
        int fd = open(name, O_RDONLY);
        if (fd < 0) {
            FAIL("open: errno %d", errno);
            break;
        }
        close(fd);
    }
    atomic_fetch_add(&total, n);
    unlink(name);
    return NULL;
}

static double rate(int threads) {
    pthread_t t[THREADS];
    atomic_store(&go, 0);
    atomic_store(&done, 0);
    atomic_store(&total, 0);
    for (int i = 0; i < threads; i++)
        pthread_create(&t[i], NULL, opens, (void *) (intptr_t) i);
    usleep(20000);
    double start = now();
    atomic_store(&go, 1);
    usleep(150000);
    atomic_store(&done, 1);
    double took = now() - start;
    for (int i = 0; i < threads; i++)
        pthread_join(t[i], NULL);
    return (double) atomic_load(&total) / took;
}

int main(void) {
    alarm(150);
    umask(0);
    if (mkdtemp(dir) == NULL || chdir(dir) < 0) {
        perror(dir);
        return 1;
    }
    int fd = open("probe", O_CREAT | O_RDWR, 0600);
    marked = fsetxattr(fd, "user.mark", "mark", 4, 0) == 0;
    close(fd);
    unlink("probe");

    pthread_barrier_init(&together, NULL, THREADS);
    run(same_file, THREADS);
    printf("  one new file for %d threads: done\n", THREADS);

    run(names, THREADS);
    printf("  a name of four kinds: seen as a file %ld, directory %ld, symlink %ld, FIFO %ld times\n",
            seen[0], seen[1], seen[2], seen[3]);
    if (seen[0] == 0 || seen[1] == 0 || seen[2] == 0 || seen[3] == 0)
        printf("  (not every kind was caught there)\n");

    run(nameless, THREADS);
    printf("  files without a name%s: done\n", marked ? ", with attributes" : "");

    if (sysconf(_SC_NPROCESSORS_ONLN) >= 4) {
        // The best of a few: something else may be running.
        double best = 0;
        for (int i = 0; i < 6 && best < 1.35; i++) {
            double one = rate(1), four = rate(4);
            if (four / one > best)
                best = four / one;
        }
        printf("  four threads open %.2f times as many files as one\n", best);
        if (best < 1.1) // it was 0.98 to 1.07
            FAIL("four threads open no more files than one (%.2f times)", best);
    }

    if (chdir("/") < 0 || rmdir(dir) < 0)
        FAIL("something is left in %s: errno %d", dir, errno);
    if (failures != 0) {
        printf("parallel_opens: FAIL (%d)\n", failures);
        return 1;
    }
    printf("parallel_opens: PASS\n");
    return 0;
}
