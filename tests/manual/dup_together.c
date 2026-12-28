// Threads of one program duplicate, close and mark descriptors at the same time.
//
// fcntl(F_DUPFD) and F_DUPFD_CLOEXEC, which is the dup that Rust, Go and Python
// use, looked for a free number without the table's lock: two threads were given
// the same one, some 200 times in 160,000, so that the first to close it closed
// the other's file as well. F_SETFD had no lock either, and a byte holds the marks
// of eight descriptors, so a mark set by one thread was lost to another's.
//
// A close takes a process's locks on the file with it, also one that another
// thread is taking just then: that one is EBADF, and nothing stays locked.
//
// The table remembers below which number nothing is free, so: the lowest free one
// is what a program gets, whichever way the others were closed.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define THREADS 4
#define NUMBERS 1024

static atomic_int failures;
static int base;

static void fail(const char *what, long got, long want) {
    if (failures++ < 10)
        printf("FAIL %s: %ld, not %ld (%s)\n", what, got, want, strerror(errno));
}

static void expect(const char *what, long got, long want) {
    if (got != want)
        fail(what, got, want);
}

// ---- a number is one thread's until that thread closes it

static atomic_int owners[NUMBERS];
static atomic_int go;

static int fcntl_raw(int fd, int cmd, long arg) {
    // The C library's F_DUPFD_CLOEXEC marks the new one once more itself.
#ifdef SYS_fcntl64
    return (int) syscall(SYS_fcntl64, fd, cmd, arg);
#else
    return (int) syscall(SYS_fcntl, fd, cmd, arg);
#endif
}

static void *duplicate(void *arg) {
    long me = (long) arg;
    int held[8];
    while (!go)
        sched_yield();
    for (int round = 0; round < 1500; round++) {
        // More at once now and then, which makes the table grow.
        int count = round % 100 == 99 ? 8 : 2;
        for (int i = 0; i < count; i++) {
            int way = (int) (round + i + me) % 3;
            int fd = way == 0 ? dup(base) : fcntl_raw(base, way == 1 ? F_DUPFD_CLOEXEC : F_DUPFD, 3);
            held[i] = fd;
            if (fd < 0 || fd >= NUMBERS) {
                fail("a duplicate", fd, 3);
                return NULL;
            }
            if (atomic_fetch_add(&owners[fd], 1) != 0)
                fail("a number two threads have", fd, -1);
            if (fcntl_raw(fd, F_GETFD, 0) != (way == 1))
                fail("the mark a duplicate starts with", way != 1, way == 1);
        }
        for (int i = 0; i < count; i++) {
            int mark = (round + i) % 2;
            if (fcntl_raw(held[i], F_SETFD, mark) != 0)
                fail("marking a duplicate", -1, 0);
        }
        for (int i = 0; i < count; i++) {
            if (fcntl_raw(held[i], F_GETFD, 0) != (round + i) % 2)
                fail("a mark that was set", (round + i + 1) % 2, (round + i) % 2);
            atomic_fetch_sub(&owners[held[i]], 1);
            if (close(held[i]) != 0)
                fail("closing a duplicate", -1, 0);
        }
    }
    return NULL;
}

static void one_owner_each(void) {
    pthread_t t[THREADS];
    for (long i = 0; i < THREADS; i++)
        pthread_create(&t[i], NULL, duplicate, (void *) i);
    go = 1;
    for (int i = 0; i < THREADS; i++)
        pthread_join(t[i], NULL);
}

// ---- the lowest free number

static void lowest_free(void) {
    int first = dup(base);
    int fds[100];
    for (int i = 0; i < 100; i++)
        expect("the next number", fds[i] = dup(base), first + 1 + i);
    close(first + 50);
    close(first + 20);
    expect("F_DUPFD from above a free one", fcntl(base, F_DUPFD, first + 30), first + 50);
    expect("the lower of what was free", dup(base), first + 20);
    expect("the number after all of them", dup(base), first + 101);
    expect("F_DUPFD from far above", fcntl(base, F_DUPFD, first + 300), first + 300);
    expect("the number after that", dup(base), first + 102);

    // Taken by number, then freed by number.
    expect("dup2 to a higher one", dup2(base, first + 104), first + 104);
    expect("up to it", dup(base), first + 103);
    expect("past it", dup(base), first + 105);
    close(first + 7);
    expect("dup2 to a free one", dup2(base, first + 7), first + 7);
    expect("which is not free now", dup(base), first + 106);

#ifdef SYS_close_range
    if (syscall(SYS_close_range, first + 10, first + 12, 0) == 0) {
        expect("after close_range", dup(base), first + 10);
        expect("and the next", dup(base), first + 11);
        expect("and the last", dup(base), first + 12);
    }
#endif
    // A child's table is a copy, and each has its own free ones.
    close(first + 5);
    pid_t child = fork();
    if (child == 0)
        _exit(dup(base) == first + 5 && dup(base) != first + 5 ? 0 : 1);
    int status;
    waitpid(child, &status, 0);
    expect("the lowest one in a child", status, 0);
    expect("and here", dup(base), first + 5);

    // At the limit, with nothing free below it, and then with one.
    struct rlimit old, low;
    getrlimit(RLIMIT_NOFILE, &old);
    low = old;
    low.rlim_cur = (rlim_t) first + 60;
    setrlimit(RLIMIT_NOFILE, &low);
    errno = 0;
    int fd = dup(base);
    expect("a duplicate past the limit", fd < 0 ? -errno : fd, -EMFILE);
    close(first + 40);
    expect("one freed below the limit", dup(base), first + 40);
    close(first + 80);
    errno = 0;
    fd = dup(base);
    expect("one freed above the limit", fd < 0 ? -errno : fd, -EMFILE);
    setrlimit(RLIMIT_NOFILE, &old);
    expect("which is free with the limit gone", dup(base), first + 80);

    for (int i = first; i <= first + 300; i++)
        close(i);
    expect("the first one again", dup(base), first);
    close(first);
    errno = 0;
    expect("closing one twice", close(first), -1);
    expect("which says", errno, EBADF);
    errno = 0;
    expect("closing one past them all", close(1000000), -1);
    expect("which says", errno, EBADF);
}

// ---- a lock that is taken while the descriptor is closed

static int locked_fd;
static atomic_int turn;     // odd: both threads go

static void *close_it(void *arg) {
    int rounds = *(int *) arg;
    for (int i = 0; i < rounds; i++) {
        while (turn != 2 * i + 1)
            ;
        for (volatile int wait = i % 200; wait > 0; wait--)
            ;
        close(locked_fd);
        turn = 2 * i + 2;
    }
    return NULL;
}

static void lock_while_closing(void) {
    char path[] = "/tmp/dup_together.XXXXXX";
    int keep = mkstemp(path);
    if (keep < 0) {
        fail("a file in /tmp", -1, 0);
        return;
    }
    // Somebody else asks whether the file is locked.
    int ask[2], answer[2];
    if (pipe(ask) != 0 || pipe(answer) != 0)
        fail("a pipe", -1, 0);
    pid_t child = fork();
    if (child == 0) {
        close(ask[1]);
        close(answer[0]);
        char c;
        while (read(ask[0], &c, 1) == 1) {
            struct flock lk = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
            c = fcntl(keep, F_GETLK, &lk) == 0 && lk.l_type == F_UNLCK ? 'n' : 'y';
            if (write(answer[1], &c, 1) != 1)
                break;
        }
        _exit(0);
    }
    int rounds = 1500, got = 0, refused = 0, left = 0;
    pthread_t closer;
    pthread_create(&closer, NULL, close_it, &rounds);
    for (int i = 0; i < rounds; i++) {
        locked_fd = open(path, O_RDWR);
        struct flock lk = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
        turn = 2 * i + 1;
        errno = 0;
        if (fcntl(locked_fd, F_SETLK, &lk) == 0)
            got++;
        else if (errno == EBADF)
            refused++;
        else
            fail("taking a lock while it is closed", errno, EBADF);
        while (turn != 2 * i + 2)
            ;
        char c = '?';
        if (write(ask[1], "?", 1) != 1 || read(answer[0], &c, 1) != 1 || c != 'n') {
            left++;
            lk.l_type = F_UNLCK;
            fcntl(keep, F_SETLK, &lk);
        }
    }
    pthread_join(closer, NULL);
    printf("locks taken while the descriptor was closed: %d in time, %d too late, %d left behind\n",
        got, refused, left);
    expect("locks left behind", left, 0);
    close(ask[1]);
    waitpid(child, NULL, 0);
    close(keep);
    unlink(path);
}

int main(void) {
    alarm(120);
    base = open("/dev/null", O_RDWR);
    if (base < 0) {
        perror("/dev/null");
        return 1;
    }
    lowest_free();
    one_owner_each();
    lock_while_closing();
    printf("dup_together: %s\n", failures ? "FAIL" : "PASS");
    return failures != 0;
}
