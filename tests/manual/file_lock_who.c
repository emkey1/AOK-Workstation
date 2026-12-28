// Which lock is in the way, and what is a deadlock.
//
// F_GETLK reports the first lock in the way, of those a process holds the one
// nearest the start of the file. AOK reported the one taken first.
//
// F_SETLKW says EDEADLK when processes would wait for each other for ever. That is
// never said of an open file description's lock (F_OFD_SETLKW), which any thread
// with the file can release, and waiting for such a lock counts for nothing. AOK
// counted both, and told threads taking turns with the two kinds of a deadlock that
// was none.
//
// Build: gcc -O2 -pthread -o file_lock_who file_lock_who.c
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef F_OFD_SETLK
#define F_OFD_SETLK 37
#define F_OFD_SETLKW 38
#endif

static int failures;
static char name[] = "/tmp/file_lock_who.XXXXXX";

static int set(int fd, int cmd, int type, off_t start, off_t len) {
    struct flock fl = {.l_type = type, .l_whence = SEEK_SET, .l_start = start, .l_len = len};
    return fcntl(fd, cmd, &fl) == 0 ? 0 : errno;
}

// What another process is told is in the way of a write lock from `start` on.
static void expect(const char *what, int fd, off_t start, int type, off_t at, off_t len) {
    int answer[2];
    struct flock fl = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = start};
    if (pipe(answer) != 0)
        exit(1);
    pid_t pid = fork();
    if (pid == 0) {
        if (fcntl(fd, F_GETLK, &fl) != 0)
            _exit(1);
        _exit(write(answer[1], &fl, sizeof(fl)) != sizeof(fl));
    }
    close(answer[1]);
    if (read(answer[0], &fl, sizeof(fl)) != sizeof(fl))
        fl.l_type = -1;
    close(answer[0]);
    waitpid(pid, NULL, 0);
    if (fl.l_type != type || (type != F_UNLCK && (fl.l_start != at || fl.l_len != len || fl.l_pid != getpid()))) {
        printf("  FAIL: %s, from %ld on: type %d at %ld for %ld, not %d at %ld for %ld\n", what, (long) start,
                fl.l_type, (long) fl.l_start, (long) fl.l_len, type, (long) at, (long) len);
        failures++;
    }
}

static void woke(int sig) { (void) sig; }

// Waits for a lock at `at` through a description of its own, until a signal.
struct waiter { int fd, cmd; off_t at; volatile int result; pthread_t thread; };
static void *wait_for(void *arg) {
    struct waiter *w = arg;
    w->result = set(w->fd, w->cmd, F_WRLCK, w->at, 1);
    return NULL;
}
static void start(struct waiter *w) {
    w->result = -1;
    pthread_create(&w->thread, NULL, wait_for, w);
    usleep(150000);
}
// Whatever it still waits for, it is woken from.
static int stop(struct waiter *w) {
    for (int i = 0; i < 100 && w->result == -1; i++) {
        pthread_kill(w->thread, SIGUSR1);
        usleep(20000);
    }
    pthread_join(w->thread, NULL);
    return w->result;
}
static void expect_result(const char *what, int got, int want) {
    if (got != want) {
        printf("  FAIL: %s: %s, not %s\n", what, got ? strerror(got) : "got the lock", want ? strerror(want) : "got the lock");
        failures++;
    }
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    alarm(60);
    struct sigaction sa = {.sa_handler = woke};
    sigaction(SIGUSR1, &sa, NULL);
    int fd = mkstemp(name), a = open(name, O_RDWR), b = open(name, O_RDWR), c = open(name, O_RDWR);
    if (fd < 0 || a < 0 || b < 0 || c < 0) {
        perror("  FAIL: files");
        return 1;
    }

    // The later one taken is the earlier in the file.
    set(fd, F_SETLK, F_WRLCK, 10, 5);
    set(fd, F_SETLK, F_RDLCK, 1, 5);
    set(fd, F_SETLK, F_WRLCK, 30, 5);
    set(fd, F_SETLK, F_RDLCK, 20, 5);
    expect("four locks", fd, 0, F_RDLCK, 1, 5);
    expect("four locks", fd, 6, F_WRLCK, 10, 5);
    expect("four locks", fd, 15, F_RDLCK, 20, 5);
    expect("four locks", fd, 25, F_WRLCK, 30, 5);
    expect("four locks", fd, 35, F_UNLCK, 0, 0);
    // One over the front of another cuts it, and still comes first.
    set(fd, F_SETLK, F_RDLCK, 5, 8);
    expect("cut at the front", fd, 0, F_RDLCK, 1, 12);
    expect("cut at the front", fd, 13, F_WRLCK, 13, 2);
    // In the middle: three pieces.
    set(fd, F_SETLK, F_UNLCK, 0, 0);
    set(fd, F_SETLK, F_WRLCK, 10, 10);
    set(fd, F_SETLK, F_RDLCK, 13, 2);
    expect("split", fd, 0, F_WRLCK, 10, 3);
    expect("split", fd, 13, F_RDLCK, 13, 2);
    expect("split", fd, 15, F_WRLCK, 15, 5);
    set(fd, F_SETLK, F_UNLCK, 0, 0);

    // Two descriptions, each with what the other wants: they wait.
    set(a, F_OFD_SETLK, F_WRLCK, 0, 1);
    set(b, F_OFD_SETLK, F_WRLCK, 1, 1);
    struct waiter wa = {.fd = a, .cmd = F_OFD_SETLKW, .at = 1}, wb = {.fd = b, .cmd = F_OFD_SETLKW, .at = 0};
    start(&wa);
    start(&wb);
    expect_result("two descriptions waiting for each other, the second", stop(&wb), EINTR);
    expect_result("two descriptions waiting for each other, the first", stop(&wa), EINTR);

    // This process waits for a description's lock, and one of its threads with that
    // very description for a lock of the process. Neither is told of a deadlock when
    // the description asks last.
    set(b, F_OFD_SETLK, F_UNLCK, 0, 0);
    set(fd, F_SETLK, F_WRLCK, 2, 1);
    struct waiter process = {.fd = fd, .cmd = F_SETLKW, .at = 0}, ofd = {.fd = a, .cmd = F_OFD_SETLKW, .at = 2};
    start(&process);
    start(&ofd);
    expect_result("a description waiting for the process that waits for it", stop(&ofd), EINTR);
    expect_result("the process waiting for the description", stop(&process), EINTR);

    // A thread waiting for a description's lock does not make the process one that
    // another may not wait for.
    set(c, F_OFD_SETLK, F_WRLCK, 5, 1);
    int ready[2], done[2];
    char byte;
    if (pipe(ready) != 0 || pipe(done) != 0)
        return 1;
    pid_t pid = fork();
    if (pid == 0) {
        alarm(20);
        int err = set(fd, F_SETLK, F_WRLCK, 3, 1);
        if (write(ready[1], "x", 1) != 1 || read(done[0], &byte, 1) != 1)
            _exit(99);
        // Byte 2 is the parent's, which waits for this one's byte 3 and for the
        // description's byte 5.
        _exit(err ? err : set(fd, F_SETLKW, F_WRLCK, 2, 1));
    }
    int status = 0;
    if (read(ready[0], &byte, 1) != 1)
        return 1;
    struct waiter on_ofd = {.fd = fd, .cmd = F_SETLKW, .at = 5}, on_child = {.fd = fd, .cmd = F_SETLKW, .at = 3};
    start(&on_ofd);
    start(&on_child);
    if (write(done[1], "x", 1) != 1)
        return 1;
    // That one is a deadlock, between two processes.
    waitpid(pid, &status, 0);
    expect_result("two processes waiting for each other", WIFEXITED(status) ? WEXITSTATUS(status) : -1, EDEADLK);
    expect_result("the one the other did not wait for", stop(&on_child), 0);
    expect_result("the thread waiting for the description", stop(&on_ofd), EINTR);

    unlink(name);
    printf("file_lock_who: %s\n", failures ? "FAIL" : "PASS");
    return failures != 0;
}
