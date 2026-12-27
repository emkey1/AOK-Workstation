// A file outlives the close of its descriptor for as long as a call another
// thread has made on it is running, and a directory outlives a chdir that way.
//
// AOK looked a descriptor up without taking a reference, so a read() in one
// thread and the close() of the same descriptor in another used freed memory.
// It took under a second of the loops below to end the app, for nearly every
// kind of file. What a blocked call does was measured on Linux 6.12.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>

static int failures;

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

// ---- a blocked call keeps its file

static atomic_int entered;
struct blocked {
    int fd;
    ssize_t got;
    char data[16];
};

static void *blocked_read(void *arg) {
    struct blocked *b = arg;
    entered = 1;
    b->got = read(b->fd, b->data, sizeof(b->data));
    return NULL;
}

static void check_blocked(const char *what, int rd, int wr) {
    struct blocked b = {.fd = rd};
    pthread_t t;
    entered = 0;
    pthread_create(&t, NULL, blocked_read, &b);
    while (!entered)
        usleep(1000);
    usleep(100000);
    close(rd);
    usleep(50000);
    // The reader is still there, so this is no broken pipe.
    ssize_t put = write(wr, "after", 5);
    int err = errno;
    pthread_join(t, NULL);
    if (put != 5 || b.got != 5 || memcmp(b.data, "after", 5) != 0) {
        printf("FAIL %s: write %zd (%s), the blocked read got %zd\n", what, put,
                put < 0 ? strerror(err) : "ok", b.got);
        failures++;
    }
    close(wr);
}

// ---- calls and closes at once

enum { EVENTFD, PIPE, FILE_, SOCKET, TIMERFD, PROC, PTY, DIR_, INOTIFY, EPOLL, KINDS };
static const char *const names[] = {"eventfd", "pipe", "file", "socket", "timerfd", "proc", "pty",
    "directory", "inotify", "epoll"};
static atomic_int slot, stop;

static int make(int kind) {
    int p[2];
    switch (kind) {
        case EVENTFD: return eventfd(1, EFD_NONBLOCK);
        case PIPE:
            if (pipe2(p, O_NONBLOCK) < 0)
                return -1;
            close(p[1]);
            return p[0];
        case FILE_: return open("/proc/self/exe", O_RDONLY);
        case SOCKET:
            if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, p) < 0)
                return -1;
            close(p[1]);
            return p[0];
        case TIMERFD: return timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK);
        case PROC: return open("/proc/self/status", O_RDONLY);
        case PTY: return open("/dev/ptmx", O_RDWR | O_NONBLOCK | O_NOCTTY);
        case DIR_: return open("/dev", O_RDONLY | O_DIRECTORY);
        case INOTIFY: return inotify_init1(IN_NONBLOCK);
        case EPOLL: return epoll_create1(0);
    }
    return -1;
}

static void *use(void *arg) {
    unsigned r = (unsigned) (uintptr_t) arg;
    int ep = epoll_create1(0);
    while (!stop) {
        int fd = slot;
        if (fd < 3)
            continue;
        r = r * 1103515245 + 12345;
        char buf[256];
        struct stat st;
        int n;
        switch ((r >> 16) % 11) {
            case 0: case 1: if (read(fd, buf, sizeof(buf)) < 0) {} break;
            case 2: fstat(fd, &st); break;
            case 3: ioctl(fd, FIONREAD, &n); break;
            case 4: lseek(fd, 0, SEEK_CUR); break;
            case 5: if (pread(fd, buf, sizeof(buf), 0) < 0) {} break;
            case 6: { struct pollfd p = {fd, POLLIN, 0}; poll(&p, 1, 0); break; }
            case 7: {
                fd_set set;
                struct timeval tv = {0, 0};
                FD_ZERO(&set);
                if (fd < FD_SETSIZE)
                    FD_SET(fd, &set);
                select(fd + 1, &set, NULL, NULL, &tv);
                break;
            }
            case 8: {
                struct epoll_event e = {.events = EPOLLIN};
                if (epoll_ctl(ep, EPOLL_CTL_ADD, fd, &e) == 0)
                    epoll_ctl(ep, EPOLL_CTL_DEL, fd, &e);
                break;
            }
            case 9: fcntl(fd, F_GETFL); break;
            case 10: {
                void *m = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
                if (m != MAP_FAILED)
                    munmap(m, 4096);
                break;
            }
        }
    }
    close(ep);
    return NULL;
}

static void check_race(int kind, double secs) {
    pthread_t t[4];
    stop = 0;
    slot = -1;
    for (int i = 0; i < 4; i++)
        pthread_create(&t[i], NULL, use, (void *) (uintptr_t) (i * 7919 + 1));
    long rounds = 0;
    for (double end = now() + secs; now() < end; rounds++) {
        int fd = make(kind);
        if (fd < 0) {
            // (No pty to be had is another test's business.)
            if (rounds == 0)
                printf("  %s: cannot be made here (%s)\n", names[kind], strerror(errno));
            break;
        }
        slot = fd;
        for (volatile int i = 0; i < (int) (rounds % 64) * 20; i++)
            ;
        close(fd);
    }
    stop = 1;
    for (int i = 0; i < 4; i++)
        pthread_join(t[i], NULL);
}

// ---- the working directory

static void *use_cwd(void *arg) {
    (void) arg;
    struct stat st;
    char buf[4096];
    while (!stop) {
        // One of the two directories, whichever it is: never an error.
        if (stat(".", &st) < 0 || getcwd(buf, sizeof(buf)) == NULL) {
            printf("FAIL . during a chdir: %s\n", strerror(errno));
            failures++;
            break;
        }
        access("null", R_OK);
    }
    return NULL;
}

static void check_cwd(double secs) {
    pthread_t t[3];
    stop = 0;
    for (int i = 0; i < 3; i++)
        pthread_create(&t[i], NULL, use_cwd, NULL);
    for (double end = now() + secs; now() < end;)
        if (chdir("/dev") < 0 || chdir("/") < 0) {
            printf("FAIL chdir: %s\n", strerror(errno));
            failures++;
            break;
        }
    stop = 1;
    for (int i = 0; i < 3; i++)
        pthread_join(t[i], NULL);
}

int main(void) {
    alarm(120);
    signal(SIGPIPE, SIG_IGN);
    int p[2];
    if (pipe(p) == 0)
        check_blocked("pipe", p[0], p[1]);
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, p) == 0)
        check_blocked("socketpair", p[0], p[1]);
    for (int kind = 0; kind < KINDS; kind++)
        check_race(kind, 0.4);
    check_cwd(0.6);
    if (failures != 0) {
        printf("fd_close_race: FAIL (%d)\n", failures);
        return 1;
    }
    printf("fd_close_race: PASS\n");
    return 0;
}
