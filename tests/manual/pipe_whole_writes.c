// What a pipe and a FIFO promise a writer: a write of up to 4096 bytes goes in
// whole or not at all, whoever else is writing; one that waits writes all it was
// given, however much; every pipe holds 64 KiB, however many are full, and more if
// told to; there is room, says poll, once there is a page of it; and opened again
// through /proc/self/fd, a pipe gives a description of its own.
//
// AOK handed the guest the host's pipes until 2026-12-28. Darwin's split a write
// of more than 512 bytes, and a blocking write came back having written part.
//
// Measured on Linux 6.12.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;
static bool named;
#define FAIL(...) (failures++, printf("FAIL " __VA_ARGS__), printf("\n"))
#define CHECK(what, got, want) do { \
        long got_ = (long) (got), want_ = (long) (want); \
        if (got_ != want_) \
            FAIL("%s, %s: %ld, not %ld", KIND, what, got_, want_); \
    } while (0)
#define KIND (named ? "FIFO" : "pipe")
static char fifo[100];

static void make(int p[2]) {
    if (!named) {
        if (pipe(p) != 0) {
            FAIL("pipe: %s", strerror(errno));
            exit(1);
        }
        return;
    }
    snprintf(fifo, sizeof(fifo), "/tmp/pipe_whole_writes.%d", (int) getpid());
    unlink(fifo);
    if (mkfifo(fifo, 0600) != 0 || (p[0] = open(fifo, O_RDONLY | O_NONBLOCK)) < 0 ||
            (p[1] = open(fifo, O_WRONLY)) < 0) {
        FAIL("%s: %s", fifo, strerror(errno));
        exit(1);
    }
    fcntl(p[0], F_SETFL, 0);
    unlink(fifo);
}
static void done(int p[2]) {
    close(p[0]);
    close(p[1]);
}

static bool read_all(int fd, char *buf, size_t size) {
    for (size_t got = 0; got < size; ) {
        ssize_t n = read(fd, buf + got, size - got);
        if (n <= 0)
            return false;
        got += (size_t) n;
    }
    return true;
}

// Four writers, one reader: every block is one writer's from end to end.
static void whole(size_t size, bool nonblock) {
    int p[2];
    make(p);
    if (nonblock)
        fcntl(p[1], F_SETFL, O_NONBLOCK);
    for (int w = 0; w < 4; w++) {
        if (fork() == 0) {
            char block[4096];
            memset(block, 'a' + w, sizeof(block));
            for (int i = 0; i < 150; ) {
                ssize_t n = write(p[1], block, size);
                if (n == (ssize_t) size)
                    i++;
                else if (n < 0 && errno == EAGAIN)
                    usleep(100);
                else
                    _exit(1);
            }
            _exit(0);
        }
    }
    close(p[1]);
    char block[4096];
    int blocks = 0, mixed = 0;
    while (read_all(p[0], block, size)) {
        for (size_t i = 1; i < size; i++)
            if (block[i] != block[0]) {
                mixed++;
                break;
            }
        // Let it fill up now and then, so that there is part of the room.
        if (++blocks % 64 == 0)
            usleep(500);
    }
    int split = 0;
    for (int w = 0, status; w < 4; w++)
        split += wait(&status) > 0 && status != 0;
    close(p[0]);
    if (blocks != 600 || mixed != 0 || split != 0)
        FAIL("%s, %swrites of %zu: %d blocks of 600, %d of them mixed, %d writers came up short", KIND,
             nonblock ? "O_NONBLOCK " : "", size, blocks, mixed, split);
}

// A write that waits is over once everything is written.
static void complete(size_t size) {
    int p[2];
    make(p);
    char *out = malloc(size), *in = malloc(size);
    for (size_t i = 0; i < size; i++)
        out[i] = (char) (i * 7 + i / 4096);
    pid_t pid = fork();
    if (pid == 0) {
        close(p[0]);
        for (int i = 0; i < 20; i++)
            if (write(p[1], out, size) != (ssize_t) size)
                _exit(1);
        _exit(0);
    }
    close(p[1]);
    for (int i = 0; i < 20; i++) {
        if (!read_all(p[0], in, size) || memcmp(in, out, size) != 0) {
            FAIL("%s, write %d of %zu bytes was read as something else", KIND, i, size);
            break;
        }
    }
    close(p[0]);
    int status = -1;
    waitpid(pid, &status, 0);
    if (status != 0)
        FAIL("%s, a blocking write of %zu bytes came up short", KIND, size);
    free(in);
    free(out);
}

static size_t fill(int fd, size_t each) {
    static char zeros[1 << 20];
    size_t held = 0;
    ssize_t n;
    fcntl(fd, F_SETFL, O_NONBLOCK);
    while ((n = write(fd, zeros, each)) > 0)
        held += (size_t) n;
    return held;
}

// (More than macOS has memory for in pipes of its own.)
static void many(void) {
    enum { PIPES = 400 };
    static int p[PIPES][2];
    int n, less = 0;
    for (n = 0; n < PIPES && pipe(p[n]) == 0; n++)
        less += fill(p[n][1], 4096) != 65536;
    if (less != 0)
        FAIL("%d of %d full pipes held less than 65536 bytes", less, n);
    while (n-- > 0)
        done(p[n]);
}

static void sizes(void) {
    int p[2], queued = 0;
    make(p);
    CHECK("its size", fcntl(p[0], F_GETPIPE_SZ), 65536);
    CHECK("made 1 MiB", fcntl(p[1], F_SETPIPE_SZ, 1 << 20), 1 << 20);
    CHECK("which the other end says too", fcntl(p[0], F_GETPIPE_SZ), 1 << 20);
    CHECK("and it holds", fill(p[1], 65536), 1 << 20);
    ioctl(p[0], FIONREAD, &queued);
    CHECK("FIONREAD", queued, 1 << 20);
    CHECK("made less than what is in it", fcntl(p[1], F_SETPIPE_SZ, 65536) < 0 ? errno : 0, EBUSY);
    char *buf = malloc(1 << 20);
    read_all(p[0], buf, (1 << 20) - 5000);
    CHECK("made 8192 with 5000 in it", fcntl(p[1], F_SETPIPE_SZ, 5000), 8192);
    CHECK("which are there", read(p[0], buf, 1 << 20), 5000);
    CHECK("made as small as can be", fcntl(p[1], F_SETPIPE_SZ, 1), 4096);
    CHECK("and it holds", fill(p[1], 4096), 4096);
    free(buf);
    done(p);
}

static int ready(int fd, short events) {
    struct pollfd at = {.fd = fd, .events = events};
    return poll(&at, 1, 0) == 1 ? at.revents : 0;
}

static void room(void) {
    int p[2], ep = epoll_create1(0);
    char buf[8192];
    make(p);
    struct epoll_event event = {.events = EPOLLOUT | EPOLLET};
    epoll_ctl(ep, EPOLL_CTL_ADD, p[1], &event);
    CHECK("reading the write end", read(p[1], buf, 1) < 0 ? errno : 0, EBADF);
    CHECK("writing the read end", write(p[0], buf, 1) < 0 ? errno : 0, EBADF);
    CHECK("writable", epoll_wait(ep, &event, 1, 0), 1);
    CHECK("filled", fill(p[1], 4096), 65536);
    CHECK("full", ready(p[1], POLLOUT), 0);
    CHECK("full, epoll", epoll_wait(ep, &event, 1, 0), 0);
    read_all(p[0], buf, 100);
    CHECK("100 bytes of room", ready(p[1], POLLOUT), 0);
    CHECK("too little for 4096", write(p[1], buf, 4096) < 0 ? errno : 0, EAGAIN);
    CHECK("too little for more", write(p[1], buf, 8192) < 0 ? errno : 0, EAGAIN);
    read_all(p[0], buf, 3996);
    CHECK("a page of room", ready(p[1], POLLOUT), POLLOUT);
    CHECK("a page of room, epoll", epoll_wait(ep, &event, 1, 0), 1);
    CHECK("part of a longer write", write(p[1], buf, 8192), 4096);
    close(ep);
    done(p);
}

static volatile sig_atomic_t signals;
static void on_signal(int sig) {
    (void) sig;
    signals++;
}

// What was written before a signal, or before the last reader went, is said.
static void cut_short(void) {
    int p[2];
    static char buf[200000];
    make(p);
    struct sigaction act = {.sa_handler = on_signal};
    sigaction(SIGALRM, &act, NULL);
    struct itimerval soon = {.it_value = {.tv_usec = 50000}};
    setitimer(ITIMER_REAL, &soon, NULL);
    CHECK("a signal once it is full", write(p[1], buf, sizeof(buf)), 65536);
    setitimer(ITIMER_REAL, &soon, NULL);
    CHECK("a signal before anything is written", write(p[1], buf, sizeof(buf)) < 0 ? errno : 0, EINTR);
    done(p);

    make(p);
    sigaction(SIGPIPE, &act, NULL);
    signals = 0;
    pid_t pid = fork();
    if (pid == 0) {
        close(p[1]);
        usleep(50000);
        _exit(0);
    }
    close(p[0]);
    CHECK("the reader gone meanwhile", write(p[1], buf, sizeof(buf)), 65536);
    CHECK("SIGPIPE for that too", signals, 1);
    CHECK("and then", write(p[1], buf, 1) < 0 ? errno : 0, EPIPE);
    CHECK("and SIGPIPE", signals, 2);
    CHECK("which poll says", ready(p[1], 0), POLLERR);
    waitpid(pid, NULL, 0);
    close(p[1]);
    signal(SIGPIPE, SIG_DFL);
}

// One through /proc/self/fd (which /dev/stdin and /dev/stderr are).
static void reopened(void) {
    int p[2];
    char path[64], buf[16];
    make(p);
    snprintf(path, sizeof(path), "/proc/self/fd/%d", p[0]);
    int r = open(path, O_RDONLY | O_NONBLOCK), w = open(path, O_WRONLY);
    CHECK("opened to read", r >= 0, 1);
    CHECK("and, of the same end, to write", w >= 0, 1);
    CHECK("O_NONBLOCK is its own", fcntl(p[0], F_GETFL) & O_NONBLOCK, 0);
    struct stat a, b;
    fstat(p[0], &a);
    fstat(w, &b);
    CHECK("the same pipe", a.st_ino == b.st_ino && a.st_dev == b.st_dev, 1);
    CHECK("empty", read(r, buf, sizeof(buf)) < 0 ? errno : 0, EAGAIN);
    CHECK("written there", write(w, "12", 2), 2);
    CHECK("read here", read(p[0], buf, 1), 1);
    CHECK("and the rest", read(r, buf, sizeof(buf)), 1);
    close(p[1]);
    CHECK("with a writer left", ready(r, POLLIN), 0);
    close(w);
    CHECK("with none", ready(r, POLLIN), POLLHUP);
    CHECK("the end", read(r, buf, sizeof(buf)), 0);
    close(p[0]);
    close(r);
}

int main(void) {
    setbuf(stdout, NULL);
    static const size_t blocks[] = {500, 513, 1000, 3000, 4096}, writes[] = {600, 5000, 65537, 300000};
    for (int i = 0; i < 2; i++) {
        named = i == 1;
        for (size_t j = 0; j < sizeof(blocks) / sizeof(*blocks); j++) {
            whole(blocks[j], false);
            whole(blocks[j], true);
        }
        for (size_t j = 0; j < sizeof(writes) / sizeof(*writes); j++)
            complete(writes[j]);
        sizes();
        room();
        cut_short();
        reopened();
    }
    named = false;
    many();
    printf("pipe_whole_writes: %s\n", failures ? "FAIL" : "PASS");
    return failures != 0;
}
