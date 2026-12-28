/* O_NONBLOCK turned on and off by one thread while another reads or writes the
 * same pipe or socket: the call waits or says EAGAIN by the flag as it was, and
 * whichever it does, a signal still ends it.
 *
 * AOK keeps the host's descriptor non-blocking, so that no call of the guest's
 * sleeps in the host where a signal cannot reach it. Clearing the guest's flag
 * cleared the host's as well, and a read that had just seen it there slept in
 * the host, deaf to a signal that had come in between.
 *
 * And the plain rules, for a pipe, a FIFO, a stream and a datagram pair and TCP:
 * with the flag an empty one says EAGAIN and a full one too, without it both
 * wait, F_GETFL says what was set and nothing else, a flag set through one
 * descriptor is there through its dup and across fork, and FIONBIO is the same
 * flag. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int failures;
#define CHECK(cond, ...) do { if (!(cond)) { failures++; printf("FAIL: " __VA_ARGS__); printf("\n"); } } while (0)

static const char *names[] = {"pipe", "fifo", "unix stream", "unix datagram", "tcp"};
#define KINDS 5

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

/* end[0] reads what end[1] writes. */
static int make(int kind, int end[2]) {
    if (kind == 0)
        return pipe(end);
    if (kind == 1) {
        char dir[] = "/tmp/nonblock_flips.XXXXXX", path[64];
        if (mkdtemp(dir) == NULL)
            return -1;
        snprintf(path, sizeof(path), "%s/fifo", dir);
        if (mkfifo(path, 0600) < 0)
            return -1;
        int both = open(path, O_RDWR);
        end[0] = open(path, O_RDONLY);
        end[1] = open(path, O_WRONLY);
        close(both);
        unlink(path);
        rmdir(dir);
        return end[0] < 0 || end[1] < 0 ? -1 : 0;
    }
    if (kind == 2 || kind == 3)
        return socketpair(AF_UNIX, kind == 2 ? SOCK_STREAM : SOCK_DGRAM, 0, end);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof(a);
    int l = socket(AF_INET, SOCK_STREAM, 0);
    if (l < 0 || bind(l, (void *) &a, sizeof(a)) < 0 || listen(l, 1) < 0 || getsockname(l, (void *) &a, &len) < 0)
        return -1;
    end[1] = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(end[1], (void *) &a, sizeof(a)) < 0)
        return -1;
    end[0] = accept(l, NULL, NULL);
    close(l);
    return end[0] < 0 ? -1 : 0;
}

static void on_alarm(int sig) { (void) sig; }

static void set(int fd, int on) {
    int fl = fcntl(fd, F_GETFL);
    fcntl(fd, F_SETFL, on ? fl | O_NONBLOCK : fl & ~O_NONBLOCK);
}

/* A call that must wait: an alarm ends it, and after about as long as that. */
static void must_wait(int kind, const char *what, int fd, int writes) {
    char buf[4096] = {0};
    struct sigaction sa = {.sa_handler = on_alarm}, old;
    sigaction(SIGALRM, &sa, &old);
    struct timespec quarter = {0, 60000000};
    timer_t t;
    struct sigevent ev = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGALRM};
    timer_create(CLOCK_MONOTONIC, &ev, &t);
    /* again and again, in case one comes before the call is waiting */
    struct itimerspec its = {.it_value = quarter, .it_interval = quarter};
    double began = now();
    timer_settime(t, 0, &its, NULL);
    ssize_t n = writes ? write(fd, buf, sizeof(buf)) : read(fd, buf, sizeof(buf));
    int err = errno;
    double took = now() - began;
    timer_delete(t);
    CHECK(n == -1 && err == EINTR && took > 0.04, "%s: %s without O_NONBLOCK: %zd errno %d after %.3f s, not a wait that a signal ended",
          names[kind], what, n, err, took);
    sigaction(SIGALRM, &old, NULL);
}

static void rules(int kind) {
    int end[2];
    char buf[4096] = {0};
    if (make(kind, end) < 0) {
        CHECK(0, "%s: could not be made: %d", names[kind], errno);
        return;
    }
    for (int i = 0; i < 2; i++) {
        int mode = kind < 2 ? (i ? O_WRONLY : O_RDONLY) : O_RDWR;
        int fl = fcntl(end[i], F_GETFL);
        CHECK((fl & (O_ACCMODE | O_NONBLOCK | O_APPEND)) == mode, "%s end %d: flags %#o at first", names[kind], i, fl);
    }
    must_wait(kind, "a read of nothing", end[0], 0);
    int fl = fcntl(end[0], F_GETFL);
    CHECK(!(fl & O_NONBLOCK), "%s: a read that waited left O_NONBLOCK on (%#o)", names[kind], fl);

    /* on, through a dup, and seen by a child */
    int copy = dup(end[0]);
    set(copy, 1);
    fl = fcntl(end[0], F_GETFL);
    CHECK(fl & O_NONBLOCK, "%s: set through a dup and not there: %#o", names[kind], fl);
    ssize_t n = read(end[0], buf, sizeof(buf));
    CHECK(n == -1 && errno == EAGAIN, "%s: a read of nothing with O_NONBLOCK: %zd errno %d", names[kind], n, errno);
    pid_t pid = fork();
    if (pid == 0) {
        n = read(end[0], buf, sizeof(buf));
        int bad = !(n == -1 && errno == EAGAIN);
        set(end[0], 0);
        _exit(bad);
    }
    int status = -1;
    waitpid(pid, &status, 0);
    CHECK(status == 0, "%s: a child's read with the flag: %#x", names[kind], status);
    fl = fcntl(copy, F_GETFL);
    CHECK(!(fl & O_NONBLOCK), "%s: a child took the flag off, and it is there: %#o", names[kind], fl);
    must_wait(kind, "a read of nothing, the flag taken off by a child", end[0], 0);
    int on = 1;
    ioctl(end[0], FIONBIO, &on);
    fl = fcntl(end[0], F_GETFL);
    n = read(end[0], buf, sizeof(buf));
    CHECK((fl & O_NONBLOCK) && n == -1 && errno == EAGAIN, "%s: FIONBIO on: flags %#o, read %zd errno %d", names[kind], fl, n, errno);
    on = 0;
    ioctl(end[0], FIONBIO, &on);
    must_wait(kind, "a read of nothing after FIONBIO off", end[0], 0);

    /* full */
    set(end[1], 1);
    long wrote = 0;
    while ((n = write(end[1], buf, sizeof(buf))) > 0)
        wrote += n;
    CHECK(n == -1 && errno == EAGAIN && wrote > 0, "%s: full with O_NONBLOCK: %zd errno %d after %ld", names[kind], n, errno, wrote);
    set(end[1], 0);
    if (kind != 4) /* TCP moves what it holds along, and has room again */
        must_wait(kind, "a write with no room", end[1], 1);
    /* and none of it is lost */
    set(end[0], 1);
    long got = 0;
    for (double limit = now() + 5; got < wrote && now() < limit;) {
        n = read(end[0], buf, sizeof(buf));
        if (n > 0)
            got += n;
        else if (n == 0 || errno != EAGAIN)
            break;
    }
    CHECK(got == wrote, "%s: %ld bytes written, %ld read", names[kind], wrote, got);
    close(copy);
    close(end[0]);
    close(end[1]);
}

/* One end is called without a pause, by a thread, and the flag is taken off
 * through a dup, so that the call it comes to waits, or one already begun goes
 * on by the flag it saw. Then one signal, and only one, whose handler puts the
 * flag back: wherever it finds the thread, the handler runs and the calls go
 * on. */
struct flip {
    int fd, writes;
    atomic_int stop, broken;
    atomic_long calls;
};
static int flip_copy;
static atomic_long handled;

static void on_usr2(int sig) {
    (void) sig;
    int err = errno;
    set(flip_copy, 1);
    atomic_fetch_add(&handled, 1);
    errno = err;
}

static void *caller(void *arg) {
    struct flip *f = arg;
    char buf[512] = {0};
    while (!atomic_load(&f->stop)) {
        ssize_t n = f->writes ? write(f->fd, buf, sizeof(buf)) : read(f->fd, buf, sizeof(buf));
        if (n != -1 || (errno != EAGAIN && errno != EINTR)) {
            atomic_store(&f->broken, n == -1 ? errno : -1);
            break;
        }
        atomic_fetch_add(&f->calls, 1);
    }
    return NULL;
}

static int more(atomic_long *what, long than) {
    double limit = now() + 5;
    while (atomic_load(what) <= than) {
        if (now() > limit)
            return 0;
        sched_yield();
    }
    return 1;
}

static void flips(int kind, int writes, int rounds) {
    int end[2];
    if (make(kind, end) < 0)
        return;
    struct flip f = {.fd = end[writes], .writes = writes};
    flip_copy = dup(f.fd);
    set(flip_copy, 1);
    if (writes) {
        char buf[512] = {0};
        while (write(f.fd, buf, sizeof(buf)) > 0)
            ;
    }
    pthread_t t;
    pthread_create(&t, NULL, caller, &f);
    unsigned seed = 7;
    int stuck = 0;
    for (int r = 0; r < rounds && !stuck && !atomic_load(&f.broken); r++) {
        long calls = atomic_load(&f.calls), before = atomic_load(&handled);
        more(&f.calls, calls + 1);
        for (volatile unsigned i = rand_r(&seed) % 400; i > 0; i--)
            ;
        set(flip_copy, 0);
        for (volatile unsigned i = rand_r(&seed) % 2000; i > 0; i--)
            ;
        pthread_kill(t, SIGUSR2);
        stuck = !more(&handled, before);
    }
    CHECK(!stuck, "%s: a %s that began as the flag was taken off is not ended by a signal", names[kind], writes ? "write" : "read");
    CHECK(!atomic_load(&f.broken), "%s: a %s with nothing to do: %d", names[kind], writes ? "write" : "read", atomic_load(&f.broken));
    atomic_store(&f.stop, 1);
    if (stuck) { /* let it go, or nothing can end this process */
        char buf[65536] = {0};
        ssize_t n = writes ? read(end[0], buf, sizeof(buf)) : write(end[1], buf, 1);
        (void) n;
    }
    pthread_join(t, NULL);
    close(flip_copy);
    close(end[0]);
    close(end[1]);
}

int main(int argc, char **argv) {
    int rounds = argc > 1 ? atoi(argv[1]) : 1500;
    struct sigaction sa = {.sa_handler = on_usr2};
    sigaction(SIGUSR2, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);
    for (int kind = 0; kind < KINDS; kind++)
        rules(kind);
    int nl = socket(AF_NETLINK, SOCK_RAW, 0), fl = fcntl(nl, F_GETFL);
    CHECK(nl < 0 || fl == O_RDWR, "a netlink socket's flags: %#o", fl);
    close(nl);
    for (int kind = 0; kind < KINDS; kind++) {
        flips(kind, 0, rounds);
        if (kind != 4)
            flips(kind, 1, rounds);
    }
    printf("nonblock_flips: %s\n", failures ? "FAIL" : "PASS");
    return failures != 0;
}
