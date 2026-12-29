// poll and select, called again and again for the same files, or nearly.
//
// AOK keeps what a call set up to wait for its files and changes only what the
// next call names differently (fs/poll.c, poll_to_wait_for), where it used to
// make it all and throw it away: 100 quiet pipes cost 400 us a wait, and as an
// epoll 15. So what a wait says must never be about the files as an earlier call
// had them: other events, a file closed since, another file with its number.
// Whatever is asked, a call that may wait has to say what one that may not says.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int failures;
#define CHECK(ok, ...) do { \
    if (!(ok)) { failures++; printf("FAIL: "); printf(__VA_ARGS__); printf("\n"); } \
} while (0)

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e6 + t.tv_nsec / 1e3;
}

static unsigned rnd(unsigned *seed, unsigned below) {
    *seed = *seed * 1103515245u + 12345u;
    return (*seed >> 16) % below;
}

// ---- files that change under the calls ----

enum kind { PIPE, STREAM, DGRAM, EVENT, KINDS };
struct file {
    enum kind kind;
    int fd, peer; // peer -1: closed, or an eventfd
};

static void file_open(struct file *f, enum kind kind) {
    int two[2] = {-1, -1};
    f->kind = kind;
    if (kind == PIPE && pipe2(two, O_NONBLOCK) < 0)
        perror("pipe2");
    if ((kind == STREAM || kind == DGRAM) && socketpair(AF_UNIX,
            (kind == STREAM ? SOCK_STREAM : SOCK_DGRAM) | SOCK_NONBLOCK, 0, two) < 0)
        perror("socketpair");
    if (kind == EVENT)
        two[0] = eventfd(0, EFD_NONBLOCK);
    f->fd = two[0];
    f->peer = two[1];
}

static void file_close(struct file *f) {
    close(f->fd);
    if (f->peer >= 0)
        close(f->peer);
}

static void file_tell(struct file *f) {
    uint64_t one = 1;
    ssize_t n = write(f->kind == EVENT ? f->fd : f->peer, &one, sizeof(one));
    (void) n;
}

static void file_empty(struct file *f) {
    char bytes[256];
    while (read(f->fd, bytes, sizeof(bytes)) > 0 && f->kind != EVENT)
        ;
}

struct teller {
    pthread_t thread;
    pthread_mutex_t lock;
    pthread_cond_t cond;
    struct file *file;
    int over;
};

static void *teller(void *arg) {
    struct teller *t = arg;
    pthread_mutex_lock(&t->lock);
    while (!t->over) {
        if (t->file == NULL) {
            pthread_cond_wait(&t->cond, &t->lock);
            continue;
        }
        usleep(150);
        file_tell(t->file);
        t->file = NULL;
        pthread_cond_broadcast(&t->cond);
    }
    pthread_mutex_unlock(&t->lock);
    return NULL;
}

#define FILES 24
#define NAMED 32

static int ask_poll(struct pollfd *p, int n, int ms) {
    return poll(p, n, ms);
}

// The same question of select, answered as poll would.
static int ask_select(struct pollfd *p, int n, int ms) {
    fd_set r, w;
    FD_ZERO(&r);
    FD_ZERO(&w);
    int top = -1;
    for (int i = 0; i < n; i++) {
        p[i].revents = 0;
        if (p[i].events & POLLIN)
            FD_SET(p[i].fd, &r);
        if (p[i].events & POLLOUT)
            FD_SET(p[i].fd, &w);
        if (p[i].events != 0 && p[i].fd > top)
            top = p[i].fd;
    }
    struct timeval t = {ms / 1000, ms % 1000 * 1000};
    int res = select(top + 1, &r, &w, NULL, &t);
    for (int i = 0; i < n && res > 0; i++) {
        if ((p[i].events & POLLIN) && FD_ISSET(p[i].fd, &r))
            p[i].revents |= POLLIN;
        if ((p[i].events & POLLOUT) && FD_ISSET(p[i].fd, &w))
            p[i].revents |= POLLOUT;
    }
    return res;
}

static void changing(unsigned seed, int rounds) {
    struct file files[FILES];
    for (int i = 0; i < FILES; i++)
        file_open(&files[i], i % KINDS);
    struct teller t = {.lock = PTHREAD_MUTEX_INITIALIZER, .cond = PTHREAD_COND_INITIALIZER};
    pthread_create(&t.thread, NULL, teller, &t);

    struct pollfd named[NAMED];
    int count = 0, woken = 0, told = 0, wrong = 0, late = 0;
    for (int round = 0; round < rounds; round++) {
        // Something happens to a file or two...
        for (unsigned k = rnd(&seed, 3); k > 0; k--) {
            struct file *f = &files[rnd(&seed, FILES)];
            int was = f->fd;
            switch (rnd(&seed, 8)) {
            case 0: // another file, by the same number as often as not
                file_close(f);
                file_open(f, rnd(&seed, KINDS));
                for (int i = 0; i < count; i++)
                    if (named[i].fd == was)
                        named[i].fd = f->fd;
                break;
            case 1:
                if (f->peer >= 0 && f->kind != EVENT)
                    close(f->peer), f->peer = -1;
                break;
            case 2:
                if (f->peer >= 0 && f->kind == STREAM)
                    shutdown(f->peer, SHUT_WR);
                break;
            case 3: case 4:
                if (f->peer >= 0 || f->kind == EVENT)
                    file_tell(f);
                break;
            default:
                file_empty(f);
            }
        }
        // ...and the next call names the same files, or one more, one fewer, one
        // for other events, one twice, or quite others.
        unsigned change = rnd(&seed, 12);
        if (count == 0 || change == 0) {
            count = rnd(&seed, 4) == 0 ? rnd(&seed, 3) : 1 + rnd(&seed, NAMED);
            for (int i = 0; i < count; i++)
                named[i] = (struct pollfd) {files[rnd(&seed, FILES)].fd, POLLIN, 0};
        } else if (change == 1 && count < NAMED) {
            named[count++] = (struct pollfd) {files[rnd(&seed, FILES)].fd, POLLIN, 0};
        } else if (change == 2) {
            named[rnd(&seed, count)] = named[count - 1];
            count--;
        } else if (change == 3) {
            static const short asked[] = {POLLIN, POLLIN, 0, POLLIN | POLLPRI, POLLOUT};
            named[rnd(&seed, count)].events = asked[rnd(&seed, 5)];
        }
        // Mostly quiet, or nothing ever waits.
        if (rnd(&seed, 4) != 0) {
            for (int i = 0; i < count; i++)
                for (int j = 0; j < FILES; j++)
                    if (files[j].fd == named[i].fd) {
                        file_empty(&files[j]);
                        if (files[j].peer < 0 && files[j].kind != EVENT) {
                            int was = files[j].fd;
                            file_close(&files[j]);
                            file_open(&files[j], files[j].kind);
                            for (int k = 0; k < count; k++)
                                if (named[k].fd == was)
                                    named[k].fd = files[j].fd;
                        }
                    }
        }

        int (*ask)(struct pollfd *, int, int) = rnd(&seed, 3) == 0 ? ask_select : ask_poll;
        struct pollfd looked[NAMED], waited[NAMED];
        memcpy(looked, named, sizeof(named));
        memcpy(waited, named, sizeof(named));
        int found = ask(looked, count, 0);
        // One that has something to wait for is told of it by another thread.
        struct file *will = NULL;
        if (found == 0 && count > 0 && rnd(&seed, 2) == 0) {
            struct pollfd *p = &named[rnd(&seed, count)];
            for (int j = 0; j < FILES; j++)
                if (files[j].fd == p->fd && (p->events & POLLIN) && (files[j].peer >= 0 || files[j].kind == EVENT))
                    will = &files[j];
        }
        if (will != NULL) {
            pthread_mutex_lock(&t.lock);
            t.file = will;
            pthread_cond_broadcast(&t.cond);
            pthread_mutex_unlock(&t.lock);
        }
        double start = now();
        int got = ask(waited, count, will != NULL ? 5000 : rnd(&seed, 2));
        double took = now() - start;
        if (will != NULL) {
            told++;
            woken += got > 0;
            late += took > 500000;
            pthread_mutex_lock(&t.lock);
            while (t.file != NULL)
                pthread_cond_wait(&t.cond, &t.lock);
            pthread_mutex_unlock(&t.lock);
            memcpy(looked, named, sizeof(named));
            found = ask(looked, count, 0);
        }
        // A file named twice can be told of after the wait has looked at its first
        // entry and before its second, and then only the second says so (Linux's
        // do_poll goes round them the same way): one of them has to.
        if (will != NULL)
            for (int i = 0; i < count; i++)
                for (int j = 0; j < count && waited[i].revents == 0; j++)
                    if (named[j].fd == named[i].fd && named[j].events == named[i].events && waited[j].revents != 0) {
                        waited[i].revents = waited[j].revents;
                        got++;
                    }
        int same = got == found;
        for (int i = 0; i < count; i++)
            same = same && looked[i].revents == waited[i].revents;
        if (!same && wrong++ < 3) {
            printf("round %d, %s of %d, %s: a look says %d, a wait %d:", round,
                    ask == ask_poll ? "poll" : "select", count, will ? "told" : "not told", found, got);
            for (int i = 0; i < count; i++)
                if (looked[i].revents != waited[i].revents)
                    printf(" [%d] fd %d asked %#x: %#x, %#x", i, named[i].fd, named[i].events,
                            looked[i].revents, waited[i].revents);
            printf("\n");
        }
    }
    pthread_mutex_lock(&t.lock);
    t.over = 1;
    pthread_cond_broadcast(&t.cond);
    pthread_mutex_unlock(&t.lock);
    pthread_join(t.thread, NULL);
    for (int i = 0; i < FILES; i++)
        file_close(&files[i]);
    CHECK(wrong == 0, "seed %u: %d of %d waits said something else than a look", seed, wrong, rounds);
    CHECK(told > rounds / 20, "seed %u: only %d waits were woken by another thread", seed, told);
    CHECK(woken == told, "seed %u: %d of %d waits heard of what they waited for", seed, woken, told);
    CHECK(late <= told / 50, "seed %u: %d of %d waits heard of it late", seed, late, told);
}

// ---- a state that lasts is said every time ----

static void lasting(void) {
    for (int extra = 0; extra <= 8; extra += 8) {
        struct pollfd p[16];
        int others[8][2], ended[2], half[2];
        for (int i = 0; i < extra; i++) {
            if (pipe(others[i]) < 0)
                perror("pipe");
            p[i] = (struct pollfd) {others[i][0], POLLIN, 0};
        }
        if (pipe(ended) < 0 || socketpair(AF_UNIX, SOCK_STREAM, 0, half) < 0)
            perror("pipe or socketpair");
        // Quiet first, so that the wait is ready before the end is.
        p[extra] = (struct pollfd) {ended[0], 0, 0};
        CHECK(poll(p, extra + 1, 1) == 0, "a quiet pipe is ready");
        close(ended[1]);
        for (int i = 0; i < 4; i++)
            CHECK(poll(p, extra + 1, 1000) == 1 && p[extra].revents == POLLHUP,
                    "%d others, call %d: a pipe with no writer says %#x", extra, i, p[extra].revents);
        p[extra] = (struct pollfd) {half[0], POLLIN, 0};
        CHECK(poll(p, extra + 1, 1) == 0, "a quiet socket is ready");
        shutdown(half[1], SHUT_WR);
        for (int i = 0; i < 4; i++)
            CHECK(poll(p, extra + 1, 1000) == 1 && p[extra].revents == POLLIN,
                    "%d others, call %d: a socket at its end says %#x", extra, i, p[extra].revents);
        close(ended[0]);
        close(half[0]);
        close(half[1]);
        for (int i = 0; i < extra; i++)
            close(others[i][0]), close(others[i][1]);
    }
}

// ---- signals, and the process that comes of a fork ----

static volatile sig_atomic_t alarms;
static void on_alarm(int sig) {
    (void) sig;
    alarms++;
}

static void interrupted(void) {
    struct sigaction sa = {.sa_handler = on_alarm};
    sigaction(SIGALRM, &sa, NULL);
    int fds[2];
    if (pipe(fds) < 0)
        perror("pipe");
    struct pollfd p = {fds[0], POLLIN, 0};
    for (int i = 0; i < 20; i++) {
        struct itimerval soon = {.it_value = {0, 2000}};
        int before = alarms;
        setitimer(ITIMER_REAL, &soon, NULL);
        int res = poll(&p, 1, 3000);
        CHECK(res == -1 && errno == EINTR && alarms == before + 1, "a signal: poll says %d, %d signals", res,
                alarms - before);
        // What woke that one is not the next one's.
        double start = now();
        res = poll(&p, 1, 3);
        CHECK(res == 0 && now() - start >= 2900, "after a signal: poll says %d in %.0f us", res, now() - start);
    }
    // A child waits for the same files, at the same time.
    int back[2];
    if (pipe(back) < 0)
        perror("pipe");
    pid_t child = fork();
    if (child == 0) {
        char c = 'c';
        int ok = poll(&p, 1, 5000) == 1 && read(fds[0], &c, 1) == 1 && write(back[1], &c, 1) == 1;
        _exit(ok ? 0 : 1);
    }
    struct pollfd b = {back[0], POLLIN, 0};
    CHECK(poll(&b, 1, 5) == 0, "the child has answered already");
    if (write(fds[1], "x", 1) != 1)
        perror("write");
    CHECK(poll(&b, 1, 5000) == 1, "the child did not hear");
    int status = 0;
    waitpid(child, &status, 0);
    CHECK(status == 0, "the child ended with %#x", status);
    close(back[0]), close(back[1]), close(fds[0]), close(fds[1]);
}

// ---- what a wait for many files costs ----

static int ping[2], pong[2];
static void *ponger(void *arg) {
    char c;
    while (read(ping[0], &c, 1) == 1) {
        usleep(100);
        if (write(pong[1], &c, 1) != 1)
            break;
    }
    return arg;
}

static double cpu(void) {
    struct rusage r;
    getrusage(RUSAGE_THREAD, &r);
    return (r.ru_utime.tv_sec + r.ru_stime.tv_sec) * 1e6 + r.ru_utime.tv_usec + r.ru_stime.tv_usec;
}

static void many(void) {
    enum { MANY = 100, WAITS = 100 };
    int quiet[MANY][2];
    struct pollfd p[MANY];
    int ep = epoll_create1(0);
    pthread_t thread;
    if (pipe(ping) < 0 || pipe(pong) < 0)
        perror("pipe");
    pthread_create(&thread, NULL, ponger, NULL);
    for (int i = 0; i < MANY; i++) {
        if (pipe(quiet[i]) < 0)
            perror("pipe");
        p[i] = (struct pollfd) {i == 0 ? pong[0] : quiet[i][0], POLLIN, 0};
        struct epoll_event e = {.events = EPOLLIN};
        epoll_ctl(ep, EPOLL_CTL_ADD, p[i].fd, &e);
    }
    double best[2] = {1e9, 1e9};
    for (int run = 0; run < 10; run++) {
        int with_poll = run % 2;
        double start = cpu();
        for (int i = 0; i < WAITS; i++) {
            char c = 'p';
            struct epoll_event e;
            if (write(ping[1], &c, 1) != 1)
                perror("write");
            CHECK((with_poll ? poll(p, MANY, 5000) : epoll_wait(ep, &e, 1, 5000)) == 1, "no answer");
            if (read(pong[0], &c, 1) != 1)
                perror("read");
        }
        double one = (cpu() - start) / WAITS;
        if (one < best[with_poll])
            best[with_poll] = one;
    }
    printf("a wait for one of %d files: %.0f us of CPU with poll, %.0f with epoll_wait\n", MANY, best[1], best[0]);
    // Linux takes 5 times as long: it looks at each. AOK took 25.
    CHECK(best[1] < best[0] * 12, "poll of %d files costs %.0f times an epoll_wait", MANY, best[1] / best[0]);
    close(ping[1]);
    pthread_join(thread, NULL);
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    alarm(100);
    int rounds = argc > 1 ? atoi(argv[1]) : 3000;
    for (unsigned seed = 1; seed <= 3; seed++)
        changing(argc > 2 ? (unsigned) atoi(argv[2]) + seed : seed, rounds);
    lasting();
    alarm(0);
    interrupted();
    alarm(60);
    many();
    printf(failures ? "poll_same_files: FAIL (%d)\n" : "poll_same_files: PASS\n", failures);
    return failures != 0;
}
