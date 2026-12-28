// What several threads use at once and only one of them may change at a time:
// the position of an open file, its flags, the lines of a /proc file and the
// records of /dev/kmsg, the process's limits, a timer being deleted, a signalfd
// being given another mask, and the working directory while a thread forks.
//
// Each of these was looked at and then changed without anything held between
// the two. Two threads reading one unlinked file were given the same bytes; one
// thread's FIONBIO put back the O_APPEND another had just taken off; a timer's
// signal arrived after timer_delete had returned, as the next timer's if one had
// been made in its place; and a reader waiting on a signalfd was not told that
// the mask it waits with had changed.
//
// Passes on Linux 6.12.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define THREADS 4

static int failures;
static char dir[64];

#define FAIL(...) do { failures++; printf("FAIL " __VA_ARGS__); printf("\n"); } while (0)

// ---- rounds: `before` once, `body` on every thread at the same time, `after` once
static pthread_barrier_t barrier;
static void (*before)(void), (*body)(int me), (*after)(void);
static int rounds;
static long result[THREADS];
static atomic_long wrong;
static char why[160];

#define WRONG(...) do { if (atomic_fetch_add(&wrong, 1) == 0) snprintf(why, sizeof(why), __VA_ARGS__); } while (0)

static void *round_thread(void *arg) {
    int me = (int) (intptr_t) arg;
    for (int r = 0; r < rounds; r++) {
        if (pthread_barrier_wait(&barrier) == PTHREAD_BARRIER_SERIAL_THREAD)
            before();
        pthread_barrier_wait(&barrier);
        body(me);
        if (pthread_barrier_wait(&barrier) == PTHREAD_BARRIER_SERIAL_THREAD)
            after();
    }
    return NULL;
}

static void run(const char *name, int n, void (*b)(void), void (*work)(int), void (*a)(void)) {
    before = b;
    body = work;
    after = a;
    rounds = n;
    atomic_store(&wrong, 0);
    pthread_t threads[THREADS];
    for (intptr_t i = 0; i < THREADS; i++)
        pthread_create(&threads[i], NULL, round_thread, (void *) i);
    for (int i = 0; i < THREADS; i++)
        pthread_join(threads[i], NULL);
    if (wrong != 0)
        FAIL("%s: %ld times in %d rounds: %s", name, (long) wrong, n, why);
}

// ---- the position of an open file
enum kind {ON_DISK, IN_MEMORY, NO_NAME} kind;
static const char *const kind_name[] = {"a file", "a file in /dev/shm", "an unlinked file opened again"};
static int fd;
#define RECORDS 64
static atomic_int seen[4096];

static int open_kind(void) {
    char path[100], again[64];
    snprintf(path, sizeof(path), "%s/%d", kind == IN_MEMORY ? "/dev/shm" : dir, getpid());
    int f = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    unlink(path);
    if (kind != NO_NAME)
        return f;
    snprintf(again, sizeof(again), "/proc/self/fd/%d", f);
    int g = open(again, O_RDWR);
    close(f);
    return g;
}

static void records_made(void) {
    fd = open_kind();
    for (uint32_t i = 0; i < RECORDS; i++) {
        seen[i] = 0;
        if (write(fd, &i, sizeof(i)) != sizeof(i))
            WRONG("write: %s", strerror(errno));
    }
    lseek(fd, 0, SEEK_SET);
}
static void records_read(int me) {
    (void) me;
    uint32_t v;
    while (read(fd, &v, sizeof(v)) == sizeof(v))
        if (v < RECORDS)
            seen[v]++;
}
static void each_seen_once(void) {
    for (int i = 0; i < RECORDS; i++)
        if (seen[i] != 1) {
            WRONG("record %d was read %d times", i, seen[i]);
            break;
        }
    close(fd);
}
static void file_empty(void) {
    fd = open_kind();
}
static void file_empty_append(void) {
    fd = open_kind();
    fcntl(fd, F_SETFL, O_APPEND);
}
static void records_written(int me) {
    for (uint32_t i = 0; i < RECORDS / THREADS; i++) {
        uint32_t v = (uint32_t) me * (RECORDS / THREADS) + i;
        if (write(fd, &v, sizeof(v)) != sizeof(v))
            WRONG("write: %s", strerror(errno));
    }
}
static void each_there_once(void) {
    uint32_t v[RECORDS + 1];
    int count[RECORDS] = {0};
    ssize_t n = pread(fd, v, sizeof(v), 0);
    if (n != RECORDS * 4)
        WRONG("%zd bytes, not %d", n, RECORDS * 4);
    for (int i = 0; i < n / 4; i++)
        if (v[i] < RECORDS)
            count[v[i]]++;
    for (int i = 0; i < RECORDS && wrong == 0; i++)
        if (count[i] != 1)
            WRONG("record %d is there %d times", i, count[i]);
    close(fd);
}
static void position_moved(int me) {
    (void) me;
    for (int i = 0; i < 16; i++)
        lseek(fd, 1, SEEK_CUR);
}
static void position_is_the_sum(void) {
    long at = lseek(fd, 0, SEEK_CUR);
    if (at != THREADS * 16)
        WRONG("at %ld, not %d", at, THREADS * 16);
    close(fd);
}

// ---- the flags of an open file: O_APPEND is one thread's, O_NONBLOCK the others'
static void flags_changed(int me) {
    for (int i = 0; i < 20; i++) {
        if (me == 0) {
            fcntl(fd, F_SETFL, i % 2 ? 0 : O_APPEND);
            if (((fcntl(fd, F_GETFL) & O_APPEND) == 0) != (i % 2 == 1))
                WRONG("O_APPEND was just turned %s, and is not", i % 2 ? "off" : "on");
        } else {
            int on = i % 2;
            ioctl(fd, FIONBIO, &on);
        }
    }
}
static void fd_closed(void) {
    close(fd);
}
static void socket_made(void) {
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
}
static void pipe_made(void) {
    int p[2];
    if (pipe(p) == 0) {
        fd = p[0];
        close(p[1]);
    }
}

// ---- a /proc file, whose text is as long as there are mappings
static void maps_opened(void) {
    fd = open("/proc/self/maps", O_RDONLY);
}
static void maps_read(int me) {
    static __thread char text[65536];
    void *map[40];
    for (int i = 0; i < 40; i++)
        map[i] = mmap(NULL, 4096, i % 2 ? PROT_READ : PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    for (int i = 0; i < 4; i++) {
        ssize_t n = pread(fd, text, sizeof(text), me % 2 ? 0 : 4000);
        if (n < 0)
            WRONG("%s", strerror(errno));
        for (ssize_t j = 0; j < n; j++)
            if (text[j] == 0 || (unsigned char) text[j] > 126) {
                WRONG("byte %zd of %zd is %#x", j, n, (unsigned char) text[j]);
                break;
            }
    }
    for (int i = 0; i < 40; i++)
        munmap(map[i], 4096);
}

// ---- /dev/kmsg
static void log_opened(void) {
    fd = open("/dev/kmsg", O_RDONLY | O_NONBLOCK);
    memset(seen, 0, sizeof(seen));
}
static void log_read(int me) {
    (void) me;
    char record[4096];
    for (int i = 0; i < 500; i++) {
        ssize_t n = read(fd, record, sizeof(record) - 1);
        if (n < 0) {
            if (errno == EPIPE)
                continue;
            break;
        }
        record[n] = 0;
        unsigned level;
        unsigned long seq;
        if (sscanf(record, "%u,%lu,", &level, &seq) == 2)
            seen[seq % 4096]++;
    }
}
static void each_logged_once(void) {
    for (int i = 0; i < 4096; i++)
        if (seen[i] > 1) {
            WRONG("record %d was read %d times", i, seen[i]);
            break;
        }
    close(fd);
}

// ---- the limits: each new one is somebody's old one
static rlim_t hard_limit; // as it is: raising it takes privilege
static void limit_set(void) {
    struct rlimit l;
    getrlimit(RLIMIT_MSGQUEUE, &l);
    hard_limit = l.rlim_max;
    l.rlim_cur = 100;
    setrlimit(RLIMIT_MSGQUEUE, &l);
}
static void limit_swapped(int me) {
    struct rlimit new = {200 + (rlim_t) me, hard_limit}, old = {0, 0};
    if (prlimit(0, RLIMIT_MSGQUEUE, &new, &old) != 0)
        WRONG("prlimit: %s", strerror(errno));
    result[me] = (long) old.rlim_cur;
}
static void limits_differ(void) {
    for (int i = 0; i < THREADS; i++)
        for (int j = 0; j < i; j++)
            if (result[i] == result[j])
                WRONG("two threads were both given %ld as the old limit", result[i]);
}

#if !defined(SYS_timer_settime) && defined(SYS_timer_settime32)
#define SYS_timer_settime SYS_timer_settime32
#endif
// ---- timer_delete: no signal of the timer's is sent once it has returned
static void timers_deleted(void) {
    int late = 0;
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGRTMIN + 4);
    struct timespec none = {0, 0}, moment = {0, 100000};
    for (int i = 0; i < 1500; i++) {
        struct sigevent event = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGRTMIN + 4};
        event.sigev_value.sival_int = i;
        int id;
        if (syscall(SYS_timer_create, CLOCK_MONOTONIC, &event, &id) != 0) {
            FAIL("timer_create: %s", strerror(errno));
            return;
        }
        // The kernel's own, whose seconds are a long, whatever the libc's are.
        struct { long every_s, every_ns, first_s, first_ns; } soon = {0, 20000, 0, 1000 + i % 60 * 1000};
        syscall(SYS_timer_settime, id, 0, &soon, NULL);
        for (volatile int spin = 0; spin < i % 100 * 400; spin++)
            ;
        syscall(SYS_timer_delete, id);
        while (sigtimedwait(&set, NULL, &none) > 0)
            ;
        late += sigtimedwait(&set, NULL, &moment) > 0;
    }
    if (late != 0)
        FAIL("timer_delete: %d of 1500 timers sent a signal after they were deleted", late);
}

// ---- a signalfd given another mask, one of whose signals is pending
static long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
static const char *const waits[] = {"read", "poll", "epoll_wait"};
static void *signalfd_waited(void *arg) {
    int how = (int) (intptr_t) arg;
    struct signalfd_siginfo info;
    if (how == 0) {
        if (read(fd, &info, sizeof(info)) != sizeof(info) || info.ssi_signo != SIGUSR1)
            return (void *) "did not get SIGUSR1";
    } else if (how == 1) {
        struct pollfd p = {fd, POLLIN, 0};
        if (poll(&p, 1, 4000) != 1)
            return (void *) "was not told";
    } else {
        int ep = epoll_create1(0);
        struct epoll_event e = {.events = EPOLLIN};
        epoll_ctl(ep, EPOLL_CTL_ADD, fd, &e);
        int n = epoll_wait(ep, &e, 1, 4000);
        close(ep);
        if (n != 1)
            return (void *) "was not told";
    }
    return NULL;
}
static void *signal_sent_late(void *arg) {
    // Sent to the process, which every wait is woken to look at.
    (void) arg;
    sleep(4);
    kill(getpid(), SIGUSR2);
    return NULL;
}
static void signalfd_changed(void) {
    sigset_t both, second;
    sigemptyset(&both);
    sigemptyset(&second);
    sigaddset(&both, SIGUSR1);
    sigaddset(&both, SIGUSR2);
    sigaddset(&second, SIGUSR2);
    for (intptr_t how = 0; how < 3; how++) {
        // The best of a few: a busy machine can be late once, and a waiter that
        // is not told finds out when it next looks, up to a second later.
        long best = 1000000;
        const char *said = NULL;
        for (int attempt = 0; attempt < 4 && said == NULL && best > 300; attempt++) {
            fd = signalfd(-1, &second, 0);
            kill(getpid(), SIGUSR1);
            pthread_t waiter, sender;
            pthread_create(&waiter, NULL, signalfd_waited, (void *) how);
            usleep(100000);
            long start = now_ms();
            signalfd(fd, &both, 0);
            // Only so that a read that is never told ends.
            if (how == 0)
                pthread_create(&sender, NULL, signal_sent_late, NULL);
            void *result;
            pthread_join(waiter, &result);
            said = result;
            long took = now_ms() - start;
            if (took < best)
                best = took;
            if (how == 0) {
                pthread_cancel(sender);
                pthread_join(sender, NULL);
            }
            close(fd);
            struct timespec none = {0, 0};
            while (sigtimedwait(&both, NULL, &none) > 0)
                ;
        }
        if (said != NULL || best > 300)
            FAIL("signalfd: %s %s, %ld ms after the mask took in a pending signal", waits[how],
                 said != NULL ? said : "came back late", best);
    }
}

// ---- a thread changing directory while another forks
static atomic_bool stop;
static void *directory_changed(void *arg) {
    (void) arg;
    char sub[80];
    snprintf(sub, sizeof(sub), "%s/sub", dir);
    while (!stop) {
        if (chdir(sub) != 0 || chdir("/") != 0) {
            FAIL("chdir: %s", strerror(errno));
            break;
        }
    }
    return NULL;
}
static void forked(void) {
    pthread_t threads[2];
    if (chdir("/") != 0)
        FAIL("chdir: %s", strerror(errno));
    for (int i = 0; i < 2; i++)
        pthread_create(&threads[i], NULL, directory_changed, NULL);
    int bad = 0;
    for (int i = 0; i < 200; i++) {
        pid_t pid = fork();
        if (pid == 0) {
            char at[200] = "";
            _exit(getcwd(at, sizeof(at)) == NULL || (strcmp(at, "/") != 0 && strstr(at, "/sub") == NULL));
        }
        int status = -1;
        waitpid(pid, &status, 0);
        bad += status != 0;
    }
    stop = true;
    for (int i = 0; i < 2; i++)
        pthread_join(threads[i], NULL);
    if (bad != 0)
        FAIL("fork: %d of 200 children were in neither directory", bad);
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    alarm(240);
    snprintf(dir, sizeof(dir), "/tmp/shared.XXXXXX");
    if (mkdtemp(dir) == NULL) {
        printf("FAIL mkdtemp: %s\n", strerror(errno));
        return 1;
    }
    char sub[80];
    snprintf(sub, sizeof(sub), "%s/sub", dir);
    mkdir(sub, 0700);
    sigset_t blocked;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGUSR1);
    sigaddset(&blocked, SIGUSR2);
    sigaddset(&blocked, SIGRTMIN + 4);
    pthread_sigmask(SIG_BLOCK, &blocked, NULL);
    pthread_barrier_init(&barrier, NULL, THREADS);

    char name[100];
    for (kind = ON_DISK; kind <= NO_NAME; kind++) {
#define NAMED(what) (snprintf(name, sizeof(name), "%s: " what, kind_name[kind]), name)
        run(NAMED("read"), 200, records_made, records_read, each_seen_once);
        run(NAMED("write"), 200, file_empty, records_written, each_there_once);
        run(NAMED("append"), 200, file_empty_append, records_written, each_there_once);
        run(NAMED("lseek"), 200, file_empty, position_moved, position_is_the_sum);
        run(NAMED("flags"), 200, file_empty, flags_changed, fd_closed);
    }
    run("a socket: flags", 200, socket_made, flags_changed, fd_closed);
    run("a pipe: flags", 200, pipe_made, flags_changed, fd_closed);
    run("/proc/self/maps", 40, maps_opened, maps_read, fd_closed);
    fd = open("/dev/kmsg", O_RDONLY | O_NONBLOCK);
    if (fd >= 0) { // Linux may keep it to root
        close(fd);
        run("/dev/kmsg", 20, log_opened, log_read, each_logged_once);
    }
    run("prlimit", 2000, limit_set, limit_swapped, limits_differ);
    timers_deleted();
    signalfd_changed();
    forked();

    rmdir(sub);
    rmdir(dir);
    printf("shared_between_threads: %s\n", failures == 0 ? "PASS" : "FAIL");
    return failures != 0;
}
