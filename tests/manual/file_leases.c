// File leases, fcntl's F_SETLEASE: who holds one is told by a signal that somebody
// is about to open the file in a way that conflicts, and the open waits until they
// have given it up, or for /proc/sys/fs/lease-break-time seconds. Samba caches by
// them.
//
// AOK had none until 2027-01-01.
//
// Measured on Linux 6.18.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int failures;
#define FAIL(...) (failures++, printf("FAIL " __VA_ARGS__), printf("\n"))
#define CHECK(what, got, want) do { \
        errno = 0; \
        long got_ = (long) (got), want_ = (long) (want); \
        if (got_ < 0) \
            got_ = -errno; \
        if (got_ != want_) \
            FAIL("%s: %ld, not %ld", what, got_, want_); \
    } while (0)
#define SET(fd, type) fcntl(fd, F_SETLEASE, type)
#define GET(fd) fcntl(fd, F_GETLEASE)
static char file[100];

static volatile sig_atomic_t told, told_code, told_fd, told_band;
static void on_told(int sig, siginfo_t *info, void *context) {
    (void) sig, (void) context;
    told++;
    told_code = info->si_code;
    told_fd = info->si_fd;
    told_band = (int) info->si_band;
}
// How many times since it was last asked. A signal to oneself is there already.
static int told_times(void) {
    int times = told;
    told = 0;
    return times;
}
static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}
static int finish(pid_t child) {
    int status;
    while (waitpid(child, &status, 0) < 0 && errno == EINTR)
        continue;
    return status;
}
static int nonblock(int flags) {
    int fd = open(file, flags | O_NONBLOCK);
    if (fd >= 0)
        close(fd);
    return fd < 0 ? -1 : 0;
}

// A child that opens (or truncates, for -1) the file, and has to wait to.
static pid_t other(int flags, int *result) {
    int out[2];
    if (pipe(out) != 0)
        exit(1);
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        signal(SIGIO, SIG_DFL);
        signal(SIGRTMIN, SIG_DFL);
        double start = now();
        int got = flags == -1 ? truncate(file, 0) : open(file, flags);
        struct { int err, ms; } said = {got < 0 ? errno : 0, (int) ((now() - start) * 1000)};
        _exit(write(out[1], &said, sizeof(said)) != sizeof(said));
    }
    close(out[1]);
    *result = out[0];
    return child;
}
static void wait_told(const char *what) {
    for (double end = now() + 20; told == 0 && now() < end;)
        poll(NULL, 0, 5);
    if (told == 0)
        FAIL("%s: nobody was told", what);
}
static void answer(pid_t child, int result, const char *what, int err, int least, int most) {
    struct { int err, ms; } said = {-1, -1};
    while (read(result, &said, sizeof(said)) < 0 && errno == EINTR)
        continue;
    close(result);
    finish(child);
    if (said.err != err || said.ms < least || said.ms > most)
        FAIL("%s: error %d after %d ms, not %d in %d to %d", what, said.err, said.ms, err, least, most);
}
// A line of /proc/locks or fdinfo about this, or the count of them.
static int lines_with(const char *from, const char *text) {
    char line[300];
    int n = 0;
    FILE *f = fopen(from, "r");
    while (f != NULL && fgets(line, sizeof(line), f) != NULL)
        n += strstr(line, text) != NULL;
    if (f != NULL)
        fclose(f);
    return n;
}
static int set_key(const char *path, const char *value) {
    int fd = open(path, O_WRONLY);
    int ok = fd >= 0 && write(fd, value, strlen(value)) == (ssize_t) strlen(value);
    close(fd);
    return ok;
}

int main(void) {
    struct sigaction action = {.sa_sigaction = on_told, .sa_flags = SA_SIGINFO};
    sigaction(SIGIO, &action, NULL);
    sigaction(SIGRTMIN, &action, NULL);
    snprintf(file, sizeof(file), "/tmp/file_leases.%d", (int) getpid());
    close(open(file, O_CREAT | O_RDWR | O_TRUNC, 0600));
    int r = open(file, O_RDONLY), r2, w;

    // Taking one.
    CHECK("F_GETLEASE of none", GET(r), F_UNLCK);
    CHECK("giving none up", SET(r, F_UNLCK), -EAGAIN);
    CHECK("no such kind", SET(r, 7), -EINVAL);
    CHECK("a read lease", SET(r, F_RDLCK), 0);
    CHECK("F_GETLEASE", GET(r), F_RDLCK);
    CHECK("F_GETOWN", fcntl(r, F_GETOWN), getpid());
    CHECK("raised to a write lease", SET(r, F_WRLCK), 0);
    CHECK("F_GETLEASE", GET(r), F_WRLCK);
    CHECK("and back", SET(r, F_RDLCK), 0);
    r2 = open(file, O_RDONLY);
    CHECK("another's read lease", SET(r2, F_RDLCK), 0);
    CHECK("a write lease with another's", SET(r, F_WRLCK), -EAGAIN);
    CHECK("given up", SET(r2, F_UNLCK), 0);
    CHECK("a write lease with a reader", SET(r, F_WRLCK), -EAGAIN);
    close(r2);
    CHECK("a write lease once it is gone", SET(r, F_WRLCK), 0);
    CHECK("given up", SET(r, F_UNLCK), 0);
    w = open(file, O_RDWR);
    CHECK("a read lease with a writer", SET(r, F_RDLCK), -EAGAIN);
    CHECK("a read lease by a writer", SET(w, F_RDLCK), -EAGAIN);
    close(r);
    CHECK("a write lease by the one writer", SET(w, F_WRLCK), 0);

    // It is the open file's.
    int d = dup(w);
    close(w);
    CHECK("by a dup", GET(d), F_WRLCK);
    fflush(stdout);
    pid_t child = fork();
    if (child == 0)
        _exit(GET(d) != F_WRLCK);
    CHECK("by a child", finish(child), 0);
    CHECK("after the child", GET(d), F_WRLCK);

    // A reader in the way of a write lease.
    told_times();
    CHECK("an open that would wait", nonblock(O_RDONLY), -EWOULDBLOCK);
    CHECK("told", told_times(), 1);
    CHECK("how", told_code, 128);
    CHECK("F_GETLEASE, broken to read", GET(d), F_RDLCK);
    CHECK("the next such open", nonblock(O_RDONLY), -EWOULDBLOCK);
    CHECK("told once", told_times(), 0);
    CHECK("a writer's", nonblock(O_WRONLY), -EWOULDBLOCK);
    CHECK("told of that", told_times(), 1);
    CHECK("F_GETLEASE, broken to none", GET(d), F_UNLCK);
    CHECK("given up", SET(d, F_UNLCK), 0);
    CHECK("the open then", nonblock(O_RDONLY), 0);
    close(d);

    // What is no open to write.
    r = open(file, O_RDONLY);
    CHECK("a read lease", SET(r, F_RDLCK), 0);
    struct stat st;
    char renamed[120];
    snprintf(renamed, sizeof(renamed), "%s.2", file);
    CHECK("stat", stat(file, &st), 0);
    d = open(file, O_PATH);
    CHECK("a lease by O_PATH", SET(d, F_RDLCK), -EBADF);
    close(d);
    CHECK("another reader", nonblock(O_RDONLY), 0);
    CHECK("chmod", chmod(file, 0644), 0);
    CHECK("link", link(file, renamed), 0);
    CHECK("unlink", unlink(renamed), 0);
    CHECK("rename", rename(file, renamed), 0);
    CHECK("rename", rename(renamed, file), 0);
    CHECK("none of those tells", told_times(), 0);
    CHECK("F_GETLEASE", GET(r), F_RDLCK);
    // (Nor is this one, though it empties the file.)
    CHECK("a reader with O_TRUNC", nonblock(O_RDONLY | O_TRUNC), 0);
    CHECK("it does not tell", told_times(), 0);
    CHECK("a writer", nonblock(O_RDWR), -EWOULDBLOCK);
    CHECK("does", told_times(), 1);
    close(r);
    CHECK("closing gives it up", nonblock(O_WRONLY), 0);

    // An open that waits, with a signal of the holder's choice.
    r = open(file, O_RDONLY);
    CHECK("F_SETSIG", fcntl(r, F_SETSIG, SIGRTMIN), 0);
    CHECK("a read lease", SET(r, F_RDLCK), 0);
    CHECK("in /proc/locks", lines_with("/proc/locks", "LEASE  ACTIVE    READ"), 1);
    char info[60];
    snprintf(info, sizeof(info), "/proc/self/fdinfo/%d", r);
    CHECK("in fdinfo", lines_with(info, "LEASE  ACTIVE    READ"), 1);
    int result;
    child = other(O_WRONLY, &result);
    wait_told("a writer");
    CHECK("si_code", told_code, POLL_MSG);
    CHECK("si_fd", told_fd, r);
    CHECK("si_band", told_band, POLLIN | POLLRDNORM | 0x400);
    poll(NULL, 0, 200);
    CHECK("breaking, in /proc/locks", lines_with("/proc/locks", "LEASE  BREAKING  UNLCK"), 1);
    CHECK("who waits", lines_with("/proc/locks", "-> LEASE  BREAKER   WRITE"), 1);
    CHECK("given up", SET(r, F_UNLCK), 0);
    answer(child, result, "a writer that waited", 0, 150, 20000);

    told_times();
    CHECK("a write lease", SET(r, F_WRLCK), 0);
    child = other(O_RDONLY, &result);
    wait_told("a reader");
    CHECK("lowered", SET(r, F_RDLCK), 0);
    answer(child, result, "a reader that waited", 0, 0, 20000);
    CHECK("F_GETLEASE", GET(r), F_RDLCK);

    // Nobody answers. (The time is for root to set.)
    const char *key = "/proc/sys/fs/lease-break-time";
    if (access(key, F_OK) != 0)
        FAIL("no %s", key);
    if (geteuid() == 0 && set_key(key, "1")) {
        told_times();
        child = other(-1, &result);
        answer(child, result, "truncate(2), unanswered", 0, 900, 20000);
        CHECK("told", told_times(), 1);
        CHECK("F_GETLEASE, taken away", GET(r), F_UNLCK);
        CHECK("a write lease", SET(r, F_WRLCK), 0);
        child = other(O_RDONLY, &result);
        answer(child, result, "a reader, unanswered", 0, 900, 20000);
        CHECK("F_GETLEASE, lowered", GET(r), F_RDLCK);
        set_key(key, "45");
    } else {
        printf("lease-break-time is not ours to set: a break that times out was not tried\n");
        CHECK("given up", SET(r, F_UNLCK), 0);
        CHECK("a read lease", SET(r, F_RDLCK), 0);
    }

    // A signal for who waits.
    fflush(stdout);
    told_times();
    child = fork();
    if (child == 0) {
        struct sigaction alarmed = {.sa_sigaction = on_told, .sa_flags = SA_SIGINFO};
        sigaction(SIGALRM, &alarmed, NULL);
        ualarm(200000, 0);
        _exit(open(file, O_WRONLY) < 0 ? errno : 0);
    }
    CHECK("an open that a signal ended", WEXITSTATUS(finish(child)), EINTR);
    CHECK("given up", SET(r, F_UNLCK), 0);

    // A writable mapping is a writer still.
    w = open(file, O_RDWR);
    CHECK("ftruncate", ftruncate(w, 4096), 0);
    void *map = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, w, 0);
    close(w);
    CHECK("a read lease with one", SET(r, F_RDLCK), -EAGAIN);
    munmap(map, 4096);
    CHECK("and without", SET(r, F_RDLCK), 0);
    CHECK("given up", SET(r, F_UNLCK), 0);

    // Whose, and of what.
    if (geteuid() == 0) {
        fflush(stdout);
        child = fork();
        if (child == 0) {
            if (setuid(7) != 0)
                _exit(99);
            _exit(SET(r, F_RDLCK) < 0 ? errno : 0);
        }
        CHECK("somebody else's file", WEXITSTATUS(finish(child)), EACCES);
    }
    int p[2];
    CHECK("pipe", pipe(p), 0);
    CHECK("of a pipe", SET(p[0], F_RDLCK), -EINVAL);
    d = open("/tmp", O_RDONLY);
    if (geteuid() == 0)
        CHECK("of a directory", SET(d, F_RDLCK), -EINVAL);

    unlink(file);
    printf(failures ? "file_leases: %d failures\n" : "file_leases: PASS\n", failures);
    return failures != 0;
}
