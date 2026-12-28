// What an open of a FIFO that waits for the other end waits for, and what ends it.
//
// AOK left the wait to the host's open(2). A checkpoint that lost the signal which
// ends one refused to save (checkpoint_fifo_open.sh), and a FIFO whose name was
// removed while its writer was still waking up gave ENOENT. On a tmpfs, whose FIFOs
// are AOK's own, an end that opened and closed again before the waiter ran was missed,
// and the waiter waited on.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "test_common.h"

static const char *where;
static char path[128];

struct waiter {
    int flags, fd, err;
    volatile int tid, done;
    pthread_t thread;
};

static void *opening(void *arg) {
    struct waiter *w = arg;
    w->tid = syscall(SYS_gettid);
    w->fd = open(path, w->flags, 0600);
    w->err = w->fd < 0 ? errno : 0;
    w->done = 1;
    return NULL;
}

static void start(struct waiter *w, int flags) {
    *w = (struct waiter) {.flags = flags, .fd = -1};
    pthread_create(&w->thread, NULL, opening, w);
}
// Until it sleeps in its open, or is through it. A thread can be slow to get
// there on a busy machine, and who only comes and goes would be gone by then.
static void until_waiting(struct waiter *w) {
    for (int i = 0; i < 5000 && !w->done; i++) {
        char name[64], stat[256] = "";
        snprintf(name, sizeof(name), "/proc/self/task/%d/stat", w->tid);
        int fd = w->tid ? open(name, O_RDONLY) : -1;
        if (fd >= 0) {
            if (read(fd, stat, sizeof(stat) - 1) < 0)
                stat[0] = 0;
            close(fd);
        }
        char *state = strrchr(stat, ')');
        if (state != NULL && state[1] == ' ' && state[2] == 'S')
            return;
        usleep(1000);
    }
}
static int waits(struct waiter *w) {
    until_waiting(w);
    usleep(60000);
    return !w->done;
}
// Within 5 s, or it is left there.
static int finishes(struct waiter *w) {
    for (int i = 0; i < 500 && !w->done; i++)
        usleep(10000);
    if (w->done)
        pthread_join(w->thread, NULL);
    return w->done;
}

static void fresh(void) {
    unlink(path);
    if (mkfifo(path, 0600) != 0)
        test_check(0, "%s: mkfifo: %s", where, strerror(errno));
}

// A signal ends it, and with SA_RESTART it goes on waiting.
static volatile sig_atomic_t signals;
static void on_signal(int sig) {
    (void) sig;
    signals++;
}

static void one_end(int mine, int theirs, const char *what) {
    struct waiter w;
    char buf[8] = "";
    fresh();
    start(&w, mine);
    test_check(waits(&w), "%s: %s did not wait", where, what);
    int fd = open(path, theirs);
    test_check(fd >= 0, "%s: %s: the other end: %s", where, what, strerror(errno));
    test_check(finishes(&w) && w.fd >= 0, "%s: %s: %s", where, what, w.done ? strerror(w.err) : "still waits");
    if (w.fd < 0 || fd < 0)
        return;
    int r = mine == O_RDONLY ? w.fd : fd, wr = mine == O_RDONLY ? fd : w.fd;
    test_check((fcntl(w.fd, F_GETFL) & (O_ACCMODE | O_NONBLOCK)) == (mine & O_ACCMODE), "%s: %s: F_GETFL %#x", where, what, fcntl(w.fd, F_GETFL));
    test_check(write(wr, "abc", 3) == 3 && read(r, buf, 8) == 3 && memcmp(buf, "abc", 3) == 0, "%s: %s: through it", where, what);
    close(wr);
    test_check(read(r, buf, 8) == 0, "%s: %s: the end", where, what);
    close(r);
}

// The other end is there and gone again at once: the open is complete all the same.
static void come_and_gone(void) {
    for (int i = 0; i < 40; i++) {
        struct waiter w;
        char buf[8] = "";
        fresh();
        start(&w, O_RDONLY);
        if (i % 2 == 0)
            usleep(5000);
        int fd = open(path, O_WRONLY);  // waits for the reader if it is not there yet
        int put = write(fd, "xyz", 3) == 3;
        close(fd);
        int ok = finishes(&w);
        test_check(ok && w.fd >= 0, "%s: a reader whose writer has gone: %s", where, ok ? strerror(w.err) : "still waits");
        if (!ok)
            return;
        test_check(put && read(w.fd, buf, 8) == 3 && read(w.fd, buf, 8) == 0, "%s: what the writer left", where);
        close(w.fd);
        fresh();
        start(&w, O_WRONLY);
        if (i % 2 == 0)
            until_waiting(&w);
        while ((fd = open(path, O_RDONLY | O_NONBLOCK)) < 0)
            ;
        // To a writer that may not be waiting yet this reader is no use once it
        // is gone, so it stays. Nor to one that only looked as if it were, as
        // happens on a machine with too much to do: then another comes, later.
        if (i % 2 == 0)
            close(fd);
        for (int again = 0; i % 2 == 0 && again < 4; again++) {
            for (int j = 0; j < 50 << again && !w.done; j++)
                usleep(2000);
            if (w.done)
                break;
            if ((fd = open(path, O_RDONLY | O_NONBLOCK)) >= 0)
                close(fd);
        }
        ok = finishes(&w);
        test_check(ok && w.fd >= 0, "%s: a writer whose reader has gone: %s", where, ok ? strerror(w.err) : "still waits");
        if (!ok)
            return;
        if (i % 2 == 0)
            test_check(write(w.fd, "x", 1) == -1 && errno == EPIPE, "%s: and then nobody reads: %s", where, strerror(errno));
        else
            close(fd);
        close(w.fd);
    }
}

// Two of one kind do not make a pair.
static void two_alike(int mine, int theirs, const char *what) {
    struct waiter a, b;
    fresh();
    start(&a, mine);
    start(&b, mine);
    test_check(waits(&a) && waits(&b), "%s: two %s did not wait", where, what);
    int fd = open(path, theirs);
    test_check(finishes(&a) && a.fd >= 0 && finishes(&b) && b.fd >= 0, "%s: two %s", where, what);
    close(fd), close(a.fd), close(b.fd);
}

// The name goes while it waits.
static void unnamed(int mine, int theirs, const char *what) {
    for (int i = 0; i < 20; i++) {
        struct waiter w;
        struct stat st = {};
        fresh();
        start(&w, mine);
        if (i % 2 == 0)
            usleep(5000);
        int fd = open(path, theirs);
        unlink(path);
        if (!finishes(&w)) {
            test_check(0, "%s: %s, the name gone: still waits", where, what);
            return;
        }
        test_check(w.fd >= 0, "%s: %s, the name gone: %s", where, what, strerror(w.err));
        test_check(fstat(w.fd, &st) == 0 && S_ISFIFO(st.st_mode), "%s: %s, the name gone: mode %o", where, what, st.st_mode);
        close(fd), close(w.fd);
    }
}

static void signalled(void) {
    for (int restart = 0; restart < 2; restart++)
        for (int mine = O_RDONLY; mine <= O_WRONLY; mine++) {
            struct sigaction act = {.sa_handler = on_signal, .sa_flags = restart ? SA_RESTART : 0};
            struct waiter w;
            sigaction(SIGUSR1, &act, NULL);
            signals = 0;
            fresh();
            start(&w, mine);
            waits(&w);
            pthread_kill(w.thread, SIGUSR1);
            if (restart) {
                test_check(waits(&w) && signals == 1, "%s: SA_RESTART: %s, %d signals", where, w.done ? strerror(w.err) : "waits", (int) signals);
                int fd = open(path, O_RDWR);
                test_check(finishes(&w) && w.fd >= 0, "%s: after SA_RESTART", where);
                close(fd), close(w.fd);
            } else {
                test_check(finishes(&w) && w.fd < 0 && w.err == EINTR, "%s: a signal: %s", where, w.done ? strerror(w.err) : "still waits");
                // It is not there any more, for one that asks whether it is.
                int fd = open(path, O_WRONLY | O_NONBLOCK);
                test_check(fd < 0 && errno == ENXIO, "%s: after a signal the open is still counted", where);
            }
        }
}

// The writer that waits is a writer: a reader that does not wait is not at the end.
static void polled(void) {
    struct waiter w;
    char c;
    fresh();
    int fd = open(path, O_WRONLY | O_NONBLOCK);
    test_check(fd < 0 && errno == ENXIO, "%s: O_WRONLY | O_NONBLOCK alone: %s", where, strerror(errno));
    start(&w, O_WRONLY | O_CREAT);
    waits(&w);
    fd = open(path, O_RDONLY | O_NONBLOCK);
    test_check(finishes(&w) && w.fd >= 0, "%s: a writer and a reader that does not wait", where);
    test_check(read(fd, &c, 1) == -1 && errno == EAGAIN, "%s: with a writer: %s", where, strerror(errno));
    struct pollfd p = {fd, POLLIN, 0};
    test_check(poll(&p, 1, 0) == 0, "%s: poll %#x", where, p.revents);
    close(w.fd);
    test_check(poll(&p, 1, 1000) == 1 && p.revents == POLLHUP, "%s: poll, the writer gone %#x", where, p.revents);
    close(fd);
}

static void run(const char *name, const char *dir) {
    where = name;
    snprintf(path, sizeof(path), "%s/p", dir);
    one_end(O_RDONLY, O_WRONLY, "a reader");
    one_end(O_WRONLY, O_RDONLY, "a writer");
    one_end(O_RDONLY, O_RDWR, "a reader, with both");
    come_and_gone();
    two_alike(O_RDONLY, O_WRONLY, "readers");
    two_alike(O_WRONLY, O_RDONLY, "writers");
    unnamed(O_RDONLY, O_WRONLY, "a reader");
    unnamed(O_WRONLY, O_RDONLY, "a writer");
    signalled();
    polled();
    unlink(path);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(60));
    signal(SIGPIPE, SIG_IGN);
    char dir[] = "/var/tmp/fifowXXXXXX";
    mkdir("/var", 0755), mkdir("/var/tmp", 01777);
    if (mkdtemp(dir) == NULL) {
        perror(dir);
        return 1;
    }
    run("the root filesystem", dir);
    if (geteuid() == 0 && mount("fifow", dir, "tmpfs", 0, NULL) == 0) {
        run("tmpfs", dir);
        umount2(dir, MNT_DETACH);
    }
    rmdir(dir);
    return finish_suite("fifo_open_wait");
}
