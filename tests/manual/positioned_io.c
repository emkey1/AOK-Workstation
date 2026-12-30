// pread and pwrite by many threads of one open file, and at the edges.
//
// They took the open file's lock around every call, so threads working on
// different places of one file took turns; Linux takes none. What the lock did
// besides has to hold without it: appends through one O_APPEND descriptor do not
// land on each other, a call's RWF_NOAPPEND is not another thread's, and the
// position stays where it was.
//
// Found beside it: RLIMIT_FSIZE was asked by write() and not by pwrite(), and a
// negative offset was refused only where the host refused it.
#define _GNU_SOURCE
#include "test_common.h"
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <sys/eventfd.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/uio.h>

#ifndef RWF_NOAPPEND
#define RWF_NOAPPEND 0x20
#endif

#define REGION 65536
#define ROUNDS 400
#define RECORD 100
#define FRONT 4096

static int fd, append_fd;
static char *base;

// The raw call: a libc may add flags of its own.
static ssize_t pwritev2_raw(int f, const void *p, size_t n, long off, int flags) {
    struct iovec v = {(void *) p, n};
    // (offset in two halves, for a 32-bit process; a 64-bit one looks at the first)
    return syscall(SYS_pwritev2, f, &v, 1, off, 0, flags);
}

static void *apart(void *arg) {
    long me = (long) arg, bad = 0;
    unsigned char *out = malloc(REGION), *in = malloc(REGION);
    for (int i = 0; i < ROUNDS / 4; i++) {
        size_t n = 1 + (size_t) (i * 7919) % (REGION - 1);
        memset(out, (int) (me * 50 + i % 50), n);
        bad += pwrite(fd, out, n, me * REGION) != (ssize_t) n;
        bad += pread(fd, in, n, me * REGION) != (ssize_t) n || memcmp(in, out, n) != 0;
    }
    free(out);
    free(in);
    return (void *) bad;
}

static void *appender(void *arg) {
    char record[RECORD];
    long bad = 0;
    memset(record, 'a' + (int) (long) arg, sizeof(record));
    for (int i = 0; i < ROUNDS; i++)
        bad += pwritev2_raw(append_fd, record, RECORD, 0, 0) != RECORD;
    return (void *) bad;
}

static void *in_front(void *arg) {
    char piece[64];
    long bad = 0;
    memset(piece, 'A' + (int) (long) arg, sizeof(piece));
    for (int i = 0; i < ROUNDS; i++)
        bad += pwritev2_raw(append_fd, piece, sizeof(piece), (long) arg * 1024 + i % 900, RWF_NOAPPEND) != sizeof(piece);
    return (void *) bad;
}

static long run(void *(*what[])(void *), int n) {
    pthread_t t[8];
    long bad = 0;
    for (long i = 0; i < n; i++)
        pthread_create(&t[i], NULL, what[i], (void *) i);
    for (int i = 0; i < n; i++) {
        void *r = NULL;
        pthread_join(t[i], &r);
        bad += (long) r;
    }
    return bad;
}

static volatile sig_atomic_t told;
static void on_xfsz(int sig) { (void) sig; told++; }

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(60));
    char path[] = "positioned_io.XXXXXX", path2[] = "positioned_io.XXXXXX";
    fd = mkstemp(path);
    int made = mkstemp(path2);
    append_fd = open(path2, O_RDWR | O_APPEND);
    if (fd < 0 || append_fd < 0) {
        printf("positioned_io: FAIL cannot make its files: %s\n", strerror(errno));
        return 1;
    }
    unlink(path);
    unlink(path2);
    close(made);

    // ---- threads
    lseek(fd, 12345, SEEK_SET);
    void *(*four[])(void *) = {apart, apart, apart, apart};
    test_check_eq("threads each in their own part of a file: calls gone wrong", run(four, 4), 0);
    test_check_eq("the position afterwards", lseek(fd, 0, SEEK_CUR), 12345);

    test_check_eq("ftruncate", ftruncate(append_fd, FRONT), 0);
    void *(*mixed[])(void *) = {appender, in_front, appender, in_front, appender};
    errno = 0;
    long bad = run(mixed, 5);
    if (bad == 5 * ROUNDS && errno == ENOSYS) {
        printf("  no pwritev2\n");
    } else {
        // (RWF_NOAPPEND is Linux 6.9's: an older one refuses it)
        off_t end = lseek(append_fd, 0, SEEK_END);
        test_check(bad == 0 || bad == 2 * ROUNDS, "appends and writes in front of them: %ld went wrong", bad);
        test_check_eq("the file has every append and nothing else", end, FRONT + 3 * ROUNDS * RECORD);
        base = malloc((size_t) end);
        int torn = 0;
        if (pread(append_fd, base, (size_t) end, 0) != end)
            torn = -1;
        for (off_t at = FRONT; torn >= 0 && at < end; at += RECORD)
            for (int i = 0; i < RECORD; i++)
                torn += base[at + i] != base[at] || base[at] < 'a' || base[at] > 'e';
        test_check_eq("bytes of an append that are another's", torn, 0);
        free(base);
    }

    // ---- places that are none
    char c = 0;
    int zero = open("/dev/zero", O_RDWR), event = eventfd(1, EFD_NONBLOCK), ends[2];
    if (pipe(ends) != 0)
        failures_total++;
    test_check_errno("pread of a file at -1", pread(fd, &c, 1, -1), EINVAL);
    test_check_errno("pwrite of a file at -1", pwrite(fd, &c, 1, -1), EINVAL);
    test_check_errno("pread of /dev/zero at -1", pread(zero, &c, 1, -1), EINVAL);
    test_check_errno("pwrite of /dev/zero at -1", pwrite(zero, &c, 1, -1), EINVAL);
    test_check_errno("pread of no file at -1", pread(-1, &c, 1, -1), EINVAL);
    test_check_errno("pread of an eventfd", pread(event, &c, 1, 0), ESPIPE);
    test_check_errno("pread of a pipe", pread(ends[0], &c, 1, 0), ESPIPE);
    test_check_errno("pwrite of a pipe", pwrite(ends[1], &c, 1, 0), ESPIPE);
    c = 1;
    test_check_eq("pread of /dev/zero anywhere", pread(zero, &c, 1, 1 << 30), 1);
    test_check_eq("and it is a zero", c, 0);
    test_check_eq("pwrite of /dev/zero anywhere", pwrite(zero, &c, 1, 1 << 30), 1);

    // ---- RLIMIT_FSIZE
    signal(SIGXFSZ, on_xfsz);
    struct rlimit limit = {10000, RLIM_INFINITY};
    static char block[8192];
    ftruncate(fd, 0);
    ftruncate(append_fd, 9000);
    test_check_eq("setrlimit", setrlimit(RLIMIT_FSIZE, &limit), 0);
    test_check_eq("pwrite inside the limit", pwrite(fd, block, 1000, 5000), 1000);
    test_check_eq("pwrite across it is shortened", pwrite(fd, block, 8192, 6000), 4000);
    test_check_eq("with no signal", told, 0);
    test_check_errno("pwrite at it", pwrite(fd, block, 10, 10000), EFBIG);
    test_check_eq("is a SIGXFSZ", told, 1);
    test_check_errno("pwrite beyond it", pwrite(fd, block, 10, 1 << 20), EFBIG);
    test_check_eq("is another", told, 2);
    test_check_eq("nothing written beyond it is no error", pwrite(fd, block, 0, 1 << 20), 0);
    lseek(append_fd, 0, SEEK_SET);
    test_check_eq("an append is measured at the end", write(append_fd, block, 8192), 1000);
    lseek(append_fd, 0, SEEK_SET);
    test_check_errno("and at the limit is refused", write(append_fd, block, 1), EFBIG);
    test_check_eq("with its signal", told, 3);
    return finish_suite("positioned_io");
}
