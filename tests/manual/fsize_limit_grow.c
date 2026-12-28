// RLIMIT_FSIZE holds for truncate, ftruncate and fallocate, not only for write.
//
// Build: gcc -O2 -o fsize_limit_grow fsize_limit_grow.c
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;
static volatile sig_atomic_t told;
static void on_signal(int sig) { (void) sig; told++; }

static void expect(int line, const char *what, int fd, int got, int want, off_t size) {
    struct stat st;
    fstat(fd, &st);
    if (got != want || told != (want == EFBIG) || st.st_size != size) {
        printf("  FAIL: line %d: %s: %s (not %s), %d signals, %lld bytes\n", line, what,
                strerror(got), strerror(want), (int) told, (long long) st.st_size);
        failures++;
    }
    told = 0;
}
#define E(call, want, size) do { errno = 0; int got = (call) == 0 ? 0 : errno; expect(__LINE__, #call, fd, got, want, size); } while (0)

int main(void) {
    alarm(60);
    signal(SIGXFSZ, on_signal);
    const char *dirs[] = {"/tmp", "/dev/shm"};
    for (int i = 0; i < 2; i++) {
        char path[64];
        snprintf(path, sizeof(path), "%s/fslXXXXXX", dirs[i]);
        int fd = mkstemp(path);
        if (fd < 0)
            continue;
        struct rlimit all, some;
        getrlimit(RLIMIT_FSIZE, &all);
        E(ftruncate(fd, 9000), 0, 9000);
        some = all;
        some.rlim_cur = 8192;
        setrlimit(RLIMIT_FSIZE, &some);
        // It is longer than that already: only longer yet is refused.
        E(ftruncate(fd, 9001), EFBIG, 9000);
        E(ftruncate(fd, 9000), 0, 9000);
        E(ftruncate(fd, 8500), 0, 8500);
        E(ftruncate(fd, 100), 0, 100);
        E(ftruncate(fd, 8193), EFBIG, 100);
        E(truncate(path, 8193), EFBIG, 100);
        E(truncate(path, 8192), 0, 8192);
        E(fallocate(fd, 0, 8000, 1000), EFBIG, 8192);
        E(fallocate(fd, 0, 8000, 100), 0, 8192);
        setrlimit(RLIMIT_FSIZE, &all);
        E(truncate(path, 20000), 0, 20000);
        close(fd);
        unlink(path);
    }
    printf("fsize_limit_grow: %s\n", failures ? "FAIL" : "PASS");
    return failures != 0;
}
