// A file opened for reading cannot be written, nor one opened for writing read:
// EBADF, whatever kind of file, however little is asked for.
//
// A host file's descriptor refuses by itself. A device's did not, nor a file's of
// /proc: anyone may open /proc/1/comm to read it, and could then write it.
//
// Passes on Linux 6.12.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

static void refused(const char *path, const char *call, long got) {
    // (A file whose contents have no positions says that first, on Linux.)
    if (got != -1 || (errno != EBADF && !(call[0] == 'p' && errno == ESPIPE))) {
        printf("FAIL %s, %s: %ld (%s), not EBADF\n", path, call, got, got < 0 ? strerror(errno) : "no error");
        failures++;
    }
}

static void look(const char *path) {
    char buf[8] = "7\n";
    struct iovec iov = {buf, 2};
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd >= 0) {
        refused(path, "write", write(fd, buf, 2));
        refused(path, "write of nothing", write(fd, buf, 0));
        refused(path, "pwrite", pwrite(fd, buf, 2, 0));
        refused(path, "writev", writev(fd, &iov, 1));
        refused(path, "pwritev", pwritev(fd, &iov, 1, 0));
        close(fd);
    }
    fd = open(path, O_WRONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd >= 0) {
        refused(path, "read", read(fd, buf, 2));
        refused(path, "read of nothing", read(fd, buf, 0));
        refused(path, "pread", pread(fd, buf, 2, 0));
        refused(path, "readv", readv(fd, &iov, 1));
        refused(path, "preadv", preadv(fd, &iov, 1, 0));
        close(fd);
    }
}

static int text(const char *path, char *buf, int size) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    int n = fd < 0 ? -1 : (int) read(fd, buf, size - 1);
    buf[n < 0 ? 0 : n] = '\0';
    close(fd);
    return n;
}

int main(void) {
    setbuf(stdout, NULL);
    char file[64], memfd[64], shm[64], comm[64], score[64], sys[64];
    snprintf(file, sizeof(file), "/tmp/opened_for_reading.%d", (int) getpid());
    snprintf(shm, sizeof(shm), "/dev/shm/opened_for_reading.%d", (int) getpid());
    close(open(file, O_CREAT | O_RDWR, 0600));
    close(open(shm, O_CREAT | O_RDWR, 0600));
    snprintf(memfd, sizeof(memfd), "/proc/self/fd/%d", memfd_create("opened", 0));
    prctl(PR_SET_NAME, "original");
    snprintf(comm, sizeof(comm), "/proc/%d/comm", (int) getpid());
    snprintf(score, sizeof(score), "/proc/%d/oom_score_adj", (int) getpid());
    snprintf(sys, sizeof(sys), "/proc/sys/vm/swappiness");
    char was[64], now[64];
    text(score, was, sizeof(was));

    const char *files[] = {file, shm, memfd, comm, score, sys, "/dev/null", "/dev/zero", "/dev/full",
        "/dev/urandom", "/dev/kmsg", "/proc/self/uid_map", "/sys/kernel/mm/transparent_hugepage/enabled",
        "/sys/fs/cgroup/cgroup.procs", "/sys/fs/cgroup/pids/cgroup.procs"};
    for (unsigned i = 0; i < sizeof(files) / sizeof(*files); i++)
        look(files[i]);

    // Another user, who may open these for reading alone.
    if (geteuid() == 0) {
        pid_t pid = fork();
        if (pid == 0) {
            failures = 0;
            if (setgid(65534) != 0 || setuid(65534) != 0)
                _exit(0);
            look(comm);
            look(score);
            look(sys);
            _exit(failures != 0);
        }
        int status = -1;
        waitpid(pid, &status, 0);
        failures += status != 0;
    }
    text(comm, now, sizeof(now));
    if (strcmp(now, "original\n") != 0) {
        printf("FAIL %s says %s\n", comm, now);
        failures++;
    }
    text(score, now, sizeof(now));
    if (strcmp(now, was) != 0) {
        printf("FAIL %s says %s, not %s\n", score, now, was);
        failures++;
    }
    unlink(file);
    unlink(shm);
    printf("opened_for_reading: %s\n", failures ? "FAIL" : "PASS");
    return failures != 0;
}
