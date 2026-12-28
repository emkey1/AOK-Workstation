// A program that is running is not written to, and one being written is not run.
//
// Both are ETXTBSY. AOK allowed them, so copying a new version over a running program
// went into the one that ran.
//
// Build: gcc -O2 -o text_busy text_busy.c
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;
static char self[4096];

static void expect(int line, const char *what, int got, int want) {
    if (got == want)
        return;
    printf("  FAIL: line %d: %s: %s, not %s\n", line, what, strerror(got), strerror(want));
    failures++;
}
static int shut(int fd) {
    int err = errno;
    if (fd < 0)
        return err;
    close(fd);
    return 0;
}
#define OPEN(path, flags, want) expect(__LINE__, "open(" #path ", " #flags ")", shut(open(path, flags, 0755)), want)
#define E(call, want) expect(__LINE__, #call, (call) == 0 ? 0 : errno, want)
#define RUN(path, want) expect(__LINE__, "running " path, run(path), want)

static void copy(const char *to) {
    static char buf[65536];
    int in = open(self, O_RDONLY), out = open(to, O_CREAT | O_EXCL | O_WRONLY, 0755);
    ssize_t n;
    while ((n = read(in, buf, sizeof(buf))) > 0)
        if (write(out, buf, (size_t) n) != n)
            exit(1);
    close(in);
    close(out);
}

static int run(const char *path) {
    int status;
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        execl(path, path, "quit", (char *) NULL);
        _exit(errno);
    }
    waitpid(child, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

// `path` running, and what holds it open: closing that ends it.
static int hold;
static pid_t start(const char *path) {
    int in[2], out[2];
    char c;
    if (pipe2(in, O_CLOEXEC) != 0 || pipe2(out, O_CLOEXEC) != 0)
        exit(1);
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        dup2(in[0], 0);
        dup2(out[1], 1);
        execl(path, path, "wait", (char *) NULL);
        _exit(1);
    }
    close(in[0]);
    close(out[1]);
    if (read(out[0], &c, 1) != 1)
        exit(1);
    close(out[0]);
    hold = in[1];
    return child;
}

int main(int argc, char **argv) {
    char c;
    if (argc > 1 && strcmp(argv[1], "quit") == 0)
        return 0;
    if (argc > 1 && strcmp(argv[1], "wait") == 0) {
        // Its child has the program too, and outlives it.
        if (write(1, "x", 1) == 1 && fork() == 0)
            return read(0, &c, 1) != 0;
        return read(0, &c, 1) != 0;
    }
    alarm(60);
    char dir[] = "/tmp/tbXXXXXX";
    ssize_t n = readlink("/proc/self/exe", self, sizeof(self) - 1);
    if (n <= 0 || mkdtemp(dir) == NULL || chdir(dir) != 0)
        return 1;
    self[n] = '\0';
    copy("prog");
    if (symlink("prog", "link") != 0 || link("prog", "second") != 0)
        return 1;

    // Being written.
    int fd = open("prog", O_WRONLY);
    RUN("./prog", ETXTBSY);
    RUN("./second", ETXTBSY);
    close(fd);
    fd = open("prog", O_RDWR);
    RUN("./prog", ETXTBSY);
    void *map = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    RUN("./prog", ETXTBSY);
    munmap(map, 4096);
    RUN("./prog", 0);
    fd = open("prog", O_RDONLY);
    RUN("./prog", 0);
    close(fd);
    fd = open("script", O_CREAT | O_RDWR, 0755);
    if (write(fd, "#!./prog quit\n", 14) != 14)
        failures++;
    RUN("./script", ETXTBSY);
    close(fd);
    RUN("./script", 0);

    // Running.
    pid_t child = start("./prog");
    OPEN("prog", O_WRONLY, ETXTBSY);
    OPEN("prog", O_RDWR, ETXTBSY);
    OPEN("prog", O_WRONLY | O_TRUNC, ETXTBSY);
    OPEN("prog", O_RDONLY | O_TRUNC, ETXTBSY);
    OPEN("prog", O_CREAT | O_WRONLY | O_TRUNC, ETXTBSY);
    OPEN("prog", O_CREAT | O_EXCL | O_WRONLY, EEXIST);
    OPEN("link", O_WRONLY, ETXTBSY);
    OPEN("second", O_WRONLY, ETXTBSY);
    OPEN("prog", O_RDONLY, 0);
    OPEN("prog", O_WRONLY | O_PATH, 0);
    E(truncate("prog", 10), ETXTBSY);
    E(chmod("prog", 0700), 0);
    char by_fd[64], by_pid[64];
    int reader = open("prog", O_RDONLY);
    snprintf(by_fd, sizeof(by_fd), "/proc/self/fd/%d", reader);
    snprintf(by_pid, sizeof(by_pid), "/proc/%d/exe", (int) child);
    OPEN(by_fd, O_WRONLY, ETXTBSY);
    OPEN(by_pid, O_WRONLY, ETXTBSY);
    OPEN(by_pid, O_RDONLY, 0);
    RUN("./prog", 0);
    struct stat st;
    if (fstat(reader, &st) != 0 || st.st_size < 4096) {
        printf("  FAIL: it was written to: %lld bytes\n", (long long) st.st_size);
        failures++;
    }
    // One may be put in its place, and the old one is still running.
    copy("new");
    E(rename("new", "prog"), 0);
    OPEN("prog", O_WRONLY, 0);
    OPEN("second", O_WRONLY, ETXTBSY);
    kill(child, SIGKILL);
    waitpid(child, NULL, 0);
    // Its child still is.
    OPEN("second", O_WRONLY, ETXTBSY);
    OPEN(by_fd, O_WRONLY, ETXTBSY);
    close(hold);
    int tries = 0;
    while (shut(open("second", O_WRONLY)) == ETXTBSY && tries++ < 500)
        usleep(10000);
    OPEN("second", O_WRONLY, 0);
    OPEN(by_fd, O_WRONLY, 0);
    close(reader);

    // It can be written to as soon as it has been waited for.
    for (int i = 0; i < 20; i++) {
        RUN("./prog", 0);
        OPEN("prog", O_RDWR, 0);
    }

    unlink("prog");
    unlink("second");
    unlink("link");
    unlink("script");
    if (chdir("/") == 0)
        rmdir(dir);
    printf("text_busy: %s\n", failures ? "FAIL" : "PASS");
    return failures != 0;
}
