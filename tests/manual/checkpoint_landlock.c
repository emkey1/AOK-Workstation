// checkpoint_landlock.c -- a Landlock sandbox across a checkpoint. Driven by
// checkpoint_landlock.sh: it needs ISH_GUEST_CHECKPOINT=1, and its second life is a
// separate ish run from the image (ISH_RESTORE). Deliberately does not include
// test_common.h, which would enlist it in suites that run it without either.
//
//     checkpoint_landlock <image path>
//
// A restore that forgot the rules would let a sandboxed program out, which it has
// no way to notice; one that kept them wrongly would shut it out of its own files,
// or refuse the restore the files it has to open for it. So: a process that may
// read one directory on the root and one on a tmpfs, whose inodes the restore makes
// again; its child with one more layer, which the first may signal and not the
// other way round, so their common layer has to be one again; a file open without
// the right to truncate it; and a ruleset not in force yet. Checked in both lives.
// Prints "life: original" or "life: restored", then RESULT: PASS or FAIL <n>.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define WRITE 2
#define READ 4
#define READ_DIR 8
#define MAKE_REG 0x100
#define TRUNCATE 0x4000
#define DIR "/tmp/ckpt_landlock"

static int failures;
static void check(int ok, const char *who, const char *what) {
    if (!ok)
        printf("FAIL %s: %s (errno %d)\n", who, what, errno);
    failures += !ok;
}

static int ruleset(uint64_t fs, uint64_t scoped) {
    uint64_t attr[3] = {fs, 0, scoped};
    return (int) syscall(444, attr, sizeof(attr), 0);
}
static int allow(int rs, const char *path, uint64_t access) {
    struct { uint64_t access; int32_t fd; } __attribute__((packed)) rule = {access, open(path, O_PATH | O_CLOEXEC)};
    int err = (int) syscall(445, rs, 1, &rule, 0);
    close(rule.fd);
    return err;
}
static int enforce(int rs) {
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    return (int) syscall(446, rs, 0);
}
static int opens(const char *path, int flags) {
    int fd = open(path, flags, 0600);
    if (fd < 0)
        return errno;
    close(fd);
    return 0;
}
static void put(const char *path) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (write(fd, "text\n", 5) != 5)
        perror(path);
    close(fd);
}

static int log_fd, spare;
static pid_t outer, inner;

static void outer_checks(void) {
    check(opens(DIR "/in/file", O_RDONLY) == 0, "outer", "reads its directory");
    check(opens(DIR "/in/new", O_WRONLY | O_CREAT) == EACCES, "outer", "does not write there");
    check(opens(DIR "/out", O_RDONLY) == EACCES, "outer", "does not read beside it");
    check(opens(DIR "/ram/in/file", O_RDONLY) == 0, "outer", "reads its directory on the tmpfs");
    check(opens(DIR "/ram/out", O_RDONLY) == EACCES, "outer", "does not read beside that");
    check(ftruncate(log_fd, 3) < 0 && errno == EACCES, "outer", "does not truncate");
    check(write(log_fd, "x", 1) == 1, "outer", "writes what it had open");
    check(kill(inner, 0) == 0, "outer", "may signal the inner one");
    check(kill(getppid(), 0) < 0 && errno == EPERM, "outer", "may not signal its parent");
}
static void inner_checks(void) {
    check(opens(DIR "/in/file", O_RDONLY) == EACCES, "inner", "does not read the first directory");
    check(opens(DIR "/ram/in/file", O_RDONLY) == 0, "inner", "reads the one on the tmpfs");
    check(kill(outer, 0) < 0 && errno == EPERM, "inner", "may not signal the outer one");
    // The spare ruleset, now: nothing may be read at all.
    pid_t pid = fork();
    if (pid == 0)
        _exit(enforce(spare) != 0 ? 1 : opens(DIR "/ram/in/file", O_RDONLY) == EACCES ? 0 : 2);
    int status;
    waitpid(pid, &status, 0);
    check(status == 0, "inner", "a ruleset kept for later");
}

// Runs its checks at each byte from `ask`, and answers with how many failed.
static void serve(int ask, int answer, void (*checks)(void)) {
    char c;
    while (read(ask, &c, 1) == 1) {
        failures = 0;
        checks();
        fflush(stdout);
        c = (char) failures;
        if (write(answer, &c, 1) != 1)
            break;
    }
    _exit(0);
}

int main(int argc, char **argv) {
    if (argc != 2)
        return 2;
    mkdir(DIR, 0700);
    mkdir(DIR "/in", 0700);
    mkdir(DIR "/ram", 0700);
    if (mount("none", DIR "/ram", "tmpfs", 0, NULL) != 0)
        perror("mount");
    mkdir(DIR "/ram/in", 0700);
    put(DIR "/in/file"), put(DIR "/out"), put(DIR "/ram/in/file"), put(DIR "/ram/out"), put(DIR "/log");

    int ask[2][2], answer[2][2];
    for (int i = 0; i < 2; i++)
        if (pipe(ask[i]) != 0 || pipe(answer[i]) != 0)
            return 2;
    outer = fork();
    if (outer == 0) {
        outer = getpid();
        int rs = ruleset(READ | WRITE | READ_DIR | TRUNCATE | MAKE_REG, 2);
        if (allow(rs, DIR "/in", READ | READ_DIR) || allow(rs, DIR "/ram/in", READ | READ_DIR) ||
                allow(rs, DIR "/log", WRITE) || enforce(rs))
            printf("FAIL outer: set up (errno %d)\n", errno);
        close(rs);
        log_fd = open(DIR "/log", O_WRONLY);
        inner = fork();
        if (inner == 0) {
            int rs2 = ruleset(READ, 2);
            if (allow(rs2, DIR "/ram", READ) || enforce(rs2))
                printf("FAIL inner: set up (errno %d)\n", errno);
            close(rs2);
            spare = ruleset(READ, 0);
            serve(ask[1][0], answer[1][1], inner_checks);
        }
        serve(ask[0][0], answer[0][1], outer_checks);
    }

    int total = 0;
    for (int life = 0; ; life++) {
        for (int i = 0; i < 2; i++) {
            char c = 1;
            if (write(ask[i][1], "x", 1) != 1 || read(answer[i][0], &c, 1) != 1)
                printf("FAIL no answer\n");
            total += c;
        }
        if (life == 1)
            break;
        printf("A-BEFORE-SAVE\n");
        fflush(stdout);
        char status[4096] = "";
        int fd = open("/proc/ish/checkpoint", O_WRONLY);
        dprintf(fd, "save %s\n", argv[1]);
        close(fd);
        fd = open("/proc/ish/checkpoint", O_RDONLY);
        if (read(fd, status, sizeof(status) - 1) < 0)
            perror("/proc/ish/checkpoint");
        close(fd);
        char *line = strstr(status, "restored ");
        int restored = line != NULL && strncmp(line + 9 + strspn(line + 9, " "), "yes", 3) == 0;
        printf("life: %s\n", restored ? "restored" : "original");
        fflush(stdout);
    }
    printf(total ? "RESULT: FAIL %d\n" : "RESULT: PASS\n", total);
    fflush(stdout);
    kill(outer, SIGKILL);
    return total != 0;
}
