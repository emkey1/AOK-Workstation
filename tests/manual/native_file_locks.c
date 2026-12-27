// A native program's record locks are the kernel's, like any program's. They go
// through the shim's fcntl, which hands them on as an arm64 guest's; it used the
// 64-bit command numbers of a 32-bit guest, and once fcntl refused those to
// 64-bit guests, as Linux does, every lock a native program took was EINVAL:
// `who` had no record of anybody, and zsh's zsystem flock failed.
//
// Native zsh's `zsystem flock` is fcntl(F_SETLK) of the whole file, tried until its time is up. A lock past
// 2 GiB is among those it has to meet.
#include <fcntl.h>
#include <sys/wait.h>
#include "test_common.h"

#define ZSH "/AOK/native/zsh"
static char path[64];

// zsh's status after `script`, with $1 the file.
static int zsh(const char *script) {
    pid_t pid = fork();
    if (pid == 0) {
        execl(ZSH, "zsh", "-f", "-c", script, "zsh", path, (char *) NULL);
        _exit(127);
    }
    int status = -1;
    waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static int locked(int fd, int cmd, short type, off_t start, off_t len) {
    struct flock l = {.l_type = type, .l_whence = SEEK_SET, .l_start = start, .l_len = len};
    return fcntl(fd, cmd, &l);
}

static void want(const char *what, long got, long expected) {
    if (got != expected) {
        printf("native_file_locks: %s: %ld, expected %ld\n", what, got, expected);
        failures_total++;
    }
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(60));
    if (access(ZSH, X_OK) != 0) {
        printf("native_file_locks: SKIP (no native zsh in this build)\n");
        return 0;
    }
    snprintf(path, sizeof(path), "/tmp/native_file_locks.%d", (int) getpid());
    int fd = open(path, O_RDWR | O_CREAT | O_EXCL, 0600);
    if (fd < 0) {
        perror("native_file_locks: open");
        return 1;
    }
    const char *try = "zmodload zsh/system; zsystem flock -t 1 $1 2>/dev/null";

    want("a lock nobody holds", zsh(try), 0);
    want("our own lock", locked(fd, F_SETLK, F_WRLCK, 0, 0), 0);
    want("a lock held here (2 is zsh's 'timed out')", zsh(try), 2);
    want("ours again, past 2 GiB", locked(fd, F_SETLK, F_UNLCK, 0, 0) |
            locked(fd, F_SETLK, F_WRLCK, (off_t) 3 << 30, 1), 0);
    want("a lock held here past 2 GiB", zsh(try), 2);
    want("ours given up", locked(fd, F_SETLK, F_UNLCK, 0, 0), 0);

    // And one of its own is seen from here. It says so with a file beside this
    // one: opening and closing this one would let its lock go.
    char mark[80];
    snprintf(mark, sizeof(mark), "%s.has", path);
    pid_t pid = fork();
    if (pid == 0) {
        execl(ZSH, "zsh", "-f", "-c",
              "zmodload zsh/system; zsystem flock $1 || exit; : > $1.has; while [[ -e $1.has ]] { sleep 0.05 }",
              "zsh", path, (char *) NULL);
        _exit(127);
    }
    int status = 0;
    pid_t ended = 0;
    while (access(mark, F_OK) != 0 && (ended = waitpid(pid, &status, WNOHANG)) == 0)
        usleep(20000);
    want("zsh ended before it had its lock", ended, 0);
    if (ended == 0) {
        want("its lock keeps us out", locked(fd, F_SETLK, F_WRLCK, (off_t) 3 << 30, 1), -1);
        struct flock l = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
        want("asking whose it is", fcntl(fd, F_GETLK, &l), 0);
        want("  a write lock", l.l_type, F_WRLCK);
        want("  its pid", l.l_pid, pid);
        want("letting it go", unlink(mark), 0);
        waitpid(pid, &status, 0);
        want("our lock after it", locked(fd, F_SETLK, F_WRLCK, 0, 0), 0);
    }
    unlink(path);
    printf("native_file_locks: %s\n", failures_total ? "FAIL" : "PASS");
    return failures_total != 0;
}
