// A native program killed on a thread of its own ends, and only it.
//
// A native program (/AOK/native) is code inside the emulator's own process,
// and threads it starts share its one guest task. Native vi edits on such a
// thread while its first thread waits in pthread_join. A signal that killed
// vi took the task through its whole exit on the editing thread; then the
// first thread came back from the join, returned from main, and went through
// exit again with a task that had been reaped. That was a read through a NULL
// pointer in the emulator, so the app died, and every session with it: kill a
// vi, or suspend it and close its terminal, and everything was gone.
//
// Each case starts vi on a terminal of its own, ends it, and reads how it
// ended from wait4. This test must still be running to say so: before the fix
// the emulator died with the first case, and the suite with it.
//
//   - killed while it waits for a key, by KILL, TERM and HUP
//   - stopped first, as ^Z does, then killed by KILL, and by TERM with CONT
//   - killed as it starts, at a run of different moments
//   - asked to quit, which must still exit 0 after all of those, with the same
//     file, which no dead vi may still hold open
//
// SKIPs where there is no native vi.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define PROGRAM "/AOK/native/smallclue"

static int failures;
#define CHECK(cond, ...) do { if (!(cond)) { printf("native_thread_killed: " __VA_ARGS__); printf("\n"); failures++; } } while (0)

static char file[] = "/tmp/native_thread_killed.XXXXXX";

static long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000L + t.tv_nsec / 1000000;
}

static pid_t start_vi(int *master) {
    int m = open("/dev/ptmx", O_RDWR | O_NOCTTY | O_CLOEXEC);
    int unlock = 0, n = 0;
    if (m < 0 || ioctl(m, TIOCSPTLCK, &unlock) != 0 || ioctl(m, TIOCGPTN, &n) != 0) {
        printf("native_thread_killed: no terminal: %s\n", strerror(errno));
        exit(1);
    }
    struct winsize size = {.ws_row = 24, .ws_col = 80};
    ioctl(m, TIOCSWINSZ, &size);
    char name[32];
    snprintf(name, sizeof(name), "/dev/pts/%d", n);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        setsid();
        int s = open(name, O_RDWR);
        ioctl(s, TIOCSCTTY, 0);
        dup2(s, 0);
        dup2(s, 1);
        dup2(s, 2);
        if (s > 2)
            close(s);
        setenv("TERM", "xterm", 1);
        execl(PROGRAM, "vi", file, (char *) NULL);
        _exit(127);
    }
    *master = m;
    return pid;
}

// Reads what vi draws until `want` has been seen and it has then been quiet
// for a moment. False when that does not come.
static int wait_for(int m, const char *want) {
    static char seen[65536];
    size_t used = 0;
    long end = now_ms() + 20000;
    while (now_ms() < end) {
        struct pollfd p = {.fd = m, .events = POLLIN};
        int found = memmem(seen, used, want, strlen(want)) != NULL;
        if (poll(&p, 1, found ? 200 : 1000) <= 0) {
            if (found)
                return 1;
            continue;
        }
        if (used >= sizeof(seen) / 2)
            used = 0;
        ssize_t n = read(m, seen + used, sizeof(seen) - used);
        if (n <= 0)
            return 0;
        used += (size_t) n;
    }
    return 0;
}

// The wait status, or -1 when it has not ended in time.
static int ended(pid_t pid, int m) {
    int status;
    long end = now_ms() + 20000;
    while (now_ms() < end) {
        if (waitpid(pid, &status, WNOHANG) == pid)
            return status;
        // A program that writes to a full terminal waits for its reader.
        struct pollfd p = {.fd = m, .events = POLLIN};
        char drain[4096];
        if (poll(&p, 1, 10) > 0 && (p.revents & POLLIN) && read(m, drain, sizeof(drain)) < 0)
            usleep(1000);
    }
    return -1;
}

static void killed(int sig, int stop_first) {
    int m, status;
    pid_t pid = start_vi(&m);
    CHECK(wait_for(m, "the only line"), "signal %d, stopped %d: vi did not show its file", sig, stop_first);
    if (stop_first) {
        kill(pid, SIGSTOP);
        CHECK(waitpid(pid, &status, WUNTRACED) == pid && WIFSTOPPED(status),
              "signal %d: vi did not stop", sig);
    }
    kill(pid, sig);
    if (stop_first && sig != SIGKILL)
        kill(pid, SIGCONT);
    status = ended(pid, m);
    CHECK(status != -1 && WIFSIGNALED(status) && WTERMSIG(status) == sig,
          "signal %d, stopped %d: status %#x, wanted killed by it", sig, stop_first, status);
    if (status == -1) {
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
    }
    close(m);
}

int main(void) {
    if (access(PROGRAM, X_OK) != 0) {
        printf("native_thread_killed: SKIP (no " PROGRAM ")\n");
        return 0;
    }
    int fd = mkstemp(file);
    if (fd < 0 || write(fd, "the only line\n", 14) != 14) {
        printf("native_thread_killed: no file: %s\n", strerror(errno));
        return 1;
    }
    close(fd);

    killed(SIGKILL, 0);
    killed(SIGTERM, 0);
    killed(SIGHUP, 0);
    killed(SIGKILL, 1);
    killed(SIGTERM, 1);

    for (int i = 0; i < 24; i++) {
        int m;
        pid_t pid = start_vi(&m);
        usleep((useconds_t) i * 1500);
        kill(pid, SIGKILL);
        int status = ended(pid, m);
        CHECK(status != -1 && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
              "killed after %d us: status %#x", i * 1500, status);
        close(m);
    }

    int m;
    pid_t pid = start_vi(&m);
    CHECK(wait_for(m, "the only line"), "after all of those, vi did not show its file");
    CHECK(write(m, ":q!\r", 4) == 4, "could not type to vi");
    int status = ended(pid, m);
    CHECK(status != -1 && WIFEXITED(status) && WEXITSTATUS(status) == 0,
          ":q!: status %#x, wanted exit 0", status);
    close(m);
    unlink(file);

    if (failures != 0) {
        printf("native_thread_killed: FAIL failures=%d\n", failures);
        return 1;
    }
    printf("native_thread_killed: PASS\n");
    return 0;
}
