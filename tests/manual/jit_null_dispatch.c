// A dispatch through a null gadget or code pointer (PC=0) is recovered on the
// guest's own thread: the guest carries on, with its state intact.
//
// The app's Mach exception handler (app/hook.c) used to answer a PC=0 fault by
// setting the crash state -- jit_crash_interrupt and jit_crash_addr -- before
// redirecting the faulting thread to jit_crash_fn. Those are thread-locals and
// the handler runs on the exception server's thread, so the faulting thread
// never saw them and reported whatever its run loop had left: the pc at entry,
// mostly, which sent an amd64 guest a SIGSEGV and the others down the page
// fault path. The command-line build's SIGSEGV handler always treated it as an
// unmapped fault: flush the caches and re-execute, a few times, before a
// SIGSEGV at 0. Both now do that, from the faulting thread.
//
// No guest program can make the JIT branch to 0 on purpose (gret checks for a
// null gadget), so /proc/ish/jit_fault does: writing `null_dispatch` makes the
// writing thread's next JIT entry branch to address 0. Its count says the
// fault really happened -- a test that passes because nothing faulted proves
// nothing.
//
// An iOS device cannot take this at all: the kernel kills the app on a branch
// to 0 (code signing's "Invalid Page") before the Mach handler sees it, so
// /proc/ish/jit_fault refuses there and this test skips. It runs on the
// command-line build and in the simulator.
//
// Run as root. Not a Linux test: /proc/ish is AOK's.
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include <sys/wait.h>
#include "test_common.h"

#define ROUNDS 5

static long fired(void) {
    char buf[64] = {0};
    int fd = open("/proc/ish/jit_fault", O_RDONLY);
    if (fd < 0)
        return -1;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    long count;
    if (n <= 0 || sscanf(buf, "null_dispatch %ld", &count) != 1)
        return -1;
    return count;
}

// 0, or the errno of a write /proc/ish/jit_fault refused.
static int arm(void) {
    int fd = open("/proc/ish/jit_fault", O_WRONLY);
    if (fd < 0)
        return errno;
    ssize_t n = write(fd, "null_dispatch\n", 14);
    int err = n < 0 ? errno : 0;
    close(fd);
    return n == 14 ? 0 : err != 0 ? err : EIO;
}

// Work whose answer shows the guest's registers and memory came through: each
// round's sum depends on every earlier one.
static volatile uint64_t sink;
static uint64_t work(uint64_t seed) {
    uint64_t x = seed;
    for (int i = 0; i < 100000; i++)
        x = x * 6364136223846793005ULL + 1442695040888963407ULL;
    sink = x;
    return x;
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    if (geteuid() != 0) {
        printf("jit_null_dispatch: SKIP (needs root)\n");
        return 0;
    }
    long before = fired();
    if (before < 0) {
        printf("jit_null_dispatch: FAIL (cannot read /proc/ish/jit_fault)\n");
        return 1;
    }
    // An iOS device kills the app on a branch to 0 before any handler runs, so
    // the knob refuses there rather than end the app.
    if (arm() == EOPNOTSUPP) {
        printf("jit_null_dispatch: SKIP (not survivable on this host: an iOS device)\n");
        return 0;
    }
    // That arm() fired on this thread's next JIT entry; it is not counted below.
    before = fired();
    // The expected answers, before anything is injected.
    uint64_t want[ROUNDS], seed = 1;
    for (int r = 0; r < ROUNDS; r++)
        seed = want[r] = work(seed);

    // In a child, so a SIGSEGV is reported here rather than ending the test.
    pid_t pid = fork();
    if (pid == 0) {
        uint64_t s = 1;
        for (int r = 0; r < ROUNDS; r++) {
            if (arm() != 0)
                _exit(2);
            s = work(s);
            if (s != want[r])
                _exit(3);
        }
        _exit(0);
    }
    int status = 0;
    test_check(pid > 0 && waitpid(pid, &status, 0) == pid, "fork/waitpid");
    test_check(!WIFSIGNALED(status), "the guest survives a null dispatch (killed by signal %d)",
               WIFSIGNALED(status) ? WTERMSIG(status) : 0);
    test_check(!WIFEXITED(status) || WEXITSTATUS(status) != 2, "/proc/ish/jit_fault takes the write");
    test_check(!WIFEXITED(status) || WEXITSTATUS(status) != 3,
               "the guest's answers after each null dispatch are right");
    test_check(WIFEXITED(status) && WEXITSTATUS(status) == 0, "child status %#x, want 0", status);

    long after = fired();
    test_check(after - before >= ROUNDS, "null dispatches fired: %ld, want %d",
               after - before, ROUNDS);
    printf("jit_null_dispatch: %s\n", failures_total ? "FAIL" : "PASS");
    return failures_total != 0;
}
