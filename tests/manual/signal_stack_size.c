// AT_MINSIGSTKSZ (glibc's sysconf(_SC_MINSIGSTKSZ)) on every architecture: at
// least what a signal's frame takes of the stack, measured. Linux has written
// it on arm64 since 4.18, on x86 since 5.14, on powerpc since 5.17 and on
// riscv since 6.5; AOK had it on x86 alone. And sigaltstack refuses a stack
// below the architecture's MINSIGSTKSZ, where a frame would not fit.
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

#include "test_common.h"

#if defined(__powerpc64__)
#define LEAST 8192
#elif defined(__aarch64__)
#define LEAST 5120
#else
#define LEAST 2048
#endif

static volatile uintptr_t low;

static void on_signal(int sig, siginfo_t *info, void *uc) {
    uintptr_t here = (uintptr_t) &sig, a = (uintptr_t) info, b = (uintptr_t) uc;
    low = a < b ? a : b;
    test_check(here < low, "the handler's own stack is below the frame");
}

static int install(char *stack, size_t size) {
    stack_t ss;
    memset(&ss, 0, sizeof(ss));
    ss.ss_sp = stack;
    ss.ss_size = size;
    // The system call: musl's sigaltstack has a least size of its own.
    return syscall(SYS_sigaltstack, &ss, NULL) == 0 ? 0 : errno;
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    unsigned long least = getauxval(51);
    test_logf("AT_MINSIGSTKSZ %lu\n", least);
    test_check(least >= 1024 && least < 65536, "AT_MINSIGSTKSZ is %lu", least);

    // A stack of just that much and room for the handler: the frame's records
    // are within the reported size of the top.
    size_t size = least + 16384;
    char *map = mmap(NULL, size + 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    test_check(map != MAP_FAILED, "mmap");
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = on_signal;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigaction(SIGUSR1, &sa, NULL);
    for (unsigned odd = 0; odd < 16; odd += 5) {    // a top that is not aligned costs more
        char *stack = map + 65536 - odd;
        int err = install(stack, size);
        test_check(err == 0, "sigaltstack(%zu): %s", size, strerror(err));
        low = 0;
        raise(SIGUSR1);
        uintptr_t top = (uintptr_t) stack + size;
        test_check(low != 0 && low < top && top - low <= least,
            "the frame takes %lu bytes at least, AT_MINSIGSTKSZ says %lu", (unsigned long) (top - low), least);
        test_logf("frame: %lu\n", (unsigned long) (top - low));
    }

    int err = install(map, LEAST - 1);
    test_check(err == ENOMEM, "sigaltstack(%d): %s, wanted ENOMEM", LEAST - 1, strerror(err));
    err = install(map, LEAST);
    test_check(err == 0, "sigaltstack(%d): %s", LEAST, strerror(err));

#if defined(__powerpc64__)
    const char *base = (const char *) getauxval(24), *platform = (const char *) getauxval(15);
    test_check(base != NULL && platform != NULL && strcmp(base, platform) == 0, "AT_BASE_PLATFORM is %s, AT_PLATFORM %s",
        base ? base : "absent", platform ? platform : "absent");
#endif
    return finish_suite("signal_stack_size");
}
