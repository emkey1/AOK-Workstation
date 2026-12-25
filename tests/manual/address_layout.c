// Where a 64-bit program's memory is laid out, as Linux lays it out.
//
// The stack of every 64-bit guest was just under 4 GiB, and arm64's address
// space ended at 47 bits. Programs read both off the stack's address:
// AddressSanitizer keeps its shadow over that place on amd64, computed a
// negative size from it on arm64, and ThreadSanitizer knows only the 39, 42
// and 48-bit arm64 layouts. None of them started. Asked here directly, since
// most of the roots have no sanitizer to run:
//
//   - the stack's top is in the last part of the address space, as far down as
//     the architecture's stack randomization reaches and no further;
//   - mappings go below the stack, at least 128 MiB away, and further when
//     RLIMIT_STACK is larger;
//   - a PIE program is two thirds of the way up (amd64, arm64);
//   - the last page of the address space can be mapped, and the one after not;
//   - a stack under `ulimit -s` 512 MiB can really use 400 of them;
//   - system calls take pointers into that stack.
//
// On i386 only the last two are asked: its layout is another one.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "test_common.h"

#define MiB ((uint64_t) 1 << 20)
#define GiB ((uint64_t) 1 << 30)

static uint64_t addr(const volatile void *p) { return (uint64_t) (uintptr_t) p; }

#if defined(__LP64__)
#if defined(__x86_64__)
#define SPACE (((uint64_t) 1 << 47) - 4096)     // the last page is kept back
#define STACK_RND (16 * GiB)
#define PIE_BASE 0x555555554000ull
#define PIE_RND ((uint64_t) 1 << 40)
#elif defined(__aarch64__)
#define SPACE ((uint64_t) 1 << 48)
#define STACK_RND (1 * GiB)
#define PIE_BASE 0xaaaaaaaaa000ull
#define PIE_RND ((uint64_t) 1 << 45)       // up to 33 bits of pages, by configuration
#elif defined(__riscv)
#define SPACE ((uint64_t) 1 << 38)
#define STACK_RND (1 * GiB)
#else
#define SPACE ((uint64_t) 1 << 47)
#define STACK_RND (1 * GiB)
#endif

// The [stack] line of /proc/self/maps.
static int stack_range(uint64_t *lo, uint64_t *hi) {
    FILE *f = fopen("/proc/self/maps", "r");
    char line[512];
    int found = 0;
    while (f != NULL && fgets(line, sizeof line, f) != NULL)
        if (strstr(line, "[stack]") != NULL &&
                sscanf(line, "%llx-%llx", (unsigned long long *) lo, (unsigned long long *) hi) == 2)
            found = 1;
    if (f != NULL)
        fclose(f);
    return found;
}

// `gap` is the least there must be between the stack's top and a mapping.
static void check_layout(const char *when, uint64_t gap) {
    volatile int local = 0;
    uint64_t lo = 0, hi = 0;
    if (!test_check(stack_range(&lo, &hi), "%s: no [stack] in /proc/self/maps", when))
        return;
    test_check(addr(&local) >= lo && addr(&local) < hi, "%s: a local at %#llx is not in the stack, %#llx-%#llx",
            when, (unsigned long long) addr(&local), (unsigned long long) lo, (unsigned long long) hi);
    test_check(hi <= SPACE && SPACE - hi <= STACK_RND + 2 * MiB, "%s: the stack ends at %#llx, wanted within %#llx of %#llx",
            when, (unsigned long long) hi, (unsigned long long) STACK_RND, (unsigned long long) SPACE);
    void *m = mmap(NULL, 1 * MiB, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (test_check(m != MAP_FAILED, "%s: mmap: %s", when, strerror(errno))) {
        test_check(addr(m) < hi && hi - addr(m) >= gap, "%s: a mapping at %#llx, wanted %#llx or more below %#llx",
                when, (unsigned long long) addr(m), (unsigned long long) gap, (unsigned long long) hi);
        munmap(m, 1 * MiB);
    }
}

static void check_edges(void) {
    long page = sysconf(_SC_PAGESIZE);
    uint64_t last = SPACE - (uint64_t) page;
    void *m = mmap((void *) (uintptr_t) last, (size_t) page, PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (m == MAP_FAILED) {
        // The stack can have been put there.
        test_check(errno == EEXIST, "the last page, %#llx: %s", (unsigned long long) last, strerror(errno));
    } else {
        *(volatile char *) m = 7;
        test_check(*(volatile char *) m == 7, "the last page does not hold what is written");
        munmap(m, (size_t) page);
    }
    m = mmap((void *) (uintptr_t) (last + (uint64_t) page), (size_t) page, PROT_READ,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    test_check(m == MAP_FAILED && errno == ENOMEM, "the page after the last: %s, wanted ENOMEM",
            m == MAP_FAILED ? strerror(errno) : "mapped");
}

static void check_pie(void) {
#ifdef PIE_BASE
    FILE *f = fopen("/proc/self/exe", "r");
    unsigned char e[20] = {0};
    size_t n = f != NULL ? fread(e, 1, sizeof e, f) : 0;
    if (f != NULL)
        fclose(f);
    if (n != sizeof e || (e[16] | e[17] << 8) != 3 /* ET_DYN */)
        return;
    uint64_t at = addr((const void *) (uintptr_t) &check_pie);
    test_check(at >= PIE_BASE && at < PIE_BASE + PIE_RND + GiB, "the program is at %#llx, wanted from %#llx",
            (unsigned long long) at, PIE_BASE);
#endif
}
#endif

// Go down `left` bytes of stack, in frames of 64 KiB.
static __attribute__((noinline)) unsigned descend(size_t left) {
    volatile char frame[65536];
    for (size_t i = 0; i < sizeof frame; i += 4096)
        frame[i] = (char) left;
    unsigned sum = left > sizeof frame ? descend(left - sizeof frame) : 0;
    return sum + (unsigned char) frame[4096];
}

static void on_alarm(int sig) { (void) sig; }

// Pointers of every kind into the stack.
static void check_calls(void) {
    char path[] = "/tmp/addrlayXXXXXX", buf[64] = "stack", got[64] = {0}, link[64];
    int fd = mkstemp(path);
    if (!test_check(fd >= 0, "mkstemp: %s", strerror(errno)))
        return;
    struct iovec iov[2] = {{buf, 3}, {buf + 3, 3}}, rio[2] = {{got, 2}, {got + 2, 4}};
    test_check(writev(fd, iov, 2) == 6, "writev: %s", strerror(errno));
    test_check(preadv(fd, rio, 2, 0) == 6 && strcmp(got, "stack") == 0, "preadv: %s", got);
    struct stat st = {0};
    test_check(fstat(fd, &st) == 0 && st.st_size == 6, "fstat: %s", strerror(errno));
    test_check(stat(path, &st) == 0 && st.st_size == 6, "stat: %s", strerror(errno));
    struct timespec ts[2] = {{1000, 0}, {2000, 0}};
    test_check(utimensat(AT_FDCWD, path, ts, 0) == 0 && stat(path, &st) == 0 && st.st_mtime == 2000,
            "utimensat: %s", strerror(errno));
    snprintf(link, sizeof link, "%s.l", path);
    test_check(symlink(path, link) == 0, "symlink: %s", strerror(errno));
    memset(got, 0, sizeof got);
    test_check(readlink(link, got, sizeof got - 1) > 0 && strcmp(got, path) == 0, "readlink: %s", got);
    unlink(link);
    unlink(path);
    close(fd);

    int sv[2];
    test_check(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0, "socketpair: %s", strerror(errno));
    struct msghdr msg = {.msg_iov = iov, .msg_iovlen = 2};
    test_check(sendmsg(sv[0], &msg, 0) == 6, "sendmsg: %s", strerror(errno));
    struct pollfd pfd = {.fd = sv[1], .events = POLLIN};
    struct timespec tenth = {0, 100000000};
    test_check(ppoll(&pfd, 1, &tenth, NULL) == 1 && (pfd.revents & POLLIN), "ppoll: %s", strerror(errno));
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(sv[1], &rfds);
    struct timeval tv = {1, 0};
    test_check(select(sv[1] + 1, &rfds, NULL, NULL, &tv) == 1, "select: %s", strerror(errno));
    memset(got, 0, sizeof got);
    struct msghdr rmsg = {.msg_iov = rio, .msg_iovlen = 2};
    test_check(recvmsg(sv[1], &rmsg, 0) == 6 && strcmp(got, "stack") == 0, "recvmsg: %s", got);
    socklen_t len = sizeof(int);
    int type = 0;
    test_check(getsockopt(sv[0], SOL_SOCKET, SO_TYPE, &type, &len) == 0 && type == SOCK_DGRAM,
            "getsockopt: %s", strerror(errno));
    close(sv[0]);
    close(sv[1]);

    struct sigaction sa = {.sa_handler = on_alarm}, old;
    test_check(sigaction(SIGALRM, &sa, &old) == 0, "sigaction: %s", strerror(errno));
    struct itimerval it = {{0, 0}, {0, 20000}}, was;
    test_check(setitimer(ITIMER_REAL, &it, &was) == 0, "setitimer: %s", strerror(errno));
    struct timespec five = {5, 0}, left = {0, 0};
    test_check(nanosleep(&five, &left) == -1 && errno == EINTR && left.tv_sec >= 1, "nanosleep: %s, %lld left",
            strerror(errno), (long long) left.tv_sec);
    struct utsname un;
    test_check(uname(&un) == 0 && strcmp(un.sysname, "Linux") == 0, "uname: %s", strerror(errno));
    struct rusage ru;
    test_check(getrusage(RUSAGE_SELF, &ru) == 0, "getrusage: %s", strerror(errno));
    // Refused, but not for its pointers.
    struct timeval bad = {0, 2000000};
    errno = 0;
    test_check(settimeofday(&bad, NULL) == -1 && (errno == EPERM || errno == EINVAL), "settimeofday: %s", strerror(errno));
}

static int wait_ok(pid_t pid, const char *what) {
    int st = 0;
    if (!test_check(waitpid(pid, &st, 0) == pid, "%s: waitpid: %s", what, strerror(errno)))
        return 0;
    return test_check(WIFEXITED(st) && WEXITSTATUS(st) == 0, "%s: status %#x", what, st);
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--big") == 0) {
#if defined(__LP64__)
        check_layout("with a 512 MiB stack", 512 * MiB);
#endif
        descend(400 * MiB);
        check_calls();
        return failures_total != 0;
    }
#if defined(__LP64__)
    check_layout("as started", 128 * MiB);
    check_edges();
    check_pie();
#endif
    check_calls();

    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
#if defined(__LP64__)
        struct rlimit rl;
        getrlimit(RLIMIT_STACK, &rl);
        rl.rlim_cur = 512 * MiB;
        if (setrlimit(RLIMIT_STACK, &rl) != 0)
            _exit(3);
        execl("/proc/self/exe", argv[0], "--big", (char *) NULL);
        _exit(4);
#else
        descend(7 * MiB);
        check_calls();
        _exit(failures_total != 0);
#endif
    }
    wait_ok(pid, "a large stack");
    return finish_suite("address_layout");
}
