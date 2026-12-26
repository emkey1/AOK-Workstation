// process_vm_writev, process_mrelease, mseal and cachestat (311, 448, 462, 451
// on amd64), and what posix_fadvise refuses.
//
// AOK answered ENOSYS to the first four, and 0 to any posix_fadvise. Every answer
// here is what Linux 6.18 gave (this passes there).
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include "test_common.h"

static long page;

static void ok(const char *what, long got, long want) {
    test_check(got == want, "%s: %ld (%s), wanted %ld", what, got, got < 0 ? strerror(errno) : "", want);
}
#define no test_check_errno

// The calls as they are: the C library may have no name for them.
static long vm_write(pid_t pid, const void *local, unsigned long nl, const void *remote, unsigned long nr, unsigned long flags) {
    return syscall(SYS_process_vm_writev, (long) pid, local, nl, remote, nr, flags);
}
static long mrelease(int pidfd, unsigned flags) {
    return syscall(448, pidfd, flags);
}
static long seal(void *p, unsigned long len, unsigned long flags) {
    return syscall(462, p, len, flags);
}

static void test_write(void) {
    pid_t me = getpid();
    static char src[] = "hello world", dst[200], fill[200];
    struct iovec l[2] = {{src, 5}, {src + 5, 6}}, r[2] = {{dst, 3}, {dst + 100, 8}};
    ok("two parts into two", vm_write(me, l, 2, r, 2, 0), 11);
    test_check(memcmp(dst, "hel", 4) == 0 && memcmp(dst + 100, "lo world", 9) == 0, "%s, %s", dst, dst + 100);
    no("flags", vm_write(me, l, 2, r, 2, 1), EINVAL);
    no("nobody", vm_write(0x3fffffff, l, 2, r, 2, 0), ESRCH);
    no("pid 0", vm_write(0, l, 2, r, 2, 0), ESRCH);
    no("pid -1", vm_write(-1, l, 2, r, 2, 0), ESRCH);
    ok("from nothing", vm_write(me, l, 0, r, 2, 0), 0);
    ok("to nothing", vm_write(me, l, 2, r, 0, 0), 0);
    no("1025 parts", vm_write(me, l, 1025, r, 1, 0), EINVAL);
    no("into 1025 parts", vm_write(me, l, 1, r, 1025, 0), EINVAL);
    no("a bad list", vm_write(me, (void *) 8, 1, r, 1, 0), EFAULT);
    no("a bad list there", vm_write(me, l, 1, (void *) 8, 1, 0), EFAULT);

    char *m = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    munmap(m + page, page);
    struct iovec one = {fill, 200}, there = {m + page - 96, 200};
    ok("up to the end of the mapping", vm_write(me, &one, 1, &there, 1, 0), 96);
    there.iov_base = m + page;
    no("past it", vm_write(me, &one, 1, &there, 1, 0), EFAULT);
    there = (struct iovec) {m, 10};
    mprotect(m, page, PROT_READ);
    no("a read-only page", vm_write(me, &one, 1, &there, 1, 0), EFAULT);
    mprotect(m, page, PROT_READ | PROT_WRITE);
    one.iov_base = (void *) 8;
    no("from a bad address", vm_write(me, &one, 1, &there, 1, 0), EFAULT);

    // A forked child still shares the page: only its copy changes.
    strcpy(m, "both");
    int hold[2];
    test_check(pipe(hold) == 0, "pipe");
    pid_t child = fork();
    if (child == 0) {
        char c;
        close(hold[1]);
        _exit(read(hold[0], &c, 1) == 1 && strcmp(m, "mine") == 0 ? 7 : 1);
    }
    one = (struct iovec) {"mine", 5};
    there = (struct iovec) {m, 5};
    ok("into a child", vm_write(child, &one, 1, &there, 1, 0), 5);
    test_check(strcmp(m, "both") == 0, "the parent still has \"%s\"", m);
    int status;
    test_check(write(hold[1], "x", 1) == 1 && waitpid(child, &status, 0) == child && WIFEXITED(status) &&
            WEXITSTATUS(status) == 7, "the child has \"mine\": %x", status);
    munmap(m, page);
}

static void test_mrelease(void) {
    int hold[2];
    test_check(pipe(hold) == 0, "pipe");
    pid_t child = fork();
    if (child == 0) {
        pause();
        _exit(0);
    }
    int fd = syscall(SYS_pidfd_open, child, 0);
    no("one that lives", mrelease(fd, 0), EINVAL);
    no("flags", mrelease(fd, 1), EINVAL);
    no("a bad descriptor", mrelease(99, 0), EBADF);
    no("not a pidfd", mrelease(hold[0], 0), EBADF);
    kill(child, SIGKILL);
    siginfo_t info;
    waitid(P_PID, child, &info, WEXITED | WNOWAIT);
    no("a zombie has no memory", mrelease(fd, 0), ESRCH);
    waitpid(child, NULL, 0);
    no("nor has one that is gone", mrelease(fd, 0), ESRCH);
    close(fd);
    close(hold[0]);
    close(hold[1]);
}

static void test_unprivileged(void) {
    if (geteuid() != 0)
        return;
    static char target[8];
    pid_t child = fork();
    if (child == 0) {
        failures_total = 0;
        test_check(setgid(1000) == 0 && setuid(1000) == 0, "give up root");
        struct iovec one = {"no", 3}, there = {target, 3};
        no("into root's process", vm_write(getppid(), &one, 1, &there, 1, 0), EPERM);
        fflush(stdout);
        _exit(failures_total != 0);
    }
    int status;
    test_check(waitpid(child, &status, 0) == child && status == 0 && target[0] == 0, "another user: %x", status);
}

static void *anon(int pages) {
    return mmap(NULL, pages * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
}

static int sealed_in_smaps(void *p) {
    FILE *f = fopen("/proc/self/smaps", "r");
    char line[600];
    int in = 0, found = -1;
    while (f != NULL && fgets(line, sizeof(line), f)) {
        unsigned long from, to;
        if (sscanf(line, "%lx-%lx ", &from, &to) == 2)
            in = (uintptr_t) p >= from && (uintptr_t) p < to;
        else if (in && strncmp(line, "VmFlags:", 8) == 0)
            found = strstr(line, " sl") != NULL;
    }
    if (f != NULL)
        fclose(f);
    return found;
}

static void test_seal(void) {
    char *m = anon(6);
    no("flags", seal(m, page, 1), EINVAL);
    no("not aligned", seal(m + 1, page, 0), EINVAL);
    ok("nothing", seal(m, 0, 0), 0);
    no("past the end of memory", seal(m, -1UL, 0), sizeof(long) == 8 ? EINVAL : ENOMEM);
    ok("one page", seal(m, 1, 0), 0);
    ok("again", seal(m, page, 0), 0);
    no("mprotect", mprotect(m, page, PROT_READ), EPERM);
    no("mprotect to what it is", mprotect(m, page, PROT_READ | PROT_WRITE), EPERM);
    no("munmap", munmap(m, page), EPERM);
    no("munmap of it and the next", munmap(m, 2 * page), EPERM);
    no("mprotect of the page before and it", mprotect(m, 2 * page, PROT_READ), EPERM);
    m[page] = 1;
    ok("the next is not sealed", mprotect(m + page, page, PROT_READ), 0);
    ok("and back", mprotect(m + page, page, PROT_READ | PROT_WRITE), 0);
    test_check(mremap(m, page, 2 * page, MREMAP_MAYMOVE) == MAP_FAILED && errno == EPERM, "mremap: %s", strerror(errno));
    test_check(mremap(m + page, page, page, MREMAP_MAYMOVE | MREMAP_FIXED, m) == MAP_FAILED && errno == EPERM,
            "mremap onto it: %s", strerror(errno));
    test_check(mmap(m, page, PROT_READ, MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == MAP_FAILED && errno == EPERM,
            "mmap over it: %s", strerror(errno));
    m[0] = 5;
    test_check(m[0] == 5, "it can be written");
    ok("madvise, while it can be written", madvise(m, page, MADV_DONTNEED), 0);
    test_check(m[0] == 0, "and it did");
    ok("msync", msync(m, page, MS_SYNC), 0);
    if (!test_in_foreign_proc_chroot()) {
        ok("smaps says sl", sealed_in_smaps(m), 1);
        ok("not of the next", sealed_in_smaps(m + page), 0);
    }

    // All of the range or none of it.
    munmap(m + 4 * page, page);
    no("across a hole", seal(m + 3 * page, 3 * page, 0), ENOMEM);
    ok("the page before is not sealed", munmap(m + 3 * page, page), 0);

    // What can only be read may not be thrown away either.
    m[2 * page] = 9;
    mprotect(m + 2 * page, page, PROT_READ);
    ok("a read-only page", seal(m + 2 * page, page, 0), 0);
    no("madvise of that", madvise(m + 2 * page, page, MADV_DONTNEED), EPERM);
    test_check(m[2 * page] == 9, "it is still there");
    ok("an advice that throws nothing away", madvise(m + 2 * page, page, MADV_WILLNEED), 0);

    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        failures_total = 0;
        no("munmap in a child", munmap(m, page), EPERM);
        no("mprotect in a child", mprotect(m + 2 * page, page, PROT_READ | PROT_WRITE), EPERM);
        fflush(stdout);
        _exit(failures_total != 0);
    }
    int status;
    test_check(waitpid(child, &status, 0) == child && status == 0, "a child has the seals too: %x", status);
}

static struct { uint64_t cache, dirty, writeback, evicted, recently; } cs;
static long cachestat_(int fd, uint64_t off, uint64_t len, unsigned flags) {
    uint64_t range[2] = {off, len};
    memset(&cs, 0x55, sizeof(cs));
    return syscall(451, fd, range, &cs, flags);
}

static void test_cachestat(void) {
    char name[] = "/tmp/cachestatXXXXXX";
    int fd = mkstemp(name);
    char *data = calloc(3, page);
    test_check(write(fd, data, 3 * page) == 3 * page && pread(fd, data, 3 * page, 0) == 3 * page, "write three pages");
    ok("all of it", cachestat_(fd, 0, 0, 0), 0);
    test_check(cs.cache == 3 && cs.evicted == 0, "three pages: %llu, %llu evicted", (long long) cs.cache, (long long) cs.evicted);
    ok("one byte", cachestat_(fd, page + 5, 1, 0), 0);
    ok("  one page", cs.cache, 1);
    ok("two bytes across pages", cachestat_(fd, page - 1, 2, 0), 0);
    ok("  two pages", cs.cache, 2);
    ok("past the end", cachestat_(fd, 1 << 24, 1, 0), 0);
    ok("  none", cs.cache, 0);
    no("flags", cachestat_(fd, 0, 0, 1), EINVAL);
    no("a bad descriptor", cachestat_(99, 0, 0, 9), EBADF);
    uint64_t range[2] = {0, 0};
    no("no range", syscall(451, fd, NULL, &cs, 0), EFAULT);
    no("no answer", syscall(451, fd, range, NULL, 0), EFAULT);
    int p[2], path = open(name, O_PATH), null = open("/dev/null", O_RDONLY);
    test_check(pipe(p) == 0, "pipe");
    no("an O_PATH descriptor", cachestat_(path, 0, 0, 0), EBADF);
    ok("a pipe", cachestat_(p[0], 0, 0, 0), 0);
    ok("  none", cs.cache, 0);
    ok("a device", cachestat_(null, 0, 0, 0), 0);
    ok("  none", cs.cache, 0);
    if (geteuid() == 0) {
        fchmod(fd, 0644);
        fflush(stdout);
        pid_t child = fork();
        if (child == 0) {
            failures_total = 0;
            test_check(setgid(1000) == 0 && setuid(1000) == 0, "give up root");
            no("another user's file", cachestat_(open(name, O_RDONLY), 0, 0, 0), EPERM);
            fflush(stdout);
            _exit(failures_total != 0);
        }
        int status;
        test_check(waitpid(child, &status, 0) == child && status == 0, "another user: %x", status);
    }

    // posix_fadvise answers with the error itself.
    for (int advice = 0; advice < 6; advice++)
        ok("posix_fadvise", posix_fadvise(fd, 0, 10, advice), 0);
    ok("an unknown advice", posix_fadvise(fd, 0, 10, 99), EINVAL);
    ok("a negative length", posix_fadvise(fd, 0, -1, POSIX_FADV_WILLNEED), EINVAL);
    ok("a pipe", posix_fadvise(p[0], 0, 0, 0), ESPIPE);
    ok("a bad descriptor", posix_fadvise(99, 0, 0, 99), EBADF);
    ok("an O_PATH descriptor", posix_fadvise(path, 0, 0, 0), EBADF);
    ok("a device", posix_fadvise(null, 0, 0, 0), 0);
    ok("an unknown advice to a device", posix_fadvise(null, 0, 0, 99), EINVAL);
    unlink(name);
    free(data);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(60));
    page = sysconf(_SC_PAGESIZE);
    test_write();
    test_mrelease();
    test_unprivileged();
    test_seal();
    test_cachestat();
    return finish_suite("process_mem_calls");
}
