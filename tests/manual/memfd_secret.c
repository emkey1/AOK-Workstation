// memfd_secret.c -- memory only the processes that map it can read: what the
// descriptor does and refuses, its one size, mappings made before and after it,
// and everyone who may not look (a debugger, process_vm_readv, /proc/PID/mem).
//
// Every answer is Linux 6.12's (x86_64 and i386) and 6.14's. Linux 6.18 gives
// the same but for the lock: it stopped counting this memory against
// RLIMIT_MEMLOCK and showing it locked, which memfd_secret(2) says it does, so
// there those checks are passed over (`counted`). AOK is held to them.
#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <poll.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <unistd.h>
#include "test_common.h"

#define P 4096
#define RW (PROT_READ | PROT_WRITE)
#ifndef F_GET_SEALS
#define F_GET_SEALS 1034
#endif

static void works(const char *label, long ret) {
    test_check(ret == 0, "%s: %ld, %s", label, ret, strerror(errno));
}

static int secret(unsigned long flags) { return (int) syscall(447, flags); }

static sigjmp_buf fault_jump;
static volatile sig_atomic_t fault_code;
static void on_fault(int sig, siginfo_t *info, void *ctx) {
    (void) ctx;
    fault_code = info->si_code;
    siglongjmp(fault_jump, sig);
}
// The signal touching it raises, or 0.
static int touch(volatile char *p, int write_it) {
    fault_code = 0;
    int sig = sigsetjmp(fault_jump, 1);
    if (sig != 0)
        return sig;
    if (write_it)
        *p = 'x';
    else
        (void) *p;
    return 0;
}

static char *map(int fd, size_t len, off_t off) {
    char *p = mmap(NULL, len, RW, MAP_SHARED, fd, off);
    test_check(p != MAP_FAILED, "mmap %zu at %ld: %s", len, (long) off, strerror(errno));
    return p;
}
static int make(size_t size) {
    int fd = secret(0);
    test_check(fd >= 0, "memfd_secret: %s", strerror(errno));
    if (size != 0)
        works("ftruncate", ftruncate(fd, (off_t) size));
    return fd;
}
static long mmap_errno(int fd, size_t len, int prot, int flags) {
    void *p = mmap(NULL, len, prot, flags, fd, 0);
    if (p == MAP_FAILED)
        return -1;
    munmap(p, len);
    return 0;
}

static long status_kb(const char *key) {
    char line[256];
    long kb = -1;
    FILE *f = fopen("/proc/self/status", "r");
    while (f != NULL && fgets(line, sizeof(line), f) != NULL)
        if (strncmp(line, key, strlen(key)) == 0)
            sscanf(line + strlen(key) + 1, "%ld", &kb);
    if (f != NULL)
        fclose(f);
    return kb;
}
// The smaps header line and VmFlags of the mapping holding `addr`.
static void smaps_of(const void *addr, char *head, char *flags, size_t size) {
    char line[512];
    int in = 0;
    head[0] = flags[0] = '\0';
    FILE *f = fopen("/proc/self/smaps", "r");
    while (f != NULL && fgets(line, sizeof(line), f) != NULL) {
        unsigned long long from, to;
        char perms[8];
        if (sscanf(line, "%llx-%llx %7s", &from, &to, perms) == 3) {
            in = from <= (uintptr_t) addr && (uintptr_t) addr < to;
            if (in)
                snprintf(head, size, "%s", line);
        } else if (in && strncmp(line, "VmFlags:", 8) == 0) {
            line[strcspn(line, "\n")] = ' ';
            snprintf(flags, size, "%s", line);
        }
    }
    if (f != NULL)
        fclose(f);
}

// Does this kernel count it as locked memory? (Set by main.)
static int counted;
static void ask_counted(void) {
    struct utsname un;
    uname(&un);
    long before = status_kb("VmLck");
    int fd = make(2 * P);
    char *p = map(fd, 2 * P, 0);
    counted = status_kb("VmLck") - before == 8 || strstr(un.release, "aok") != NULL;
    if (!counted)
        test_logf("  %s does not count this memory as locked\n", un.release);
    munmap(p, 2 * P);
    close(fd);
}

static void creating(void) {
    test_check_errno("flags 1", secret(1), EINVAL);
    test_check_errno("flags O_NONBLOCK", secret(O_NONBLOCK), EINVAL);
    test_check_errno("flags -1", secret(-1UL), EINVAL);
    int fd = secret(O_CLOEXEC);
    test_check_eq("O_CLOEXEC sets it", fcntl(fd, F_GETFD), FD_CLOEXEC);
    close(fd);
    fd = make(0);
    test_check_eq("and without it, not", fcntl(fd, F_GETFD), 0);
    test_check_eq("opened to read and write", fcntl(fd, F_GETFL) & O_ACCMODE, O_RDWR);

    char link[64], name[128] = "";
    snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, name, sizeof(name) - 1);
    name[n > 0 ? n : 0] = '\0';
    test_check(strcmp(name, "/secretmem (deleted)") == 0, "its link reads '%s'", name);

    struct stat st;
    works("fstat", fstat(fd, &st));
    test_check_eq("mode", st.st_mode, S_IFREG | 0600);
    test_check_eq("nlink", (long long) st.st_nlink, 1);
    test_check_eq("size", (long long) st.st_size, 0);
    test_check_eq("uid", st.st_uid, geteuid());
    struct statfs sf;
    works("fstatfs", fstatfs(fd, &sf));
    test_check_eq("magic", (long long) (unsigned) sf.f_type, 0x5345434d);

    test_check_errno("reopened to read", open(link, O_RDONLY), ENXIO);
    test_check_errno("reopened to write", open(link, O_RDWR), ENXIO);
    int path = open(link, O_PATH);
    test_check(path >= 0, "an O_PATH handle on it: %s", strerror(errno));
    struct stat same;
    test_check(path >= 0 && fstat(path, &same) == 0 && same.st_ino == st.st_ino, "the handle is on the same file");
    close(path);

    works("fchmod", fchmod(fd, 0640));
    struct timespec times[2] = {{1000, 5}, {2000, 6}};
    works("futimens", futimens(fd, times));
    fstat(fd, &st);
    test_check_eq("the mode it was given", st.st_mode, S_IFREG | 0640);
    test_check_eq("the time it was given", (long long) st.st_mtime, 2000);
    close(fd);
}

static void not_a_file(void) {
    int fd = make(P);
    char b[16] = "hello";
    struct iovec iov = {b, 5};
    test_check_errno("read", read(fd, b, 5), EINVAL);
    test_check_errno("read of nothing", read(fd, b, 0), EINVAL);
    test_check_errno("write", write(fd, b, 5), EINVAL);
    test_check_errno("readv", readv(fd, &iov, 1), EINVAL);
    test_check_errno("pread", pread(fd, b, 5, 0), ESPIPE);
    test_check_errno("pwrite", pwrite(fd, b, 5, 0), ESPIPE);
    test_check_errno("lseek", lseek(fd, 0, SEEK_CUR), ESPIPE);
    test_check_errno("fsync", fsync(fd), EINVAL);
    test_check_errno("fallocate", fallocate(fd, 0, 0, P), EOPNOTSUPP);
    test_check_errno("F_GET_SEALS", fcntl(fd, F_GET_SEALS), EINVAL);
    int left = -1;
    if (counted) { // 6.18 has no FIONREAD for it, either
        works("FIONREAD", ioctl(fd, FIONREAD, &left));
        test_check_eq("FIONREAD says its size", left, P);
    }
    struct pollfd pfd = {fd, POLLIN | POLLOUT, 0};
    test_check_eq("poll", poll(&pfd, 1, 0), 1);
    test_check_eq("poll says", pfd.revents, POLLIN | POLLOUT);
    int pipefd[2];
    off_t off = 0;
    if (pipe(pipefd) != 0)
        return;
    test_check_errno("sendfile", sendfile(pipefd[1], fd, &off, 5), ESPIPE);
    test_check_errno("splice", splice(fd, NULL, pipefd[1], NULL, 5, 0), EINVAL);
    int other = (int) syscall(SYS_memfd_create, "other", 0);
    loff_t from = 0;
    test_check_errno("copy_file_range", syscall(SYS_copy_file_range, fd, &from, other, NULL, 5, 0), EXDEV);
    close(other);
    close(pipefd[0]);
    close(pipefd[1]);
    close(fd);
}

// Its size is given once, before or after it is mapped.
static void one_size(void) {
    int fd = make(0);
    char *early = map(fd, 2 * P, 0);
    test_check_eq("no memory behind it yet", touch(early, 0), SIGBUS);
    test_check_eq("BUS_ADRERR", fault_code, 2);
    works("ftruncate to 0", ftruncate(fd, 0));
    test_check_errno("ftruncate to -1", ftruncate(fd, -1), EINVAL);
    works("ftruncate", ftruncate(fd, P + 100));
    test_check_errno("again, to the same", ftruncate(fd, P + 100), EINVAL);
    test_check_errno("again, larger", ftruncate(fd, 3 * P), EINVAL);
    test_check_errno("again, to 0", ftruncate(fd, 0), EINVAL);
    test_check_eq("the older mapping has it now", touch(early, 1), 0);
    test_check_eq("to the end of its last page", touch(early + 2 * P - 1, 1), 0);
    test_check_eq("which began as zeroes", early[P + 200], 0);
    char *later = map(fd, 2 * P, 0);
    test_check(later[0] == 'x' && later[2 * P - 1] == 'x', "a second mapping sees the same");
    char *second = map(fd, P, P);
    test_check_eq("and one of its second page", second[P - 1], 'x');
    char *past = map(fd, P, 16 * P);
    test_check_eq("past its end", touch(past, 0), SIGBUS);
    munmap(early, 2 * P);
    strcpy(later, "still");
    char *again = map(fd, P, 0);
    test_check(strcmp(again, "still") == 0, "one mapping gone, the others stay");
    close(fd);
    test_check(strcmp(again, "still") == 0, "and it outlives the descriptor");
    munmap(again, P);
    munmap(later, 2 * P);
    munmap(second, P);
    munmap(past, P);

    fd = make(0);
    works("a size nothing could hold", ftruncate(fd, 1LL << 40));
    close(fd);
}

static void mapping_rules(void) {
    int fd = make(4 * P);
    test_check_errno("private", mmap_errno(fd, P, RW, MAP_PRIVATE), EINVAL);
    test_check_errno("executable", mmap_errno(fd, P, PROT_READ | PROT_EXEC, MAP_SHARED), EPERM);
    test_check_errno("both", mmap_errno(fd, P, PROT_READ | PROT_EXEC, MAP_PRIVATE), EPERM);
    works("read-only", mmap_errno(fd, P, PROT_READ, MAP_SHARED));
    char *p = map(fd, 4 * P, 0);
    strcpy(p, "kept");
    test_check_errno("mprotect to run it", mprotect(p, P, PROT_READ | PROT_EXEC), EACCES);
    works("mprotect to nothing", mprotect(p, P, PROT_NONE));
    test_check_eq("then it faults", touch(p, 0), SIGSEGV);
    works("and back", mprotect(p, P, RW));
    test_check_errno("msync", msync(p, P, MS_SYNC), EINVAL);
    char *grown = mremap(p, 2 * P, 3 * P, MREMAP_MAYMOVE);
    test_check(grown != MAP_FAILED && strcmp(grown, "kept") == 0, "mremap: %s", strerror(errno));
    test_check_eq("what it grew into is the file", touch(grown + 2 * P, 1), 0);
    test_check_eq("MADV_DONTDUMP", madvise(grown, P, MADV_DONTDUMP), 0);
    test_check(strcmp(grown, "kept") == 0, "its contents are what they were");
    close(fd);
}

static void locked(void) {
    char head[512], flags[512];
    long before = status_kb("VmLck");
    int fd = make(2 * P);
    char *p = map(fd, 2 * P, 0);
    long after = status_kb("VmLck");
    smaps_of(p, head, flags, sizeof(head));
    test_check(strstr(head, " rw-s ") != NULL && strstr(head, "/secretmem (deleted)") != NULL, "smaps names it: %s", head);
    test_check(strstr(flags, " dd ") != NULL, "it is left out of a core dump: %s", flags);
    if (!counted) {
        close(fd);
        return;
    }
    test_check_eq("locked as it is mapped", after - before, 8);
    test_check(strstr(flags, " lo ") != NULL, "and marked so: %s", flags);
    works("munlock", munlock(p, 2 * P));
    test_check_eq("does not unlock it", status_kb("VmLck") - before, 8);
    works("munlockall", munlockall());
    test_check_eq("nor does munlockall", status_kb("VmLck") - before, 8);
    test_check_errno("mlock", mlock(p, P), ENOMEM);
    test_check_errno("MADV_DONTNEED", madvise(p, P, MADV_DONTNEED), EINVAL);
    pid_t child = fork();
    if (child == 0) {
        p[0] = 'c';
        _exit(status_kb("VmLck") == 0 ? 0 : 1);
    }
    int status;
    waitpid(child, &status, 0);
    test_check(WIFEXITED(status) && WEXITSTATUS(status) == 0, "a child has it, not locked");
    test_check_eq("and shares it", p[0], 'c');
    munmap(p, 2 * P);
    test_check_eq("unmapped, it is not counted", status_kb("VmLck") - before, 0);
    close(fd);
}

// RLIMIT_MEMLOCK, for a process without CAP_IPC_LOCK.
static void limited(void) {
    if (!counted)
        return;
    pid_t child = fork();
    if (child == 0) {
        struct rlimit limit = {4 * P, 4 * P}, none = {0, 0};
        setrlimit(RLIMIT_MEMLOCK, &limit);
        if (geteuid() == 0 && (setgid(65534) != 0 || setuid(65534) != 0))
            _exit(9);
        int fd = secret(0);
        if (fd < 0 || ftruncate(fd, 16 * P) != 0)
            _exit(8);
        if (mmap_errno(fd, 8 * P, RW, MAP_SHARED) != -1 || errno != EAGAIN)
            _exit(1);
        if (mmap(NULL, 4 * P, RW, MAP_SHARED, fd, 0) == MAP_FAILED)
            _exit(2);
        if (mmap_errno(fd, P, RW, MAP_SHARED) != -1 || errno != EAGAIN)
            _exit(3);
        setrlimit(RLIMIT_MEMLOCK, &none);
        if (mmap_errno(fd, P, RW, MAP_SHARED) != -1 || errno != EAGAIN)
            _exit(4);
        _exit(0);
    }
    int status;
    waitpid(child, &status, 0);
    test_check(WIFEXITED(status) && WEXITSTATUS(status) == 0, "RLIMIT_MEMLOCK: step %d", WEXITSTATUS(status));
}

static long raw_ptrace(long req, pid_t pid, void *addr, void *data) {
    return syscall(SYS_ptrace, req, pid, addr, data);
}

// Who may not look.
static void out_of_reach(void) {
    int fd = make(2 * P);
    char *p = map(fd, 2 * P, 0);
    strcpy(p, "password");
    // The control: the same ways in work for ordinary memory beside it.
    char *plain = mmap(NULL, P, RW, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    strcpy(plain, "ordinary");
    char got[16] = "";
    struct iovec mine = {got, 8}, theirs = {p, 8}, control = {plain, 8};

    int mem = open("/proc/self/mem", O_RDWR);
    test_check_eq("/proc/self/mem, ordinary", pread(mem, got, 8, (off_t) (uintptr_t) plain), 8);
    test_check_errno("/proc/self/mem read", pread(mem, got, 8, (off_t) (uintptr_t) p), EIO);
    test_check_errno("/proc/self/mem write", pwrite(mem, "PASSWORD", 8, (off_t) (uintptr_t) p), EIO);
    close(mem);

    pid_t child = fork();
    if (child == 0) {
        raw_ptrace(PTRACE_TRACEME, 0, NULL, NULL);
        raise(SIGSTOP);
        _exit(strcmp(p, "password") == 0 ? 0 : 1);
    }
    int status;
    waitpid(child, &status, WUNTRACED);
    long word = 0;
    test_check_eq("process_vm_readv, ordinary", process_vm_readv(child, &mine, 1, &control, 1, 0), 8);
    memset(got, 0, sizeof(got));
    test_check_errno("process_vm_readv", process_vm_readv(child, &mine, 1, &theirs, 1, 0), EFAULT);
    test_check_errno("process_vm_writev", process_vm_writev(child, &mine, 1, &theirs, 1, 0), EFAULT);
    test_check_eq("PTRACE_PEEKDATA, ordinary", raw_ptrace(PTRACE_PEEKDATA, child, plain, &word), 0);
    word = 0;
    test_check_errno("PTRACE_PEEKDATA", raw_ptrace(PTRACE_PEEKDATA, child, p, &word), EIO);
    test_check_errno("PTRACE_POKEDATA", raw_ptrace(PTRACE_POKEDATA, child, p, NULL), EIO);
    test_check(word == 0 && got[0] == '\0', "nothing was read");
    raw_ptrace(PTRACE_CONT, child, NULL, NULL);
    waitpid(child, &status, 0);
    test_check(WIFEXITED(status) && WEXITSTATUS(status) == 0, "nothing was written");

    int pipefd[2];
    if (pipe(pipefd) != 0)
        return;
    struct iovec whole = {p, 8};
    test_check_errno("vmsplice", vmsplice(pipefd[1], &whole, 1, 0), EFAULT);
    test_check_errno("a shared futex", syscall(SYS_futex, p, FUTEX_WAKE, 1, NULL, NULL, 0), EFAULT);
    test_check_errno("waiting on one", syscall(SYS_futex, p, FUTEX_WAIT, 1, NULL, NULL, 0), EFAULT);
    test_check_eq("a private one", syscall(SYS_futex, p, FUTEX_WAKE | FUTEX_PRIVATE_FLAG, 1, NULL, NULL, 0), 0);
    // Its own process hands it out by an ordinary copy.
    test_check_eq("write(2) from it", write(pipefd[1], p, 8), 8);
    test_check_eq("read(2) into it", read(pipefd[0], p + P, 8), 8);
    test_check(memcmp(p + P, "password", 8) == 0, "and the bytes are right");
    close(pipefd[0]);
    close(pipefd[1]);
    close(fd);
}

// Mappings made, replaced and dropped while the file is given its size.
struct race { int fd; pthread_barrier_t *go; int bad; };
static void *race_maps(void *arg) {
    struct race *r = arg;
    pthread_barrier_wait(r->go);
    char *at = mmap(NULL, 4 * P, RW, MAP_SHARED, r->fd, 0);
    for (int i = 0; i < 20 && at != MAP_FAILED; i++)
        at = mmap(at, 4 * P, RW, MAP_SHARED | MAP_FIXED, r->fd, 0); // over its own older one
    if (at == MAP_FAILED)
        r->bad = 1;
    else
        munmap(at, 4 * P);
    return NULL;
}
static void racing(void) {
    int bad = 0;
    for (int round = 0; round < 60; round++) {
        int fd = make(0);
        char *before = map(fd, 4 * P, 0);
        pthread_barrier_t go;
        pthread_barrier_init(&go, NULL, 4);
        struct race r = {fd, &go, 0};
        pthread_t threads[3];
        for (int i = 0; i < 3; i++)
            pthread_create(&threads[i], NULL, race_maps, &r);
        pthread_barrier_wait(&go);
        if (ftruncate(fd, 4 * P) != 0)
            bad++;
        before[3 * P] = (char) (round + 1);
        for (int i = 0; i < 3; i++)
            pthread_join(threads[i], NULL);
        char *after = map(fd, 4 * P, 0);
        if (after[3 * P] != (char) (round + 1) || r.bad)
            bad++;
        munmap(before, 4 * P);
        munmap(after, 4 * P);
        close(fd);
        pthread_barrier_destroy(&go);
    }
    test_check_eq("rounds that went wrong", bad, 0);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(60));
    int fd = secret(0);
    if (fd < 0 && errno == ENOSYS) {
        printf("SKIP memfd_secret: this kernel has none\n");
        return 77;
    }
    close(fd);
    struct sigaction sa = {.sa_sigaction = on_fault, .sa_flags = SA_SIGINFO};
    sigaction(SIGBUS, &sa, NULL);
    sigaction(SIGSEGV, &sa, NULL);
    ask_counted();
    creating();
    not_a_file();
    one_size();
    mapping_rules();
    locked();
    limited();
    out_of_reach();
    racing();
    return finish_suite("memfd_secret");
}
