// What the calls about files and descriptors say of a bad argument, and which of two
// errors comes first.
//
// Build: gcc -O2 -o file_call_errors file_call_errors.c
#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/msg.h>
#include <sys/resource.h>
#include <sys/sendfile.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SYS_faccessat2
#define SYS_faccessat2 439
#endif
#ifndef MAP_SHARED_VALIDATE
#define MAP_SHARED_VALIDATE 3
#endif

static int failures;

static void expect(int line, const char *what, long got, int err, long want) {
    if (got == -1)
        got = -err;
    if (got == want)
        return;
    printf("  FAIL: line %d: %s: %ld (%s), not %ld\n", line, what, got, got < 0 ? strerror((int) -got) : "", want);
    failures++;
}
#define E(call, want) do { errno = 0; long r_ = (long) (call); int e_ = errno; expect(__LINE__, #call, r_, e_, want); } while (0)
#define FD(call, want) do { errno = 0; long r_ = (long) (call); int e_ = errno; if (r_ >= 0) { close((int) r_); r_ = 0; } \
    expect(__LINE__, #call, r_, e_, want); } while (0)

int main(void) {
    alarm(60);
    long page = sysconf(_SC_PAGESIZE);
    char dir[] = "/tmp/fceXXXXXX";
    if (mkdtemp(dir) == NULL || chdir(dir) != 0)
        return 1;
    int file = open("file", O_CREAT | O_RDWR, 0644), append = open("app", O_CREAT | O_RDWR | O_APPEND, 0644),
        here = open(".", O_RDONLY | O_DIRECTORY), path = open("file", O_PATH), maps = open("/proc/self/maps", O_RDONLY),
        zero = open("/dev/zero", O_RDWR), rdonly = open("file", O_RDONLY), p[2], q[2];
    if (pipe(p) != 0 || pipe(q) != 0 || write(p[1], "0123456789", 10) != 10 || ftruncate(file, page) != 0)
        return 1;

    // Past the largest offset there is.
    E(fallocate(file, 0, INT64_MAX - 1023, 1024), -EFBIG);
    E(fallocate(file, 0, 1024, INT64_MAX - 1023), -EFBIG);
    E(fallocate(file, 0, -1, 1), -EINVAL);
    E(fallocate(rdonly, 0, 1024, INT64_MAX - 1023), -EBADF);

    E(syscall(SYS_faccessat2, AT_FDCWD, "file", -1, 0), -EINVAL);
    E(syscall(SYS_faccessat2, AT_FDCWD, "file", 8, 0), -EINVAL);
    E(syscall(SYS_faccessat2, AT_FDCWD, "none", 8, 0), -EINVAL);
    E(syscall(SYS_faccessat2, AT_FDCWD, "file", R_OK, 1), -EINVAL);
    E(access("file", 8), -EINVAL);
    E(access("file", R_OK | W_OK), 0);

    E(splice(p[0], NULL, append, NULL, 10, 0), -EINVAL);
    E(splice(file, NULL, append, NULL, 10, 0), -EINVAL);
    E(splice(here, NULL, p[1], NULL, 1, 0), -EINVAL);
    E(splice(p[0], NULL, here, NULL, 1, 0), -EBADF);
    E(splice(here, NULL, p[0], NULL, 1, 0), -EBADF);
    E(splice(p[1], NULL, q[1], NULL, 1, 0), -EBADF);
    E(splice(p[0], NULL, q[0], NULL, 1, 0), -EBADF);
    E(splice(p[0], NULL, rdonly, NULL, 1, 0), -EBADF);
    E(splice(p[0], NULL, p[1], NULL, 1, 0), -EINVAL);
    E(splice(p[0], NULL, q[1], NULL, 0, 0), 0);
    E(splice(p[0], NULL, q[1], NULL, 4, 0), 4);

    // An event descriptor has no bytes, and is refused before the pipe is waited for.
    int none[2], event = eventfd(0, 0);
    if (pipe(none) != 0)
        return 1;
    E(splice(none[0], NULL, event, NULL, 1, 0), -EINVAL);
    E(splice(event, NULL, none[1], NULL, 1, 0), -EINVAL);

    // An unknown flag: nothing is removed.
    E(unlinkat(AT_FDCWD, "file", 9999), -EINVAL);
    E(unlinkat(AT_FDCWD, "file", AT_SYMLINK_NOFOLLOW), -EINVAL);
    E(access("file", F_OK), 0);

    struct rlimit files;
    getrlimit(RLIMIT_NOFILE, &files);
    struct rlimit few = {.rlim_cur = 64, .rlim_max = files.rlim_max};
    setrlimit(RLIMIT_NOFILE, &few);
    E(dup2(0, 64), -EBADF);
    E(dup2(0, INT_MAX), -EBADF);
    E(dup2(0, -1), -EBADF);
    E(dup3(0, 64, 0), -EBADF);
    E(dup2(60, 64), -EBADF);
    E(dup2(0, 63), 63);
    E(fcntl(0, F_DUPFD, 64), -EINVAL);
    E(fcntl(0, F_DUPFD, 63), -EMFILE);
    close(63);
    setrlimit(RLIMIT_NOFILE, &files);

    sigset_t set;
    sigemptyset(&set);
    E(signalfd(-2, &set, 0), -EBADF);
    E(signalfd(999, &set, 0), -EBADF);
    E(signalfd(file, &set, 0), -EINVAL);
    FD(signalfd(-1, &set, 0), 0);

#ifdef SYS_epoll_create
    E(syscall(SYS_epoll_create, 0), -EINVAL);
    E(syscall(SYS_epoll_create, -1), -EINVAL);
    FD(syscall(SYS_epoll_create, 1), 0);
    FD(syscall(SYS_epoll_create, INT_MAX), 0);
#endif
    int ep = epoll_create1(0);
    struct epoll_event want = {.events = EPOLLIN};
    E(epoll_ctl(ep, EPOLL_CTL_ADD, maps, &want), -EPERM);
    E(epoll_ctl(ep, EPOLL_CTL_ADD, file, &want), -EPERM);
    E(epoll_ctl(ep, EPOLL_CTL_ADD, here, &want), -EPERM);
    E(epoll_ctl(ep, EPOLL_CTL_ADD, zero, &want), -EPERM);
    E(epoll_ctl(ep, EPOLL_CTL_ADD, path, &want), -EBADF);
    int mounts = open("/proc/self/mounts", O_RDONLY);
    E(epoll_ctl(ep, EPOLL_CTL_ADD, mounts, &want), 0);
    E(epoll_ctl(ep, EPOLL_CTL_ADD, p[0], &want), 0);

    // Merging pages, asked of a kernel that merges none.
    void *plain = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    long merges = access("/sys/kernel/mm/ksm", F_OK) == 0 ? 0 : -EINVAL;
    E(madvise(plain, page, MADV_MERGEABLE), merges);
    E(madvise(plain, page, MADV_UNMERGEABLE), merges);

    E(mmap(NULL, 0, PROT_READ, MAP_SHARED, 999, 0), -EBADF);
    E(mmap(NULL, 0, PROT_READ, MAP_SHARED, file, 0), -EINVAL);
    E(mmap(NULL, page, PROT_READ, MAP_SHARED, 999, 0), -EBADF);
    E(mmap(NULL, page, PROT_READ, 0, 999, 0), -EBADF);
    E(mmap(NULL, page, PROT_READ, 0, file, 0), -EINVAL);
    E(mmap(NULL, page, PROT_READ, 1 << 23 | MAP_SHARED_VALIDATE, file, 0), -EOPNOTSUPP);
    E(mmap(NULL, page, PROT_READ, MAP_SHARED_VALIDATE | MAP_ANONYMOUS, -1, 0), -EINVAL);
    void *map = mmap(NULL, page, PROT_READ, 1 << 23 | MAP_SHARED, file, 0);
    E(map == MAP_FAILED, 0);
    E(msync(map, page, MS_INVALIDATE), 0);
    if (mlock(map, page) == 0) {
        E(msync(map, page, MS_INVALIDATE), -EBUSY);
        E(msync(map, page, MS_ASYNC | MS_INVALIDATE), -EBUSY);
        E(msync(map, page, MS_ASYNC), 0);
        E(madvise(map, page, MADV_DONTNEED), -EINVAL);
        munlock(map, page);
    }
    E(madvise(map, page, MADV_WIPEONFORK), -EINVAL);
    E(madvise(map, page, MADV_FREE), -EINVAL);
    void *copy = mmap(NULL, page, PROT_READ, MAP_PRIVATE, file, 0),
         *both = mmap(NULL, page, PROT_READ, MAP_SHARED | MAP_ANONYMOUS, -1, 0),
         *own = mmap(NULL, page, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    E(madvise(copy, page, MADV_WIPEONFORK), -EINVAL);
    E(madvise(both, page, MADV_WIPEONFORK), -EINVAL);
    E(madvise(own, page, MADV_WIPEONFORK), 0);
    E(madvise(copy, page, MADV_FREE), -EINVAL);
    E(madvise(own, page, MADV_FREE), 0);

    E(readahead(-1, 0, 1), -EBADF);
    E(readahead(file, 0, 1), 0);
    E(readahead(append, 0, 1), 0);
    E(readahead(path, 0, 1), -EBADF);
    E(readahead(here, 0, 1), -EINVAL);
    E(readahead(p[0], 0, 1), -EINVAL);
    E(readahead(p[1], 0, 1), -EBADF);
    E(readahead(zero, 0, 1), -EINVAL);
    E(sync_file_range(-1, 0, 1, 2), -EBADF);
    E(sync_file_range(file, 0, 1, 2), 0);
    E(sync_file_range(file, 0, 0, 7), 0);
    E(sync_file_range(file, 0, 1, 8), -EINVAL);
    E(sync_file_range(-1, 0, 1, 8), -EBADF);
    E(sync_file_range(file, -1, 1, 1), -EINVAL);
    E(sync_file_range(file, 0, -1, 2), -EINVAL);
    E(sync_file_range(p[1], 0, 1, 4), -ESPIPE);
    E(sync_file_range(zero, 0, 1, 4), -ESPIPE);
    E(sync_file_range(here, 0, 1, 4), 0);
    E(sync_file_range(path, 0, 1, 4), -EBADF);

    int queue = msgget(IPC_PRIVATE, 0600);
    struct { long type; char text[8]; } msg = {.type = 1};
    E(msgsnd(queue, &msg, 1, 0), 0);
    E(msgrcv(queue, &msg, (size_t) -1, 0, IPC_NOWAIT), -EINVAL);
    E(msgrcv(queue, &msg, 8, 0, IPC_NOWAIT), 1);
    // MSG_COPY (040000) reads the message at a place, and leaves it there.
    struct msqid_ds info;
    msg.type = 5, strcpy(msg.text, "one");
    E(msgsnd(queue, &msg, 4, 0), 0);
    msg.type = 7, strcpy(msg.text, "twotwo");
    E(msgsnd(queue, &msg, 7, 0), 0);
    msg.type = 0;
    E(msgrcv(queue, &msg, 8, 1, IPC_NOWAIT | 040000), 7);
    E(msg.type, 7);
    E(strcmp(msg.text, "twotwo"), 0);
    E(msgrcv(queue, &msg, 8, 0, IPC_NOWAIT | 040000), 4);
    E(msg.type, 5);
    E(msgrcv(queue, &msg, 8, 2, IPC_NOWAIT | 040000), -ENOMSG);
    E(msgrcv(queue, &msg, 8, -1, IPC_NOWAIT | 040000), -ENOMSG);
    E(msgrcv(queue, &msg, 8, 0, 040000), -EINVAL);
    E(msgrcv(queue, &msg, 8, 0, IPC_NOWAIT | 040000 | MSG_EXCEPT), -EINVAL);
    E(msgrcv(queue, &msg, 2, 0, IPC_NOWAIT | 040000), -E2BIG);
    E(msgrcv(queue, &msg, 2, 0, IPC_NOWAIT | 040000 | MSG_NOERROR), -EINVAL);
    E(msgctl(queue, IPC_STAT, &info), 0);
    E(info.msg_qnum, 2);
    msgctl(queue, IPC_RMID, NULL);

    // Nothing to write out: a device's, a pipe's, or what /proc makes up.
    E(fsync(file), 0);
    E(fdatasync(rdonly), 0);
    E(fsync(here), 0);
    E(fsync(zero), -EINVAL);
    E(fdatasync(zero), -EINVAL);
    E(fsync(maps), -EINVAL);
    E(fsync(p[0]), -EINVAL);
    E(fsync(path), -EBADF);

    // statx: a bit kept for later, and both ways of syncing at once.
    char stat_out[256];
    E(syscall(SYS_statx, AT_FDCWD, "file", 0, 0x7ff, stat_out), 0);
    E(syscall(SYS_statx, AT_FDCWD, "file", 0, 0x7fffffff, stat_out), 0);
    E(syscall(SYS_statx, AT_FDCWD, "file", 0, 0x80000000, stat_out), -EINVAL);
    E(syscall(SYS_statx, AT_FDCWD, "none", 0x6000, 0, stat_out), -EINVAL);
    E(syscall(SYS_statx, AT_FDCWD, NULL, 0x6000, 0, stat_out), -EINVAL);

    // One sendfile sends the whole of a file, to a file or a socket.
    int big = open("big", O_CREAT | O_RDWR, 0644), sent = open("copy", O_CREAT | O_RDWR, 0644), pair[2];
    const long much = 20 << 20;
    if (ftruncate(big, much) != 0 || socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0)
        return 1;
    E(sendfile(sent, big, NULL, much), much);
    E(lseek(sent, 0, SEEK_CUR), much);
    fflush(stdout);
    pid_t reader = fork();
    if (reader == 0) {
        static char room[65536];
        close(pair[0]);
        while (read(pair[1], room, sizeof(room)) > 0)
            ;
        _exit(0);
    }
    close(pair[1]);
    lseek(big, 0, SEEK_SET);
    E(sendfile(pair[0], big, NULL, 1 << 20), 1 << 20);
    close(pair[0]);
    waitpid(reader, NULL, 0);
    unlink("big");
    unlink("copy");

    // Where it may not look, and may not chroot either.
    mkdir("shut", 0222);
    mkdir("open", 0755);
    chmod(dir, 0755);
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        failures = 0;
        if (geteuid() != 0 || (setgid(1234) == 0 && setuid(1234) == 0)) {
            if (geteuid() == 1234)
                E(chroot("shut"), -EACCES);
            E(chroot("open"), -EPERM);
            E(chroot("none"), -ENOENT);
            E(chroot("file"), -ENOTDIR);
        }
        fflush(stdout);
        _exit(failures != 0);
    }
    int status;
    waitpid(child, &status, 0);
    failures += status != 0;

    unlink("file");
    unlink("app");
    rmdir("shut");
    rmdir("open");
    if (chdir("/") == 0)
        rmdir(dir);
    printf("file_call_errors: %s\n", failures ? "FAIL" : "PASS");
    return failures != 0;
}
