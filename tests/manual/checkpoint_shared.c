// Memory that two mappings share is still shared after a checkpoint and a
// restore, and a file with no name left still has its contents. Run by
// checkpoint_shared.sh, which saves the machine once `ready` exists and runs
// the image. A restored mapping used to be a private copy: nothing failed, and
// what one process wrote the other never saw again.
//
// The child writes after the restore; the parent looks. Every check is made
// before the save as well, with other values, so a FAIL afterwards is the
// restore's.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define DIR "/root/ckpt_shared."
enum { ANON, NAMED, TWICE, DELETED, MEMFD, VIEW, WRITTEN, SYSV, RUN_SHM, N };
static const char *const names[N] = {
    "anon", "named-file", "two-mappings", "deleted-file", "memfd", "private-view",
    "private-view-of-write", "sysv", "tmpfs-file",
};
static volatile int *put[N], *see[N];
static int fd_named, fd_deleted, fd_mem, fd_run, fd_append, fd_replaced;
static volatile int *word, *private_page, *half;
static char *big;

static void die(const char *what) {
    printf("FAIL setup %s: %s\n", what, strerror(errno));
    exit(1);
}
static void *map(size_t len, int prot, int flags, int fd, off_t off) {
    void *p = mmap(NULL, len, prot, flags, fd, off);
    if (p == MAP_FAILED)
        die("mmap");
    return p;
}
static int file(const char *path, off_t size, int flags) {
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC | flags, 0640);
    if (fd < 0 || ftruncate(fd, size) != 0)
        die(path);
    return fd;
}
static void ok(const char *name, int good, const char *when) {
    printf("%s %s %s\n", good ? "OK" : "BAD", name, when);
    fflush(stdout);
}

static void write_all(int base) {
    for (int i = 0; i < N; i++) {
        if (i == WRITTEN) {
            int v = base + i;
            if (pwrite(fd_named, &v, sizeof(v), 8192) != sizeof(v))
                die("pwrite");
        } else {
            *put[i] = base + i;
        }
    }
    *word = base;
    syscall(SYS_futex, word, FUTEX_WAKE, 1, NULL, NULL, 0);
}

static void look(int base, const char *when) {
    struct timespec ts = {.tv_sec = 10};
    while (*word != base)
        if (syscall(SYS_futex, word, FUTEX_WAIT, *word, &ts, NULL, 0) != 0 && errno == ETIMEDOUT)
            break;
    ok("futex", *word == base, when);
    for (int i = 0; i < N; i++)
        ok(names[i], *see[i] == base + i, when);
    int v = 0;
    ok("named-file-contents", pread(fd_named, &v, 4, 0) == 4 && v == base + NAMED, when);
    ok("deleted-file-contents", pread(fd_deleted, &v, 4, 0) == 4 && v == base + DELETED, when);
    ok("memfd-contents", pread(fd_mem, &v, 4, 0) == 4 && v == base + MEMFD, when);
    // A page of the view this process wrote is its own from then on.
    ok("written-page-is-private", *private_page == 4242, when);
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    fd_named = file(DIR "named", 16384, 0);
    fd_deleted = file(DIR "deleted", 1 << 20, 0);
    fd_append = file(DIR "log", 0, O_APPEND);
    fd_replaced = file(DIR "replaced", 0, 0);
    fd_run = file("/run/ckpt_shared", 4096, 0);
    fd_mem = (int) syscall(SYS_memfd_create, "ckpt", 0);
    if (fd_mem < 0 || ftruncate(fd_mem, 4096) != 0)
        die("memfd");
    if (write(fd_replaced, "old", 3) != 3 || write(fd_append, "first ", 6) != 6)
        die("write");
    int end = 0x1234;
    if (pwrite(fd_deleted, &end, 4, (1 << 20) - 4) != 4 || lseek(fd_deleted, 77, SEEK_SET) != 77)
        die("deleted contents");
    int ro = open(DIR "deleted", O_RDONLY), wo = open(DIR "log", O_WRONLY | O_APPEND);
    if (ro < 0 || wo < 0)
        die("open again");
    unlink(DIR "deleted");
    unlink(DIR "log");
    unlink(DIR "replaced");
    close(file(DIR "replaced", 5, 0));   // the name is somebody else's now

    int rw = PROT_READ | PROT_WRITE;
    put[ANON] = see[ANON] = map(4096, rw, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    put[NAMED] = see[NAMED] = map(4096, rw, MAP_SHARED, fd_named, 0);
    put[TWICE] = map(4096, rw, MAP_SHARED, fd_named, 4096);
    see[TWICE] = map(4096, PROT_READ, MAP_SHARED, fd_named, 4096);
    put[DELETED] = see[DELETED] = map(4096, rw, MAP_SHARED, fd_deleted, 0);
    put[MEMFD] = see[MEMFD] = map(4096, rw, MAP_SHARED, fd_mem, 0);
    put[VIEW] = map(4096, rw, MAP_SHARED, fd_deleted, 65536);
    int *view = map(8192, rw, MAP_PRIVATE, ro, 65536);
    see[VIEW] = view;
    private_page = view + 1024;
    *private_page = 4242;
    see[WRITTEN] = map(4096, PROT_READ, MAP_PRIVATE, fd_named, 8192);
    int id = shmget(IPC_PRIVATE, 5000, IPC_CREAT | 0600);
    if (id < 0 || (put[SYSV] = shmat(id, NULL, 0)) == (void *) -1 ||
            (see[SYSV] = shmat(id, NULL, SHM_RDONLY)) == (void *) -1)
        die("shm");
    put[RUN_SHM] = see[RUN_SHM] = map(4096, rw, MAP_SHARED, fd_run, 0);
    word = map(4096, rw, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    // One shared mapping whose middle page has other permissions, so it is
    // several mappings by the time it is saved.
    half = map(3 * 4096, rw, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    mprotect((char *) half + 4096, 4096, PROT_NONE);
    // Room nobody can touch, with something in the middle of it.
    size_t len = 200 << 20;
    big = map(len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    char *in = big + (100 << 20);
    if (mprotect(in, 4096, rw) != 0)
        die("mprotect");
    strcpy(in, "kept");

    int go[2], done[2];
    if (pipe(go) != 0 || pipe(done) != 0)
        die("pipe");
    // A segment of another IPC namespace. Those do not travel; what is attached
    // still has to come back, and must not stop the rest.
    int other[2];
    if (pipe(other) != 0)
        die("pipe");
    pid_t apart = fork();
    char c;
    if (apart == 0) {
        shmdt((void *) put[SYSV]);   // counted below: only the other two hold it
        shmdt((void *) see[SYSV]);
        volatile int *p = MAP_FAILED;
        int made = unshare(CLONE_NEWIPC) == 0 ? shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600) : -1;
        if (made >= 0 && (p = shmat(made, NULL, 0)) != MAP_FAILED)
            *p = 55;
        if (write(other[1], "x", 1) != 1)
            _exit(1);
        for (int i = 0; i < 600 && access(DIR "look", F_OK) != 0; i++)
            usleep(50000);
        _exit(p == MAP_FAILED ? 2 : *p == 55 ? 0 : 1);
    }
    if (apart < 0 || read(other[0], &c, 1) != 1)
        die("other namespace");
    pid_t child = fork();
    if (child == 0) {
        write_all(100);
        if (write(done[1], "x", 1) != 1 || read(go[0], &c, 1) != 1)
            _exit(1);
        write_all(200);
        half[0] = 1;
        half[2048] = 3;
        if (write(done[1], "x", 1) != 1 || read(go[0], &c, 1) != 1)
            _exit(1);
        _exit(0);
    }
    if (read(done[0], &c, 1) != 1)
        die("child");
    look(100, "before");
    FILE *f = fopen("/realmnt/ready", "w");
    if (f == NULL)
        die("/realmnt/ready");
    fputs("up\n", f);
    fclose(f);
    sleep(3);

    puts("restored-or-continued");
    if (write(go[1], "x", 1) != 1)
        die("go");
    look(200, "after");
    if (read(done[0], &c, 1) != 1)
        die("child");
    ok("split-mapping", half[0] == 1 && half[2048] == 3, "after");
    ok("reserved", strcmp(in, "kept") == 0 && in[100] == 0, "after");
    // Still no access around it, and still taken.
    int hole[2];
    ok("reserved-protection", pipe(hole) == 0 && write(hole[1], big, 1) == -1 && errno == EFAULT, "after");
    struct stat st;
    char buf[16] = "";
    int v = 0;
    ok("deleted-position", lseek(fd_deleted, 0, SEEK_CUR) == 77, "after");
    ok("deleted-end", pread(ro, &v, 4, (1 << 20) - 4) == 4 && v == 0x1234, "after");
    ok("deleted-stat", fstat(fd_deleted, &st) == 0 && st.st_size == 1 << 20 &&
       (st.st_mode & 07777) == 0640 && st.st_nlink == 0, "after");
    if (st.st_size != 1 << 20 || (st.st_mode & 07777) != 0640 || st.st_nlink != 0)
        printf("  size %lld mode %o links %d\n", (long long) st.st_size, (unsigned) st.st_mode,
               (int) st.st_nlink);
    ok("deleted-has-no-name", access(DIR "deleted", F_OK) != 0, "after");
    // Two descriptions of one deleted file, one of them write-only.
    ok("deleted-log", write(wo, "second", 6) == 6 &&
       pread(fd_append, buf, 15, 0) == 12 && strcmp(buf, "first second") == 0, "after");
    memset(buf, 0, sizeof(buf));
    ok("replaced-file", pread(fd_replaced, buf, 15, 0) == 3 && strcmp(buf, "old") == 0, "after");
    struct shmid_ds ds;
    int stat_ok = shmctl(id, IPC_STAT, &ds) == 0;
    ok("sysv-segment", stat_ok && ds.shm_segsz == 5000 && ds.shm_nattch == 4, "after");
    ok("sysv-detach", shmdt((void *) put[SYSV]) == 0 && shmctl(id, IPC_STAT, &ds) == 0 &&
       ds.shm_nattch == 3, "after");
    shmctl(id, IPC_RMID, NULL);
    // The room the heap grows into is still set aside.
    uintptr_t brk0 = (uintptr_t) syscall(SYS_brk, 0);
    ok("heap-grows", (uintptr_t) syscall(SYS_brk, brk0 + (64 << 20)) == brk0 + (64 << 20), "after");
    if (write(go[1], "x", 1) != 1)
        die("go");
    waitpid(child, NULL, 0);
    close(file(DIR "look", 0, 0));
    int status = -1;
    waitpid(apart, &status, 0);
    ok("sysv-of-another-namespace", status == 0, "after");
    unlink(DIR "look");
    unlink(DIR "named");
    unlink(DIR "replaced");
    puts("DONE");
    return 0;
}
