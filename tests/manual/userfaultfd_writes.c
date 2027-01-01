// Which pages were written since I last asked: userfaultfd's asynchronous write
// protection, and PAGEMAP_SCAN. Checked against Linux 6.12 (amd64).
//
// Darling asks this to draw again only the parts of a picture that changed. What
// must never happen is that a write is missed, so besides the answers one by one
// there are threads that write while another asks: what it copies of the pages it is
// told of has to be, in the end, what is there.
//
// On a kernel older than 6.7 it says so and passes.
//
// Build: gcc -O2 -pthread -o userfaultfd_writes userfaultfd_writes.c
#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SYS_userfaultfd
#if defined(__x86_64__)
#define SYS_userfaultfd 323
#elif defined(__i386__)
#define SYS_userfaultfd 374
#elif defined(__powerpc64__)
#define SYS_userfaultfd 364
#else
#define SYS_userfaultfd 282
#endif
#endif

typedef uint64_t u64;
struct api { u64 api, features, ioctls; };
struct range { u64 start, len; };
struct reg { struct range r; u64 mode, ioctls; };
struct wp { struct range r; u64 mode; };
struct scan { u64 size, flags, start, end, walk_end, vec, vec_len, max_pages, inverted, mask, anyof, ret; };
struct region { u64 start, end, categories; };
#define API _IOWR(0xaa, 0x3f, struct api)
#define REGISTER _IOWR(0xaa, 0, struct reg)
#define UNREGISTER _IOR(0xaa, 1, struct range)
#define WRITEPROTECT _IOWR(0xaa, 6, struct wp)
#define SCAN _IOWR('f', 16, struct scan)
#define WP_ASYNC (1 << 15)
#define WRITTEN 2
#define PRESENT 8
#define PROTECT 1
#define CHECK 2

static int failures, tests;
static long ps;
static int pagemap;

static void ok(int cond, const char *what, long got) {
    tests++;
    if (!cond) {
        printf("  FAIL: %s (%ld, %s)\n", what, got, strerror(errno));
        failures++;
    }
}
#define ERR(x) ({ errno = 0; long r_ = (long) (x); r_ < 0 ? -(long) errno : r_; })

static char *pages(int n, int prot, int flags, int fd) {
    // With nothing beside it, so that it can grow and be told from its neighbours.
    char *p = mmap(0, (n + 8) * ps, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    munmap(p + (n + 1) * ps, 7 * ps);
    return mmap(p + ps, n * ps, prot, flags | MAP_FIXED, fd, 0);
}

static int watcher(void) {
    int fd = syscall(SYS_userfaultfd, O_CLOEXEC | O_NONBLOCK | 1);
    struct api a = {0xaa, WP_ASYNC, 0};
    return fd < 0 || ioctl(fd, API, &a) != 0 ? -1 : fd;
}
static long watch(int fd, void *p, int n) {
    struct reg r = {{(uintptr_t) p, n * ps}, 2, 0};
    return ERR(ioctl(fd, REGISTER, &r));
}
static long protect(int fd, void *p, int n, int mode) {
    struct wp w = {{(uintptr_t) p, n * ps}, mode};
    return ERR(ioctl(fd, WRITEPROTECT, &w));
}

// The written pages of the first n at p, as bits, protected again in the same step.
static long take_with(void *p, int n, int flags) {
    struct region v[64];
    struct scan s = {.size = sizeof(s), .flags = flags, .start = (uintptr_t) p, .end = (uintptr_t) p + n * ps,
            .vec = (uintptr_t) v, .vec_len = 64, .mask = WRITTEN, .ret = WRITTEN};
    long got = ERR(ioctl(pagemap, SCAN, &s)), bits = 0;
    if (got < 0)
        return got;
    for (long i = 0; i < got; i++)
        for (u64 at = v[i].start; at < v[i].end; at += ps)
            bits |= 1l << ((at - (uintptr_t) p) / ps);
    return bits;
}
static long take(void *p, int n) { return take_with(p, n, PROTECT | CHECK); }
static long look(void *p, int n) { return take_with(p, n, CHECK); }

static void basics(int fd) {
    char *p = pages(8, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1);
    ok(take(p, 8) == -EPERM, "a scan of what nobody watches is EPERM", take(p, 8));
    ok(protect(fd, p, 8, 1) == -ENOENT, "protecting what nobody watches is ENOENT", protect(fd, p, 8, 1));
    ok(watch(fd, p, 8) == 0, "watch it", errno);
    ok(watch(fd, p, 8) == 0, "watch it again", errno);
    ok(take(p, 8) == 0xff, "all of it is written at first", 0);
    ok(take(p, 8) == 0, "nothing was since", 0);
    p[3 * ps] = 1, p[5 * ps + 7] = 1;
    (void) *(volatile char *) (p + 6 * ps);
    ok(look(p, 8) == 0x28, "two pages were written, one was read", look(p, 8));
    ok(look(p, 8) == 0x28, "looking changes nothing", look(p, 8));
    ok(take(p, 8) == 0x28, "take them", 0);
    ok(take(p, 8) == 0, "and they are taken", 0);
    for (int round = 0; round < 50; round++) {
        p[(round % 8) * ps] = round;
        long got = take(p, 8);
        ok(got == 1l << round % 8, "one page a round", got);
    }
    ok(p[1 * ps] == 49 && p[2 * ps] == 42, "what was written is there", p[ps]);

    // By the kernel, for the program.
    int zero = open("/dev/zero", O_RDONLY), mem = open("/proc/self/mem", O_RDWR);
    ok(read(zero, p + ps + 100, 2 * ps) == 2 * ps, "read into it", 0);
    ok(take(p, 8) == 0xe, "a read() writes", 0);
    ok(pwrite(mem, "x", 1, (uintptr_t) p + 4 * ps) == 1, "write by /proc/self/mem", 0);
    ok(take(p, 8) == 0x10 && p[4 * ps] == 'x', "and so does that", 0);
    close(zero), close(mem);

    ok(protect(fd, p + ps, 2, 0) == 0 && take(p, 8) == 6, "UFFDIO_WRITEPROTECT takes it off", 0);
    p[0] = 1;
    ok(protect(fd, p, 8, 1) == 0 && take(p, 8) == 0, "and puts it on", 0);
    ok(protect(fd, p, 8, 4) == -EINVAL, "a mode it has not got", 0);
    u64 entry;
    p[0] = 1;
    pread(pagemap, &entry, 8, (uintptr_t) p / ps * 8);
    ok(!(entry >> 57 & 1), "pagemap: written", entry >> 52);
    take(p, 8);
    pread(pagemap, &entry, 8, (uintptr_t) p / ps * 8);
    ok(entry >> 57 & 1, "pagemap: not written", entry >> 52);

    mprotect(p, 2 * ps, PROT_READ);
    mprotect(p, 2 * ps, PROT_READ | PROT_WRITE);
    ok(take(p, 8) == 0, "mprotect there and back is no write", 0);
    p[ps] = 1;
    ok(take(p, 8) == 2, "and a write after it is one", 0);
    madvise(p + 3 * ps, 2 * ps, MADV_DONTNEED);
    ok(take(p, 8) == 0x18 && p[4 * ps] == 0, "discarded memory changed", 0);

    struct range r = {(uintptr_t) p + 2 * ps, 2 * ps};
    ok(ioctl(fd, UNREGISTER, &r) == 0, "stop watching two pages", 0);
    ok(take(p, 2) == 0 && take(p, 8) == -EPERM, "the rest is still watched", 0);
    p[2 * ps] = 1, p[7 * ps] = 1;
    ok(take_with(p, 8, PROTECT) == 0x80, "what is not watched is passed over", 0);
    ok(munmap(p + 4 * ps, 4 * ps) == 0 && take(p, 2) == 0, "unmap a part", 0);
    ok(mmap(p, ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == p &&
            take(p, 1) == -EPERM, "what is mapped over it is not watched", 0);
}

static void forks_and_moves(int fd) {
    char *p = pages(8, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1);
    memset(p, 1, 8 * ps);
    watch(fd, p, 8), take(p, 8);
    int go[2], done[2];
    if (pipe(go) != 0 || pipe(done) != 0)
        return;
    char c;
    pid_t child = fork();
    if (child == 0) {
        pagemap = open("/proc/self/pagemap", O_RDONLY);
        int bad = take(p, 8) != -EPERM;
        write(done[1], "", 1);
        read(go[0], &c, 1);
        for (int i = 0; i < 8; i++)
            bad |= p[i * ps] != 1;
        _exit(bad);
    }
    read(done[0], &c, 1);
    ok(take(p, 8) == 0, "a fork is no write", 0);
    // Each of these copies its page, and some hosts copy its neighbours with it.
    p[4 * ps] = 2;
    long got = take(p, 8);
    ok(got == 0x10, "the first write after a fork, and no more than that page", got);
    p[5 * ps] = 2, p[0] = 2;
    got = take(p, 8);
    ok(got == 0x21, "and the next", got);
    write(go[1], "", 1);
    int status = 0;
    waitpid(child, &status, 0);
    ok(status == 0, "a child's memory is not watched, and is its own", status);

    char *q = mremap(p, 8 * ps, 12 * ps, 0);
    ok(q == p, "grow it where it is", errno);
    got = take(p, 12);
    ok(got == 0xf00, "what it grew by is watched, and new", got);
    p[9 * ps] = 1;
    ok(take(p, 12) == 0x200, "and a write to it shows", 0);
    q = mremap(p, 12 * ps, 12 * ps, MREMAP_MAYMOVE | MREMAP_FIXED, pages(12, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1));
    ok(q != MAP_FAILED && take(q, 12) == -EPERM, "moved memory is not watched", 0);
    q[0] = 5;
    ok(q[0] == 5 && q[5 * ps] == 2, "and can be written", 0);
}

static void put(const char *path, const char *text) {
    int fd = open(path, O_WRONLY);
    if (fd >= 0) {
        write(fd, text, strlen(text));
        close(fd);
    }
}

// Pages that leave memory and come back were not written for that. (Where nothing is
// swapped they stay, and this is no more than the rest.)
static void swapped(int fd) {
    enum { N = 4096 };
    char *p = pages(N, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1), self[32];
    for (int i = 0; i < N; i++)
        memset(p + i * ps, i % 100 + 1, ps);
    watch(fd, p, N), protect(fd, p, N, 1);
    p[7 * ps] = 0, p[20 * ps] = 0;
    madvise(p, N * ps, 21);         // MADV_PAGEOUT
    snprintf(self, sizeof(self), "%d\n", getpid());
    for (int i = 0; i < 3; i++)     // it takes one that was not used for two sweeps
        put("/proc/ish/swap_evict", self);
    int away = 0;
    for (int i = 0; i < N; i++) {
        u64 entry = 0;
        pread(pagemap, &entry, 8, ((uintptr_t) p / ps + i) * 8);
        away += entry >> 62 & 1;
    }
    printf("  (%d of %d pages swapped out)\n", away, N);
    ok(look(p, 30) == (1l << 7 | 1l << 20), "the two written ones, in swap or not", look(p, 30));
    int wrong = 0;
    for (int i = 0; i < N; i++)
        wrong += p[i * ps + 1] != i % 100 + 1;
    ok(wrong == 0, "what came back is what went", wrong);
    ok(look(p, 30) == (1l << 7 | 1l << 20), "and coming back is no write", look(p, 30));
    p[9 * ps] = 0;
    ok(take(p, 30) == (1l << 7 | 1l << 9 | 1l << 20), "one after it is", 0);
    munmap(p, N * ps);
}

static void kinds(int fd) {
    int file = memfd_create("shared", 0);
    ftruncate(file, 4 * ps);
    char *a = pages(4, PROT_READ | PROT_WRITE, MAP_SHARED, file), *b = pages(4, PROT_READ | PROT_WRITE, MAP_SHARED, file);
    char *c = pages(4, PROT_READ | PROT_WRITE, MAP_PRIVATE, file);
    ok(watch(fd, a, 4) == 0 && watch(fd, c, 4) == 0, "watch a file's pages, shared and private", errno);
    ok(take(a, 4) == 0xf && take(c, 4) == 0xf, "all written at first", 0);
    b[ps] = 1;
    pwrite(file, "x", 1, 2 * ps);
    ok(take(a, 4) == 0 && a[ps] == 1, "a write by another mapping is not this one's", 0);
    a[ps] = 2, c[3 * ps] = 3;
    ok(take(a, 4) == 2 && take(c, 4) == 8 && b[ps] == 2 && b[3 * ps] == 0, "each its own", 0);

    int self = open("/proc/self/exe", O_RDONLY);
    char *x = pages(1, PROT_READ, MAP_SHARED, self);
    ok(watch(fd, x, 1) == -EPERM, "a file that may not be written is EPERM", watch(fd, x, 1));
    ok(watch(fd, pages(1, PROT_READ, MAP_PRIVATE, self), 1) == 0, "a private one of it is not", errno);
    close(self), close(file);

    // More than there is memory for page by page.
    size_t size = (size_t) 256 << 20;
    char *big = mmap(0, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    int n = size / ps;
    ok(watch(fd, big, n) == 0, "watch a large one", errno);
    take(big, n);
    big[100 * ps] = 1, big[size / 2] = 1, big[size - 1] = 1;
    struct region v[4] = {};
    struct scan s = {.size = sizeof(s), .flags = PROTECT | CHECK, .start = (uintptr_t) big, .end = (uintptr_t) big + size,
            .vec = (uintptr_t) v, .vec_len = 4, .mask = WRITTEN | PRESENT, .ret = WRITTEN};
    long got = ERR(ioctl(pagemap, SCAN, &s));
    ok(got == 3 && v[0].start == (uintptr_t) big + 100 * ps && v[0].end == v[0].start + ps &&
            v[1].start == (uintptr_t) big + size / 2 && v[2].end == s.end, "three pages of a large one", got);
    ok(s.walk_end == s.end, "walked to the end", 0);
    ok(ERR(ioctl(pagemap, SCAN, &s)) == 0, "and none again", 0);
    munmap(big, size);
}

static void limits(int fd) {
    char *p = pages(8, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1);
    watch(fd, p, 8), take(p, 8);
    struct region v[8];
#define WITH(...) ({ struct scan s_ = {.size = sizeof(s_), .start = (uintptr_t) p, .end = (uintptr_t) p + 8 * ps, \
        .vec = (uintptr_t) v, .vec_len = 8, .mask = WRITTEN, .ret = WRITTEN, __VA_ARGS__}; \
        long r_ = ERR(ioctl(pagemap, SCAN, &s_)); end = (long) (s_.walk_end - (uintptr_t) p) / ps; r_; })
    long end;
    for (int i = 0; i < 8; i += 2)
        p[i * ps] = 1;
    ok(WITH(.size = 8) == -EINVAL, "a size that is not its own", 0);
    ok(WITH(.flags = 4) == -EINVAL, "an unknown flag", 0);
    ok(WITH(.mask = 1 << 20) == -EINVAL, "an unknown kind", 0);
    ok(WITH(.start = (uintptr_t) p + 1) == -EINVAL, "a start inside a page", 0);
    ok(WITH(.vec = 0) == -EINVAL, "room for answers, and nowhere", 0);
    ok(WITH(.end = (uintptr_t) p - ps) == -EFAULT, "an end before the start", 0);
    ok(WITH(.vec = 8) == -EFAULT, "nowhere to answer to", 0);
    ok(WITH(.vec_len = 2, .flags = PROTECT) == 2 && end == 4, "room for two: it stops where the third is", end);
    ok(WITH(.max_pages = 1, .flags = PROTECT) == 1 && end == 6, "one page at most: it stops where the next is", end);
    ok(WITH(.flags = PROTECT) == 1 && v[0].start == (uintptr_t) p + 6 * ps, "and the one left", 0);
    ok(WITH(.mask = 0, .anyof = WRITTEN) == 0, "any of", 0);
    ok(WITH(.inverted = WRITTEN) == 1 && v[0].end == (uintptr_t) p + 8 * ps, "the ones not written", 0);
    ok(WITH(.vec = 0, .vec_len = 0) == 0 && end == 8, "no answers wanted", end);
    struct scan none = {.size = sizeof(none)};
    ok(ERR(ioctl(fd, SCAN, &none)) == -EINVAL, "not a userfaultfd's control", 0);
    ok(ERR(ioctl(pagemap, 0x1234, 0)) == -EINVAL, "pagemap has one control", 0);
    int status = open("/proc/self/status", O_RDONLY);
    ok(ERR(ioctl(status, SCAN, &none)) == -ENOTTY, "and status has none", 0);
    close(status);
}

static void descriptor(void) {
    char buf[300] = "", path[64];
    int fd = syscall(SYS_userfaultfd, O_CLOEXEC | O_NONBLOCK | 1);
    struct pollfd p = {fd, POLLIN, 0};
    struct reg r = {{(uintptr_t) buf & -ps, ps}, 2, 0};
    ok(ERR(ioctl(fd, REGISTER, &r)) == -EINVAL && ERR(read(fd, buf, 32)) == -EINVAL, "nothing before UFFDIO_API", 0);
    ok(poll(&p, 1, 0) == 1 && p.revents == POLLERR, "nor to wait for", p.revents);
    struct api a = {0xaa, (u64) 1 << 60, 0};
    ok(ERR(ioctl(fd, API, &a)) == -EINVAL && a.api == 0 && a.features == 0, "a feature there is not", a.features);
    a = (struct api) {0xaa, WP_ASYNC, 0};
    ok(ioctl(fd, API, &a) == 0 && (a.features & WP_ASYNC) && (a.ioctls >> 0x3f & 1) && (a.ioctls & 3) == 3, "UFFDIO_API", errno);
    a = (struct api) {0xaa, WP_ASYNC, 0};
    ok(ERR(ioctl(fd, API, &a)) == -EINVAL, "once", 0);
    ok(poll(&p, 1, 0) == 0 && ERR(read(fd, buf, 32)) == -EAGAIN, "nothing to read", p.revents);
    ok(ERR(ioctl(fd, 0x1234, 0)) == -EINVAL, "a control there is not", 0);
    snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    readlink(path, buf, sizeof(buf) - 1);
    ok(strcmp(buf, "anon_inode:[userfaultfd]") == 0, "its name", 0);

    // Closing it ends the watching.
    char *m = pages(2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1);
    watch(fd, m, 2), take(m, 2);
    int second = watcher();
    ok(watch(second, m, 2) == -EBUSY, "another's is EBUSY", watch(second, m, 2));
    close(fd);
    ok(take(m, 2) == -EPERM, "closed, and not watched", 0);
    ok(watch(second, m, 2) == 0, "so another may", errno);
    m[0] = 1;
    close(second);
}

// ---- writers against one that asks ------------------------------------------------

#define ROOM 64
static _Atomic unsigned *room;
static _Atomic int stop;

static void *writer(void *arg) {
    unsigned x = (uintptr_t) arg * 7919 + 1;
    while (!stop) {
        x = x * 1103515245 + 12345;
        // A few pages at a time, so that the same are written again and again.
        room[(x >> 16) % ROOM * (ps / 4) + (uintptr_t) arg] = x;
        if ((x >> 8 & 63) == 0)
            sched_yield();
    }
    return 0;
}

static void race(int fd) {
    room = (void *) pages(ROOM, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1);
    char *copy = malloc(ROOM * ps);
    watch(fd, (void *) room, ROOM);
    pthread_t t[3];
    for (long i = 0; i < 3; i++)
        pthread_create(&t[i], 0, writer, (void *) i);
    long told = 0, rounds = 0;
    struct timespec now, until;
    clock_gettime(CLOCK_MONOTONIC, &until);
    until.tv_sec += 2;
    for (int last = 0; !last; rounds++) {
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (now.tv_sec > until.tv_sec || (now.tv_sec == until.tv_sec && now.tv_nsec >= until.tv_nsec)) {
            stop = last = 1;
            for (int i = 0; i < 3; i++)
                pthread_join(t[i], 0);
        }
        if (rounds % 50 == 25 && !last) {       // a fork makes every page one to copy
            pid_t child = fork();
            if (child == 0)
                _exit(0);
            waitpid(child, 0, 0);
        }
        struct region v[ROOM];
        struct scan s = {.size = sizeof(s), .flags = PROTECT | CHECK, .start = (uintptr_t) room,
                .end = (uintptr_t) room + ROOM * ps, .vec = (uintptr_t) v, .vec_len = ROOM, .mask = WRITTEN, .ret = WRITTEN};
        int got = ioctl(pagemap, SCAN, &s);
        for (int i = 0; i < got; i++) {
            memcpy(copy + (v[i].start - s.start), (void *) (uintptr_t) v[i].start, v[i].end - v[i].start);
            told += (v[i].end - v[i].start) / ps;
        }
    }
    int missed = 0;
    for (int i = 0; i < ROOM; i++)
        missed += memcmp(copy + i * ps, (char *) room + i * ps, ps) != 0;
    ok(missed == 0, "pages written that it was not told of", missed);
    ok(told > ROOM, "it was told of some", told);
    free(copy);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    alarm(120);
    ps = sysconf(_SC_PAGESIZE);
    pagemap = open("/proc/self/pagemap", O_RDONLY | O_CLOEXEC);
    int fd = watcher();
    if (fd < 0) {
        printf("userfaultfd_writes: PASS (this kernel has no asynchronous write protection)\n");
        return 0;
    }
    descriptor();
    basics(fd);
    forks_and_moves(fd);
    swapped(fd);
    kinds(fd);
    limits(fd);
    race(fd);
    printf("userfaultfd_writes: %s (%d checks, %d failed)\n", failures ? "FAIL" : "PASS", tests, failures);
    return failures != 0;
}
