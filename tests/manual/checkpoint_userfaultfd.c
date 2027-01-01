// checkpoint_userfaultfd.c -- what a program watches for writes, across a
// checkpoint. Driven by checkpoint_userfaultfd.sh: it needs ISH_GUEST_CHECKPOINT=1,
// and its second life is a separate ish run from the image (ISH_RESTORE).
// Deliberately does not include test_common.h, which would enlist it in suites that
// run it without either.
//
//     checkpoint_userfaultfd <image path>
//
// A page written before the save and not asked about has to be told of after it, or
// the program never learns; one that was not written has to read as that, and what
// a restore writes to put memory back is not the program's. So: pages of each kind,
// of ordinary memory, of a shared file, and of a large mapping hardly touched; and a
// child that holds its parent's descriptor, which goes on being about the parent.
// Prints "life: original" or "life: restored", then RESULT: PASS or FAIL <n>.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(__x86_64__)
#define USERFAULTFD 323
#elif defined(__i386__)
#define USERFAULTFD 374
#elif defined(__powerpc64__)
#define USERFAULTFD 364
#else
#define USERFAULTFD 282
#endif
struct api { uint64_t api, features, ioctls; };
struct reg { uint64_t start, len, mode, ioctls; };
struct wp { uint64_t start, len, mode; };
struct scan { uint64_t size, flags, start, end, walk_end, vec, vec_len, max_pages, inverted, mask, anyof, ret; };
struct region { uint64_t start, end, categories; };

static int failures;
static long ps;
static void check(int ok, const char *what, long got) {
    if (!ok)
        printf("FAIL %s: %ld (errno %d)\n", what, got, errno);
    failures += !ok;
}
static int watch(int fd, void *p, long n) {
    struct reg r = {(uintptr_t) p, n * ps, 2, 0};
    return ioctl(fd, _IOWR(0xaa, 0, struct reg), &r);
}
static long take(int pagemap, void *p, long n, int flags) {
    struct region v[8];
    struct scan s = {.size = sizeof(s), .flags = flags, .start = (uintptr_t) p, .end = (uintptr_t) p + n * ps,
            .vec = (uintptr_t) v, .vec_len = 8, .ret = 2,
            // Written; and of the large one, which is mostly not there, present. (Not
            // of a file's: its pages need not be there, here after a restore.)
            .mask = n > 8 ? 2 | 8 : 2};
    long got = ioctl(pagemap, _IOWR('f', 16, struct scan), &s), bits = 0;
    if (got < 0)
        return -errno;
    for (int i = 0; i < got; i++)
        for (uint64_t at = v[i].start; at < v[i].end; at += ps)
            bits |= 1l << ((at - (uintptr_t) p) / ps % 31);
    return bits;
}

int main(int argc, char **argv) {
    if (argc != 2)
        return 2;
    setvbuf(stdout, NULL, _IOLBF, 0);
    ps = sysconf(_SC_PAGESIZE);
    int fd = (int) syscall(USERFAULTFD, 1);
    struct api a = {0xaa, 1 << 15, 0};
    check(ioctl(fd, _IOWR(0xaa, 0x3f, struct api), &a) == 0, "UFFDIO_API", fd);
    int pagemap = open("/proc/self/pagemap", O_RDONLY);
    int file = memfd_create("shared", 0);
    ftruncate(file, 8 * ps);
    const long large = (128l << 20) / ps;
    char *own = mmap(0, 8 * ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    char *shared = mmap(0, 8 * ps, PROT_READ | PROT_WRITE, MAP_SHARED, file, 0);
    char *big = mmap(0, large * ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    memset(own, 1, 8 * ps);
    memset(shared, 1, 8 * ps);
    check(watch(fd, own, 8) == 0 && watch(fd, shared, 8) == 0 && watch(fd, big, large) == 0, "watch", 0);
    take(pagemap, own, 8, 3), take(pagemap, shared, 8, 3), take(pagemap, big, large, 3);
    own[2 * ps] = 2, own[3 * ps] = 2;
    shared[5 * ps] = 2;
    big[31 * 64 * ps + 7 * ps] = 2;

    int ask[2], answer[2];
    if (pipe(ask) != 0 || pipe(answer) != 0)
        return 2;
    pid_t child = fork();
    if (child == 0) {
        char c;
        close(ask[1]);
        // Protects a page of its parent's, by the descriptor they share.
        if (read(ask[0], &c, 1) == 1) {
            struct wp w = {(uintptr_t) own + 3 * ps, ps, 1};
            c = ioctl(fd, _IOWR(0xaa, 6, struct wp), &w) != 0;
            write(answer[1], &c, 1);
        }
        _exit(0);
    }

    printf("A-BEFORE-SAVE\n");
    int ck = open("/proc/ish/checkpoint", O_WRONLY);
    if (ck < 0 || dprintf(ck, "save %s\n", argv[1]) < 0) {
        printf("FAIL: save: errno %d\nRESULT: FAIL 1\n", errno);
        return 1;
    }
    close(ck);
    int st = open("/proc/ish/checkpoint", O_RDONLY);
    char line[4096] = "";
    read(st, line, sizeof(line) - 1);
    close(st);
    char *at = strstr(line, "restored ");
    int restored = at != NULL && strncmp(at + 9 + strspn(at + 9, " "), "yes", 3) == 0;
    printf("life: %s\n", restored ? "restored" : "original");

    char c = 0;
    write(ask[1], "", 1);
    check(read(answer[0], &c, 1) == 1 && c == 0, "the child protects its parent's page", c);
    waitpid(child, NULL, 0);
    check(take(pagemap, own, 8, 2) == 4, "the page that was written, and not the protected one", take(pagemap, own, 8, 2));
    check(take(pagemap, shared, 8, 2) == 0x20, "the shared page", take(pagemap, shared, 8, 2));
    check(take(pagemap, big, large, 2) == 0x80, "the one of the large mapping", take(pagemap, big, large, 2));
    check(own[2 * ps] == 2 && own[7 * ps] == 1 && shared[5 * ps] == 2 && big[(31 * 64 + 7) * ps] == 2, "what was in them", 0);
    take(pagemap, own, 8, 3), take(pagemap, big, large, 3);
    own[6 * ps] = 3, big[ps] = 3;
    check(take(pagemap, own, 8, 3) == 0x40, "a write since", 0);
    check(take(pagemap, big, large, 3) == 2, "and to the large one", 0);
    close(fd);
    check(take(pagemap, own, 8, 3) == -EPERM, "closed", 0);
    if (failures)
        printf("RESULT: FAIL %d\n", failures);
    else
        printf("RESULT: PASS\n");
    return failures != 0;
}
