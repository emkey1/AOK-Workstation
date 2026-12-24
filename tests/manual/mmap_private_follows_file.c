// A private file mapping shows what is written to the file, a page at a time,
// until the process writes that page itself. AOK's was a snapshot taken when
// the page was mapped, because the host's (Darwin's) MAP_PRIVATE is one. Wine's
// clients map the wineserver's session file privately and look for objects made
// after they did, so no Wine 11 program got as far as a window.
//
// A page's own copy shares a host page with its neighbours' copies, so the rest
// of this is about those staying apart: each page of a group written, forked,
// moved and replaced in turn, with the other pages still the file's.
//
// Answers from Linux 6.12 (camd), where every line here passes.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#include "test_common.h"

#define PG 4096
#define PAGES 16

static void check(const char *what, unsigned got, unsigned want) {
    if (got != want) {
        printf("FAIL %s: got %#x, want %#x\n", what, got, want);
        failures_total++;
    } else if (test_verbose) {
        printf("ok   %s\n", what);
    }
}

static int fd = -1;
static volatile unsigned char *shared;

static volatile unsigned char *map(int prot) {
    volatile unsigned char *p = mmap(NULL, PAGES * PG, prot, MAP_PRIVATE, fd, 0);
    if (p == MAP_FAILED) {
        perror("mmap private");
        exit(1);
    }
    return p;
}

// The file: page n is all n + 1.
static void fresh_file(void) {
    for (int n = 0; n < PAGES; n++)
        memset((void *) (shared + n * PG), n + 1, PG);
}

static void follows(const char *what) {
    char name[96];
    fresh_file();
    volatile unsigned char *ro = map(PROT_READ), *rw = map(PROT_READ | PROT_WRITE);
    volatile unsigned char *later = map(PROT_READ | PROT_WRITE); // Wine's way
    mprotect((void *) later, PAGES * PG, PROT_READ);
    unsigned sum = ro[5 * PG] + rw[5 * PG] + later[5 * PG]; // each page used first
    snprintf(name, sizeof(name), "%s: before", what);
    check(name, sum, 18);
    shared[5 * PG] = 0xa1;
    snprintf(name, sizeof(name), "%s: read-only sees a shared store", what);
    check(name, ro[5 * PG], 0xa1);
    snprintf(name, sizeof(name), "%s: writable sees it", what);
    check(name, rw[5 * PG], 0xa1);
    snprintf(name, sizeof(name), "%s: writable made read-only sees it", what);
    check(name, later[5 * PG], 0xa1);
    unsigned char b = 0xa2;
    if (pwrite(fd, &b, 1, 5 * PG + 7) != 1)
        perror("pwrite");
    snprintf(name, sizeof(name), "%s: a write() too", what);
    check(name, ro[5 * PG + 7] + rw[5 * PG + 7] + later[5 * PG + 7], 3 * 0xa2);
    pid_t pid = fork();
    if (pid == 0) {
        shared[6 * PG] = 0xa3;
        _exit(0);
    }
    waitpid(pid, NULL, 0);
    snprintf(name, sizeof(name), "%s: another process's store", what);
    check(name, ro[6 * PG] + rw[6 * PG] + later[6 * PG], 3 * 0xa3);

    // A read-only one made writable later is copied when it is written.
    mprotect((void *) ro, PAGES * PG, PROT_READ | PROT_WRITE);
    ro[5 * PG] = 0x55;
    snprintf(name, sizeof(name), "%s: own store stays private", what);
    check(name, (ro[5 * PG] == 0x55) + (shared[5 * PG] == 0xa1) + (rw[5 * PG] == 0xa1), 3);
    shared[5 * PG + 1] = 0xa4;
    snprintf(name, sizeof(name), "%s: a written page is a copy", what);
    check(name, ro[5 * PG + 1], 6);
    munmap((void *) ro, PAGES * PG);
    munmap((void *) rw, PAGES * PG);
    munmap((void *) later, PAGES * PG);
}

static void neighbours(const char *what) {
    char name[96];
    // Every order that starts at a different page of a group of four.
    for (int start = 0; start < 4; start++) {
        fresh_file();
        volatile unsigned char *p = map(PROT_READ | PROT_WRITE);
        int bad = 0;
        for (int i = 0; i < 8; i++) {
            int n = (start + i * 3) % 8;
            shared[n * PG + 9] = (unsigned char) (0x80 + n); // before its copy
            p[n * PG] = (unsigned char) (0x40 + n);
            shared[n * PG + 10] = 0xee; // after it
            for (int k = 0; k < 8; k++) {
                bool written = false;
                for (int j = 0; j <= i; j++)
                    written |= (start + j * 3) % 8 == k;
                bad += p[k * PG] != (written ? 0x40 + k : k + 1);
                bad += p[k * PG + 9] != (written ? 0x80 + k : k + 1);
                bad += p[k * PG + 10] != k + 1;
                bad += p[k * PG + PG - 1] != k + 1;
            }
        }
        snprintf(name, sizeof(name), "%s: pages written in turn from %d", what, start);
        check(name, bad, 0);
        munmap((void *) p, PAGES * PG);
    }

    // A fork in the middle of a group: neither side's later stores show in the
    // other, for a page copied before it, after it, and by both.
    fresh_file();
    volatile unsigned char *p = map(PROT_READ | PROT_WRITE);
    p[0] = 0x70;
    int up[2], down[2];
    if (pipe(up) != 0 || pipe(down) != 0)
        perror("pipe");
    pid_t pid = fork();
    if (pid == 0) {
        char c;
        p[0] = 0x71;
        p[1 * PG] = 0x72;
        p[2 * PG] = 0x73;
        write(up[1], "x", 1);
        read(down[0], &c, 1);
        shared[3 * PG] = 0x7f;
        _exit(p[0] == 0x71 && p[1 * PG] == 0x72 && p[2 * PG] == 0x73 && p[3 * PG] == 0x7f ? 0 : 1);
    }
    char c;
    read(up[0], &c, 1);
    snprintf(name, sizeof(name), "%s: child's stores are its own", what);
    check(name, (p[0] == 0x70) + (p[1 * PG] == 2) + (p[2 * PG] == 3), 3);
    p[0] = 0x74;
    p[1 * PG] = 0x75;
    write(down[1], "x", 1);
    int status = -1;
    waitpid(pid, &status, 0);
    snprintf(name, sizeof(name), "%s: parent's stores are its own", what);
    check(name, status, 0);
    check("...and still there", (p[0] == 0x74) + (p[1 * PG] == 0x75) + (p[3 * PG] == 0x7f), 3);
    munmap((void *) p, PAGES * PG);

    // A copied page moved away, and the file mapped where it was: the new
    // page's copy must not land on the moved one's.
    fresh_file();
    p = map(PROT_READ | PROT_WRITE);
    p[4 * PG] = 0x60;
    p[5 * PG] = 0x61;
    volatile unsigned char *away = mmap(NULL, PG, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mremap((void *) (p + 5 * PG), PG, PG, MREMAP_MAYMOVE | MREMAP_FIXED, (void *) away) != away)
        perror("mremap");
    if (mmap((void *) (p + 5 * PG), PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED, fd, 5 * PG) == MAP_FAILED)
        perror("mmap fixed");
    p[5 * PG] = 0x62;
    snprintf(name, sizeof(name), "%s: moved page keeps its contents", what);
    check(name, (p[4 * PG] == 0x60) + (away[0] == 0x61) + (p[5 * PG] == 0x62) +
            (away[1] == 6) + (p[5 * PG + 1] == 6), 5);

    // One made read-only before it is copied stays read-only after its
    // neighbour is, and an unmapped neighbour takes nothing with it.
    munmap((void *) (p + 4 * PG), PG);
    p[6 * PG] = 0x63;
    snprintf(name, sizeof(name), "%s: after an unmap", what);
    check(name, (p[5 * PG] == 0x62) + (p[6 * PG] == 0x63) + (p[7 * PG] == 8), 3);
    munmap((void *) away, PG);
    munmap((void *) p, PAGES * PG);
}

// A private file mapping inside the heap's own range: where Wine puts one, and
// where a copy may go although a new mapping may not.
static void in_the_heap(void) {
    fresh_file();
    unsigned char *brk = sbrk(0);
    unsigned char *at = (unsigned char *) (((uintptr_t) brk + 0x20000) & ~(uintptr_t) 0xffff);
    volatile unsigned char *p = mmap(at, 4 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED, fd, 0);
    if (p == MAP_FAILED) {
        perror("mmap in the heap");
        return;
    }
    for (int n = 0; n < 4; n++)
        p[n * PG] = (unsigned char) (0x50 + n);
    check("in the heap's range", (p[0] == 0x50) + (p[PG] == 0x51) + (p[2 * PG] == 0x52) +
            (p[3 * PG] == 0x53) + (shared[PG] == 2), 5);
    munmap((void *) p, 4 * PG);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    static const char *const dirs[] = {"/root", "/tmp", "/dev/shm"};
    for (unsigned i = 0; i < sizeof(dirs) / sizeof(dirs[0]) + 1; i++) {
        const char *what = i < 3 ? dirs[i] : "memfd";
        char path[64];
        snprintf(path, sizeof(path), "%s/mmap-private.%d", what, (int) getpid());
        fd = i < 3 ? open(path, O_RDWR | O_CREAT | O_EXCL, 0600) : memfd_create("private", 0);
        if (fd < 0 && i != 1)
            continue; // /root as a user, or no /dev/shm
        if (i < 3)
            unlink(path);
        if (fd < 0 || ftruncate(fd, PAGES * PG) != 0) {
            perror(path);
            return 1;
        }
        shared = mmap(NULL, PAGES * PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        follows(what);
        neighbours(what);
        in_the_heap();
        munmap((void *) shared, PAGES * PG);
        close(fd);
    }
    return finish_suite("mmap_private_follows_file");
}
