// A program may map any free address, the room the heap will grow into
// included, and the heap then stops at what is there. AOK sets aside 1 GB for
// the heap of a position-independent program and used to answer EEXIST inside
// it, so Wine lost a quarter of its address space; and a MAP_FIXED mapping
// there was silently replaced when the heap grew over it.
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
#define MB (1024ul * 1024)

static int fails;
static void check(int ok, const char *what) {
    printf("%s: %s\n", ok ? "ok" : "FAIL", what);
    fails += !ok;
}
// The raw break: a libc may keep its own heap elsewhere.
static uintptr_t brk_to(uintptr_t to) { return (uintptr_t) syscall(SYS_brk, to); }

int main(void) {
    // Not on the heap, which this shrinks to nothing.
    static char out[BUFSIZ];
    setvbuf(stdout, out, _IOLBF, sizeof(out));
    size_t pg = (size_t) sysconf(_SC_PAGESIZE);
    uintptr_t base = brk_to(0);
    uintptr_t heap = (base + pg - 1) & ~(uintptr_t) (pg - 1);
    char *at = (char *) (heap + 64 * MB);
    int anon = MAP_PRIVATE | MAP_ANONYMOUS;

    char *p = mmap(at, 64 * 1024, PROT_READ | PROT_WRITE, anon | MAP_FIXED_NOREPLACE, -1, 0);
    check(p == at, "MAP_FIXED_NOREPLACE 64 MB past the heap");
    check(p != MAP_FAILED && munmap(p, 64 * 1024) == 0, "and unmapped");
    check(brk_to(base + 80 * MB) == base + 80 * MB, "the heap grows over what was unmapped");
    check(brk_to(base) == base, "and shrinks back");

    p = mmap(at, pg, PROT_READ | PROT_WRITE, anon, -1, 0);
    check(p == at, "a hint 64 MB past the heap is taken");
    if (p != MAP_FAILED)
        munmap(p, pg);

    p = mmap(at, pg, PROT_READ | PROT_WRITE, anon | MAP_FIXED, -1, 0);
    check(p == at, "MAP_FIXED 64 MB past the heap");
    if (p == at)
        strcpy(p, "still here");
    errno = 0;
    check(mmap(at, pg, PROT_READ, anon | MAP_FIXED_NOREPLACE, -1, 0) == MAP_FAILED &&
          errno == EEXIST, "MAP_FIXED_NOREPLACE over it is EEXIST");
    check(brk_to(base + 32 * MB) == base + 32 * MB, "the heap grows below it");
    check(brk_to(base + 80 * MB) == base + 32 * MB, "and not over it");
    check(p == at && strcmp(p, "still here") == 0, "which keeps its bytes");

    char *q = mmap(NULL, pg, PROT_READ | PROT_WRITE, anon, -1, 0);
    char *to = at + 8 * MB;
    strcpy(q, "moved");
    char *r = mremap(q, pg, pg, MREMAP_MAYMOVE | MREMAP_FIXED, to);
    check(r == to && strcmp(r, "moved") == 0, "mremap to an address past the heap");

    int id = shmget(IPC_PRIVATE, pg, IPC_CREAT | 0600);
    if (id >= 0) {
        char *want = at + 16 * MB;
        // SHMLBA is 16 KB on arm64, 4 pages everywhere is enough.
        want = (char *) ((uintptr_t) want & ~(uintptr_t) (4 * pg - 1));
        void *s = shmat(id, want, 0);
        check(s == want, "shmat at an address past the heap");
        shmctl(id, IPC_RMID, NULL);
    }
    printf("heap_reserve_by_address: %s\n", fails ? "FAIL" : "PASS");
    return fails != 0;
}
