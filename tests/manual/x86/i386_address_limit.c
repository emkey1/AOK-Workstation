// Where a 32-bit program's memory ends: 0xffffe000 under an x86-64 kernel, not
// 4 GiB. AOK let the last two pages be mapped. Wine finds the end by trying to
// map up to it, and asserted when a mapping that must fail did not.
//
// Answers from Linux 6.12 x86_64 (camd, gcc -m32).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include "../test_common.h"

#if defined(__i386__)

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
#define A(x) ((void *) (uintptr_t) (x))
#define ANON (MAP_PRIVATE | MAP_ANONYMOUS)

static void result(const char *what, long got, int err, long want, int want_err) {
    if (got != want || (got == -1 && err != want_err)) {
        printf("FAIL %s: got %ld (%s), want %ld (%s)\n", what, got,
                got == -1 ? strerror(err) : "ok", want, want == -1 ? strerror(want_err) : "ok");
        failures_total++;
    } else if (test_verbose) {
        printf("ok   %s\n", what);
    }
}
#define IS(call, want, want_err) do { \
    errno = 0; long r_ = (long) (call); result(#call, r_, errno, want, want_err); } while (0)

// 1 mapped there, 0 mapped elsewhere, -1 refused.
static long place(uint32_t at, uint32_t len, int flags) {
    void *p = mmap(A(at), len, PROT_NONE, ANON | flags, -1, 0);
    if (p == MAP_FAILED)
        return -1;
    munmap(p, len);
    return p == A(at);
}

// With address randomization off (randomize_va_space 0, as in the app) the
// stack ends at the last page there is, and this maps over that. So first start
// again under 100 KB of environment, which puts the stack in use below it.
static void move_stack(char **argv) {
    static char pad[100 << 10];
    if (getenv("AOK_STACK_PAD") != NULL)
        return;
    memset(pad, 'x', sizeof(pad) - 1);
    setenv("AOK_STACK_PAD", pad, 1);
    execv("/proc/self/exe", argv);
}

int main(int argc, char **argv) {
    move_stack(argv);
    test_init(argc, argv);
    IS(place(0xffffd000, 0x1000, MAP_FIXED), 1, 0);
    IS(place(0xffffd000, 0x1000, MAP_FIXED_NOREPLACE), 1, 0);
    IS(place(0xffffd000, 0x1000, 0), 1, 0);
    IS(place(0xffffe000, 0x1000, MAP_FIXED), -1, ENOMEM);
    IS(place(0xffffe000, 0x1000, MAP_FIXED_NOREPLACE), -1, ENOMEM);
    IS(place(0xffffe000, 0x1000, 0), 0, 0); // a hint past the end is not one
    IS(place(0xfffff000, 0x1000, MAP_FIXED), -1, ENOMEM);
    IS(place(0xfffff000, 0x1000, 0), 0, 0);
    IS(place(0xffff0000, 0x10000, MAP_FIXED_NOREPLACE), -1, ENOMEM);
    IS(place(0xffff0000, 0x10000, MAP_FIXED), -1, ENOMEM);
    IS(place(0xffff0000, 0x11000, MAP_FIXED), -1, ENOMEM);
    IS(place(0xffff0000, 0xe000, MAP_FIXED), 1, 0);

    IS(munmap(A(0xffffd000), 0x1000), 0, 0);
    IS(munmap(A(0xffffe000), 0x1000), -1, EINVAL);
    IS(munmap(A(0xfffff000), 0x1000), -1, EINVAL);
    IS(munmap(A(0xffff0000), 0xf000), -1, EINVAL);
    IS(munmap(A(0xffff0000), 0x10000), -1, EINVAL);
    IS(munmap(A(0xffff0000), 0xe000), 0, 0);
    IS(mprotect(A(0xffffe000), 0x1000, PROT_READ), -1, ENOMEM);
    IS(madvise(A(0xffffe000), 0x1000, MADV_NORMAL), -1, ENOMEM);
    IS(msync(A(0xffffe000), 0x1000, MS_ASYNC), -1, ENOMEM);
    IS(mlock(A(0xffffe000), 0x1000), -1, ENOMEM);
    unsigned char vec[4];
    IS(mincore(A(0xffffe000), 0x1000, vec), -1, ENOMEM);

    char *p = mmap(NULL, 0x2000, PROT_READ | PROT_WRITE, ANON, -1, 0);
    IS(mremap(p, 0x1000, 0x1000, MREMAP_MAYMOVE | MREMAP_FIXED, A(0xffffe000)), -1, EINVAL);
    errno = 0;
    void *moved = mremap(p, 0x1000, 0x1000, MREMAP_MAYMOVE | MREMAP_FIXED, A(0xffffd000));
    result("mremap to the last page", moved == A(0xffffd000), errno, 1, 0);

    // The last page is ordinary memory, and nothing past it can be copied; a
    // copy of no bytes is fine anywhere.
    int fd[2];
    if (pipe2(fd, O_NONBLOCK) != 0)
        perror("pipe2");
    memset(A(0xffffd000), 'x', 0x1000);
    IS(write(fd[1], A(0xffffdfff), 1), 1, 0);
    IS(write(fd[1], A(0xffffe000), 1), -1, EFAULT);
    IS(write(fd[1], A(0xffffe000), 0), 0, 0);
    IS(read(fd[0], A(0xffffe000), 0), 0, 0);
    strcpy(A(0xffffdffb), "/tmp");
    IS(open(A(0xffffdffb), O_RDONLY) >= 0, 1, 0);
    memcpy(A(0xffffdffc), "/tmp", 4);
    IS(open(A(0xffffdffc), O_RDONLY), -1, EFAULT);
    return finish_suite("i386_address_limit");
}

#else

int main(void) {
    printf("i386_address_limit: SKIP (i386 only)\n");
    return 0;
}

#endif
