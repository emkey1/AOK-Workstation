// A call returns to where it was made, whatever address it calls.
//
// AOK's translator links a jump to its target the first time it is taken, and a call
// to the place it returns to, by writing where that is in the app's own memory over
// the guest's address. On i386 "not linked yet" was told from the low 32 bits alone,
// so a linked call passed for an unlinked one when it called an address that is the
// low half of that place. It was then linked there: it returned into the wrong code,
// and AOK crashed as the process exited. The dynamic linker calling a program's
// _init, on a page of its own at 0x565xx000, did it about once in a hundred runs of
// a shell script.
//
// Where the translator's memory is differs from run to run, so this calls every
// address it might be, a 64th of the address space's bytes being enough. Each holds
// a ret. When it goes wrong, the call returns to a ret, and the loop ends early or
// the program dies.
//
// Build: gcc -O1 -static -o i386_call_low_half i386_call_low_half.c

#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

#if !defined(__i386__)
int main(void) {
    printf("i386_call_low_half: PASS (nothing to look at: the other guests' addresses do not fit in the low half)\n");
    return 0;
}
#else
#define PIECE 0x400000u
#define STEP 0x40u

// How many addresses of a piece were called; the loop at `loop` calls them.
static unsigned call_all(unsigned from, unsigned char *loop) {
    unsigned char *base = mmap((void *) from, PIECE, PROT_READ | PROT_WRITE | PROT_EXEC,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (base != (void *) from) {
        if (base != MAP_FAILED)
            munmap(base, PIECE);
        return 0;
    }
    // All before the first call: a store beside code makes the translator start over.
    memset(base, 0xc3, PIECE); // ret
    unsigned called = 0, next = from, left = PIECE / STEP;
    __asm__ volatile("call *%3" : "+a"(next), "+d"(called), "+c"(left) : "r"(loop) : "cc", "memory");
    if (called != PIECE / STEP || next != from + PIECE) {
        printf("  FAIL: %u calls from %#x on, and ended at %#x\n", called, from, next);
        _exit(1);
    }
    munmap(base, PIECE);
    return called;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int failed = 0, status;
    unsigned called = 0;
    // A few processes, each with a part of the addresses and a place of its own.
    enum { PARTS = 4 };
    pid_t pids[PARTS];
    int results[2];
    if (pipe(results) != 0)
        return 1;
    for (int k = 0; k < PARTS; k++) {
        if ((pids[k] = fork()) != 0)
            continue;
        alarm(60);
        unsigned char *loop = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        // 1: call *%eax; add $STEP, %eax; inc %edx; dec %ecx; jnz 1b; ret
        memcpy(loop, "\xff\xd0\x83\xc0\x40\x42\x49\x75\xf7\xc3", 10);
        unsigned n = 0;
        for (unsigned from = 0x10000000u + k * PIECE; from < 0xf0000000u; from += PARTS * PIECE)
            n += call_all(from, loop);
        _exit(write(results[1], &n, sizeof(n)) != sizeof(n));
    }
    close(results[1]);
    for (unsigned n; read(results[0], &n, sizeof(n)) == sizeof(n); )
        called += n;
    for (int k = 0; k < PARTS; k++) {
        if (waitpid(pids[k], &status, 0) != pids[k] || status != 0) {
            printf("  FAIL: part %d ended with %#x\n", k, status);
            failed = 1;
        }
    }
    printf("  %u addresses called\n", called);
    printf("i386_call_low_half: %s\n", failed ? "FAIL" : "PASS");
    return failed;
}
#endif
