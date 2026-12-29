// Code that is swapped out must run once it is back.
//
// A page of instructions that is out when a block of them is translated ends
// that block in the fault its fetch met. The fault brings the page back, and the
// block has to be made again: kept, it met the same fault for ever, on a page
// that was there. A program with code of its own making -- QEMU's, a JavaScript
// engine's -- then stopped dead with its thread at 100% (an M4 iPad, build 580,
// Linux booting in QEMU while background reclaim ran).
//
// Three ways in: the first instruction of a page that is out; a block that
// starts in the page below and runs into it; and in a fork's child, whose
// translations the parent is given.
//
//     ISH_GUEST_SWAP_MB=256 ./build/ish -f <root> /AOK/tests/swap_code_page
//
// On Linux, or without swap, the same code runs with nothing out: it still has to
// return, and the test says what it did not reach.
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test_common.h"

#define PAGE   4096u
#define FRAME  16384u       // what goes out and comes back together
#define FRAMES 64u

#if defined(__aarch64__)
static const uint32_t nop = 0xd503201f, ret = 0xd65f03c0;
#elif defined(__x86_64__) || defined(__i386__)
static const uint32_t nop = 0x90909090, ret = 0xc3c3c3c3;
#elif defined(__riscv)
static const uint32_t nop = 0x00000013, ret = 0x00008067;
#elif defined(__powerpc64__)
static const uint32_t nop = 0x60000000, ret = 0x4e800020;
#else
#error "no code for this machine"
#endif

typedef void code(void);

static long own_swap_kb(void) {
    FILE *f = fopen("/proc/self/status", "r");
    char line[256];
    long kb = -1;
    if (f == NULL)
        return -1;
    while (fgets(line, sizeof line, f) != NULL)
        if (sscanf(line, "VmSwap: %ld", &kb) == 1)
            break;
    fclose(f);
    return kb;
}

// Everything idle of ours goes out: a page has to be found unused some passes
// running first.
static int push_out(long want_kb) {
    for (int i = 0; i < 12 && own_swap_kb() < want_kb; i++) {
        FILE *f = fopen("/proc/ish/swap_evict", "w");
        if (f == NULL)
            return 0;
        fprintf(f, "%d\n", (int) getpid());
        if (fclose(f) != 0)
            return 0;
        usleep(20000);
    }
    return own_swap_kb() >= want_kb;
}

// Call into `at`: nothing is returned but the call.
static void call(unsigned char *at) {
#if defined(__powerpc64__) && (!defined(_CALL_ELF) || _CALL_ELF != 2)
    void *descriptor[3] = { at, NULL, NULL };
    ((code *) descriptor)();
#else
    ((code *) (void *) at)();
#endif
}

static unsigned char *make(void) {
    unsigned char *map = mmap(NULL, (FRAMES + 1) * FRAME, PROT_READ | PROT_WRITE | PROT_EXEC,
            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (map == MAP_FAILED)
        return NULL;
    unsigned char *base = (unsigned char *) (((uintptr_t) map + FRAME - 1) & ~(uintptr_t) (FRAME - 1));
    for (size_t i = 0; i < FRAMES * (FRAME / 4); i++)
        ((uint32_t *) (void *) base)[i] = i % 64 == 63 ? ret : nop;
    // The end of each frame runs on into the next one.
    for (size_t f = 0; f + 1 < FRAMES; f++)
        ((uint32_t *) (void *) (base + (f + 1) * FRAME))[-1] = nop;
    __builtin___clear_cache((char *) base, (char *) base + FRAMES * FRAME);
    return base;
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    // A block that keeps its fault never returns: this is what ends it.
    alarm(test_watchdog_secs(60));

    const long all_kb = FRAMES * FRAME / 1024;
    unsigned char *code_at = make();
    test_check(code_at != NULL, "mapped the code: %s", strerror(errno));
    if (code_at == NULL)
        return finish_suite("swap_code_page");

    // 1: a page that is out, from its first instruction.
    int out = push_out(all_kb * 3 / 4);
    if (!out)
        printf("swap_code_page: nothing can be swapped out here (ISH_GUEST_SWAP_MB, root); "
               "the code runs in place\n");
    long before = own_swap_kb();
    for (size_t f = 0; f < FRAMES; f += 2)
        call(code_at + f * FRAME);
    long after = own_swap_kb();
    test_check(1, "ran from the first instruction of a page that was out");
    if (out)
        test_check(before - after >= all_kb / 4, "which brought back %ld kB of %ld", before - after, before);

    // 2: from the last instructions of a page that is in, into one that is out.
    out = push_out(all_kb * 3 / 4);
    volatile unsigned char sink = 0;
    for (size_t f = 0; f + 1 < FRAMES; f += 2)
        sink += code_at[f * FRAME + 100];
    before = own_swap_kb();
    for (size_t f = 0; f + 1 < FRAMES; f += 2)
        call(code_at + (f + 1) * FRAME - 32);
    after = own_swap_kb();
    test_check(1, "ran on into a page that was out");
    if (out)
        test_check(before - after >= all_kb / 4, "which brought back %ld kB of %ld", before - after, before);

    // 3: out at a fork. The child runs it first, then the parent, then another
    // child, which may be given what either of them made.
    push_out(all_kb * 3 / 4);
    for (int round = 0; round < 2; round++) {
        pid_t pid = fork();
        if (pid == 0) {
            alarm(test_watchdog_secs(20));
            for (size_t f = 0; f < FRAMES; f++)
                call(code_at + f * FRAME + 256);
            _exit(0);
        }
        int status = -1;
        pid_t got = pid > 0 ? waitpid(pid, &status, 0) : -1;
        test_check(got == pid && status == 0,
                "a child ran it: status %#x", status);
        for (size_t f = 0; f < FRAMES; f++)
            call(code_at + f * FRAME + 256);
    }
    test_check(1, "and so did its parent");
    return finish_suite("swap_code_page");
}
