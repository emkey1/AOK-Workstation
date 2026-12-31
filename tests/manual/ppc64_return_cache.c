// ppc64_return_cache.c -- blr and bctrl find the code of the address they go
// to, and never code that was dropped.
//
// ppc64_jump_x8 (jit/guest-ppc64/core.S) looks the address up in a table the
// frontend fills, and goes on in that block without leaving the JIT. The table
// is keyed by a hash, so an entry has to be checked against the address; and a
// block that was invalidated stays allocated until later, so the entry has to
// be checked for that too. riscv64/jalr_retcache.c says more.
//
// A function that rewrites the code it returns to is the case that finds the
// second check missing: nothing leaves the JIT between the icbi and the blr.
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include "test_common.h"

#define LI_R3(k) (0x38600000u | (k))
#define BLR 0x4e800020u
#define STUBS 512
#define ROUNDS 200

static uint32_t *stubs;     // li r3, k; blr
static uint32_t *caller;
enum { CALLER_K = 6 };
static const uint32_t caller_code[] = {
    0x7c0802a6,     // mflr r0
    0xf8010010,     // std  r0, 16(r1)
    0xf821ffe1,     // stdu r1, -32(r1)
    0x7c6c1b78,     // mr   r12, r3
    0x7d8903a6,     // mtctr r12
    0x4e800421,     // bctrl
    LI_R3(1),       // what the function called rewrites, and returns to
    0x38210020,     // addi r1, r1, 32
    0xe8010010,     // ld   r0, 16(r1)
    0x7c0803a6,     // mtlr r0
    BLR,
};

static void written(void *at, size_t size) {
    for (uintptr_t p = (uintptr_t) at & ~127ul; p < (uintptr_t) at + size; p += 128)
        __asm__ volatile("dcbst 0,%0\n\tsync\n\ticbi 0,%0" : : "r" (p) : "memory");
    __asm__ volatile("sync\n\tisync" : : : "memory");
}

static unsigned stub(unsigned i) {
    return ((unsigned (*)(void)) (uintptr_t) (stubs + 2 * i))();
}

static volatile unsigned next;
static __attribute__((noinline)) void rewrite(void *self) {
    (void) self;
    // Without a branch before the blr: after an icbi the first one that is not
    // chained leaves the JIT, and the table is cleared there.
    uint32_t *at = &caller[CALLER_K];
    *at = LI_R3(next);
    __asm__ volatile("dcbst 0,%0\n\tsync\n\ticbi 0,%0\n\tsync\n\tisync" : : "r" (at) : "memory");
}

static __attribute__((noinline)) unsigned fib(unsigned n) {
    return n < 2 ? n : fib(n - 1) + fib(n - 2);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(60));
    uint32_t *page = mmap(NULL, 8192, PROT_READ | PROT_WRITE | PROT_EXEC,
            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (!test_check(page != MAP_FAILED, "a page to write code on"))
        return finish_suite("ppc64_return_cache");
    caller = page;
    stubs = page + 64;

    test_check_eq("fib(21)", fib(21), 10946);

    // One bctrl, many targets, 8 bytes apart.
    for (unsigned i = 0; i < STUBS; i++) {
        stubs[2 * i] = LI_R3(i * 7 + 1);
        stubs[2 * i + 1] = BLR;
    }
    written(stubs, STUBS * 8);
    unsigned wrong = 0;
    for (unsigned round = 0; round < ROUNDS; round++)
        for (unsigned i = 0; i < STUBS; i++)
            wrong += stub(i) != i * 7 + 1;
    test_check(wrong == 0, "%u of %u calls went to another function", wrong, ROUNDS * STUBS);

    // A function rewrites the code it returns to.
    memcpy(caller, caller_code, sizeof(caller_code));
    written(caller, sizeof(caller_code));
    wrong = 0;
    for (unsigned round = 0; round < ROUNDS; round++) {
        next = round * 37 + 5;
        wrong += ((unsigned (*)(void *)) (uintptr_t) caller)((void *) rewrite) != next;
    }
    test_check(wrong == 0, "%u of %u returns ran the code from before", wrong, ROUNDS);

    // And one rewritten between two calls.
    wrong = 0;
    for (unsigned round = 0; round < ROUNDS; round++) {
        unsigned i = round % STUBS;
        stubs[2 * i] = LI_R3(round + 9000);
        written(stubs + 2 * i, 4);
        wrong += stub(i) != round + 9000;
    }
    test_check(wrong == 0, "%u of %u calls ran the function from before", wrong, ROUNDS);
    return finish_suite("ppc64_return_cache");
}
