// seqcst_order.c — store buffering between two threads: each stores to its own word with release
// semantics, then reads the other's with LDAR. ARM orders a load-acquire after
// an earlier store-release, so at least one thread must see the other's store.
// Java's volatile fields, and so its locks' wake-ups, are made of exactly this.
// A seq_cst store or read-modify-write is the same promise to C and C++.
// AOK let STLR;LDAR pass each other until 2027-01-01, and a Minecraft server
// stopped with one thread waiting for a worker that was never woken.
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static struct { _Alignas(256) volatile uint64_t v; } w[2];
static _Alignas(256) atomic_uint go;
static _Alignas(256) atomic_uint done;
static volatile uint64_t seen[2];
static int form, rounds;

static uint64_t step(int me) {
    volatile uint64_t *mine = &w[me].v, *other = &w[!me].v;
    uint64_t r = 0, t, one = 1; uint32_t s;
    switch (form) {
    case 0: __asm__ volatile("stlr %1, [%2]\n ldar %0, [%3]" : "=&r"(r) : "r"(one), "r"(mine), "r"(other) : "memory"); break;
    case 1: __asm__ volatile("1: ldaxr %1, [%4]\n stlxr %w2, %3, [%4]\n cbnz %w2, 1b\n ldar %0, [%5]"
                : "=&r"(r), "=&r"(t), "=&r"(s) : "r"(one), "r"(mine), "r"(other) : "memory"); break;
    case 2: __asm__ volatile(".arch_extension lse\n swpal %3, %1, [%4]\n ldar %0, [%5]"
                : "=&r"(r), "=&r"(t), "=&r"(s) : "r"(one), "r"(mine), "r"(other) : "memory"); break;
    case 3: t = 0; __asm__ volatile(".arch_extension lse\n casal %1, %2, [%3]\n ldar %0, [%4]"
                : "=&r"(r), "+&r"(t) : "r"(one), "r"(mine), "r"(other) : "memory"); break;
    case 4: __asm__ volatile("str %1, [%2]\n dmb ish\n ldr %0, [%3]" : "=&r"(r) : "r"(one), "r"(mine), "r"(other) : "memory"); break;
    case 5: __asm__ volatile("stlr %1, [%2]\n ldaxr %0, [%3]\n clrex" : "=&r"(r) : "r"(one), "r"(mine), "r"(other) : "memory"); break;
    case 6: __asm__ volatile("str %1, [%2]\n ldr %0, [%3]" : "=&r"(r) : "r"(one), "r"(mine), "r"(other) : "memory"); break;
    }
    return r;
}
static void *peer(void *a) {
    for (int i = 1; i <= rounds; i++) {
        while (atomic_load_explicit(&go, memory_order_acquire) != (unsigned) i) ;
        seen[1] = step(1);
        atomic_store_explicit(&done, i, memory_order_release);
    }
    return a;
}
int main(int argc, char **argv) {
    static const char *const name[] = {"stlr;ldar", "ldaxr/stlxr;ldar", "swpal;ldar", "casal;ldar", "str;dmb;ldr", "stlr;ldaxr", "str;ldr (allowed: shows the test can see it)"};
    rounds = argc > 1 ? atoi(argv[1]) : 200000;
    int bad = 0;
    for (form = 0; form < 7; form++) {
        pthread_t t; int both = 0;
        atomic_store(&go, 0); atomic_store(&done, 0);
        pthread_create(&t, NULL, peer, NULL);
        for (int i = 1; i <= rounds; i++) {
            w[0].v = w[1].v = 0;
            atomic_thread_fence(memory_order_seq_cst);
            atomic_store_explicit(&go, i, memory_order_release);
            for (volatile int d = i & 31; d > 0; d--) ;
            seen[0] = step(0);
            while (atomic_load_explicit(&done, memory_order_acquire) != (unsigned) i) ;
            both += !seen[0] && !seen[1];
        }
        pthread_join(t, NULL);
        printf("%-46s neither saw the other: %d of %d\n", name[form], both, rounds);
        if (form < 6 && both) bad = 1;
    }
    puts(bad ? "seqcst_order: FAIL" : "seqcst_order: PASS");
    return bad;
}
