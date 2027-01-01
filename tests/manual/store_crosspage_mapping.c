// A store that runs over the end of a page, while another thread maps memory.
//
// The arm64, riscv64 and ppc64 guests' gadgets find a crossing store in the
// compare with the TLB's tag. A store made just after the address space changed
// leaves before that compare, to have its page looked up afresh, and was then
// made at the first page's host address, all of it: what belonged to the second
// page went to whatever the host had after the first. That was lost, or a fault,
// or AOK's own memory written over (found with Darling, 2027-01-01).
//
// The pages here are made apart, so that they are not neighbours in the host.
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

static atomic_int stop;
static atomic_long maps;

// AOK makes a page when it is first touched, and that is the change that does
// not wait for the other threads.
#define TOUCHED 256
static void *mapper(void *unused) {
    (void) unused;
    while (!atomic_load(&stop)) {
        unsigned char *p = mmap(NULL, TOUCHED * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED)
            break;
        for (int i = 0; i < TOUCHED; i++)
            p[i * 4096] = 1;
        atomic_fetch_add(&maps, 1);
        munmap(p, TOUCHED * 4096);
    }
    return NULL;
}

// One instruction each, where the compiler might make several of them.
static void store2(unsigned char *p, uint64_t v) {
#if defined(__riscv)
    __asm__ volatile("sh %1, 0(%0)" : : "r"(p), "r"(v) : "memory");
#else
    typedef uint16_t __attribute__((aligned(1), may_alias)) u;
    *(volatile u *) p = (uint16_t) v;
#endif
}
static void store4(unsigned char *p, uint64_t v) {
#if defined(__riscv)
    __asm__ volatile("sw %1, 0(%0)" : : "r"(p), "r"(v) : "memory");
#else
    typedef uint32_t __attribute__((aligned(1), may_alias)) u;
    *(volatile u *) p = (uint32_t) v;
#endif
}
static void store8(unsigned char *p, uint64_t v) {
#if defined(__riscv)
    __asm__ volatile("sd %1, 0(%0)" : : "r"(p), "r"(v) : "memory");
#else
    typedef uint64_t __attribute__((aligned(1), may_alias)) u;
    *(volatile u *) p = v;
#endif
}
#if defined(__aarch64__)
static void store8_post(unsigned char *p, uint64_t v) {
    __asm__ volatile("str %1, [%0], #8" : "+r"(p) : "r"(v) : "memory");
}
static void store4_pair(unsigned char *p, uint64_t v) {
    uint64_t high = v >> 32;
    __asm__ volatile("stp %w1, %w2, [%0]" : : "r"(p), "r"(v), "r"(high) : "memory");
}
static void store8_pair(unsigned char *p, uint64_t v) {
    __asm__ volatile("stp %1, %1, [%0]" : : "r"(p), "r"(v) : "memory");
}
static void store8_fp(unsigned char *p, uint64_t v) {
    __asm__ volatile("fmov d0, %1\n\tstr d0, [%0]" : : "r"(p), "r"(v) : "memory", "v0");
}
#endif

static const struct {
    const char *name;
    void (*store)(unsigned char *, uint64_t);
    int size;
} stores[] = {
    {"2 bytes", store2, 2}, {"4 bytes", store4, 4}, {"8 bytes", store8, 8},
#if defined(__aarch64__)
    {"8 bytes, post-indexed", store8_post, 8}, {"a pair of 4", store4_pair, 8},
    {"a pair of 8", store8_pair, 16}, {"a d register", store8_fp, 8},
#endif
};
#define STORES ((int) (sizeof(stores) / sizeof(stores[0])))

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double) t.tv_sec + (double) t.tv_nsec / 1e9;
}

int main(void) {
    size_t page = (size_t) sysconf(_SC_PAGESIZE);
    unsigned char *between, *where = mmap(NULL, 2 * page, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    // The second page first, and something used between them: memory nothing has
    // touched is no memory yet.
    if (where == MAP_FAILED ||
            mmap(where + page, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED ||
            memset(where + page, 0, page) == NULL ||
            (between = mmap(NULL, 16 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)) == MAP_FAILED ||
            memset(between, 0, 16 * page) == NULL ||
            mmap(where, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED) {
        perror("store_crosspage_mapping: mmap");
        return 1;
    }
    memset(where, 0, page);
    pthread_t thread;
    if (pthread_create(&thread, NULL, mapper, NULL) != 0) {
        printf("store_crosspage_mapping: no thread\n");
        return 1;
    }
    long wrong[STORES] = {0}, made = 0;
    uint64_t v = 0x0102030405060708ull;
    for (double end = now() + 2; now() < end;) {
        for (int round = 0; round < 500; round++)
            for (int s = 0; s < STORES; s++)
                for (int before = 1; before < stores[s].size; before++) {
                    unsigned char want[16];
                    v = v * 6364136223846793005ull + 1442695040888963407ull;
                    memcpy(want, &v, 8);
                    memcpy(want + 8, &v, 8);
                    stores[s].store(where + page - before, v);
                    if (memcmp(where + page - before, want, (size_t) stores[s].size) != 0)
                        wrong[s]++;
                    made++;
                }
    }
    atomic_store(&stop, 1);
    pthread_join(thread, NULL);
    int failures = 0;
    for (int s = 0; s < STORES; s++)
        if (wrong[s] != 0) {
            printf("store_crosspage_mapping: %s: %ld went wrong\n", stores[s].name, wrong[s]);
            failures++;
        }
    if (atomic_load(&maps) == 0) {
        printf("store_crosspage_mapping: nothing was mapped meanwhile\n");
        failures++;
    }
    if (failures != 0) {
        printf("store_crosspage_mapping: FAIL failures=%d of %ld stores\n", failures, made);
        return 1;
    }
    printf("store_crosspage_mapping: PASS\n");
    return 0;
}
