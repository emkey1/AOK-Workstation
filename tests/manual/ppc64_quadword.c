// ppc64le's quadword accesses (lq, stq, lqarx, stqcx.), which a 16-byte atomic
// is made of with -mcpu=power8, and VSCR's SAT bit, which says that an AltiVec
// instruction saturated a result.
#define _GNU_SOURCE
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "test_common.h"

#if !defined(__powerpc64__)
int main(int argc, char **argv) {
    test_init(argc, argv);
    printf("ppc64_quadword: SKIP (powerpc only)\n");
    return 0;
}
#else

typedef struct { uint64_t low, high; } quad; // as it is in memory

// The pair's first register has the high half.
static quad lq(const void *p) {
    quad q;
    __asm__ volatile("lq 8,0(%2); mr %0,8; mr %1,9" : "=r"(q.high), "=r"(q.low) : "b"(p) : "r8", "r9", "memory");
    return q;
}
static void stq(void *p, quad q) {
    __asm__ volatile("mr 8,%0; mr 9,%1; stq 8,0(%2)" : : "r"(q.high), "r"(q.low), "b"(p) : "r8", "r9", "memory");
}
static quad lqarx(const void *p) {
    quad q;
    __asm__ volatile("lqarx 8,0,%2; mr %0,8; mr %1,9" : "=r"(q.high), "=r"(q.low) : "b"(p) : "r8", "r9", "memory");
    return q;
}
static int stqcx(void *p, quad q) {
    uint64_t cr;
    __asm__ volatile("mr 8,%1; mr 9,%2; stqcx. 8,0,%3; mfcr %0" : "=&r"(cr)
        : "r"(q.high), "r"(q.low), "b"(p) : "r8", "r9", "cr0", "memory");
    return cr >> 29 & 1;    // CR0's EQ
}
static int same(quad a, quad b) {
    return a.low == b.low && a.high == b.high;
}

static sigjmp_buf back;
static volatile int fault_signal, fault_code;
static void *volatile fault_at;
static void on_fault(int sig, siginfo_t *info, void *context) {
    (void) context;
    fault_signal = sig;
    fault_code = info->si_code;
    fault_at = info->si_addr;
    siglongjmp(back, 1);
}
#define CATCH(what) do { \
        fault_signal = 0; \
        if (sigsetjmp(back, 1) == 0) \
            what; \
    } while (0)

// lqarx, and stqcx. to `past` bytes after it with nothing between
static void reserve_and_store(void *p, long past) {
    __asm__ volatile("lqarx 8,0,%0; add 9,%0,%1; stqcx. 10,0,9" : : "b"(p), "r"(past) : "r8", "r9", "r10", "r11", "cr0", "memory");
}

static void check_values(void) {
    const quad x = {0x0123456789abcdefULL, 0xfedcba9876543210ULL}, y = {0x1111222233334444ULL, 0x5555666677778888ULL};
    size_t page = (size_t) sysconf(_SC_PAGESIZE);
    unsigned char *m = mmap(NULL, 3 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    test_check(m != MAP_FAILED, "three pages");
    // Every offset in a quadword, in a page and across the end of one: Linux
    // does the unaligned ones for the program.
    for (unsigned at = 0; at < 32; at++) {
        unsigned char *p = m + 64 + at, *q = m + page - 16 + at;
        quad r;
        for (int i = 0; i < 2; i++, p = q) {
            memset(p - 16, 0xee, 48);
            memcpy(p, &x, 16);
            r = lq(p);
            test_check(same(r, x), "lq at %u: %016llx%016llx", at, (unsigned long long) r.high, (unsigned long long) r.low);
            stq(p, y);
            memcpy(&r, p, 16);
            test_check(same(r, y), "stq at %u: %016llx%016llx", at, (unsigned long long) r.high, (unsigned long long) r.low);
            test_check(p[-1] == 0xee && p[16] == 0xee, "stq at %u writes 16 bytes", at);
        }
    }
    // The displacement, both ways
    quad a[3] __attribute__((aligned(16))) = {x, y, x};
    uint64_t h, l;
    __asm__ volatile("lq 8,-16(%2); mr %0,8; mr %1,9" : "=r"(h), "=r"(l) : "b"(&a[2]) : "r8", "r9", "memory");
    test_check(h == y.high && l == y.low, "lq at -16");
    __asm__ volatile("li 8,1; li 9,2; stq 8,32(%0); li 8,3; li 9,4; stq 8,-16(%1)" : : "b"(&a[0]), "b"(&a[1]) : "r8", "r9", "memory");
    test_check(same(a[2], (quad) {2, 1}) && same(a[0], (quad) {4, 3}) && same(a[1], y), "stq at 32 and -16");

    // the reservation
    quad v __attribute__((aligned(16))) = x, other __attribute__((aligned(16))) = x;
    test_check(same(lqarx(&v), x) && stqcx(&v, y) && same(v, y), "lqarx and stqcx.");
    test_check(!stqcx(&v, x) && same(v, y), "the reservation is used up");
    lqarx(&v);
    test_check(!stqcx(&other, y) && same(other, x), "stqcx. to another address");
    lqarx(&v);
    ((volatile quad *) &v)->high ^= 1;
    test_check(!stqcx(&v, x) && v.low == y.low, "stqcx. after a store to the high half");
    lqarx(&v);
    ((volatile quad *) &v)->low ^= 1;
    test_check(!stqcx(&v, x) && v.low == (y.low ^ 1), "and to the low one");
    munmap(m, 3 * page);
}

static void check_faults(void) {
    size_t page = (size_t) sysconf(_SC_PAGESIZE);
    unsigned char *m = mmap(NULL, 3 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    memset(m, 0x5a, 3 * page);
    mprotect(m + page, page, PROT_READ);
    munmap(m + 2 * page, page);
    struct sigaction sa = {.sa_sigaction = on_fault, .sa_flags = SA_SIGINFO};
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
    sigaction(SIGILL, &sa, NULL);
    quad z = {1, 2};
    unsigned char *gone = m + 2 * page, *fixed = m + page;
    CATCH(lq(gone));
    test_check(fault_signal == SIGSEGV && fault_at == gone, "lq of a page that is not there: %d at %p", fault_signal, fault_at);
    CATCH(lqarx(gone + 16));
    test_check(fault_signal == SIGSEGV && fault_at == gone + 16, "lqarx: %d at %p", fault_signal, fault_at);
    CATCH(stq(fixed, z));
    test_check(fault_signal == SIGSEGV && fault_at == fixed && fixed[0] == 0x5a,
        "stq to a read-only page: %d at %p", fault_signal, fault_at);
    CATCH(reserve_and_store(fixed, 0));
    test_check(fault_signal == SIGSEGV && fault_at == fixed && fixed[0] == 0x5a,
        "stqcx. to a read-only page: %d at %p", fault_signal, fault_at);
    CATCH(lqarx(m + 8));
    test_check(fault_signal == SIGBUS && fault_code == BUS_ADRALN && fault_at == m + 8,
        "lqarx unaligned: %d, code %d", fault_signal, fault_code);
    CATCH(reserve_and_store(m, 4));
    test_check(fault_signal == SIGBUS && fault_code == BUS_ADRALN && fault_at == m + 4,
        "stqcx. unaligned: %d, code %d", fault_signal, fault_code);
}

// Four threads count in both halves at once, and a fifth sees only whole values.
static quad shared __attribute__((aligned(16)));
static volatile int counting = 1;
enum { ROUNDS = 20000 };
static void *count(void *arg) {
    (void) arg;
    for (int i = 0; i < ROUNDS; i++) {
        quad q;
        do {
            q = lqarx(&shared);
            q.low++;
            q.high = ~q.low;
        } while (!stqcx(&shared, q));
    }
    return NULL;
}
static void *watch(void *arg) {
    unsigned long *torn = arg;
    while (counting) {
        quad q = lq(&shared);
        *torn += q.high != ~q.low;
    }
    return NULL;
}
static void check_threads(void) {
    pthread_t t[4], w;
    unsigned long torn = 0;
    stq(&shared, (quad) {0, ~0ULL});
    pthread_create(&w, NULL, watch, &torn);
    for (int i = 0; i < 4; i++)
        pthread_create(&t[i], NULL, count, NULL);
    for (int i = 0; i < 4; i++)
        pthread_join(t[i], NULL);
    counting = 0;
    pthread_join(w, NULL);
    test_check(shared.low == 4 * ROUNDS && shared.high == ~shared.low, "four threads counted %llu", (unsigned long long) shared.low);
    test_check(torn == 0, "%lu values seen in halves", torn);
}

// ---- VSCR[SAT] --------------------------------------------------------------------
typedef union { uint8_t b[16]; uint16_t h[8]; uint32_t w[4]; uint64_t d[2]; float f[4]; double g[2]; } vec __attribute__((aligned(16)));

static unsigned sat_get(void) {
    vec v;
    __asm__ volatile("mfvscr 0; stvx 0,0,%0" : : "r"(&v) : "memory", "v0");
    return v.w[0] & 1;
}
static void sat_clear(void) {
    vec v;
    __asm__ volatile("mfvscr 0; stvx 0,0,%0" : : "r"(&v) : "memory", "v0");
    v.w[0] &= ~1u;
    __asm__ volatile("lvx 0,0,%0; mtvscr 0" : : "r"(&v) : "memory", "v0");
}
#define SAT(name, insn, clips, not) do { \
        vec a, b, c, r; \
        sat_clear(); \
        a = b = c = (vec) {.w = {0}}; \
        not; \
        __asm__ volatile("lvx 0,0,%0; lvx 1,0,%1; lvx 2,0,%2; " insn "; stvx 3,0,%3" \
            : : "r"(&a), "r"(&b), "r"(&c), "r"(&r) : "memory", "v0", "v1", "v2", "v3"); \
        test_check(sat_get() == 0, name " of what fits sets no SAT"); \
        a = b = c = (vec) {.w = {0}}; \
        clips; \
        __asm__ volatile("lvx 0,0,%0; lvx 1,0,%1; lvx 2,0,%2; " insn "; stvx 3,0,%3" \
            : : "r"(&a), "r"(&b), "r"(&c), "r"(&r) : "memory", "v0", "v1", "v2", "v3"); \
        test_check(sat_get() == 1, name " sets SAT"); \
        syscall(SYS_getppid); \
        test_check(sat_get() == 1, name ": SAT stays"); \
    } while (0)
#define SAT3(name, clips, not) SAT(name, name " 3,0,1", clips, not)
#define SAT4(name, clips, not) SAT(name, name " 3,0,1,2", clips, not)

static void check_sat(void) {
    SAT3("vaddubs", (a.b[3] = 200, b.b[3] = 100), (a.b[3] = 100, b.b[3] = 100));
    SAT3("vadduhs", (a.h[3] = 65000, b.h[3] = 1000), (a.h[3] = 100, b.h[3] = 100));
    SAT3("vadduws", (a.w[3] = ~0u, b.w[3] = 1), (a.w[3] = 100, b.w[3] = 100));
    SAT3("vaddsbs", (a.b[15] = 100, b.b[15] = 100), (a.b[3] = 200, b.b[3] = 100));
    SAT3("vaddshs", (a.h[0] = 0x8000, b.h[0] = 0xffff), (a.h[0] = 0x8000, b.h[0] = 1));
    SAT3("vaddsws", (a.w[1] = 0x7fffffff, b.w[1] = 1), (a.w[1] = 0x7fffffff, b.w[1] = ~0u));
    SAT3("vsububs", (a.b[3] = 1, b.b[3] = 2), (a.b[3] = 2, b.b[3] = 2));
    SAT3("vsubuhs", (b.h[7] = 1), (a.h[7] = 1, b.h[7] = 1));
    SAT3("vsubuws", (b.w[2] = 1), (a.w[2] = 1));
    SAT3("vsubsbs", (a.b[0] = 0x80, b.b[0] = 1), (a.b[0] = 0x80));
    SAT3("vsubshs", (a.h[1] = 0x8000, b.h[1] = 1), (a.h[1] = 0x8000));
    SAT3("vsubsws", (a.w[1] = 0x80000000, b.w[1] = 1), (a.w[1] = 0x80000000));
    SAT3("vpkshss", (a.h[2] = 128), (a.h[2] = 127, b.h[2] = 0xff80));
    SAT3("vpkswss", (b.w[2] = 32768), (a.w[2] = 32767));
    SAT3("vpksdss", (b.d[1] = 1ull << 31), (a.d[1] = ~0ull));
    SAT3("vpkshus", (a.h[2] = 0xffff), (a.h[2] = 255));
    SAT3("vpkswus", (b.w[2] = 65536), (a.w[2] = 65535));
    SAT3("vpksdus", (b.d[1] = ~0ull), (a.d[1] = 0xffffffffull));
    SAT3("vpkuhus", (a.h[2] = 256), (a.h[2] = 255));
    SAT3("vpkuwus", (b.w[2] = 65536), (a.w[2] = 65535));
    SAT3("vpkudus", (b.d[1] = ~0ull), (a.d[1] = 0xffffffffull));
    SAT3("vsumsws", (a.w[0] = a.w[1] = 0x7fffffff), (a.w[0] = 0x7fffffff, a.w[1] = 0x80000000));
    SAT3("vsum2sws", (a.w[0] = a.w[1] = 0x7fffffff), (a.w[0] = 0x7fffffff, a.w[2] = 0x7fffffff));
    SAT3("vsum4ubs", (a.b[0] = 1, b.w[0] = ~0u), (a.b[0] = 1, b.w[1] = ~0u));
    SAT3("vsum4sbs", (a.b[0] = 1, b.w[0] = 0x7fffffff), (a.b[0] = 0xff, b.w[0] = 0x7fffffff));
    SAT3("vsum4shs", (a.h[0] = 1, b.w[0] = 0x7fffffff), (a.h[0] = 0xffff, b.w[0] = 0x7fffffff));
    SAT4("vmhaddshs", (a.h[0] = b.h[0] = 0x8000), (a.h[0] = 0x8000, b.h[0] = 0x7fff));
    SAT4("vmhraddshs", (a.h[0] = b.h[0] = 0x7fff, c.h[0] = 0x7000), (a.h[0] = b.h[0] = 0x7fff));
    SAT4("vmsumuhs", (a.h[0] = b.h[0] = 0xffff, c.w[0] = ~0u), (a.h[0] = b.h[0] = 0xffff));
    SAT4("vmsumshs", (a.h[0] = b.h[0] = 0x7fff, c.w[0] = 0x7fffffff), (a.h[0] = b.h[0] = 0x7fff));
    SAT("vctsxs", "vctsxs 3,0,4", (a.f[1] = 2e9f), (a.f[1] = -1e8f));
    SAT("vctuxs", "vctuxs 3,0,0", (a.f[1] = -1.0f), (a.f[1] = 4e9f, a.f[2] = -0.5f));
    // VSX's conversions clip and say so in FPSCR, not here.
    vec a = {.g = {1e30, -1e30}}, r;
    sat_clear();
    __asm__ volatile("lvx 0,0,%0; xvcvdpsxws 33,32; stvx 1,0,%1" : : "r"(&a), "r"(&r) : "memory", "v0", "v1");
    test_check(r.w[1] == 0x7fffffff && r.w[3] == 0x80000000 && !sat_get(), "xvcvdpsxws: %#x %#x, SAT %u", r.w[1], r.w[3], sat_get());
    __asm__ volatile("lvx 0,0,%0; xvcvdpuxws 33,32; stvx 1,0,%1" : : "r"(&a), "r"(&r) : "memory", "v0", "v1");
    test_check(r.w[1] == 0xffffffff && r.w[3] == 0 && !sat_get(), "xvcvdpuxws: %#x %#x, SAT %u", r.w[1], r.w[3], sat_get());
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(60));
    check_values();
    check_faults();
    check_threads();
    check_sat();
    return finish_suite("ppc64_quadword");
}
#endif
