// ppc64le's registers beside the usual ones: TAR, a second branch target, and
// bctar; PPR, the thread's priority, which "or 1,1,1" and its kin set; DSCR,
// the prefetcher's hints; and PVR, which Linux reads for a program. What a
// tracer sees of the first three, too.
#define _GNU_SOURCE
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test_common.h"

#if !defined(__powerpc64__)
int main(int argc, char **argv) {
    test_init(argc, argv);
    printf("ppc64_sprs: SKIP (powerpc only)\n");
    return 0;
}
#else

#define TAR 815
#define PPR 896
#define PPR32 898
#define DSCR 3
#define DSCR_KERNEL 17
#define PVR 287
#define STR_(x) #x
#define STR(x) STR_(x)
#define GET(spr) ({ uint64_t v_; __asm__ volatile("mfspr %0," STR(spr) : "=r"(v_)); v_; })
#define SET(spr, v) __asm__ volatile("mtspr " STR(spr) ",%0" : : "r"((uint64_t) (v)))
#define PRI (GET(PPR) >> 50 & 7)

// One bctar, by BO and BI, with CR0's EQ and CTR as given: 1 if it was taken.
#define BCTAR(insn, eq, ctr, left, link) ({ \
        uint64_t took_, ctr_ = (ctr), lr_, next_; \
        __asm__ volatile("mflr 10; bcl 20,31,1f; 1: mflr 9; addi 9,9,3f-1b; mtspr 815,9; li 9,0; mtlr 9; " \
            "mtctr %1; cmpdi 0,%4,1; li %0,0; " insn "; 2: b 4f; 3: li %0,1; 4: mfctr %1; mflr %2; " \
            "bcl 20,31,5f; 5: mflr %3; addi %3,%3,2b-5b; mtlr 10" \
            : "=&r"(took_), "+&r"(ctr_), "=&r"(lr_), "=&b"(next_) : "r"((uint64_t) (eq)) \
            : "r9", "r10", "cr0", "ctr", "lr"); \
        (left) = ctr_; (link) = lr_ == next_ ? 1 : lr_ == 0 ? 0 : 2; \
        took_; })

static void check_tar(void) {
    uint64_t left;
    int link;
    SET(TAR, 0x123456789abcdef0ULL);
    syscall(SYS_getppid);
    test_check(GET(TAR) == 0x123456789abcdef0ULL, "TAR keeps its value over a system call: %#llx", (unsigned long long) GET(TAR));
    test_check(BCTAR("bctar 20,0,0", 0, 5, left, link) == 1 && left == 5 && link == 0, "bctar, always: CTR %llu, link %d", (unsigned long long) left, link);
    test_check(BCTAR("bctarl 20,0,0", 0, 5, left, link) == 1 && link == 1, "bctarl links: %d", link);
    test_check(BCTAR("bctar 12,2,0", 1, 5, left, link) == 1 && left == 5, "bctar if EQ, taken");
    test_check(BCTAR("bctar 12,2,0", 0, 5, left, link) == 0 && link == 0, "bctar if EQ, not taken");
    test_check(BCTAR("bctarl 12,2,0", 0, 5, left, link) == 0 && link == 1, "bctarl links when not taken: %d", link);
    test_check(BCTAR("bctar 4,2,0", 0, 5, left, link) == 1, "bctar if not EQ");
    test_check(BCTAR("bctar 16,0,0", 0, 5, left, link) == 1 && left == 4, "bctar while CTR: %llu", (unsigned long long) left);
    test_check(BCTAR("bctar 16,0,0", 0, 1, left, link) == 0 && left == 0, "bctar, CTR used up: %llu", (unsigned long long) left);
    test_check(BCTAR("bctarl 8,2,0", 1, 5, left, link) == 1 && left == 4 && link == 1, "bctarl while CTR and EQ");
}

static void check_ppr(void) {
    test_check(PRI == 4, "a program starts at medium priority: %llu", (unsigned long long) PRI);
    __asm__ volatile("or 31,31,31");
    test_check(PRI == 1, "or 31,31,31: %llu", (unsigned long long) PRI);
    __asm__ volatile("or 1,1,1");
    test_check(PRI == 2, "or 1,1,1: %llu", (unsigned long long) PRI);
    syscall(SYS_getppid);
    test_check(PRI == 2, "and over a system call: %llu", (unsigned long long) PRI);
    __asm__ volatile("or 6,6,6");
    test_check(PRI == 3, "or 6,6,6: %llu", (unsigned long long) PRI);
    __asm__ volatile("or 7,7,7; or 3,3,3; or 27,27,27");
    test_check(PRI == 3, "or 7,7,7, 3,3,3 and 27,27,27 do nothing: %llu", (unsigned long long) PRI);
    __asm__ volatile("or 2,2,2");
    test_check(PRI == 4, "or 2,2,2: %llu", (unsigned long long) PRI);
    SET(PPR, 2ULL << 50);
    test_check(GET(PPR) == 2ULL << 50 && GET(PPR32) == 2ULL << 18, "mtspr PPR: %#llx", (unsigned long long) GET(PPR));
    SET(PPR, 7ULL << 50);
    test_check(PRI == 2, "a priority that is the kernel's is not set: %llu", (unsigned long long) PRI);
    SET(PPR32, 4ULL << 18);
    test_check(PRI == 4, "mtspr PPR32: %llu", (unsigned long long) PRI);
}

static void *thread_dscr(void *arg) {
    *(uint64_t *) arg = GET(DSCR);
    SET(DSCR, 7);
    return NULL;
}

static void check_dscr(void) {
    uint64_t there = 0;
    pthread_t t;
    test_check(GET(DSCR) == 0, "DSCR starts as 0: %#llx", (unsigned long long) GET(DSCR));
    SET(DSCR, 0x15);
    syscall(SYS_getppid);
    test_check(GET(DSCR) == 0x15 && GET(DSCR_KERNEL) == 0x15, "DSCR: %#llx", (unsigned long long) GET(DSCR));
    pthread_create(&t, NULL, thread_dscr, &there);
    pthread_join(t, NULL);
    test_check(there == 0x15 && GET(DSCR) == 0x15, "a thread starts with its maker's, and has its own: %#llx", (unsigned long long) there);
    SET(DSCR_KERNEL, 0);
    test_check(GET(DSCR) == 0, "DSCR by the kernel's number");
}

static void check_pvr(void) {
    char line[200];
    unsigned high = 0, low = 0;
    FILE *f = fopen("/proc/cpuinfo", "r");
    while (f != NULL && fgets(line, sizeof(line), f) != NULL) {
        char *p = strstr(line, "(pvr ");
        if (p != NULL)
            sscanf(p, "(pvr %x %x)", &high, &low);
    }
    if (f != NULL)
        fclose(f);
    test_check(GET(PVR) == (high << 16 | low), "PVR is /proc/cpuinfo's: %#llx, %x %x", (unsigned long long) GET(PVR), high, low);
    unsigned long hwcap2 = getauxval(AT_HWCAP2);
    test_check((hwcap2 & 0x24000000) == 0x24000000, "AT_HWCAP2 has TAR and DSCR: %#lx", hwcap2);
}

static void check_ptrace(void) {
    pid_t pid = fork();
    if (pid == 0) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        SET(TAR, 0x1111);
        SET(PPR, 3ULL << 50);
        SET(DSCR, 0x12);
        kill(getpid(), SIGSTOP);
        _exit(GET(TAR) != 0x2222 ? 1 : GET(PPR) != 2ULL << 50 ? 2 : GET(DSCR) != 0x13 ? 3 : 42);
    }
    int status;
    waitpid(pid, &status, 0);
    static const struct { unsigned long note; const char *name; uint64_t was, now; } r[] = {
        {0x103, "TAR", 0x1111, 0x2222}, {0x104, "PPR", 3ULL << 50, 2ULL << 50}, {0x105, "DSCR", 0x12, 0x13}};
    for (int i = 0; i < 3; i++) {
        uint64_t v[2] = {0, 0};
        struct iovec io = {v, sizeof(v)};
        long e = ptrace(PTRACE_GETREGSET, pid, (void *) r[i].note, &io);
        test_check(e == 0 && v[0] == r[i].was && io.iov_len == 8, "a tracer reads %s: %#llx, %zu bytes", r[i].name, (unsigned long long) v[0], io.iov_len);
        io = (struct iovec) {(void *) &r[i].now, 8};
        test_check(ptrace(PTRACE_SETREGSET, pid, (void *) r[i].note, &io) == 0, "and sets %s", r[i].name);
    }
    ptrace(PTRACE_CONT, pid, 0, 0);
    waitpid(pid, &status, 0);
    test_check(WIFEXITED(status) && WEXITSTATUS(status) == 42, "which the program then has: %#x", status);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(30));
    check_ppr();
    check_tar();
    check_dscr();
    check_pvr();
    check_ptrace();
    return finish_suite("ppc64_sprs");
}
#endif
