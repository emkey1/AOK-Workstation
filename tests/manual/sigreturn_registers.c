// sigreturn_registers.c -- code a signal interrupts finds every register as it
// left it, whatever they hold.
//
// rt_sigreturn is a system call without a result: the registers it puts back
// are the interrupted code's. The amd64 guest took the restored rax for one,
// and where it looked like an error, -4095 to -1, had rcx and r11 overwritten
// with rip and the flags, as a SYSCALL leaves them. glibc keeps offsets like
// that in rax (its thread-local variables), so a program with a timer read an
// argument from the wrong place about once in some thousand signals. On i386 a
// restored eax of -85, -512 or -513 made the kernel run the call again, on a
// frame that was no longer there.
//
// Each round loads the registers, traps, and compares them after the handler.
// The traps are the architecture's breakpoint, so the place is always the same.
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <ucontext.h>
#include "test_common.h"

// What the kernel uses of the numbers that look like errors: EPERM, EINTR,
// EAGAIN, EFAULT, ENOSYS, a glibc offset, the restart codes, the last ones.
static const long results[] = {
    0, 1, 5, -1, -4, -11, -14, -38, -72, -85, -512, -513, -514, -516, -4094, -4095, -4096,
};

#if defined(__x86_64__) || defined(__i386__) || defined(__aarch64__) || defined(__riscv) || defined(__powerpc64__)
static volatile sig_atomic_t handled;

static void handler(int sig, siginfo_t *info, void *context) {
    (void) sig;
    (void) info;
    ucontext_t *uc = context;
    (void) uc;
    handled++;
    // Past the breakpoint, where it does not leave the pc there by itself.
#if defined(__aarch64__)
    uc->uc_mcontext.pc += 4;
#elif defined(__riscv)
    uc->uc_mcontext.__gregs[0] += 4;
#elif defined(__powerpc64__)
    uc->uc_mcontext.gp_regs[32] += 4;
#endif
}

static void compare(long result, const char *const *names, const unsigned long *want,
        const unsigned long *got, int n) {
    for (int i = 0; i < n; i++)
        test_check(got[i] == want[i], "with %ld in %s: %s was %#lx, is %#lx after the handler",
                result, names[0], names[i], want[i], got[i]);
}
#endif

#if defined(__x86_64__)
#define NREGS 14
static const char *const names[NREGS] = {
    "rax", "rcx", "r11", "rdx", "rbx", "rsi", "r8", "r9", "r10", "r12", "r13", "r14", "r15", "rdi",
};
static void round_with(long result) {
    unsigned long want[NREGS], got[NREGS];
    for (int i = 1; i < NREGS; i++)
        want[i] = 0x1111111111111111ul * (unsigned long) i;
    want[0] = (unsigned long) result;
    // rdi holds `want` going in; what it holds then is compared too.
    want[13] = (unsigned long) want;
    unsigned long *from = want, *to = got;
    __asm__ volatile(
        "lea -128(%%rsp), %%rsp\n\t"   // the red zone is the compiler's
        "push %%rsi\n\t"
        "mov 0(%%rdi), %%rax\n\t"   "mov 8(%%rdi), %%rcx\n\t"
        "mov 16(%%rdi), %%r11\n\t"  "mov 24(%%rdi), %%rdx\n\t"
        "mov 32(%%rdi), %%rbx\n\t"  "mov 40(%%rdi), %%rsi\n\t"
        "mov 48(%%rdi), %%r8\n\t"   "mov 56(%%rdi), %%r9\n\t"
        "mov 64(%%rdi), %%r10\n\t"  "mov 72(%%rdi), %%r12\n\t"
        "mov 80(%%rdi), %%r13\n\t"  "mov 88(%%rdi), %%r14\n\t"
        "mov 96(%%rdi), %%r15\n\t"
        "int3\n\t"
        "xchg %%rdi, (%%rsp)\n\t"   // `got`, and rdi is on the stack
        "mov %%rax, 0(%%rdi)\n\t"   "mov %%rcx, 8(%%rdi)\n\t"
        "mov %%r11, 16(%%rdi)\n\t"  "mov %%rdx, 24(%%rdi)\n\t"
        "mov %%rbx, 32(%%rdi)\n\t"  "mov %%rsi, 40(%%rdi)\n\t"
        "mov %%r8, 48(%%rdi)\n\t"   "mov %%r9, 56(%%rdi)\n\t"
        "mov %%r10, 64(%%rdi)\n\t"  "mov %%r12, 72(%%rdi)\n\t"
        "mov %%r13, 80(%%rdi)\n\t"  "mov %%r14, 88(%%rdi)\n\t"
        "mov %%r15, 96(%%rdi)\n\t"
        "pop %%rax\n\t"             "mov %%rax, 104(%%rdi)\n\t"
        "lea 128(%%rsp), %%rsp\n\t"
        : "+D" (from), "+S" (to)
        : : "rax", "rcx", "r11", "rdx", "rbx", "r8", "r9", "r10", "r12", "r13", "r14", "r15",
          "memory", "cc");
    compare(result, names, want, got, NREGS);
}
#elif defined(__i386__)
#define NREGS 6
static const char *const names[NREGS] = { "eax", "ecx", "edx", "ebx", "esi", "edi" };
static unsigned long want[NREGS], got[NREGS];
static __attribute__((noinline)) void round_with(long result) {
    for (int i = 1; i < NREGS; i++)
        want[i] = 0x11111111ul * (unsigned long) i;
    want[0] = (unsigned long) result;
    want[5] = (unsigned long) want;
    unsigned long *from = want, *to = got;
    // Position independent code keeps ebx, so it is saved here.
    __asm__ volatile(
        "push %%ebx\n\t"            "push %%esi\n\t"
        "mov 0(%%edi), %%eax\n\t"   "mov 4(%%edi), %%ecx\n\t"
        "mov 8(%%edi), %%edx\n\t"   "mov 12(%%edi), %%ebx\n\t"
        "mov 16(%%edi), %%esi\n\t"
        "int3\n\t"
        "xchg %%edi, (%%esp)\n\t"
        "mov %%eax, 0(%%edi)\n\t"   "mov %%ecx, 4(%%edi)\n\t"
        "mov %%edx, 8(%%edi)\n\t"   "mov %%ebx, 12(%%edi)\n\t"
        "mov %%esi, 16(%%edi)\n\t"
        "pop %%eax\n\t"             "mov %%eax, 20(%%edi)\n\t"
        "pop %%ebx\n\t"
        : "+D" (from), "+S" (to)
        : : "eax", "ecx", "edx", "memory", "cc");
    compare(result, names, want, got, NREGS);
}
#elif defined(__aarch64__)
#define NREGS 16
static const char *const names[NREGS] = {
    "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
};
static void round_with(long result) {
    unsigned long want[NREGS], got[NREGS];
    for (int i = 1; i < NREGS; i++)
        want[i] = 0x1111111111111111ul * (unsigned long) i;
    want[0] = (unsigned long) result;
    register unsigned long *w __asm__("x19") = want, *g __asm__("x20") = got;
    __asm__ volatile(
        "ldp x0, x1, [x19]\n\t"       "ldp x2, x3, [x19, 16]\n\t"
        "ldp x4, x5, [x19, 32]\n\t"   "ldp x6, x7, [x19, 48]\n\t"
        "ldp x8, x9, [x19, 64]\n\t"   "ldp x10, x11, [x19, 80]\n\t"
        "ldp x12, x13, [x19, 96]\n\t" "ldp x14, x15, [x19, 112]\n\t"
        "brk 0\n\t"
        "stp x0, x1, [x20]\n\t"       "stp x2, x3, [x20, 16]\n\t"
        "stp x4, x5, [x20, 32]\n\t"   "stp x6, x7, [x20, 48]\n\t"
        "stp x8, x9, [x20, 64]\n\t"   "stp x10, x11, [x20, 80]\n\t"
        "stp x12, x13, [x20, 96]\n\t" "stp x14, x15, [x20, 112]\n\t"
        : : "r" (w), "r" (g)
        : "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13",
          "x14", "x15", "memory", "cc");
    compare(result, names, want, got, NREGS);
}
#elif defined(__riscv)
#define NREGS 15
static const char *const names[NREGS] = {
    "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "t0", "t1", "t2", "t3", "t4", "t5", "t6",
};
#define EACH(op, at) \
    op " a0, 0(" at ")\n\t"   op " a1, 8(" at ")\n\t"   op " a2, 16(" at ")\n\t"  \
    op " a3, 24(" at ")\n\t"  op " a4, 32(" at ")\n\t"  op " a5, 40(" at ")\n\t"  \
    op " a6, 48(" at ")\n\t"  op " a7, 56(" at ")\n\t"  op " t0, 64(" at ")\n\t"  \
    op " t1, 72(" at ")\n\t"  op " t2, 80(" at ")\n\t"  op " t3, 88(" at ")\n\t"  \
    op " t4, 96(" at ")\n\t"  op " t5, 104(" at ")\n\t" op " t6, 112(" at ")\n\t"
static void round_with(long result) {
    unsigned long want[NREGS], got[NREGS];
    for (int i = 1; i < NREGS; i++)
        want[i] = 0x1111111111111111ul * (unsigned long) i;
    want[0] = (unsigned long) result;
    register unsigned long *w __asm__("s2") = want, *g __asm__("s3") = got;
    __asm__ volatile(
        EACH("ld", "s2")
        ".option push\n\t.option norvc\n\tebreak\n\t.option pop\n\t"
        EACH("sd", "s3")
        : : "r" (w), "r" (g)
        : "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "t0", "t1", "t2", "t3", "t4", "t5",
          "t6", "memory");
    compare(result, names, want, got, NREGS);
}
#elif defined(__powerpc64__)
// A system call that fails says so in cr0's SO bit there, and gives the number
// positive: so the bit is set in every other round, whatever r3 holds.
#define NREGS 13
static const char *const names[NREGS] = {
    "r3", "r0", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "ctr", "cr",
};
#define EACH(op, at) \
    op " 4, 16(" at ")\n\t"  op " 5, 24(" at ")\n\t"  op " 6, 32(" at ")\n\t"  \
    op " 7, 40(" at ")\n\t"  op " 8, 48(" at ")\n\t"  op " 9, 56(" at ")\n\t"  \
    op " 10, 64(" at ")\n\t" op " 11, 72(" at ")\n\t" op " 12, 80(" at ")\n\t"
static void round_with(long result) {
    static int rounds;
    unsigned long want[NREGS], got[NREGS];
    for (int i = 1; i < NREGS; i++)
        want[i] = 0x1111111111111111ul * (unsigned long) i;
    int failed = rounds++ & 1;
    want[0] = (unsigned long) (failed ? -result : result);
    want[12] = failed ? 0x12481248 : 0x24812481;
    register unsigned long *w __asm__("r14") = want, *g __asm__("r15") = got;
    __asm__ volatile(
        "ld 0, 88(14)\n\tmtctr 0\n\t"  "ld 0, 96(14)\n\tmtcr 0\n\t"
        EACH("ld", "14") "ld 3, 0(14)\n\t" "ld 0, 8(14)\n\t"
        "trap\n\t"
        "std 3, 0(15)\n\t" "std 0, 8(15)\n\t" EACH("std", "15")
        "mfctr 0\n\tstd 0, 88(15)\n\t" "mfcr 0\n\tstd 0, 96(15)\n\t"
        : : "r" (w), "r" (g)
        : "r0", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "ctr", "memory",
          "cr0", "cr1", "cr2", "cr3", "cr4", "cr5", "cr6", "cr7");
    compare((long) want[0], names, want, got, NREGS);
}
#endif

int main(int argc, char **argv) {
    test_init(argc, argv);
#if defined(NREGS)
    struct sigaction sa = { .sa_sigaction = handler, .sa_flags = SA_SIGINFO };
    sigaction(SIGTRAP, &sa, NULL);
    alarm(test_watchdog_secs(30));
    const int n = (int) (sizeof(results) / sizeof(results[0]));
    for (int i = 0; i < n; i++)
        round_with(results[i]);
    test_check(handled == n, "%d traps ran the handler %d times", n, (int) handled);
#else
    (void) results;
    printf("sigreturn_registers: SKIP (no registers written down for this architecture)\n");
    return 0;
#endif
    return finish_suite("sigreturn_registers");
}
