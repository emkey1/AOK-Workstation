// IRET on i386: IRETD (CF) and IRETW (66 CF) from user mode, a return to the
// same privilege. The i386 engine had neither, so both were SIGILL, and with
// them any 32-bit Wine: its ntdll restores a full context with IRETD, on the
// way out of the first system call that asks for one.
//
// Answers from an AMD Ryzen on Linux 6.12 (camd, gcc -m32):
//  - three slots are popped, EIP, CS and EFLAGS, and ESP moves by just those;
//  - CS's low word must be 0x23, else #GP with the selector's index and TI as
//    its error code (0x33 is not tried: it would run 64-bit code);
//  - EFLAGS takes what POPF would give it, and TF traps at once;
//  - NT set beforehand is #GP(0), whatever the frame holds;
//  - IRETW's EIP is 16 bits, under mmap_min_addr: it lands there and faults;
//  - a frame that runs off its page faults with ESP as it was.
#define _GNU_SOURCE
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <ucontext.h>
#include "../test_common.h"

#if defined(__i386__)

#ifndef SI_KERNEL
#define SI_KERNEL 0x80
#endif

static sigjmp_buf jb;
static volatile int got_sig, got_code;
static volatile uint32_t got_err, got_addr, got_esp, got_eip, got_slot;
static void on_sig(int sig, siginfo_t *si, void *uc) {
    greg_t *r = ((ucontext_t *) uc)->uc_mcontext.gregs;
    got_sig = sig;
    got_code = si->si_code;
    got_addr = (uint32_t) (uintptr_t) si->si_addr;
    got_err = (uint32_t) r[REG_ERR];
    got_esp = (uint32_t) r[REG_ESP];
    got_eip = (uint32_t) r[REG_EIP];
    if (sig == SIGSEGV && si->si_code == SI_KERNEL)
        got_slot = ((uint32_t *) (uintptr_t) got_esp)[1];   // the handler has its own stack
    siglongjmp(jb, 1);
}

static void eq(const char *test, const char *what, uint32_t got, uint32_t want) {
    test_logf("%s: %s %#x\n", test, what, got);
    if (got != want) {
        printf("FAIL %s: %s %#x, want %#x\n", test, what, got, want);
        failures_total++;
    }
}

// frame: EIP (filled in here), CS, EFLAGS; before: the flags IRETD runs with.
// What comes back: EFLAGS at the target, ESP there less ESP before the frame
// was popped, and EBX as it went in.
struct run { uint32_t frame[3], before, flags, popped, ebx; };
__attribute__((noinline)) static void iretd(struct run *r) {
    __asm__ volatile(
        "pushfl\n"
        "call 2f\n"
        "2: popl %%eax\n"
        "addl $1f-2b, %%eax\n"
        "movl %%eax, 0(%%edi)\n"        // where to land
        "movl %%esp, %%esi\n"
        "pushl 8(%%edi)\n"
        "pushl 4(%%edi)\n"
        "pushl 0(%%edi)\n"
        "movl %%esp, %%edx\n"
        "movl $0x5a5a1234, %%ecx\n"
        "pushl 12(%%edi)\n"
        "popfl\n"
        "iretl\n"
        "ud2\n"
        "1: pushfl\n"
        "popl 16(%%edi)\n"
        "movl %%esp, %%eax\n"
        "subl %%edx, %%eax\n"
        "movl %%eax, 20(%%edi)\n"
        "movl %%ecx, 24(%%edi)\n"
        "movl %%esi, %%esp\n"
        "popfl\n"
        : : "D"(r) : "eax", "ecx", "edx", "esi", "memory", "cc");
}

static int run(const char *name, struct run *r, uint32_t cs, uint32_t flags, uint32_t before) {
    memset(r, 0, sizeof(*r));
    r->frame[1] = cs;
    r->frame[2] = flags;
    r->before = before;
    got_sig = 0;
    if (sigsetjmp(jb, 1) == 0)
        iretd(r);
    test_logf("%s: signal %d code %d err %#x\n", name, got_sig, got_code, got_err);
    return got_sig;
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    static char alt[65536];
    sigaltstack(&(stack_t) {.ss_sp = alt, .ss_size = sizeof(alt)}, NULL);
    struct sigaction sa = {.sa_sigaction = on_sig, .sa_flags = SA_SIGINFO | SA_NODEFER | SA_ONSTACK};
    int sigs[] = {SIGSEGV, SIGILL, SIGBUS, SIGTRAP};
    for (int i = 0; i < 4; i++)
        sigaction(sigs[i], &sa, NULL);

    struct run r;
    static const struct { const char *name; uint32_t cs, flags, want; } good[] = {
        {"plain", 0x23, 0x202, 0x202},
        {"no flags", 0x23, 0, 0x202},
        {"every flag but TF", 0x23, 0xfffffeff, 0x244ed7},
        {"arithmetic flags", 0x23, 0xad7, 0xad7},
        {"AC, ID, DF and NT", 0x23, 0x244602, 0x244602},
        {"junk above CS", 0xabcd0023, 0x246, 0x246},
    };
    for (int pass = 0; pass < 3; pass++) {      // the later ones through a chained block
        for (unsigned i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
            eq(good[i].name, "signal", (uint32_t) run(good[i].name, &r, good[i].cs, good[i].flags, 0x202), 0);
            eq(good[i].name, "flags", r.flags, good[i].want);
            eq(good[i].name, "bytes popped", r.popped, 12);
            eq(good[i].name, "ecx", r.ebx, 0x5a5a1234);
        }
    }
    // Flags left lazy by the instruction before are replaced, not mixed in.
    run("flags over flags", &r, 0x23, 0x202, 0x8d7);
    eq("flags over flags", "flags", r.flags, 0x202);

    static const uint32_t bad[] = {0, 3, 7, 0x10, 0x13, 0x20, 0x21, 0x22, 0x27, 0x2b, 0x63, 0x73, 0x7b, 0xffff};
    for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char name[32];
        snprintf(name, sizeof(name), "cs %#x", bad[i]);
        eq(name, "signal", (uint32_t) run(name, &r, bad[i], 0x202, 0x202), SIGSEGV);
        eq(name, "code", (uint32_t) got_code, SI_KERNEL);
        eq(name, "error code", got_err, bad[i] & 0xfffc);
        eq(name, "address", got_addr, 0);
        eq(name, "instruction", *(unsigned char *) (uintptr_t) got_eip, 0xcf);
        eq(name, "CS slot at esp", got_slot, bad[i]);
    }
    for (int i = 0; i < 2; i++) {
        eq("NT", "signal", (uint32_t) run("NT", &r, i ? 0x2b : 0x23, 0x202, 0x4202), SIGSEGV);
        eq("NT", "code", (uint32_t) got_code, SI_KERNEL);
        eq("NT", "error code", got_err, 0);
    }
    eq("TF", "signal", (uint32_t) run("TF", &r, 0x23, 0x302, 0x202), SIGTRAP);
    eq("TF", "code", (uint32_t) got_code, 2 /* TRAP_TRACE */);

    // IRETW, from a frame of three words.
    static uint16_t words[2][3] = {{0x1234, 0x23, 0x202}, {0x1234, 0x2b, 0x202}};
    for (int i = 0; i < 2; i++) {
        got_sig = 0;
        if (sigsetjmp(jb, 1) == 0)
            __asm__ volatile("movl %0, %%esp\niretw\n" : : "r"(words[i]) : "memory");
        eq("iretw", "signal", (uint32_t) got_sig, SIGSEGV);
        eq("iretw", "error code", got_err, i ? 0x28 : 0x14);
        eq("iretw", "address", got_addr, i ? 0 : 0x1234);
        eq("iretw", "esp moved", got_esp - (uint32_t) (uintptr_t) words[i], i ? 0 : 6);
    }

    // A frame whose tail is on a page that is not there, and one that
    // straddles two that are.
    char *p = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    for (int off = 2; off < 12; off += 2) {
        uint32_t *frame = (uint32_t *) (void *) (p + 4096 - off);
        static uint32_t saved;
        got_sig = 0;
        if (sigsetjmp(jb, 1) == 0)
            __asm__ volatile(
                "pushl %%ebx\n"
                "movl %%esp, %%esi\n"
                "call 2f\n"
                "2: popl %%eax\n"
                "addl $1f-2b, %%eax\n"
                "movl %%eax, 0(%%edx)\n"
                "movl $0x23, 4(%%edx)\n"
                "movl $0x247, 8(%%edx)\n"
                "movl %%edx, %%esp\n"
                "iretl\n"
                "1: movl %%esp, %%eax\n"
                "movl %%esi, %%esp\n"
                "popl %%ebx\n"
                : "=a"(saved) : "d"(frame) : "esi", "ecx", "memory", "cc");
        eq("straddling", "signal", (uint32_t) got_sig, 0);
        eq("straddling", "bytes popped", saved - (uint32_t) (uintptr_t) frame, 12);
    }
    munmap(p + 4096, 4096);
    for (int off = 0; off < 12; off += 4) {
        char *frame = p + 4096 - off;
        got_sig = 0;
        if (sigsetjmp(jb, 1) == 0)
            __asm__ volatile("movl %0, %%esp\niretl\n" : : "r"(frame) : "memory");
        eq("torn", "signal", (uint32_t) got_sig, SIGSEGV);
        eq("torn", "code", (uint32_t) got_code, SEGV_MAPERR);
        eq("torn", "error code", got_err, 4);
        eq("torn", "address less esp", got_addr - (uint32_t) (uintptr_t) frame, 8);
        eq("torn", "esp moved", got_esp - (uint32_t) (uintptr_t) frame, 0);
    }
    return finish_suite("i386_iret");
}

#else

int main(void) {
    printf("i386_iret: SKIP (i386 only)\n");
    return 0;
}

#endif
