// amd64_fsgsbase -- RDFSBASE, RDGSBASE, WRFSBASE and WRGSBASE, which a program may
// use where AT_HWCAP2 has bit 1 (Linux 5.9 and later, on a processor with
// FSGSBASE). WebAssembly runtimes keep the start of a module's memory in GS:
// Alpine's iwasm does without asking, and ended with SIGILL on AOK.
//
// The 32-bit forms zero-extend, a base that is not canonical is #GP, and what
// one of these sets arch_prctl reports. Spelled as bytes: they want no -mfsgsbase.
// Passes on an AMD Ryzen under Linux 6.
#define _GNU_SOURCE
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/auxv.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "../test_common.h"

#define ARCH_SET_GS 0x1001
#define ARCH_GET_FS 0x1003
#define ARCH_GET_GS 0x1004

static sigjmp_buf jump;
static volatile int sig_code;
static volatile uint64_t sig_rip, sig_addr;
static void on_signal(int sig, siginfo_t *info, void *context) {
    sig_code = info->si_code;
    sig_addr = (uint64_t) info->si_addr;
    sig_rip = (uint64_t) ((ucontext_t *) context)->uc_mcontext.gregs[REG_RIP];
    siglongjmp(jump, sig);
}

static void ck(const char *label, uint64_t got, uint64_t want) {
    if (got != want)
        failf(label, got, 0, 0, want, 0, 0);
    test_logf("  %-44s %#llx\n", label, (unsigned long long) got);
}
static uint64_t base(int code) {
    uint64_t value = 0;
    syscall(SYS_arch_prctl, code, &value);
    return value;
}

#define RAX(bytes, in) ({ uint64_t v_ = (in); __asm__ volatile(".byte " bytes : "+a"(v_)); v_; })
#define R9(bytes, in) ({ register uint64_t v_ __asm__("r9") = (in); __asm__ volatile(".byte " bytes : "+r"(v_)); v_; })

#define RDFS   "0xf3,0x48,0x0f,0xae,0xc0"
#define RDFS32 "0xf3,0x0f,0xae,0xc0"
#define RDGS   "0xf3,0x48,0x0f,0xae,0xc8"
#define RDGS32 "0xf3,0x0f,0xae,0xc8"
#define WRFS   "0xf3,0x48,0x0f,0xae,0xd0"
#define WRGS   "0xf3,0x48,0x0f,0xae,0xd8"
#define WRGS32 "0xf3,0x0f,0xae,0xd8"

int main(int argc, char **argv) {
    test_init(argc, argv);
    uint32_t a = 7, b = 0, c = 0, d = 0;
    __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d));
    int may = (getauxval(AT_HWCAP2) >> 1) & 1;
    struct sigaction action = {.sa_sigaction = on_signal, .sa_flags = SA_SIGINFO | SA_NODEFER};
    sigaction(SIGILL, &action, NULL);
    sigaction(SIGSEGV, &action, NULL);
    if (!may) {
        // Not to be used: a program that asks first is told so.
        printf("amd64_fsgsbase: SKIP (AT_HWCAP2 has no FSGSBASE; CPUID %s)\n", b & 1 ? "has" : "has not");
        return 0;
    }
    ck("CPUID leaf 7 EBX bit 0", b & 1, 1);

    static uint64_t words[4] = {0x1122334455667788, 2, 3, 4};
    const uint64_t fs = base(ARCH_GET_FS), junk = 0xdeadbeefcafef00d;
    ck("rdfsbase", RAX(RDFS, junk), fs);
    ck("rdfsbase, 32 bits", RAX(RDFS32, junk), (uint32_t) fs);
    ck("rdfsbase r9", R9("0xf3,0x49,0x0f,0xae,0xc1", junk), fs);
    ck("wrfsbase of what it was", RAX(WRFS, fs), fs);
    ck("... kept", base(ARCH_GET_FS), fs);

    syscall(SYS_arch_prctl, ARCH_SET_GS, (uint64_t) words);
    ck("rdgsbase", RAX(RDGS, junk), (uint64_t) words);
    RAX(WRGS, (uint64_t) &words[1]);
    ck("wrgsbase", base(ARCH_GET_GS), (uint64_t) &words[1]);
    uint64_t got;
    __asm__ volatile("movq %%gs:8, %0" : "=r"(got));
    ck("... is where %gs: reads", got, 3);
    __asm__ volatile("movq $77, %%gs:16" ::: "memory");
    ck("... and writes", words[3], 77);
    R9("0xf3,0x49,0x0f,0xae,0xd9", (uint64_t) &words[2]);
    __asm__ volatile("movq %%gs:0, %0" : "=r"(got));
    ck("wrgsbase r9", got, 3);
    ck("rdgsbase, 32 bits", RAX(RDGS32, junk), (uint32_t) (uint64_t) &words[2]);
    RAX(WRGS32, 0xffffffff12345678);
    ck("wrgsbase, 32 bits", base(ARCH_GET_GS), 0x12345678);
    // The upper half is canonical, and as good a base as any.
    RAX(WRGS, 0xffff800000001000);
    ck("wrgsbase, the kernel's half", RAX(RDGS, 0), 0xffff800000001000);

    // Every bit but the sign's: not canonical.
    static const uint64_t bad[] = {0x0000800000000000, 0x8000000000000000, 0xffff7fffffffffff};
    for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        uint64_t at;
        RAX(WRGS, (uint64_t) words);
        __asm__ volatile("lea 1f(%%rip), %0" : "=r"(at));
        int sig = sigsetjmp(jump, 1);
        if (sig == 0)
            __asm__ volatile("1: .byte " WRGS :: "a"(bad[i]));
        ck("wrgsbase, not canonical", (uint64_t) sig, SIGSEGV);
        ck("... SI_KERNEL", (uint64_t) sig_code, 0x80);
        ck("... with no address", sig_addr, 0);
        ck("... at the instruction", sig_rip, at);
        ck("... changes nothing", RAX(RDGS, 0), (uint64_t) words);
    }

    // LOCK, and the forms past /3 or without F3, are no instructions.
    int sig = sigsetjmp(jump, 1);
    if (sig == 0)
        __asm__ volatile(".byte 0xf0," RDGS ::: "rax");
    ck("lock rdgsbase", (uint64_t) sig, SIGILL);
    sig = sigsetjmp(jump, 1);
    if (sig == 0)
        __asm__ volatile(".byte 0x48,0x0f,0xae,0xc8" ::: "rax");
    ck("rdgsbase without F3", (uint64_t) sig, SIGILL);
    // Prefixes that say nothing here.
    ck("66 rdgsbase", RAX("0x66," RDGS, junk), (uint64_t) words);
    ck("67 rdgsbase", RAX("0x67," RDGS, junk), (uint64_t) words);

    // A child has its parent's, and its own from then on.
    int ends[2];
    if (pipe(ends) == 0) {
        pid_t child = fork();
        if (child == 0) {
            uint64_t now = RAX(RDGS, 0);
            RAX(WRGS, 0x1000);
            _exit(write(ends[1], &now, 8) != 8);
        }
        got = 0;
        ck("fork", (uint64_t) read(ends[0], &got, 8), 8);
        ck("... the child's GS base", got, (uint64_t) words);
        ck("... the parent's after", RAX(RDGS, 0), (uint64_t) words);
    }
    syscall(SYS_arch_prctl, ARCH_SET_GS, 0L);
    return finish_suite("amd64_fsgsbase");
}
