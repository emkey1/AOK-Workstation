// sigreturn_system_flags.c -- a signal handler may change the flags its
// interrupted code resumes with, but only the ones that code could have set
// itself: carry, zero, sign, overflow, direction and the like. The flags that
// belong to the system -- the interrupt flag, the I/O privilege level, nested
// task -- come back as they were whatever the handler wrote into the saved
// context (Linux's FIX_EFLAGS in restore_sigcontext). Measured on Linux 6.12
// for x86-64; other architectures have no such word and pass.
#define _GNU_SOURCE
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <ucontext.h>
#include "test_common.h"

static void bad(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    printf("FAIL ");
    vprintf(fmt, ap);
    printf("\n");
    va_end(ap);
    failures_total++;
}

#if defined(__x86_64__) || defined(__i386__)
#define FLAG_IF   0x00000200UL
#define FLAG_IOPL 0x00003000UL
#define FLAG_NT   0x00004000UL

static volatile unsigned long saved_in_frame, written_to_frame;

static void handler(int sig, siginfo_t *info, void *context) {
    (void) sig;
    (void) info;
    ucontext_t *uc = context;
    saved_in_frame = (unsigned long) uc->uc_mcontext.gregs[REG_EFL];
    // interrupts off, I/O privilege 3, nested task
    uc->uc_mcontext.gregs[REG_EFL] &= ~(long) FLAG_IF;
    uc->uc_mcontext.gregs[REG_EFL] |= (long) (FLAG_IOPL | FLAG_NT);
    written_to_frame = (unsigned long) uc->uc_mcontext.gregs[REG_EFL];
}

static unsigned long flags_now(void) {
    unsigned long f;
    __asm__ volatile("pushf\n\tpop %0" : "=r"(f));
    return f;
}

static void run(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = handler;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGUSR1, &sa, NULL);
    unsigned long before = flags_now();
    raise(SIGUSR1);
    unsigned long after = flags_now();
    test_logf("flags before %#lx, in the frame %#lx, written %#lx, after %#lx\n",
            before, (unsigned long) saved_in_frame, (unsigned long) written_to_frame, after);
    if (!(saved_in_frame & FLAG_IF))
        bad("the saved context shows interrupts off (%#lx)", (unsigned long) saved_in_frame);
    if (!(after & FLAG_IF))
        bad("the handler turned the interrupt flag off: flags %#lx", after);
    if (after & FLAG_IOPL)
        bad("the handler raised the I/O privilege level: flags %#lx", after);
    if (after & FLAG_NT)
        bad("the handler set the nested-task flag: flags %#lx", after);
}
#else
static void run(void) {
}
#endif

int main(int argc, char **argv) {
    test_init(argc, argv);
    run();
    return finish_suite("sigreturn_system_flags");
}
