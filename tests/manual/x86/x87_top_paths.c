// x87_top_paths: every way TOP is set other than by pushing and popping --
// FLDENV, FRSTOR, FXRSTOR, XRSTOR, FNSAVE's reinitialization, sigreturn and
// ptrace's SETFPREGS -- followed by reads through the new TOP.
//
// AOK's JIT keeps TOP twice: in the status word and in a byte of its own
// that the x87 gadgets find their registers through (so that finding them
// never waits for the last instruction's flags). Every path that sets TOP
// must set both. One that set only the status word would leave the next
// instruction reading the wrong physical register, while FNSTSW still
// showed the right TOP. So each case restores a state whose TOP differs
// from the one before, then checks TOP and reads ST(0..2) back.
//
// State A is three values pushed after FNINIT: TOP 5, ST0..2 = 3, 2, 1.
// State B, which a restore replaces, is six others pushed: TOP 2.
// Builds -m32 and 64-bit alike; the answers are an AMD Ryzen's (camd).
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails, checks;
static void check(const char *what, long got, long want) {
    checks++;
    if (got != want) {
        fails++;
        printf("FAIL %s: got %ld, want %ld\n", what, got, want);
    }
}

struct f80 { uint64_t m; uint16_t se; } __attribute__((packed));

static unsigned top(void) {
    uint16_t sw;
    __asm__ volatile("fnstsw %0" : "=m"(sw));
    return (sw >> 11) & 7;
}
// ST(0) as a small integer (the values here are all 1..9), popped
static long pop(void) {
    struct f80 v;
    __asm__ volatile("fstpt %0" : "=m"(v));
    if (v.m == 0xc000000000000000ull && v.se == 0xffff) return -1;   // the indefinite: an empty register
    if (!v.m) return 0;
    int e = (v.se & 0x7fff) - 16383;
    if (e < 0 || e > 62) return -2;
    return (long) (v.m >> (63 - e));
}
static void push(long x) {
    int i = (int) x;
    __asm__ volatile("fildl %0" : : "m"(i));
}
static void state_a(void) { __asm__ volatile("fninit"); push(1); push(2); push(3); }
static void state_b(void) { __asm__ volatile("fninit"); for (int i = 4; i <= 9; i++) push(i); }

// after a restore of state A's registers: TOP 5, then 3 2 1, then empty
static void expect_a(const char *how) {
    char w[64];
    snprintf(w, sizeof w, "%s: TOP", how);
    check(w, top(), 5);
    for (int i = 0; i < 3; i++) {
        snprintf(w, sizeof w, "%s: ST%d", how, i);
        check(w, pop(), 3 - i);
    }
    snprintf(w, sizeof w, "%s: TOP after", how);
    check(w, top(), 0);
    __asm__ volatile("fninit");
}

static void case_fldenv(void) {
    // FLDENV sets TOP and the tags, not the registers: B's physical
    // registers 7, 6, 5 (9 was pushed last, into 2) are ST0..2 under TOP 5
    unsigned char env[28];
    state_a();
    __asm__ volatile("fnstenv %0" : "=m"(env));
    state_b();
    __asm__ volatile("fldenv %0" : : "m"(env));
    check("fldenv: TOP", top(), 5);
    check("fldenv: ST0", pop(), 6);
    check("fldenv: ST1", pop(), 5);
    check("fldenv: ST2", pop(), 4);
    check("fldenv: TOP after", top(), 0);
    __asm__ volatile("fninit");
}
static void case_frstor(void) {
    unsigned char img[108];
    state_a();
    __asm__ volatile("fnsave %0" : "=m"(img));
    state_b();
    __asm__ volatile("frstor %0" : : "m"(img));
    expect_a("frstor");
}
static void case_fxrstor(void) {
    static unsigned char area[512] __attribute__((aligned(16)));
    state_a();
    __asm__ volatile("fxsave %0" : "=m"(area));
    state_b();
    __asm__ volatile("fxrstor %0" : : "m"(area));
    expect_a("fxrstor");
}
static void case_xrstor(void) {
    static unsigned char area[4096] __attribute__((aligned(64)));
    unsigned a, b, c, d;
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(1), "c"(0));
    if (!(c & (1u << 26))) { printf("xrstor: no XSAVE, skipped\n"); return; }
    memset(area, 0, sizeof area);
    state_a();
    __asm__ volatile("xsave %0" : "+m"(area) : "a"(1), "d"(0));
    state_b();
    __asm__ volatile("xrstor %0" : : "m"(area), "a"(1), "d"(0));
    expect_a("xrstor");
    // and the x87 component in its initial state: TOP 0
    memset(area, 0, sizeof area);
    state_b();
    __asm__ volatile("xrstor %0" : : "m"(area), "a"(1), "d"(0));
    check("xrstor init: TOP", top(), 0);
    push(7);
    check("xrstor init: TOP after a push", top(), 7);
    check("xrstor init: ST0", pop(), 7);
    __asm__ volatile("fninit");
}
static void case_fnsave_reinit(void) {
    // FNSAVE leaves the x87 as FNINIT does: TOP 0, everything empty
    unsigned char img[108];
    state_a();
    __asm__ volatile("fnsave %0" : "=m"(img));
    check("fnsave: TOP", top(), 0);
    push(8);
    check("fnsave: TOP after a push", top(), 7);
    push(9);
    check("fnsave: ST0", pop(), 9);
    check("fnsave: ST1", pop(), 8);
    check("fnsave: TOP after", top(), 0);
    __asm__ volatile("fninit");
}

// sigreturn: the handler, which starts from FNINIT's state, pushes once (TOP
// 7, not A's 5), and the return brings back the state the signal interrupted
static void handler(int sig) {
    (void) sig;
    push(4);
}
static void case_sigreturn(void) {
    signal(SIGUSR1, handler);
    state_a();
    raise(SIGUSR1);
    expect_a("sigreturn");
    signal(SIGUSR1, SIG_DFL);
}

#ifndef __x86_64__
// i386 only: a handler that marks its frame's fpstate as FNSAVE data alone
// (magic 0xffff), which sigreturn then restores from the FNSAVE header --
// a path of its own. struct _fpstate (the kernel's): the 112-byte FNSAVE
// header, the 16-bit status at 108 and the magic at 110.
static unsigned char *fnsave_fp;
static void handler_fnsave(int sig, siginfo_t *si, void *uc) {
    (void) sig; (void) si;
    // uc_mcontext.fpregs: after uc_flags, uc_link, uc_stack (20 bytes) and
    // the 19 general registers
    unsigned char *fp = *(unsigned char **) ((char *) uc + 20 + 4 * 19);
    fnsave_fp = fp;
    push(4);
    if (fp) { uint16_t m = 0xffff; memcpy(fp + 110, &m, 2); }
}
static void case_sigreturn_fnsave(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = handler_fnsave;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGUSR2, &sa, 0);
    state_a();
    raise(SIGUSR2);
    expect_a("sigreturn, FNSAVE frame");
    check("sigreturn, FNSAVE frame: the handler found fpregs", fnsave_fp != 0, 1);
    signal(SIGUSR2, SIG_DFL);
}
#endif

// ptrace: the tracer sets TOP 4 (and every tag valid) in the stopped
// child's registers, which keep their ST order
static void case_ptrace(void) {
    pid_t pid = fork();
    if (pid == 0) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        state_a();
        raise(SIGSTOP);
        unsigned t = top();
        long s0 = pop(), s1 = pop(), s2 = pop();
        _exit(t == 4 && s0 == 3 && s1 == 2 && s2 == 1 ? 0 : 10 + (int) t);
    }
    int st;
    waitpid(pid, &st, 0);
    check("ptrace: child stopped", WIFSTOPPED(st), 1);
    struct user_fpregs_struct f;
    long r = ptrace(PTRACE_GETFPREGS, pid, 0, &f);
    check("ptrace: GETFPREGS", r, 0);
    check("ptrace: TOP read", (f.swd >> 11) & 7, 5);
    f.swd = (f.swd & ~0x3800) | (4 << 11);
#ifdef __x86_64__
    f.ftw = 0xff;          // abridged: every register valid
#else
    f.twd = 0xffff0000;    // two bits each, 00 valid
#endif
    r = ptrace(PTRACE_SETFPREGS, pid, 0, &f);
    check("ptrace: SETFPREGS", r, 0);
    ptrace(PTRACE_CONT, pid, 0, 0);
    waitpid(pid, &st, 0);
    check("ptrace: child saw TOP 4 and 3 2 1", WIFEXITED(st) ? WEXITSTATUS(st) : -1, 0);
}

#ifndef __x86_64__
// i386's PTRACE_SETFPXREGS: the FXSAVE image (status word at 2, abridged
// tag at 4), another restore of its own
static void case_ptrace_fpx(void) {
    pid_t pid = fork();
    if (pid == 0) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        state_a();
        raise(SIGSTOP);
        unsigned t = top();
        long s0 = pop(), s1 = pop(), s2 = pop();
        _exit(t == 3 && s0 == 3 && s1 == 2 && s2 == 1 ? 0 : 10 + (int) t);
    }
    int st;
    waitpid(pid, &st, 0);
    check("ptrace fpx: child stopped", WIFSTOPPED(st), 1);
    static unsigned char fx[512] __attribute__((aligned(16)));
    long r = ptrace(18, pid, 0, fx);    // PTRACE_GETFPXREGS
    check("ptrace fpx: GETFPXREGS", r, 0);
    uint16_t sw;
    memcpy(&sw, fx + 2, 2);
    check("ptrace fpx: TOP read", (sw >> 11) & 7, 5);
    sw = (uint16_t) ((sw & ~0x3800) | (3 << 11));
    memcpy(fx + 2, &sw, 2);
    fx[4] = 0xff;
    r = ptrace(19, pid, 0, fx);         // PTRACE_SETFPXREGS
    check("ptrace fpx: SETFPXREGS", r, 0);
    ptrace(PTRACE_CONT, pid, 0, 0);
    waitpid(pid, &st, 0);
    check("ptrace fpx: child saw TOP 3 and 3 2 1", WIFEXITED(st) ? WEXITSTATUS(st) : -1, 0);
}
#endif

int main(void) {
    case_fldenv();
    case_frstor();
    case_fxrstor();
    case_xrstor();
    case_fnsave_reinit();
    case_sigreturn();
#ifndef __x86_64__
    case_sigreturn_fnsave();
#endif
    case_ptrace();
#ifndef __x86_64__
    case_ptrace_fpx();
#endif
    printf("x87_top_paths: %s (%d checks, %d failures)\n", fails ? "FAIL" : "PASS", checks, fails);
    return fails != 0;
}
