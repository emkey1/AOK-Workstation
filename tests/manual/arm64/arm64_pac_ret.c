// arm64_pac_ret.c -- RETAA/RETAB return through x30, BRAAZ/BLRAAZ branch.
//
// GCC and Clang end every function with RETAA once the target is Armv8.3 and
// -mbranch-protection=standard is on, as Debian, Ubuntu and Fedora build
// their packages, instead of AUTIASP and RET. Until 573 (2026-12-12) the
// JIT's register-branch arm read only opc and Rn, so RETAA and RETAB
// (opc=2, Rn=11111) ran as RET through register 31: a jump to address 0 and
// SIGSEGV, with nothing in dmesg to say why. Nothing signs a pointer in this
// guest (PACIASP/AUTIASP are no-ops in the hint space), so there is nothing
// to authenticate. Checked here:
//
//   - a function that starts with PACIASP (or PACIBSP) and ends with RETAA
//     (or RETAB) returns to its caller with its result, called directly and
//     through function pointers in a loop;
//   - BRAAZ/BRABZ Xn branch to Xn, and BLRAAZ/BLRABZ Xn call Xn and set x30
//     to the instruction after them;
//   - unallocated neighbours that used to run as branches are SIGILL: RET
//     with op4 set, BR with op3 set, RETAA with an Rn that is not 11111;
//     and BRAA (a modifier register) stays SIGILL.
//
// Written with .inst on fixed registers, so the test needs no assembler or
// compiler that knows pointer authentication. It also runs on a CPU that
// really has it (AT_HWCAP's PACA), and checked out on an M4 that way: there
// the BRAAZ/BLRAAZ targets are signed with PACIZA/PACIZB first, because an
// unsigned pointer fails authentication. This guest reports no PACA (nothing
// signs), so there they branch to the pointer as it is. arm64 only.
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#if !defined(__aarch64__)
int main(void) { printf("arm64_pac_ret: SKIP (arm64 only)\n"); return 0; }
#else
#include <setjmp.h>
#include <signal.h>
#include <sys/auxv.h>
#include <ucontext.h>
#include <unistd.h>

static int failures;
// AT_HWCAP_PACA (bit 30): the CPU signs and authenticates for real.
static uint64_t have_paca;
#define CHECK(cond, ...) do { if (!(cond)) { printf("arm64_pac_ret: " __VA_ARGS__); printf("\n"); failures++; } } while (0)

// Leaf functions in the shape the compiler emits: sign, work, authenticated
// return. hint #25 is PACIASP, hint #27 PACIBSP; 0xd65f0bff is RETAA and
// 0xd65f0fff RETAB. Each returns x0 + a constant.
__asm__(".text\n"
        ".p2align 2\n"
        ".globl pac_retaa_add1\n"
        ".type pac_retaa_add1, %function\n"
        "pac_retaa_add1:\n"
        "    hint #25\n"
        "    add x0, x0, #1\n"
        "    .inst 0xd65f0bff\n"
        ".size pac_retaa_add1, .-pac_retaa_add1\n"
        ".p2align 2\n"
        ".globl pac_retab_add2\n"
        ".type pac_retab_add2, %function\n"
        "pac_retab_add2:\n"
        "    hint #27\n"
        "    add x0, x0, #2\n"
        "    .inst 0xd65f0fff\n"
        ".size pac_retab_add2, .-pac_retab_add2\n"
        // A non-leaf: saves x30, calls the RETAA leaf with BL, restores x30
        // and returns with RETAA itself -- the frame shape of most functions.
        ".p2align 2\n"
        ".globl pac_retaa_nonleaf\n"
        ".type pac_retaa_nonleaf, %function\n"
        "pac_retaa_nonleaf:\n"
        "    hint #25\n"
        "    stp x29, x30, [sp, #-16]!\n"
        "    mov x29, sp\n"
        "    bl pac_retaa_add1\n"
        "    add x0, x0, #10\n"
        "    ldp x29, x30, [sp], #16\n"
        "    .inst 0xd65f0bff\n"
        ".size pac_retaa_nonleaf, .-pac_retaa_nonleaf\n");
uint64_t pac_retaa_add1(uint64_t);
uint64_t pac_retab_add2(uint64_t);
uint64_t pac_retaa_nonleaf(uint64_t);

static void check_returns(void) {
    uint64_t got = pac_retaa_add1(41);
    CHECK(got == 42, "RETAA function returned %llu, want 42", (unsigned long long) got);
    got = pac_retab_add2(40);
    CHECK(got == 42, "RETAB function returned %llu, want 42", (unsigned long long) got);
    got = pac_retaa_nonleaf(31);
    CHECK(got == 42, "RETAA non-leaf returned %llu, want 42", (unsigned long long) got);
    // Through pointers, enough times that the blocks are compiled and the
    // return cache has entries for them.
    uint64_t (*volatile fns[3])(uint64_t) = { pac_retaa_add1, pac_retab_add2, pac_retaa_nonleaf };
    static const uint64_t adds[3] = { 1, 2, 11 };
    unsigned long wrong = 0;
    for (uint64_t i = 0; i < 30000; i++)
        if (fns[i % 3](i) != i + adds[i % 3])
            wrong++;
    CHECK(wrong == 0, "%lu of 30000 calls through pointers returned the wrong value", wrong);
}

// BRAAZ x16 (0xd61f081f | 16 << 5 = 0xd61f0a1f), BRABZ x16 (0xd61f0e1f):
// jump over a mov that would change the result.
static uint64_t braaz(void) {
    register uint64_t x0 __asm__("x0") = 1;
    __asm__ volatile("adr x16, 1f\n\t"
                     "cbz %1, 0f\n\t"
                     ".inst 0xdac123f0\n" // PACIZA x16
                     "0:\n\t"
                     ".inst 0xd61f0a1f\n\t"
                     "mov x0, #99\n"
                     "1:\n\t"
                     "add x0, x0, #1"
                     : "+r"(x0) : "r"(have_paca) : "x16", "memory");
    return x0;
}
static uint64_t brabz(void) {
    register uint64_t x0 __asm__("x0") = 2;
    __asm__ volatile("adr x16, 1f\n\t"
                     "cbz %1, 0f\n\t"
                     ".inst 0xdac127f0\n" // PACIZB x16
                     "0:\n\t"
                     ".inst 0xd61f0e1f\n\t"
                     "mov x0, #99\n"
                     "1:\n\t"
                     "add x0, x0, #1"
                     : "+r"(x0) : "r"(have_paca) : "x16", "memory");
    return x0;
}
// BLRAAZ x16 (0xd63f0a1f), BLRABZ x16 (0xd63f0e1f): call the RETAA leaf, and
// report x30 as the call left it next to the address after the BLRAAZ.
static uint64_t blraaz(uint64_t v, uint64_t *lr, uint64_t *after) {
    register uint64_t x0 __asm__("x0") = v;
    register uint64_t x16 __asm__("x16") = (uint64_t) (uintptr_t) pac_retaa_add1;
    uint64_t l, a;
    __asm__ volatile("cbz %4, 0f\n\t"
                     ".inst 0xdac123f0\n" // PACIZA x16
                     "0:\n\t"
                     ".inst 0xd63f0a1f\n"
                     "2:\n\t"
                     "hint #7\n\t" // XPACLRI: a RETAA leaves x30 signed on a PAC CPU
                     "mov %1, x30\n\t"
                     "adr %2, 2b"
                     : "+r"(x0), "=&r"(l), "=&r"(a), "+r"(x16) : "r"(have_paca) : "x30", "memory");
    *lr = l;
    *after = a;
    return x0;
}
static uint64_t blrabz(uint64_t v) {
    register uint64_t x0 __asm__("x0") = v;
    register uint64_t x16 __asm__("x16") = (uint64_t) (uintptr_t) pac_retab_add2;
    __asm__ volatile("cbz %2, 0f\n\t"
                     ".inst 0xdac127f0\n" // PACIZB x16
                     "0:\n\t"
                     ".inst 0xd63f0e1f"
                     : "+r"(x0), "+r"(x16) : "r"(have_paca) : "x30", "memory");
    return x0;
}

static void check_branches(void) {
    uint64_t got = braaz();
    CHECK(got == 2, "BRAAZ: x0 = %llu, want 2 (99+1 means it did not branch)", (unsigned long long) got);
    got = brabz();
    CHECK(got == 3, "BRABZ: x0 = %llu, want 3", (unsigned long long) got);
    uint64_t lr = 0, after = 0;
    got = blraaz(41, &lr, &after);
    CHECK(got == 42, "BLRAAZ call returned %llu, want 42", (unsigned long long) got);
    CHECK(lr == after, "BLRAAZ left x30 = %#llx, want the next instruction %#llx",
          (unsigned long long) lr, (unsigned long long) after);
    got = blrabz(40);
    CHECK(got == 42, "BLRABZ call returned %llu, want 42", (unsigned long long) got);
}

// ---- unallocated neighbours are SIGILL --------------------------------------

static sigjmp_buf ill_jb;
static volatile uint32_t ill_insn;
static volatile uintptr_t ill_pc;
static void on_sig(int sig, siginfo_t *si, void *ctx) {
    (void) si;
    ucontext_t *uc = ctx;
    ill_pc = (uintptr_t) uc->uc_mcontext.pc;
    // A wild branch can leave pc at an unreadable address: only read the
    // instruction word for SIGILL, where pc is on the instruction.
    ill_insn = sig == SIGILL ? *(const uint32_t *) ill_pc : 0;
    siglongjmp(ill_jb, sig);
}
static int sig_of(void (*fn)(void)) {
    struct sigaction sa, oill, osegv;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = on_sig;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGILL, &sa, &oill);
    sigaction(SIGSEGV, &sa, &osegv);
    ill_insn = 0;
    int sig = sigsetjmp(ill_jb, 1);
    if (sig == 0)
        fn();
    sigaction(SIGILL, &oill, NULL);
    sigaction(SIGSEGV, &osegv, NULL);
    return sig;
}

// Each points x16 and x30 at the instruction after it, so one that runs as a
// branch carries on harmlessly and shows up as "no signal".
#define NEIGHBOUR(name, word) \
    static void name(void) { \
        __asm__ volatile("adr x16, 1f\n\tadr x30, 1f\n\t.inst " #word "\n1:" : : : "x16", "x30", "memory"); \
    }
NEIGHBOUR(ret_op4, 0xd65f03c1)    // RET x30 with op4 = 1
NEIGHBOUR(br_op3, 0xd61f0600)     // BR x16 with op3 = 000001
NEIGHBOUR(retaa_rn30, 0xd65f0bdf) // RETAA with Rn = 30, not 11111
NEIGHBOUR(braa, 0xd71f0a00)       // BRAA x16, x0: a modifier register

static void check_unallocated(void) {
    static const struct {
        void (*fn)(void);
        uint32_t insn;
        const char *what;
    } cases[] = {
        { ret_op4, 0xd65f03c1, "RET with op4 = 1" },
        { br_op3, 0xd61f0600, "BR with op3 = 1" },
        { retaa_rn30, 0xd65f0bdf, "RETAA with Rn = 30" },
        { braa, 0xd71f0a00, "BRAA x16, x0" },
    };
    for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        int sig = sig_of(cases[i].fn);
        CHECK(sig == SIGILL && ill_insn == cases[i].insn, "%#010x (%s) gave signal %d at pc %#llx, want SIGILL on it",
              (unsigned) cases[i].insn, cases[i].what, sig, (unsigned long long) ill_pc);
    }
}

// RETAA from a function, where it used to jump to 0. Catches SIGSEGV too, so
// the old behaviour is reported rather than killing the test.
static void retaa_probe(void) { (void) pac_retaa_add1(0); }

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    alarm(120);
    have_paca = (getauxval(AT_HWCAP) >> 30) & 1;
    int sig = sig_of(retaa_probe);
    CHECK(sig == 0, "a RETAA return took signal %d at pc %#llx", sig, (unsigned long long) ill_pc);
    if (sig == 0) {
        check_returns();
        check_branches();
    }
    check_unallocated();
    if (failures != 0) {
        printf("arm64_pac_ret: FAIL failures=%d\n", failures);
        return 1;
    }
    printf("arm64_pac_ret: PASS (RETAA/RETAB, BRAAZ/BRABZ, BLRAAZ/BLRABZ, 4 unallocated neighbours)\n");
    return 0;
}
#endif
