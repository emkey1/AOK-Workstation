// arm64_lrcpc.c -- LDAPR (FEAT_LRCPC, Armv8.3) and LDAPUR/STLUR (FEAT_LRCPC2,
// Armv8.4) run, and the guest says so.
//
// LDAPRB/LDAPRH/LDAPR are the RCpc load-acquire. A compiler emits them for
// acquire loads whenever the CPU it targets has RCpc, with no check of
// AT_HWCAP: the arm64 Antigravity CLI (agy 1.5.25) carries 32 of them and
// died of SIGILL at the first, during startup, because the JIT took the
// encoding (o3=1, opc=100 in the LSE space, beside SWP) for an unallocated
// one. Checked here:
//
//   - AT_HWCAP has LRCPC (bit 15) and ILRCPC (bit 26), ID_AA64ISAR1_EL1.LRCPC
//     is 2 and every CPU's Features line in /proc/cpuinfo lists lrcpc and
//     ilrcpc;
//   - each width loads the right bytes and zero-extends them into the whole
//     X register, from an aligned and an unaligned-within-the-word address,
//     with Rt == Rn, with SP as the base, and with XZR as the destination;
//   - an LDAPR from a PROT_NONE page is SIGSEGV with si_addr at the byte it
//     loads and the PC on the LDAPR, and once the handler makes the page
//     readable it runs again and loads the value;
//   - its unallocated neighbours (A=1 R=1, A=0 R=0) are still SIGILL;
//   - a STLR -> LDAPR message-passing handoff between two threads never
//     sees the flag before the data it publishes;
//   - LDAPUR at every width and LDAPURSB/SH/SW to 32 and 64 bits load the
//     right bytes, zero- or sign-extended, at negative, zero and positive
//     offsets out to -256 and +255, from SP, and into XZR; STLUR at every
//     width writes exactly its bytes. LDAPUR came in for 573 (2026-12-12):
//     with no decode arm it was SIGILL, and GCC and LLVM emit it for acquire
//     loads at an offset once the target is Armv8.4;
//   - an LDAPUR and a STLUR on a PROT_NONE page fault at base + offset, on
//     the instruction, and run again once the page is accessible;
//   - the unallocated slots (LDAPURSW to 32 bits, size 3 with opc 2 and 3)
//     are SIGILL;
//   - the STLUR -> LDAPUR handoff holds as the STLR -> LDAPR one does.
//
// Where LDAPR or LDAPUR is itself SIGILL -- this guest before it had it, or
// a CPU without RCpc -- that is reported as the failure rather than dying of
// it. LDAPUR and STLUR are written with .inst on fixed registers (Rt x0,
// Rn x1), so the test needs no assembler that knows rcpc2.
//
// arm64 only.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(__aarch64__)
int main(void) { printf("arm64_lrcpc: SKIP (arm64 only)\n"); return 0; }
#else
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>

// The suite builds with plain cc: enable the extension in the asm itself.
#define RCPC ".arch_extension rcpc\n\t"
#define HWCAP_BIT_CPUID (1ul << 11)
#define HWCAP_BIT_LRCPC (1ul << 15)
#define HWCAP_BIT_ILRCPC (1ul << 26)

static int failures;
#define CHECK(cond, ...) do { if (!(cond)) { printf("arm64_lrcpc: " __VA_ARGS__); printf("\n"); failures++; } } while (0)

// The destination starts as all ones, so a width that fails to clear the
// upper bits shows.
static uint64_t ldaprb(const void *p) {
    uint64_t r = ~0ull;
    __asm__ volatile(RCPC "ldaprb %w0, [%1]" : "+r"(r) : "r"(p) : "memory");
    return r;
}
static uint64_t ldaprh(const void *p) {
    uint64_t r = ~0ull;
    __asm__ volatile(RCPC "ldaprh %w0, [%1]" : "+r"(r) : "r"(p) : "memory");
    return r;
}
static uint64_t ldapr_w(const void *p) {
    uint64_t r = ~0ull;
    __asm__ volatile(RCPC "ldapr %w0, [%1]" : "+r"(r) : "r"(p) : "memory");
    return r;
}
static uint64_t ldapr_x(const void *p) {
    uint64_t r = ~0ull;
    __asm__ volatile(RCPC "ldapr %0, [%1]" : "+r"(r) : "r"(p) : "memory");
    return r;
}
// Rt == Rn: the address register is overwritten by what it points at.
static uint64_t ldapr_x_same(const void *p) {
    uint64_t r = (uint64_t) (uintptr_t) p;
    __asm__ volatile(RCPC "ldapr %0, [%0]" : "+r"(r) : : "memory");
    return r;
}
// SP as the base register (Rn == 31 is SP here, not XZR).
static uint64_t ldapr_sp(uint64_t v) {
    uint64_t r;
    __asm__ volatile(RCPC
                     "sub sp, sp, #16\n\t"
                     "str %1, [sp]\n\t"
                     "ldapr %0, [sp]\n\t"
                     "add sp, sp, #16"
                     : "=&r"(r) : "r"(v) : "memory");
    return r;
}
// XZR as the destination: the load happens, the value goes nowhere.
static void ldapr_xzr(const void *p) {
    __asm__ volatile(RCPC "ldapr xzr, [%0]\n\tldaprb wzr, [%0]" : : "r"(p) : "memory");
}

static void check_loads(void) {
    static const uint64_t cell[2] __attribute__((aligned(16))) = {
        0xf8e7d6c5b4a39281ull, 0x0123456789abcdefull,
    };
    const unsigned char *b = (const unsigned char *) cell;
    uint64_t got;
    got = ldaprb(b);
    CHECK(got == 0x81, "ldaprb [cell] = %#llx, want 0x81", (unsigned long long) got);
    got = ldaprb(b + 7);
    CHECK(got == 0xf8, "ldaprb [cell+7] = %#llx, want 0xf8", (unsigned long long) got);
    got = ldaprh(b);
    CHECK(got == 0x9281, "ldaprh [cell] = %#llx, want 0x9281", (unsigned long long) got);
    got = ldaprh(b + 6);
    CHECK(got == 0xf8e7, "ldaprh [cell+6] = %#llx, want 0xf8e7", (unsigned long long) got);
    got = ldapr_w(b);
    CHECK(got == 0xb4a39281ull, "ldapr w [cell] = %#llx, want 0xb4a39281", (unsigned long long) got);
    got = ldapr_w(b + 4);
    CHECK(got == 0xf8e7d6c5ull, "ldapr w [cell+4] = %#llx, want 0xf8e7d6c5", (unsigned long long) got);
    got = ldapr_x(b);
    CHECK(got == 0xf8e7d6c5b4a39281ull, "ldapr x [cell] = %#llx", (unsigned long long) got);
    got = ldapr_x(b + 8);
    CHECK(got == 0x0123456789abcdefull, "ldapr x [cell+8] = %#llx", (unsigned long long) got);
    got = ldapr_x_same(b + 8);
    CHECK(got == 0x0123456789abcdefull, "ldapr x0, [x0] = %#llx", (unsigned long long) got);
    got = ldapr_sp(0x5a5a00ff00ff5a5aull);
    CHECK(got == 0x5a5a00ff00ff5a5aull, "ldapr x, [sp] = %#llx", (unsigned long long) got);
    ldapr_xzr(b);
}

// ---- what the guest says it has -------------------------------------------

// A whole word of a space-separated list, so "lrcpc" does not match inside
// "ilrcpc".
static int has_word(const char *list, const char *word) {
    size_t n = strlen(word);
    for (const char *p = list; (p = strstr(p, word)) != NULL; p += n) {
        int starts = p == list || p[-1] == ' ' || p[-1] == '\t' || p[-1] == ':';
        int ends = p[n] == '\0' || p[n] == ' ' || p[n] == '\t' || p[n] == '\n';
        if (starts && ends)
            return 1;
    }
    return 0;
}

static void check_advertised(void) {
    unsigned long hwcap = getauxval(AT_HWCAP);
    CHECK(hwcap & HWCAP_BIT_LRCPC, "AT_HWCAP %#lx has no LRCPC bit (15)", hwcap);
    CHECK(hwcap & HWCAP_BIT_ILRCPC, "AT_HWCAP %#lx has no ILRCPC bit (26)", hwcap);
    if (hwcap & HWCAP_BIT_CPUID) {
        uint64_t isar1;
        __asm__ volatile("mrs %0, id_aa64isar1_el1" : "=r"(isar1));
        unsigned lrcpc = (unsigned) (isar1 >> 20) & 0xf;
        CHECK(lrcpc == 2, "ID_AA64ISAR1_EL1 %#llx: LRCPC field is %u, want 2 (LDAPR and LDAPUR)",
              (unsigned long long) isar1, lrcpc);
    } else {
        CHECK(0, "AT_HWCAP %#lx has no CPUID bit, so ID_AA64ISAR1_EL1 cannot be read", hwcap);
    }

    FILE *f = fopen("/proc/cpuinfo", "r");
    CHECK(f != NULL, "cannot read /proc/cpuinfo");
    int cpus = 0, with_lrcpc = 0, with_ilrcpc = 0;
    char line[512];
    while (f != NULL && fgets(line, sizeof(line), f) != NULL) {
        if (strncmp(line, "processor", 9) == 0)
            cpus++;
        if (strncmp(line, "Features", 8) != 0)
            continue;
        const char *colon = strchr(line, ':');
        if (colon == NULL)
            continue;
        if (has_word(colon + 1, "lrcpc"))
            with_lrcpc++;
        if (has_word(colon + 1, "ilrcpc"))
            with_ilrcpc++;
    }
    if (f != NULL)
        fclose(f);
    CHECK(cpus >= 1, "/proc/cpuinfo lists no processor");
    CHECK(with_lrcpc == cpus, "%d of %d CPUs list lrcpc in Features", with_lrcpc, cpus);
    CHECK(with_ilrcpc == cpus, "%d of %d CPUs list ilrcpc in Features", with_ilrcpc, cpus);
}

// ---- a fault on LDAPR restarts it -----------------------------------------

static char *fault_page;
static volatile sig_atomic_t segv_count;
static volatile uintptr_t segv_addr;
static volatile uint32_t segv_insn;

static void on_segv(int sig, siginfo_t *si, void *ctx) {
    (void) sig;
    ucontext_t *uc = ctx;
    segv_count++;
    segv_addr = (uintptr_t) si->si_addr;
    segv_insn = *(const uint32_t *) (uintptr_t) uc->uc_mcontext.pc;
    // Return into the same instruction, which must now run. A second fault
    // would loop, so the page only ever becomes more accessible.
    mprotect(fault_page, 4096, PROT_READ | PROT_WRITE);
}

static void check_fault_restart(void) {
    fault_page = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(fault_page != MAP_FAILED, "mmap failed");
    if (fault_page == MAP_FAILED)
        return;
    const uint64_t want = 0x1122334455667788ull;
    memcpy(fault_page + 8, &want, sizeof(want));
    mprotect(fault_page, 4096, PROT_NONE);

    struct sigaction sa, old;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = on_segv;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGSEGV, &sa, &old);
    uint64_t got = ldapr_x(fault_page + 8);
    sigaction(SIGSEGV, &old, NULL);

    CHECK(segv_count == 1, "LDAPR on a PROT_NONE page took %d SIGSEGVs, want 1", (int) segv_count);
    CHECK(segv_addr == (uintptr_t) (fault_page + 8), "SIGSEGV si_addr %#llx, want %#llx",
          (unsigned long long) segv_addr, (unsigned long long) (uintptr_t) (fault_page + 8));
    CHECK((segv_insn & 0x3ffffc00) == 0x38bfc000, "the SIGSEGV PC is on %#010x, not an LDAPR",
          (unsigned) segv_insn);
    CHECK(got == want, "LDAPR after the fault loaded %#llx, want %#llx",
          (unsigned long long) got, (unsigned long long) want);
    munmap(fault_page, 4096);
}

// ---- SIGILL: LDAPR must not raise it, its unallocated neighbours must ------

static sigjmp_buf ill_jb;
static volatile uint32_t ill_insn;
static void on_ill(int sig, siginfo_t *si, void *ctx) {
    (void) si;
    ucontext_t *uc = ctx;
    ill_insn = *(const uint32_t *) (uintptr_t) uc->uc_mcontext.pc;
    siglongjmp(ill_jb, sig);
}
// The signal fn(p) takes, or 0.
static int sig_of(void (*fn)(const void *), const void *p) {
    struct sigaction sa, old;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = on_ill;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGILL, &sa, &old);
    int sig = sigsetjmp(ill_jb, 1);
    if (sig == 0)
        fn(p);
    sigaction(SIGILL, &old, NULL);
    return sig;
}

static void ldapr_probe(const void *p) { (void) ldapr_x(p); }

// ldapr x0, [x1] is 0xf8bfc020; R (bit 22) set, or A (bit 23) clear, is
// unallocated rather than another load.
static void unalloc_ar11(const void *p) {
    __asm__ volatile("mov x1, %0\n\t.inst 0xf8ffc020" : : "r"(p) : "x0", "x1", "memory");
}
static void unalloc_ar00(const void *p) {
    __asm__ volatile("mov x1, %0\n\t.inst 0xf83fc020" : : "r"(p) : "x0", "x1", "memory");
}

static void check_unallocated(void) {
    static const uint64_t cell = 42;
    int sig = sig_of(unalloc_ar11, &cell);
    CHECK(sig == SIGILL && ill_insn == 0xf8ffc020, "0xf8ffc020 (A=1 R=1) gave signal %d at %#010x, want SIGILL",
          sig, (unsigned) ill_insn);
    sig = sig_of(unalloc_ar00, &cell);
    CHECK(sig == SIGILL && ill_insn == 0xf83fc020, "0xf83fc020 (A=0 R=0) gave signal %d at %#010x, want SIGILL",
          sig, (unsigned) ill_insn);
}

// ---- STLR -> LDAPR message passing -----------------------------------------

#define MP_ITERS 50000
static __attribute__((aligned(128))) volatile uint64_t mp_data;
static __attribute__((aligned(128))) volatile uint64_t mp_flag;
static __attribute__((aligned(128))) volatile uint64_t mp_ack;

static void *mp_producer(void *arg) {
    (void) arg;
    for (uint64_t i = 1; i <= MP_ITERS; i++) {
        mp_data = i * 3; // plain store
        __asm__ volatile("stlr %0, [%1]" : : "r"(i), "r"(&mp_flag) : "memory");
        while (mp_ack != i)
            ;
    }
    return NULL;
}

static void check_message_passing(void) {
    pthread_t producer;
    if (pthread_create(&producer, NULL, mp_producer, NULL) != 0) {
        CHECK(0, "pthread_create failed");
        return;
    }
    unsigned long violations = 0;
    uint64_t last = 0;
    while (last != MP_ITERS) {
        uint64_t seen;
        __asm__ volatile(RCPC "ldapr %0, [%1]" : "=r"(seen) : "r"(&mp_flag) : "memory");
        if (seen == last)
            continue;
        if (mp_data != seen * 3)
            violations++;
        last = seen;
        mp_ack = seen;
    }
    pthread_join(producer, NULL);
    CHECK(violations == 0, "%lu of %d LDAPR loads saw the flag before the data", violations, MP_ITERS);
}

// ---- LDAPUR / STLUR (FEAT_LRCPC2) ------------------------------------------

#define STR_(x) #x
#define STR(x) STR_(x)
// size:011001:opc:0:imm9:00:Rn:Rt. The assembler evaluates the expression,
// negative offsets included.
#define RCPC2(size, opc, imm, rn, rt) \
    (((size) << 30) | 0x19000000 | ((opc) << 22) | (((imm) & 0x1ff) << 12) | ((rn) << 5) | (rt))

// Rt = x0 (starts all ones, so a width that leaves upper bits shows), Rn = x1.
#define LDAPUR_FN(name, size, opc, imm) \
    static uint64_t name(const void *base) { \
        register uint64_t x0 __asm__("x0") = ~0ull; \
        register const void *x1 __asm__("x1") = base; \
        __asm__ volatile(".inst " STR(RCPC2(size, opc, imm, 1, 0)) : "+r"(x0) : "r"(x1) : "memory"); \
        return x0; \
    }
#define STLUR_FN(name, size, imm) \
    static void name(void *base, uint64_t v) { \
        register uint64_t x0 __asm__("x0") = v; \
        register void *x1 __asm__("x1") = base; \
        __asm__ volatile(".inst " STR(RCPC2(size, 0, imm, 1, 0)) : : "r"(x0), "r"(x1) : "memory"); \
    }

LDAPUR_FN(ldapurb_m1, 0, 1, -1)
LDAPUR_FN(ldapursb64_m1, 0, 2, -1)
LDAPUR_FN(ldapursb32_m1, 0, 3, -1)
LDAPUR_FN(ldapurb_p255, 0, 1, 255)
LDAPUR_FN(ldapurh_m2, 1, 1, -2)
LDAPUR_FN(ldapursh64_m2, 1, 2, -2)
LDAPUR_FN(ldapursh32_m2, 1, 3, -2)
LDAPUR_FN(ldapur_w_m4, 2, 1, -4)
LDAPUR_FN(ldapursw_m4, 2, 2, -4)
LDAPUR_FN(ldapur_w_p4, 2, 1, 4)
LDAPUR_FN(ldapur_x_m8, 3, 1, -8)
LDAPUR_FN(ldapur_x_0, 3, 1, 0)
LDAPUR_FN(ldapur_x_m256, 3, 1, -256)
LDAPUR_FN(ldapur_x_p248, 3, 1, 248)
LDAPUR_FN(ldapur_x_p8, 3, 1, 8)
STLUR_FN(stlurb_m1, 0, -1)
STLUR_FN(stlurh_p2, 1, 2)
STLUR_FN(stlur_w_m8, 2, -8)
STLUR_FN(stlur_x_p248, 3, 248)
STLUR_FN(stlur_x_m256, 3, -256)
STLUR_FN(stlur_x_p8, 3, 8)

// SP as the base (Rn == 31 is SP here, not XZR).
static uint64_t ldapur_sp(uint64_t v) {
    register uint64_t x0 __asm__("x0");
    register uint64_t x2 __asm__("x2") = v;
    __asm__ volatile("sub sp, sp, #32\n\t"
                     "str x2, [sp, #16]\n\t"
                     ".inst " STR(RCPC2(3, 1, 16, 31, 0)) "\n\t"
                     "add sp, sp, #32"
                     : "=r"(x0) : "r"(x2) : "memory");
    return x0;
}
// XZR as the destination: the loads happen, the values go nowhere.
static void ldapur_xzr(const void *base) {
    register const void *x1 __asm__("x1") = base;
    __asm__ volatile(".inst " STR(RCPC2(3, 1, -8, 1, 31)) "\n\t"
                     ".inst " STR(RCPC2(0, 1, -1, 1, 31))
                     : : "r"(x1) : "memory");
}

static unsigned char rcpc2_buf[1024] __attribute__((aligned(16)));

static void check_rcpc2_loads(void) {
    for (int i = 0; i < (int) sizeof(rcpc2_buf); i++)
        rcpc2_buf[i] = (unsigned char) (i * 37 + 11);
    // The 16 bytes around the base are the LDAPR checks' pattern.
    static const uint64_t cell[2] = { 0xf8e7d6c5b4a39281ull, 0x0123456789abcdefull };
    unsigned char *base = rcpc2_buf + 512;
    memcpy(base - 8, cell, sizeof(cell));
    uint64_t want, got, far;
#define LD(fn, expect) do { got = fn(base); want = (expect); \
        CHECK(got == want, #fn " = %#llx, want %#llx", (unsigned long long) got, (unsigned long long) want); } while (0)
    LD(ldapurb_m1, 0xf8);
    LD(ldapursb64_m1, 0xfffffffffffffff8ull);
    LD(ldapursb32_m1, 0xfffffff8ull);
    LD(ldapurh_m2, 0xf8e7);
    LD(ldapursh64_m2, 0xfffffffffffff8e7ull);
    LD(ldapursh32_m2, 0xfffff8e7ull);
    LD(ldapur_w_m4, 0xf8e7d6c5ull);
    LD(ldapursw_m4, 0xfffffffff8e7d6c5ull);
    LD(ldapur_w_p4, 0x01234567ull);
    LD(ldapur_x_m8, 0xf8e7d6c5b4a39281ull);
    LD(ldapur_x_0, 0x0123456789abcdefull);
    memcpy(&far, base - 256, 8);
    LD(ldapur_x_m256, far);
    memcpy(&far, base + 248, 8);
    LD(ldapur_x_p248, far);
    LD(ldapurb_p255, base[255]);
#undef LD
    got = ldapur_sp(0x5a5a00ff00ff5a5aull);
    CHECK(got == 0x5a5a00ff00ff5a5aull, "ldapur x, [sp, #16] = %#llx", (unsigned long long) got);
    ldapur_xzr(base);
}

// Each store must write exactly its bytes: compare the whole buffer.
static void check_rcpc2_stores(void) {
    unsigned char want[sizeof(rcpc2_buf)];
    unsigned char *base = rcpc2_buf + 512;
    for (int i = 0; i < (int) sizeof(rcpc2_buf); i++)
        rcpc2_buf[i] = want[i] = (unsigned char) (i * 13 + 5);
    const uint64_t v = 0x8877665544332211ull, nv = ~v;
    stlurb_m1(base, v);
    memcpy(want + 511, &v, 1);
    stlurh_p2(base, v);
    memcpy(want + 514, &v, 2);
    stlur_w_m8(base, v);
    memcpy(want + 504, &v, 4);
    stlur_x_p248(base, v);
    memcpy(want + 760, &v, 8);
    stlur_x_m256(base, nv);
    memcpy(want + 256, &nv, 8);
    int bad = -1;
    for (int i = 0; i < (int) sizeof(rcpc2_buf); i++)
        if (rcpc2_buf[i] != want[i]) {
            bad = i;
            break;
        }
    CHECK(bad < 0, "after the STLURs, byte %d (base%+d) is %#x, want %#x", bad, bad - 512,
          bad < 0 ? 0 : rcpc2_buf[bad], bad < 0 ? 0 : want[bad]);
}

static void check_rcpc2_fault_restart(void) {
    fault_page = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(fault_page != MAP_FAILED, "mmap failed");
    if (fault_page == MAP_FAILED)
        return;
    const uint64_t want = 0x1122334455667788ull;
    memcpy(fault_page + 8, &want, sizeof(want));
    struct sigaction sa, old;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = on_segv;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGSEGV, &sa, &old);

    // LDAPUR x0, [x1, #-8] with x1 = page + 16 loads page + 8.
    mprotect(fault_page, 4096, PROT_NONE);
    segv_count = 0;
    uint64_t got = ldapur_x_m8(fault_page + 16);
    CHECK(segv_count == 1, "LDAPUR on a PROT_NONE page took %d SIGSEGVs, want 1", (int) segv_count);
    CHECK(segv_addr == (uintptr_t) (fault_page + 8), "LDAPUR SIGSEGV si_addr %#llx, want %#llx",
          (unsigned long long) segv_addr, (unsigned long long) (uintptr_t) (fault_page + 8));
    CHECK((segv_insn & 0x3f200c00) == 0x19000000, "the LDAPUR SIGSEGV PC is on %#010x", (unsigned) segv_insn);
    CHECK(got == want, "LDAPUR after the fault loaded %#llx, want %#llx",
          (unsigned long long) got, (unsigned long long) want);

    // STLUR x0, [x1, #8] with x1 = page stores to page + 8, on a read-only page.
    mprotect(fault_page, 4096, PROT_READ);
    segv_count = 0;
    stlur_x_p8(fault_page, ~want);
    CHECK(segv_count == 1, "STLUR on a read-only page took %d SIGSEGVs, want 1", (int) segv_count);
    CHECK(segv_addr == (uintptr_t) (fault_page + 8), "STLUR SIGSEGV si_addr %#llx, want %#llx",
          (unsigned long long) segv_addr, (unsigned long long) (uintptr_t) (fault_page + 8));
    CHECK((segv_insn & 0x3f200c00) == 0x19000000, "the STLUR SIGSEGV PC is on %#010x", (unsigned) segv_insn);
    uint64_t stored;
    memcpy(&stored, fault_page + 8, 8);
    CHECK(stored == ~want, "STLUR after the fault stored %#llx, want %#llx",
          (unsigned long long) stored, (unsigned long long) ~want);

    sigaction(SIGSEGV, &old, NULL);
    munmap(fault_page, 4096);
}

static void ldapur_probe(const void *p) { (void) ldapur_x_0(p); }
// The unallocated slots: LDAPURSW to 32 bits (size 2, opc 3) and size 3 with
// opc 2 or 3.
static void unalloc_rcpc2_sw32(const void *p) {
    register const void *x1 __asm__("x1") = p;
    __asm__ volatile(".inst " STR(RCPC2(2, 3, 0, 1, 0)) : : "r"(x1) : "x0", "memory");
}
static void unalloc_rcpc2_x2(const void *p) {
    register const void *x1 __asm__("x1") = p;
    __asm__ volatile(".inst " STR(RCPC2(3, 2, 0, 1, 0)) : : "r"(x1) : "x0", "memory");
}
static void unalloc_rcpc2_x3(const void *p) {
    register const void *x1 __asm__("x1") = p;
    __asm__ volatile(".inst " STR(RCPC2(3, 3, 0, 1, 0)) : : "r"(x1) : "x0", "memory");
}

static void check_rcpc2_unallocated(void) {
    static const uint64_t cell[2] = { 42, 43 };
    static const struct {
        void (*fn)(const void *);
        uint32_t insn;
        const char *what;
    } cases[] = {
        { unalloc_rcpc2_sw32, RCPC2(2u, 3u, 0, 1u, 0u), "LDAPURSW to 32 bits" },
        { unalloc_rcpc2_x2, RCPC2(3u, 2u, 0, 1u, 0u), "size 3, opc 2" },
        { unalloc_rcpc2_x3, RCPC2(3u, 3u, 0, 1u, 0u), "size 3, opc 3" },
    };
    for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        ill_insn = 0;
        int sig = sig_of(cases[i].fn, cell);
        CHECK(sig == SIGILL && ill_insn == cases[i].insn, "%#010x (%s) gave signal %d at %#010x, want SIGILL",
              (unsigned) cases[i].insn, cases[i].what, sig, (unsigned) ill_insn);
    }
}

// STLUR -> LDAPUR: the flag is published and read at an offset of 8 from a
// base 8 bytes below it.
static void *mp_producer_rcpc2(void *arg) {
    (void) arg;
    for (uint64_t i = 1; i <= MP_ITERS; i++) {
        mp_data = i * 5; // plain store
        stlur_x_p8((void *) ((uintptr_t) &mp_flag - 8), i);
        while (mp_ack != i)
            ;
    }
    return NULL;
}

static void check_rcpc2_message_passing(void) {
    mp_flag = 0;
    mp_ack = 0;
    pthread_t producer;
    if (pthread_create(&producer, NULL, mp_producer_rcpc2, NULL) != 0) {
        CHECK(0, "pthread_create failed");
        return;
    }
    unsigned long violations = 0;
    uint64_t last = 0;
    while (last != MP_ITERS) {
        uint64_t seen = ldapur_x_p8((const void *) ((uintptr_t) &mp_flag - 8));
        if (seen == last)
            continue;
        if (mp_data != seen * 5)
            violations++;
        last = seen;
        mp_ack = seen;
    }
    pthread_join(producer, NULL);
    CHECK(violations == 0, "%lu of %d LDAPUR loads saw the flag before the data", violations, MP_ITERS);
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    alarm(300); // a lost handoff or a re-faulting LDAPR fails rather than hangs
    check_advertised();
    // Where LDAPR is SIGILL the rest would only die of it: say so instead.
    static const uint64_t probe = 7;
    int sig = sig_of(ldapr_probe, &probe);
    CHECK(sig == 0, "LDAPR raised signal %d at %#010x", sig, (unsigned) ill_insn);
    if (sig == 0) {
        check_loads();
        check_fault_restart();
        check_unallocated();
        check_message_passing();
    }
    ill_insn = 0;
    sig = sig_of(ldapur_probe, rcpc2_buf + 512);
    CHECK(sig == 0, "LDAPUR raised signal %d at %#010x", sig, (unsigned) ill_insn);
    if (sig == 0) {
        check_rcpc2_loads();
        check_rcpc2_stores();
        check_rcpc2_fault_restart();
        check_rcpc2_unallocated();
        check_rcpc2_message_passing();
    }
    if (failures != 0) {
        printf("arm64_lrcpc: FAIL failures=%d\n", failures);
        return 1;
    }
    printf("arm64_lrcpc: PASS (LDAPR and LDAPUR/STLUR at every width, fault restart, 2x%d handoffs)\n", MP_ITERS);
    return 0;
}
#endif
