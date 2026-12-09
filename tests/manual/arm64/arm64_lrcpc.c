// arm64_lrcpc.c -- LDAPR (FEAT_LRCPC, Armv8.3) runs, and the guest says so.
//
// LDAPRB/LDAPRH/LDAPR are the RCpc load-acquire. A compiler emits them for
// acquire loads whenever the CPU it targets has RCpc, with no check of
// AT_HWCAP: the arm64 Antigravity CLI (agy 1.5.25) carries 32 of them and
// died of SIGILL at the first, during startup, because the JIT took the
// encoding (o3=1, opc=100 in the LSE space, beside SWP) for an unallocated
// one. Checked here:
//
//   - AT_HWCAP has LRCPC (bit 15), ID_AA64ISAR1_EL1.LRCPC is 1 and every
//     CPU's Features line in /proc/cpuinfo lists lrcpc -- and nothing claims
//     ILRCPC (LDAPUR, FEAT_LRCPC2), which this guest does not have;
//   - each width loads the right bytes and zero-extends them into the whole
//     X register, from an aligned and an unaligned-within-the-word address,
//     with Rt == Rn, with SP as the base, and with XZR as the destination;
//   - an LDAPR from a PROT_NONE page is SIGSEGV with si_addr at the byte it
//     loads and the PC on the LDAPR, and once the handler makes the page
//     readable it runs again and loads the value;
//   - its unallocated neighbours (A=1 R=1, A=0 R=0) are still SIGILL;
//   - a STLR -> LDAPR message-passing handoff between two threads never
//     sees the flag before the data it publishes.
//
// Where LDAPR is itself SIGILL -- this guest before it had it, or a CPU
// without RCpc -- that is reported as the failure rather than dying of it.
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
    CHECK(!(hwcap & HWCAP_BIT_ILRCPC), "AT_HWCAP %#lx claims ILRCPC (26): LDAPUR is not implemented", hwcap);
    if (hwcap & HWCAP_BIT_CPUID) {
        uint64_t isar1;
        __asm__ volatile("mrs %0, id_aa64isar1_el1" : "=r"(isar1));
        unsigned lrcpc = (unsigned) (isar1 >> 20) & 0xf;
        CHECK(lrcpc == 1, "ID_AA64ISAR1_EL1 %#llx: LRCPC field is %u, want 1",
              (unsigned long long) isar1, lrcpc);
    } else {
        CHECK(0, "AT_HWCAP %#lx has no CPUID bit, so ID_AA64ISAR1_EL1 cannot be read", hwcap);
    }

    FILE *f = fopen("/proc/cpuinfo", "r");
    CHECK(f != NULL, "cannot read /proc/cpuinfo");
    int cpus = 0, with_lrcpc = 0;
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
        CHECK(!has_word(colon + 1, "ilrcpc"), "cpuinfo claims ilrcpc (LDAPUR)");
    }
    if (f != NULL)
        fclose(f);
    CHECK(cpus >= 1, "/proc/cpuinfo lists no processor");
    CHECK(with_lrcpc == cpus, "%d of %d CPUs list lrcpc in Features", with_lrcpc, cpus);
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
    // Return into the same LDAPR, which must now load. A second fault
    // would loop, so the page only ever becomes more readable.
    mprotect(fault_page, 4096, PROT_READ);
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
    if (failures != 0) {
        printf("arm64_lrcpc: FAIL failures=%d\n", failures);
        return 1;
    }
    printf("arm64_lrcpc: PASS (LDAPR at every width, fault restart, %d handoffs)\n", MP_ITERS);
    return 0;
}
#endif
