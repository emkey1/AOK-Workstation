// amd64_shift_zero -- a 32-bit shift or rotate of a register by a count of 0
// changes no flag, but it still writes the register, so the upper half is
// cleared. By an imm8 of 0 and of 32, and by CL, on a low register and on one
// of r8-r15, which AOK's JIT handles in different gadgets. The 64-bit forms
// leave the register alone.
#include <stdint.h>
#include <stdio.h>

static const uint64_t start = 0x123456789abcdef0ull;
static unsigned long checks, bad;

static void check(const char *what, uint64_t got, uint64_t want) {
    checks++;
    if (got != want) {
        bad++;
        printf("FAIL %s: %#llx, want %#llx\n", what, (unsigned long long) got, (unsigned long long) want);
    }
}

// CF and ZF are set going in (stc, and a compare of equals) and must survive.
#define RUN(ins, reg, want) do { \
    uint64_t v = start, fl; \
    __asm__ volatile("mov %0, %%" reg "\n\txor %%ecx, %%ecx\n\tstc\n\t" ins \
            "\n\tpushfq\n\tpop %1\n\tmov %%" reg ", %0" \
            : "+r"(v), "=&r"(fl) : : "rax", "rcx", "r9", "cc"); \
    check(ins, v, want); \
    check(ins " (flags)", fl & 0x41, 0x41); \
} while (0)

#define OP(op) \
    RUN(op "l $0, %%eax", "rax", (uint32_t) start); \
    RUN(op "l $32, %%eax", "rax", (uint32_t) start); \
    RUN(op "l %%cl, %%eax", "rax", (uint32_t) start); \
    RUN(op "l $0, %%r9d", "r9", (uint32_t) start); \
    RUN(op "l $32, %%r9d", "r9", (uint32_t) start); \
    RUN(op "l %%cl, %%r9d", "r9", (uint32_t) start); \
    RUN(op "q $0, %%rax", "rax", start); \
    RUN(op "q %%cl, %%rax", "rax", start); \
    RUN(op "q $0, %%r9", "r9", start); \
    RUN(op "q %%cl, %%r9", "r9", start)

#define OP2(op) \
    RUN(op "l $0, %%ecx, %%eax", "rax", (uint32_t) start); \
    RUN(op "l %%cl, %%ecx, %%eax", "rax", (uint32_t) start); \
    RUN(op "l $0, %%ecx, %%r9d", "r9", (uint32_t) start); \
    RUN(op "l %%cl, %%ecx, %%r9d", "r9", (uint32_t) start); \
    RUN(op "q $0, %%rcx, %%rax", "rax", start); \
    RUN(op "q %%cl, %%rcx, %%r9", "r9", start)

int main(void) {
    OP("rol");
    OP("ror");
    OP("rcl");
    OP("rcr");
    OP("shl");
    OP("shr");
    OP("sar");
    OP2("shld");
    OP2("shrd");
    printf("amd64_shift_zero: %s (%lu checks, %lu mismatches)\n", bad ? "FAIL" : "PASS", checks, bad);
    return bad != 0;
}
