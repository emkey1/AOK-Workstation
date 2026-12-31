// Stitched gadgets on the arm64 JIT (jit/guest-arm64/stitch.inc, stitch.h;
// the "stitch" bit of /proc/ish/arm64_jit_fuse; docs/gadget_stitching_plan.md):
// a run of guest instructions that the table has runs as one gadget, the
// bodies one after another and one dispatch. What that must not change:
//
//   - the values: each run here is checked against the same instructions with
//     a separator after every one, which nothing stitches or pairs, so it runs
//     them one gadget each -- registers, memory, NZCV, the base register;
//   - a fault in the first, a middle or the last body: the bodies before it
//     have committed their results, the ones after have not run, the fault is
//     reported at the faulting instruction's address, and after the handler
//     repairs the page the run finishes;
//   - a branch, a call or a return as the last body goes the right way;
//   - forwarding: a body that takes an operand from the host register the
//     body before it left its result in (x12 for what computes, x17 for what
//     loads), into its first or its second operand, gets the same value as
//     from the guest register -- and where the operand is another register,
//     the same run without forwarding is used. The families no fused pair
//     forwards to (madd, the multiplies long, mvn, a write-back pair) are here;
//   - forwarding from further back: a body that takes the result of a body
//     two to eight before it, held in a register in between, gets the same
//     value -- when a later body wrote the same register, that one's; when a
//     pair load or a write-back wrote it, none (they leave nothing to
//     forward); when more results are wanted than there are registers to hold
//     them, the slot's; and when a body between took a slow path that calls
//     out (a TLB miss, a page crossing) or faulted.
//
// The separator is `clrex`: a gadget with no body in frag.h and no operands, so
// a run stops at it. (A nop puts nothing in the stream and keeps nothing
// apart.) Every run here is between two of them, and so is every instruction
// around it, and the cases use only caller-saved registers, so the compiler
// puts no prologue or epilogue around them: a case's function holds no runs
// but its own.
//
// The table is chosen from profiles and could leave these runs out, so the
// runs are also listed in jit/guest-arm64/stitch-test.tab, which goes into the
// table whatever the profiles chose. Their gadget names come from a profile
// of this test: `stitch_run --ranges` prints where the cases are, and
// tools/jitprof-stitch.py --test-runs takes the runs from there.
//
// Reached: /proc/ish/arm64_stitch counts the stitched gadgets made, and the
// steps they took in. Each case's first call translates it, and must make its
// stitched gadget, whole. Where the stitch bit is off, the test turns it on
// for itself where it can (as root) and back off at the end; `--as-is` leaves
// it as it is. Where /proc/ish/arm64_stitch is missing or the bit stays off,
// the values are still checked and this is not.
//
// Nothing here is specific to the emulator: on real hardware it passes
// trivially. Run it with `echo stitch=0 > /proc/ish/arm64_jit_fuse` and
// `--as-is` as well.
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>

#include "../test_common.h"

#if defined(__aarch64__)

#define PG 4096
#define SEP "clrex\n"
#define CASEFN __attribute__((noinline, section("stitch_cases")))
extern char __start_stitch_cases[], __stop_stitch_cases[];

// ---- reached ---------------------------------------------------------------

static int stitch_checked; // the file is there, its table is not empty, the bit is on
static int stitch_restore; // the test turned the bit on, and turns it off at the end

static int read_small(const char *path, char *buf, size_t size) {
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    ssize_t n = read(fd, buf, size - 1);
    close(fd);
    if (n < 0)
        return -1;
    buf[n] = 0;
    return 0;
}

// The value after `key ` in a "key value" line of buf, or ~0.
static unsigned long long field(const char *buf, const char *key) {
    size_t k = strlen(key);
    for (const char *p = buf; *p != 0;) {
        if (strncmp(p, key, k) == 0 && p[k] == ' ') {
            unsigned long long v = 0;
            for (p += k + 1; *p >= '0' && *p <= '9'; p++)
                v = v * 10 + (unsigned) (*p - '0');
            return v;
        }
        while (*p != 0 && *p != '\n')
            p++;
        if (*p == '\n')
            p++;
    }
    return ~0ull;
}

// The stitched gadgets made so far, and the steps they took in. Called the
// same way each time, so after the first calls translate its path, a call
// translates nothing.
struct made { unsigned long long pieces, steps; };
__attribute__((noinline)) static struct made stitched(void) {
    char buf[256];
    if (read_small("/proc/ish/arm64_stitch", buf, sizeof(buf)) != 0)
        return (struct made) {~0ull, ~0ull};
    return (struct made) {field(buf, "stitched"), field(buf, "steps")};
}

// The stitched gadgets fn(arg) made: in a case's first call, those of its
// own translation. Everything else on the way is translated by the calls in
// stitch_setup, so nothing else is counted.
static void noop(void *p) {
    (void) p;
}
__attribute__((noinline)) static struct made made_by(void (*fn)(void *), void *arg) {
    struct made before = stitched();
    fn(arg);
    struct made after = stitched();
    return (struct made) {after.pieces - before.pieces, after.steps - before.steps};
}

static int write_small(const char *path, const char *text) {
    int fd = open(path, O_WRONLY);
    if (fd < 0)
        return -1;
    ssize_t n = write(fd, text, strlen(text));
    close(fd);
    return n == (ssize_t) strlen(text) ? 0 : -1;
}

static void stitch_setup(int as_is) {
    char buf[1024];
    if (read_small("/proc/ish/arm64_stitch", buf, sizeof(buf)) != 0) {
        printf("stitch_run: no /proc/ish/arm64_stitch; values only\n");
        return;
    }
    unsigned long long entries = field(buf, "entries");
    if (entries == 0 || entries == ~0ull) {
        printf("stitch_run: no stitch table; values only\n");
        return;
    }
    if (read_small("/proc/ish/arm64_jit_fuse", buf, sizeof(buf)) != 0 || strstr(buf, "stitch on") == NULL) {
        if (as_is || write_small("/proc/ish/arm64_jit_fuse", "stitch=1\n") != 0 ||
                read_small("/proc/ish/arm64_jit_fuse", buf, sizeof(buf)) != 0 || strstr(buf, "stitch on") == NULL) {
            printf("stitch_run: the stitch bit is off; values only\n");
            return;
        }
        stitch_restore = 1;
    }
    for (int i = 0; i < 3; i++)
        (void) made_by(noop, NULL);
    stitch_checked = 1;
}

// ---- values ----------------------------------------------------------------

struct st { uint64_t a, b, c, nzcv, p, mem[6]; };

// x17, x13, x3 from a, b, c; x5 at mem; d0 = a; NZCV = C (so adc adds one).
#define LOADS "ldr x17, [%0]\n" SEP "ldr x13, [%0, #8]\n" SEP "ldr x3, [%0, #16]\n" SEP \
    "add x5, %0, #40\n" SEP "fmov d0, x17\n" SEP "mov x10, #0x20000000\n" SEP "msr nzcv, x10\n" SEP
// ... and back, with NZCV, and where x5 ended up relative to the struct.
#define STORES SEP "mrs x10, nzcv\n" SEP "str x17, [%0]\n" SEP "str x13, [%0, #8]\n" SEP \
    "str x3, [%0, #16]\n" SEP "str x10, [%0, #24]\n" SEP "sub x5, x5, %0\n" SEP "str x5, [%0, #32]\n" SEP

// A case is R_<name>(I, T): I(insn) for each instruction of the run, T(text)
// for what follows it (a branch's two ways), the same in both versions.
#define I_RUN(x) x "\n"
#define I_SPLIT(x) x "\n" SEP
#define T_ASM(x) x
#define I_COUNT(x) +1
#define T_COUNT(x)

#define VCASE(name) \
    CASEFN static void name##_run(void *s) { \
        __asm__ volatile(LOADS R_##name(I_RUN, T_ASM) STORES \
                         :: "r"(s) : VCLOBBERS); \
    } \
    CASEFN static void name##_split(void *s) { \
        __asm__ volatile(LOADS R_##name(I_SPLIT, T_ASM) STORES \
                         :: "r"(s) : VCLOBBERS); \
    }
#define VCLOBBERS "x3", "x4", "x5", "x6", "x7", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", \
    "v0", "v1", "v2", "v3", "v4", "cc", "memory"

// 64-bit ALU, immediates and shifted registers
#define R_alu64(I, T) I("add x13, x17, #5") I("sub x3, x13, x17") I("eor x13, x13, x3, lsl #3") \
    I("orr x3, x3, #0xff00") I("and x13, x13, x3") I("bic x3, x3, x13") I("mvn x13, x3") \
    I("ror x3, x13, #13") I("add x13, x3, x13, lsr #2") I("sub x3, x13, x17, asr #1")
// 32-bit ALU, extends, bitfields
#define R_alu32(I, T) I("add w13, w17, #5") I("eor w3, w13, w17") I("and w13, w3, #0xff") \
    I("add w3, w13, w17, uxtb") I("sub w13, w3, w17, sxth") I("lsr w3, w13, #3") I("asr w13, w17, #7") \
    I("orn w3, w13, w3") I("eon w13, w3, w17, ror #5")
#define R_ext(I, T) I("sxtw x13, w17") I("ubfx x3, x13, #8, #12") I("sbfx x13, x17, #4, #20") \
    I("add x3, x3, w13, sxtw") I("sub x13, x17, w3, uxtw") I("add x3, x13, w17, uxtb") I("sub x13, x3, w17, sxth")
// flags made and used inside the run: the carry chain, then NZCV at the end
#define R_flags(I, T) I("adds x13, x17, x17") I("adc x3, x13, x17") I("adcs x13, x3, x3") \
    I("sbc x3, x13, x17") I("sbcs w13, w3, w17") I("adc w3, w13, wzr") I("subs x13, x17, #1") \
    I("adds w3, w13, #3") I("ands x13, x3, x17") I("ands w3, w13, #0xf")
#define R_mul(I, T) I("mul x13, x17, x17") I("madd x3, x13, x17, x13") I("umulh x13, x3, x17") \
    I("smulh x3, x13, x17") I("msub x13, x3, x17, x13") I("umull x3, w13, w17") I("smull x13, w3, w17") \
    I("mul w3, w13, w17") I("madd w13, w3, w17, w13")
#define R_const(I, T) I("mov x13, #0x1234") I("mov x3, #-7") I("umov x13, v0.d[0]") I("add x3, x3, x13") \
    I("umov w13, v0.s[1]") I("add x3, x13, x3")
// loads and stores of each size; a store then a load of what it wrote
#define R_ldst(I, T) I("ldr x13, [x5]") I("ldr w3, [x5, #4]") I("ldrb w13, [x5, #9]") I("ldrh w3, [x5, #10]") \
    I("ldrsb x13, [x5, #15]") I("ldrsh w3, [x5, #14]") I("ldrsw x13, [x5, #12]") I("str x13, [x5, #16]") \
    I("str w3, [x5, #24]") I("strh w13, [x5, #28]") I("strb w3, [x5, #31]") I("ldr x3, [x5, #16]")
// register offsets: shifted, sign- and zero-extended
#define R_ldx(I, T) I("mov x10, #1") I("ldr x13, [x5, x10, lsl #3]") I("ldr w3, [x5, x10, lsl #2]") \
    I("ldrb w13, [x5, w10, uxtw]") I("ldrh w3, [x5, w10, sxtw #1]") I("str x13, [x5, x10, lsl #3]") \
    I("strb w3, [x5, x10]") I("ldrsw x13, [x5, w10, uxtw #2]") I("add x3, x3, x13")
// pairs, with and without writeback
#define R_pair(I, T) I("ldp x13, x3, [x5]") I("add x3, x3, x13") I("stp x3, x13, [x5, #16]") \
    I("ldp x13, x3, [x5], #16") I("stp x13, x3, [x5, #-16]!") I("ldp x3, x13, [x5, #16]")
// a long one: a hash's add and rotate-xor, 48 instructions
#define LONG4(I) I("add w3, w3, w13") I("eor w13, w13, w3, ror #7") I("add w3, w3, w17") I("eor w17, w17, w3, ror #19")
#define R_long(I, T) LONG4(I) LONG4(I) LONG4(I) LONG4(I) LONG4(I) LONG4(I) \
    LONG4(I) LONG4(I) LONG4(I) LONG4(I) LONG4(I) LONG4(I)
// the run ends in a branch: each kind of way out a run can end in
#define TWO_WAYS(T) T("mov x3, #111\n" SEP "b 2f\n" "1: mov x3, #222\n" "2:\n")
#define R_cbz(I, T) I("add x13, x17, #1") I("and x3, x13, #3") I("cbz x3, 1f") TWO_WAYS(T)
#define R_cbnzw(I, T) I("and w13, w17, #1") I("add w3, w13, #2") I("cbnz w13, 1f") TWO_WAYS(T)
#define R_tbnz(I, T) I("add x13, x17, #4") I("eor x3, x13, x17") I("tbnz x3, #3, 1f") TWO_WAYS(T)
#define R_cmpi(I, T) I("add x13, x17, #9") I("sub x3, x13, #3") I("cmp x3, #6") I("b.hi 1f") TWO_WAYS(T)
#define R_cmpr32(I, T) I("add w13, w17, #1") I("eor w3, w13, w17") I("cmp w13, w17") I("b.lt 1f") TWO_WAYS(T)
#define R_bcond(I, T) I("adds x13, x17, #1") I("add x3, x13, #1") I("b.eq 1f") TWO_WAYS(T)
#define R_b(I, T) I("add x13, x17, #3") I("add x3, x13, #1") I("b 1f") T("mov x3, #111\n" "1:\n")
#define R_call(I, T) T("mov x16, x30\n" SEP) I("add x13, x17, #2") I("add x3, x13, #1") I("bl 3f") \
    T(SEP "mov x30, x16\n" SEP "b 4f\n" "3:\n" SEP) I("add x3, x3, #40") I("eor x13, x13, x3") I("ret") T("4:\n")
#define R_br(I, T) T("adr x10, 1f\n" SEP) I("add x13, x17, #1") I("add x3, x13, #1") I("br x10") \
    T("mov x3, #111\n" "1:\n")

// forwarding: the same two gadgets forwarding into the first operand, the
// second, and neither (the table has all three); then a 32-bit result into a
// 64-bit read and back; then past a store, which leaves nothing to forward.
// (Register 31 reaches a body as a slot of its own, one that holds 0 or one
// nothing reads: R_xzr.)
#define R_fwshape(I, T) I("add x13, x17, #5") I("sub x3, x13, x17") T(SEP "str x3, [x5, #40]\n" SEP) \
    I("add x13, x17, #7") I("sub x3, x17, x13") T(SEP "str x3, [x5, #32]\n" SEP) \
    I("add x13, x17, #9") I("sub x3, x10, x17") T(SEP "str x3, [x5, #24]\n" SEP) \
    I("add w13, w17, #1") I("add x3, x13, #1") I("add x13, x17, #1") I("add w3, w13, #1") T(SEP "str x3, [x5, #16]\n" SEP) \
    I("add x13, x17, #1") I("str x13, [x5, #40]") I("add x3, x13, #2")
// from a load (x17): into each kind of operand; a base (the address goes
// back out of memory and x13, or the two versions would differ)
#define R_fwload(I, T) I("ldr x13, [x5]") I("add x3, x13, #1") I("ldr w13, [x5, #8]") I("add x3, x3, w13, uxtw") \
    I("ldr x13, [x5, #16]") I("eor x3, x3, x13, lsl #3") I("ldrsb x13, [x5, #15]") I("sub x3, x3, x13") \
    I("add x13, x5, #8") I("ldr x3, [x13]") I("str x5, [x5, #40]") I("ldr x13, [x5, #40]") I("ldr x3, [x13, #8]") \
    I("sub x13, x13, x5") I("str x13, [x5, #40]")
// into stores: the value and the base, register offsets, a write-back pair's base
#define R_fwstore(I, T) I("ldr x13, [x5]") I("str x13, [x5, #16]") I("add x13, x5, #8") I("str x17, [x13, #16]") \
    I("mov x10, #1") I("add x13, x17, #3") I("str x13, [x5, x10, lsl #3]") I("ldr x13, [x5, #24]") \
    I("str x13, [x5, x10, lsl #3]") I("ldr w3, [x5, #4]") I("strb w3, [x5, x10]") I("add x10, x5, #8") \
    I("stp x17, x13, [x10, #8]!") I("sub x3, x10, x5") I("ldr x13, [x10, #8]")
#define R_fwmul(I, T) I("add x13, x17, #3") I("mul x3, x13, x17") I("madd x13, x17, x3, x13") I("umull x3, w13, w17") \
    I("smull x13, w17, w3") I("mvn x3, x13") I("smulh x13, x3, x17") I("umulh x3, x17, x13")
// the carry in from a load, flags made from forwarded operands; a load into a
// branch (a's low half: zero for the first input only)
#define R_fwflags(I, T) I("ldr x13, [x5]") I("adc x3, x13, xzr") I("adds x13, x3, x17") I("adc x3, x13, x13") \
    I("sbcs x13, x3, x17") I("ldur w3, [x5, #-40]") I("cbz w3, 1f") TWO_WAYS(T)

// from further back: a result read two to seven bodies on, into either
// operand, while the bodies between make others
#define R_fwdeep(I, T) I("add x13, x17, #5") I("add x3, x17, #7") I("eor x10, x13, x3") I("sub x16, x10, x13") \
    I("add x13, x16, x3, lsl #2") I("mul x3, x13, x10") I("str x3, [x5, #8]") I("add x10, x10, #1") \
    I("ldr x17, [x5, #8]") I("add x13, x17, x13") I("eor x3, x16, x10")
// the last to write a register is the one read: a later add; a pair load, a
// write-back pair's base and a write-back load's, which leave nothing to
// forward, between a result and its reader (x5's value, an address, goes
// into nothing but differences: the two versions' structs are apart)
#define R_fwkill(I, T) I("add x13, x17, #1") I("add x13, x13, #2") I("add x3, x17, #3") I("sub x10, x13, x3") \
    I("ldp x13, x16, [x5]") I("add x3, x10, x13") I("eor x13, x16, x3") I("add x10, x5, #0") \
    I("add x5, x5, #16") I("stp x13, x3, [x5, #-16]!") I("sub x3, x5, x10") I("ldp x13, x16, [x5], #8") \
    I("sub x10, x5, x10") I("add x3, x3, x10") I("add x13, x13, x3") I("sub x13, x13, x16")
// loads' results (x17) read further on: 64 and 32 bits, a store's value
#define R_fwdload(I, T) I("ldr x13, [x5]") I("add x3, x17, #1") I("eor x10, x3, x13") I("str x13, [x5, #16]") \
    I("ldr x3, [x5, #8]") I("add x13, x13, x3") I("ldr w16, [x5, #20]") I("add x3, x10, x16") \
    I("sub x13, x13, x16, lsl #2")
// more results wanted at once than there are registers to hold them
#define R_fwmany(I, T) I("add x4, x17, #1") I("add x6, x17, #2") I("add x7, x17, #3") I("add x11, x17, #4") \
    I("add x12, x17, #5") I("add x14, x17, #6") I("add x15, x17, #7") I("add x10, x17, #8") \
    I("add x3, x4, x6") I("add x13, x7, x11") I("add x3, x3, x12") I("add x13, x13, x14") \
    I("add x3, x3, x15") I("add x13, x13, x10")
// into the last body: a branch on a register, a compare and branch
#define R_fwdcb(I, T) I("add x13, x17, #1") I("and x3, x17, #1") I("add x10, x13, #2") I("cbz x3, 1f") TWO_WAYS(T)
#define R_fwdcmp(I, T) I("add x13, x17, #9") I("eor x3, x17, #3") I("add x10, x17, #1") I("cmp x13, x3") \
    I("b.hi 1f") TWO_WAYS(T)
// results held while a body between calls out: the first touch of a page no
// one has touched (a TLB miss), a store to it, and a load across into the
// next (fresh_pages: mem[5] is their address, zeroed before the run)
#define R_fwmiss(I, T) T("ldr x16, [x5, #40]\n" SEP "str xzr, [x5, #40]\n" SEP "add x9, x16, #4092\n" SEP) \
    I("add x13, x17, #5") I("add x3, x17, #7") I("ldr x10, [x16]") I("add x13, x13, x3") \
    I("str x13, [x16, #8]") I("eor x3, x3, x13") I("ldr x10, [x9]") I("add x13, x13, x3") I("add x3, x3, x10")

// ---- what compiled Java is made of
// scalar floating point: a result forwarded into either operand, both, the addend
// of a multiply-add, and read from the slot from further back
#define R_fp64(I, T) I("scvtf d1, x17") I("fmul d2, d1, d1") I("fadd d3, d1, d2") I("fsub d3, d3, d1") \
    I("fmadd d1, d3, d2, d1") I("fnmsub d2, d1, d3, d2") I("fmadd d3, d1, d1, d2") I("fdiv d2, d3, d1") \
    I("fneg d1, d2") I("fabs d4, d2") I("fmax d2, d1, d4") I("fsqrt d3, d2") I("fnmul d3, d3, d2") \
    I("frintm d1, d3") I("umov x13, v3.d[0]") I("umov x3, v1.d[0]")
#define R_fp32(I, T) I("ucvtf s1, w17") I("fmul s2, s1, s1") I("fadd s3, s2, s1") I("fsub s1, s1, s3") \
    I("fcvt d2, s1") I("fadd d3, d2, d2") I("fcvt s4, d3") I("fmin s2, s4, s1") I("fmov s1, s2") \
    I("fmadd s3, s1, s2, s4") I("umov x13, v3.d[0]") I("umov x3, v1.d[0]")
#define R_fpcvt(I, T) I("scvtf d1, w17") I("fcvtzs w13, d1") I("scvtf s2, x13") I("fcvtzu x3, s2") I("ucvtf d1, x3") \
    I("scvtf d2, xzr") I("fadd d1, d1, d2") I("fcvtzs x3, d1") I("fcvtms w13, d1") I("fcvtzs xzr, d1") I("add x3, x3, x13")
// flags from a compare into selects, FP and integer; an FP compare with its branch behind it
#define R_fpsel(I, T) I("scvtf d1, x17") I("scvtf d2, x13") I("fcmp d1, d2") I("fcsel d3, d1, d2, mi") \
    I("csel x3, x17, x13, gt") I("fcmpe d3, #0.0") I("csinc x13, x3, xzr, ne") I("fcmp d2, d3") I("cset w10, eq") \
    I("add x3, x3, x10") I("umov x10, v3.d[0]") I("eor x3, x3, x10") I("fcmp d1, #0.0") I("b.le 1f") TWO_WAYS(T)
// FP loads and stores: base and index forwarded, the value of a load straight after
// it and later, a store of what was just made
#define R_fpmem(I, T) I("ldr d1, [x5]") I("fmov d2, d1") I("add x10, x5, #8") I("ldr d3, [x10]") I("str d3, [x5, #16]") \
    I("str q1, [x5, #24]") I("mov x10, #1") I("ldr s4, [x5, x10, lsl #2]") I("str s4, [x5, w10, uxtw #2]") \
    I("ldr q1, [x5, x10, lsl #4]") I("str d1, [x5]") I("ldr s2, [x5, #4]") I("str s2, [x5, #12]") I("umov x3, v1.d[1]") I("umov x13, v2.d[0]")
// selects, all four, on flags still in the host and on flags stored; a conditional
// compare leaves the host's as anything, and what is behind it must load them
#define R_sel(I, T) I("cmp x17, x13") I("csel x10, x17, x13, hi") I("csinc x3, x10, x17, lt") I("csinv w13, w3, w10, eq") \
    I("csneg x3, x13, x3, vs") I("cmp w3, w17") I("ccmp x13, x17, #4, ne") I("csel x10, x3, x13, eq") \
    I("ccmp w10, #7, #2, ne") I("cset x16, cs") I("cmn x3, #5") I("ccmp x3, xzr, #8, ge") I("adc x3, x10, x16") \
    I("csetm x13, lt") I("eor x3, x3, x13") I("cmp x17, #3") I("csel x13, x13, x3, ls")
#define R_dp(I, T) I("clz x13, x17") I("lsl x3, x17, x13") I("udiv x13, x3, x17") I("sdiv w10, w3, w17") I("rbit x13, x13") \
    I("asr w3, w13, w10") I("lsr x13, x17, x3") I("ror x10, x17, x13") I("rev x3, x10") I("rev16 w13, w3") I("cls w10, w13") \
    I("rev32 x3, x3") I("movk x3, #0x55, lsl #16") I("movk w13, #7") I("add x3, x3, x10") I("dmb ish") I("rev w10, w3") I("eor x13, x13, x10")
// register 31: read as zero, written to nowhere
#define R_xzr(I, T) I("add x13, x17, #3") I("mov x3, xzr") I("sub x10, xzr, x13") I("stp x10, xzr, [x5]") I("str xzr, [x5, #24]") \
    I("ldr xzr, [x5]") I("ldp xzr, x3, [x5]") I("orr x13, xzr, x10, lsl #3") I("cmp xzr, x13") I("csinc x3, xzr, xzr, mi") \
    I("msub x10, x13, x17, xzr") I("tst x10, xzr") I("cset w16, eq") I("add x3, x3, x16")
// writeback, one register: a base forwarded from it is wrong, its value is not
#define R_wb(I, T) I("ldr x13, [x5], #8") I("add x3, x13, x17") I("str x3, [x5, #8]!") I("ldr w10, [x5, #-4]!") \
    I("strb w10, [x5], #4") I("add x5, x5, #4") I("ldr x16, [x5, #-8]!") I("ldrh w13, [x5], #2") I("sub x5, x5, #2") \
    I("str x16, [x5, #8]") I("add x3, x3, x10") I("eor x13, x13, x16")
// a word of memory counted up: three instructions, one step
#define R_rmw(I, T) I("add x13, x17, #1") I("ldr x3, [x5]") I("add x3, x3, #7") I("str x3, [x5]") I("add x13, x13, x3") \
    I("ldr w10, [x5, #8]") I("sub w10, w10, #3") I("str w10, [x5, #8]") I("eor x3, x3, x10") I("add x13, x13, x10")
// a compare that keeps its result, a mask, a load compared, each with its branch
#define R_subsb(I, T) I("add x13, x17, #1") I("subs w3, w13, #7") I("b.le 1f") TWO_WAYS(T)
#define R_andsb(I, T) I("eor x13, x17, #4") I("ands x3, x13, #6") I("b.eq 1f") TWO_WAYS(T)
#define R_tstb(I, T) I("add x13, x17, #1") I("add x3, x13, #2") I("tst x13, x3") I("b.ne 1f") TWO_WAYS(T)
#define R_ldcmpb(I, T) I("add x13, x17, #1") I("add x3, x13, #2") I("ldr x10, [x5]") I("cmp x10, x13") I("b.hs 1f") TWO_WAYS(T)

VCASE(fp64) VCASE(fp32) VCASE(fpcvt) VCASE(fpsel) VCASE(fpmem) VCASE(sel) VCASE(dp) VCASE(xzr) VCASE(wb) VCASE(rmw)
VCASE(subsb) VCASE(andsb) VCASE(tstb) VCASE(ldcmpb)
VCASE(alu64) VCASE(alu32) VCASE(ext) VCASE(flags) VCASE(mul) VCASE(const) VCASE(ldst) VCASE(ldx)
VCASE(pair) VCASE(long) VCASE(cbz) VCASE(cbnzw) VCASE(tbnz) VCASE(cmpi) VCASE(cmpr32) VCASE(bcond)
VCASE(b) VCASE(call) VCASE(br) VCASE(fwshape) VCASE(fwload) VCASE(fwstore) VCASE(fwmul) VCASE(fwflags)
VCASE(fwdeep) VCASE(fwkill) VCASE(fwdload) VCASE(fwmany) VCASE(fwdcb) VCASE(fwdcmp) VCASE(fwmiss)

static const struct {
    const char *name;
    void (*run)(void *), (*split)(void *);
    unsigned runs;  // the stitched runs its function holds
    unsigned steps; // the steps in them: its instructions, less a compare a branch takes in
    int fresh;      // mem[5] is two pages no one has touched (R_fwmiss)
} vcases[] = {
#define V(n, r, folded) {#n, n##_run, n##_split, r, (0 R_##n(I_COUNT, T_COUNT)) - folded, 0},
#define VF(n, r, folded) {#n, n##_run, n##_split, r, (0 R_##n(I_COUNT, T_COUNT)) - folded, 1},
    V(alu64, 1, 0) V(alu32, 1, 0) V(ext, 1, 0) V(flags, 1, 0) V(mul, 1, 0) V(const, 1, 0) V(ldst, 1, 0)
    V(ldx, 1, 0) V(pair, 1, 0) V(long, 1, 0) V(cbz, 1, 0) V(cbnzw, 1, 0) V(tbnz, 1, 0) V(cmpi, 1, 1)
    V(cmpr32, 1, 1) V(bcond, 1, 0) V(b, 1, 0) V(call, 2, 0) V(br, 1, 0) V(fwshape, 5, 0)
    V(fwload, 1, 0) V(fwstore, 1, 0) V(fwmul, 1, 0) V(fwflags, 1, 0) V(fwdeep, 1, 0) V(fwkill, 1, 0)
    V(fwdload, 1, 0) V(fwmany, 1, 0) V(fwdcb, 1, 0) V(fwdcmp, 1, 1) VF(fwmiss, 1, 0)
    V(fp64, 1, 0) V(fp32, 1, 0) V(fpcvt, 1, 0) V(fpsel, 1, 0) V(fpmem, 1, 0) V(sel, 1, 0) V(dp, 1, 0)
    V(xzr, 1, 0) V(wb, 1, 0) V(rmw, 1, 4) V(subsb, 1, 1) V(andsb, 1, 1) V(tstb, 1, 1) V(ldcmpb, 1, 2)
#undef V
#undef VF
};

// Inputs that take both ways out of the branch cases, and carries both ways.
static const uint64_t inputs[][3] = {
    {0, 0, 0},
    {0x0123456789abcdef, 0xfedcba9876543210, 0x5555aaaa5555aaaa},
    {0xffffffffffffffff, 1, 0x8000000000000000},
    {0x7ffffffffffffffa, 0x80, 0x7f},
    {0x00000000fffffff7, 0xffffffff00000001, 3},
    {0x000000007fffffff, 2, 0x10},
};

static int values(void) {
    int failures = 0;
    for (unsigned i = 0; i < sizeof(vcases) / sizeof(vcases[0]); i++) {
        for (unsigned in = 0; in < sizeof(inputs) / sizeof(inputs[0]); in++) {
            struct st got, want;
            memset(&got, 0, sizeof(got));
            got.a = inputs[in][0];
            got.b = inputs[in][1];
            got.c = inputs[in][2];
            for (int m = 0; m < 6; m++)
                got.mem[m] = 0x1122334455667788ull * (uint64_t) (m + 1) ^ inputs[in][0];
            want = got;
            // two fresh mappings each, touched first inside the case
            uint8_t *page_got = NULL, *page_want = NULL;
            if (vcases[i].fresh) {
                page_got = mmap(NULL, 2 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                page_want = mmap(NULL, 2 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                if (page_got == MAP_FAILED || page_want == MAP_FAILED) {
                    printf("stitch_run: %s: mmap failed\n", vcases[i].name);
                    return failures + 1;
                }
                got.mem[5] = (uint64_t) page_got;
                want.mem[5] = (uint64_t) page_want;
            }
            vcases[i].split(&want);
            if (in == 0 && stitch_checked) {
                struct made made = made_by(vcases[i].run, &got);
                if (made.pieces < vcases[i].runs || made.steps < vcases[i].steps) {
                    printf("stitch_run: %s: not stitched (%llu stitched gadgets made, of %llu steps; want %u, of %u)\n",
                           vcases[i].name, made.pieces, made.steps, vcases[i].runs, vcases[i].steps);
                    failures++;
                }
            } else {
                vcases[i].run(&got);
            }
            if (memcmp(&got, &want, sizeof(got)) != 0) {
                printf("stitch_run: %s, input %u: got  a=%#llx b=%#llx c=%#llx nzcv=%#llx p=%llu mem=%#llx,%#llx,%#llx,%#llx\n"
                       "stitch_run: %*s           want a=%#llx b=%#llx c=%#llx nzcv=%#llx p=%llu mem=%#llx,%#llx,%#llx,%#llx\n",
                       vcases[i].name, in,
                       (unsigned long long) got.a, (unsigned long long) got.b, (unsigned long long) got.c,
                       (unsigned long long) got.nzcv, (unsigned long long) got.p,
                       (unsigned long long) got.mem[0], (unsigned long long) got.mem[1],
                       (unsigned long long) got.mem[2], (unsigned long long) got.mem[3],
                       (int) strlen(vcases[i].name), "",
                       (unsigned long long) want.a, (unsigned long long) want.b, (unsigned long long) want.c,
                       (unsigned long long) want.nzcv, (unsigned long long) want.p,
                       (unsigned long long) want.mem[0], (unsigned long long) want.mem[1],
                       (unsigned long long) want.mem[2], (unsigned long long) want.mem[3]);
                failures++;
            }
            if (vcases[i].fresh) {
                if (memcmp(page_got, page_want, 2 * PG) != 0) {
                    printf("stitch_run: %s, input %u: the fresh pages differ: got %#llx, want %#llx\n",
                           vcases[i].name, in, (unsigned long long) ((uint64_t *) page_got)[1],
                           (unsigned long long) ((uint64_t *) page_want)[1]);
                    failures++;
                }
                munmap(page_got, 2 * PG);
                munmap(page_want, 2 * PG);
            }
        }
    }
    return failures;
}

// ---- faults ----------------------------------------------------------------

// What the handler saw at the fault.
static struct {
    volatile int count;
    volatile uint64_t pc, addr, x3, x5, x13;
    void *volatile page;       // made accessible before returning
    volatile uint64_t peek;    // *peek_at at the fault (0 if peek_at is NULL)
    uint64_t *volatile peek_at;
} seen;

static void on_segv(int sig, siginfo_t *si, void *ctx) {
    (void) sig;
    ucontext_t *uc = ctx;
    seen.count++;
    seen.pc = uc->uc_mcontext.pc;
    seen.addr = (uint64_t) si->si_addr;
    seen.x3 = uc->uc_mcontext.regs[3];
    seen.x5 = uc->uc_mcontext.regs[5];
    seen.x13 = uc->uc_mcontext.regs[13];
    seen.peek = seen.peek_at != NULL ? *seen.peek_at : 0;
    if (seen.count > 4 || mprotect(seen.page, PG, PROT_READ | PROT_WRITE) != 0)
        _exit(3);
}

// x17 = the good page, x5 = the page that faults; x3 and x13 start as
// sentinels. `name`_f labels the instruction that faults. After the run, x3,
// x13 and x5 go to out[]. (One pointer, loaded from inside the asm: what the
// compiler would put before it could be a run of its own.)
struct fargs { uint64_t *good, *bad, out[3]; };
#define FCASE(name, before, fault, after) \
    extern char name##_f[]; \
    static const char name##_text[] = before fault "\n" after; \
    CASEFN static void name(void *fa) { \
        __asm__ volatile("ldr x17, [%0]\n" SEP "ldr x5, [%0, #8]\n" SEP "mov x3, #0x333\n" SEP "mov x13, #0x262\n" SEP \
                         before ".globl " #name "_f\n" #name "_f: " fault "\n" after \
                         SEP "str x3, [%0, #16]\n" SEP "str x13, [%0, #24]\n" SEP "str x5, [%0, #32]\n" SEP \
                         :: "r"(fa) : "x3", "x5", "x9", "x10", "x17", "x13", "v1", "cc", "memory"); \
    }

#define ADD10 "add x13, x13, #1\n add x13, x13, #1\n add x13, x13, #1\n add x13, x13, #1\n add x13, x13, #1\n" \
    "add x13, x13, #1\n add x13, x13, #1\n add x13, x13, #1\n add x13, x13, #1\n add x13, x13, #1\n"
FCASE(f_first,  "", "ldr x13, [x5]", "add x3, x13, #1\n eor x3, x3, x17\n add x13, x3, #2\n")
FCASE(f_middle, "add x13, x17, #8\n eor x3, x13, x17\n", "ldr x3, [x5, #8]", "add x13, x13, #1\n add x3, x3, x13\n")
FCASE(f_last,   "add x13, x17, #8\n add x3, x13, #1\n", "ldr x13, [x5]", "")
FCASE(f_store,  "add x13, x13, #1\n str x13, [x17, #16]\n", "str x3, [x5, #8]", "add x3, x3, #1\n")
FCASE(f_ldp,    "add x13, x17, #0\n", "ldp x3, x10, [x5]", "add x13, x3, x10\n")
FCASE(f_ldx,    "mov x10, #2\n add x13, x17, #1\n", "ldr x3, [x5, x10, lsl #3]", "add x13, x13, x3\n")
FCASE(f_deep,   ADD10, "ldr x3, [x5]", ADD10)
FCASE(f_pre,    "add x13, x17, #1\n", "stp x3, x13, [x5, #16]!", "add x3, x5, #0\n")
// the body that faults took its base or its value from the one before it
FCASE(f_fwbase, "add x13, x5, #8\n", "ldr x3, [x13]", "add x13, x3, #1\n")
FCASE(f_fwval,  "ldr x13, [x17]\n", "str x13, [x5, #8]", "add x3, x13, #1\n")
// results made before the body that faults, read after it from further back
FCASE(f_held,   "add x13, x17, #8\n add x3, x17, #1\n", "ldr x10, [x5]", "add x13, x13, x3\n eor x3, x3, x10\n")
// loads and a store with writeback: the base has not moved at the fault
FCASE(f_ldpost, "add x13, x17, #1\n", "ldr x3, [x5], #8", "add x13, x13, x3\n")
FCASE(f_strpre, "add x13, x17, #1\n", "str x13, [x5, #8]!", "add x3, x5, #1\n")
// an FP load, between what is made and what reads it; an FP store of a value just made
FCASE(f_vld,    "add x13, x17, #8\n", "ldr d1, [x5, #8]", "umov x3, v1.d[0]\n add x13, x13, x3\n")
FCASE(f_vst,    "scvtf d1, x17\n", "str d1, [x5]", "umov x3, v1.d[0]\n add x13, x3, #0\n")

static unsigned lines(const char *text) {
    unsigned n = 0;
    for (; *text != 0; text++)
        n += *text == '\n';
    return n;
}

static int fault_case(const char *name, void (*fn)(void *), char *at, const char *text,
        uint64_t *good, uint64_t *bad, uint64_t addr_off, uint64_t *peek_at,
        uint64_t want_x3, uint64_t want_x26, uint64_t want_peek,
        uint64_t out3, uint64_t out26, uint64_t out5, int check_reached) {
    good[0] = 0xa0; good[1] = 0xa1; good[2] = 0;
    if (mprotect(bad, PG, PROT_READ | PROT_WRITE) != 0)
        return 1;
    bad[0] = 0xb0; bad[1] = 0xb1; bad[2] = 0xb2; bad[3] = 0; bad[4] = 0;
    if (mprotect(bad, PG, PROT_NONE) != 0)
        return 1;
    memset(&seen, 0, sizeof(seen));
    seen.page = bad;
    seen.peek_at = peek_at;
    struct fargs fa = {good, bad, {0, 0, 0}};
    uint64_t *out = fa.out;
    int failures = 0;
    if (!check_reached) {
        fn(&fa);
    } else {
        struct made made = made_by(fn, &fa);
        if (made.pieces < 1 || made.steps < lines(text)) {
            printf("stitch_run: fault %s: not stitched (%llu stitched gadgets made, of %llu steps; want 1, of %u)\n",
                   name, made.pieces, made.steps, lines(text));
            failures++;
        }
    }
    if (seen.count != 1 || seen.pc != (uint64_t) at || seen.addr != (uint64_t) bad + addr_off ||
            seen.x3 != want_x3 || seen.x13 != want_x26 || seen.x5 != (uint64_t) bad ||
            seen.peek != want_peek || out[0] != out3 || out[1] != out26 || out[2] != out5) {
        printf("stitch_run: fault %s: %d fault(s) at pc %#llx (want %p) addr %#llx (want %#llx), "
               "x3=%#llx (want %#llx) x13=%#llx (want %#llx) x5=%#llx (want %p) mem=%#llx (want %#llx); "
               "after: x3=%#llx (want %#llx) x13=%#llx (want %#llx) x5=%#llx (want %#llx)\n", name, seen.count,
               (unsigned long long) seen.pc, (void *) at, (unsigned long long) seen.addr,
               (unsigned long long) ((uint64_t) bad + addr_off),
               (unsigned long long) seen.x3, (unsigned long long) want_x3,
               (unsigned long long) seen.x13, (unsigned long long) want_x26,
               (unsigned long long) seen.x5, (void *) bad,
               (unsigned long long) seen.peek, (unsigned long long) want_peek,
               (unsigned long long) out[0], (unsigned long long) out3,
               (unsigned long long) out[1], (unsigned long long) out26,
               (unsigned long long) out[2], (unsigned long long) out5);
        failures++;
    }
    return failures;
}

static int faults(void) {
    uint64_t *good = mmap(NULL, 2 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (good == MAP_FAILED)
        return 1;
    uint64_t *bad = (uint64_t *) ((char *) good + PG);
    struct sigaction sa = {.sa_sigaction = on_segv, .sa_flags = SA_SIGINFO};
    sigemptyset(&sa.sa_mask);
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
    uint64_t g = (uint64_t) good, b = (uint64_t) bad;
    int failures = 0;
    // twice: the first pass translates, the second runs what was translated
    for (int pass = 0; pass < 2; pass++) {
        int r = pass == 0 && stitch_checked;
        // The first body faults: nothing after it has run.
        failures += fault_case("LD;alu;alu;alu", f_first, f_first_f, f_first_text, good, bad, 0, NULL,
                0x333, 0x262, 0, 0xb1 ^ g, (0xb1 ^ g) + 2, b, r);
        // A middle one: the two before it have committed, its own destination is untouched.
        failures += fault_case("alu;alu;LD;alu;alu", f_middle, f_middle_f, f_middle_text, good, bad, 8, NULL,
                (g + 8) ^ g, g + 8, 0, 0xb1 + g + 9, g + 9, b, r);
        // The last.
        failures += fault_case("alu;alu;LD", f_last, f_last_f, f_last_text, good, bad, 0, NULL,
                g + 9, g + 8, 0, g + 9, 0xb0, b, r);
        // A store: the store before it is in memory, the one that faults is not.
        failures += fault_case("alu;st;ST;alu", f_store, f_store_f, f_store_text, good, bad, 8, &good[2],
                0x333, 0x263, 0x263, 0x334, 0x263, b, r);
        failures += fault_case("alu;LDP;alu", f_ldp, f_ldp_f, f_ldp_text, good, bad, 0, NULL,
                0x333, g, 0, 0xb0, 0x161, b, r);
        failures += fault_case("mov;alu;LDX;alu", f_ldx, f_ldx_f, f_ldx_text, good, bad, 16, NULL,
                0x333, g + 1, 0, 0xb2, g + 1 + 0xb2, b, r);
        // Ten bodies in, ten to go.
        failures += fault_case("alu*10;LD;alu*10", f_deep, f_deep_f, f_deep_text, good, bad, 0, NULL,
                0x333, 0x26c, 0, 0xb0, 0x276, b, r);
        // A writeback that faults has not moved its base.
        failures += fault_case("alu;STP!;alu", f_pre, f_pre_f, f_pre_text, good, bad, 16, NULL,
                0x333, g + 1, 0, b + 16, g + 1, b + 16, r);
        // The body that faults forwarded its base, or its value: the one
        // before it has committed what it forwarded.
        failures += fault_case("alu;LD<-;alu", f_fwbase, f_fwbase_f, f_fwbase_text, good, bad, 8, NULL,
                0x333, b + 8, 0, 0xb1, 0xb2, b, r);
        failures += fault_case("ld;ST<-;alu", f_fwval, f_fwval_f, f_fwval_text, good, bad, 8, NULL,
                0x333, 0xa0, 0, 0xa1, 0xa0, b, r);
        // The two before it have committed what the two after it read.
        failures += fault_case("alu;alu;LD;alu<-3;alu<-3", f_held, f_held_f, f_held_text, good, bad, 0, NULL,
                g + 1, g + 8, 0, (g + 1) ^ 0xb0, 2 * g + 9, b, r);
        failures += fault_case("alu;LD post;alu", f_ldpost, f_ldpost_f, f_ldpost_text, good, bad, 0, NULL,
                0x333, g + 1, 0, 0xb0, g + 1 + 0xb0, b + 8, r);
        failures += fault_case("alu;ST pre;alu", f_strpre, f_strpre_f, f_strpre_text, good, bad, 8, NULL,
                0x333, g + 1, 0, b + 9, g + 1, b + 8, r);
        failures += fault_case("alu;VLD;umov;alu", f_vld, f_vld_f, f_vld_text, good, bad, 8, NULL,
                0x333, g + 8, 0, 0xb1, g + 8 + 0xb1, b, r);
        union { double d; uint64_t u; } fg = {.d = (double) (int64_t) g};
        failures += fault_case("cvt;VST;umov;alu", f_vst, f_vst_f, f_vst_text, good, bad, 0, NULL,
                0x333, 0x262, 0, fg.u, fg.u, b, r);
    }
    munmap(good, 2 * PG);
    return failures;
}

int main(int argc, char **argv) {
    int as_is = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--ranges") == 0)
            printf("stitch_run: cases %p %p\n", (void *) __start_stitch_cases, (void *) __stop_stitch_cases);
        else if (strcmp(argv[i], "--as-is") == 0)
            as_is = 1;
    }
    stitch_setup(as_is);
    int failures = values() + faults();
    if (stitch_restore && write_small("/proc/ish/arm64_jit_fuse", "stitch=0\n") != 0) {
        printf("stitch_run: could not turn the stitch bit back off\n");
        failures++;
    }
    if (failures != 0) {
        printf("stitch_run: FAIL failures=%d\n", failures);
        return 1;
    }
    printf("stitch_run: PASS\n");
    return 0;
}

#else

int main(void) {
    printf("stitch_run: PASS\n");
    return 0;
}

#endif
