#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "emu/cpuid.h"
#include "emu/cpu.h"
#include "emu/fpu.h"
#include "emu/fxsave.h"
#include "emu/fpenv.h"
#include "emu/memory.h"
#include "emu/tlb.h"
#include "emu/avx.h"
#include "emu/vec.h"
#include "emu/interrupt.h"
#include "emu/modrm.h"
#include "kernel/task.h"
#include "kernel/elf.h"
#include "util/sync.h"

struct amd64_rex_prefix {
    bool present;
    bool w;
    bool r;
    bool x;
    bool b;
};

struct amd64_modrm {
    bool is_reg;
    bool rex_present;
    uint8_t reg;
    uint8_t rm;
    bool has_base;
    uint8_t base;
    bool has_index;
    uint8_t index;
    uint8_t scale;
    bool rip_relative;
    int32_t disp;
};

struct fpu_env32 {
    uint32_t control;
    uint32_t status;
    uint32_t tag;
    uint32_t ip;
    uint32_t ip_selector;
    uint32_t operand;
    uint32_t operand_selector;
};

struct fpu_state32 {
    struct fpu_env32 env;
    uint8_t regs[8][10];
};

// The FXSAVE area layout and its cpu_state conversions are shared with the
// i386 engine; see emu/fxsave.h. Long mode sees sixteen XMM registers.
#define AMD64_FXSAVE_XMM_COUNT 16

#include "emu/amd64_interp/probes.inc"

// Legacy (non-VEX) encodings can only name xmm0-15 even with REX, so this
// stays at 16 even though cpu_state now carries 32 slots for EVEX.
#define AMD64_XMM_COUNT 16u

static inline qword_t amd64_cvtt_scalar_to_int(double value, bool wide) {
    if (isnan(value))
        return wide ? (qword_t) INT64_MIN : (qword_t) (uint32_t) INT32_MIN;
    if (wide) {
        if (value < -9223372036854775808.0 || value >= 9223372036854775808.0)
            return (qword_t) INT64_MIN;
        return (qword_t) (sqword_t) value;
    }
    if (value < (double) INT32_MIN || value >= 2147483648.0)
        return (qword_t) (uint32_t) INT32_MIN;
    return (qword_t) (uint32_t) (int32_t) value;
}

// CVTSD2SI/CVTSS2SI (0F 2D): like the truncating cvtt form above, but rounds to
// the nearest integer using the current rounding mode. iSH does not model the
// MXCSR rounding-control bits, so we use rint(), which honors the host FP
// rounding mode -- round-to-nearest-even, the x86/SSE default. Out-of-range and
// NaN inputs yield the "integer indefinite" value, exactly like the cvtt form.
static inline qword_t amd64_cvt_scalar_to_int(double value, bool wide) {
    if (isnan(value))
        return wide ? (qword_t) INT64_MIN : (qword_t) (uint32_t) INT32_MIN;
    double rounded = rint(value);
    if (wide) {
        if (rounded < -9223372036854775808.0 || rounded >= 9223372036854775808.0)
            return (qword_t) INT64_MIN;
        return (qword_t) (sqword_t) rounded;
    }
    if (rounded < (double) INT32_MIN || rounded >= 2147483648.0)
        return (qword_t) (uint32_t) INT32_MIN;
    return (qword_t) (uint32_t) (int32_t) rounded;
}

static inline void amd64_set_fp_compare_flags(struct cpu_state *cpu, int cmp_result, bool unordered) {
    cpu->of = 0;
    cpu->sf = 0;
    cpu->af = 0;
    cpu->af_ops = 0;
    if (unordered) {
        cpu->zf = 1;
        cpu->pf = 1;
        cpu->cf = 1;
    } else if (cmp_result < 0) {
        cpu->zf = 0;
        cpu->pf = 0;
        cpu->cf = 1;
    } else if (cmp_result == 0) {
        cpu->zf = 1;
        cpu->pf = 0;
        cpu->cf = 0;
    } else {
        cpu->zf = 0;
        cpu->pf = 0;
        cpu->cf = 0;
    }
    cpu->zf_res = cpu->sf_res = cpu->pf_res = 0;
    collapse_flags(cpu);
}

static inline bool amd64_guest_addr_ok(qword_t guest_addr, unsigned size, guest_addr_t *addr_out) {
    if (!guest_abi_range_valid(GUEST_ABI_AMD64, guest_addr, size))
        return false;
    *addr_out = guest_addr;
    return true;
}

static int amd64_bad_transfer_target(struct cpu_state *cpu, struct tlb *tlb,
        qword_t from, qword_t target, const char *kind) {
    (void) tlb;
    qword_t rsp = cpu->amd64_regs[amd64_rsp];
    printk("[amd64-jit] bad-%s-target from=%#llx target=%#llx rsp=%#llx\n",
           kind,
           (unsigned long long) from,
           (unsigned long long) target,
           (unsigned long long) rsp);
    if (getenv("ISH_TRACE_GUEST_FATAL") != NULL ||
            getenv("ISH_TRACE_AMD64_AS_STDERR") != NULL) {
        fprintf(stderr, "[amd64-jit] bad-%s-target from=%#llx target=%#llx rsp=%#llx\n",
                kind,
                (unsigned long long) from,
                (unsigned long long) target,
                (unsigned long long) rsp);
    }
    if (strcmp(kind, "ret") == 0 && rsp >= 8) {
        qword_t slot_addr = rsp - 8;
        uint8_t slot_bytes[8] = {};
        bool have_slot = amd64_mem_read_direct(slot_addr, slot_bytes, sizeof(slot_bytes));
        printk("[amd64-jit] bad-ret-target-generic slot-addr=%#llx slot=%s%02x %02x %02x %02x %02x %02x %02x %02x\n",
               (unsigned long long) slot_addr,
               have_slot ? "" : "unreadable ",
               slot_bytes[0], slot_bytes[1], slot_bytes[2], slot_bytes[3],
               slot_bytes[4], slot_bytes[5], slot_bytes[6], slot_bytes[7]);
        if (current != NULL) {
            amd64_dump_recent_suspects_for_stack_slot(current->pid, slot_addr,
                    "bad-ret-target-generic");
            amd64_dump_recent_suspects(current->pid, "bad-ret-target-generic");
        }
    }
    cpu->amd64_rip = target;
    return INT_GPF;
}

static inline int amd64_validate_transfer_target(struct cpu_state *cpu, struct tlb *tlb,
        qword_t from, qword_t target, const char *kind) {
    guest_addr_t checked_target;
    if (!amd64_guest_addr_ok(target, 1, &checked_target))
        return amd64_bad_transfer_target(cpu, tlb, from, target, kind);
    return INT_NONE;
}

static inline qword_t amd64_mask(unsigned size) {
    switch (size) {
    case 8: return 0xff;
    case 16: return 0xffff;
    case 32: return 0xffffffffu;
    case 64: return ~0ull;
    default: return 0;
    }
}

static inline qword_t amd64_sign_bit(unsigned size) {
    return 1ull << (size - 1);
}

static inline qword_t amd64_trunc(qword_t value, unsigned size) {
    return value & amd64_mask(size);
}

int64_t vdso_clock_ns(uint32_t clock); // kernel/time.c; see kernel/time.h

// VMCALL (0f 01 c1) is AOK_VCLOCK, the clock read AOK's vDSO makes
// (vdso/amd64/vdso.S): RAX names a clock and comes back as its reading in
// nanoseconds, or with bit 63 set for "make the system call" -- kernel/time.c
// vdso_clock_ns, what clock_gettime(2) computes. A user-mode VMCALL raises #UD
// on real hardware, and still does here when RAX's upper half is not zero,
// which is kept for any other call AOK's vDSO might one day make. Flags and
// every other register are left alone. Both engines run it -- the JIT through
// amd64_jit_vmcall, the interpreter directly -- so a JIT-off run keeps a
// working clock_gettime.
static int amd64_vmcall(struct cpu_state *cpu) {
    qword_t rax = cpu->amd64_regs[amd64_rax];
    if (rax >> 32 != 0)
        return INT_UNDEFINED;
    cpu->amd64_regs[amd64_rax] = (qword_t) vdso_clock_ns((uint32_t) rax);
    return INT_NONE;
}

static inline qword_t amd64_rdtsc_value(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) < 0)
        return 0;
    return (qword_t) now.tv_sec * 1000000000ull + (qword_t) now.tv_nsec;
}

static inline sqword_t amd64_sign_extend(qword_t value, unsigned size) {
    qword_t masked = amd64_trunc(value, size);
    if ((masked & amd64_sign_bit(size)) == 0)
        return (sqword_t) masked;
    return (sqword_t) (masked | ~amd64_mask(size));
}

static inline void amd64_sync_legacy_regs(struct cpu_state *cpu) {
    cpu->eax = (dword_t) cpu->amd64_regs[amd64_rax];
    cpu->ecx = (dword_t) cpu->amd64_regs[amd64_rcx];
    cpu->edx = (dword_t) cpu->amd64_regs[amd64_rdx];
    cpu->ebx = (dword_t) cpu->amd64_regs[amd64_rbx];
    cpu->esp = (dword_t) cpu->amd64_regs[amd64_rsp];
    cpu->ebp = (dword_t) cpu->amd64_regs[amd64_rbp];
    cpu->esi = (dword_t) cpu->amd64_regs[amd64_rsi];
    cpu->edi = (dword_t) cpu->amd64_regs[amd64_rdi];
    cpu->eip = (dword_t) cpu->amd64_rip;
}

static inline void amd64_trace_suspicious_rsp_write(struct cpu_state *cpu,
        qword_t old_rsp, qword_t new_rsp, unsigned size) {
    if (new_rsp >= 0x1000)
        return;
    printk("amd64 rsp write: rip=%#llx old=%#llx new=%#llx size=%u\n",
           (unsigned long long) cpu->amd64_current_insn_rip,
           (unsigned long long) old_rsp,
           (unsigned long long) new_rsp,
           size);
}

static inline qword_t amd64_reg_get(const struct cpu_state *cpu, unsigned reg, unsigned size) {
    qword_t value = cpu->amd64_regs[reg & 0xf];
    switch (size) {
    case 8: return value & 0xff;
    case 16: return value & 0xffff;
    case 32: return (uint32_t) value;
    case 64: return value;
    default: return value;
    }
}

static inline qword_t amd64_reg_get_encoded8(const struct cpu_state *cpu, unsigned reg, bool rex_present) {
    reg &= 0xf;
    if (!rex_present && reg >= 4 && reg < 8)
        return (cpu->amd64_regs[reg - 4] >> 8) & 0xff;
    return amd64_reg_get(cpu, reg, 8);
}

static inline void amd64_reg_set_encoded8(struct cpu_state *cpu, unsigned reg, bool rex_present, qword_t value) {
    reg &= 0xf;
    if (!rex_present && reg >= 4 && reg < 8) {
        unsigned base = reg - 4;
        cpu->amd64_regs[base] = (cpu->amd64_regs[base] & ~0xff00ull) | ((value & 0xff) << 8);
        return;
    }
    cpu->amd64_regs[reg] = (cpu->amd64_regs[reg] & ~0xffull) | (value & 0xff);
}

static inline void amd64_reg_set(struct cpu_state *cpu, unsigned reg, unsigned size, qword_t value) {
    reg &= 0xf;
    qword_t old_value = cpu->amd64_regs[reg];
    switch (size) {
    case 8:
        cpu->amd64_regs[reg] = (cpu->amd64_regs[reg] & ~0xffull) | (value & 0xff);
        break;
    case 16:
        cpu->amd64_regs[reg] = (cpu->amd64_regs[reg] & ~0xffffull) | (value & 0xffff);
        break;
    case 32:
        cpu->amd64_regs[reg] = (uint32_t) value;
        break;
    case 64:
        cpu->amd64_regs[reg] = value;
        break;
    default:
        break;
    }
    if (reg == amd64_rsp)
        amd64_trace_suspicious_rsp_write(cpu, old_value, cpu->amd64_regs[reg], size);
}

static inline void amd64_set_logic_flags(struct cpu_state *cpu, qword_t result, unsigned size) {
    qword_t masked = amd64_trunc(result, size);
    cpu->cf = 0;
    cpu->of = 0;
    cpu->af = 0;
    cpu->af_ops = 0;
    cpu->zf = masked == 0;
    cpu->sf = (masked & amd64_sign_bit(size)) != 0;
    cpu->pf = !__builtin_parity((unsigned) (masked & 0xff));
    cpu->zf_res = cpu->sf_res = cpu->pf_res = 0;
    collapse_flags(cpu);
}

static inline void amd64_set_add_flags(struct cpu_state *cpu, qword_t lhs, qword_t rhs, qword_t result, unsigned size) {
    qword_t mask = amd64_mask(size);
    qword_t lhs_masked = amd64_trunc(lhs, size);
    qword_t rhs_masked = amd64_trunc(rhs, size);
    qword_t res_masked = amd64_trunc(result, size);
    cpu->cf = size == 64 ? res_masked < lhs_masked : ((lhs_masked + rhs_masked) & ~mask) != 0;
    cpu->of = ((~(lhs_masked ^ rhs_masked) & (lhs_masked ^ res_masked)) & amd64_sign_bit(size)) != 0;
    cpu->af = ((lhs_masked ^ rhs_masked ^ res_masked) >> 4) & 1;
    cpu->af_ops = 0;
    cpu->zf = res_masked == 0;
    cpu->sf = (res_masked & amd64_sign_bit(size)) != 0;
    cpu->pf = !__builtin_parity((unsigned) (res_masked & 0xff));
    cpu->zf_res = cpu->sf_res = cpu->pf_res = 0;
    collapse_flags(cpu);
}

static inline void amd64_set_sub_flags(struct cpu_state *cpu, qword_t lhs, qword_t rhs, qword_t result, unsigned size) {
    qword_t lhs_masked = amd64_trunc(lhs, size);
    qword_t rhs_masked = amd64_trunc(rhs, size);
    qword_t res_masked = amd64_trunc(result, size);
    cpu->cf = lhs_masked < rhs_masked;
    cpu->of = (((lhs_masked ^ rhs_masked) & (lhs_masked ^ res_masked)) & amd64_sign_bit(size)) != 0;
    cpu->af = ((lhs_masked ^ rhs_masked ^ res_masked) >> 4) & 1;
    cpu->af_ops = 0;
    cpu->zf = res_masked == 0;
    cpu->sf = (res_masked & amd64_sign_bit(size)) != 0;
    cpu->pf = !__builtin_parity((unsigned) (res_masked & 0xff));
    cpu->zf_res = cpu->sf_res = cpu->pf_res = 0;
    collapse_flags(cpu);
}

static inline void amd64_set_adc_flags(struct cpu_state *cpu, qword_t lhs, qword_t rhs,
        unsigned carry_in, qword_t result, unsigned size) {
    qword_t mask = amd64_mask(size);
    qword_t lhs_masked = amd64_trunc(lhs, size);
    qword_t rhs_masked = amd64_trunc(rhs, size);
    qword_t res_masked = amd64_trunc(result, size);
    __uint128_t full = (__uint128_t) lhs_masked + rhs_masked + carry_in;
    cpu->cf = size == 64 ? (full >> 64) != 0 : full > mask;
    // OF/AF must use the original rhs, not rhs+carry: pre-folding the carry lets
    // it ripple past bit 3 (e.g. 0x7f+1=0x80), corrupting the bit-4 XOR (AF) and
    // the signed-overflow test (OF). AF is the true carry out of bit 3.
    cpu->of = ((~(lhs_masked ^ rhs_masked) & (lhs_masked ^ res_masked)) & amd64_sign_bit(size)) != 0;
    cpu->af = ((((lhs_masked & 0xf) + (rhs_masked & 0xf) + carry_in) >> 4) & 1);
    cpu->af_ops = 0;
    cpu->zf = res_masked == 0;
    cpu->sf = (res_masked & amd64_sign_bit(size)) != 0;
    cpu->pf = !__builtin_parity((unsigned) (res_masked & 0xff));
    cpu->zf_res = cpu->sf_res = cpu->pf_res = 0;
    collapse_flags(cpu);
}

static inline void amd64_set_sbb_flags(struct cpu_state *cpu, qword_t lhs, qword_t rhs,
        unsigned carry_in, qword_t result, unsigned size) {
    qword_t lhs_masked = amd64_trunc(lhs, size);
    qword_t rhs_masked = amd64_trunc(rhs, size);
    qword_t res_masked = amd64_trunc(result, size);
    __uint128_t subtrahend = (__uint128_t) rhs_masked + carry_in;
    cpu->cf = (__uint128_t) lhs_masked < subtrahend;
    // OF/AF use the original rhs, not rhs+carry (see amd64_set_adc_flags). AF is
    // the true borrow out of bit 3 including the incoming borrow.
    cpu->of = (((lhs_masked ^ rhs_masked) & (lhs_masked ^ res_masked)) & amd64_sign_bit(size)) != 0;
    cpu->af = ((((lhs_masked & 0xf) - (rhs_masked & 0xf) - carry_in) >> 4) & 1);
    cpu->af_ops = 0;
    cpu->zf = res_masked == 0;
    cpu->sf = (res_masked & amd64_sign_bit(size)) != 0;
    cpu->pf = !__builtin_parity((unsigned) (res_masked & 0xff));
    cpu->zf_res = cpu->sf_res = cpu->pf_res = 0;
    collapse_flags(cpu);
}

static inline void amd64_set_mul_flags(struct cpu_state *cpu, bool overflow) {
    cpu->cf = overflow;
    cpu->of = overflow;
    collapse_flags(cpu);
}

static inline void amd64_set_shift_flags(struct cpu_state *cpu, qword_t lhs, qword_t result,
        unsigned size, unsigned count, unsigned subop) {
    qword_t lhs_masked = amd64_trunc(lhs, size);
    qword_t res_masked = amd64_trunc(result, size);
    qword_t sign = amd64_sign_bit(size);
    cpu->cf = 0;
    cpu->of = 0;
    if (count != 0) {
        switch (subop) {
        case 4:
            if (count <= size)
                cpu->cf = (lhs_masked >> (size - count)) & 1;
            if (count == 1)
                cpu->of = ((res_masked & sign) != 0) ^ cpu->cf;
            break;
        case 5:
            if (count <= size)
                cpu->cf = (lhs_masked >> (count - 1)) & 1;
            if (count == 1)
                cpu->of = (lhs_masked & sign) != 0;
            break;
        case 7:
            // sar shifts in the sign bit, so once the count reaches the operand
            // width the last bit shifted out is the sign bit (not 0).
            cpu->cf = (count <= size)
                ? (lhs_masked >> (count - 1)) & 1
                : (lhs_masked >> (size - 1)) & 1;
            if (count == 1)
                cpu->of = 0;
            break;
        }
    }
    cpu->af = 0;
    cpu->af_ops = 0;
    cpu->zf = res_masked == 0;
    cpu->sf = (res_masked & sign) != 0;
    cpu->pf = !__builtin_parity((unsigned) (res_masked & 0xff));
    cpu->zf_res = cpu->sf_res = cpu->pf_res = 0;
    collapse_flags(cpu);
}

static inline void amd64_set_double_shift_flags(struct cpu_state *cpu, qword_t lhs, qword_t result,
        unsigned size, unsigned count, bool left) {
    qword_t lhs_masked = amd64_trunc(lhs, size);
    qword_t res_masked = amd64_trunc(result, size);
    qword_t sign = amd64_sign_bit(size);
    cpu->cf = 0;
    cpu->of = 0;
    if (count != 0) {
        if (left) {
            cpu->cf = (lhs_masked >> (size - count)) & 1;
            if (count == 1)
                cpu->of = ((res_masked & sign) != 0) ^ cpu->cf;
        } else {
            cpu->cf = (lhs_masked >> (count - 1)) & 1;
            if (count == 1)
                cpu->of = (lhs_masked & sign) != 0;
        }
    }
    cpu->af = 0;
    cpu->af_ops = 0;
    cpu->zf = res_masked == 0;
    cpu->sf = (res_masked & sign) != 0;
    cpu->pf = !__builtin_parity((unsigned) (res_masked & 0xff));
    cpu->zf_res = cpu->sf_res = cpu->pf_res = 0;
    collapse_flags(cpu);
}

static inline qword_t amd64_rotate_value(qword_t value, unsigned size, unsigned count, unsigned subop) {
    qword_t masked = amd64_trunc(value, size);
    unsigned effective = count % size;
    if (effective == 0)
        return masked;
    if (subop == 0) {
        return amd64_trunc((masked << effective) | (masked >> (size - effective)), size);
    } else {
        return amd64_trunc((masked >> effective) | (masked << (size - effective)), size);
    }
}

static inline void amd64_set_rotate_flags(struct cpu_state *cpu, qword_t result,
        unsigned size, unsigned count, unsigned subop) {
    // CF/OF are affected iff the count masked to 5 bits (6 for 64-bit) is
    // nonzero -- including when it is a nonzero multiple of the operand size (a
    // full rotation), where count % size is 0 but CF still takes the rotated bit.
    unsigned masked = count & (size == 64 ? 63 : 31);
    if (masked == 0)
        return;
    qword_t res = amd64_trunc(result, size);
    if (subop == 0) {
        cpu->cf = res & 1;
        if (masked == 1)
            cpu->of = cpu->cf ^ ((res >> (size - 1)) & 1);
    } else {
        cpu->cf = (res >> (size - 1)) & 1;
        // ROR OF (1-bit) = MSB ^ next-MSB of the result, not MSB ^ LSB.
        if (masked == 1)
            cpu->of = cpu->cf ^ ((res >> (size - 2)) & 1);
    }
    cpu->cf_bit = cpu->cf;
    cpu->of_bit = cpu->of;
}

static inline unsigned amd64_rotate_carry_count(unsigned size, unsigned count) {
    if (size == 8 || size == 16)
        return count % (size + 1);
    return count;
}

static inline qword_t amd64_rotate_carry_value(struct cpu_state *cpu, qword_t value,
        unsigned size, unsigned count, unsigned subop) {
    qword_t result = amd64_trunc(value, size);
    qword_t sign = amd64_sign_bit(size);
    qword_t mask = size == 64 ? ~(qword_t) 0 : (((qword_t) 1 << size) - 1);
    unsigned effective = amd64_rotate_carry_count(size, count);
    bool old_cf = cpu->cf != 0;

    for (unsigned i = 0; i < effective; i++) {
        bool new_cf;
        if (subop == 2) {
            new_cf = (result & sign) != 0;
            result = ((result << 1) & mask) | (old_cf ? 1 : 0);
        } else {
            new_cf = (result & 1) != 0;
            result = (result >> 1) | (old_cf ? sign : 0);
        }
        old_cf = new_cf;
    }

    if (effective != 0) {
        cpu->cf = old_cf ? 1 : 0;
        cpu->cf_bit = cpu->cf;
        if (effective == 1) {
            if (subop == 2)
                cpu->of = (((result & sign) != 0) ^ (cpu->cf != 0)) ? 1 : 0;
            else
                cpu->of = (((result & sign) != 0) ^
                        ((result & (sign >> 1)) != 0)) ? 1 : 0;
            cpu->of_bit = cpu->of;
        }
    }
    return result;
}

// A shift or rotate by zero changes no flag, but in its 32-bit register form
// it still writes the register, and so clears the upper half (hardware).
static inline void amd64_shift_by_zero(struct cpu_state *cpu, const struct amd64_modrm *modrm,
        unsigned size) {
    if (size == 32 && modrm->is_reg)
        amd64_reg_set(cpu, modrm->rm, 32, amd64_reg_get(cpu, modrm->rm, 32));
}

static inline bool amd64_fetch(struct cpu_state *cpu, struct tlb *tlb, void *out, unsigned size) {
    guest_addr_t addr;
    tlb->fetch_denied = false;
    if (!amd64_guest_addr_ok(cpu->amd64_rip, size, &addr)) {
        cpu->segfault_addr = cpu->amd64_rip;
        cpu->segfault_was_write = false;
        return false;
    }
    // A fetch: refused for a page without PROT_EXEC (emu/tlb.h), which the
    // fault paths below report as INT_PF_EXEC.
    if (!tlb_fetch(tlb, addr, out, size)) {
        cpu->segfault_addr = tlb->fetch_denied ? tlb->segfault_addr : addr;
        cpu->segfault_was_write = false;
        return false;
    }
    cpu->amd64_rip += size;
    return true;
}

static inline bool amd64_fetch_u8(struct cpu_state *cpu, struct tlb *tlb, byte_t *out) {
    return amd64_fetch(cpu, tlb, out, sizeof(*out));
}

static inline bool amd64_fetch_u32(struct cpu_state *cpu, struct tlb *tlb, uint32_t *out) {
    return amd64_fetch(cpu, tlb, out, sizeof(*out));
}

static inline bool amd64_fetch_u64(struct cpu_state *cpu, struct tlb *tlb, uint64_t *out) {
    return amd64_fetch(cpu, tlb, out, sizeof(*out));
}

static inline bool amd64_fetch_moffs_addr(struct cpu_state *cpu, struct tlb *tlb, qword_t *addr_out) {
    if (cpu->amd64_address_size_prefix) {
        uint32_t addr32;
        if (!amd64_fetch_u32(cpu, tlb, &addr32))
            return false;
        *addr_out = addr32;
    } else {
        uint64_t addr64;
        if (!amd64_fetch_u64(cpu, tlb, &addr64))
            return false;
        *addr_out = addr64;
    }
    return true;
}

static inline bool amd64_fetch_accum_imm(struct cpu_state *cpu, struct tlb *tlb,
        unsigned size, bool sign_extend_imm32, qword_t *value) {
    if (size == 8) {
        uint8_t imm8;
        if (!amd64_fetch(cpu, tlb, &imm8, sizeof(imm8)))
            return false;
        *value = imm8;
        return true;
    }
    if (size == 16) {
        uint16_t imm16;
        if (!amd64_fetch(cpu, tlb, &imm16, sizeof(imm16)))
            return false;
        *value = imm16;
        return true;
    }
    uint32_t imm32;
    if (!amd64_fetch_u32(cpu, tlb, &imm32))
        return false;
    *value = size == 64 && sign_extend_imm32 ? (qword_t) (sqword_t) (int32_t) imm32 : imm32;
    return true;
}

static inline bool amd64_mem_read(struct cpu_state *cpu, struct tlb *tlb, qword_t guest_addr, void *out, unsigned size) {
    guest_addr_t addr;
    if (!amd64_guest_addr_ok(guest_addr, size, &addr)) {
        cpu->segfault_addr = guest_addr;
        cpu->segfault_was_write = false;
        return false;
    }
    tlb->segfault_addr = 0;
    if (!tlb_read(tlb, addr, out, size)) {
        cpu->segfault_addr = tlb->segfault_addr != 0 ? tlb->segfault_addr : addr;
        cpu->segfault_was_write = false;
        return false;
    }
    return true;
}

static inline bool amd64_mem_write(struct cpu_state *cpu, struct tlb *tlb, qword_t guest_addr, const void *value, unsigned size) {
    guest_addr_t addr;
    if (!amd64_guest_addr_ok(guest_addr, size, &addr)) {
        cpu->segfault_addr = guest_addr;
        cpu->segfault_was_write = true;
        return false;
    }
    tlb->segfault_addr = 0;
    if (!tlb_write(tlb, addr, value, size)) {
        // Cross-page accesses can fault on a later page than the starting
        // guest address. Preserve the TLB-reported failing page so the page
        // fault handler resolves the actual missing/COW page.
        cpu->segfault_addr = tlb->segfault_addr != 0 ? tlb->segfault_addr : addr;
        cpu->segfault_was_write = true;
        return false;
    }
    // These per-write debug probes are all disabled by default. Gate each on its
    // own (cached) enable check at the call site so the common path skips them
    // entirely -- amd64_trace_as_state_write in particular is a non-inlined,
    // two-call-deep chain that otherwise ran on every guest write (~8% of an
    // amd64 string-op/memset under profiling).
    if (unlikely(amd64_cc1_trace_enabled()))
        amd64_trace_cc1_slot_write_probe(cpu, guest_addr, value, size);
    if (unlikely(amd64_as_trace_enabled()))
        amd64_trace_as_state_write(cpu, guest_addr, value, size);
    return true;
}

static inline bool amd64_mem_read_value(struct cpu_state *cpu, struct tlb *tlb,
        qword_t guest_addr, unsigned size, qword_t *value) {
    switch (size) {
    case 8: {
        uint8_t tmp;
        if (!amd64_mem_read(cpu, tlb, guest_addr, &tmp, sizeof(tmp)))
            return false;
        *value = tmp;
        return true;
    }
    case 16: {
        uint16_t tmp;
        if (!amd64_mem_read(cpu, tlb, guest_addr, &tmp, sizeof(tmp)))
            return false;
        *value = tmp;
        return true;
    }
    case 32: {
        uint32_t tmp;
        if (!amd64_mem_read(cpu, tlb, guest_addr, &tmp, sizeof(tmp)))
            return false;
        *value = tmp;
        return true;
    }
    case 64: {
        uint64_t tmp;
        if (!amd64_mem_read(cpu, tlb, guest_addr, &tmp, sizeof(tmp)))
            return false;
        *value = tmp;
        return true;
    }
    default:
        return false;
    }
}

static inline bool amd64_push(struct cpu_state *cpu, struct tlb *tlb, qword_t value) {
    qword_t old_rsp = cpu->amd64_regs[amd64_rsp];
    qword_t rsp = old_rsp - sizeof(value);
    if (!amd64_mem_write(cpu, tlb, rsp, &value, sizeof(value)))
        return false;
    cpu->amd64_regs[amd64_rsp] = rsp;
    amd64_trace_suspicious_rsp_write(cpu, old_rsp, rsp, 64);
    amd64_trace_as_stack(amd64_as_stack_push, 64, old_rsp, rsp, value);
    return true;
}

static inline bool amd64_push_size(struct cpu_state *cpu, struct tlb *tlb, unsigned size,
        qword_t value) {
    qword_t old_rsp = cpu->amd64_regs[amd64_rsp];

    switch (size) {
    case 16: {
        uint16_t tmp = (uint16_t) value;
        qword_t rsp = old_rsp - sizeof(tmp);
        if (!amd64_mem_write(cpu, tlb, rsp, &tmp, sizeof(tmp)))
            return false;
        cpu->amd64_regs[amd64_rsp] = rsp;
        amd64_trace_suspicious_rsp_write(cpu, old_rsp, rsp, size);
        amd64_trace_as_stack(amd64_as_stack_push, size, old_rsp, rsp, value);
        return true;
    }
    case 64:
        return amd64_push(cpu, tlb, value);
    default:
        return false;
    }
}

static inline bool amd64_read_rm(struct cpu_state *cpu, struct tlb *tlb,
        const struct amd64_modrm *modrm, enum amd64_seg seg_prefix, unsigned size, qword_t *value);
static inline bool amd64_write_rm(struct cpu_state *cpu, struct tlb *tlb,
        const struct amd64_modrm *modrm, enum amd64_seg seg_prefix, unsigned size, qword_t value);

// The one-operand MUL/IMUL/DIV/IDIV (F6/F7 /4-/7) on an already-read source.
// Split out of amd64_grp3_muldiv so the JIT's gadget can hand it the shapes
// its fast paths do not take (a 128-bit dividend, #DE); returns the
// interrupt to raise, INT_NONE when done.
static inline int amd64_grp3_muldiv_src(struct cpu_state *cpu, unsigned group,
        unsigned size, qword_t src) {
    switch (group) {
    case 4:
        switch (size) {
        case 8: {
            uint16_t product = (uint8_t) amd64_reg_get(cpu, amd64_rax, 8) * (uint8_t) src;
            amd64_reg_set(cpu, amd64_rax, 16, product);
            amd64_set_mul_flags(cpu, (product >> 8) != 0);
            return INT_NONE;
        }
        case 16: {
            uint32_t product = (uint16_t) amd64_reg_get(cpu, amd64_rax, 16) * (uint16_t) src;
            amd64_reg_set(cpu, amd64_rax, 16, product);
            amd64_reg_set(cpu, amd64_rdx, 16, product >> 16);
            amd64_set_mul_flags(cpu, (product >> 16) != 0);
            return INT_NONE;
        }
        case 32: {
            uint64_t product = (uint64_t) (uint32_t) amd64_reg_get(cpu, amd64_rax, 32) * (uint32_t) src;
            amd64_reg_set(cpu, amd64_rax, 32, product);
            amd64_reg_set(cpu, amd64_rdx, 32, product >> 32);
            amd64_set_mul_flags(cpu, (product >> 32) != 0);
            return INT_NONE;
        }
        case 64: {
            __uint128_t product = (__uint128_t) amd64_reg_get(cpu, amd64_rax, 64) * (__uint128_t) src;
            amd64_reg_set(cpu, amd64_rax, 64, (uint64_t) product);
            amd64_reg_set(cpu, amd64_rdx, 64, (uint64_t) (product >> 64));
            amd64_set_mul_flags(cpu, (product >> 64) != 0);
            return INT_NONE;
        }
        default:
            return INT_UNDEFINED;
        }
    case 5:
        switch (size) {
        case 8: {
            int16_t product = (int8_t) amd64_reg_get(cpu, amd64_rax, 8) * (int8_t) src;
            amd64_reg_set(cpu, amd64_rax, 16, (uint16_t) product);
            amd64_set_mul_flags(cpu, product != (int16_t) (int8_t) product);
            return INT_NONE;
        }
        case 16: {
            int32_t product = (int16_t) amd64_reg_get(cpu, amd64_rax, 16) * (int16_t) src;
            amd64_reg_set(cpu, amd64_rax, 16, (uint16_t) product);
            amd64_reg_set(cpu, amd64_rdx, 16, (uint16_t) ((uint32_t) product >> 16));
            amd64_set_mul_flags(cpu, product != (int32_t) (int16_t) product);
            return INT_NONE;
        }
        case 32: {
            int64_t product = (int64_t) (int32_t) amd64_reg_get(cpu, amd64_rax, 32) * (int32_t) src;
            amd64_reg_set(cpu, amd64_rax, 32, (uint32_t) product);
            amd64_reg_set(cpu, amd64_rdx, 32, (uint32_t) ((uint64_t) product >> 32));
            amd64_set_mul_flags(cpu, product != (int64_t) (int32_t) product);
            return INT_NONE;
        }
        case 64: {
            __int128_t product = (__int128_t) (sqword_t) amd64_reg_get(cpu, amd64_rax, 64) *
                    (__int128_t) (sqword_t) src;
            amd64_reg_set(cpu, amd64_rax, 64, (uint64_t) product);
            amd64_reg_set(cpu, amd64_rdx, 64, (uint64_t) (((__uint128_t) product) >> 64));
            amd64_set_mul_flags(cpu, product != (__int128_t) (sqword_t) (uint64_t) product);
            return INT_NONE;
        }
        default:
            return INT_UNDEFINED;
        }
    case 6:
        switch (size) {
        case 8: {
            uint8_t divisor = (uint8_t) src;
            uint16_t dividend = (uint16_t) amd64_reg_get(cpu, amd64_rax, 16);
            if (divisor == 0)
                return INT_DIV;
            uint16_t quotient = dividend / divisor;
            uint16_t remainder = dividend % divisor;
            if (quotient > 0xff)
                return INT_DIV;
            amd64_reg_set_encoded8(cpu, 0, true, quotient);
            amd64_reg_set_encoded8(cpu, 4, false, remainder);
            return INT_NONE;
        }
        case 16: {
            uint16_t divisor = (uint16_t) src;
            uint32_t dividend = ((uint32_t) amd64_reg_get(cpu, amd64_rdx, 16) << 16) |
                    (uint16_t) amd64_reg_get(cpu, amd64_rax, 16);
            if (divisor == 0)
                return INT_DIV;
            uint32_t quotient = dividend / divisor;
            uint32_t remainder = dividend % divisor;
            if (quotient > 0xffff)
                return INT_DIV;
            amd64_reg_set(cpu, amd64_rax, 16, quotient);
            amd64_reg_set(cpu, amd64_rdx, 16, remainder);
            return INT_NONE;
        }
        case 32: {
            uint32_t divisor = (uint32_t) src;
            uint64_t dividend = ((uint64_t) amd64_reg_get(cpu, amd64_rdx, 32) << 32) |
                    (uint32_t) amd64_reg_get(cpu, amd64_rax, 32);
            if (divisor == 0)
                return INT_DIV;
            uint64_t quotient = dividend / divisor;
            uint64_t remainder = dividend % divisor;
            if (quotient > 0xffffffffu)
                return INT_DIV;
            amd64_reg_set(cpu, amd64_rax, 32, quotient);
            amd64_reg_set(cpu, amd64_rdx, 32, remainder);
            return INT_NONE;
        }
        case 64: {
            uint64_t divisor = (uint64_t) src;
            __uint128_t dividend = ((__uint128_t) amd64_reg_get(cpu, amd64_rdx, 64) << 64) |
                    (__uint128_t) amd64_reg_get(cpu, amd64_rax, 64);
            if (divisor == 0)
                return INT_DIV;
            __uint128_t quotient = dividend / divisor;
            __uint128_t remainder = dividend % divisor;
            if ((quotient >> 64) != 0)
                return INT_DIV;
            amd64_reg_set(cpu, amd64_rax, 64, (uint64_t) quotient);
            amd64_reg_set(cpu, amd64_rdx, 64, (uint64_t) remainder);
            return INT_NONE;
        }
        default:
            return INT_UNDEFINED;
        }
    case 7:
        switch (size) {
        case 8: {
            int8_t divisor = (int8_t) src;
            int16_t dividend = (int16_t) amd64_reg_get(cpu, amd64_rax, 16);
            if (divisor == 0)
                return INT_DIV;
            int quotient = (int) dividend / (int) divisor;
            int remainder = (int) dividend % (int) divisor;
            if (quotient < INT8_MIN || quotient > INT8_MAX)
                return INT_DIV;
            amd64_reg_set_encoded8(cpu, 0, true, (uint8_t) quotient);
            amd64_reg_set_encoded8(cpu, 4, false, (uint8_t) remainder);
            return INT_NONE;
        }
        case 16: {
            int16_t divisor = (int16_t) src;
            int32_t dividend = ((int32_t) (int16_t) amd64_reg_get(cpu, amd64_rdx, 16) << 16) |
                    (uint16_t) amd64_reg_get(cpu, amd64_rax, 16);
            if (divisor == 0)
                return INT_DIV;
            int64_t quotient = (int64_t) dividend / (int64_t) divisor;
            int64_t remainder = (int64_t) dividend % (int64_t) divisor;
            if (quotient < INT16_MIN || quotient > INT16_MAX)
                return INT_DIV;
            amd64_reg_set(cpu, amd64_rax, 16, (uint16_t) quotient);
            amd64_reg_set(cpu, amd64_rdx, 16, (uint16_t) remainder);
            return INT_NONE;
        }
        case 32: {
            int32_t divisor = (int32_t) src;
            int64_t dividend = ((int64_t) (int32_t) amd64_reg_get(cpu, amd64_rdx, 32) << 32) |
                    (uint32_t) amd64_reg_get(cpu, amd64_rax, 32);
            if (divisor == 0)
                return INT_DIV;
            __int128_t quotient = (__int128_t) dividend / (__int128_t) divisor;
            __int128_t remainder = (__int128_t) dividend % (__int128_t) divisor;
            if (quotient < INT32_MIN || quotient > INT32_MAX)
                return INT_DIV;
            amd64_reg_set(cpu, amd64_rax, 32, (uint32_t) quotient);
            amd64_reg_set(cpu, amd64_rdx, 32, (uint32_t) remainder);
            return INT_NONE;
        }
        case 64: {
            int64_t divisor = (int64_t) src;
            __int128_t dividend = ((__int128_t) (int64_t) amd64_reg_get(cpu, amd64_rdx, 64) << 64) |
                    (__uint128_t) amd64_reg_get(cpu, amd64_rax, 64);
            if (divisor == 0)
                return INT_DIV;
            if (divisor == -1 && (__uint128_t) dividend == ((__uint128_t) 1 << 127))
                return INT_DIV;
            __int128_t quotient = dividend / divisor;
            __int128_t remainder = dividend % divisor;
            if (quotient < INT64_MIN || quotient > INT64_MAX)
                return INT_DIV;
            amd64_reg_set(cpu, amd64_rax, 64, (uint64_t) quotient);
            amd64_reg_set(cpu, amd64_rdx, 64, (uint64_t) remainder);
            return INT_NONE;
        }
        default:
            return INT_UNDEFINED;
        }
    default:
        return INT_UNDEFINED;
    }
}

// Returns the raw interrupt code: INT_NONE (-1) when done, else the interrupt
// to raise. INT_DIV is vector 0, so "nonzero means fault" -- the convention the
// atomic helpers use, where only INT_PF can come back -- does not work here.
static inline int amd64_grp3_muldiv(struct cpu_state *cpu, struct tlb *tlb,
        const struct amd64_modrm *modrm, enum amd64_seg seg_prefix, unsigned size) {
    qword_t src;
    if (!amd64_read_rm(cpu, tlb, modrm, seg_prefix, size, &src))
        return INT_PF;

    switch (modrm->reg) {
    case 2: {
        qword_t result = amd64_trunc(~src, size);
        if (!amd64_write_rm(cpu, tlb, modrm, seg_prefix, size, result))
            return INT_PF;
        return INT_NONE;
    }
    case 3: {
        qword_t result = amd64_trunc(0 - src, size);
        if (!amd64_write_rm(cpu, tlb, modrm, seg_prefix, size, result))
            return INT_PF;
        amd64_set_sub_flags(cpu, 0, src, result, size);
        return INT_NONE;
    }
    default:
        return amd64_grp3_muldiv_src(cpu, modrm->reg, size, src);
    }
}

// The EFLAGS bits a user-mode POPF may change: the arithmetic flags, DF, and
// AC and ID above them. TF, IF and IOPL are left alone, as before. AC and ID
// are what a CPU probe toggles to tell a 386 and a 486 from a CPUID-capable
// part -- HotSpot does exactly that before it will read CPUID, and with both
// masked off it decided it was on a 386 and refused to start ("Unknown x64
// processor: SSE2 not supported"). A 16-bit POPF only reaches the low word.
static inline void amd64_popf_apply(struct cpu_state *cpu, qword_t value, unsigned pop_size) {
    dword_t writable = 0xcd5u | (pop_size == 16 ? 0 : (1u << 18) | (1u << 21));
    cpu->eflags = (cpu->eflags & ~writable) | ((dword_t) value & writable);
    expand_flags(cpu);
}

static inline bool amd64_pop_size(struct cpu_state *cpu, struct tlb *tlb, unsigned size, qword_t *value) {
    qword_t rsp = cpu->amd64_regs[amd64_rsp];
    switch (size) {
    case 16: {
        uint16_t tmp;
        if (!amd64_mem_read(cpu, tlb, rsp, &tmp, sizeof(tmp)))
            return false;
        *value = tmp;
        cpu->amd64_regs[amd64_rsp] = rsp + sizeof(tmp);
        amd64_trace_suspicious_rsp_write(cpu, rsp, cpu->amd64_regs[amd64_rsp], size);
        amd64_trace_as_stack(amd64_as_stack_pop, size, rsp, cpu->amd64_regs[amd64_rsp], *value);
        return true;
    }
    case 64: {
        uint64_t tmp;
        if (!amd64_mem_read(cpu, tlb, rsp, &tmp, sizeof(tmp)))
            return false;
        *value = tmp;
        cpu->amd64_regs[amd64_rsp] = rsp + sizeof(tmp);
        amd64_trace_suspicious_rsp_write(cpu, rsp, cpu->amd64_regs[amd64_rsp], size);
        amd64_trace_as_stack(amd64_as_stack_pop, size, rsp, cpu->amd64_regs[amd64_rsp], *value);
        return true;
    }
    default:
        return false;
    }
}

static inline bool amd64_pop(struct cpu_state *cpu, struct tlb *tlb, qword_t *value) {
    return amd64_pop_size(cpu, tlb, 64, value);
}

static inline qword_t amd64_effective_addr(struct cpu_state *cpu, const struct amd64_modrm *modrm,
        enum amd64_seg seg_prefix);

static inline qword_t amd64_bt_mem_addr(qword_t addr, unsigned size, qword_t bit_index,
        bool stride_memory, bool signed_index, qword_t *bit_out) {
    qword_t truncated_index = amd64_trunc(bit_index, size);
    *bit_out = truncated_index & (size - 1);
    if (!stride_memory)
        return addr;

    sqword_t scaled_index = signed_index
            ? amd64_sign_extend(bit_index, size)
            : (sqword_t) truncated_index;
    sqword_t element_index = scaled_index >> __builtin_ctz(size);
    return addr + (qword_t) (element_index * (sqword_t) (size / 8));
}

static inline bool amd64_read_bt_operand(struct cpu_state *cpu, struct tlb *tlb,
        const struct amd64_modrm *modrm, enum amd64_seg seg_prefix, unsigned size, qword_t bit_index,
        bool stride_memory, bool signed_index, qword_t *value, qword_t *addr_out, qword_t *bit_out) {
    if (modrm->is_reg) {
        *addr_out = 0;
        *bit_out = bit_index & (size - 1);
        return amd64_read_rm(cpu, tlb, modrm, seg_prefix, size, value);
    }

    qword_t addr = amd64_bt_mem_addr(amd64_effective_addr(cpu, modrm, seg_prefix),
            size, bit_index, stride_memory, signed_index, bit_out);
    *addr_out = addr;
    switch (size) {
    case 16: {
        uint16_t tmp;
        if (!amd64_mem_read(cpu, tlb, addr, &tmp, sizeof(tmp)))
            return false;
        *value = tmp;
        return true;
    }
    case 32: {
        uint32_t tmp;
        if (!amd64_mem_read(cpu, tlb, addr, &tmp, sizeof(tmp)))
            return false;
        *value = tmp;
        return true;
    }
    case 64: {
        uint64_t tmp;
        if (!amd64_mem_read(cpu, tlb, addr, &tmp, sizeof(tmp)))
            return false;
        *value = tmp;
        return true;
    }
    default:
        return false;
    }
}

static inline bool amd64_write_bt_operand(struct cpu_state *cpu, struct tlb *tlb,
        const struct amd64_modrm *modrm, enum amd64_seg seg_prefix, unsigned size, qword_t addr,
        qword_t value) {
    if (modrm->is_reg)
        return amd64_write_rm(cpu, tlb, modrm, seg_prefix, size, value);

    switch (size) {
    case 16: {
        uint16_t tmp = (uint16_t) value;
        return amd64_mem_write(cpu, tlb, addr, &tmp, sizeof(tmp));
    }
    case 32: {
        uint32_t tmp = (uint32_t) value;
        return amd64_mem_write(cpu, tlb, addr, &tmp, sizeof(tmp));
    }
    case 64: {
        uint64_t tmp = (uint64_t) value;
        return amd64_mem_write(cpu, tlb, addr, &tmp, sizeof(tmp));
    }
    default:
        return false;
    }
}

static inline bool amd64_decode_modrm(struct cpu_state *cpu, struct tlb *tlb,
        struct amd64_rex_prefix rex, struct amd64_modrm *modrm) {
    byte_t modrm_byte;
    if (!amd64_fetch_u8(cpu, tlb, &modrm_byte))
        return false;

    unsigned mod = MOD(modrm_byte);
    modrm->rex_present = rex.present;
    modrm->reg = REG(modrm_byte) | (rex.r ? 8 : 0);
    modrm->rm = RM(modrm_byte) | (rex.b ? 8 : 0);
    modrm->is_reg = mod == 3;
    modrm->has_base = false;
    modrm->has_index = false;
    modrm->rip_relative = false;
    modrm->disp = 0;
    modrm->scale = 0;

    if (modrm->is_reg)
        return true;

    if (cpu->amd64_address_size_prefix) {
        unsigned rm_low = RM(modrm_byte);
        if (rm_low == 4) {
            byte_t sib;
            if (!amd64_fetch_u8(cpu, tlb, &sib))
                return false;
            unsigned base_low = RM(sib);
            unsigned index_low = REG(sib);
            modrm->scale = MOD(sib);
            if (index_low != 4 || rex.x) {
                modrm->has_index = true;
                modrm->index = index_low | (rex.x ? 8 : 0);
            }
            // mod=00 with base=101 means no base + disp32, regardless of REX.B.
            if (mod == 0 && base_low == 5) {
                modrm->has_base = false;
            } else {
                modrm->has_base = true;
                modrm->base = base_low | (rex.b ? 8 : 0);
            }
        } else if (mod == 0 && rm_low == 5 && !rex.b) {
            modrm->has_base = false;
        } else {
            modrm->has_base = true;
            modrm->base = modrm->rm;
        }

        if (mod == 1) {
            int8_t disp8;
            if (!amd64_fetch(cpu, tlb, &disp8, sizeof(disp8)))
                return false;
            modrm->disp = disp8;
        } else if (mod == 2 || (mod == 0 && !modrm->has_base)) {
            int32_t disp32;
            if (!amd64_fetch(cpu, tlb, &disp32, sizeof(disp32)))
                return false;
            modrm->disp = disp32;
        }
        return true;
    }

    unsigned rm_low = RM(modrm_byte);
    if (rm_low == 4) {
        byte_t sib;
        if (!amd64_fetch_u8(cpu, tlb, &sib))
            return false;
        unsigned base_low = RM(sib);
        unsigned index_low = REG(sib);
        modrm->scale = MOD(sib);
        // In 64-bit mode, SIB index 100 means "no index" only when REX.X is clear.
        if (index_low != 4 || rex.x) {
            modrm->has_index = true;
            modrm->index = index_low | (rex.x ? 8 : 0);
        }
        // mod=00 with base=101 means no base + disp32, regardless of REX.B
        // (r13 as a base requires mod=01/10).
        if (mod == 0 && base_low == 5) {
            modrm->has_base = false;
        } else {
            modrm->has_base = true;
            modrm->base = base_low | (rex.b ? 8 : 0);
        }
    } else if (mod == 0 && rm_low == 5) {
        modrm->rip_relative = true;
    } else {
        modrm->has_base = true;
        modrm->base = modrm->rm;
    }

    if (mod == 1) {
        int8_t disp8;
        if (!amd64_fetch(cpu, tlb, &disp8, sizeof(disp8)))
            return false;
        modrm->disp = disp8;
    } else if (mod == 2 || (mod == 0 && (rm_low == 5 || (rm_low == 4 && !modrm->has_base)))) {
        int32_t disp32;
        if (!amd64_fetch(cpu, tlb, &disp32, sizeof(disp32)))
            return false;
        modrm->disp = disp32;
    }
    return true;
}

static inline qword_t amd64_effective_addr(struct cpu_state *cpu, const struct amd64_modrm *modrm, enum amd64_seg seg_prefix) {
    if (cpu->amd64_address_size_prefix) {
        uint32_t addr32 = (uint32_t) modrm->disp;
        if (modrm->has_base)
            addr32 += (uint32_t) cpu->amd64_regs[modrm->base];
        if (modrm->has_index)
            addr32 += (uint32_t) cpu->amd64_regs[modrm->index] << modrm->scale;
        qword_t addr = addr32;
        addr += amd64_seg_base(cpu, seg_prefix);
        return addr;
    }

    qword_t addr = (sqword_t) modrm->disp;
    if (modrm->rip_relative)
        addr += cpu->amd64_rip;
    if (modrm->has_base)
        addr += cpu->amd64_regs[modrm->base];
    if (modrm->has_index)
        addr += cpu->amd64_regs[modrm->index] << modrm->scale;
    addr += amd64_seg_base(cpu, seg_prefix);
    return addr;
}

static inline bool amd64_read_rm(struct cpu_state *cpu, struct tlb *tlb,
        const struct amd64_modrm *modrm, enum amd64_seg seg_prefix, unsigned size, qword_t *value) {
    if (modrm->is_reg) {
        *value = size == 8 ? amd64_reg_get_encoded8(cpu, modrm->rm, modrm->rex_present) : amd64_reg_get(cpu, modrm->rm, size);
        return true;
    }

    qword_t addr = amd64_effective_addr(cpu, modrm, seg_prefix);
    switch (size) {
    case 8: {
        uint8_t tmp;
        if (!amd64_mem_read(cpu, tlb, addr, &tmp, sizeof(tmp)))
            return false;
        *value = tmp;
        return true;
    }
    case 16: {
        uint16_t tmp;
        if (!amd64_mem_read(cpu, tlb, addr, &tmp, sizeof(tmp)))
            return false;
        *value = tmp;
        return true;
    }
    case 32: {
        uint32_t tmp;
        if (!amd64_mem_read(cpu, tlb, addr, &tmp, sizeof(tmp)))
            return false;
        *value = tmp;
        return true;
    }
    case 64: {
        uint64_t tmp;
        if (!amd64_mem_read(cpu, tlb, addr, &tmp, sizeof(tmp)))
            return false;
        *value = tmp;
        return true;
    }
    default:
        return false;
    }
}

static inline bool amd64_read_xmm_rm(struct cpu_state *cpu, struct tlb *tlb,
        const struct amd64_modrm *modrm, enum amd64_seg seg_prefix, union xmm_reg *value) {
    if (modrm->reg >= AMD64_XMM_COUNT)
        return false;
    if (modrm->is_reg) {
        if (modrm->rm >= AMD64_XMM_COUNT)
            return false;
        *value = cpu->xmm[modrm->rm];
        return true;
    }
    qword_t addr = amd64_effective_addr(cpu, modrm, seg_prefix);
    return amd64_mem_read(cpu, tlb, addr, value, sizeof(*value));
}

static inline bool amd64_write_xmm_rm(struct cpu_state *cpu, struct tlb *tlb,
        const struct amd64_modrm *modrm, enum amd64_seg seg_prefix, const union xmm_reg *value) {
    if (modrm->reg >= AMD64_XMM_COUNT)
        return false;
    if (modrm->is_reg) {
        if (modrm->rm >= AMD64_XMM_COUNT)
            return false;
        cpu->xmm[modrm->rm] = *value;
        return true;
    }
    qword_t addr = amd64_effective_addr(cpu, modrm, seg_prefix);
    return amd64_mem_write(cpu, tlb, addr, value, sizeof(*value));
}

static inline bool amd64_write_rm(struct cpu_state *cpu, struct tlb *tlb,
        const struct amd64_modrm *modrm, enum amd64_seg seg_prefix, unsigned size, qword_t value) {
    if (modrm->is_reg) {
        if (size == 8)
            amd64_reg_set_encoded8(cpu, modrm->rm, modrm->rex_present, value);
        else
            amd64_reg_set(cpu, modrm->rm, size, value);
        return true;
    }

    qword_t addr = amd64_effective_addr(cpu, modrm, seg_prefix);
    switch (size) {
    case 8: {
        uint8_t tmp = value;
        return amd64_mem_write(cpu, tlb, addr, &tmp, sizeof(tmp));
    }
    case 16: {
        uint16_t tmp = value;
        return amd64_mem_write(cpu, tlb, addr, &tmp, sizeof(tmp));
    }
    case 32: {
        uint32_t tmp = value;
        return amd64_mem_write(cpu, tlb, addr, &tmp, sizeof(tmp));
    }
    case 64: {
        uint64_t tmp = value;
        return amd64_mem_write(cpu, tlb, addr, &tmp, sizeof(tmp));
    }
    default:
        return false;
    }
}

// ---- LOCK-prefixed memory operands ----------------------------------------
//
// These wrap the host-atomic primitives in emu/tlb.c (x86_atomic_*) with the
// two things the amd64 guest adds on top of a raw guest address: the canonical
// address check, and the sizes-in-bits convention the interpreter uses
// everywhere else.
//
// Before build 553 every locked instruction on an amd64 guest was interpreted
// as a plain read/compute/write serialised on the global `atomic_l_lock` --
// which does not interlock with a host atomic (the kernel does those on guest
// memory; FUTEX_WAKE_OP is the live case) -- and the whole `<alu> [mem], reg`
// family did not even take that lock, so it lost updates against other guest
// threads. See the comment over x86_atomic_rmw in emu/tlb.c.
//
// Every one of these returns false with cpu->segfault_addr/was_write set on a
// fault, matching amd64_read_rm/amd64_write_rm.

static bool amd64_atomic_addr_ok(struct cpu_state *cpu, struct tlb *tlb,
        qword_t guest_addr, unsigned size, guest_addr_t *addr_out) {
    if (!amd64_guest_addr_ok(guest_addr, size / 8, addr_out)) {
        cpu->segfault_addr = guest_addr;
        cpu->segfault_was_write = true;
        return false;
    }
    tlb->segfault_addr = 0;
    return true;
}

// A fault out of the atomic helpers reports tlb->segfault_addr, which is 0
// when the failure was not a TLB miss on this exact address; fall back to the
// operand address so the page-fault handler has something to resolve.
static bool amd64_atomic_faulted(struct cpu_state *cpu, guest_addr_t addr) {
    if (cpu->segfault_addr == 0)
        cpu->segfault_addr = addr;
    return false;
}

// alu_op is the x86 /r group index, which is also (opcode >> 3) & 7 for the
// 00-3B one-byte forms: 0 add, 1 or, 2 adc, 3 sbb, 4 and, 5 sub, 6 xor.
// (7 is cmp, which writes nothing and so is never locked -- #UD.)
struct amd64_alu_atomic_ctx {
    unsigned alu_op;
    qword_t rhs;
    unsigned size;
    unsigned carry_in;
};

// Pure, as x86_atomic_rmw requires: the aligned path re-runs it per CAS retry.
static qword_t amd64_alu_atomic_fn(qword_t old, void *ctxp) {
    const struct amd64_alu_atomic_ctx *c = ctxp;
    switch (c->alu_op) {
    case 0: return amd64_trunc(old + c->rhs, c->size);
    case 1: return amd64_trunc(old | c->rhs, c->size);
    case 2: return amd64_trunc(old + c->rhs + c->carry_in, c->size);
    case 3: return amd64_trunc(old - c->rhs - c->carry_in, c->size);
    case 4: return amd64_trunc(old & c->rhs, c->size);
    case 5: return amd64_trunc(old - c->rhs, c->size);
    default: return amd64_trunc(old ^ c->rhs, c->size);
    }
}

static void amd64_set_alu_flags(struct cpu_state *cpu, unsigned alu_op,
        qword_t lhs, qword_t rhs, unsigned carry_in, qword_t result, unsigned size) {
    switch (alu_op) {
    case 0: amd64_set_add_flags(cpu, lhs, rhs, result, size); break;
    case 2: amd64_set_adc_flags(cpu, lhs, rhs, carry_in, result, size); break;
    case 3: amd64_set_sbb_flags(cpu, lhs, rhs, carry_in, result, size); break;
    case 5: amd64_set_sub_flags(cpu, lhs, rhs, result, size); break;
    default: amd64_set_logic_flags(cpu, result, size); break; /* or/and/xor */
    }
}

// LOCK <alu> [addr], rhs. Sets the flags itself, since every caller wants
// exactly this and the old/new pair is otherwise only useful for that.
static bool amd64_locked_alu(struct cpu_state *cpu, struct tlb *tlb,
        qword_t guest_addr, unsigned size, unsigned alu_op, qword_t rhs) {
    guest_addr_t addr;
    if (!amd64_atomic_addr_ok(cpu, tlb, guest_addr, size, &addr))
        return false;
    struct amd64_alu_atomic_ctx ctx = {
        .alu_op = alu_op, .rhs = rhs, .size = size, .carry_in = cpu->cf,
    };
    qword_t old = 0, neu = 0;
    if (x86_atomic_rmw(cpu, tlb, addr, size / 8, amd64_alu_atomic_fn, &ctx,
                &old, &neu) != 0)
        return amd64_atomic_faulted(cpu, addr);
    amd64_set_alu_flags(cpu, alu_op, old, rhs, ctx.carry_in, neu, size);
    return true;
}

// ---------------------------------------------------------------------------
// Exported for the JIT's native atomic gadgets. Their aligned fast path is an
// ldaxr/stlxr loop in assembly; a MISALIGNED locked access (legal on x86, if
// slow) cannot use exclusives and comes here instead, which is exactly the
// path the interpreter takes for it -- x86_atomic_rmw's global-mutex branch --
// so the two engines stay atomic with respect to each other. Returns 0, or an
// interrupt to raise.
// ---------------------------------------------------------------------------
static bool amd64_locked_xchg(struct cpu_state *cpu, struct tlb *tlb,
        qword_t guest_addr, unsigned size, qword_t value, qword_t *old_out);
static bool amd64_locked_cmpxchg(struct cpu_state *cpu, struct tlb *tlb,
        qword_t guest_addr, unsigned size, qword_t expected, qword_t desired,
        qword_t *old_out, bool *swapped_out);

// LOCK INC / LOCK DEC [addr]. INC and DEC set every arithmetic flag EXCEPT
// CF, which they preserve -- the caller-visible reason this is not just
// amd64_locked_alu with rhs = 1.
static qword_t amd64_inc_atomic_fn(qword_t old, void *ctxp) {
    const struct amd64_alu_atomic_ctx *c = ctxp;
    return amd64_trunc(c->alu_op ? old - 1 : old + 1, c->size);
}

static bool amd64_locked_incdec(struct cpu_state *cpu, struct tlb *tlb,
        qword_t guest_addr, unsigned size, bool is_inc) {
    guest_addr_t addr;
    if (!amd64_atomic_addr_ok(cpu, tlb, guest_addr, size, &addr))
        return false;
    bool saved_cf = cpu->cf;
    struct amd64_alu_atomic_ctx ctx = { .alu_op = is_inc ? 0 : 1, .size = size };
    qword_t old = 0, neu = 0;
    if (x86_atomic_rmw(cpu, tlb, addr, size / 8, amd64_inc_atomic_fn, &ctx,
                &old, &neu) != 0)
        return amd64_atomic_faulted(cpu, addr);
    if (is_inc)
        amd64_set_add_flags(cpu, old, 1, neu, size);
    else
        amd64_set_sub_flags(cpu, old, 1, neu, size);
    cpu->cf = saved_cf;
    collapse_flags(cpu);
    return true;
}

// XCHG reg, [addr] -- implicitly locked on x86, prefix or not.
static bool amd64_locked_xchg(struct cpu_state *cpu, struct tlb *tlb,
        qword_t guest_addr, unsigned size, qword_t value, qword_t *old_out) {
    guest_addr_t addr;
    if (!amd64_atomic_addr_ok(cpu, tlb, guest_addr, size, &addr))
        return false;
    if (x86_atomic_xchg(cpu, tlb, addr, size / 8, value, old_out) != 0)
        return amd64_atomic_faulted(cpu, addr);
    return true;
}

// LOCK XADD reg, [addr]: [addr] += reg, reg = old [addr].
static bool amd64_locked_xadd(struct cpu_state *cpu, struct tlb *tlb,
        qword_t guest_addr, unsigned size, qword_t rhs,
        qword_t *old_out, qword_t *new_out) {
    guest_addr_t addr;
    if (!amd64_atomic_addr_ok(cpu, tlb, guest_addr, size, &addr))
        return false;
    struct amd64_alu_atomic_ctx ctx = { .alu_op = 0, .rhs = rhs, .size = size };
    if (x86_atomic_rmw(cpu, tlb, addr, size / 8, amd64_alu_atomic_fn, &ctx,
                old_out, new_out) != 0)
        return amd64_atomic_faulted(cpu, addr);
    return true;
}

// LOCK CMPXCHG reg, [addr].
static bool amd64_locked_cmpxchg(struct cpu_state *cpu, struct tlb *tlb,
        qword_t guest_addr, unsigned size, qword_t expected, qword_t desired,
        qword_t *old_out, bool *swapped) {
    guest_addr_t addr;
    if (!amd64_atomic_addr_ok(cpu, tlb, guest_addr, size, &addr))
        return false;
    if (x86_atomic_cas(cpu, tlb, addr, size / 8, expected, desired,
                old_out, swapped) != 0)
        return amd64_atomic_faulted(cpu, addr);
    return true;
}

// LOCK NEG / LOCK NOT [addr] (F7 /3, /2). NOT touches no flags; NEG is
// 0 - operand, with the full sub flag rule.
static qword_t amd64_negnot_atomic_fn(qword_t old, void *ctxp) {
    const struct amd64_alu_atomic_ctx *c = ctxp;
    return amd64_trunc(c->alu_op ? 0 - old : ~old, c->size);
}

static bool amd64_locked_negnot(struct cpu_state *cpu, struct tlb *tlb,
        qword_t guest_addr, unsigned size, bool is_neg,
        qword_t *old_out, qword_t *new_out) {
    guest_addr_t addr;
    if (!amd64_atomic_addr_ok(cpu, tlb, guest_addr, size, &addr))
        return false;
    struct amd64_alu_atomic_ctx ctx = { .alu_op = is_neg ? 1 : 0, .size = size };
    if (x86_atomic_rmw(cpu, tlb, addr, size / 8, amd64_negnot_atomic_fn, &ctx,
                old_out, new_out) != 0)
        return amd64_atomic_faulted(cpu, addr);
    return true;
}

// LOCK BTS / BTR / BTC on a memory operand. Expressed as OR / AND-NOT / XOR of
// a one-bit mask, but it cannot go through amd64_locked_alu: the bit-test
// instructions set CF from the old bit and touch NOTHING else, where the ALU
// forms set the whole logic flag group. Returns the pre-image so the caller
// can extract CF. op: 0 = BTS (set), 1 = BTR (reset), 2 = BTC (complement).
static qword_t amd64_bitop_atomic_fn(qword_t old, void *ctxp) {
    const struct amd64_alu_atomic_ctx *c = ctxp;
    switch (c->alu_op) {
    case 0: return amd64_trunc(old | c->rhs, c->size);
    case 1: return amd64_trunc(old & ~c->rhs, c->size);
    default: return amd64_trunc(old ^ c->rhs, c->size);
    }
}

static bool amd64_locked_bitop(struct cpu_state *cpu, struct tlb *tlb,
        qword_t guest_addr, unsigned size, unsigned op, qword_t mask,
        qword_t *old_out) {
    guest_addr_t addr;
    if (!amd64_atomic_addr_ok(cpu, tlb, guest_addr, size, &addr))
        return false;
    struct amd64_alu_atomic_ctx ctx = { .alu_op = op, .rhs = mask, .size = size };
    qword_t neu = 0;
    if (x86_atomic_rmw(cpu, tlb, addr, size / 8, amd64_bitop_atomic_fn, &ctx,
                old_out, &neu) != 0)
        return amd64_atomic_faulted(cpu, addr);
    return true;
}

#include "emu/amd64_interp/vex.inc"

static void amd64_fill_fxsave_area(struct cpu_state *cpu, struct fxsave_area *area) {
    fxsave_fill(cpu, area, AMD64_FXSAVE_XMM_COUNT);
}

static void amd64_restore_fxsave_area(struct cpu_state *cpu, const struct fxsave_area *area) {
    fxsave_restore(cpu, area, AMD64_FXSAVE_XMM_COUNT);
}

static inline int amd64_fxsave_op(struct cpu_state *cpu, struct tlb *tlb,
        const struct amd64_modrm *modrm, enum amd64_seg seg_prefix, qword_t saved_rip) {
    struct fxsave_area area;
    qword_t addr;

    if (modrm->is_reg) {
        // Register-form 0F AE: /5 LFENCE, /6 MFENCE, /7 SFENCE. The interpreter
        // runs each guest thread's instructions in order, but other guest
        // threads are host pthreads sharing this address space, so emit a host
        // full barrier to make the ordering visible to them. (Go's cputicks
        // uses 'mfence; lfence; rdtsc' when rdtscp isn't advertised.)
        if (modrm->reg >= 5 && modrm->reg <= 7) {
            __atomic_thread_fence(__ATOMIC_SEQ_CST);
            return INT_NONE;
        }
        return INT_UNDEFINED;
    }
    addr = amd64_effective_addr(cpu, modrm, seg_prefix);

    // /2 LDMXCSR, /3 STMXCSR: 32-bit MXCSR, no alignment requirement. The
    // rounding mode goes onto the host FPU as it is written, and the flags the
    // host raised are gathered into it as it is read (emu/fpenv.c).
    if (modrm->reg == 2 || modrm->reg == 3) {
        dword_t mxcsr;
        if (modrm->reg == 2) {
            if (!amd64_mem_read(cpu, tlb, addr, &mxcsr, sizeof(mxcsr))) {
                cpu->amd64_rip = saved_rip;
                return INT_PF;
            }
            cpu->mxcsr = mxcsr & 0xffff;
            fpenv_amd64_load_mxcsr(cpu);
        } else {
            fpenv_x86_sync_mxcsr(cpu);
            mxcsr = cpu->mxcsr;
            if (!amd64_mem_write(cpu, tlb, addr, &mxcsr, sizeof(mxcsr))) {
                cpu->amd64_rip = saved_rip;
                return INT_PF;
            }
        }
        return INT_NONE;
    }

    // /7 with a memory operand is CLFLUSH (and, with a 66 prefix, CLFLUSHOPT).
    // There is one coherent view of guest memory here, so there is no cache
    // line to write back and the correct emulation is to do nothing. Missing
    // it entirely meant SIGILL, which is a real crash for anything that emits
    // the instruction -- the i386 engine reaches the same conclusion in
    // emu/decode.h's 0f ae group.
    if (modrm->reg == 7)
        return INT_NONE;

    if (modrm->reg != 0 && modrm->reg != 1)
        return INT_UNDEFINED;

    if ((addr & 0xf) != 0) {
        cpu->amd64_rip = saved_rip;
        cpu->segfault_addr = addr;
        return INT_GPF;
    }

    if (modrm->reg == 0) {
        fpenv_x86_sync_mxcsr(cpu);
        amd64_fill_fxsave_area(cpu, &area);
        if (!amd64_mem_write(cpu, tlb, addr, &area, sizeof(area))) {
            cpu->amd64_rip = saved_rip;
            return INT_PF;
        }
    } else {
        if (!amd64_mem_read(cpu, tlb, addr, &area, sizeof(area))) {
            cpu->amd64_rip = saved_rip;
            return INT_PF;
        }
        amd64_restore_fxsave_area(cpu, &area);
        cpu->mxcsr &= 0xffff;
        fpenv_amd64_load_mxcsr(cpu);
    }

    return INT_NONE;
}

// Hoisted: the shared per-instruction helpers below take a rep_mode, and they
// have to sit above their interpreter callers.
enum amd64_rep_mode {
    AMD64_REP_NONE,
    AMD64_REPZ,
    AMD64_REPNZ,
};

// SSE3 horizontal add/sub and alternating add-sub (0F 7C / 7D / D0), shared by
// the interpreter's arm and the JIT bridge. F2 selects the *ps forms, 66 the
// *pd forms, and any other prefix combination is #UD.
static int amd64_sse3_haddsub(struct cpu_state *cpu, struct tlb *tlb,
        const struct amd64_modrm *modrm, enum amd64_seg seg_prefix,
        bool operand_size_prefix, enum amd64_rep_mode rep_mode, byte_t op2) {
    union xmm_reg src_xmm;
    bool is_ps = (rep_mode == AMD64_REPNZ && !operand_size_prefix);
    bool is_pd = (rep_mode == AMD64_REP_NONE && operand_size_prefix);
    if (!is_ps && !is_pd)
        return INT_UNDEFINED;
    if (!amd64_read_xmm_rm(cpu, tlb, modrm, seg_prefix, &src_xmm))
        return INT_PF;
    union xmm_reg *d = &cpu->xmm[modrm->reg];
    if (op2 == 0x7c)
        is_ps ? vec_haddps128(NULL, &src_xmm, d) : vec_haddpd128(NULL, &src_xmm, d);
    else if (op2 == 0x7d)
        is_ps ? vec_hsubps128(NULL, &src_xmm, d) : vec_hsubpd128(NULL, &src_xmm, d);
    else
        is_ps ? vec_addsubps128(NULL, &src_xmm, d) : vec_addsubpd128(NULL, &src_xmm, d);
    return INT_NONE;
}

// POPCNT (F3 0F B8), shared by the interpreter's arm and the JIT bridge.
// Counts set bits in the source; ZF is set iff the source is zero and every
// other arithmetic flag is cleared. The F3 prefix is mandatory -- bare 0F B8 is
// not POPCNT -- and the caller has already checked it.
//
// The caller has decoded the ModRM. Returns INT_NONE with rip untouched, or
// INT_PF.
static int amd64_popcnt_op(struct cpu_state *cpu, struct tlb *tlb,
        const struct amd64_modrm *modrm, enum amd64_seg seg_prefix, unsigned op_size) {
    qword_t src, src_masked, count;
    if (!amd64_read_rm(cpu, tlb, modrm, seg_prefix, op_size, &src))
        return INT_PF;
    src_masked = amd64_trunc(src, op_size);
    count = (op_size == 64)
            ? (qword_t) __builtin_popcountll(src_masked)
            : (qword_t) __builtin_popcount((uint32_t) src_masked);
    cpu->cf = 0;
    cpu->of = 0;
    cpu->af = 0;
    cpu->af_ops = 0;
    cpu->zf = src_masked == 0;
    cpu->sf = 0;
    cpu->pf = 0;
    cpu->zf_res = cpu->sf_res = cpu->pf_res = 0;
    collapse_flags(cpu);
    amd64_reg_set(cpu, modrm->reg, op_size, count);
    return INT_NONE;
}

// CMPXCHG8B / CMPXCHG16B (0F C7 /1), the interpreter's (the JIT's are math.S's
// amd64_cmpxchg8b_mem / amd64_cmpxchg16b_mem).
//
// The caller has already decoded the ModRM. Returns INT_NONE on success with
// rip untouched (the caller advances it), INT_UNDEFINED for an encoding that is
// not this instruction, or INT_GPF / INT_PF with segfault_addr already set.
static int amd64_cmpxchg8b_16b(struct cpu_state *cpu, struct tlb *tlb,
        struct amd64_rex_prefix rex, const struct amd64_modrm *modrm,
        enum amd64_seg seg_prefix, bool lock_prefix) {
    qword_t dst, expected, desired;

    if (modrm->reg != 1 || modrm->is_reg)
        return INT_UNDEFINED;

    if (rex.w) {
        // CMPXCHG16B: compare RDX:RAX with the 16-byte operand; on equal store
        // RCX:RBX and set ZF, else reload RDX:RAX and clear it. The operand must
        // be 16-byte aligned or this raises #GP -- and that alignment is also
        // what lets it be a single host 128-bit compare-exchange.
        qword_t addr = amd64_effective_addr(cpu, modrm, seg_prefix);
        if (addr & 0xf) {
            cpu->segfault_addr = addr;
            return INT_GPF;
        }
        qword_t exp128[2] = {
            amd64_reg_get(cpu, amd64_rax, 64),
            amd64_reg_get(cpu, amd64_rdx, 64),
        };
        qword_t des128[2] = {
            amd64_reg_get(cpu, amd64_rbx, 64),
            amd64_reg_get(cpu, amd64_rcx, 64),
        };
        qword_t mem128[2];
        bool eq = false;
        guest_addr_t checked_addr;
        if (!amd64_atomic_addr_ok(cpu, tlb, addr, 128, &checked_addr))
            return INT_PF;
        if (x86_atomic_cas16b(cpu, tlb, checked_addr, exp128, des128,
                    mem128, &eq) != 0) {
            amd64_atomic_faulted(cpu, checked_addr);
            return INT_PF;
        }
        collapse_flags(cpu);
        cpu->zf = eq;
        cpu->zf_res = 0;
        if (!eq) {
            amd64_reg_set(cpu, amd64_rax, 64, mem128[0]);
            amd64_reg_set(cpu, amd64_rdx, 64, mem128[1]);
        }
        return INT_NONE;
    }

    expected = ((qword_t) (dword_t) amd64_reg_get(cpu, amd64_rdx, 32) << 32) |
            (dword_t) amd64_reg_get(cpu, amd64_rax, 32);
    desired = ((qword_t) (dword_t) amd64_reg_get(cpu, amd64_rcx, 32) << 32) |
            (dword_t) amd64_reg_get(cpu, amd64_rbx, 32);

    if (lock_prefix) {
        qword_t addr8 = amd64_effective_addr(cpu, modrm, seg_prefix);
        bool swapped = false;
        if (!amd64_locked_cmpxchg(cpu, tlb, addr8, 64, expected, desired,
                    &dst, &swapped))
            return INT_PF;
        collapse_flags(cpu);
        cpu->zf = swapped;
        cpu->zf_res = 0;
        if (!swapped) {
            amd64_reg_set(cpu, amd64_rax, 32, (dword_t) dst);
            amd64_reg_set(cpu, amd64_rdx, 32, (dword_t) (dst >> 32));
        }
        return INT_NONE;
    }

    if (!amd64_read_rm(cpu, tlb, modrm, seg_prefix, 64, &dst))
        return INT_PF;
    collapse_flags(cpu);
    cpu->zf = expected == dst;
    cpu->zf_res = 0;
    if (expected == dst) {
        if (!amd64_write_rm(cpu, tlb, modrm, seg_prefix, 64, desired))
            return INT_PF;
    } else {
        amd64_reg_set(cpu, amd64_rax, 32, (dword_t) dst);
        amd64_reg_set(cpu, amd64_rdx, 32, (dword_t) (dst >> 32));
    }
    return INT_NONE;
}

#include "emu/amd64_interp/x87.inc"

static inline void amd64_trace_qword_store(struct cpu_state *cpu, qword_t rip,
        byte_t opcode, qword_t addr, qword_t value) {
    unsigned slot = cpu->amd64_store_trace_next++ % AMD64_STORE_TRACE_COUNT;
    cpu->amd64_store_trace[slot] = (struct amd64_store_trace) {
        .rip = rip,
        .addr = addr,
        .value = value,
        .opcode = opcode,
    };
}

static inline bool amd64_cond_eval(struct cpu_state *cpu, unsigned cc) {
    switch (cc & 0xf) {
    case 0x0: return OF;
    case 0x1: return !OF;
    case 0x2: return CF;
    case 0x3: return !CF;
    case 0x4: return ZF;
    case 0x5: return !ZF;
    case 0x6: return CF || ZF;
    case 0x7: return !CF && !ZF;
    case 0x8: return SF;
    case 0x9: return !SF;
    case 0xa: return PF;
    case 0xb: return !PF;
    case 0xc: return SF != OF;
    case 0xd: return SF == OF;
    case 0xe: return ZF || (SF != OF);
    case 0xf: return !ZF && (SF == OF);
    default: return false;
    }
}

#include "emu/amd64_interp/strings.inc"

// The three-byte 0F 38 escape (SSSE3 / SSE4.1 / CRC32), factored out of
// amd64_step_to_interrupt so the JIT can bridge to it and so there stays
// exactly one copy. Returns INT_NONE on success with rip past the
// instruction, or an interrupt with rip and segfault_addr already set.
static int amd64_0f38_op(struct cpu_state *cpu, struct tlb *tlb,
        qword_t saved_rip, struct amd64_rex_prefix rex, enum amd64_seg seg_prefix,
        bool operand_size_prefix, enum amd64_rep_mode rep_mode) {
        // Three-byte 0F 38 escape (SSSE3 / SSE4.1). Implemented: pshufb
        // (66 0F 38 00), pblendvb (10), blendvps/blendvpd (14/15), ptest (17),
        // pcmpeqq (29), pmulld (40), and pmovsx/pmovzx packed sign/zero-extend
        // moves (20-25 sign, 30-35 zero) — emitted by auto-vectorizers and by
        // optimized string/format code. They require the 66 operand-size
        // prefix and no F2/F3 prefix.
        byte_t op3;
        if (!amd64_fetch_u8(cpu, tlb, &op3)) {
            cpu->amd64_rip = saved_rip;
            cpu->segfault_addr = saved_rip;
            return INT_GPF;
        }
        // crc32 (F2 0F 38 F0/F1): accumulate CRC32C of the r/m source into the
        // GP reg dest. A GP op (not xmm), so handle it before the xmm prefix
        // guard. F0 = r/m8; F1 = r/m16 (66) / r/m32 / r/m64 (REX.W).
        if ((op3 == 0xf0 || op3 == 0xf1) && rep_mode == AMD64_REPNZ) {
            struct amd64_modrm cmodrm;
            if (!amd64_decode_modrm(cpu, tlb, rex, &cmodrm)) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            unsigned src_size = (op3 == 0xf0) ? 8 : (rex.w ? 64 : (operand_size_prefix ? 16 : 32));
            qword_t srcv;
            if (!amd64_read_rm(cpu, tlb, &cmodrm, seg_prefix, src_size, &srcv)) {
                cpu->amd64_rip = saved_rip;
                amd64_sync_legacy_regs(cpu);
                return INT_PF;
            }
            if (op3 == 0xf1 && rex.w) {
                uint64_t acc = (uint32_t) amd64_reg_get(cpu, cmodrm.reg, 32);
                vec_crc32_64(NULL, &srcv, &acc);
                amd64_reg_set(cpu, cmodrm.reg, 64, acc);
            } else {
                uint32_t acc = (uint32_t) amd64_reg_get(cpu, cmodrm.reg, 32);
                if (op3 == 0xf0) { uint8_t b = (uint8_t) srcv; vec_crc32_8(NULL, &b, &acc); }
                else if (operand_size_prefix) { uint16_t w = (uint16_t) srcv; vec_crc32_16(NULL, &w, &acc); }
                else { uint32_t d = (uint32_t) srcv; vec_crc32_32(NULL, &d, &acc); }
                amd64_reg_set(cpu, cmodrm.reg, 32, acc); // zero-extends to 64
            }
            return INT_NONE;
        }
        bool is_pshufb = op3 == 0x00;
        bool is_pblendvb = op3 == 0x10;
        bool is_blendvps = op3 == 0x14;
        bool is_blendvpd = op3 == 0x15;
        bool is_ptest = op3 == 0x17;
        bool is_pcmpeqq = op3 == 0x29;
        bool is_pmulld = op3 == 0x40;
        bool is_pmovx = (op3 >= 0x20 && op3 <= 0x25) ||
                        (op3 >= 0x30 && op3 <= 0x35);
        // Additional xmm<-xmm/m128 ops handled via the shared vec.c helpers
        // (validated bit-exact vs real Intel by tests/remote/corpus):
        // SSSE3 phaddw/d/sw, pmaddubsw, phsubw/d/sw, psignb/w/d, pmulhrsw
        // (01-0b); pabsb/w/d (1c-1e); pmuldq (28), packusdw (2b),
        // pcmpgtq (37), pmin/pmax sb/sd/uw/ud (38-3f).
        // movntdqa (2a) is a plain aligned 128-bit load (copy); phminposuw
        // (41) reduces src to its min unsigned word + index. Both read r/m
        // into the local src and write the reg, so they share this path.
        bool is_vec38 = (op3 >= 0x01 && op3 <= 0x0b) ||
                        (op3 >= 0x1c && op3 <= 0x1e) || op3 == 0x28 ||
                        op3 == 0x2a || op3 == 0x2b || op3 == 0x37 ||
                        op3 == 0x41 || (op3 >= 0x38 && op3 <= 0x3f);
        if ((!is_pshufb && !is_pblendvb && !is_blendvps && !is_blendvpd &&
                !is_ptest && !is_pcmpeqq && !is_pmulld && !is_pmovx && !is_vec38) ||
                !operand_size_prefix || rep_mode != AMD64_REP_NONE)
            return INT_UNDEFINED;
        struct amd64_modrm modrm;
        if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
            cpu->amd64_rip = saved_rip;
            cpu->segfault_addr = saved_rip;
            return INT_GPF;
        }
        if (modrm.reg >= AMD64_XMM_COUNT ||
                (modrm.is_reg && modrm.rm >= AMD64_XMM_COUNT))
            return INT_UNDEFINED;
        if (is_ptest) {
            // PTEST xmm1, xmm2/m128 (66 0F 38 17). ZF = ((DEST & SRC) == 0),
            // CF = ((SRC & ~DEST) == 0); OF/AF/PF/SF cleared. Commonly emitted
            // for "is this vector all-zero / a subset" tests (e.g. memcmp).
            union xmm_reg src;
            if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src)) {
                cpu->amd64_rip = saved_rip;
                amd64_sync_legacy_regs(cpu);
                return INT_PF;
            }
            unsigned __int128 d = cpu->xmm[modrm.reg].u128;
            unsigned __int128 s = src.u128;
            cpu->cf = (s & ~d) == 0;
            cpu->of = 0;
            cpu->af = 0;
            cpu->af_ops = 0;
            cpu->zf = (d & s) == 0;
            cpu->sf = 0;
            cpu->pf = 0;
            cpu->zf_res = cpu->sf_res = cpu->pf_res = 0;
            collapse_flags(cpu);
            return INT_NONE;
        }
        if (is_pshufb) {
            // PSHUFB xmm1, xmm2/m128 (66 0F 38 00). dest=reg=xmm1 is BOTH the
            // byte source and the destination; control=r/m. For each byte i:
            // result[i] = (control[i] & 0x80) ? 0 : dest_orig[control[i] & 0xF].
            // Snapshot dest first so the in-place store never corrupts a later
            // index lookup.
            union xmm_reg control;
            if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &control)) {
                cpu->amd64_rip = saved_rip;
                amd64_sync_legacy_regs(cpu);
                return INT_PF;
            }
            union xmm_reg dst = cpu->xmm[modrm.reg];
            union xmm_reg result;
            for (unsigned i = 0; i < 16; i++)
                result.u8[i] = (control.u8[i] & 0x80)
                        ? 0 : dst.u8[control.u8[i] & 0x0F];
            cpu->xmm[modrm.reg] = result;
            return INT_NONE;
        }
        if (is_pblendvb) {
            // PBLENDVB xmm1, xmm2/m128 (66 0F 38 10). Per-byte variable blend
            // controlled by the high bit of each byte in the IMPLICIT XMM0
            // mask: result[i] = mask[i]&0x80 ? src[i] : dst[i]. dst=reg,
            // src=r/m, mask=xmm0. Snapshot all three before writing so an
            // operand that aliases xmm0 (or the destination) stays correct.
            union xmm_reg src;
            if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src)) {
                cpu->amd64_rip = saved_rip;
                amd64_sync_legacy_regs(cpu);
                return INT_PF;
            }
            union xmm_reg dst = cpu->xmm[modrm.reg];
            union xmm_reg mask = cpu->xmm[0];
            union xmm_reg result;
            for (unsigned i = 0; i < 16; i++)
                result.u8[i] = (mask.u8[i] & 0x80) ? src.u8[i] : dst.u8[i];
            cpu->xmm[modrm.reg] = result;
            return INT_NONE;
        }
        if (is_blendvps || is_blendvpd) {
            // BLENDVPS (66 0F 38 14) / BLENDVPD (15) xmm1, xmm2/m128, <XMM0>.
            // Same implicit-XMM0 variable blend as pblendvb, but per 32-bit
            // (blendvps) or 64-bit (blendvpd) lane, selected by that lane's
            // high (sign) bit in XMM0. dst=reg, src=r/m, mask=xmm0; snapshot
            // all three before the store so an operand aliasing xmm0 (or the
            // destination) stays correct.
            union xmm_reg src;
            if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src)) {
                cpu->amd64_rip = saved_rip;
                amd64_sync_legacy_regs(cpu);
                return INT_PF;
            }
            union xmm_reg dst = cpu->xmm[modrm.reg];
            union xmm_reg mask = cpu->xmm[0];
            union xmm_reg result;
            if (is_blendvps) {
                for (unsigned i = 0; i < 4; i++)
                    result.u32[i] = (mask.u32[i] & 0x80000000u)
                            ? src.u32[i] : dst.u32[i];
            } else {
                for (unsigned i = 0; i < 2; i++)
                    result.qw[i] = (mask.qw[i] & 0x8000000000000000ull)
                            ? src.qw[i] : dst.qw[i];
            }
            cpu->xmm[modrm.reg] = result;
            return INT_NONE;
        }
        if (is_pmulld || is_pcmpeqq) {
            // PMULLD (66 0F 38 40): 4x packed 32-bit multiply, low 32 bits of
            // each product (the low half is identical for signed/unsigned).
            // PCMPEQQ (66 0F 38 29): 2x packed 64-bit equality, all-ones where
            // the lanes are equal else 0. dst=reg, src=r/m; read both operands
            // before the store in case src aliases the destination.
            union xmm_reg src;
            if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src)) {
                cpu->amd64_rip = saved_rip;
                amd64_sync_legacy_regs(cpu);
                return INT_PF;
            }
            union xmm_reg dst = cpu->xmm[modrm.reg];
            union xmm_reg result;
            if (is_pmulld) {
                for (unsigned i = 0; i < 4; i++)
                    result.u32[i] = dst.u32[i] * src.u32[i];
            } else {
                for (unsigned i = 0; i < 2; i++)
                    result.qw[i] = (dst.qw[i] == src.qw[i])
                            ? 0xFFFFFFFFFFFFFFFFull : 0;
            }
            cpu->xmm[modrm.reg] = result;
            return INT_NONE;
        }
        if (is_vec38) {
            // Read the source into a local copy (no aliasing with the
            // destination) and dispatch to the shared vec.c helper, which
            // modifies cpu->xmm[modrm.reg] in place.
            union xmm_reg src;
            if (!amd64_read_xmm_rm(cpu, tlb, &modrm, seg_prefix, &src)) {
                cpu->amd64_rip = saved_rip;
                amd64_sync_legacy_regs(cpu);
                return INT_PF;
            }
            union xmm_reg *dst = &cpu->xmm[modrm.reg];
            switch (op3) {
                case 0x01: vec_phaddw128(cpu, &src, dst); break;
                case 0x02: vec_phaddd128(cpu, &src, dst); break;
                case 0x03: vec_phaddsw128(cpu, &src, dst); break;
                case 0x04: vec_pmaddubsw128(cpu, &src, dst); break;
                case 0x05: vec_phsubw128(cpu, &src, dst); break;
                case 0x06: vec_phsubd128(cpu, &src, dst); break;
                case 0x07: vec_phsubsw128(cpu, &src, dst); break;
                case 0x08: vec_psignb128(cpu, &src, dst); break;
                case 0x09: vec_psignw128(cpu, &src, dst); break;
                case 0x0a: vec_psignd128(cpu, &src, dst); break;
                case 0x0b: vec_pmulhrsw128(cpu, &src, dst); break;
                case 0x1c: vec_pabsb128(cpu, &src, dst); break;
                case 0x1d: vec_pabsw128(cpu, &src, dst); break;
                case 0x1e: vec_pabsd128(cpu, &src, dst); break;
                case 0x28: vec_pmuldq128(cpu, &src, dst); break;
                case 0x2b: vec_packusdw128(cpu, &src, dst); break;
                case 0x37: vec_pcmpgtq128(cpu, &src, dst); break;
                case 0x38: vec_pminsb128(cpu, &src, dst); break;
                case 0x39: vec_pminsd128(cpu, &src, dst); break;
                case 0x3a: vec_pminuw128(cpu, &src, dst); break;
                case 0x3b: vec_pminud128(cpu, &src, dst); break;
                case 0x3c: vec_pmaxsb128(cpu, &src, dst); break;
                case 0x3d: vec_pmaxsd128(cpu, &src, dst); break;
                case 0x3e: vec_pmaxuw128(cpu, &src, dst); break;
                case 0x3f: vec_pmaxud128(cpu, &src, dst); break;
                case 0x2a: *dst = src; break; // movntdqa (aligned 128-bit load)
                case 0x41: vec_phminposuw128(cpu, &src, dst); break;
                default: return INT_UNDEFINED;
            }
            return INT_NONE;
        }
        bool zero_extend = (op3 & 0xf0) == 0x30;
        unsigned src_elem_bytes, dst_elem_bytes;
        switch (op3 & 0x0f) {
            case 0x0: src_elem_bytes = 1; dst_elem_bytes = 2; break; // b->w
            case 0x1: src_elem_bytes = 1; dst_elem_bytes = 4; break; // b->d
            case 0x2: src_elem_bytes = 1; dst_elem_bytes = 8; break; // b->q
            case 0x3: src_elem_bytes = 2; dst_elem_bytes = 4; break; // w->d
            case 0x4: src_elem_bytes = 2; dst_elem_bytes = 8; break; // w->q
            default:  src_elem_bytes = 4; dst_elem_bytes = 8; break; // d->q (0x5)
        }
        unsigned count = 16 / dst_elem_bytes;          // result lanes
        unsigned src_bytes = count * src_elem_bytes;   // bytes consumed
        // Source is the low src_bytes of an xmm register or a src_bytes-sized
        // memory operand. Read only those bytes for the memory form so a
        // qword/dword/word operand at a page boundary cannot over-read.
        union xmm_reg src = {0};
        if (modrm.is_reg) {
            src = cpu->xmm[modrm.rm];
        } else {
            qword_t addr = amd64_effective_addr(cpu, &modrm, seg_prefix);
            if (!amd64_mem_read(cpu, tlb, addr, &src, src_bytes)) {
                cpu->amd64_rip = saved_rip;
                amd64_sync_legacy_regs(cpu);
                return INT_PF;
            }
        }
        union xmm_reg result = {0};
        for (unsigned i = 0; i < count; i++) {
            int64_t elem;
            if (src_elem_bytes == 1)
                elem = zero_extend ? (int64_t) src.u8[i]
                                   : (int64_t) (int8_t) src.u8[i];
            else if (src_elem_bytes == 2)
                elem = zero_extend ? (int64_t) src.u16[i]
                                   : (int64_t) (int16_t) src.u16[i];
            else
                elem = zero_extend ? (int64_t) src.u32[i]
                                   : (int64_t) (int32_t) src.u32[i];
            if (dst_elem_bytes == 2)
                result.u16[i] = (uint16_t) elem;
            else if (dst_elem_bytes == 4)
                result.u32[i] = (uint32_t) elem;
            else
                result.qw[i] = (uint64_t) elem;
        }
        cpu->xmm[modrm.reg] = result;
        return INT_NONE;
}

// ---- Segment registers: MOV r/m, Sreg (8C), MOV Sreg, r/m (8E), and PUSH /
// POP FS and GS (0F A0, A1, A8, A9) ----
//
// Neither amd64 engine had any of them, so each raised SIGILL. .NET found it:
// the PAL's CONTEXT_CaptureContext stores CS and SS into a CONTEXT
// (`mov %cs, 0x38(%rdi)`) on every managed exception, so `dotnet new console`
// died with rc 132 while `dotnet --info`, which throws nothing, ran.
//
// What a 64-bit Linux task sees, measured on x86_64 (Zen+, Linux 6.12):
//
// - CS reads 0x33 and SS 0x2b. ES, DS, FS and GS read 0 from exec on, then
//   whatever was last loaded; that survives signal delivery and fork.
// - A memory destination takes two bytes, whatever the operand size, REX.W
//   included. A register destination takes the operand size: 32 bits
//   zero-extends to 64 like any 32-bit write, REX.W zero-extends, and 66
//   writes the low word and keeps the rest.
// - REX.R does not extend the Sreg field. Encodings 6 and 7 are #UD, with a
//   memory operand too, and so is CS as a destination.
// - A load reads two bytes of memory, or the low word of a register. PUSH
//   FS/GS moves eight bytes, zero-extended (two with 66), and POP eight,
//   keeping the low word.
// - Which selectors load is decided by the GDT Linux installs (asm/segment.h):
//   null, __USER32_CS (entry 4), __USER_DS (5), __USER_CS (6) and the CPUNODE
//   entry (15) go into ES, DS, FS or GS with any RPL; SS takes 0x2b and
//   nothing else, null included. Everything else is #GP -- the kernel entries,
//   the TSS and LDT descriptors, the TLS slots a 64-bit task has not filled,
//   anything past the GDT and every LDT selector (no amd64 task here has an
//   LDT). #GP arrives as SIGSEGV with si_code SI_KERNEL, and the stack
//   pointer of a POP that faults is left where it was.
// - Every one of those loadable descriptors has base 0, so a load into FS
//   sets the FS base to 0, and one into GS the GS base. So does a null
//   selector, on the Intel CPU this emulator reports (Linux's
//   detect_null_seg_behavior: AMD keeps the base, Intel clears it).
static word_t amd64_sreg_read(const struct cpu_state *cpu, unsigned sreg) {
    if (sreg == AMD64_SREG_CS)
        return AMD64_SEL_USER_CS;
    if (sreg == AMD64_SREG_SS)
        return AMD64_SEL_USER_DS;
    return cpu->amd64_sreg[sreg];
}

static bool amd64_sreg_loadable(unsigned sreg, word_t sel) {
    if (sreg == AMD64_SREG_SS)
        return sel == AMD64_SEL_USER_DS;
    if (sel & 4)
        return false;
    switch (sel >> 3) {
    case 0:
    case 4:
    case 5:
    case 6:
    case 15:
        return true;
    default:
        return false;
    }
}

static void amd64_sreg_load(struct cpu_state *cpu, unsigned sreg, word_t sel) {
    if (sreg == AMD64_SREG_SS)
        return;
    cpu->amd64_sreg[sreg] = sel;
    if (sreg == AMD64_SREG_FS)
        cpu->tls_ptr = 0;
    else if (sreg == AMD64_SREG_GS)
        cpu->amd64_gs_base = 0;
}

// The interpreter's (the JIT's are math.S's amd64_sreg_*). The
// prefixes are consumed; for 8C/8E the ModRM is not. `opcode` is the one-byte
// opcode, or the second byte when two_byte. Returns INT_NONE with rip past the
// instruction, or the interrupt with rip back at saved_rip.
static int amd64_sreg_op(struct cpu_state *cpu, struct tlb *tlb, byte_t opcode,
        bool two_byte, struct amd64_rex_prefix rex, bool operand_size_prefix,
        enum amd64_seg seg_prefix, bool lock_prefix, qword_t saved_rip) {
    struct amd64_modrm modrm;
    unsigned sreg;
    qword_t value;

    if (lock_prefix)
        goto undefined;
    if (two_byte) {
        if (opcode != 0xa0 && opcode != 0xa1 && opcode != 0xa8 && opcode != 0xa9)
            goto undefined;
        sreg = opcode & 0x08 ? AMD64_SREG_GS : AMD64_SREG_FS;
        unsigned size = operand_size_prefix && !rex.w ? 16 : 64;
        if (!(opcode & 1)) {
            if (!amd64_push_size(cpu, tlb, size, amd64_sreg_read(cpu, sreg)))
                goto fault;
            return INT_NONE;
        }
        qword_t rsp_before_pop = cpu->amd64_regs[amd64_rsp];
        if (!amd64_pop_size(cpu, tlb, size, &value))
            goto fault;
        if (!amd64_sreg_loadable(sreg, (word_t) value)) {
            cpu->amd64_regs[amd64_rsp] = rsp_before_pop;
            goto gpf;
        }
        amd64_sreg_load(cpu, sreg, (word_t) value);
        return INT_NONE;
    }
    if (opcode != 0x8c && opcode != 0x8e)
        goto undefined;
    if (!amd64_decode_modrm(cpu, tlb, rex, &modrm))
        goto fault;
    sreg = modrm.reg & 7;
    if (sreg > AMD64_SREG_GS)
        goto undefined;
    if (opcode == 0x8c) {
        unsigned size = !modrm.is_reg ? 16 :
                rex.w ? 64 : operand_size_prefix ? 16 : 32;
        if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, size, amd64_sreg_read(cpu, sreg)))
            goto fault;
        return INT_NONE;
    }
    if (sreg == AMD64_SREG_CS)
        goto undefined;
    if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 16, &value))
        goto fault;
    if (!amd64_sreg_loadable(sreg, (word_t) value))
        goto gpf;
    amd64_sreg_load(cpu, sreg, (word_t) value);
    return INT_NONE;

undefined:
    cpu->amd64_rip = saved_rip;
    return INT_UNDEFINED;
gpf:
    // value is the selector that would not load. The #GP's error code is its
    // index and TI bit: 0x13 gives 0x10, the LDT's 0x07 0x04, a null SS 0
    // (camd, Linux 6.12).
    cpu->amd64_rip = saved_rip;
    return INT_GPF_CODE((word_t) value & 0xfffc);
fault:
    cpu->amd64_rip = saved_rip;
    if (tlb->fetch_denied)
        return INT_PF_EXEC;
    return INT_PF;
}

// IRET (CF): IRETQ with REX.W, IRETD without, IRETW with 66. .NET's
// RtlRestoreContext ends in IRETQ -- it is how the PAL resumes a CONTEXT, so
// every managed exception reaches it, right after the 8C stores above
// captured the CS and SS it pops. Neither engine had it: SIGILL.
//
// From user mode it is a same-privilege return, and it pops five slots of the
// operand size -- RIP, CS, RFLAGS, RSP, SS -- zero-extending each. Measured on
// x86_64 Linux (camd):
//
// - CS must be 0x33 and SS 0x2b; only the low word of either slot counts.
//   Anything else is #GP (SIGSEGV SI_KERNEL) at the IRET with RSP untouched:
//   null, RPL 0, the data selector as CS, the code selector as SS. CS 0x23
//   would switch to 32-bit compatibility mode on Linux; there is no 32-bit
//   code in a 64-bit task here, so it is #GP as well.
// - RFLAGS takes the bits user mode may change and nothing else: IF and IOPL
//   stay, VM/VIF/VIP stay, the high 32 bits are ignored. That is POPF's rule,
//   so amd64_popf_apply applies it (TF and NT, which IRET would also take on
//   hardware, are left alone here as POPF leaves them).
// - A non-canonical RIP is #GP at the IRET (Intel, which this CPU reports).
// - The #GP's error code is the bad selector's index and TI bit -- CS's if CS
//   is bad, else SS's, so 0 for a null SS -- and 0 for a non-canonical RIP.
//   CS 0x23 is #GP(0): Linux takes the IRET and faults on a RIP past 4 GiB,
//   the 32-bit code segment's limit, and a 64-bit task's code is up there.
#define AMD64_SEL_USER32_CS 0x23
static int amd64_iret_op(struct cpu_state *cpu, struct tlb *tlb,
        struct amd64_rex_prefix rex, bool operand_size_prefix, bool lock_prefix,
        qword_t saved_rip) {
    unsigned size = rex.w ? 64 : operand_size_prefix ? 16 : 32;
    unsigned bytes = size / 8;
    qword_t rsp = cpu->amd64_regs[amd64_rsp];
    qword_t slot[5];
    guest_addr_t checked_rip;

    if (lock_prefix) {
        cpu->amd64_rip = saved_rip;
        return INT_UNDEFINED;
    }
    for (unsigned i = 0; i < 5; i++) {
        qword_t value = 0;
        if (!amd64_mem_read(cpu, tlb, rsp + i * bytes, &value, bytes)) {
            cpu->amd64_rip = saved_rip;
            return INT_PF;
        }
        slot[i] = value;
    }
    word_t cs = (word_t) slot[1];
    word_t ss = (word_t) slot[4];
    if (cs != AMD64_SEL_USER_CS || ss != AMD64_SEL_USER_DS ||
            !amd64_guest_addr_ok(slot[0], 1, &checked_rip)) {
        cpu->amd64_rip = saved_rip;
        if (cs != AMD64_SEL_USER_CS)
            return INT_GPF_CODE(cs == AMD64_SEL_USER32_CS ? 0 : cs & 0xfffc);
        if (ss != AMD64_SEL_USER_DS)
            return INT_GPF_CODE(ss & 0xfffc);
        return INT_GPF;
    }
    amd64_popf_apply(cpu, slot[2], size);
    cpu->amd64_regs[amd64_rsp] = slot[3];
    cpu->amd64_rip = slot[0];
    return INT_NONE;
}

static inline int amd64_step_to_interrupt(struct cpu_state *cpu, struct tlb *tlb) {
    qword_t saved_rip = cpu->amd64_rip;
    cpu->amd64_current_insn_rip = saved_rip;
    if (amd64_bash_trace_enabled())
        amd64_trace_bash_cond_probe(cpu);
    if (amd64_cc1_trace_record_enabled())
        amd64_trace_cc1_step(cpu);
    if (amd64_as_trace_enabled())
        amd64_trace_as_step(cpu);
    cpu->amd64_address_size_prefix = false;
    enum amd64_seg seg_prefix = AMD64_SEG_NONE;
    bool operand_size_prefix = false;
    bool lock_prefix = false;
    enum amd64_rep_mode rep_mode = AMD64_REP_NONE;
    struct amd64_rex_prefix rex = {};
    byte_t opcode;

restart_prefix:
    if (!amd64_fetch_u8(cpu, tlb, &opcode)) {
        guest_addr_t fetch_addr = cpu->segfault_addr;
        cpu->amd64_rip = saved_rip;
        // A page without PROT_EXEC: SEGV_ACCERR at the byte that could not be
        // fetched, which amd64_fetch left in segfault_addr.
        if (tlb->fetch_denied)
            return INT_PF_EXEC;
        // A canonical address that is not mapped is a page fault, as on the
        // hardware: SEGV_MAPERR at that address -- or, for a page that is only
        // reserved (a lazy mapping) or swapped out, the page brought in and
        // the instruction run again. It was reported as #GP, which delivers
        // SI_KERNEL and resolves nothing. A non-canonical one stays #GP.
        guest_addr_t canonical;
        if (amd64_guest_addr_ok(fetch_addr, 1, &canonical)) {
            cpu->segfault_addr = fetch_addr;
            cpu->segfault_was_write = false;
            return INT_PF;
        }
        cpu->segfault_addr = saved_rip;
        return INT_GPF;
    }

    if (opcode == 0x66) {
        operand_size_prefix = true;
        goto restart_prefix;
    }
    if (opcode == 0x2e || opcode == 0x3e) {
        goto restart_prefix;
    }
    if (opcode == 0x67) {
        cpu->amd64_address_size_prefix = true;
        goto restart_prefix;
    }
    if (opcode == 0x64) {
        seg_prefix = AMD64_SEG_FS;
        goto restart_prefix;
    }
    if (opcode == 0x65) {
        seg_prefix = AMD64_SEG_GS;
        goto restart_prefix;
    }
    if (opcode == 0xf0) {
        lock_prefix = true;
        goto restart_prefix;
    }
    if (opcode == 0xf3) {
        rep_mode = AMD64_REPZ;
        goto restart_prefix;
    }
    if (opcode == 0xf2) {
        rep_mode = AMD64_REPNZ;
        goto restart_prefix;
    }
    if (opcode >= 0x40 && opcode <= 0x4f) {
        rex.present = true;
        rex.w = (opcode & 0x8) != 0;
        rex.r = (opcode & 0x4) != 0;
        rex.x = (opcode & 0x2) != 0;
        rex.b = (opcode & 0x1) != 0;
        goto restart_prefix;
    }
    // 0xC4/0xC5/0x62 are unambiguous VEX/EVEX lead bytes in 64-bit mode
    // (LES/LDS, which use these opcodes in 32-bit mode, don't exist in long
    // mode). No legacy prefix or REX can legally precede VEX/EVEX, so it's
    // safe to check for it here regardless of what's already been consumed
    // above -- real VEX-encoded instructions never combine the two anyway.
    if (opcode == 0xc4 || opcode == 0xc5 || opcode == 0x62) {
        struct amd64_vex_prefix vex;
        if (!amd64_decode_vex(cpu, tlb, opcode, &vex)) {
            cpu->amd64_rip = saved_rip;
            cpu->segfault_addr = saved_rip;
            return INT_GPF;
        }
        if (!vex.present)
            return INT_UNDEFINED;
        return amd64_vex_step(cpu, tlb, saved_rip, vex, seg_prefix);
    }

    unsigned op_size = rex.w ? 64 : (operand_size_prefix ? 16 : 32);
    (void) lock_prefix;
    switch (opcode) {
    case 0xa0:
    case 0xa1:
    case 0xa2:
    case 0xa3: {
        qword_t addr;
        qword_t value;
        unsigned size = (opcode == 0xa0 || opcode == 0xa2) ? 8 : op_size;
        if (!amd64_fetch_moffs_addr(cpu, tlb, &addr))
            goto amd64_gpf_restore;
        addr += amd64_seg_base(cpu, seg_prefix);
        if (opcode == 0xa0 || opcode == 0xa1) {
            if (!amd64_mem_read(cpu, tlb, addr, &value, size / 8))
                goto amd64_gpf_restore;
            amd64_reg_set(cpu, amd64_rax, size, value);
        } else {
            value = amd64_reg_get(cpu, amd64_rax, size);
            if (!amd64_mem_write(cpu, tlb, addr, &value, size / 8))
                goto amd64_gpf_restore;
        }
        break;
    }
    case 0xa4:
        return amd64_string_op(cpu, tlb, saved_rip, opcode, 8, rep_mode, seg_prefix);
    case 0xa5:
        return amd64_string_op(cpu, tlb, saved_rip, opcode, op_size, rep_mode, seg_prefix);
    case 0xa6:
        return amd64_string_op(cpu, tlb, saved_rip, opcode, 8, rep_mode, seg_prefix);
    case 0xa7:
        return amd64_string_op(cpu, tlb, saved_rip, opcode, op_size, rep_mode, seg_prefix);
    case 0xaa:
        return amd64_string_op(cpu, tlb, saved_rip, opcode, 8, rep_mode, seg_prefix);
    case 0xab:
        return amd64_string_op(cpu, tlb, saved_rip, opcode, op_size, rep_mode, seg_prefix);
    case 0xac:
        return amd64_string_op(cpu, tlb, saved_rip, opcode, 8, rep_mode, seg_prefix);
    case 0xad:
        return amd64_string_op(cpu, tlb, saved_rip, opcode, op_size, rep_mode, seg_prefix);
    case 0xae:
        return amd64_string_op(cpu, tlb, saved_rip, opcode, 8, rep_mode, seg_prefix);
    case 0xaf:
        return amd64_string_op(cpu, tlb, saved_rip, opcode, op_size, rep_mode, seg_prefix);

    // The two-byte map, then the rest of the one-byte map: case arms of this
    // switch, in two files.
#include "emu/amd64_interp/step_0f.inc"

#include "emu/amd64_interp/step_onebyte.inc"
    default:
        return INT_UNDEFINED;
    }

    amd64_sync_legacy_regs(cpu);
    return INT_NONE;

amd64_gpf_restore:
    cpu->amd64_rip = saved_rip;
    amd64_sync_legacy_regs(cpu);
    // An instruction whose later bytes are on a page without PROT_EXEC. Only
    // amd64_fetch sets the flag, and it clears it first, so a data access
    // faulting here after the instruction was fetched reads it false.
    if (tlb->fetch_denied)
        return INT_PF_EXEC;
    return INT_PF;
}

#include "emu/amd64_interp/jit_helpers.inc"

int cpu_run_to_interrupt_amd64(struct cpu_state *cpu, struct tlb *tlb) {
    cpu->poked_ptr = &cpu->_poked;
    tlb_refresh(tlb, cpu->mmu);

    int steps = 0;
    guest_addr_t last_step_rip = 0;
    unsigned same_rip_steps = 0;
    static __thread guest_addr_t last_watchdog_rip;
    static __thread unsigned same_rip_timer_yields;
    while (true) {
        guest_addr_t step_rip = cpu->amd64_rip;
        if (step_rip == last_step_rip)
            same_rip_steps++;
        else {
            last_step_rip = step_rip;
            same_rip_steps = 0;
        }

        int interrupt = amd64_step_to_interrupt(cpu, tlb);
        if (interrupt == INT_UNDEFINED || interrupt == INT_PRIV) {
            if (interrupt == INT_UNDEFINED && amd64_trace_undefined_enabled()) {
                uint8_t bytes[12] = {0};
                unsigned read = 0;
                for (; read < sizeof(bytes); read++) {
                    if (!amd64_mem_read(cpu, tlb, cpu->amd64_current_insn_rip + read, &bytes[read], 1))
                        break;
                }
                printk("amd64 undefined: rip=%#llx bytes=",
                       (unsigned long long) cpu->amd64_current_insn_rip);
                for (unsigned i = 0; i < read; i++)
                    printk("%s%02x", i == 0 ? "" : " ", bytes[i]);
                printk(" rax=%#llx rbx=%#llx rcx=%#llx rdx=%#llx rsp=%#llx rbp=%#llx\n",
                       (unsigned long long) amd64_reg_get(cpu, amd64_rax, 64),
                       (unsigned long long) amd64_reg_get(cpu, amd64_rbx, 64),
                       (unsigned long long) amd64_reg_get(cpu, amd64_rcx, 64),
                       (unsigned long long) amd64_reg_get(cpu, amd64_rdx, 64),
                       (unsigned long long) amd64_reg_get(cpu, amd64_rsp, 64),
                       (unsigned long long) amd64_reg_get(cpu, amd64_rbp, 64));
            }
            cpu->amd64_rip = cpu->amd64_current_insn_rip;
        }
        if (interrupt == INT_NONE && cpu->tf)
            interrupt = INT_DEBUG;
        if (interrupt == INT_NONE && __atomic_exchange_n(cpu->poked_ptr, false, __ATOMIC_SEQ_CST))
            interrupt = INT_TIMER;
        if (interrupt == INT_NONE && ++steps >= 1024) {
            if (same_rip_steps >= 1023) {
                if (cpu->amd64_rip == last_watchdog_rip)
                    same_rip_timer_yields++;
                else {
                    last_watchdog_rip = cpu->amd64_rip;
                    same_rip_timer_yields = 1;
                }
                if ((same_rip_timer_yields & (same_rip_timer_yields - 1)) == 0) {
                    byte_t bytes[12] = {0};
                    unsigned read = 0;
                    for (; read < sizeof(bytes); read++) {
                        if (!amd64_mem_read(cpu, tlb, cpu->amd64_rip + read, &bytes[read], 1))
                            break;
                    }
                    printk("amd64 watchdog: pid=%d comm=%s rip=%#llx repeated=%u bytes=",
                           current ? current->pid : -1,
                           current ? current->comm : "(null)",
                           (unsigned long long) cpu->amd64_rip,
                           same_rip_timer_yields);
                    for (unsigned i = 0; i < read; i++)
                        printk("%s%02x", i == 0 ? "" : " ", bytes[i]);
                    printk("\n");
                }
            } else {
                same_rip_timer_yields = 0;
            }
            steps = 0;
            interrupt = INT_TIMER;
        }
        if (interrupt != INT_NONE) {
            cpu->trapno = interrupt;
            amd64_sync_legacy_regs(cpu);
            return interrupt;
        }
    }
}
