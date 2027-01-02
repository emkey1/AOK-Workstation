#include <pthread.h>
#include <assert.h>
#include <limits.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <dlfcn.h>
#include "jit/gen.h"
#include "jit/jitprof.h"
#include "jit/arm64_mops.h"
#include "jit/frame.h"
#include "emu/fpenv.h"
#include "emu/modrm.h"
#include "emu/cpuid.h"
#include "emu/fpu.h"
#include "emu/avx.h"
#include "emu/vec.h"
#include "emu/interrupt.h"
#include "emu/i386_sreg.h"
#include "util/thread-buffer.h"
#include "emu/arch/arm64/decode.h"

// Every tlb_read in this file reads the guest's CODE -- the instruction being
// translated, its immediates and ModRM bytes, a fusion or HLE look-ahead -- so
// every one is an instruction fetch, and must refuse a page mapped without
// PROT_EXEC (emu/tlb.h's tlb_fetch). Done once here, for the whole file and the
// macros it expands (emu/modrm.h's READMODRM included), rather than at eighty
// call sites a new one could forget. A fetch refused this way leaves
// tlb->fetch_denied set, and the fault gadgets below report it as INT_PF_EXEC.
#define tlb_read(tlb, addr, out, size) tlb_fetch(tlb, addr, out, size)

static int gen_step32(struct gen_state *state, struct tlb *tlb);
static int gen_step16(struct gen_state *state, struct tlb *tlb);
static int gen_step64(struct gen_state *state, struct tlb *tlb);
#if defined(__aarch64__)
static int gen_mmx_enter(struct gen_state *state, struct tlb *tlb, guest_addr_t ip);
static void gen_mmx_touch(struct gen_state *state, int dst);
static unsigned gen_xm_before(struct gen_state *state, struct tlb *tlb, guest_addr_t ip);
static void gen_xm_after(struct gen_state *state, unsigned word, guest_addr_t ip);
#endif

enum amd64_jit_rep_mode {
    amd64_jit_rep_none,
    amd64_jit_repz,
    amd64_jit_repnz,
};

struct amd64_jit_rex_prefix {
    bool present;
    bool w;
    bool r;
    bool x;
    bool b;
};

struct amd64_jit_insn {
    guest_addr_t start_ip;
    guest_addr_t end_ip;
    byte_t opcode;
    byte_t op2;
    byte_t modrm;
    bool two_byte_opcode;
    bool has_modrm;
    bool operand_size_prefix;
    bool address_size_prefix;
    enum amd64_seg seg_prefix;
    bool lock_prefix;
    enum amd64_jit_rep_mode rep_mode;
    struct amd64_jit_rex_prefix rex;
    // Set by gen_amd64_peek only: the count of a shift by one (D0/D1) or of
    // a register-form shift by an immediate (C0/C1), else -1.
    int peek_shift_count;
};

enum amd64_jit_mem_meta {
    AMD64_JIT_MEM_OPCODE_SHIFT = 0,
    AMD64_JIT_MEM_REG_SHIFT = 8,
    AMD64_JIT_MEM_SIZE_SHIFT = 12,
    AMD64_JIT_MEM_BASE_SHIFT = 20,
    AMD64_JIT_MEM_INDEX_SHIFT = 24,
    AMD64_JIT_MEM_SCALE_SHIFT = 28,
    AMD64_JIT_MEM_HAS_BASE = 1ul << 30,
    AMD64_JIT_MEM_HAS_INDEX = 1ul << 31,
    AMD64_JIT_MEM_RIP_REL = 1ul << 32,
    AMD64_JIT_MEM_FS = 1ul << 33,
    AMD64_JIT_MEM_REX_PRESENT = 1ul << 34,
    AMD64_JIT_MEM_LOCK = 1ul << 35,
    AMD64_JIT_MEM_GS = 1ul << 36,
    // A legacy-SSE 128-bit operand that must be 16-byte aligned: the vector
    // gadgets' amd64_vmem_addr raises #GP(0) when it is not (math.S).
    AMD64_JIT_MEM_ALIGN16 = 1ul << 37,
    // A VEX.256 operand that must be 32-byte aligned (amd64-mem.h).
    AMD64_JIT_MEM_ALIGN32 = 1ul << 38,
    // An EVEX.512 one that must be 64-byte aligned.
    AMD64_JIT_MEM_ALIGN64 = 1ul << 39,
    // A 32-bit effective address (0x67): base + index * scale + disp, or
    // rip + disp, truncated to 32 bits before a segment base is added
    // (amd64_vmem_addr, the LEA gadgets). (40-42 are MOVZX/MOVSX's.)
    AMD64_JIT_MEM_ADDR32 = 1ul << 45,
};

static inline byte_t amd64_modrm_mod(byte_t modrm) {
    return (modrm >> 6) & 0x3;
}

static inline byte_t amd64_modrm_reg(byte_t modrm) {
    return (modrm >> 3) & 0x7;
}

static inline byte_t amd64_modrm_rm(byte_t modrm) {
    return modrm & 0x7;
}

static bool amd64_opcode_needs_modrm(const struct amd64_jit_insn *insn) {
    if (insn->two_byte_opcode) {
        switch (insn->op2) {
        // 0x0d, the PREFETCH/PREFETCHW group, takes a ModRM byte and is
        // claimed by the prefetch-nop arm in gen_step64.
        case 0x0d:
        case 0x10:
        case 0x18:
        case 0x1f:
        case 0x11:
        case 0x12:
        case 0x13:
        case 0x14:
        case 0x15:
        case 0x16:
        case 0x17:
        case 0x2a:
        case 0x2c:
        case 0x2d:
        case 0x2e:
        case 0x2f:
        case 0x28:
        case 0x29:
        // 0x2b MOVNTPS/MOVNTPD and 0xc3 MOVNTI: claimed by the store arms in
        // gen_step64 (memory forms); a register form reaches the 0f-rm bridge
        // and is #UD, as on hardware.
        case 0x2b:
        case 0xc3:
        case 0x50:
        // 0x51 SQRT{PS,PD,SS,SD}: the scalar forms have gadgets
        // (math.S amd64_xf_sqrt*); without a ModRM byte here no arm could claim
        // them and every sqrtsd ran on the interpreter.
        case 0x51:
        case 0x52:          // RSQRTPS/SS, RCPPS/SS: missing, so they all ran on the interpreter
        case 0x53:
        case 0x54:
        case 0x55:
        case 0x56:
        case 0x57:
        case 0x58:
        case 0x59:
        case 0x5a:
        case 0x5b:          // CVTDQ2PS / CVT(T)PS2DQ: missing too
        case 0x5c:
        case 0x5d:
        case 0x5e:
        case 0x5f:
        case 0x60:
        case 0x61:
        case 0x62:
        case 0x63:
        case 0x64:
        case 0x65:
        case 0x66:
        case 0x67:
        case 0x68:
        case 0x69:
        case 0x6a:
        case 0x6b:
        case 0x6c:
        case 0x6d:
        case 0x6e:
        case 0x6f:
        case 0x70:
        case 0x71:
        case 0x72:
        case 0x73:
        case 0x74:
        case 0x75:
        case 0x76:
        case 0x7e:
        case 0x7f:
        case 0x40 ... 0x4f:
        case 0x90 ... 0x9f:
        case 0xa3:
        case 0xa4:
        case 0xa5:
        case 0xab:
        case 0xac:
        case 0xad:
        // 0xae was missing here, and the omission was worth 20% of all
        // remaining block fallbacks. 0F AE (the fence / xsave group) HAS a
        // handler -- the 0f-rm-helper bridge -- but that arm is gated on
        // insn.has_modrm, which this switch is the only thing that sets. So
        // every LFENCE/MFENCE/SFENCE fell through the entire chain to
        // amd64_bridge_step and de-JITted its whole block.
        case 0xae:
        case 0xaf:
        case 0xb0:
        case 0xb1:
        case 0xb3:
        case 0xba:
        // 0xb8 is POPCNT (F3 0F B8) and takes a ModRM byte. Missing, so
        // has_modrm was false and no arm could claim it -- the same omission as
        // 0F AE, 0F C7 and the x87 escapes. (0F 0B, UD2, is correctly absent:
        // it has no ModRM byte.)
        // SSE3 horizontal add/sub (0F 7C/7D) and alternating add-sub (0F D0) all
        // take a ModRM byte and were all missing, so no arm could claim them.
        case 0x7c:
        case 0x7d:
        case 0xd0:
        case 0xb8:
        case 0xb6:
        case 0xb7:
        case 0xbe:
        case 0xbf:
        case 0xbc:
        case 0xbd:
        case 0xbb:
        case 0xc0:
        case 0xc1:
        case 0xc2:
        case 0xc4:
        case 0xc5:
        case 0xc6:
        // 0xc7 was missing, and it is the 0xae bug above repeated: 0F C7 /1 is
        // CMPXCHG8B/CMPXCHG16B, it plainly has a ModRM byte, and every arm that
        // could claim it is gated on insn.has_modrm -- which this switch alone
        // sets. So every CMPXCHG8B walked the whole chain to amd64_bridge_step
        // and de-JITted its block. 0xc8-0xcf are BSWAP and correctly absent:
        // they take no ModRM. (0xc3, MOVNTI, is also absent and also takes one,
        // but it is left alone deliberately -- nothing here implements it, so
        // giving it a ModRM would let the generic 0f-rm bridge claim it and
        // raise #UD where today the interpreter executes it.)
        case 0xc7:
        case 0xd1:
        case 0xd2:
        case 0xd3:
        case 0xd4:
        case 0xd5:
        case 0xd6:
        case 0xd7:
        case 0xd8:
        case 0xd9:
        case 0xda:
        case 0xdb:
        case 0xdc:
        case 0xdd:
        case 0xde:
        case 0xdf:
        case 0xe0:
        case 0xe1:
        case 0xe2:
        case 0xe3:
        case 0xe4:
        case 0xe5:
        case 0xe6:          // CVTDQ2PD / CVT(T)PD2DQ: missing too
        case 0xe7:
        case 0xe8:
        case 0xe9:
        case 0xea:
        case 0xeb:
        case 0xec:
        case 0xed:
        case 0xee:
        case 0xef:
        case 0xf0:          // LDDQU (F2 0F F0): missing too
        case 0xf1:
        case 0xf2:
        case 0xf3:
        case 0xf4:
        case 0xf5:          // PMADDWD: was missing, so every one fell back to the interpreter
        case 0xf6:
        case 0xf7:          // MASKMOVQ / MASKMOVDQU: missing too
        case 0xf8:
        case 0xf9:
        case 0xfa:
        case 0xfb:
        case 0xfc:
        case 0xfd:
        case 0xfe:
            return true;
        default:
            return false;
        }
    }

    switch (insn->opcode) {
    case 0x00:
    case 0x01:
    case 0x02:
    case 0x03:
    case 0x08:
    case 0x09:
    case 0x0a:
    case 0x0b:
    case 0x10:
    case 0x11:
    case 0x12:
    case 0x13:
    case 0x18:
    case 0x19:
    case 0x1a:
    case 0x1b:
    case 0x20:
    case 0x21:
    case 0x22:
    case 0x23:
    case 0x28:
    case 0x29:
    case 0x2a:
    case 0x2b:
    case 0x30:
    case 0x31:
    case 0x32:
    case 0x33:
    case 0x38:
    case 0x39:
    case 0x3a:
    case 0x3b:
    case 0x63:
    case 0x69:
    case 0x6b:
    case 0x80:
    case 0x81:
    case 0x83:
    case 0x84:
    case 0x85:
    case 0x86:
    case 0x87:
    case 0x88:
    case 0x89:
    case 0x8a:
    case 0x8b:
    // 8C/8E (MOV to and from a segment register): the amd64_sreg_* arm.
    case 0x8c:
    case 0x8d:
    case 0x8e:
    case 0x8f:
    case 0xc0:
    case 0xc1:
    case 0xc6:
    case 0xc7:
    case 0xd0:
    case 0xd1:
    case 0xd2:
    case 0xd3:
    // D8-DF are the x87 escape opcodes and every one of them takes a ModRM
    // byte -- the reg field is part of the opcode. Their absence here meant
    // insn.has_modrm was false for all of x87, so no arm could be written for
    // them at all and every one de-JITted its block: 506 of the 598 fallbacks
    // left after the locked read-modify-writes were routed. Same class as the
    // 0F AE and 0F C7 omissions already recorded above.
    case 0xd8:
    case 0xd9:
    case 0xda:
    case 0xdb:
    case 0xdc:
    case 0xdd:
    case 0xde:
    case 0xdf:
    case 0xf6:
    case 0xf7:
    case 0xfe:
    case 0xff:
        return true;
    default:
        return false;
    }
}

static void amd64_jit_debug(const char *fmt, ...) {
    if (!amd64_jit_debug_enabled())
        return;

    va_list args;
    va_start(args, fmt);
    fputs("[amd64-jit] ", stderr);
    vfprintf(stderr, fmt, args);
    fputc('\n', stderr);
    va_end(args);
}

static void arm64_pair_fuse(struct gen_state *state, unsigned from);
static void arm64_note_step(struct gen_state *state, unsigned from);
static void arm64_block_fuse(struct gen_state *state);
static void arm64_chain_note(struct gen_state *state, unsigned from);
static void riscv64_pair_fuse(struct gen_state *state, unsigned from);
static void ppc64_pair_fuse(struct gen_state *state, unsigned from);
static bool gen_amd64_peek(struct gen_state *state, struct tlb *tlb, struct amd64_jit_insn *insn);
static void amd64_flags_note(struct gen_state *state, const struct amd64_jit_insn *insn,
        unsigned emitted_from);
int gen_step(struct gen_state *state, struct tlb *tlb) {
    if (state->arm64) {
        if (state->jitprof == NULL) {
            unsigned from = state->size;
            int ret = gen_step_arm64(state, tlb);
            if (state->arm64_block_pass)
                arm64_note_step(state, from);
            else
                arm64_pair_fuse(state, from);
            return ret;
        }
        // ISH_JIT_PROFILE: gen_step_arm64 notes the word it decodes, but a
        // lookahead fusion (compare + b.cond, load-op-store, movz + movk...)
        // consumes more; note those too, or the profile loses every fused
        // branch and a loop looks like it ends in its compare.
        guest_addr_t start = state->arm64_ip;
        unsigned emitted_from = state->size;
        int ret = gen_step_arm64(state, tlb);
        for (guest_addr_t a = start + 4; a < state->arm64_ip && a < start + 64; a += 4) {
            uint32_t w;
            if (tlb_read(tlb, a, &w, sizeof(w)))
                jitprof_note(state->jitprof, w);
        }
        // The profile is of the gadgets as translated, before any pairing:
        // it is what the pairs are chosen from (jitprof-gadget-pairs.py).
        if (state->size > emitted_from) {
            jitprof_note_step(state->jitprof, state->block->code[emitted_from],
                    (unsigned) (state->size - emitted_from),
                    (unsigned) ((state->arm64_ip - start) / 4));
            // Before the pairs rewrite the stream: what a stitched body
            // could forward from the step before it.
            arm64_chain_note(state, emitted_from);
        }
        arm64_pair_fuse(state, emitted_from);
        return ret;
    }
    if (state->riscv64) {
        // The gadget-level view, as for arm64 above. (A step's instruction
        // count is not recorded: the guest's instructions are two sizes.)
        unsigned emitted_from = state->size;
        int ret = gen_step_riscv64(state, tlb);
        if (unlikely(state->jitprof != NULL) && state->size > emitted_from)
            jitprof_note_step(state->jitprof, state->block->code[emitted_from],
                    (unsigned) (state->size - emitted_from), 1);
        riscv64_pair_fuse(state, emitted_from);
        return ret;
    }
    if (state->ppc64) {
        unsigned emitted_from = state->size;
        int ret = gen_step_ppc64(state, tlb);
        if (unlikely(state->jitprof != NULL) && state->size > emitted_from)
            jitprof_note_step(state->jitprof, state->block->code[emitted_from],
                    (unsigned) (state->size - emitted_from), 1);
        ppc64_pair_fuse(state, emitted_from);
        return ret;
    }
    state->orig_ip = state->ip;
    state->orig_ip_extra = 0;
    // amd64 advances amd64_ip, i386 ip.
    guest_addr_t start = state->amd64 ? state->amd64_ip : state->ip;
    unsigned step_from = state->size;
#if defined(__aarch64__)
    int mmx_dst = gen_mmx_enter(state, tlb, start);
    unsigned xm = gen_xm_before(state, tlb, start);
#endif
    int ret;
    if (state->amd64) {
        struct amd64_jit_insn flag_insn;
        bool flag_insn_ok = gen_amd64_peek(state, tlb, &flag_insn);
        unsigned emitted_from = state->size;
        ret = gen_step64(state, tlb);
        amd64_flags_note(state, flag_insn_ok && ret ? &flag_insn : NULL, emitted_from);
    } else {
        state->x86_seg = X86_SEG_NONE;
        state->vec_noalign = false;
        state->vec_align128 = false;
        ret = gen_step32(state, tlb);
    }
#if defined(__aarch64__)
    if (ret)
        gen_xm_after(state, xm, start);
    // (An MMX instruction that ends the block -- a #UD, the interpreter's --
    // gets no touch; one that ran is followed by it.)
    if (mmx_dst >= 0 && ret)
        gen_mmx_touch(state, mmx_dst);
#endif
    guest_addr_t end = state->amd64 ? state->amd64_ip : state->ip;
    if (unlikely(state->jitprof != NULL) && end > start && end - start <= 64) {
        uint8_t bytes[64];
        if (tlb_read(tlb, start, bytes, (unsigned) (end - start)))
            jitprof_note_bytes(state->jitprof, bytes, (unsigned) (end - start));
        if (state->size >= step_from)
            jitprof_note_words(state->jitprof, &state->block->code[step_from],
                    (unsigned) (state->size - step_from));
    }
    return ret;
}

static bool gen_decode_amd64(struct gen_state *state, struct tlb *tlb, struct amd64_jit_insn *insn);
// Decode the next amd64 instruction without consuming it.
static bool gen_amd64_peek(struct gen_state *state, struct tlb *tlb, struct amd64_jit_insn *insn) {
    guest_addr_t ip = state->amd64_ip;
    bool ok = gen_decode_amd64(state, tlb, insn);
    insn->peek_shift_count = -1;
    if (ok && !insn->two_byte_opcode && insn->has_modrm) {
        byte_t imm;
        if (insn->opcode == 0xd0 || insn->opcode == 0xd1)
            insn->peek_shift_count = 1;
        else if ((insn->opcode == 0xc0 || insn->opcode == 0xc1) &&
                amd64_modrm_mod(insn->modrm) == 3 && tlb_read(tlb, state->amd64_ip + 1, &imm, 1))
            insn->peek_shift_count = imm; // the decoder stops AT the ModRM byte
    }
    state->amd64_ip = ip;
    return ok;
}

// ---- amd64: flags nobody reads are not computed ----
//
// The amd64 gadgets deposit every arithmetic flag eagerly -- CF, OF, AF, ZF,
// SF and PF, a branch apiece -- after every add, sub, logic op, shift and
// inc/dec. In 7-Zip that was 28% of the amd64 guest's time (2026-10-04), and
// almost all of it is thrown away: x86 code overwrites the flags with the next
// arithmetic instruction long before anything branches on them.
//
// So translation tracks, within a block, the last flag-producing gadget whose
// flags nothing has read yet. When a later instruction writes every flag that
// producer computed (without reading any first), the producer's gadget word is
// patched to its no-flags twin (the "_nf" gadgets, math.S AMD64_NF). Anything
// that might read flags -- a jcc, setcc, cmov, adc, pushf, a string compare, a
// syscall, any instruction this table does not know, a bridge to the
// interpreter, and the end of the block -- leaves the producer as it was. The
// classification only has to be right in one direction: calling a non-reader a
// reader, or a writer a non-writer, costs speed, never correctness.
//
// What is given up: a SYNCHRONOUS fault taken between a skipped producer and
// the instruction that overwrites its flags shows the handler (and a ptrace
// stop) the flags as they were before the producer -- flags the program itself
// never reads. Asynchronous signals and single-stepping only ever see a block
// boundary, where every pending producer was left whole.
#define AMD64_FL_CF 0x001u
#define AMD64_FL_PF 0x004u
#define AMD64_FL_AF 0x010u
#define AMD64_FL_ZF 0x040u
#define AMD64_FL_SF 0x080u
#define AMD64_FL_OF 0x800u
#define AMD64_FL_ALL (AMD64_FL_CF | AMD64_FL_PF | AMD64_FL_AF | AMD64_FL_ZF | AMD64_FL_SF | AMD64_FL_OF)

// Which of the six flags an instruction reads, and which it DEFINITELY writes
// (a write that depends on a run-time count, or leaves a flag undefined, is
// not counted). Unknown instructions read everything.
static void amd64_flag_rw(const struct amd64_jit_insn *insn, unsigned *r, unsigned *w) {
    unsigned reg = insn->has_modrm ? ((insn->modrm >> 3) & 7) : 0;
    *r = 0;
    *w = 0;
    if (!insn->two_byte_opcode) {
        byte_t op = insn->opcode;
        if (op <= 0x3d && (op & 7) <= 5 && op != 0x0f) {
            unsigned group = op >> 3; // 0 add 1 or 2 adc 3 sbb 4 and 5 sub 6 xor 7 cmp
            if (group == 2 || group == 3)
                *r = AMD64_FL_CF;
            *w = AMD64_FL_ALL;
            return;
        }
        if ((op >= 0x50 && op <= 0x5f) || op == 0x63 || op == 0x68 || op == 0x6a ||
                (op >= 0x86 && op <= 0x8b) || op == 0x8d || op == 0x8f ||
                (op >= 0x90 && op <= 0x99) || (op >= 0xa0 && op <= 0xa5) ||
                (op >= 0xaa && op <= 0xad) || (op >= 0xb0 && op <= 0xbf) ||
                op == 0xc6 || op == 0xc7 || op == 0xc9 || op == 0xfc || op == 0xfd)
            return; // moves, push/pop, lea, xchg, cwde/cdq, movs/stos/lods, cld/std
        switch (op) {
            case 0x69: case 0x6b: *w = AMD64_FL_CF | AMD64_FL_OF; return; // imul
            case 0x80: case 0x81: case 0x83:
                if (reg == 2 || reg == 3)
                    *r = AMD64_FL_CF;
                *w = AMD64_FL_ALL;
                return;
            case 0x84: case 0x85: case 0xa8: case 0xa9: *w = AMD64_FL_ALL; return; // test
            case 0x9e: *w = AMD64_FL_ALL & ~AMD64_FL_OF; return; // sahf
            case 0xc0: case 0xc1: case 0xd0: case 0xd1: case 0xd2: case 0xd3:
                if (reg == 2 || reg == 3)
                    break; // rcl/rcr read CF
                // shl/shr/sar by a known nonzero (masked) count: every AOK
                // shift path -- the gadgets and amd64_set_shift_flags -- then
                // sets all six, OF and AF included (0 where x86 leaves them
                // undefined). By CL, or a zero count, nothing for sure.
                if ((reg == 4 || reg == 5 || reg == 7) && insn->peek_shift_count > 0 &&
                        (insn->peek_shift_count &
                         ((insn->rex.w && (op & 1)) ? 0x3f : 0x1f)) != 0)
                    *w = AMD64_FL_ALL;
                return;
            case 0xd8: case 0xd9: case 0xda: case 0xdb:
            case 0xdc: case 0xdd: case 0xde: case 0xdf:
                // x87: FCOMI/FUCOMI(P) write all six, FCMOVcc reads CF ZF PF,
                // nothing else touches them (x87.S). A memory form's address
                // registers are not flags.
                if (insn->has_modrm && (insn->modrm >> 6) == 3) {
                    if ((op == 0xdb || op == 0xdf) && (reg == 5 || reg == 6))
                        *w = AMD64_FL_ALL;
                    else if ((op == 0xda || op == 0xdb) && reg < 4)
                        *r = AMD64_FL_CF | AMD64_FL_ZF | AMD64_FL_PF;
                }
                return;
            case 0xf5: *r = AMD64_FL_CF; *w = AMD64_FL_CF; return; // cmc
            case 0xf6: case 0xf7:
                if (reg <= 1 || reg == 3)
                    *w = AMD64_FL_ALL; // test, neg
                else if (reg == 4 || reg == 5)
                    *w = AMD64_FL_CF | AMD64_FL_OF; // mul, imul
                return; // not; div/idiv leave them undefined
            case 0xf8: case 0xf9: *w = AMD64_FL_CF; return; // clc, stc
            case 0xfe: case 0xff:
                if (reg <= 1) {
                    *w = AMD64_FL_ALL & ~AMD64_FL_CF; // inc/dec keep CF
                    return;
                }
                if (op == 0xff && reg == 6)
                    return; // push
                break;
        }
        *r = AMD64_FL_ALL;
        return;
    }
    byte_t op2 = insn->op2;
    if (op2 == 0x2e || op2 == 0x2f || op2 == 0xb0 || op2 == 0xb1 || op2 == 0xc0 || op2 == 0xc1) {
        *w = AMD64_FL_ALL; // (u)comis*, cmpxchg, xadd
        return;
    }
    if (op2 == 0xaf) { *w = AMD64_FL_CF | AMD64_FL_OF; return; } // imul
    if (op2 == 0xa3 || op2 == 0xab || op2 == 0xb3 || op2 == 0xbb ||
            (op2 == 0xba && reg >= 4)) {
        *w = AMD64_FL_CF; // bt/bts/btr/btc
        return;
    }
    if (op2 == 0x0d || op2 == 0x18 || op2 == 0x1f || (op2 >= 0x10 && op2 <= 0x17) ||
            (op2 >= 0x28 && op2 <= 0x2d) || (op2 >= 0x50 && op2 <= 0x7f) ||
            op2 == 0xa2 || op2 == 0xa4 || op2 == 0xa5 || op2 == 0xac || op2 == 0xad ||
            op2 == 0xb6 || op2 == 0xb7 || op2 == 0xbe || op2 == 0xbf ||
            (op2 >= 0xc2 && op2 <= 0xc6) || (op2 >= 0xc8 && op2 <= 0xcf) || op2 >= 0xd0)
        return; // SSE/MMX, nops, prefetch, cpuid, shld/shrd, movzx/movsx, bswap
    *r = AMD64_FL_ALL; // jcc, setcc, cmov, syscall, 0F 38/3A (ptest...), anything else
}

#if defined(__aarch64__)
#define AMD64_SPEC_TWIN_BITS 15 // 32768 slots, > 2 x the 8932 pairs
#define AMD64_SPEC_TWIN_SLOTS (1u << AMD64_SPEC_TWIN_BITS)
static unsigned long amd64_spec_twin_full[AMD64_SPEC_TWIN_SLOTS];
static unsigned long amd64_spec_twin_nf[AMD64_SPEC_TWIN_SLOTS];
static unsigned short amd64_spec_twin_writes[AMD64_SPEC_TWIN_SLOTS];
static pthread_once_t amd64_spec_twin_once = PTHREAD_ONCE_INIT;

static unsigned amd64_spec_twin_slot(unsigned long g) {
    return (unsigned) ((g >> 2) * 0x9e3779b97f4a7c15ull >> (64 - AMD64_SPEC_TWIN_BITS));
}

static void amd64_spec_twin_init(void) {
    extern void (*const amd64_arr_gadgets[])(void), (*const amd64_arr_nf_gadgets[])(void);
    extern void (*const amd64_ari_gadgets[])(void), (*const amd64_ari_nf_gadgets[])(void);
    extern void (*const amd64_lrr_gadgets[])(void), (*const amd64_lrr_nf_gadgets[])(void);
    extern void (*const amd64_lri_gadgets[])(void), (*const amd64_lri_nf_gadgets[])(void);
    extern void (*const amd64_slo_gadgets[])(void), (*const amd64_slo_nf_gadgets[])(void);
    extern void (*const amd64_shi_gadgets[])(void), (*const amd64_shi_nf_gadgets[])(void);
    extern void (*const amd64_idr_gadgets[])(void), (*const amd64_idr_nf_gadgets[])(void);
    extern void (*const amd64_sim_gadgets[])(void), (*const amd64_sim_nf_gadgets[])(void);
    extern void (*const amd64_imr_gadgets[])(void), (*const amd64_imr_nf_gadgets[])(void);
    extern void (*const amd64_imi_gadgets[])(void), (*const amd64_imi_nf_gadgets[])(void);
    extern void (*const amd64_neg_gadgets[])(void), (*const amd64_neg_nf_gadgets[])(void);
    extern void (*const amd64_sri_gadgets[])(void), (*const amd64_sri_nf_gadgets[])(void);
    extern void (*const amd64_roi_gadgets[])(void), (*const amd64_roi_nf_gadgets[])(void);
    extern void (*const amd64_srr_gadgets[])(void), (*const amd64_srr_nf_gadgets[])(void);
    static const struct {
        void (*const *full)(void); void (*const *nf)(void); unsigned n; unsigned writes;
    } fams[] = {
        {amd64_arr_gadgets, amd64_arr_nf_gadgets, 2 * 2 * 256, AMD64_FL_ALL},
        {amd64_ari_gadgets, amd64_ari_nf_gadgets, 2 * 2 * 16, AMD64_FL_ALL},
        {amd64_lrr_gadgets, amd64_lrr_nf_gadgets, 3 * 2 * 256, AMD64_FL_ALL},
        {amd64_lri_gadgets, amd64_lri_nf_gadgets, 3 * 2 * 16, AMD64_FL_ALL},
        {amd64_slo_gadgets, amd64_slo_nf_gadgets, 7 * 2 * 16 * 18, AMD64_FL_ALL},
        {amd64_shi_gadgets, amd64_shi_nf_gadgets, 3 * 2 * 16, AMD64_FL_ALL},
        {amd64_idr_gadgets, amd64_idr_nf_gadgets, 2 * 2 * 16, AMD64_FL_ALL & ~AMD64_FL_CF},
        {amd64_sim_gadgets, amd64_sim_nf_gadgets, 2 * 2 * 18, AMD64_FL_ALL & ~AMD64_FL_CF},
        {amd64_imr_gadgets, amd64_imr_nf_gadgets, 2 * 256, AMD64_FL_CF | AMD64_FL_OF},
        {amd64_imi_gadgets, amd64_imi_nf_gadgets, 2 * 256, AMD64_FL_CF | AMD64_FL_OF},
        {amd64_neg_gadgets, amd64_neg_nf_gadgets, 2 * 16, AMD64_FL_ALL},
        {amd64_sri_gadgets, amd64_sri_nf_gadgets, 5 * 2 * 18, AMD64_FL_ALL},
        {amd64_srr_gadgets, amd64_srr_nf_gadgets, 2 * 2 * 9 * 18, AMD64_FL_ALL},
        // OF only for a rotate by one, else left as it was -- by the _nf twin too
        {amd64_roi_gadgets, amd64_roi_nf_gadgets, 2 * 2 * 16, AMD64_FL_CF | AMD64_FL_OF},
    };
    for (unsigned f = 0; f < sizeof(fams) / sizeof(fams[0]); f++) {
        for (unsigned i = 0; i < fams[f].n; i++) {
            unsigned long full = (unsigned long) fams[f].full[i];
            unsigned slot = amd64_spec_twin_slot(full);
            while (amd64_spec_twin_full[slot] != 0)
                slot = (slot + 1) & (AMD64_SPEC_TWIN_SLOTS - 1);
            amd64_spec_twin_full[slot] = full;
            amd64_spec_twin_nf[slot] = (unsigned long) fams[f].nf[i];
            amd64_spec_twin_writes[slot] = (unsigned short) fams[f].writes;
        }
    }
}

static unsigned long amd64_spec_twin(unsigned long g, unsigned *writes) {
    pthread_once(&amd64_spec_twin_once, amd64_spec_twin_init);
    for (unsigned slot = amd64_spec_twin_slot(g); amd64_spec_twin_full[slot] != 0;
            slot = (slot + 1) & (AMD64_SPEC_TWIN_SLOTS - 1)) {
        if (amd64_spec_twin_full[slot] == g) {
            *writes = amd64_spec_twin_writes[slot];
            return amd64_spec_twin_nf[slot];
        }
    }
    return 0;
}

// Full flag-producing gadget -> its no-flags twin, and the flags it writes.
static unsigned long amd64_flags_twin(unsigned long g, unsigned *writes) {
#define AMD64_NF_PAIR(name) \
    extern void gadget_amd64_##name(void), gadget_amd64_##name##_nf(void);
    AMD64_NF_PAIR(cached_arith_reg_reg) AMD64_NF_PAIR(arith_reg_reg)
    AMD64_NF_PAIR(cached_arith_reg_imm) AMD64_NF_PAIR(arith_reg_imm)
    AMD64_NF_PAIR(cached_logic_reg_imm) AMD64_NF_PAIR(cached_logic_reg_reg)
    AMD64_NF_PAIR(cached_shift_reg_count)
    AMD64_NF_PAIR(loadop_arith32) AMD64_NF_PAIR(loadop_arith64)
    AMD64_NF_PAIR(opstore_arith32) AMD64_NF_PAIR(opstore_arith64)
    AMD64_NF_PAIR(incdec_reg32) AMD64_NF_PAIR(incdec_reg64)
#undef AMD64_NF_PAIR
    static const struct { void (*full)(void), (*nf)(void); unsigned writes; } twins[] = {
        {gadget_amd64_cached_arith_reg_reg, gadget_amd64_cached_arith_reg_reg_nf, AMD64_FL_ALL},
        {gadget_amd64_arith_reg_reg, gadget_amd64_arith_reg_reg_nf, AMD64_FL_ALL},
        {gadget_amd64_cached_arith_reg_imm, gadget_amd64_cached_arith_reg_imm_nf, AMD64_FL_ALL},
        {gadget_amd64_arith_reg_imm, gadget_amd64_arith_reg_imm_nf, AMD64_FL_ALL},
        {gadget_amd64_cached_logic_reg_imm, gadget_amd64_cached_logic_reg_imm_nf, AMD64_FL_ALL},
        {gadget_amd64_cached_logic_reg_reg, gadget_amd64_cached_logic_reg_reg_nf, AMD64_FL_ALL},
        {gadget_amd64_cached_shift_reg_count, gadget_amd64_cached_shift_reg_count_nf, AMD64_FL_ALL},
        {gadget_amd64_loadop_arith32, gadget_amd64_loadop_arith32_nf, AMD64_FL_ALL},
        {gadget_amd64_loadop_arith64, gadget_amd64_loadop_arith64_nf, AMD64_FL_ALL},
        {gadget_amd64_opstore_arith32, gadget_amd64_opstore_arith32_nf, AMD64_FL_ALL},
        {gadget_amd64_opstore_arith64, gadget_amd64_opstore_arith64_nf, AMD64_FL_ALL},
        {gadget_amd64_incdec_reg32, gadget_amd64_incdec_reg32_nf, AMD64_FL_ALL & ~AMD64_FL_CF},
        {gadget_amd64_incdec_reg64, gadget_amd64_incdec_reg64_nf, AMD64_FL_ALL & ~AMD64_FL_CF},
    };
    for (unsigned i = 0; i < sizeof(twins) / sizeof(twins[0]); i++) {
        if ((unsigned long) twins[i].full == g) {
            *writes = twins[i].writes;
            return (unsigned long) twins[i].nf;
        }
    }
    // The register-specialised arith/logic/shift/inc-dec gadgets (math.S
    // amd64_arr/ari/lrr/lri/slo/shi/idr/sim/imr/imi/neg/sri/srr/roi), 8932 pairs, through a hash table
    // built once.
    return amd64_spec_twin(g, writes);
}
#endif

// After each amd64 instruction is translated: settle the pending producer
// against this instruction's flag reads and writes, then make this
// instruction the pending producer if it emitted a gadget that has a twin.
// insn is NULL when the instruction did not translate (a bridge or fallback),
// which counts as reading everything.
static void amd64_flags_note(struct gen_state *state, const struct amd64_jit_insn *insn,
        unsigned emitted_from) {
#if defined(__aarch64__)
    if (!(amd64_jit_fuse_mask() & JIT_FUSE_AMD64_DEADFLAGS)) {
        state->amd64_flags_pending_slot = -1;
        return;
    }
    unsigned r = AMD64_FL_ALL, w = 0;
    if (insn != NULL)
        amd64_flag_rw(insn, &r, &w);
    int slot = state->amd64_flags_pending_slot;
    if (slot >= 0) {
        if (r & state->amd64_flags_pending_live) {
            state->amd64_flags_pending_slot = -1; // read: the producer stays whole
        } else {
            state->amd64_flags_pending_live &= ~w;
            if (state->amd64_flags_pending_live == 0) {
                // Only if the word is still the producer: a later rewrite of
                // the stream (a fusion truncating and re-emitting) must win.
                if ((unsigned) slot < state->size &&
                        state->block->code[slot] == state->amd64_flags_pending_full)
                    state->block->code[slot] = state->amd64_flags_pending_nf;
                state->amd64_flags_pending_slot = -1;
            }
        }
    }
    if (insn == NULL)
        return;
    // This instruction as a producer: exactly one twin-bearing gadget word in
    // what it emitted (an operand word that happened to equal a gadget
    // address would make two, and then nothing is risked).
    int found = -1;
    unsigned long nf = 0;
    unsigned writes = 0;
    for (unsigned i = emitted_from; i < state->size; i++) {
        unsigned wr;
        unsigned long twin = amd64_flags_twin(state->block->code[i], &wr);
        if (twin == 0)
            continue;
        if (found >= 0)
            return;
        found = (int) i;
        nf = twin;
        writes = wr;
    }
    if (found >= 0 && (r & writes) == 0) {
        state->amd64_flags_pending_slot = found;
        state->amd64_flags_pending_full = state->block->code[found];
        state->amd64_flags_pending_nf = nf;
        state->amd64_flags_pending_live = writes;
    }
#else
    (void) state; (void) insn; (void) emitted_from;
#endif
}

static void gen(struct gen_state *state, unsigned long thing) {
    assert(state->size <= state->capacity);
    if (state->size >= state->capacity) {
        state->capacity *= 2;
        struct jit_block *bigger_block = realloc(state->block,
                sizeof(struct jit_block) + state->capacity * sizeof(unsigned long));
        if (bigger_block == NULL) {
            if (state->oom_active)
                // _longjmp to match the _setjmp in jit_block_compile_common:
                // no signal-mask restore, hence no sigprocmask syscall.
                _longjmp(state->oom_recovery, 1);
            die("out of memory while jitting");
        }
        state->block = bigger_block;
    }
    assert(state->size < state->capacity);
    state->block->code[state->size++] = thing;
}

void gen_raw(struct gen_state *state, unsigned long word) {
    gen(state, word);
}

static void gen_amd64_emit_rip(struct gen_state *state, guest_addr_t rip) {
    state->amd64_deferred_rip_valid = false;
#if defined(__aarch64__)
    extern void gadget_amd64_set_rip(void);
    gen(state, (unsigned long) gadget_amd64_set_rip);
    gen(state, (unsigned long) rip);
#else
    (void) rip;   // amd64 JIT gadgets are aarch64-only; x86_64 bridges to interp
#endif
}

static void gen_amd64_flush_reg_cache(struct gen_state *state) {
#if defined(__aarch64__)
    if (state->amd64_reg_cache_valid && state->amd64_reg_cache_dirty) {
        extern void gadget_amd64_store_low8_reg_cache(void);
        gen(state, (unsigned long) gadget_amd64_store_low8_reg_cache);
    }
#endif
    state->amd64_reg_cache_valid = false;
    state->amd64_reg_cache_dirty = false;
}

__attribute__((unused)) static void gen_amd64_ensure_reg_cache(struct gen_state *state) {
#if defined(__aarch64__)
    if (!state->amd64_reg_cache_valid) {
        extern void gadget_amd64_load_low8_reg_cache(void);
        gen(state, (unsigned long) gadget_amd64_load_low8_reg_cache);
        state->amd64_reg_cache_valid = true;
        state->amd64_reg_cache_dirty = false;
    }
#else
    (void) state;
#endif
}

// Before a gadget that reads guest registers from CPU_amd64_regs but writes
// none (an address base or index, a value to store): memory must be current,
// but the cache stays loaded and right, so it is written back if dirty and
// not reloaded after.
__attribute__((unused)) static void gen_amd64_writeback_reg_cache(struct gen_state *state) {
#if defined(__aarch64__)
    if (state->amd64_reg_cache_valid && state->amd64_reg_cache_dirty) {
        extern void gadget_amd64_store_low8_reg_cache(void);
        gen(state, (unsigned long) gadget_amd64_store_low8_reg_cache);
        state->amd64_reg_cache_dirty = false;
    }
#else
    gen_amd64_flush_reg_cache(state);
#endif
}

// Before a gadget that reads any guest register from CPU_amd64_regs and writes
// only dst. r8-r15 are never in the cache, so for one of those it stays loaded.
// The gadget must leave x20-x27 alone: amd64_alu_mem/_ri/_rr, amd64_shift_mem/
// _rr, maskmov, the masked vector moves and pcmp?str? use them, and flush.
__attribute__((unused)) static void gen_amd64_sync_for_dst(struct gen_state *state, unsigned dst) {
    if (dst < 8)
        gen_amd64_flush_reg_cache(state);
    else
        gen_amd64_writeback_reg_cache(state);
}

// The same for one that reads and writes these registers and no others, and
// can neither fault nor leave the block: with both in r8-r15, nothing to do.
__attribute__((unused)) static void gen_amd64_sync_for_regs(struct gen_state *state, unsigned src,
        unsigned dst) {
    if (src < 8 || dst < 8)
        gen_amd64_sync_for_dst(state, dst);
}

__attribute__((unused)) static void gen_amd64_mark_reg_cache_dirty(struct gen_state *state) {
#if defined(__aarch64__)
    state->amd64_reg_cache_dirty = true;
#else
    (void) state;
#endif
}

// Before a branch that chains to another block (jmp, jcc, jrcxz, the fused
// cmp+jcc): the next block starts with the cache loaded (gen_start_amd64),
// so leave it loaded -- reloaded if a flush-style gadget since the last load
// may have changed the registers in memory. It need not be written back:
// the next block starts dirty, and the chain's ways out to C write it back
// (control.S amd64_chain_exit_spill). With the `resident` switch off it is
// written back here as well, which is safe either way, so blocks
// translated with the switch on and off can chain into each other.
// write_back: the branch gadget reads a register from CPU_amd64_regs (jrcxz),
// so memory must be current whatever the switch says.
static void gen_amd64_sync_reg_cache(struct gen_state *state, bool write_back) {
#if defined(__aarch64__)
    if (!state->amd64_reg_cache_valid) {
        gen_amd64_ensure_reg_cache(state);
        return;
    }
    if (state->amd64_reg_cache_dirty &&
            (write_back || !(amd64_jit_fuse_mask() & JIT_FUSE_AMD64_RESIDENT))) {
        extern void gadget_amd64_store_low8_reg_cache(void);
        gen(state, (unsigned long) gadget_amd64_store_low8_reg_cache);
        state->amd64_reg_cache_dirty = false;
    }
#else
    (void) state; (void) write_back;
#endif
}

static void gen_amd64_defer_rip(struct gen_state *state, guest_addr_t rip) {
    state->amd64_deferred_rip = rip;
    state->amd64_deferred_rip_valid = true;
}

static void gen_amd64_flush_rip(struct gen_state *state) {
    if (state->amd64_deferred_rip_valid)
        gen_amd64_emit_rip(state, state->amd64_deferred_rip);
}

static void gen_amd64_jmp_rel(struct gen_state *state, guest_addr_t target_ip) {
    gen_amd64_sync_reg_cache(state, false);
    state->amd64_deferred_rip_valid = false;
#if defined(__aarch64__)
    extern void gadget_amd64_jmp(void);
    gen(state, (unsigned long) gadget_amd64_jmp);
    gen(state, (unsigned long) (target_ip | (1ull << 63)));
    state->jump_ip[0] = state->size - 1;
#else
    (void) target_ip;
#endif
}

// amd64 cmp+jcc fusion: the cached cmp emitters note their stream position
// (x86_fuse_op 3 = reg_imm form, 4 = reg_reg form; same fields the i386
// fusion uses, reset by any other emission via the position check). When
// the jcc immediately follows, rewrite the cmp gadget in place to its
// fused twin (math.S amd64_fused_cmp_*), which deposits the identical
// eager flag state and then branches on the still-live cf/of/result
// registers -- one dispatch and no eflags reload. If the register cache
// is dirty, the flush gadget must run BEFORE the fused cmp+branch (the
// branch ends the block; a flush emitted after it never runs on the taken
// path) -- rewind the cmp words, emit the flush, re-emit. Runtime-safe:
// the store-back doesn't disturb the host cache registers the cmp reads.
#if defined(__aarch64__)
// (U)COMISS/SD + jcc (math.S xf_comis_jcc), for both x86 front ends: the
// compare's own gadget (0-3: comiss ucomiss comisd ucomisd), or -1.
extern void gadget_amd64_xf_comiss_r(void), gadget_amd64_xf_ucomiss_r(void),
       gadget_amd64_xf_comisd_r(void), gadget_amd64_xf_ucomisd_r(void),
       gadget_amd64_xf_comiss_m(void), gadget_amd64_xf_ucomiss_m(void),
       gadget_amd64_xf_comisd_m(void), gadget_amd64_xf_ucomisd_m(void);
static int xf_comis_kind(void (*g)(void), bool mem) {
    static void (*const r[4])(void) = {gadget_amd64_xf_comiss_r, gadget_amd64_xf_ucomiss_r,
        gadget_amd64_xf_comisd_r, gadget_amd64_xf_ucomisd_r};
    static void (*const m[4])(void) = {gadget_amd64_xf_comiss_m, gadget_amd64_xf_ucomiss_m,
        gadget_amd64_xf_comisd_m, gadget_amd64_xf_ucomisd_m};
    for (int i = 0; i < 4; i++)
        if (g == (mem ? m : r)[i])
            return i;
    return -1;
}
#define XF_CJ_CONDS(X, n, f) X(n, f, o) X(n, f, c) X(n, f, z) X(n, f, cz) X(n, f, s) X(n, f, p) X(n, f, sxo) X(n, f, sxoz)
#define XF_CJ_DECL(n, f, c) extern void gadget_amd64_xf_##n##_j##f##_##c##_r(void), \
    gadget_amd64_xf_##n##_jm_##c##_m(void);
#define XF_CJ_DECL_N(X, f) XF_CJ_CONDS(X, comiss, f) XF_CJ_CONDS(X, ucomiss, f) \
    XF_CJ_CONDS(X, comisd, f) XF_CJ_CONDS(X, ucomisd, f)
XF_CJ_DECL_N(XF_CJ_DECL, r) XF_CJ_DECL_N(XF_CJ_DECL, i)
#define XF_CJ_ROW(n, f, c) gadget_amd64_xf_##n##_j##f##_##c##_r,
#define XF_CJ_ROWM(n, f, c) gadget_amd64_xf_##n##_jm_##c##_m,
// form: 0 amd64 register, 1 i386 register, 2 amd64 memory; cond as do_jump's
static void (*xf_comis_jcc_gadget(int kind, unsigned cond, int form))(void) {
    static void (*const t[3][4][8])(void) = {
        {{XF_CJ_CONDS(XF_CJ_ROW, comiss, r)}, {XF_CJ_CONDS(XF_CJ_ROW, ucomiss, r)},
         {XF_CJ_CONDS(XF_CJ_ROW, comisd, r)}, {XF_CJ_CONDS(XF_CJ_ROW, ucomisd, r)}},
        {{XF_CJ_CONDS(XF_CJ_ROW, comiss, i)}, {XF_CJ_CONDS(XF_CJ_ROW, ucomiss, i)},
         {XF_CJ_CONDS(XF_CJ_ROW, comisd, i)}, {XF_CJ_CONDS(XF_CJ_ROW, ucomisd, i)}},
        {{XF_CJ_CONDS(XF_CJ_ROWM, comiss, m)}, {XF_CJ_CONDS(XF_CJ_ROWM, ucomiss, m)},
         {XF_CJ_CONDS(XF_CJ_ROWM, comisd, m)}, {XF_CJ_CONDS(XF_CJ_ROWM, ucomisd, m)}},
    };
    return t[form][kind][cond & 7];
}
#endif

static bool gen_amd64_try_fuse_jcc(struct gen_state *state, unsigned cc) {
#if defined(__aarch64__)
    extern void gadget_amd64_fused_cmp_ri_o(void), gadget_amd64_fused_cmp_ri_c(void),
            gadget_amd64_fused_cmp_ri_z(void), gadget_amd64_fused_cmp_ri_cz(void),
            gadget_amd64_fused_cmp_ri_s(void), gadget_amd64_fused_cmp_ri_sxo(void),
            gadget_amd64_fused_cmp_ri_sxoz(void);
    extern void gadget_amd64_fused_cmp_rr_o(void), gadget_amd64_fused_cmp_rr_c(void),
            gadget_amd64_fused_cmp_rr_z(void), gadget_amd64_fused_cmp_rr_cz(void),
            gadget_amd64_fused_cmp_rr_s(void), gadget_amd64_fused_cmp_rr_sxo(void),
            gadget_amd64_fused_cmp_rr_sxoz(void);
    static void (* const ri[8])(void) = {
        gadget_amd64_fused_cmp_ri_o, gadget_amd64_fused_cmp_ri_c,
        gadget_amd64_fused_cmp_ri_z, gadget_amd64_fused_cmp_ri_cz,
        gadget_amd64_fused_cmp_ri_s, NULL /* parity */,
        gadget_amd64_fused_cmp_ri_sxo, gadget_amd64_fused_cmp_ri_sxoz,
    };
    static void (* const rr[8])(void) = {
        gadget_amd64_fused_cmp_rr_o, gadget_amd64_fused_cmp_rr_c,
        gadget_amd64_fused_cmp_rr_z, gadget_amd64_fused_cmp_rr_cz,
        gadget_amd64_fused_cmp_rr_s, NULL /* parity */,
        gadget_amd64_fused_cmp_rr_sxo, gadget_amd64_fused_cmp_rr_sxoz,
    };
    if (state->x86_fuse_op < 3 || state->x86_fuse_end != state->size)
        return false;
    if (state->x86_fuse_op == 9 || state->x86_fuse_op == 10) {
        // (U)COMISS/SD + jcc (math.S xf_comis_jcc): the register form
        // [g][word] (op 9) or the memory form [g][meta][disp][next_ip][imm]
        // (op 10) becomes the fused gadget with the same words.
        if (!(amd64_jit_fuse_mask() & JIT_FUSE_AMD64_COMISJCC))
            return false;
        bool mem = state->x86_fuse_op == 10;
        unsigned nops = mem ? 4 : 1, slot = state->size - 1 - nops;
        int k = xf_comis_kind((void (*)(void)) state->block->code[slot], mem);
        if (k < 0)
            return false;
        unsigned long saved[4];
        for (unsigned i = 0; i < nops; i++)
            saved[i] = state->block->code[slot + 1 + i];
        state->size = slot;
        gen_amd64_sync_reg_cache(state, false);
        gen(state, (unsigned long) xf_comis_jcc_gadget(k, (cc >> 1) & 7, mem ? 2 : 0));
        for (unsigned i = 0; i < nops; i++)
            gen(state, saved[i]);
        return true;
    }
    if (state->x86_fuse_op >= 5 && state->x86_fuse_op <= 8) {
        // A per-register compare or test: cmp r, r (amd64_crr, op 5), cmp r,
        // imm (amd64_cri, op 6), test r, r (amd64_tst, op 7), test r, imm
        // (amd64_tsi, op 8). Find its table slot, then emit the gadget that
        // does the same for the same registers and branches (math.S
        // amd64_fcr/fch/fhc/fci/ftr/fti). Parity is never fused.
        extern void (*const amd64_crr_gadgets[])(void), (*const amd64_cri_gadgets[])(void);
        extern void (*const amd64_tst_gadgets[])(void), (*const amd64_tsi_gadgets[])(void);
        extern void (*const amd64_fcr_gadgets[])(void), (*const amd64_fci_gadgets[])(void);
        extern void (*const amd64_fch_gadgets[])(void), (*const amd64_fhc_gadgets[])(void);
        extern void (*const amd64_ftr_gadgets[])(void), (*const amd64_fti_gadgets[])(void);
        unsigned c = (cc >> 1) & 7;
        if (c == 5)
            return false;
        bool test = state->x86_fuse_op >= 7, imm = !(state->x86_fuse_op & 1);
        void (*const *from)(void) = test ? (imm ? amd64_tsi_gadgets : amd64_tst_gadgets)
                                         : (imm ? amd64_cri_gadgets : amd64_crr_gadgets);
        unsigned slot = state->size - 1 - (imm ? 1 : 0), n = imm ? 48 : 512, i;
        unsigned long g = state->block->code[slot];
        for (i = 0; i < n; i++)
            if ((unsigned long) from[i] == g)
                break;
        if (i == n)
            return false;
        void (*fused)(void);
        unsigned long word = 0; // the operand word, for the forms that take one
        bool has_word = true, wide; // wide: a form the cmpjcc switch covers
        if (imm) {
            unsigned si = i / 16, reg = i % 16; // si: 0 = 8 bits, 1 = 32, 2 = 64
            fused = (test ? amd64_fti_gadgets : amd64_fci_gadgets)[(c * 3 + si) * 16 + reg];
            word = state->block->code[slot + 1];
            wide = si == 0 || reg >= 8;
        } else {
            unsigned s64 = i / 256, l = (i / 16) % 16, r = i % 16;
            wide = l >= 8 || r >= 8;
            if (!wide) {
                fused = (test ? amd64_ftr_gadgets : amd64_fcr_gadgets)[(c * 2 + s64) * 64 + l * 8 + r];
                has_word = false;
            } else if (test) {
                if (l != r)
                    return false;
                fused = amd64_fti_gadgets[(c * 3 + 1 + s64) * 16 + l]; // test r, -1
                word = s64 ? ~0ul : 0xfffffffful;
            } else {
                unsigned mem = r >= 8 ? r : l; // the operand that is read from its slot
                fused = r >= 8 ? amd64_fch_gadgets[(c * 2 + s64) * 16 + l]
                               : amd64_fhc_gadgets[(c * 2 + s64) * 8 + r];
                word = offsetof(struct cpu_state, amd64_regs) + 8ul * mem;
            }
        }
        if (wide && !(amd64_jit_fuse_mask() & JIT_FUSE_AMD64_CMPJCC))
            return false;
        state->size = slot;
        gen_amd64_sync_reg_cache(state, false);
        gen(state, (unsigned long) fused);
        if (has_word)
            gen(state, word);
        return true;
    }
    void (*fused)(void) = (state->x86_fuse_op == 3 ? ri : rr)[(cc >> 1) & 7];
    if (fused == NULL)
        return false;
    unsigned nops = state->x86_fuse_op == 3 ? 2 : 1; // operand words after the gadget
    unsigned slot = state->size - 1 - nops;
    unsigned long saved[2];
    for (unsigned i = 0; i < nops; i++)
        saved[i] = state->block->code[slot + 1 + i];
    state->size = slot;
    gen_amd64_sync_reg_cache(state, false);
    if (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_ARITHR) {
        // The same compare and branch per register pair (math.S amd64_fcr/fci),
        // from the packed word: opcode 0-7, reg 8-11, rm 12-15, size 16-22.
        extern void (*const amd64_fcr_gadgets[])(void), (*const amd64_fci_gadgets[])(void);
        unsigned long packed = saved[0];
        unsigned reg = (unsigned) ((packed >> 8) & 0xf), rm = (unsigned) ((packed >> 12) & 0xf);
        unsigned s64 = ((packed >> 16) & 0x7f) == 64, c = (cc >> 1) & 7;
        if (state->x86_fuse_op == 3) {
            gen(state, (unsigned long) amd64_fci_gadgets[(c * 3 + 1 + s64) * 16 + rm]);
            gen(state, saved[1]);
        } else {
            unsigned l = (packed & 2) ? reg : rm, r = (packed & 2) ? rm : reg;
            gen(state, (unsigned long) amd64_fcr_gadgets[(c * 2 + s64) * 64 + l * 8 + r]);
        }
        return true;
    }
    gen(state, (unsigned long) fused);
    for (unsigned i = 0; i < nops; i++)
        gen(state, saved[i]);
    return true;
#else
    (void) state; (void) cc;
    return false;
#endif
}

// Emit a native amd64 conditional jump. The 16 x86 condition codes map onto the
// 8 do_jump base conditions (base = cc>>1) plus a swap of the two targets for the
// negated (odd) codes. The gadget evaluates the condition from the eager eflags,
// sets CPU_amd64_rip to the taken-or-else target, and exits the block (the main
// loop resolves the dynamic target, exactly as the bridge did but without the
// gadget->C->gadget round-trip). flush + invalidate the deferred rip like
// gen_amd64_jmp_rel; the gadget writes rip itself, so no static link.
static void gen_amd64_jcc(struct gen_state *state, unsigned cc,
        guest_addr_t target_ip, guest_addr_t next_ip) {
#if defined(__aarch64__)
    extern void gadget_amd64_jcc_o(void), gadget_amd64_jcc_c(void),
            gadget_amd64_jcc_z(void), gadget_amd64_jcc_cz(void),
            gadget_amd64_jcc_s(void), gadget_amd64_jcc_p(void),
            gadget_amd64_jcc_sxo(void), gadget_amd64_jcc_sxoz(void);
    static void (* const gadgets[8])(void) = {
        gadget_amd64_jcc_o, gadget_amd64_jcc_c, gadget_amd64_jcc_z, gadget_amd64_jcc_cz,
        gadget_amd64_jcc_s, gadget_amd64_jcc_p, gadget_amd64_jcc_sxo, gadget_amd64_jcc_sxoz,
    };
    bool swap = cc & 1;
    if (gen_amd64_try_fuse_jcc(state, cc)) {
        state->amd64_deferred_rip_valid = false;
        // bit-63 tagged for amd64_branch_dispatch; the frontend patches a
        // matching word to the successor block's code (block chaining).
        gen(state, (unsigned long) ((swap ? next_ip : target_ip) | (1ull << 63)));
        state->jump_ip[0] = state->size - 1;
        gen(state, (unsigned long) ((swap ? target_ip : next_ip) | (1ull << 63)));
        state->jump_ip[1] = state->size - 1;
        return;
    }
    gen_amd64_sync_reg_cache(state, false);
    state->amd64_deferred_rip_valid = false;
    gen(state, (unsigned long) gadgets[(cc >> 1) & 7]);
    gen(state, (unsigned long) ((swap ? next_ip : target_ip) | (1ull << 63)));   // taken
    state->jump_ip[0] = state->size - 1;
    gen(state, (unsigned long) ((swap ? target_ip : next_ip) | (1ull << 63)));   // else
    state->jump_ip[1] = state->size - 1;
#else
    (void) state; (void) cc; (void) target_ip; (void) next_ip;
#endif
}

// JRCXZ (0xe3): branch if RCX == 0. A conditional branch with a register test
// instead of a flag test, so it is chained like a jcc (tagged operands +
// jump_ip) rather than exiting the block the way LOOP does.
static void gen_amd64_jrcxz(struct gen_state *state,
        guest_addr_t target_ip, guest_addr_t next_ip) {
#if defined(__aarch64__)
    extern void gadget_amd64_jrcxz(void);
    gen_amd64_sync_reg_cache(state, true); // the gadget reads RCX from memory
    state->amd64_deferred_rip_valid = false;
    gen(state, (unsigned long) gadget_amd64_jrcxz);
    gen(state, (unsigned long) (target_ip | (1ull << 63)));   // taken
    state->jump_ip[0] = state->size - 1;
    gen(state, (unsigned long) (next_ip | (1ull << 63)));     // else
    state->jump_ip[1] = state->size - 1;
#else
    (void) state; (void) target_ip; (void) next_ip;
#endif
}

// LOOP (0xe2) / LOOPE (0xe1) / LOOPNE (0xe0): decrement RCX + conditional branch, like
// a jcc with an extra counter step. Native gadget (flush-style; the gadget exits the
// block via b jit_ret). operand 0 = taken target, operand 1 = else (fall-through).
static void gen_amd64_loop(struct gen_state *state, unsigned opcode,
        guest_addr_t target_ip, guest_addr_t next_ip) {
#if defined(__aarch64__)
    extern void gadget_amd64_loop(void), gadget_amd64_loope(void),
            gadget_amd64_loopne(void);
    gen_amd64_flush_reg_cache(state);
    state->amd64_deferred_rip_valid = false;
    gen(state, (unsigned long) (opcode == 0xe2 ? gadget_amd64_loop
                : opcode == 0xe1 ? gadget_amd64_loope : gadget_amd64_loopne));
    gen(state, (unsigned long) target_ip);   // operand 0: taken
    gen(state, (unsigned long) next_ip);      // operand 1: else (fall-through)
#else
    (void) state; (void) opcode; (void) target_ip; (void) next_ip;
#endif
}

__attribute__((unused)) static bool amd64_jit_low8_reg(unsigned reg) {
    return reg < 8;
}

// The register-specialised families (math.S amd64_arr/lrr/ari/lri/shi) take
// any of the sixteen registers: rax..rdi in the cache, r8-r15 in their
// CPU_amd64_regs slot. The cache only has to be loaded when one of the
// operands is in it (pass the same id twice for one operand), and only
// becomes dirty when the destination is. Not for the memory families
// (sld/sst/slo): their slow paths store x20-x27 unconditionally, so the
// cache must be loaded before them whatever the operands.
__attribute__((unused)) static void gen_amd64_r16_enter(struct gen_state *state, unsigned a, unsigned b) {
    if (amd64_jit_low8_reg(a) || amd64_jit_low8_reg(b))
        gen_amd64_ensure_reg_cache(state);
}

__attribute__((unused)) static void gen_amd64_r16_wrote(struct gen_state *state, unsigned dst) {
    if (amd64_jit_low8_reg(dst))
        gen_amd64_mark_reg_cache_dirty(state);
}

#if defined(__aarch64__)
// test reg, imm, 8 (low byte), 32 or 64 bits, any of the sixteen registers
// (math.S amd64_tsi). value: zero-extended for 8/32, sign-extended for 64.
static void gen_amd64_test_imm(struct gen_state *state, unsigned reg, unsigned size,
        unsigned long value) {
    extern void (*const amd64_tsi_gadgets[])(void);
    unsigned si = size == 8 ? 0 : size == 32 ? 1 : 2;
    gen_amd64_r16_enter(state, reg, reg);
    gen(state, (unsigned long) amd64_tsi_gadgets[si * 16 + reg]);
    gen(state, value);
    state->x86_fuse_op = 8; // fusable with a jcc (amd64_fti)
    state->x86_fuse_end = state->size;
}

// cmp reg, imm: the same for math.S amd64_cri. Not for ah..bh.
static void gen_amd64_cmp_imm(struct gen_state *state, unsigned reg, unsigned size,
        unsigned long value) {
    extern void (*const amd64_cri_gadgets[])(void);
    unsigned si = size == 8 ? 0 : size == 32 ? 1 : 2;
    gen_amd64_r16_enter(state, reg, reg);
    gen(state, (unsigned long) amd64_cri_gadgets[si * 16 + reg]);
    gen(state, si == 0 ? value & 0xff : value);
    state->x86_fuse_op = 6; // fusable with a jcc (amd64_fci)
    state->x86_fuse_end = state->size;
}

// mov r32/r64, imm into any of the sixteen registers: the movi gadgets of
// the lea table (math.S amd64_lea16, base 16). False for 8/16 bits.
static bool gen_amd64_mov_imm(struct gen_state *state, unsigned reg, unsigned size,
        unsigned long value) {
    extern void (*const amd64_lea_gadgets[])(void);
    if ((size != 32 && size != 64) || !(amd64_jit_fuse_mask() & JIT_FUSE_AMD64_MOVR))
        return false;
    gen_amd64_r16_enter(state, reg, reg);
    gen(state, (unsigned long) amd64_lea_gadgets[((size == 64) * 16 + reg) * 18 + 16]);
    gen(state, value);
    gen_amd64_r16_wrote(state, reg);
    return true;
}
#endif

// The memory operand of a register-specialised memory gadget (math.S
// amd64_sld/sst/slo/smx/scb/lea): [base + disp] with any of the sixteen
// registers as the base (slot 0-15, word = disp), [rip + disp] (slot 16,
// word = the address), or an indexed [base + index * scale + disp] (slot 17,
// word = disp, after an amd64_ea gadget that leaves base + index * scale in
// x3; the base may be absent; or %fs:disp / %gs:disp, after amd64_ea_fs/gs).
// False for what the families do not take: a segment override with a base or
// index register, a 32-bit address (0x67), and a bare [disp32]. Loads the
// register cache, which every memory gadget needs (their slow paths and the
// host-fault spill store x20-x27), so callers must not emit anything that
// clobbers x3 between this and their gadget.
__attribute__((unused)) static bool gen_amd64_m16_operand(struct gen_state *state,
        const struct amd64_jit_insn *insn, unsigned long meta, unsigned long disp,
        guest_addr_t next_ip, unsigned *slot, unsigned long *word) {
#if defined(__aarch64__)
    bool has_base = (meta & AMD64_JIT_MEM_HAS_BASE) != 0;
    bool has_index = (meta & AMD64_JIT_MEM_HAS_INDEX) != 0;
    bool rip_rel = (meta & AMD64_JIT_MEM_RIP_REL) != 0;
    if (insn->address_size_prefix || (meta & AMD64_JIT_MEM_ADDR32))
        return false;                           // (a 32-bit address: the generic gadgets truncate it)
    if (meta & (AMD64_JIT_MEM_FS | AMD64_JIT_MEM_GS)) {
        // %fs:disp / %gs:disp alone: x3 = the segment base, then base 17.
        // A segment with a base or index register stays generic.
        extern void gadget_amd64_ea_fs(void), gadget_amd64_ea_gs(void);
        if (rip_rel || has_base || has_index)
            return false;
        gen_amd64_ensure_reg_cache(state);
        gen(state, (unsigned long) ((meta & AMD64_JIT_MEM_FS) ? gadget_amd64_ea_fs : gadget_amd64_ea_gs));
        *slot = 17;
        *word = disp;
        return true;
    }
    if (rip_rel) {
        if (has_base || has_index)
            return false;
        gen_amd64_ensure_reg_cache(state);
        *slot = 16;
        *word = (unsigned long) (next_ip + (int64_t) disp);
        return true;
    }
    if (!has_base && !has_index)
        return false;
    gen_amd64_ensure_reg_cache(state);
    unsigned base = (unsigned) ((meta >> AMD64_JIT_MEM_BASE_SHIFT) & 0xf);
    if (has_index) {
        extern void (*const amd64_ea_gadgets[])(void);
        unsigned index = (unsigned) ((meta >> AMD64_JIT_MEM_INDEX_SHIFT) & 0xf);
        unsigned scale = (unsigned) ((meta >> AMD64_JIT_MEM_SCALE_SHIFT) & 0x3);
        gen(state, (unsigned long) amd64_ea_gadgets[((has_base ? base : 16) * 16 + index) * 4 + scale]);
        *slot = 17;
    } else {
        *slot = base;
    }
    *word = disp;
    return true;
#else
    (void) state; (void) insn; (void) meta; (void) disp; (void) next_ip; (void) slot; (void) word;
    return false;
#endif
}

#if defined(__aarch64__)
// cmp m8, imm8 (op 0) or test m8, imm8 (op 1) on the register cache
// (math.S amd64_sbi). False if the operand is not one the families take.
static bool gen_amd64_byte_imm_mem(struct gen_state *state, const struct amd64_jit_insn *insn,
        unsigned long meta, unsigned long disp, guest_addr_t next_ip, unsigned op, long imm) {
    extern void (*const amd64_sbi_gadgets[])(void);
    unsigned slot;
    unsigned long word;
    if (!(amd64_jit_fuse_mask() & JIT_FUSE_AMD64_MEMR) ||
            !gen_amd64_m16_operand(state, insn, meta, disp, next_ip, &slot, &word))
        return false;
    state->amd64_deferred_rip_valid = false; // the gadget publishes the rip
    gen(state, (unsigned long) amd64_sbi_gadgets[op * 18 + slot]);
    gen(state, word);
    gen(state, (unsigned long) insn->start_ip);
    gen(state, (unsigned long) imm & 0xff);
    return true;
}
#endif

// A byte register operand the amd64_smx/scb gadgets take: the low byte of
// one of the sixteen registers -- any id with a REX prefix, al..bl without
// (ids 4-7 are then ah..bh, which they do not do).
__attribute__((unused)) static bool amd64_low_byte_reg(const struct amd64_jit_insn *insn, unsigned id) {
    return insn->rex.present || id < 4;
}

bool gen_start(guest_addr_t addr, struct gen_state *state) {
    // Real bug (branch-wide i386/amd64 SIGILL regression, caught by the
    // cross-arch benchmark run, bisected to Phase A): gen_start_arm64 sets
    // state->arm64 = true but plain gen_start never set it false, so
    // i386/amd64 block compiles read UNINITIALIZED stack garbage here and,
    // whenever it happened to be nonzero, gen_step() dispatched x86 bytes
    // into the arm64 decoder — instant INT_UNDEFINED/SIGILL for every
    // x86-guest binary.
    state->arm64 = false;
    state->single_step = false;
    state->fp_traps = false;
    state->rcache_scan_end = 0;
    state->arm64_flags_live = false;
    state->arm64_ip = addr;
    state->arm64_orig_ip = addr;
    state->riscv64 = false; // same uninitialized-flag bug class as arm64 above
    state->jitprof = NULL;
    state->riscv64_ip = addr;
    state->riscv64_orig_ip = addr;
    state->ppc64 = false; // the same bug class again
    state->ppc64_ip = addr;
    state->ppc64_orig_ip = addr;
    state->amd64 = false;
    state->x87_apart = false;
    state->amd64_fallback_to_interp = false;
    state->amd64_abort_block_to_interp = false;
    state->amd64_deferred_rip_valid = false;
    state->amd64_reg_cache_valid = false;
    state->amd64_reg_cache_dirty = false;
    state->amd64_flags_pending_slot = -1;
    state->amd64_deferred_rip = addr;
    state->amd64_fallback_ip = addr;
    state->amd64_fallback_opcode = 0;
    state->amd64_fallback_op2 = 0;
    state->amd64_fallback_flags = 0;
    state->x86_fuse_end = 0; // same uninitialized-flag bug class as arm64 above
    state->x86_seg = X86_SEG_NONE;
    state->x86_fuse_op = 0;
    state->x87_run = 0;
    state->x87_run_end = 0;
    state->x87_known = false;
    state->x87_k.end = 0;
    state->x86_fuse_start = 0;
    state->xf_pair_end = 0;
    state->xf_pair_op = 0;
    state->xf_pair_mem = false;
    state->xf_pair_fold = 0;
    state->capacity = JIT_BLOCK_INITIAL_CAPACITY;
    state->size = 0;
    state->ip = addr;
    state->amd64_ip = addr;
    state->amd64_orig_ip = addr;
    state->oom_active = false;
    for (int i = 0; i <= 1; i++) {
        state->jump_ip[i] = 0;
    }
    state->block_patch_ip = 0;

    struct jit_block *block = malloc(sizeof(struct jit_block) + state->capacity * sizeof(unsigned long));
    if (block == NULL) {
        state->block = NULL;
        return false;
    }
    state->block = block;
    block->addr = addr;
    block->in_text = false;
    block->sse_fp = false; // until gen_mmx_enter finds one
    return true;
}

bool gen_start_amd64(guest_addr_t addr, struct gen_state *state) {
    if (!gen_start(addr, state))
        return false;
    state->amd64 = true;
#if defined(__aarch64__)
    // Every amd64 block is entered with the register cache loaded: from C
    // by jit_enter_amd64, from a chained block end by
    // gen_amd64_sync_reg_cache. It may be newer than CPU_amd64_regs (a
    // chained branch need not write it back), so it starts dirty: the
    // block's first flush writes it back.
    state->amd64_reg_cache_valid = true;
    state->amd64_reg_cache_dirty = true;
#endif
    gen_start_x86_profile(addr, state);
    return true;
}

// ISH_JIT_PROFILE for the x86 guests: a counter gadget at the block start
// (gadgets-aarch64/misc.S) and, in gen_step, the bytes each step consumed.
// Only the main compile path calls this (jit.c); aarch64 hosts only.
void gen_start_x86_profile(guest_addr_t addr, struct gen_state *state) {
#if defined(__aarch64__)
    state->jitprof = jitprof_block_new(addr, state->amd64 ? JITPROF_AMD64 : JITPROF_I386);
    if (unlikely(state->jitprof != NULL)) {
        extern void gadget_block_count(void);
        gen(state, (unsigned long) gadget_block_count);
        gen(state, (unsigned long) jitprof_counter(state->jitprof));
    }
#else
    (void) addr; (void) state;
#endif
}

static struct arm64_step *arm64_steps_get(void);

bool gen_start_arm64(guest_addr_t addr, struct gen_state *state) {
    if (!gen_start(addr, state))
        return false;
    state->arm64 = true;
    state->arm64_ip = addr;
    state->arm64_orig_ip = addr;
    state->pair_prev = UINT_MAX;
    state->pair_seen_words = 0;
    state->arm64_nsteps = 0;
    state->arm64_steps = NULL;
    state->arm64_block_pass = false;
    state->arm64_chain_count = 0;
#ifdef ISH_JIT_ARM64_GUEST
    state->jitprof = jitprof_block_new(addr, JITPROF_ARM64);
    // Under ISH_JIT_PROFILE the pairs run a step at a time as always: the
    // profile records what they did (jitprof_note_fused), and is what the
    // stitch table is chosen from.
    state->arm64_block_pass = state->jitprof == NULL &&
        (arm64_jit_fuse_mask() & JIT_FUSE_A64_STITCH) != 0;
    if (state->arm64_block_pass)
        state->arm64_steps = arm64_steps_get();
    if (unlikely(state->jitprof != NULL)) {
        extern void gadget_arm64_block_count(void);
        gen(state, (unsigned long) gadget_arm64_block_count);
        gen(state, (unsigned long) jitprof_counter(state->jitprof));
    }
#endif
    return true;
}

// ---- AArch64 guest code generator ---------------------------------------
// Everything from here through gen_step_arm64 references the arm64-GUEST
// gadget symbols (jit/guest-arm64/*.S), which are AArch64 assembly and only
// assembled when the host gadget set is aarch64 (meson.build defines
// ISH_JIT_ARM64_GUEST there). On other hosts (e.g. the x86_64 CLI build)
// this whole section is compiled out and gen_step_arm64 becomes the clean
// unsupported stub at the #else below — otherwise the static gadget-address
// tables in these functions fail to link.
#ifdef ISH_JIT_ARM64_GUEST

#include "jit/gen/arm64_helpers.inc"

#include "jit/gen/arm64_1_int_memory.inc"

#include "jit/gen/arm64_2_fp_simd.inc"

#include "jit/gen/arm64_3_simd_atomics.inc"

#include "jit/gen/arm64_4_control.inc"
#include "jit/gen/arm64_5_extensions.inc"
#include "jit/gen/arm64_6_half.inc"

int gen_step_arm64(struct gen_state *state, struct tlb *tlb) {
    state->arm64_orig_ip = state->arm64_ip;
    state->orig_ip_extra = 0;
    // ISH_ARM64_TRACE_IP debug probe: run arm64_trace_probe (emu/tlb.c)
    // before the instruction at the traced guest pc.
    if (unlikely(arm64_trace_ip_target() != 0) &&
            state->arm64_ip == arm64_trace_ip_target()) {
        extern void gadget_arm64_trace_probe(void);
        gen(state, (unsigned long) gadget_arm64_trace_probe);
        gen(state, state->arm64_orig_ip);
    }
    // Compare+branch fusion bookkeeping: consume the previous
    // instruction's flags-live claim, and default to NOT live for this
    // one (only the fast flag-setting paths below re-assert it).
    bool arm64_flags_were_live = state->arm64_flags_live;
    state->arm64_flags_live = false;
    (void) arm64_flags_were_live;

    uint32_t insn;
    if (!tlb_read(tlb, state->arm64_ip, &insn, sizeof(insn))) {
        // Instruction fetch from an unmapped page: deliver SIGSEGV with
        // the fault address, not SIGILL — Linux (and the i386/amd64
        // paths, via the SEGFAULT macro's INT_GPF) reports SEGV_MAPERR
        // here. The arm64 interrupt gadget (control.S) stores the code
        // stream's [pc][addr] words into arm64_pc/segfault_addr and
        // clears segfault_was_write; the kernel's GPF handler forwards
        // an unmapped read fault address to handle_page_fault_interrupt,
        // which resolves it or delivers SIGSEGV at that address. arm64
        // instructions are 4-byte aligned, so the fetch never straddles
        // a page and the fetch address IS the faulting address.
        // A page that is mapped but not executable is SEGV_ACCERR, and is
        // not retried: INT_PF_EXEC (emu/interrupt.h).
        extern void gadget_arm64_interrupt(void);
        gen(state, (unsigned long) gadget_arm64_interrupt);
        gen(state, tlb->fetch_denied ? INT_PF_EXEC : INT_GPF);
        gen(state, state->arm64_orig_ip);
        gen(state, state->arm64_orig_ip); // segfault_addr = fetch address
        return 0;
    }
    state->arm64_ip += sizeof(insn);
    if (unlikely(state->jitprof != NULL))
        jitprof_note(state->jitprof, insn);

    int ret;
    if ((ret = gen_arm64_moves_arith(state, tlb, insn, arm64_flags_were_live)) != ARM64_NOT_MINE)
        return ret;
    if ((ret = gen_arm64_loads_stores(state, tlb, insn)) != ARM64_NOT_MINE)
        return ret;
    if ((ret = gen_arm64_simd_moves(state, insn)) != ARM64_NOT_MINE)
        return ret;
    if ((ret = gen_arm64_half(state, insn)) != ARM64_NOT_MINE)
        return ret;
    if ((ret = gen_arm64_extensions(state, insn)) != ARM64_NOT_MINE)
        return ret;
    if ((ret = gen_arm64_fp(state, insn, arm64_flags_were_live)) != ARM64_NOT_MINE)
        return ret;
    if ((ret = gen_arm64_simd_a(state, insn)) != ARM64_NOT_MINE)
        return ret;
    if ((ret = gen_arm64_simd_b(state, insn)) != ARM64_NOT_MINE)
        return ret;
    if ((ret = gen_arm64_crypto(state, insn)) != ARM64_NOT_MINE)
        return ret;
    if ((ret = gen_arm64_atomics(state, insn)) != ARM64_NOT_MINE)
        return ret;
    if ((ret = gen_arm64_branches(state, insn, arm64_flags_were_live)) != ARM64_NOT_MINE)
        return ret;
    if ((ret = gen_arm64_dp_more(state, insn, arm64_flags_were_live)) != ARM64_NOT_MINE)
        return ret;
    if ((ret = gen_arm64_system(state, insn)) != ARM64_NOT_MINE)
        return ret;

    // Not yet ported to a gadget — raise INT_UNDEFINED and end the block
    // here (everything decoded so far in this block still runs; this
    // instruction, when reached, cleanly signals SIGILL instead of being
    // silently misexecuted). The printk names the encoding so the next
    // bring-up gap is identifiable from a plain failure log — this is how
    // each successive real-rootfs blocker in the port has been found.
    printk("WARNING: arm64 JIT: no gadget for insn %#010x at pc %#llx\n",
           insn, (unsigned long long) state->arm64_orig_ip);
    return gen_arm64_undefined(state);
}

#else // !ISH_JIT_ARM64_GUEST

// No aarch64 host gadget set (see the #ifdef header above): there is no
// execution engine for an arm64 guest on this host. Fail loudly at the
// first attempt to compile arm64 guest code — a clear die() beats an
// undefined-symbol link failure or a crash into a missing gadget.
int gen_step_arm64(struct gen_state *state, struct tlb *tlb) {
    (void) tlb;
    die("arm64 guest binaries are not supported on this host "
        "(no aarch64 guest JIT; pc=%#llx)",
        (unsigned long long) state->arm64_ip);
}

#endif // ISH_JIT_ARM64_GUEST

// ---- ppc64 guest: jit/gen_ppc64.c, built only with its aarch64 gadgets ------
#ifndef ISH_JIT_PPC64_GUEST
bool gen_start_ppc64(guest_addr_t addr, struct gen_state *state) {
    (void) addr;
    (void) state;
    die("ppc64 guest block on a host without the ppc64 guest JIT");
}
int gen_step_ppc64(struct gen_state *state, struct tlb *tlb) {
    (void) state;
    (void) tlb;
    die("ppc64 guest block on a host without the ppc64 guest JIT");
}
void gen_exit_ppc64(struct gen_state *state) {
    (void) state;
    die("ppc64 guest block on a host without the ppc64 guest JIT");
}
#endif

#include "jit/gen/riscv64.inc"

static bool gen_fetch_amd64(struct gen_state *state, struct tlb *tlb, void *out, size_t size) {
    if (!tlb_read(tlb, state->amd64_ip, out, size))
        return false;
    state->amd64_ip += size;
    return true;
}

static bool gen_decode_amd64(struct gen_state *state, struct tlb *tlb,
        struct amd64_jit_insn *insn) {
    byte_t byte;

    insn->start_ip = state->amd64_orig_ip;
    insn->end_ip = state->amd64_orig_ip;
    insn->opcode = 0;
    insn->op2 = 0;
    insn->modrm = 0;
    insn->two_byte_opcode = false;
    insn->has_modrm = false;
    insn->operand_size_prefix = false;
    insn->address_size_prefix = false;
    insn->seg_prefix = AMD64_SEG_NONE;
    insn->lock_prefix = false;
    insn->rep_mode = amd64_jit_rep_none;
    insn->rex = (struct amd64_jit_rex_prefix) {0};

    for (;;) {
        if (!gen_fetch_amd64(state, tlb, &byte, sizeof(byte)))
            return false;
        if (byte == 0x66) {
            insn->operand_size_prefix = true;
            continue;
        }
        if (byte == 0x67) {
            insn->address_size_prefix = true;
            continue;
        }
        if (amd64_ignored_segment_prefix(byte)) {
            continue;
        }
        if (byte == 0x64) {
            insn->seg_prefix = AMD64_SEG_FS;
            continue;
        }
        if (byte == 0x65) {
            insn->seg_prefix = AMD64_SEG_GS;
            continue;
        }
        if (byte == 0xf0) {
            insn->lock_prefix = true;
            continue;
        }
        if (byte == 0xf2) {
            insn->rep_mode = amd64_jit_repnz;
            continue;
        }
        if (byte == 0xf3) {
            insn->rep_mode = amd64_jit_repz;
            continue;
        }
        if (byte >= 0x40 && byte <= 0x4f) {
            insn->rex.present = true;
            insn->rex.w = (byte & 8) != 0;
            insn->rex.r = (byte & 4) != 0;
            insn->rex.x = (byte & 2) != 0;
            insn->rex.b = (byte & 1) != 0;
            continue;
        }
        insn->opcode = byte;
        break;
    }

    if (insn->opcode == 0x0f) {
        if (!gen_fetch_amd64(state, tlb, &insn->op2, sizeof(insn->op2)))
            return false;
        insn->two_byte_opcode = true;
    }
    if (amd64_opcode_needs_modrm(insn)) {
        if (!tlb_read(tlb, state->amd64_ip, &insn->modrm, sizeof(insn->modrm)))
            return false;
        insn->has_modrm = true;
    }
    insn->end_ip = state->amd64_ip;
    return true;
}

static bool amd64_jit_plain_prefixes(const struct amd64_jit_insn *insn) {
    return !insn->operand_size_prefix &&
        !insn->address_size_prefix &&
        !insn->seg_prefix &&
        !insn->lock_prefix &&
        insn->rep_mode == amd64_jit_rep_none;
}

static bool amd64_jit_one_byte_plain_prefixes(const struct amd64_jit_insn *insn) {
    return !insn->two_byte_opcode &&
        !insn->operand_size_prefix &&
        !insn->address_size_prefix &&
        !insn->seg_prefix &&
        !insn->lock_prefix &&
        insn->rep_mode == amd64_jit_rep_none;
}

static bool amd64_jit_branch_prefixes(const struct amd64_jit_insn *insn) {
    return !insn->operand_size_prefix &&
        !insn->address_size_prefix &&
        !insn->seg_prefix &&
        !insn->lock_prefix &&
        insn->rep_mode == amd64_jit_rep_none;
}

static bool amd64_jit_one_byte_branch_prefixes(const struct amd64_jit_insn *insn) {
    return !insn->two_byte_opcode && amd64_jit_branch_prefixes(insn);
}

static bool amd64_jit_one_byte_rel_call_prefixes(const struct amd64_jit_insn *insn) {
    // No !operand_size_prefix here on purpose. In 64-bit mode the operand-size
    // prefix is IGNORED on a near call -- which is exactly why the assembler
    // uses 66 as padding in the general-dynamic TLS sequence
    // `66 66 48 e8 <rel32>` (data16 data16 rex64 call __tls_get_addr@plt).
    // libmpfr alone carries 1887 of those and is linked into cc1, so rejecting
    // them was worth 45% of the remaining block fallbacks. This was
    // conservatism, not semantics: emu/amd64_interp.c's own case 0xe8 fetches
    // an int32 rel32 and pushes a 64-bit return address without ever consulting
    // the prefix, so accepting it makes the JIT emit what the interpreter
    // already runs.
    return !insn->two_byte_opcode &&
        !insn->seg_prefix &&
        !insn->lock_prefix &&
        insn->rep_mode == amd64_jit_rep_none;
}

static bool amd64_jit_one_byte_ret_prefixes(const struct amd64_jit_insn *insn) {
    return !insn->two_byte_opcode;
}

static bool amd64_jit_push_pop_prefixes_ok(const struct amd64_jit_insn *insn) {
    if (!amd64_jit_one_byte_plain_prefixes(insn))
        return false;
    if (!insn->rex.present)
        return true;
    return !insn->rex.w && !insn->rex.r && !insn->rex.x;
}

static bool gen_amd64_decode_mem_meta(struct gen_state *state, struct tlb *tlb,
        const struct amd64_jit_insn *insn, unsigned size,
        unsigned long *meta_out, unsigned long *disp_out,
        guest_addr_t *next_ip_out) {
    guest_addr_t ip = state->amd64_ip + 1;
    byte_t modrm = insn->modrm;
    unsigned mod = amd64_modrm_mod(modrm);
    unsigned rm_low = amd64_modrm_rm(modrm);
    unsigned reg_id = amd64_modrm_reg(modrm) | (insn->rex.r ? 8 : 0);
    unsigned base = 0;
    unsigned index = 0;
    unsigned scale = 0;
    bool has_base = false;
    bool has_index = false;
    bool rip_relative = false;
    int32_t disp = 0;

    // A 0x67 that reaches here as a prefix is one gen_step64 left on the
    // instruction because it changes more than the address (the string
    // instructions and their kind): those arms do not come here. An effective
    // address of 32 bits is state->amd64_addr32, marked in the meta word.
    if (mod == 3 || insn->address_size_prefix)
        return false;

    if (rm_low == 4) {
        byte_t sib;
        if (!tlb_read(tlb, ip, &sib, sizeof(sib)))
            return false;
        ip += sizeof(sib);
        unsigned base_low = amd64_modrm_rm(sib);
        unsigned index_low = amd64_modrm_reg(sib);
        scale = (sib >> 6) & 0x3;
        if (index_low != 4 || insn->rex.x) {
            has_index = true;
            index = index_low | (insn->rex.x ? 8 : 0);
        }
        // mod=00 with base=101 means no base + disp32, regardless of REX.B
        // (r13 as a base requires mod=01/10).
        if (mod == 0 && base_low == 5) {
            has_base = false;
        } else {
            has_base = true;
            base = base_low | (insn->rex.b ? 8 : 0);
        }
    } else if (mod == 0 && rm_low == 5) {
        rip_relative = true;
    } else {
        has_base = true;
        base = rm_low | (insn->rex.b ? 8 : 0);
    }

    if (mod == 1) {
        int8_t disp8;
        if (!tlb_read(tlb, ip, &disp8, sizeof(disp8)))
            return false;
        disp = disp8;
        ip += sizeof(disp8);
    } else if (mod == 2 || (mod == 0 && (rm_low == 5 ||
            (rm_low == 4 && !has_base)))) {
        if (!tlb_read(tlb, ip, &disp, sizeof(disp)))
            return false;
        ip += sizeof(disp);
    }

    *meta_out = ((unsigned long) insn->opcode << AMD64_JIT_MEM_OPCODE_SHIFT) |
        ((unsigned long) reg_id << AMD64_JIT_MEM_REG_SHIFT) |
        ((unsigned long) size << AMD64_JIT_MEM_SIZE_SHIFT) |
        ((unsigned long) base << AMD64_JIT_MEM_BASE_SHIFT) |
        ((unsigned long) index << AMD64_JIT_MEM_INDEX_SHIFT) |
        ((unsigned long) scale << AMD64_JIT_MEM_SCALE_SHIFT);
    if (has_base)
        *meta_out |= AMD64_JIT_MEM_HAS_BASE;
    if (has_index)
        *meta_out |= AMD64_JIT_MEM_HAS_INDEX;
    if (rip_relative)
        *meta_out |= AMD64_JIT_MEM_RIP_REL;
    if (insn->seg_prefix == AMD64_SEG_FS)
        *meta_out |= AMD64_JIT_MEM_FS;
    else if (insn->seg_prefix == AMD64_SEG_GS)
        *meta_out |= AMD64_JIT_MEM_GS;
    if (insn->rex.present)
        *meta_out |= AMD64_JIT_MEM_REX_PRESENT;
    if (state->amd64_addr32)
        *meta_out |= AMD64_JIT_MEM_ADDR32;
    // Every 128-bit operand this reaches is legacy SSE (VEX has its own
    // path), and legacy SSE requires it 16-byte aligned -- #GP(0) otherwise,
    // as Linux reports it (camd; tests/manual/x86/sse_align_gp.c) -- except
    // MOVUPS/MOVUPD (0F 10/11), MOVDQU (F3 0F 6F/7F), LDDQU (F2 0F F0) and the
    // SSE4.2 string compares (0F 3A 60-63).
    if (size == 128 && insn->two_byte_opcode) {
        bool unaligned_ok = insn->op2 == 0x10 || insn->op2 == 0x11 ||
            ((insn->op2 == 0x6f || insn->op2 == 0x7f) && insn->rep_mode == amd64_jit_repz) ||
            (insn->op2 == 0xf0 && insn->rep_mode == amd64_jit_repnz) ||
            insn->op2 == 0x3a;
        if (!unaligned_ok)
            *meta_out |= AMD64_JIT_MEM_ALIGN16;
    }
    *disp_out = (unsigned long) (qword_t) (sqword_t) disp;
    *next_ip_out = ip;
    return true;
}

static bool gen_amd64_decode_rm_extent(struct gen_state *state, struct tlb *tlb,
        const struct amd64_jit_insn *insn, guest_addr_t *next_ip_out) {
    guest_addr_t ip = state->amd64_ip + 1;
    byte_t modrm = insn->modrm;
    unsigned mod = amd64_modrm_mod(modrm);
    unsigned rm_low = amd64_modrm_rm(modrm);
    bool has_base = true;

    // (A 0x67 still on the instruction is one gen_step64 left for its arm to
    // take: on a register form -- MASKMOV*'s [rDI] -- the length is the same;
    // on a memory operand, refused, as gen_amd64_decode_mem_meta does.)
    if (insn->address_size_prefix && mod != 3)
        return false;
    if (mod == 3) {
        *next_ip_out = ip;
        return true;
    }
    if (rm_low == 4) {
        byte_t sib;
        if (!tlb_read(tlb, ip, &sib, sizeof(sib)))
            return false;
        ip += sizeof(sib);
        unsigned base_low = amd64_modrm_rm(sib);
        has_base = !(mod == 0 && base_low == 5);
    } else if (mod == 0 && rm_low == 5) {
        has_base = false;
    }

    if (mod == 1) {
        ip += sizeof(int8_t);
    } else if (mod == 2 || (mod == 0 && (rm_low == 5 ||
            (rm_low == 4 && !has_base)))) {
        ip += sizeof(int32_t);
    }
    *next_ip_out = ip;
    return true;
}

static void amd64_bridge_note(void *helper, unsigned long arg0);
static void gen_amd64_helper_tlb_1_retint(struct gen_state *state, void *helper,
        unsigned long arg0) {
    extern void gadget_helper_tlb_1_retint(void);
    amd64_bridge_note(helper, 0);
    gen_amd64_flush_reg_cache(state);
    gen_amd64_flush_rip(state);
    gen(state, (unsigned long) gadget_helper_tlb_1_retint);
    gen(state, (unsigned long) helper);
    gen(state, arg0);
}

#if defined(__aarch64__)
// amd64_raise is an aarch64 gadget (math.S); an x86_64 host's gen_step64 is
// the interpreter-only stub, which has no use for these.
// An exception raised at rip -- the instruction's for a fault, past it for a
// trap -- ending the block (math.S amd64_raise). Returns false, for `return`.
static void gen_amd64_raise_gadget(struct gen_state *state, int interrupt, guest_addr_t rip) {
    extern void gadget_amd64_raise(void);
    gen(state, (unsigned long) gadget_amd64_raise);
    gen(state, (unsigned long) interrupt);
    gen(state, (unsigned long) rip);
}
static bool gen_amd64_raise(struct gen_state *state, int interrupt, guest_addr_t rip) {
    state->amd64_ip = state->amd64_orig_ip;
    gen_amd64_flush_reg_cache(state);
    gen_amd64_flush_rip(state);
    gen_amd64_raise_gadget(state, interrupt, rip);
    gen_exit(state);
    return false;
}

// #UD at the instruction, ending the block. Returns false, for `return`.
__attribute__((unused)) static bool gen_amd64_ud(struct gen_state *state) {
    return gen_amd64_raise(state, INT_UNDEFINED, state->amd64_orig_ip);
}
#endif

#if defined(__aarch64__)
// 0f 00 /0 /1 /4 /5 /6 /7, 0f 01 /0 /1 /4, 0f 02 and 0f 03 (the arm in
// gen_step64 says what they do); m is the ModRM. -1: not one of these.
static int gen_amd64_sys_desc(struct gen_state *state, struct tlb *tlb,
        const struct amd64_jit_insn *insn, byte_t m) {
    unsigned reg = (m >> 3) & 7, mod = m >> 6;
    int kind;                                   // 0-4 UMIP_INST_*, 5-8 LAR LSL VERR VERW
    if (insn->op2 == 0x01)
        kind = mod != 3 && reg <= 1 ? (int) reg : reg == 4 ? 2 : -1;
    else if (insn->op2 == 0x00)
        kind = reg <= 1 ? (int) reg + 3 : reg == 4 ? 7 : reg == 5 ? 8 : reg >= 6 ? 9 : -1;
    else
        kind = insn->op2 == 0x02 ? 5 : 6;
    // In 0f 01, XGETBV (d0), VMCALL (c1) and RDTSCP (f9) have their own arms
    // and the ring-0 forms raised #GP above; every other form -- MONITOR,
    // MWAIT, CLAC, STAC, XEND, XTEST, SERIALIZE, RDPKRU/WRPKRU, the VMX, SVM
    // and AMD-only ones, /5 -- is #UD on the processor CPUID describes (none
    // is advertised; the AMD ones are not Intel's).
    if (kind < 0)
        return insn->op2 == 0x01 && m != 0xc1 && m != 0xd0 && m != 0xf9 ? gen_amd64_ud(state) : -1;
    if (kind == 9)
        return gen_amd64_ud(state);
    unsigned bytes = insn->rex.w ? 8 : insn->operand_size_prefix ? 2 : 4;
    struct amd64_jit_insn mi = *insn;
    mi.modrm = m;
    mi.has_modrm = true;
    unsigned long meta = 0, disp = 0;
    guest_addr_t next_ip = state->amd64_ip + 1;
    if (mod != 3 && !gen_amd64_decode_mem_meta(state, tlb, &mi, 16, &meta, &disp, &next_ip))
        return -1;
    if (mod == 3 && insn->address_size_prefix)
        return -1;
    unsigned rm_reg = (m & 7) | (insn->rex.b ? 8 : 0);
    unsigned r_reg = reg | (insn->rex.r ? 8 : 0);
    state->amd64_ip = next_ip;
    gen_amd64_flush_reg_cache(state);
    gen_amd64_flush_rip(state);
    if (kind <= 4) {
        static const qword_t values[] = {0, 0, 0x80050033, 0, 0x40};
        if (mod != 3) {
            extern void gadget_amd64_umip_mem(void);
            qword_t lo, hi = 0;
            unsigned size = 2;
            if (kind <= 1) {                    // a zero limit and the 64-bit base
                qword_t base = kind == 0 ? 0xfffffffffffe0000ull : 0xffffffffffff0000ull;
                lo = base << 16;
                hi = base >> 48;
                size = 10;
            } else {
                lo = values[kind] & 0xffff;
            }
            gen(state, (unsigned long) gadget_amd64_umip_mem);
            gen(state, meta);
            gen(state, disp);
            gen(state, (unsigned long) next_ip);
            gen(state, (unsigned long) lo);
            gen(state, (unsigned long) hi);
            gen(state, (unsigned long) (size | (unsigned) kind << 8));
            gen(state, (unsigned long) insn->start_ip);
        } else {
            extern void gadget_amd64_umip_reg(void);
            gen(state, (unsigned long) gadget_amd64_umip_reg);
            gen(state, rm_reg);
            gen(state, (unsigned long) values[kind]);
            gen(state, (unsigned long) (bytes | (unsigned) kind << 8));
            gen(state, (unsigned long) insn->start_ip);
        }
    } else {
        extern void gadget_amd64_seg_desc(void);
        gen(state, (unsigned long) gadget_amd64_seg_desc);
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen(state, (unsigned long) ((kind - 5) | (mod != 3 ? 4 : 0) | rm_reg << 4 |
                                    r_reg << 8 | bytes << 12));
    }
    gen_amd64_defer_rip(state, next_ip);
    return true;
}
#endif

// ---------------------------------------------------------------------------
// Bridge inventory. Every gen_amd64_helper_* emission is a place where a
// compiled amd64 block calls back into emu/amd64_interp.c's semantics rather
// than running a gadget -- the block stays compiled, but the instruction is
// still interpreted. There was no counter for these at all: the only amd64 JIT
// statistic was the block-FALLBACK histogram, which counts something different
// and goes to zero while every one of these is still firing.
//
// Counts are per helper and per COMPILE, so they measure how many distinct
// bridge sites exist in the code that ran, not how hot each one is -- blocks
// are cached, so a bridge inside a loop is emitted once and executed forever.
// Breadth here, depth from timing.
//
// Enable with ISH_TRACE_AMD64_BRIDGES=1.
#define AMD64_BRIDGE_SLOTS 256
static void *amd64_bridge_helper[AMD64_BRIDGE_SLOTS];
static unsigned long amd64_bridge_arg0[AMD64_BRIDGE_SLOTS];
static unsigned long amd64_bridge_count[AMD64_BRIDGE_SLOTS];
static unsigned long amd64_bridge_total;

static bool amd64_bridge_stats_enabled(void) {
    static int enabled = -1;
    if (enabled == -1)
        enabled = getenv("ISH_TRACE_AMD64_BRIDGES") != NULL ? 1 : 0;
    return enabled == 1;
}

static void amd64_bridge_dump(void) {
    unsigned distinct = 0;
    for (unsigned i = 0; i < AMD64_BRIDGE_SLOTS; i++)
        if (amd64_bridge_helper[i] != NULL)
            distinct++;
    fprintf(stderr, "[amd64-bridges] total=%lu distinct=%u\n", amd64_bridge_total, distinct);
    for (unsigned i = 0; i < AMD64_BRIDGE_SLOTS; i++) {
        if (amd64_bridge_helper[i] == NULL)
            continue;
        Dl_info info;
        const char *name = dladdr(amd64_bridge_helper[i], &info) && info.dli_sname
            ? info.dli_sname : "?";
        unsigned long pm = amd64_bridge_total
            ? (1000UL * amd64_bridge_count[i] / amd64_bridge_total) : 0;
        fprintf(stderr, "[amd64-bridges]   %-24s op=%02lx%s  %lu  (%lu.%lu%%)\n",
                name, amd64_bridge_arg0[i] & 0xff,
                (amd64_bridge_arg0[i] & 0x100) ? " FS" : "   ",
                amd64_bridge_count[i], pm / 10, pm % 10);
    }
}

static void amd64_bridge_note(void *helper, unsigned long arg0) {
    if (!amd64_bridge_stats_enabled())
        return;
    bool fresh = false;
    for (unsigned i = 0; i < AMD64_BRIDGE_SLOTS; i++) {
        if ((amd64_bridge_helper[i] == helper && amd64_bridge_arg0[i] == arg0) ||
                amd64_bridge_helper[i] == NULL) {
            fresh = amd64_bridge_helper[i] == NULL;
            amd64_bridge_helper[i] = helper;
            amd64_bridge_arg0[i] = arg0;
            amd64_bridge_count[i]++;
            break;
        }
    }
    amd64_bridge_total++;
    // on each new site too, so the last dump names every site that ran
    if (fresh || (amd64_bridge_total >= 8 && (amd64_bridge_total & (amd64_bridge_total - 1)) == 0))
        amd64_bridge_dump();
}

#if defined(__aarch64__)
// The general ALU-with-memory gadget (math.S amd64_alu_mem*): op is the x86
// group (0 add .. 7 cmp) or 8 for TEST. Emits it and returns true, or false
// when gen_amd64_decode_mem_meta can't read the operand (the caller falls
// back). imm_bytes: 0 for a register source, else the immediate's length
// after the ModRM (sign-extended to the operand size).
// fixed_imm >= 0: an immediate the encoding implies (INC/DEC's 1), no bytes.
// extra: more packed bits (1 << 24 keeps CF).
static int gen_amd64_alu_mem_x(struct gen_state *state, struct tlb *tlb,
        const struct amd64_jit_insn *insn, unsigned size, unsigned op,
        bool reg_dst, unsigned imm_bytes, long fixed_imm, unsigned long extra) {
    guest_addr_t next_ip;
    unsigned long meta, disp;
    if (!gen_amd64_decode_mem_meta(state, tlb, insn, size, &meta, &disp, &next_ip))
        return -1;
    uint64_t imm = 0;
    if (fixed_imm >= 0) {
        imm = (uint64_t) fixed_imm;
    } else if (imm_bytes) {
        int64_t v = 0;
        if (imm_bytes == 1) { int8_t b; if (!tlb_read(tlb, next_ip, &b, 1)) return -1; v = b; }
        else if (imm_bytes == 2) { int16_t w; if (!tlb_read(tlb, next_ip, &w, 2)) return -1; v = w; }
        else { int32_t d; if (!tlb_read(tlb, next_ip, &d, 4)) return -1; v = d; }
        imm = (uint64_t) v;
        next_ip += imm_bytes;
    }
    // LOCK is valid on the read-modify-write forms only: #UD elsewhere.
    if (insn->lock_prefix && (reg_dst || op == 7 || op == 8)) {
        state->amd64_ip = state->amd64_orig_ip;
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        gen_amd64_raise_gadget(state, INT_UNDEFINED, (unsigned long) state->amd64_orig_ip);
        gen_exit(state);
        return 0;
    }
    state->amd64_ip = next_ip;
    unsigned long packed = op | (reg_dst ? 1ul << 4 : 0) |
        (imm_bytes || fixed_imm >= 0 ? 1ul << 5 : 0) |
        (insn->lock_prefix ? 1ul << 6 : 0) | extra;
    amd64_jit_debug("alu-mem ip=%llx op=%u size=%u packed=%lx next=%llx",
            (unsigned long long) insn->start_ip, op, size, packed, (unsigned long long) next_ip);
    extern void gadget_amd64_alu_mem8(void), gadget_amd64_alu_mem16(void),
            gadget_amd64_alu_mem32(void), gadget_amd64_alu_mem64(void);
    gen_amd64_flush_reg_cache(state);
    gen_amd64_flush_rip(state);
    gen(state, (unsigned long) (size == 8 ? gadget_amd64_alu_mem8 : size == 16 ? gadget_amd64_alu_mem16
            : size == 32 ? gadget_amd64_alu_mem32 : gadget_amd64_alu_mem64));
    gen(state, meta);
    gen(state, disp);
    gen(state, (unsigned long) next_ip);
    gen(state, packed);
    gen(state, (unsigned long) imm);
    gen_amd64_defer_rip(state, next_ip);
    return 1;
}

static int gen_amd64_alu_mem(struct gen_state *state, struct tlb *tlb,
        const struct amd64_jit_insn *insn, unsigned size, unsigned op,
        bool reg_dst, unsigned imm_bytes) {
    return gen_amd64_alu_mem_x(state, tlb, insn, size, op, reg_dst, imm_bytes, -1, 0);
}

// A register destination, the operation and an immediate: amd64_alu_ri*.
// rm is the ModRM rm field with REX.B folded in; a byte register 4-7 without
// REX is AH..BH.
static void gen_amd64_alu_ri(struct gen_state *state, const struct amd64_jit_insn *insn,
        unsigned size, unsigned op, unsigned raw_rm, uint64_t imm, unsigned long extra) {
    unsigned dst = raw_rm | (insn->rex.b ? 8 : 0);
    bool dst_hi = size == 8 && !insn->rex.present && raw_rm >= 4;
    if (dst_hi)
        dst = raw_rm - 4;
    unsigned long rr = op | ((unsigned long) dst << 4) | ((unsigned long) dst_hi << 8) | extra;
    extern void gadget_amd64_alu_ri8(void), gadget_amd64_alu_ri16(void),
            gadget_amd64_alu_ri32(void), gadget_amd64_alu_ri64(void);
    gen_amd64_flush_reg_cache(state);
    gen(state, (unsigned long) (size == 8 ? gadget_amd64_alu_ri8 : size == 16 ? gadget_amd64_alu_ri16
            : size == 32 ? gadget_amd64_alu_ri32 : gadget_amd64_alu_ri64));
    gen(state, rr);
    gen(state, (unsigned long) imm);
}

// INC/DEC (FE/FF /0 /1) and NOT/NEG (F6/F7 /2 /3), any width, register or
// memory, LOCK on memory: the general ALU gadgets -- INC/DEC are ADD/SUB 1
// keeping CF, NOT and NEG ops 11 and 10. Returns as gen_step64.
static bool gen_amd64_unary(struct gen_state *state, struct tlb *tlb,
        struct amd64_jit_insn *insn, unsigned size, unsigned op, bool keep_cf) {
    guest_addr_t next_ip;
    unsigned long extra = keep_cf ? 1ul << 24 : 0;
    long fixed = op == 10 || op == 11 ? 0 : 1;
    if (amd64_modrm_mod(insn->modrm) != 3) {
        int r = gen_amd64_alu_mem_x(state, tlb, insn, size, op, false, 0, fixed, extra);
        if (r > 0)
            return true;
        if (r == 0)
            return false;
        state->amd64_ip = state->amd64_orig_ip;
        state->amd64_fallback_to_interp = true;
        return false;
    }
    if (insn->lock_prefix) {
        state->amd64_ip = state->amd64_orig_ip;
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        gen_amd64_raise_gadget(state, INT_UNDEFINED, (unsigned long) state->amd64_orig_ip);
        gen_exit(state);
        return false;
    }
    if (!gen_amd64_decode_rm_extent(state, tlb, insn, &next_ip)) {
        state->amd64_ip = state->amd64_orig_ip;
        state->amd64_fallback_to_interp = true;
        return false;
    }
    state->amd64_ip = next_ip;
    amd64_jit_debug("unary ip=%llx opcode=%02x op=%u size=%u next=%llx",
            (unsigned long long) insn->start_ip, insn->opcode, op, size,
            (unsigned long long) next_ip);
    gen_amd64_alu_ri(state, insn, size, op, amd64_modrm_rm(insn->modrm), (uint64_t) fixed, extra);
    gen_amd64_defer_rip(state, next_ip);
    return true;
}
#endif

#include "jit/gen/x87_vex.inc"

#include "jit/gen/evex.inc"

#if defined(__aarch64__)
// Whether a 0x67 prefix on this instruction is inert: it changes only an
// effective address's size, so it does nothing to an instruction without one.
// Toolchains put it where it does nothing on purpose -- the linker relaxes
// `call *foo@GOTPCREL(%rip)` to `addr32 call foo` (libcrypt has 220 of them),
// and OpenSSL's perlasm pads register-only instructions with it -- and the
// arms below refuse any 0x67, so each of those sent its block to the
// interpreter. Not inert: a memory operand (ModRM mod != 3), the string
// instructions, XLAT, MOV moffs, LOOP/JrCXZ, and MASKMOVQ/MASKMOVDQU (and
// VMASKMOVDQU), whose register form stores to [rDI]; 0F 01's register forms
// (MONITOR and its kind take rAX as an address) are left as they were.
static bool amd64_addr32_is_inert(struct gen_state *state, struct tlb *tlb,
        const struct amd64_jit_insn *insn) {
    byte_t m;
    if (!insn->two_byte_opcode) {
        byte_t op = insn->opcode;
        if (op == 0xc4 || op == 0xc5 || op == 0x62) {        // VEX, EVEX: the ModRM after the payload
            unsigned skip = op == 0xc5 ? 1 : op == 0xc4 ? 2 : 3;
            byte_t b1, opc;
            if (!tlb_read(tlb, state->amd64_ip, &b1, 1) || !tlb_read(tlb, state->amd64_ip + skip, &opc, 1))
                return false;
            unsigned map = op == 0xc5 ? 1 : b1 & (op == 0x62 ? 7 : 0x1f);
            if (map == 1 && opc == 0x77)                     // VZEROUPPER/VZEROALL: no ModRM
                return true;
            if (map == 1 && opc == 0xf7)                     // VMASKMOVDQU: [rDI]
                return false;
            return tlb_read(tlb, state->amd64_ip + skip + 1, &m, 1) && (m >> 6) == 3;
        }
        if (insn->has_modrm)
            return amd64_modrm_mod(insn->modrm) == 3;
        return !((op >= 0xa0 && op <= 0xa7) || (op >= 0xaa && op <= 0xaf) || (op >= 0x6c && op <= 0x6f) ||
                op == 0xd7 || (op >= 0xe0 && op <= 0xe3));
    }
    if (insn->op2 == 0x38 || insn->op2 == 0x3a)              // the ModRM after op3
        return tlb_read(tlb, state->amd64_ip + 1, &m, 1) && (m >> 6) == 3;
    if (insn->op2 == 0xf7)
        return false;
    if (insn->op2 == 0x01)                    // MONITOR, MONITORX, CLZERO: rAX is an address
        return tlb_read(tlb, state->amd64_ip, &m, 1) && (m >> 6) == 3 &&   // (the decoder takes no ModRM here)
                m != 0xc8 && m != 0xfa && m != 0xfc;
    if (insn->op2 == 0x00 || insn->op2 == 0x02 || insn->op2 == 0x03)      // (nor here)
        return tlb_read(tlb, state->amd64_ip, &m, 1) && (m >> 6) == 3;
    if (insn->has_modrm)
        return amd64_modrm_mod(insn->modrm) == 3;
    return true;
}

// Whether an effective 0x67 changes only a ModRM memory operand's address:
// any instruction with one but the string/XLAT/moffs/LOOP family (no ModRM)
// and MASKMOV* (an implicit address: its arms take 0x67 themselves). VSIB
// gathers and scatters are plain too: their gadgets truncate each element's
// base + index + disp before any segment base (amd64_vsib_addr32).
static bool amd64_addr32_is_plain_ea(struct gen_state *state, struct tlb *tlb,
        const struct amd64_jit_insn *insn) {
    if (!insn->two_byte_opcode) {
        byte_t op = insn->opcode;
        if (op == 0xc4 || op == 0xc5 || op == 0x62) {
            unsigned skip = op == 0xc5 ? 1 : op == 0xc4 ? 2 : 3;
            byte_t b1, opc;
            if (!tlb_read(tlb, state->amd64_ip, &b1, 1) || !tlb_read(tlb, state->amd64_ip + skip, &opc, 1))
                return false;
            unsigned map = op == 0xc5 ? 1 : b1 & (op == 0x62 ? 7 : 0x1f);
            if (map == 1 && (opc == 0xf7 || opc == 0x77))
                return false;
            // (VSIB: the gadgets truncate base + disp + index, then add the
            // segment base -- amd64_vsib_addr32)
            if (op == 0x62 && map == 2 && opc == 0xc6)       // the gather/scatter prefetches
                return false;
            return true;
        }
        return insn->has_modrm;
    }
    if (insn->op2 == 0xf7)
        return false;
    if (insn->op2 <= 0x03) {                  // 0F 00-03: no ModRM in the generic decode
        byte_t m;
        return tlb_read(tlb, state->amd64_ip, &m, 1) && (m >> 6) != 3;
    }
    return insn->has_modrm || insn->op2 == 0x38 || insn->op2 == 0x3a;
}

#if defined(__aarch64__)
// Scalar SSE pair fusion, for the i386 and amd64 front ends (gen/i386.inc
// gen_i386_vec_mapped, gen/step64_2_sse.inc): two ADD/SUB/MUL SS (or SD) in a
// row, the second a register form, become one gadget (math.S
// amd64_xf_<op1><op2>s{s,d}_{rr,mr}<fw>) that does the first whole, stores it,
// then the second -- the pair exactly, one dispatch fewer. In game math these
// follow each other a quarter of the time (mulss->addss 9.6% of all i386
// instructions, mulss->mulss 7.9%). The first is noted right after it is
// emitted; if the second comes next with nothing in between (the position
// check), the first's words become the fused gadget's. The first may have a
// memory source: on i386 that is a load into xmm15 before its register form,
// so nothing changes; amd64's memory form is one gadget, [g][meta][disp]
// [next_ip][imm], and the fused _mr gadget keeps those words and takes the
// second's after them. A fault in that load comes before either op has done
// anything, at the first's rip, as unfused; neither register form can fault
// (there is no MXCSR trap). The other order (a memory source second) is not
// fused: its load would come before the first op, and fault at the wrong
// instruction. A fused pair is not fused again. The variant (fw) says whether
// the second reads the first's destination as its source (1) or destination
// (2), so the gadget takes the result from a register. amd64's MOVQ and
// packed-op pairs, below, are the same scheme.
extern void gadget_amd64_xf_addss_r(void), gadget_amd64_xf_subss_r(void), gadget_amd64_xf_mulss_r(void),
       gadget_amd64_xf_addsd_r(void), gadget_amd64_xf_subsd_r(void), gadget_amd64_xf_mulsd_r(void);
#define XF_PAIR_OPS(X, t, k) X(add, add, t, k) X(add, sub, t, k) X(add, mul, t, k) X(sub, add, t, k) \
    X(sub, sub, t, k) X(sub, mul, t, k) X(mul, add, t, k) X(mul, sub, t, k) X(mul, mul, t, k)
#define XF_PAIR_DECL1(a, b, t, k, f) extern void gadget_amd64_xf_##a##b##t##_##k##f(void);
#define XF_PAIR_DECL(a, b, t, k) XF_PAIR_DECL1(a, b, t, k, 0) XF_PAIR_DECL1(a, b, t, k, 1) \
    XF_PAIR_DECL1(a, b, t, k, 2) XF_PAIR_DECL1(a, b, t, k, 3)
XF_PAIR_OPS(XF_PAIR_DECL, ss, rr) XF_PAIR_OPS(XF_PAIR_DECL, sd, rr)
XF_PAIR_OPS(XF_PAIR_DECL, ss, mr) XF_PAIR_OPS(XF_PAIR_DECL, sd, mr)
#define XF_PAIR_ROW(a, b, t, k) {gadget_amd64_xf_##a##b##t##_##k##0, gadget_amd64_xf_##a##b##t##_##k##1, \
    gadget_amd64_xf_##a##b##t##_##k##2, gadget_amd64_xf_##a##b##t##_##k##3},
// amd64's MOVQ + packed op pairs (math.S amd64_xf_zq_*, amd64_xf_lq_*,
// amd64_xf_*_zq_rr*): gcc clears a float pair's upper half with a register
// MOVQ around each packed op.
extern void gadget_amd64_xf_addps_r(void), gadget_amd64_xf_subps_r(void), gadget_amd64_xf_mulps_r(void),
       gadget_amd64_xf_addpd_r(void), gadget_amd64_xf_subpd_r(void), gadget_amd64_xf_mulpd_r(void),
       gadget_amd64_xm_movq_rr(void), gadget_amd64_xm_load64z(void);
#define XF_ZQ_OPS(X, k) X(add, s, k) X(sub, s, k) X(mul, s, k) X(add, d, k) X(sub, d, k) X(mul, d, k)
#define XF_ZQ_DECL(o, t, k) extern void gadget_amd64_xf_##k##_##o##p##t##_rr0(void), \
    gadget_amd64_xf_##k##_##o##p##t##_rr1(void), gadget_amd64_xf_##k##_##o##p##t##_rr2(void), \
    gadget_amd64_xf_##k##_##o##p##t##_rr3(void);
#define XF_LQ_DECL(o, t, k) extern void gadget_amd64_xf_lq_##o##p##t##_mr0(void), \
    gadget_amd64_xf_lq_##o##p##t##_mr1(void), gadget_amd64_xf_lq_##o##p##t##_mr2(void), \
    gadget_amd64_xf_lq_##o##p##t##_mr3(void);
#define XF_PZQ_DECL(o, t, k) extern void gadget_amd64_xf_##o##p##t##_zq_rr0(void), \
    gadget_amd64_xf_##o##p##t##_zq_rr1(void);
XF_ZQ_OPS(XF_ZQ_DECL, zq) XF_ZQ_OPS(XF_LQ_DECL, lq) XF_ZQ_OPS(XF_PZQ_DECL, 0)
#define XF_ZQ_ROW(o, t, k) {gadget_amd64_xf_zq_##o##p##t##_rr0, gadget_amd64_xf_zq_##o##p##t##_rr1, \
    gadget_amd64_xf_zq_##o##p##t##_rr2, gadget_amd64_xf_zq_##o##p##t##_rr3},
#define XF_LQ_ROW(o, t, k) {gadget_amd64_xf_lq_##o##p##t##_mr0, gadget_amd64_xf_lq_##o##p##t##_mr1, \
    gadget_amd64_xf_lq_##o##p##t##_mr2, gadget_amd64_xf_lq_##o##p##t##_mr3},
#define XF_PZQ_ROW(o, t, k) {gadget_amd64_xf_##o##p##t##_zq_rr0, gadget_amd64_xf_##o##p##t##_zq_rr1},
// A scalar load and a scalar op after it (math.S amd64_xf_ls_*, i386_xf_ld_*).
extern void gadget_amd64_xm_load32z(void), gadget_vec_ld32z(void), gadget_vec_ld64z(void);
#define XF_LS_OPS(X, k) X(add, s, k) X(sub, s, k) X(mul, s, k) X(add, d, k) X(sub, d, k) X(mul, d, k)
#define XF_LS_DECL(o, t, k) extern void gadget_amd64_xf_ls_##o##s##t##_mr0(void), \
    gadget_amd64_xf_ls_##o##s##t##_mr1(void), gadget_amd64_xf_ls_##o##s##t##_mr2(void), \
    gadget_amd64_xf_ls_##o##s##t##_mr3(void), gadget_i386_xf_ld_##o##s##t##_0(void), \
    gadget_i386_xf_ld_##o##s##t##_1(void), gadget_i386_xf_ld_##o##s##t##_2(void), \
    gadget_i386_xf_ld_##o##s##t##_3(void);
XF_LS_OPS(XF_LS_DECL, 0)
#define XF_LS_ROW(o, t, k) {gadget_amd64_xf_ls_##o##s##t##_mr0, gadget_amd64_xf_ls_##o##s##t##_mr1, \
    gadget_amd64_xf_ls_##o##s##t##_mr2, gadget_amd64_xf_ls_##o##s##t##_mr3},
#define XF_ILD_ROW(o, t, k) {gadget_i386_xf_ld_##o##s##t##_0, gadget_i386_xf_ld_##o##s##t##_1, \
    gadget_i386_xf_ld_##o##s##t##_2, gadget_i386_xf_ld_##o##s##t##_3},
// The load and two ops (amd64_xf_ls2_*, i386_xf_ld2_*): [type][op pair][fw 0
// or 2][fw3], the pair as XF_PAIR_OPS orders it.
#define XF_LS2_DECL1(a, b, t, f, g) extern void gadget_amd64_xf_ls2_##a##b##t##_mr##f##g(void), \
    gadget_i386_xf_ld2_##a##b##t##_##f##g(void);
#define XF_LS2_DECL(a, b, t, k) XF_LS2_DECL1(a, b, t, 0, 0) XF_LS2_DECL1(a, b, t, 0, 1) \
    XF_LS2_DECL1(a, b, t, 0, 2) XF_LS2_DECL1(a, b, t, 0, 3) XF_LS2_DECL1(a, b, t, 2, 0) \
    XF_LS2_DECL1(a, b, t, 2, 1) XF_LS2_DECL1(a, b, t, 2, 2) XF_LS2_DECL1(a, b, t, 2, 3)
XF_PAIR_OPS(XF_LS2_DECL, ss, 0) XF_PAIR_OPS(XF_LS2_DECL, sd, 0)
#define XF_LS2_ROW(a, b, t, k) {{gadget_amd64_xf_ls2_##a##b##t##_mr00, gadget_amd64_xf_ls2_##a##b##t##_mr01, \
    gadget_amd64_xf_ls2_##a##b##t##_mr02, gadget_amd64_xf_ls2_##a##b##t##_mr03}, \
    {gadget_amd64_xf_ls2_##a##b##t##_mr20, gadget_amd64_xf_ls2_##a##b##t##_mr21, \
    gadget_amd64_xf_ls2_##a##b##t##_mr22, gadget_amd64_xf_ls2_##a##b##t##_mr23}},
#define XF_ILD2_ROW(a, b, t, k) {{gadget_i386_xf_ld2_##a##b##t##_00, gadget_i386_xf_ld2_##a##b##t##_01, \
    gadget_i386_xf_ld2_##a##b##t##_02, gadget_i386_xf_ld2_##a##b##t##_03}, \
    {gadget_i386_xf_ld2_##a##b##t##_20, gadget_i386_xf_ld2_##a##b##t##_21, \
    gadget_i386_xf_ld2_##a##b##t##_22, gadget_i386_xf_ld2_##a##b##t##_23}},
// i386 address folding (math.S fold_addr): target's prologue for a base
// register, NULL if it has none. Rows: the target, then the eight in modrm
// base order.
extern void *const fold_addr_table[], *const fold_addr_table_end[];
static void (*i386_fold_for(void (*target)(void), unsigned base))(void) {
    for (void *const *row = fold_addr_table; row < fold_addr_table_end; row += 9)
        if (row[0] == (void *) target)
            return base < 8 ? (void (*)(void)) row[1 + base] : NULL;
    return NULL;
}
// What a gadget is to the pairing: 0-5 add sub mul ss, add sub mul sd; 6-11
// the same ps, pd; XF_MOVQ the register MOVQ, XF_LOADQ MOVQ (and MOVSD) from
// memory, XF_LOADS MOVSS/MOVD from memory; i386's MOVSS/MOVD and MOVSD/MOVQ
// loads XF_ILDS, XF_ILDD; -1 anything else.
enum { XF_MOVQ = 12, XF_LOADQ = 13, XF_LOADS = 14, XF_ILDS = 15, XF_ILDD = 16,
    XF_TRIP = 32 /* + op, + 8 on i386: a load+op that may take a third */ };
static int xf_pair_index(void (*g)(void)) {
    static void (*const known[17])(void) = {
        gadget_amd64_xf_addss_r, gadget_amd64_xf_subss_r, gadget_amd64_xf_mulss_r,
        gadget_amd64_xf_addsd_r, gadget_amd64_xf_subsd_r, gadget_amd64_xf_mulsd_r,
        gadget_amd64_xf_addps_r, gadget_amd64_xf_subps_r, gadget_amd64_xf_mulps_r,
        gadget_amd64_xf_addpd_r, gadget_amd64_xf_subpd_r, gadget_amd64_xf_mulpd_r,
        gadget_amd64_xm_movq_rr, gadget_amd64_xm_load64z, gadget_amd64_xm_load32z,
        gadget_vec_ld32z, gadget_vec_ld64z,
    };
    for (int i = 0; i < 17; i++)
        if (g == known[i])
            return i;
    return -1;
}
static unsigned xf_pair_fw(unsigned word, unsigned d1) {
    return ((word & 0xf) == d1 ? 1 : 0) | (((word >> 4) & 0xf) == d1 ? 2 : 0);
}
// A register form, g its gadget, word [src | dst<<4]: emitted, or fused into
// the op before it. False (nothing emitted) for an op that is not one of these.
static bool gen_xf_pair(struct gen_state *state, void (*g)(void), unsigned word, bool on) {
    static void (*const rr[2][9][4])(void) = {{XF_PAIR_OPS(XF_PAIR_ROW, ss, rr)}, {XF_PAIR_OPS(XF_PAIR_ROW, sd, rr)}};
    static void (*const mr[2][9][4])(void) = {{XF_PAIR_OPS(XF_PAIR_ROW, ss, mr)}, {XF_PAIR_OPS(XF_PAIR_ROW, sd, mr)}};
    static void (*const zq[6][4])(void) = {XF_ZQ_OPS(XF_ZQ_ROW, 0)};
    static void (*const lq[6][4])(void) = {XF_ZQ_OPS(XF_LQ_ROW, 0)};
    static void (*const pzq[6][2])(void) = {XF_ZQ_OPS(XF_PZQ_ROW, 0)};
    static void (*const ls[6][4])(void) = {XF_LS_OPS(XF_LS_ROW, 0)};
    static void (*const ild[6][4])(void) = {XF_LS_OPS(XF_ILD_ROW, 0)};
    static void (*const ls2[2][9][2][4])(void) = {{XF_PAIR_OPS(XF_LS2_ROW, ss, 0)},
        {XF_PAIR_OPS(XF_LS2_ROW, sd, 0)}};
    static void (*const ild2[2][9][2][4])(void) = {{XF_PAIR_OPS(XF_ILD2_ROW, ss, 0)},
        {XF_PAIR_OPS(XF_ILD2_ROW, sd, 0)}};
    int op = xf_pair_index(g);
    if (op < 0 || op >= XF_LOADQ || !on) {
        state->xf_pair_op = 0;
        return false;
    }
    int prev = state->xf_pair_op - 1;
    unsigned long *code = state->block->code;
    if (prev >= XF_TRIP && state->xf_pair_end == state->size && op < 6) {
        // a load+op gadget whose op pairs with this one: the three-op form,
        // the third's word above the second's in its last word
        bool i386 = prev >= XF_TRIP + 8;
        int op1 = (prev - XF_TRIP) & 7;
        if (op1 / 3 == op / 3) {
            unsigned long w1 = code[state->size - 1];
            unsigned d1 = i386 ? (unsigned) ((code[state->size - 2] - CPU_OFFSET(xmm[0])) / 16)
                    : (unsigned) ((code[state->size - 4] >> 8) & 0xf);
            unsigned fw1 = xf_pair_fw((unsigned) w1, d1) == 2 ? 1 : 0;
            unsigned fw3 = xf_pair_fw(word, (unsigned) (w1 >> 4) & 0xf);
            unsigned which = (op1 % 3) * 3 + op % 3;
            void (*f)(void) = (i386 ? ild2 : ls2)[op / 3][which][fw1][fw3];
            unsigned fb = i386 ? state->xf_pair_fold : 0;    // [fold][disp] for [g]
            if (fb)
                f = i386_fold_for(f, fb - 1);
            if (f != NULL) {
                code[state->size - (i386 ? (fb ? 5 : 4) : 5)] = (unsigned long) f;
                code[state->size - 1] = w1 | (unsigned long) word << 8;
                state->xf_pair_op = 0;
                return true;
            }
        }
    }
    if (prev >= 0 && prev < XF_TRIP && state->xf_pair_end == state->size) {
        void (*f)(void) = NULL;
        int trip = 0;
        bool reg_first = false;      // the first's words are [g][word]
        if (prev < 6 && op < 6 && prev / 3 == op / 3) {
            unsigned which = (prev % 3) * 3 + op % 3;
            if (state->xf_pair_mem) {
                // [g][meta][disp][next_ip][imm]: the destination is meta 8-11
                f = mr[op / 3][which][xf_pair_fw(word, (code[state->size - 4] >> 8) & 0xf)];
                code[state->size - 5] = (unsigned long) f;
                gen(state, word);
            } else {
                f = rr[op / 3][which][xf_pair_fw(word, (code[state->size - 1] >> 4) & 0xf)];
                reg_first = true;
            }
        } else if ((prev == XF_LOADS && op < 3) || (prev == XF_LOADQ && op >= 3 && op < 6)) {
            // amd64 [g][meta][disp][next_ip]
            f = ls[op][xf_pair_fw(word, (code[state->size - 3] >> 8) & 0xf)];
            code[state->size - 4] = (unsigned long) f;
            gen(state, word);
            trip = XF_TRIP + op;
        } else if ((prev == XF_ILDS && op < 3) || (prev == XF_ILDD && op >= 3 && op < 6)) {
            // i386 [g][orig_ip][xmm offset], or [fold][disp][orig_ip][xmm
            // offset] with the address folded in (gen_i386_vec_access)
            unsigned d1 = (unsigned) ((code[state->size - 1] - CPU_OFFSET(xmm[0])) / 16);
            unsigned fb = state->xf_pair_fold;
            f = ild[op][xf_pair_fw(word, d1)];
            if (fb)
                f = i386_fold_for(f, fb - 1);
            if (f != NULL) {
                code[state->size - (fb ? 4 : 3)] = (unsigned long) f;
                gen(state, word);
                trip = XF_TRIP + 8 + op;
            }
        } else if (prev == XF_LOADQ && op >= 6 && op < 12) {
            // [g][meta][disp][next_ip]
            f = lq[op - 6][xf_pair_fw(word, (code[state->size - 3] >> 8) & 0xf)];
            code[state->size - 4] = (unsigned long) f;
            gen(state, word);
        } else if (prev == XF_MOVQ && op >= 6 && op < 12) {
            f = zq[op - 6][xf_pair_fw(word, (code[state->size - 1] >> 4) & 0xf)];
            reg_first = true;
        } else if (prev >= 6 && prev < 12 && !state->xf_pair_mem && op == XF_MOVQ) {
            f = pzq[prev - 6][(word & 0xf) == ((code[state->size - 1] >> 4) & 0xf)];
            reg_first = true;
        }
        if (f != NULL) {
            if (reg_first) {
                // its word takes the second's above it
                code[state->size - 2] = (unsigned long) f;
                code[state->size - 1] |= (unsigned long) word << 8;
            }
            state->xf_pair_op = trip ? trip + 1 : 0;   // a load+op may take a third
            state->xf_pair_end = state->size;
            return true;
        }
    }
    gen(state, (unsigned long) g);
    gen(state, word);
    state->xf_pair_op = op + 1;
    state->xf_pair_mem = false;
    state->xf_pair_end = state->size;
    return true;
}
// A memory form just emitted: amd64's arithmetic [g_m][meta][disp][next_ip]
// [imm], ident its register gadget; or MOVQ from memory [g][meta][disp]
// [next_ip], ident gadget_amd64_xm_load64z. Noted as a pair's possible first.
static void gen_xf_pair_note_mem(struct gen_state *state, void (*ident)(void), bool on) {
    int op = xf_pair_index(ident);
    state->xf_pair_op = op >= 0 && on ? op + 1 : 0;
    state->xf_pair_mem = true;
    state->xf_pair_end = state->size;
}

#endif

static int gen_step64(struct gen_state *state, struct tlb *tlb) {
    struct amd64_jit_insn insn;
    int8_t rel8;
    int32_t rel32;
    guest_addr_t next_ip;
    guest_addr_t target_ip;
    unsigned long reg;

    state->amd64_orig_ip = state->amd64_ip;
    state->orig_ip_extra = 0;
    state->amd64_fallback_to_interp = false;
    state->amd64_fallback_ip = state->amd64_orig_ip;

    if (!gen_decode_amd64(state, tlb, &insn)) {
        amd64_jit_debug("decode fail ip=%llx",
                (unsigned long long) state->amd64_orig_ip);
        state->amd64_ip = state->amd64_orig_ip;
        state->amd64_fallback_to_interp = true;
        state->amd64_fallback_opcode = 0xff;
        state->amd64_fallback_op2 = 0;
        state->amd64_fallback_flags = 0x80;
        return false;
    }

    // 0x67 where it changes nothing comes off; where it changes only the
    // effective address of a ModRM memory operand, it comes off too and
    // state->amd64_addr32 carries it to the meta word, so every arm that
    // takes its address from gen_amd64_decode_mem_meta handles it. It stays
    // on what it changes more of -- the string instructions, XLAT, MOV
    // moffs, LOOP/JrCXZ, MASKMOV*, 0F 01 -- and on VSIB gathers and scatters,
    // whose element addresses it would truncate too: their own arms (or the
    // interpreter) take those.
    state->amd64_addr32 = false;
    if (insn.address_size_prefix) {
        if (amd64_addr32_is_inert(state, tlb, &insn)) {
            insn.address_size_prefix = false;
        } else if (amd64_addr32_is_plain_ea(state, tlb, &insn)) {
            insn.address_size_prefix = false;
            state->amd64_addr32 = true;
        }
    }

    state->amd64_fallback_opcode = insn.opcode;
    state->amd64_fallback_op2 = insn.op2;
    state->amd64_fallback_flags =
        (insn.two_byte_opcode ? 0x01 : 0) |
        (insn.rex.present ? 0x02 : 0) |
        (insn.rex.w ? 0x04 : 0) |
        (insn.operand_size_prefix ? 0x08 : 0) |
        (insn.address_size_prefix ? 0x10 : 0) |
        (insn.seg_prefix ? 0x20 : 0) |
        (insn.rep_mode != amd64_jit_rep_none ? 0x40 : 0);


    // The arms, tried in order until one returns; the five files run on from
    // one another. What none of them takes ends at amd64_bridge_step.
#include "jit/gen/step64_1_control.inc"

#include "jit/gen/step64_2_sse.inc"

#include "jit/gen/step64_3_simd_int.inc"

#include "jit/gen/step64_4_stack_flags.inc"

#include "jit/gen/step64_5_memory.inc"

amd64_bridge_step:
    amd64_jit_debug("helper-step ip=%llx opcode=%02x two_byte=%d op2=%02x rex=%d%d%d%d%d opsz=%d addrsz=%d seg=%d lock=%d rep=%d has_modrm=%d modrm=%02x",
            (unsigned long long) insn.start_ip,
            insn.opcode,
            insn.two_byte_opcode,
            insn.op2,
            insn.rex.present,
            insn.rex.w,
            insn.rex.r,
            insn.rex.x,
            insn.rex.b,
            insn.operand_size_prefix,
            insn.address_size_prefix,
            insn.seg_prefix,
            insn.lock_prefix,
            insn.rep_mode,
            insn.has_modrm,
            insn.modrm);
    // TRUNCATE rather than discard, when there is anything to keep.
    //
    // Setting amd64_fallback_to_interp makes jit.c free the WHOLE block and
    // interpret every instruction in it, including the ones already translated
    // -- so one unhandled opcode costs its entire basic block. That is what
    // made the 0F 3A group so expensive before it was implemented: a pcmpistri
    // sitting in the middle of glibc's strcmp de-JITted everything around it.
    //
    // What still arrives here is almost entirely instructions that are SUPPOSED
    // to interpret -- `lock notl`/`lock negl`, `lock cmpxchg8b` (the
    // lock-prefixed RMW ops go to the interpreter precisely to stay atomic) and
    // x87. Measured over the amd64 regression suite, 6972 of them, and 6963
    // arrive with an EMPTY block: they are alone at a block start, because the
    // previous block already ended on the one before. Those genuinely have
    // nothing to save and still take the fallback below.
    //
    // The other 9 are the point. They reached here with real translated work
    // behind them, and before this that work was thrown away.
    //
    // Ending the block here instead keeps the compiled prefix and exits with
    // rip pointing AT the unhandled instruction. The frontend then re-enters
    // there, gen_step64 hits it as instruction zero, and the fallback below
    // interprets exactly that one instruction -- so forward progress is
    // guaranteed and the semantics are identical to today's.
    //
    // The guard is what makes that safe. With nothing emitted the block would
    // be empty, gen_exit would emit an exit at the same rip, and the frontend
    // would compile-run-exit at that address forever without ever advancing.
    // state->size is the right test rather than comparing addresses: state->ip
    // is addr_t (32-bit) and would truncate a 64-bit guest address, and every
    // translated instruction emits at least one gadget word.
    //
    // gen_exit is already the established way to end a block early -- jit.c
    // uses it for the page-size cap -- and it flushes the register cache and
    // the deferred rip for amd64 before emitting the exit.
    if (state->size > 0) {
        state->amd64_ip = insn.start_ip;
        gen_exit(state);
        return false;
    }
    state->amd64_fallback_to_interp = true;
    return false;
}
#else
static int gen_step64(struct gen_state *state, struct tlb *tlb) {
    // The amd64 JIT gadgets are implemented only for aarch64 hosts. On other
    // hosts (x86_64: mint's Linux VM, CI's build-linux) every amd64 instruction
    // bridges to the interpreter, mirroring the decode-fail fallback above; this
    // keeps the binary linking without the aarch64-only gadget symbols.
    (void) tlb;
    state->amd64_orig_ip = state->amd64_ip;
    state->orig_ip_extra = 0;
    state->amd64_fallback_to_interp = true;
    state->amd64_fallback_ip = state->amd64_ip;
    state->amd64_fallback_opcode = 0xff;
    state->amd64_fallback_op2 = 0;
    state->amd64_fallback_flags = 0x80;
    return false;
}
#endif

// How far from the end of the block slot `at` is. Those that are asked for are in its
// last gadget.
static unsigned short gen_back(const struct gen_state *state, unsigned at) {
    assert(at == 0 || state->size - at <= USHRT_MAX);
    return at == 0 ? 0 : (unsigned short) (state->size - at);
}

void gen_end(struct gen_state *state) {
    if (state->amd64) {
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
    }
    if (state->arm64 && state->arm64_block_pass)
        arm64_block_fuse(state);
    // Nothing is added after this, so no room is kept for it: it was grown by
    // doubling. Copied and not realloc'd, which may leave it where it is, as big
    // as it was. Before anything points into it.
    struct jit_block *block = state->block;
    block->fp_traps = state->fp_traps;
    block->used = state->size;
    if (state->size < state->capacity) {
        size_t size = jit_block_size(block);
        struct jit_block *exact = malloc(size);
        if (exact != NULL) {
            memcpy(exact, block, size);
            free(block);
            block = state->block = exact;
            state->capacity = state->size;
        }
    }
    for (int i = 0; i <= 1; i++) {
        block->jump_back[i] = gen_back(state, state->jump_ip[i]);
        block->jump_links[i] = (struct jit_link) {0};
    }
    block->jumps_from = 0;
    block->patch_back = gen_back(state, state->block_patch_ip);
    if (state->block_patch_ip != 0) {
        block->code[state->block_patch_ip] = (unsigned long) block;
    }
    // The guest's own ip, not state->ip, which only i386 advances: every arm64
    // block once claimed a single byte, and a write to its page missed the rest.
    guest_addr_t ip = state->amd64 ? state->amd64_ip : state->arm64 ? state->arm64_ip :
        state->riscv64 ? state->riscv64_ip : state->ppc64 ? state->ppc64_ip : state->ip;
    assert(ip - block->addr <= USHRT_MAX);
    block->span = block->addr != ip ? (unsigned short) (ip - 1 - block->addr) : 0;
    block->next = NULL;
    block->page = (struct jit_link) {0};
    block->is_jetsam = false;
    block->age = 0;
    block->uses = 0;
    block->copied = false;
    block->lent = false;
}

void gen_exit(struct gen_state *state) {
    extern void gadget_exit(void);
    if (state->arm64) {
#ifdef ISH_JIT_ARM64_GUEST
        // The block hit the size cap mid-straight-line. Continue at the
        // next instruction through the normal branch gadget (tagged
        // chainable target), exactly as an unconditional branch to
        // arm64_ip would. The old path fell through to gadget_exit with
        // state->ip — the i386 field, which arm64 never advances — so any
        // straight-line run past the cap (big unrolled loops, generated
        // code) resumed at garbage and crashed.
        extern void gadget_arm64_b(void);
        gen(state, (unsigned long) gadget_arm64_b);
        gen(state, state->arm64_ip | 0x8000000000000000ULL);
        state->jump_ip[0] = state->size - 1;
        return;
#else
        // Unreachable: gen_step_arm64's unsupported stub die()s before any
        // arm64 block can be built on a host without the aarch64 gadgets.
        die("arm64 guest block on a host without the aarch64 guest JIT");
#endif
    }
    if (state->riscv64) {
#ifdef ISH_JIT_RISCV64_GUEST
        // Size-cap continuation through the branch gadget, same design
        // (and same gadget_exit-would-use-the-wrong-ip bug avoided) as the
        // arm64 case above.
        extern void gadget_riscv64_b(void);
        gen(state, (unsigned long) gadget_riscv64_b);
        gen(state, state->riscv64_ip | 0x8000000000000000ULL);
        state->jump_ip[0] = state->size - 1;
        return;
#else
        die("riscv64 guest block on a host without the riscv64 guest JIT");
#endif
    }
    if (state->ppc64) {
        gen_exit_ppc64(state);
        return;
    }
    if (state->amd64) {
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
    }
    // in case the last instruction didn't end the block
    gen(state, (unsigned long) gadget_exit);
    gen(state, state->amd64 ? (unsigned long) (addr_t) state->amd64_ip : state->ip);
}

#define DECLARE_LOCALS \
    dword_t addr_offset = 0; \
    bool end_block = false; \
    bool seg_tls = state->x86_seg != X86_SEG_NONE

#define FINISH \
    return !end_block

#define RESTORE_IP state->ip = state->orig_ip
#define _READIMM(name, size) do {\
    state->ip += size/8; \
    if (!tlb_read(tlb, state->ip - size/8, &name, size/8)) SEGFAULT; \
} while (0)

#define READMODRM if (!modrm_decode32(&state->ip, tlb, &modrm)) SEGFAULT
#define READADDR _READIMM(addr_offset, 32)
// An override's base: GS's is tls_ptr and FS's i386_fs_base (emu/i386_sreg.c).
// On the amd64 bring-up path FS's base is tls_ptr.
#define SEG_GS() (state->x86_seg = X86_SEG_GS, seg_tls = true)
#define SEG_FS() (state->x86_seg = X86_SEG_FS, seg_tls = true)
#define SEG_FS_AMD64() SEG_GS()

// This should stay in sync with the definition of .gadget_array in gadgets.h
enum arg {
    arg_reg_a, arg_reg_c, arg_reg_d, arg_reg_b, arg_reg_sp, arg_reg_bp, arg_reg_si, arg_reg_di,
    arg_reg_ah = arg_reg_sp, arg_reg_ch = arg_reg_bp, arg_reg_dh = arg_reg_si, arg_reg_bh = arg_reg_di,
    arg_imm, arg_mem, arg_addr,
    arg_count, arg_invalid,
    // the following should not be synced with the list mentioned above (no gadgets implement them)
    arg_modrm_val, arg_modrm_reg,
    arg_xmm_modrm_val, arg_xmm_modrm_reg,
    arg_mm_modrm_val, arg_mm_modrm_reg,
    arg_mem_addr, arg_1,
};

enum size {
    size_8, size_16, size_32,
    size_count,
    size_64, size_80, size_128, // bonus sizes
};

// sync with COND_LIST in control.S
enum cond {
    cond_O, cond_B, cond_E, cond_BE, cond_S, cond_P, cond_L, cond_LE,
    cond_count,
};

enum repeat {
    rep_once, rep_repz, rep_repnz,
    rep_count,
    rep_rep = rep_repz,
};

typedef void (*gadget_t)(void);

#define GEN(thing) gen(state, (unsigned long) (thing))
#define g(g) do { extern void gadget_##g(void); GEN(gadget_##g); } while (0)
#define gg(_g, a) do { g(_g); GEN(a); } while (0)
#define ggg(_g, a, b) do { g(_g); GEN(a); GEN(b); } while (0)
#define gggg(_g, a, b, c) do { g(_g); GEN(a); GEN(b); GEN(c); } while (0)
#define ggggg(_g, a, b, c, d) do { g(_g); GEN(a); GEN(b); GEN(c); GEN(d); } while (0)
#define gggggg(_g, a, b, c, d, e) do { g(_g); GEN(a); GEN(b); GEN(c); GEN(d); GEN(e); } while (0)
#define ga(g, i) do { extern gadget_t g##_gadgets[]; if (g##_gadgets[i] == NULL) UNDEFINED; GEN(g##_gadgets[i]); } while (0)
#define gag(g, i, a) do { ga(g, i); GEN(a); } while (0)
#define gagg(g, i, a, b) do { ga(g, i); GEN(a); GEN(b); } while (0)
#define gz(g, z) ga(g, sz(z))
#define h(h) gg(helper_0, h)
#define hh(h, a) ggg(helper_1, h, a)
#define hhh(h, a, b) gggg(helper_2, h, a, b)
#define ht_retint(h) gg(helper_tlb_0_retint, h)
#define h_read(h, z) do { g_addr(); ggg(helper_read##z, state->orig_ip, h##z); } while (0)
#define h_write(h, z) do { g_addr(); ggg(helper_write##z, state->orig_ip, h##z); } while (0)
// Same, for a memory operand whose width is fixed by the INSTRUCTION rather
// than by the operand-size suffix on the helper's name. `z` still names the
// helper (fpu_save32); `bits` is the real width of the access, and it is what
// picks the read_prep/write_prep gadget -- so the TLB check, the page
// permission check, the COW break and the crosspage staging all cover the
// bytes the helper is actually going to touch.
//
// Passing the helper's own suffix here (the h_read/h_write shorthand) is only
// correct when the two agree. The FPU state instructions are where they do
// not, and getting a 4-byte check in front of a 512-byte store meant FXSAVE
// wrote 512 bytes through a pointer validated for four: no permission check
// and no COW break past the first dword, an overrun off the end of the host
// region, and -- when the 4-byte check said "crosspage" -- all 512 bytes into
// a 32-byte staging buffer, with 4 of them flushed back out.
#define h_read_bits(h, z, bits) do { g_addr(); ggg(helper_read##bits, state->orig_ip, h##z); } while (0)
#define h_write_bits(h, z, bits) do { g_addr(); ggg(helper_write##bits, state->orig_ip, h##z); } while (0)
#define UNDEFINED do { gggg(interrupt, INT_UNDEFINED, state->orig_ip, state->orig_ip); return false; } while (0)
#define SEGFAULT do { gggg(fetch_fault, tlb->fetch_denied ? INT_PF_EXEC : INT_GPF, state->orig_ip, tlb->segfault_addr); return false; } while (0)
#define SYSCALL_AMD64 do { gggg(interrupt, INT_AMD64_SYSCALL, state->ip, 0); return false; } while (0)

static inline int sz(int size) {
    switch (size) {
        case 8: return size_8;
        case 16: return size_16;
        case 32: return size_32;
        default: return -1;
    }
}

// x86 cmp/test + jcc fusion. The CMP/TEST macros note the stream position
// right after their flag-op gadget; if the very next thing emitted is a
// jcc (nothing in between moved state->size), the op gadget is rewritten
// in place to its fused twin from gadgets-aarch64/math.S, which deposits
// the identical lazy-flag state and then branches on live host flags:
// [load][sub32_imm][imm] + [jmp_z][to][else] becomes
// [load][fused_cmp32_z_imm][imm][to][else] -- one dispatch and no
// CPU_res/CPU_cf reload in do_jump. Measured on Alpine i386/amd64
// binaries: 93-95% of jcc directly follow their flag setter.
// Zero-emission instructions between the pair (mov reg,same-reg) don't
// defeat the position check and are flag-transparent, so fusing across
// them is still exact.
static inline void gen_note_flag_op_fuse(struct gen_state *state, int size, int op) {
    // op 1 = cmp, 2 = test; +2 for the 8-bit forms (fused_cmp8/fused_test8).
    state->x86_fuse_op = size == 32 ? op : size == 8 ? op + 2 : 0;
    state->x86_fuse_end = state->size;
}

#if defined(__aarch64__)
static void (*x87_comi_jcc_gadget(void (*g)(void), int cond))(void) {
    extern void gadget_x87_comi_rr(void), gadget_x87_ucomi_rr(void);
#define X(c) extern void gadget_x87_comi_j_##c(void), gadget_x87_ucomi_j_##c(void);
    X(c) X(z) X(cz)
#undef X
    bool u = g == gadget_x87_ucomi_rr;
    if (!u && g != gadget_x87_comi_rr)
        return NULL;
    switch (cond) {
    case cond_B: return u ? gadget_x87_ucomi_j_c : gadget_x87_comi_j_c;
    case cond_E: return u ? gadget_x87_ucomi_j_z : gadget_x87_comi_j_z;
    case cond_BE: return u ? gadget_x87_ucomi_j_cz : gadget_x87_comi_j_cz;
    default: return NULL;       // (parity is not worth one)
    }
}
#endif

#if defined(__aarch64__)
static void x87_known_comi_jcc(struct gen_state *state, int cond);
#endif
static inline bool gen_try_fuse_jcc(struct gen_state *state, int cond) {
#if defined(__aarch64__)
    if (state->x86_fuse_op == 0 || state->x86_fuse_end != state->size)
        return false;
    if (state->x86_fuse_op == 9) {
        // (U)COMISS/SD + jcc (math.S xf_comis_jcc): [g][word] -> [fused][word]
        int k = xf_comis_kind((void (*)(void)) state->block->code[state->size - 2], false);
        if (k < 0 || !(i386_jit_fuse_mask() & JIT_FUSE_COMISJCC))
            return false;
        state->block->code[state->size - 2] = (unsigned long) xf_comis_jcc_gadget(k, (unsigned) cond, 1);
        return true;
    }
    if (state->x86_fuse_op == 11) {
        // FCOMI + jcc (x87-chain.S x87_comi_jcc): [g][word] -> [fused][word],
        // and the jcc is emitted behind it as ever, for when it does not run.
        unsigned long *g = &state->block->code[state->size - 2];
        void (*f)(void) = x87_comi_jcc_gadget((void (*)(void)) *g, cond);
        if (f != NULL)
            *g = (unsigned long) f;
        x87_known_comi_jcc(state, cond);
        return false;
    }
    extern gadget_t sub_gadgets[], and_gadgets[];
    extern gadget_t fused_cmp32_gadgets[], fused_test32_gadgets[];
    extern gadget_t fused_cmp8_gadgets[], fused_test8_gadgets[];
    bool byte = state->x86_fuse_op > 2;
    if (byte && !(i386_jit_fuse_mask() & JIT_FUSE_JCC8))
        return false;
    bool is_cmp = state->x86_fuse_op == 1 || state->x86_fuse_op == 3;
    gadget_t *ops = (is_cmp ? sub_gadgets : and_gadgets) + (byte ? size_8 : size_32) * arg_count;
    gadget_t *fused = byte ? (is_cmp ? fused_cmp8_gadgets : fused_test8_gadgets)
                           : (is_cmp ? fused_cmp32_gadgets : fused_test32_gadgets);
    // The op gadget is the last word (reg source) or second-to-last
    // (imm/mem source, which trail one operand word). Identify the source
    // form by pointer-matching against the op's own gadget table; only a
    // CMP/TEST can end an instruction with a bare flag-op gadget (every
    // other ALU form stores its result afterwards).
    for (unsigned trailing = 0; trailing <= 1; trailing++) {
        if (state->size < trailing + 1)
            break;
        unsigned slot = state->size - 1 - trailing;
        unsigned long g = state->block->code[slot];
        for (int arg = 0; arg < arg_count; arg++) {
            if ((unsigned long) ops[arg] != g)
                continue;
            bool has_trailing = arg == arg_imm || arg == arg_mem;
            if (has_trailing != (trailing == 1))
                continue;
            gadget_t f = fused[cond * arg_count + arg];
            if (f == NULL)
                return false; // no fused form (parity, test+jb, ...)
            // Register against register, and the word before the op is this
            // instruction's own load32_reg_<dst>: both become one gadget
            // (fused_cmp32rr, math.S) when one is stamped for the condition.
            if (!byte && trailing == 0 && arg >= arg_reg_a && arg < arg_reg_a + 8 &&
                    (i386_jit_fuse_mask() & JIT_FUSE_CMPRR) &&
                    slot == state->x86_fuse_start + 1) {
                extern gadget_t load_gadgets[];
                extern gadget_t fused_cmp32rr_gadgets[], fused_test32rr_gadgets[];
                unsigned long load = state->block->code[slot - 1];
                for (int dst = 0; dst < 8; dst++) {
                    if ((unsigned long) load_gadgets[size_32 * arg_count + arg_reg_a + dst] != load)
                        continue;
                    gadget_t *rr = is_cmp ? fused_cmp32rr_gadgets : fused_test32rr_gadgets;
                    gadget_t g = rr[cond * 64 + dst * 8 + (arg - arg_reg_a)];
                    if (g != NULL) {
                        state->block->code[slot - 1] = (unsigned long) g;
                        state->size = slot;
                        return true;
                    }
                    break;
                }
            }
            state->block->code[slot] = (unsigned long) f;
            return true;
        }
    }
#else
    (void) state; (void) cond;
#endif
    return false;
}

bool gen_addr(struct gen_state *state, struct modrm *modrm, bool seg_tls) {
#if defined(__aarch64__)
    // base + index*scale + disp in one gadget instead of addr_<base> + si_<index>
    // (jit/gadgets-aarch64/memory.S, fused_addr_si). The segment gadgets below
    // still follow it, so TLS operands are covered too.
    if ((i386_jit_fuse_mask() & JIT_FUSE_ADDRSI) && modrm->type == modrm_mem_si &&
            modrm->base != reg_none && modrm->base < reg_count && modrm->index < reg_count) {
        extern gadget_t fused_addr_si_gadgets[];
        GEN(fused_addr_si_gadgets[((unsigned) modrm->base * 8 + modrm->index) * 4 + modrm->shift]);
        GEN(modrm->offset);
        if (seg_tls && state->x86_seg == X86_SEG_FS)
            g(seg_fs);
        else if (seg_tls)
            g(seg_gs);
        return true;
    }
#endif
    if (modrm->base == reg_none)
        gg(addr_none, modrm->offset);
    else
        gag(addr, modrm->base, modrm->offset);
    if (modrm->type == modrm_mem_si)
        ga(si, modrm->index * 4 + modrm->shift);
    if (seg_tls && state->x86_seg == X86_SEG_FS)
        g(seg_fs);
    else if (seg_tls)
        g(seg_gs);
    return true;
}
#define g_addr() gen_addr(state, &modrm, seg_tls)

// An i386 memory access [target][orig_ip][...] (the caller emits the words
// after target): [fold_<target>_<base>][disp] for a base + disp address
// (math.S fold_addr) when switch is on, else the address gadgets and
// [target]. xf_pair_fold says which, for gen_xf_pair.
static void gen_i386_fold_access(struct gen_state *state, struct modrm *modrm, bool seg_tls,
        void (*target)(void), unsigned switch_bit) {
    state->xf_pair_fold = 0;
#if defined(__aarch64__)
    if ((i386_jit_fuse_mask() & switch_bit) && !seg_tls && modrm->type != modrm_mem_si &&
            modrm->base != reg_none && modrm->base < reg_count) {
        void (*f)(void) = i386_fold_for(target, (unsigned) modrm->base);
        if (f != NULL) {
            GEN(f);
            GEN(modrm->offset);
            state->xf_pair_fold = (unsigned) modrm->base + 1;
            return;
        }
    }
#endif
    gen_addr(state, modrm, seg_tls);
    GEN(target);
}
// The vector accesses (switch vaddr)
static void gen_i386_vec_access(struct gen_state *state, struct modrm *modrm, bool seg_tls,
        void (*target)(void)) {
    gen_i386_fold_access(state, modrm, seg_tls, target, JIT_FUSE_VADDR);
}

#include "jit/pair.h"
#include "jit/gen/fusion.inc"

#include "jit/gen/i386.inc"

#define DECODER_RET static int
#define DECODER_NAME gen_step
#define DECODER_ARGS struct gen_state *state, struct tlb *tlb
#define DECODER_PASS_ARGS state, tlb

#define OP_SIZE 32
#include "emu/decode.h"
#undef OP_SIZE
#define OP_SIZE 16
#include "emu/decode.h"
#undef OP_SIZE
