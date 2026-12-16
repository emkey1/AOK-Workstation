// Part of jit/gen.c, which #includes it here: the riscv64 guest's code
// generator, gen_start_riscv64 and gen_step_riscv64 with their helpers, and its
// stub for hosts without the gadgets. Not compiled on its own: kept in gen.c's
// translation unit, which every part of the translator shares: gen() and the
// gadget macros inline into each emission.

// ---- RISC-V guest code generator -----------------------------------------
// Same host restriction and stub arrangement as the arm64 section above:
// the riscv64 guest gadgets (jit/guest-riscv64/*.S) are AArch64 assembly,
// gated by ISH_JIT_RISCV64_GUEST from meson.
#ifdef ISH_JIT_RISCV64_GUEST

bool gen_start_riscv64(guest_addr_t addr, struct gen_state *state) {
    if (!gen_start(addr, state))
        return false;
    state->riscv64 = true;
    state->riscv64_ip = addr;
    state->riscv64_orig_ip = addr;
    state->riscv64_vtype = UINT64_MAX;
    state->riscv64_v_off = false;
    state->pair_prev = UINT_MAX;
    state->pair_seen_words = 0;
    state->jitprof = jitprof_block_new(addr, JITPROF_RISCV64);
    if (unlikely(state->jitprof != NULL)) {
        extern void gadget_riscv64_block_count(void);
        gen(state, (unsigned long) gadget_riscv64_block_count);
        gen(state, (unsigned long) jitprof_counter(state->jitprof));
    }
    return true;
}

#include "emu/arch/riscv64/decode.h"

// Byte offsets into cpu_state for gadget operands. rd==x0 writes are
// redirected to the zero sink; rs==x0 reads load the never-written
// riscv64_regs[0] slot (always 0). See emu/cpu.h's riscv64 block.
static unsigned long riscv64_rd_off(unsigned rd) {
    if (rd == 0)
        return offsetof(struct cpu_state, riscv64_zero_sink);
    return offsetof(struct cpu_state, riscv64_regs) + rd * sizeof(qword_t);
}
static unsigned long riscv64_rs_off(unsigned rs) {
    return offsetof(struct cpu_state, riscv64_regs) + rs * sizeof(qword_t);
}

static int gen_riscv64_interrupt_at(struct gen_state *state, int code,
        guest_addr_t pc, guest_addr_t addr) {
    extern void gadget_riscv64_interrupt(void);
    gen(state, (unsigned long) gadget_riscv64_interrupt);
    gen(state, code);
    gen(state, pc);
    gen(state, addr);
    return 0;
}

static int gen_riscv64_undefined(struct gen_state *state, uint32_t insn) {
    // The port's bring-up tool, same as arm64's: run a real binary, read
    // the encoding this logs, implement that instruction family next.
    printk("WARNING: riscv64 JIT: no gadget for insn %#010x at pc %#llx\n",
           insn, (unsigned long long) state->riscv64_orig_ip);
    return gen_riscv64_interrupt_at(state, INT_UNDEFINED,
            state->riscv64_orig_ip, state->riscv64_orig_ip);
}

// A rounding-sensitive instruction's rm field. DYN (7) runs in frm, which is
// the host's mode already (emu/fpenv.c); a static mode is switched in around
// the one instruction and frm's put back after (guest-riscv64/fp.S rm_set).
// 5 and 6 are reserved: false, and the caller raises illegal instruction.
static bool gen_riscv64_rm_begin(struct gen_state *state, unsigned rm) {
    extern void gadget_riscv64_rm_set(void);
    // FPCR.RMode for RNE, RTZ, RDN, RUP, RMM (none: RNE)
    static const uint8_t rmode[5] = {0, 3, 2, 1, 0};
    if (rm == 7)
        return true;
    if (rm > 4)
        return false;
    gen(state, (unsigned long) gadget_riscv64_rm_set);
    gen(state, rmode[rm]);
    return true;
}

static void gen_riscv64_rm_end(struct gen_state *state, unsigned rm) {
    extern void gadget_riscv64_rm_restore(void);
    if (rm != 7)
        gen(state, (unsigned long) gadget_riscv64_rm_restore);
}

static void gen_riscv64_mov_const(struct gen_state *state, unsigned rd, uint64_t value) {
    extern void gadget_riscv64_mov_const(void);
    gen(state, (unsigned long) gadget_riscv64_mov_const);
    gen(state, riscv64_rd_off(rd));
    gen(state, value);
}

// Fetch (but do not consume) the instruction at state->riscv64_ip.
// Returns its length in bytes (2 or 4) with the RVC-expanded encoding in
// *insn_out, or 0 if it can't be fetched, expanded, or isn't a standard
// 2/4-byte encoding. Mirrors the main fetch's split halfword reads so a
// peek never touches the page after a trailing compressed instruction.
static unsigned gen_riscv64_peek(struct gen_state *state, struct tlb *tlb,
        uint32_t *insn_out) {
    if (state->single_step)
        return 0; // every riscv64 lookahead comes through here
    uint16_t low16;
    if (!tlb_read(tlb, state->riscv64_ip, &low16, sizeof(low16)))
        return 0;
    unsigned length = riscv64_insn_length(low16);
    if (length == 2) {
        uint32_t expanded = riscv64_expand_rvc(low16);
        if (expanded == 0)
            return 0;
        *insn_out = expanded;
        return 2;
    }
    if (length != 4)
        return 0;
    uint16_t high16;
    if (!tlb_read(tlb, state->riscv64_ip + 2, &high16, sizeof(high16)))
        return 0;
    *insn_out = (uint32_t) low16 | ((uint32_t) high16 << 16);
    return 4;
}

// Two 64-bit loads (or two 64-bit stores) off the same base register, back to
// back, become one ld_ld / sd_sd gadget (jit/guest-riscv64/memory.S): the
// ldp/stp RV64 lacks, which every prologue and epilogue spends as runs of sd
// and ld -- 12% of adjacent pairs in a gcc compile (ISH_JIT_PROFILE). fld/fsd
// take part through their f-register slots. The pair is refused when the first
// load replaces the base, so the gadget reads the base once; each access keeps
// its own fault pc. reg1_off is the first instruction's value/destination slot
// and load_rd its integer destination (-1 for fld).
static bool gen_riscv64_try_pair(struct gen_state *state, struct tlb *tlb, bool is_load,
        unsigned long reg1_off, int load_rd, unsigned rs1, int64_t imm1) {
    extern void gadget_riscv64_ld_ld(void);
    extern void gadget_riscv64_sd_sd(void);
    if (!(riscv64_jit_fuse_mask() & JIT_FUSE_RV_PAIR))
        return false;
    if (is_load && load_rd >= 0 && (unsigned) load_rd == rs1 && rs1 != 0)
        return false;
    uint32_t next;
    unsigned len = gen_riscv64_peek(state, tlb, &next);
    if (len == 0)
        return false;
    // Same page budget as gen_riscv64_fold_const.
    if (state->riscv64_ip + len - state->block->addr > PAGE_SIZE)
        return false;
    if (riscv64_funct3(next) != 3 || riscv64_rs1(next) != rs1)
        return false;
    unsigned opcode = riscv64_opcode(next);
    unsigned long freg_base = offsetof(struct cpu_state, riscv64_f);
    unsigned long reg2_off;
    int64_t imm2;
    if (is_load) {
        if (opcode == RISCV64_OP_LOAD)
            reg2_off = riscv64_rd_off(riscv64_rd(next));
        else if (opcode == RISCV64_OP_LOAD_FP)
            reg2_off = freg_base + riscv64_rd(next) * sizeof(qword_t);
        else
            return false;
        imm2 = riscv64_imm_i(next);
    } else {
        if (opcode == RISCV64_OP_STORE)
            reg2_off = riscv64_rs_off(riscv64_rs2(next));
        else if (opcode == RISCV64_OP_STORE_FP)
            reg2_off = freg_base + riscv64_rs2(next) * sizeof(qword_t);
        else
            return false;
        imm2 = riscv64_imm_s(next);
    }
    gen(state, (unsigned long) (is_load ? gadget_riscv64_ld_ld : gadget_riscv64_sd_sd));
    gen(state, reg1_off);
    gen(state, riscv64_rs_off(rs1));
    gen(state, (uint64_t) imm1);
    gen(state, reg2_off);
    gen(state, (uint64_t) imm2);
    gen(state, state->riscv64_ip);       // pc2: the second access's fault pc
    gen(state, state->riscv64_orig_ip);  // pc1, ALWAYS last
    if (unlikely(state->jitprof != NULL))
        jitprof_note(state->jitprof, next);
    state->riscv64_ip += len;
    return true;
}

// ALU pairs RV64GC spells as two instructions where arm64 has one (the "alu"
// fuse bit, jit/guest-riscv64/alu.S and memory.S): slli rd,rs,a followed by
// srli/srai rd,rd,b (zext.w, sext, bit fields), slli t,rs,s followed by an
// add that consumes t (shNadd), and add t,ra,rb followed by a load off t (an
// indexed load). Measured on a riscv64 gcc compile these are 1.0%, 0.9% and
// 2.1% of adjacent pairs. Every register the pair writes is written, in
// order, so the result equals the unfused pair's; the consumed instruction
// can still be jumped to (a fresh block decodes it alone).
static bool gen_riscv64_pair_ok(struct gen_state *state, struct tlb *tlb, unsigned bit,
        uint32_t *next, unsigned *len) {
    if (!(riscv64_jit_fuse_mask() & bit))
        return false;
    *len = gen_riscv64_peek(state, tlb, next);
    if (*len == 0)
        return false;
    // Same page budget as gen_riscv64_fold_const.
    return state->riscv64_ip + *len - state->block->addr <= PAGE_SIZE;
}
static void gen_riscv64_alu_pair_consume(struct gen_state *state, uint32_t next, unsigned len) {
    if (unlikely(state->jitprof != NULL))
        jitprof_note(state->jitprof, next);
    state->riscv64_ip += len;
}

// After slli rd, rs1, sh (rd != 0).
static bool gen_riscv64_try_after_slli(struct gen_state *state, struct tlb *tlb,
        unsigned rd, unsigned rs1, unsigned sh) {
    uint32_t next;
    unsigned len;
    if (!gen_riscv64_pair_ok(state, tlb, JIT_FUSE_RV_ALU, &next, &len))
        return false;
    unsigned op = riscv64_opcode(next), f3 = riscv64_funct3(next);
    unsigned nrd = riscv64_rd(next), nrs1 = riscv64_rs1(next);
    if (op == RISCV64_OP_OP_IMM && f3 == 5 && nrd == rd && nrs1 == rd) {
        int64_t imm = riscv64_imm_i(next);
        if ((imm & ~0x43f) != 0)
            return false;
        extern void gadget_riscv64_sll_srl(void), gadget_riscv64_sll_sra(void);
        gen(state, (unsigned long) ((imm & 0x400) ? gadget_riscv64_sll_sra : gadget_riscv64_sll_srl));
        gen(state, riscv64_rd_off(rd));
        gen(state, riscv64_rs_off(rs1));
        gen(state, sh);
        gen(state, (uint64_t) (imm & 0x3f));
        gen_riscv64_alu_pair_consume(state, next, len);
        return true;
    }
    if (op == RISCV64_OP_OP && f3 == 0 && riscv64_funct7(next) == 0 && nrd != 0) {
        unsigned nrs2 = riscv64_rs2(next);
        unsigned rb;
        if (nrs1 == rd)
            rb = nrs2;
        else if (nrs2 == rd)
            rb = nrs1;
        else
            return false;
        extern void gadget_riscv64_sll_add(void);
        gen(state, (unsigned long) gadget_riscv64_sll_add);
        gen(state, riscv64_rd_off(rd));
        gen(state, riscv64_rs_off(rs1));
        gen(state, sh);
        gen(state, riscv64_rd_off(nrd));
        gen(state, riscv64_rs_off(rb));
        gen_riscv64_alu_pair_consume(state, next, len);
        return true;
    }
    return false;
}

// After add rd, rs1, rs2 (rd != 0): a load whose base is rd.
static bool gen_riscv64_try_after_add(struct gen_state *state, struct tlb *tlb,
        unsigned rd, unsigned rs1, unsigned rs2) {
    uint32_t next;
    unsigned len;
    if (!gen_riscv64_pair_ok(state, tlb, JIT_FUSE_RV_ALU, &next, &len))
        return false;
    if (riscv64_opcode(next) != RISCV64_OP_LOAD || riscv64_rs1(next) != rd ||
            riscv64_rd(next) == 0)
        return false;
    extern void gadget_riscv64_add_lb(void), gadget_riscv64_add_lh(void);
    extern void gadget_riscv64_add_lw(void), gadget_riscv64_add_ld(void);
    extern void gadget_riscv64_add_lbu(void), gadget_riscv64_add_lhu(void);
    extern void gadget_riscv64_add_lwu(void);
    static void (*const loads[8])(void) = {
        gadget_riscv64_add_lb, gadget_riscv64_add_lh, gadget_riscv64_add_lw,
        gadget_riscv64_add_ld, gadget_riscv64_add_lbu, gadget_riscv64_add_lhu,
        gadget_riscv64_add_lwu, NULL,
    };
    void (*g)(void) = loads[riscv64_funct3(next)];
    if (g == NULL)
        return false;
    gen(state, (unsigned long) g);
    gen(state, riscv64_rd_off(rd));
    gen(state, riscv64_rs_off(rs1));
    gen(state, riscv64_rs_off(rs2));
    gen(state, (uint64_t) riscv64_imm_i(next));
    gen(state, riscv64_rd_off(riscv64_rd(next)));
    gen(state, state->riscv64_ip);   // the load's pc: its fault restarts there
    gen_riscv64_alu_pair_consume(state, next, len);
    return true;
}

// A constant compare or bit test feeding a conditional branch (the "br" fuse
// bit): li t,K then b<cond> with t as one operand, and andi t,rs,K then
// beqz/bnez t -- 0.8% and 0.6% of adjacent pairs in a riscv64 gcc compile. t
// is written as unfused and the branch ends the block, so on success the
// caller returns 0.
// A backward conditional branch (a loop) gets the _bk gadget, whose taken path
// is the straight-line one (alu.S branch_tail).
static bool gen_riscv64_branch_backward(uint32_t insn) {
    return (riscv64_jit_fuse_mask() & JIT_FUSE_RV_BTFN) && riscv64_imm_b(insn) < 0;
}
static void gen_riscv64_branch_targets(struct gen_state *state, uint32_t next) {
    // riscv64_ip is still the branch's own pc here.
    gen(state, (state->riscv64_ip + riscv64_imm_b(next)) | 0x8000000000000000ULL);
    state->jump_ip[0] = state->size - 1;
}
static void gen_riscv64_branch_fallthrough(struct gen_state *state) {
    gen(state, state->riscv64_ip | 0x8000000000000000ULL);
    state->jump_ip[1] = state->size - 1;
}

// After li t, K (addi t, x0, K; t != 0).
static bool gen_riscv64_try_li_branch(struct gen_state *state, struct tlb *tlb,
        unsigned t, int64_t k) {
    uint32_t next;
    unsigned len;
    if (!gen_riscv64_pair_ok(state, tlb, JIT_FUSE_RV_BRANCH, &next, &len))
        return false;
    if (riscv64_opcode(next) != RISCV64_OP_BRANCH)
        return false;
    unsigned f3 = riscv64_funct3(next), a = riscv64_rs1(next), b = riscv64_rs2(next);
    bool t_is_rs2 = b == t && a != t, t_is_rs1 = a == t && b != t;
    if (!t_is_rs2 && !t_is_rs1)
        return false;
    extern void gadget_riscv64_beq_ri(void), gadget_riscv64_bne_ri(void);
    extern void gadget_riscv64_blt_ri(void), gadget_riscv64_bge_ri(void);
    extern void gadget_riscv64_bltu_ri(void), gadget_riscv64_bgeu_ri(void);
    extern void gadget_riscv64_blt_ir(void), gadget_riscv64_bge_ir(void);
    extern void gadget_riscv64_bltu_ir(void), gadget_riscv64_bgeu_ir(void);
    extern void gadget_riscv64_beq_ri_bk(void), gadget_riscv64_bne_ri_bk(void);
    extern void gadget_riscv64_blt_ri_bk(void), gadget_riscv64_bge_ri_bk(void);
    extern void gadget_riscv64_bltu_ri_bk(void), gadget_riscv64_bgeu_ri_bk(void);
    extern void gadget_riscv64_blt_ir_bk(void), gadget_riscv64_bge_ir_bk(void);
    extern void gadget_riscv64_bltu_ir_bk(void), gadget_riscv64_bgeu_ir_bk(void);
    static void (*const ri_bk[8])(void) = {
        gadget_riscv64_beq_ri_bk, gadget_riscv64_bne_ri_bk, NULL, NULL,
        gadget_riscv64_blt_ri_bk, gadget_riscv64_bge_ri_bk,
        gadget_riscv64_bltu_ri_bk, gadget_riscv64_bgeu_ri_bk,
    };
    static void (*const ir_bk[8])(void) = {
        gadget_riscv64_beq_ri_bk, gadget_riscv64_bne_ri_bk, NULL, NULL,
        gadget_riscv64_blt_ir_bk, gadget_riscv64_bge_ir_bk,
        gadget_riscv64_bltu_ir_bk, gadget_riscv64_bgeu_ir_bk,
    };
    static void (*const ri[8])(void) = {
        gadget_riscv64_beq_ri, gadget_riscv64_bne_ri, NULL, NULL,
        gadget_riscv64_blt_ri, gadget_riscv64_bge_ri,
        gadget_riscv64_bltu_ri, gadget_riscv64_bgeu_ri,
    };
    static void (*const ir[8])(void) = {
        gadget_riscv64_beq_ri, gadget_riscv64_bne_ri, NULL, NULL,
        gadget_riscv64_blt_ir, gadget_riscv64_bge_ir,
        gadget_riscv64_bltu_ir, gadget_riscv64_bgeu_ir,
    };
    bool bk = gen_riscv64_branch_backward(next);
    void (*g)(void) = t_is_rs2 ? (bk ? ri_bk : ri)[f3] : (bk ? ir_bk : ir)[f3];
    if (g == NULL)
        return false;
    gen(state, (unsigned long) g);
    gen(state, riscv64_rd_off(t));
    gen(state, riscv64_rs_off(t_is_rs2 ? a : b));
    gen(state, (uint64_t) k);
    gen_riscv64_branch_targets(state, next);
    gen_riscv64_alu_pair_consume(state, next, len);
    gen_riscv64_branch_fallthrough(state);
    return true;
}

// After andi t, rs, K (t != 0): beq/bne of t against x0.
static bool gen_riscv64_try_andi_branch(struct gen_state *state, struct tlb *tlb,
        unsigned t, unsigned rs, int64_t k) {
    uint32_t next;
    unsigned len;
    if (!gen_riscv64_pair_ok(state, tlb, JIT_FUSE_RV_BRANCH, &next, &len))
        return false;
    if (riscv64_opcode(next) != RISCV64_OP_BRANCH)
        return false;
    unsigned f3 = riscv64_funct3(next), a = riscv64_rs1(next), b = riscv64_rs2(next);
    if (f3 > 1 || !((a == t && b == 0) || (a == 0 && b == t)))
        return false;
    extern void gadget_riscv64_andi_beqz(void), gadget_riscv64_andi_bnez(void);
    extern void gadget_riscv64_andi_beqz_bk(void), gadget_riscv64_andi_bnez_bk(void);
    if (gen_riscv64_branch_backward(next))
        gen(state, (unsigned long) (f3 == 0 ? gadget_riscv64_andi_beqz_bk : gadget_riscv64_andi_bnez_bk));
    else
        gen(state, (unsigned long) (f3 == 0 ? gadget_riscv64_andi_beqz : gadget_riscv64_andi_bnez));
    gen(state, riscv64_rd_off(t));
    gen(state, riscv64_rs_off(rs));
    gen(state, (uint64_t) k);
    gen_riscv64_branch_targets(state, next);
    gen_riscv64_alu_pair_consume(state, next, len);
    gen_riscv64_branch_fallthrough(state);
    return true;
}

// lui/auipc + {addi, addiw, load} same-register pairs fold into a single
// gadget: the first instruction's result is compile-time known (gen knows
// the guest pc), so the pair costs one dispatch instead of two, and the
// load form (auipc+ld = GOT loads and other PC-relative accesses) also
// skips the runtime add by loading from an absolute address through the
// always-zero x0 slot. Measured on Alpine riscv64 busybox + musl + apk:
// auipc+addi covers 5.4% of static instructions, auipc+load 3.6%,
// lui+addi 0.7%.
//
// Consuming the second instruction is safe under the same rules as the
// arm64 guest fusions: a jump landing on the consumed instruction just
// compiles a fresh block that decodes it standalone, and the fused
// result/pc equal exactly what the unfused pair leaves. For the load
// form the fault-restart pc is the PAIR START: the folded constant has
// no runtime state, so replaying from the first instruction after a
// kernel-resolved fault recomputes the identical address.
static bool gen_riscv64_fold_const(struct gen_state *state, struct tlb *tlb,
        unsigned rd, uint64_t value) {
    uint32_t next;
    unsigned len = gen_riscv64_peek(state, tlb, &next);
    if (len == 0)
        return false;
    // Same page budget as gen_arm64_fits_block: consumed instructions
    // must not push the decoded range past one page from block start
    // (jit.c only enforces its cap between gen_step calls).
    if (state->riscv64_ip + len - state->block->addr > PAGE_SIZE)
        return false;
    if (riscv64_rd(next) != rd || riscv64_rs1(next) != rd)
        return false;
    unsigned opcode = riscv64_opcode(next);
    unsigned funct3 = riscv64_funct3(next);
    if (opcode == RISCV64_OP_OP_IMM && funct3 == 0) { // addi
        gen_riscv64_mov_const(state, rd,
                value + (uint64_t) riscv64_imm_i(next));
        if (unlikely(state->jitprof != NULL))
            jitprof_note(state->jitprof, next);
        state->riscv64_ip += len;
        return true;
    }
    if (opcode == RISCV64_OP_OP_IMM_32 && funct3 == 0) { // addiw (sext.w)
        gen_riscv64_mov_const(state, rd, (uint64_t) (int64_t) (int32_t)
                (value + (uint64_t) riscv64_imm_i(next)));
        if (unlikely(state->jitprof != NULL))
            jitprof_note(state->jitprof, next);
        state->riscv64_ip += len;
        return true;
    }
    if (opcode == RISCV64_OP_LOAD) {
        extern void gadget_riscv64_lb(void);
        extern void gadget_riscv64_lh(void);
        extern void gadget_riscv64_lw(void);
        extern void gadget_riscv64_ld(void);
        extern void gadget_riscv64_lbu(void);
        extern void gadget_riscv64_lhu(void);
        extern void gadget_riscv64_lwu(void);
        static void (*const load_gadgets[8])(void) = {
            gadget_riscv64_lb, gadget_riscv64_lh, gadget_riscv64_lw,
            gadget_riscv64_ld, gadget_riscv64_lbu, gadget_riscv64_lhu,
            gadget_riscv64_lwu, NULL,
        };
        void (*gadget)(void) = load_gadgets[funct3];
        if (gadget == NULL)
            return false;
        gen(state, (unsigned long) gadget);
        gen(state, riscv64_rd_off(rd));
        gen(state, riscv64_rs_off(0)); // always-zero slot: absolute address
        gen(state, value + (uint64_t) riscv64_imm_i(next));
        gen(state, state->riscv64_orig_ip); // pair start; ALWAYS last
        if (unlikely(state->jitprof != NULL))
            jitprof_note(state->jitprof, next);
        state->riscv64_ip += len;
        return true;
    }
    return false;
}

// Unconditional compile-time branch: ends the block. Target is tagged with
// bit 63 (unchained) for riscv64_branch_dispatch; gen_end turns the stream
// slot recorded in jump_ip[0] into a chainable word.
static int gen_riscv64_branch_to(struct gen_state *state, guest_addr_t target) {
    extern void gadget_riscv64_b(void);
    gen(state, (unsigned long) gadget_riscv64_b);
    gen(state, target | 0x8000000000000000ULL);
    state->jump_ip[0] = state->size - 1;
    return 0;
}

// AOK_VCLOCK (csrrs rd, 0xcc0, rs1), through gadget_riscv64_call_helper
// (fp.S): the clock rs1 names, read the way clock_gettime(2) reads it, or bit
// 63 set for "make the system call". Only the vDSO issues it
// (vdso/riscv64/vdso.S). The FP CSRs and the counters are gadgets (fp.S).
int64_t vdso_clock_ns(uint32_t clock); // kernel/time.c; see kernel/time.h
void riscv64_csr_helper(struct cpu_state *cpu, unsigned long arg) {
    unsigned rd = arg & 31, rs1 = (arg >> 5) & 31;
    qword_t ns = (qword_t) vdso_clock_ns((uint32_t) cpu->riscv64_regs[rs1]);
    if (rd != 0)
        cpu->riscv64_regs[rd] = ns;
}

// ---- Register-cached runs (the "rcache" fuse bit) ------------------------
// A straight run of register-only instructions -- RV64I/M ALU ops, lui/auipc,
// no memory, no branch, nothing that can fault or call C -- keeps up to four
// guest registers in host x23-x26 for its length (jit/guest-riscv64/rcache.S,
// generated by tools/gen-rv-rcache.py). One gadget loads the registers the run
// reads before writing, each instruction is a gadget specialised by host
// register (`add x23, x24, x25` and the dispatch: no operand words, no
// cpu_state load or store), and one gadget stores the registers it wrote. A
// dependent chain no longer pays a store->load round trip through cpu_state
// per instruction (A10X: a dependent add 2.28 ns against 1.34 independent).
// No gadget outside a run touches x23-x26 and nothing inside one can leave it,
// so cpu_state is only ever stale between a run's load and store, inside one
// gen_step's output; a jump to an instruction inside the run compiles a new
// block that starts there.
enum rv_rcache_kind { RC_RR, RC_RI, RC_MV, RC_LI, RC_NOP };
// The table orders of tools/gen-rv-rcache.py's RR_OPS / RI_OPS.
enum rv_rcache_rr_op {
    RC_ADD, RC_SUB, RC_SLL, RC_SLT, RC_SLTU, RC_XOR, RC_SRL, RC_SRA, RC_OR, RC_AND,
    RC_MUL, RC_MULH, RC_MULHU, RC_ADDW, RC_SUBW, RC_SLLW, RC_SRLW, RC_SRAW, RC_MULW,
    RC_RR_N
};
enum rv_rcache_ri_op {
    RC_ADDI, RC_SLTI, RC_SLTIU, RC_XORI, RC_ORI, RC_ANDI, RC_SLLI, RC_SRLI, RC_SRAI,
    RC_ADDIW, RC_SLLIW, RC_SRLIW, RC_SRAIW, RC_RI_N
};
struct rv_rcache_insn {
    uint8_t kind, op, rd, rs1, rs2;
    uint64_t imm;
};
#define RV_RCACHE_MIN_RUN 3
#define RV_RCACHE_MAX_RUN 64

static bool rv_rcache_classify(uint32_t insn, guest_addr_t pc, struct rv_rcache_insn *o) {
    unsigned opcode = riscv64_opcode(insn), f3 = riscv64_funct3(insn);
    o->rd = riscv64_rd(insn);
    o->rs1 = riscv64_rs1(insn);
    o->rs2 = riscv64_rs2(insn);
    o->imm = 0;
    switch (opcode) {
    case RISCV64_OP_LUI:
    case RISCV64_OP_AUIPC:
        o->kind = RC_LI;
        o->imm = (uint64_t) riscv64_imm_u(insn) + (opcode == RISCV64_OP_AUIPC ? pc : 0);
        break;
    case RISCV64_OP_OP_IMM: {
        int64_t imm = riscv64_imm_i(insn);
        static const int8_t ops[8] = {RC_ADDI, RC_SLLI, RC_SLTI, RC_SLTIU, RC_XORI, -1, RC_ORI, RC_ANDI};
        o->kind = RC_RI;
        o->imm = (uint64_t) imm;
        if (f3 == 0 && o->rs1 == 0) {
            o->kind = RC_LI;
        } else if (f3 == 0 && imm == 0) {
            o->kind = RC_MV;
        } else if (f3 == 1) {
            if (imm & ~0x3f)
                return false;
            o->op = RC_SLLI;
        } else if (f3 == 5) {
            if (imm & ~0x43f)
                return false;
            o->op = (imm & 0x400) ? RC_SRAI : RC_SRLI;
            o->imm = imm & 0x3f;
        } else {
            o->op = ops[f3];
        }
        break;
    }
    case RISCV64_OP_OP_IMM_32: {
        int64_t imm = riscv64_imm_i(insn);
        o->kind = RC_RI;
        o->imm = (uint64_t) imm;
        if (f3 == 0)
            o->op = RC_ADDIW;
        else if (f3 == 1 && !(imm & ~0x1f))
            o->op = RC_SLLIW;
        else if (f3 == 5 && !(imm & ~0x41f)) {
            o->op = (imm & 0x400) ? RC_SRAIW : RC_SRLIW;
            o->imm = imm & 0x1f;
        } else
            return false;
        break;
    }
    case RISCV64_OP_OP:
    case RISCV64_OP_OP_32: {
        bool w = opcode == RISCV64_OP_OP_32;
        unsigned f7 = riscv64_funct7(insn);
        int op = -1;
        if (f7 == 0x00) {
            static const int8_t base[8] = {RC_ADD, RC_SLL, RC_SLT, RC_SLTU, RC_XOR, RC_SRL, RC_OR, RC_AND};
            static const int8_t base_w[8] = {RC_ADDW, RC_SLLW, -1, -1, -1, RC_SRLW, -1, -1};
            op = w ? base_w[f3] : base[f3];
        } else if (f7 == 0x20) {
            if (f3 == 0)
                op = w ? RC_SUBW : RC_SUB;
            else if (f3 == 5)
                op = w ? RC_SRAW : RC_SRA;
        } else if (f7 == 0x01) {
            static const int8_t m[8] = {RC_MUL, RC_MULH, -1, RC_MULHU, -1, -1, -1, -1};
            static const int8_t m_w[8] = {RC_MULW, -1, -1, -1, -1, -1, -1, -1};
            op = w ? m_w[f3] : m[f3];
        }
        if (op < 0)
            return false;
        o->kind = RC_RR;
        o->op = (uint8_t) op;
        break;
    }
    default:
        return false;
    }
    if (o->rd == 0)
        o->kind = RC_NOP; // a valid op whose result is discarded
    return true;
}

// The guest registers an instruction reads (0, 1 or 2; x0 excluded).
static unsigned rv_rcache_reads(const struct rv_rcache_insn *in, unsigned regs[2]) {
    unsigned n = 0;
    if (in->kind == RC_RR || in->kind == RC_RI || in->kind == RC_MV) {
        if (in->rs1 != 0)
            regs[n++] = in->rs1;
        if (in->kind == RC_RR && in->rs2 != 0 && in->rs2 != in->rs1)
            regs[n++] = in->rs2;
    }
    return n;
}

// Is the cached run cheaper than what gen would otherwise emit? Costs in tenths
// of a nanosecond, measured on the A10X (the cheapest device, where dispatch
// dominates most): an uncached ALU gadget 13, plus 10 when it reads the
// previous instruction's result (the store->load round trip through
// cpu_state); a fused pair (slli+srli/srai, slli+add -- "alu") or constant fold
// (lui+addi -- "fold") 14 for both; a constant 11. Cached: 10 per instruction,
// 13 each for the load and the store gadget. Without this, runs of three or four
// that took fused pairs apart made a gcc compile 4% slower.
static bool rv_rcache_worth_it(const struct rv_rcache_insn *run, unsigned n,
        unsigned load_mask, unsigned store_mask) {
    unsigned fuse = riscv64_jit_fuse_mask();
    int plain = 0, cached = (load_mask ? 13 : 0) + (store_mask ? 13 : 0);
    int prev_rd = -1;
    for (unsigned i = 0; i < n; i++) {
        const struct rv_rcache_insn *in = &run[i];
        if (in->kind == RC_NOP)
            continue;
        cached += 10;
        const struct rv_rcache_insn *nx = i + 1 < n ? &run[i + 1] : NULL;
        if (nx != NULL && nx->kind != RC_NOP) {
            bool pair = false;
            if ((fuse & JIT_FUSE_RV_ALU) && in->kind == RC_RI && in->op == RC_SLLI) {
                pair = (nx->kind == RC_RI && (nx->op == RC_SRLI || nx->op == RC_SRAI) &&
                        nx->rd == in->rd && nx->rs1 == in->rd) ||
                       (nx->kind == RC_RR && nx->op == RC_ADD &&
                        (nx->rs1 == in->rd || nx->rs2 == in->rd));
            }
            if ((fuse & JIT_FUSE_RV_FOLD) && in->kind == RC_LI && nx->kind == RC_RI &&
                    (nx->op == RC_ADDI || nx->op == RC_ADDIW) && nx->rd == in->rd && nx->rs1 == in->rd)
                pair = true;
            if (pair) {
                plain += 14;
                cached += 10;
                prev_rd = nx->rd;
                i++;
                continue;
            }
        }
        if (in->kind == RC_LI) {
            plain += 11;
        } else {
            plain += 13;
            if (prev_rd > 0 && (in->rs1 == prev_rd || (in->kind == RC_RR && in->rs2 == prev_rd)))
                plain += 10;
        }
        prev_rd = in->rd;
    }
    return cached < plain;
}

// The next run candidate at ip: false at an unreadable, non-cacheable or
// past-the-page-budget instruction.
static bool rv_rcache_fetch(struct gen_state *state, struct tlb *tlb, guest_addr_t ip,
        uint32_t *insn, unsigned *len, struct rv_rcache_insn *in) {
    uint16_t low16;
    if (!tlb_read(tlb, ip, &low16, sizeof(low16)))
        return false;
    *len = riscv64_insn_length(low16);
    if (*len == 2) {
        *insn = riscv64_expand_rvc(low16);
        if (*insn == 0)
            return false;
    } else {
        uint16_t high16;
        if (*len != 4 || !tlb_read(tlb, ip + 2, &high16, sizeof(high16)))
            return false;
        *insn = (uint32_t) low16 | ((uint32_t) high16 << 16);
    }
    if (ip + *len - state->block->addr > PAGE_SIZE)
        return false;
    return rv_rcache_classify(*insn, ip, in);
}

// Called by gen_step_riscv64 after it has fetched `first` (at riscv64_orig_ip;
// riscv64_ip already past it), so an instruction that cannot start a run costs
// one classification and no second fetch: scanning ahead of every instruction
// from scratch made a gcc compile ~1% slower in translation alone.
static bool gen_riscv64_try_rcache_run(struct gen_state *state, struct tlb *tlb, uint32_t first) {
    if (state->single_step || !(riscv64_jit_fuse_mask() & JIT_FUSE_RV_RCACHE) ||
            state->riscv64_orig_ip < state->rcache_scan_end)
        return false;
    struct rv_rcache_insn in0;
    if (!rv_rcache_classify(first, state->riscv64_orig_ip, &in0))
        return false;
    extern void *const rv_rcache_rr[], *const rv_rcache_ri[], *const rv_rcache_mv[];
    extern void *const rv_rcache_li[], *const rv_rcache_ld[], *const rv_rcache_st[];
    struct rv_rcache_insn run[RV_RCACHE_MAX_RUN];
    uint32_t words[RV_RCACHE_MAX_RUN];
    int8_t slot[32];
    memset(slot, -1, sizeof(slot));
    unsigned guest_of[4], nslots = 0, n = 0, ops = 0;
    unsigned load_mask = 0, store_mask = 0;
    guest_addr_t ip = state->riscv64_orig_ip;
    while (n < RV_RCACHE_MAX_RUN) {
        struct rv_rcache_insn in = in0;
        uint32_t insn = first;
        unsigned len = state->riscv64_ip - state->riscv64_orig_ip;
        if (n > 0 && !rv_rcache_fetch(state, tlb, ip, &insn, &len, &in))
            break;
        // Registers this instruction would add to the set.
        unsigned rd_reg[2], nr = rv_rcache_reads(&in, rd_reg), add = 0;
        for (unsigned i = 0; i < nr; i++)
            add += slot[rd_reg[i]] < 0;
        if (in.kind != RC_NOP && slot[in.rd] < 0 &&
                !(nr > 0 && rd_reg[0] == in.rd) && !(nr > 1 && rd_reg[1] == in.rd))
            add++;
        if (nslots + add > 4)
            break;
        // Reads first (a register first READ needs loading), then the write.
        for (unsigned i = 0; i < nr; i++) {
            if (slot[rd_reg[i]] < 0) {
                slot[rd_reg[i]] = (int8_t) nslots;
                guest_of[nslots] = rd_reg[i];
                load_mask |= 1u << nslots;
                nslots++;
            }
        }
        if (in.kind != RC_NOP) {
            if (slot[in.rd] < 0) {
                slot[in.rd] = (int8_t) nslots;
                guest_of[nslots] = in.rd;
                nslots++;
            }
            store_mask |= 1u << slot[in.rd];
            ops++;
        }
        run[n] = in;
        words[n] = insn;
        n++;
        ip += len;
    }
    state->rcache_scan_end = ip;
    if (ops < RV_RCACHE_MIN_RUN || !rv_rcache_worth_it(run, n, load_mask, store_mask))
        return false;

    if (load_mask) {
        gen(state, (unsigned long) rv_rcache_ld[load_mask]);
        for (unsigned s = 0; s < 4; s++)
            if (load_mask >> s & 1)
                gen(state, riscv64_rs_off(guest_of[s]));
    }
    for (unsigned i = 0; i < n; i++) {
        const struct rv_rcache_insn *in = &run[i];
        if (in->kind == RC_NOP)
            continue;
        unsigned d = (unsigned) slot[in->rd];
        unsigned a = in->rs1 == 0 ? 4 : (unsigned) slot[in->rs1];
        unsigned b = in->rs2 == 0 ? 4 : (unsigned) slot[in->rs2];
        switch (in->kind) {
        case RC_RR:
            gen(state, (unsigned long) rv_rcache_rr[((in->op * 4 + d) * 5 + a) * 5 + b]);
            break;
        case RC_RI:
            gen(state, (unsigned long) rv_rcache_ri[(in->op * 4 + d) * 5 + a]);
            gen(state, in->imm);
            break;
        case RC_MV:
            gen(state, (unsigned long) rv_rcache_mv[d * 5 + a]);
            break;
        case RC_LI:
            gen(state, (unsigned long) rv_rcache_li[d]);
            gen(state, in->imm);
            break;
        }
    }
    if (store_mask) {
        gen(state, (unsigned long) rv_rcache_st[store_mask]);
        for (unsigned s = 0; s < 4; s++)
            if (store_mask >> s & 1)
                gen(state, riscv64_rd_off(guest_of[s]));
    }
    if (unlikely(state->jitprof != NULL))
        for (unsigned i = 1; i < n; i++) // gen_step noted the first
            jitprof_note(state->jitprof, words[i]);
    state->riscv64_ip = ip;
    return true;
}

// A V-extension instruction: a gadget for each (guest-riscv64/vector.S),
// typed for the SEW in force -- the one a vsetvli earlier in the block set
// (gen_state.riscv64_vtype), or a guess the gadget re-dispatches from when
// another is in force. What decodes to nothing here is not a vector
// instruction: vop, an illegal instruction.

// (riscv64_vtype_vlmax, the VLMAX of a vtype, is in emu/cpu.h.)
// the vector CSRs: vstart vxsat vxrm vcsr, and vl vtype vlenb
bool riscv64_vector_csr(unsigned csr) {
    return csr == 0x008 || csr == 0x009 || csr == 0x00a || csr == 0x00f ||
           csr == 0xc20 || csr == 0xc21 || csr == 0xc22;
}

// LMUL in eighths, and the registers a group of EMUL (in eighths) spans
static unsigned rv_lmul8(uint64_t vtype) {
    unsigned l = vtype & 7;
    return l >= 5 ? 8 >> (8 - l) : 8 << l;
}
static unsigned rv_regs(unsigned emul8) {
    return emul8 < 8 ? 1 : emul8 / 8;
}
static bool rv_overlap(unsigned a, unsigned na, unsigned b, unsigned nb) {
    return a < b + nb && b < a + na;
}

// The element-wise op of an OPIVV/OPIVX/OPIVI (kind 0/1/2) funct6, as the
// riscv64_vbin*_gadgets tables index it, or -1
static int riscv64_vbin_op(unsigned f6, unsigned kind, unsigned vs2) {
    switch (f6) {
    case 0x00: return 0;                        // vadd
    case 0x02: return kind != 2 ? 1 : -1;       // vsub
    case 0x03: return kind != 0 ? 2 : -1;       // vrsub
    case 0x09: return 3;                        // vand
    case 0x0a: return 4;                        // vor
    case 0x0b: return 5;                        // vxor
    case 0x01: return kind != 2 ? 6 : -1;       // vandn (Zvbb)
    case 0x17: return vs2 == 0 ? 7 : -1;        // vmv.v.* (unmasked; masked is vmerge)
    case 0x04: case 0x05: case 0x06: case 0x07: // vminu vmin vmaxu vmax
        return kind != 2 ? 8 + (int) (f6 - 4) : -1;
    case 0x25: return 12;                       // vsll
    case 0x28: return 13;                       // vsrl
    case 0x29: return 14;                       // vsra
    case 0x14: return 15;                       // vror (Zvbb; .vi takes 0x15 too)
    case 0x15: return kind != 2 ? 16 : 15;      // vrol, or vror.vi's imm[5]
    }
    return -1;
}
// the stream word for an op's second operand: vs1's offset, rs1's, or the
// immediate (simm5; uimm5 for the shifts, and uimm6 for vror.vi)
static uint64_t riscv64_vbin_src(int op, unsigned kind, unsigned f6, unsigned rs1) {
    if (kind == 0)
        return offsetof(struct cpu_state, riscv64_v) + rs1 * 16;
    if (kind == 1)
        return riscv64_rs_off(rs1);
    if (op >= 12 && op <= 14)
        return rs1;
    if (op == 15)
        return rs1 | (f6 & 1) << 5;
    return (uint64_t) (((int64_t) rs1 << 59) >> 59);
}
// The NEON-lane op of an OPMVV/OPMVX funct6 (vmul and the multiply-adds),
// continuing riscv64_vbin_op's numbering, or -1
static int riscv64_vbin_mop(unsigned f6) {
    switch (f6) {
    case 0x25: return 17; // vmul
    case 0x2d: return 18; // vmacc
    case 0x2f: return 19; // vnmsac
    case 0x29: return 20; // vmadd
    case 0x2b: return 21; // vnmsub
    }
    return -1;
}
// the element-by-element op (riscv64_vel_gadgets) of one: vdivu vdiv vremu
// vrem vmulhu vmulhsu vmulh, or -1
static int riscv64_vel_op(unsigned f6) {
    static const signed char ops[8] = {0, 1, 2, 3, 4, -1, 5, 6}; // 0x20-0x27, 0x25 is vmul
    return f6 >= 0x20 && f6 <= 0x27 ? ops[f6 - 0x20] : -1;
}
// the compare (vmseq ... vmsgt) of one, or -1
static int riscv64_vcmp_op(unsigned f6, unsigned kind) {
    if (f6 < 0x18 || f6 > 0x1f)
        return -1;
    int cop = (int) f6 - 0x18;
    if ((kind == 0 && cop >= 6) || (kind == 2 && (cop == 2 || cop == 3)))
        return -1;
    return cop;
}

// The expected vtype for a gadget whose register groups are misaligned for
// the vtype it is emitted for: never in force (a vill vtype is exactly bit
// 63), so it always re-dispatches, which checks them against the LMUL in
// force and traps if they are misaligned there too.
#define RV_VT_NEVER UINT64_MAX

// [gadget][words...][insn][pc]
static void gen_rv_vgadget(struct gen_state *state, unsigned long gadget, int n,
        unsigned long w0, unsigned long w1, unsigned long w2, unsigned long w3, uint32_t insn) {
    gen(state, gadget);
    unsigned long w[4] = {w0, w1, w2, w3};
    for (int i = 0; i < n; i++)
        gen(state, w[i]);
    gen(state, insn);
    gen(state, state->riscv64_orig_ip);
}

static int gen_riscv64_vector(struct gen_state *state, uint32_t insn) {
    extern void gadget_riscv64_vop(void);
    unsigned opcode = insn & 0x7f, f3 = (insn >> 12) & 7, f6 = insn >> 26;
    unsigned rd = (insn >> 7) & 31, rs1 = (insn >> 15) & 31, vs2 = (insn >> 20) & 31;
    bool unmasked = (insn >> 25) & 1;
    uint64_t vt = state->riscv64_vtype;
    // the vtype the typed gadgets are emitted for: the one known, or a guess
    // they re-dispatch from (see below)
    uint64_t gvt = vt != UINT64_MAX ? vt : 0; // e8, m1
#define VREG(r) (offsetof(struct cpu_state, riscv64_v) + (r) * 16)
    if (state->riscv64_v_off)
        goto vop;
    if (opcode == 0x57 && f3 == 7) {
        state->riscv64_vtype = UINT64_MAX; // unless one of these sets it
        bool imm = (insn >> 30) == 3;
        if ((insn >> 31) == 0 || imm) {
            uint64_t vtype = (insn >> 20) & (imm ? 0x3ff : 0x7ff);
            uint64_t vlmax = riscv64_vtype_vlmax(vtype);
            // vsetvli / vsetivli with a legal immediate vtype, VLMAX worked
            // out here
            if (vlmax != 0 && (imm || rs1 != 0 || rd != 0)) {
                extern void gadget_riscv64_vsetvl_reg(void), gadget_riscv64_vsetvl_imm(void);
                bool from_reg = !imm && rs1 != 0;
                gen(state, (unsigned long) (from_reg ? gadget_riscv64_vsetvl_reg : gadget_riscv64_vsetvl_imm));
                gen(state, vtype);
                gen(state, vlmax);
                gen(state, riscv64_rd_off(rd));
                gen(state, from_reg ? riscv64_rs_off(rs1) : imm ? rs1 : UINT64_MAX);
                state->riscv64_vtype = vtype;
                return 1;
            }
            // vsetvli x0, x0 keeps vl: legal from a vtype with the same VLMAX,
            // which the gadget checks against the one in force
            if (vlmax != 0) {
                extern void gadget_riscv64_vsetvl_keep(void);
                bool same = vt != UINT64_MAX && riscv64_vtype_vlmax(vt) == vlmax;
                gen_rv_vgadget(state, (unsigned long) gadget_riscv64_vsetvl_keep, 2, vtype,
                        same ? vt : RV_VT_NEVER, 0, 0, insn);
                state->riscv64_vtype = same ? vtype : UINT64_MAX;
                return 1;
            }
            // an illegal immediate vtype: vill (vsetvl_rt finds it so)
            extern void gadget_riscv64_vsetvl_rt(void);
            gen(state, (unsigned long) gadget_riscv64_vsetvl_rt);
            gen(state, riscv64_rd_off(rd));
            gen(state, riscv64_rs_off(rs1));
            gen(state, vtype);
            gen(state, 1);
            return 1;
        }
        if (((insn >> 25) & 0x7f) == 0x40) { // vsetvl rd, rs1, rs2
            extern void gadget_riscv64_vsetvl_rt(void);
            gen(state, (unsigned long) gadget_riscv64_vsetvl_rt);
            gen(state, riscv64_rd_off(rd));
            gen(state, riscv64_rs_off(rs1));
            gen(state, riscv64_rs_off(vs2));
            gen(state, rs1 != 0 ? 0 : rd != 0 ? 2 : 4);
            return 1;
        }
        goto vop;
    }
    // csrr rd, vl / vtype / vlenb (csrrs rd, csr, x0)
    if (opcode == 0x73 && f3 == 2 && rs1 == 0) {
        unsigned csr = insn >> 20;
        if (csr == 0xc22) { // vlenb
            gen_riscv64_mov_const(state, rd, 16);
            return 1;
        }
        if (csr == 0xc20 || csr == 0xc21) {
            extern void gadget_riscv64_vcsr_read(void);
            gen(state, (unsigned long) gadget_riscv64_vcsr_read);
            gen(state, csr == 0xc20 ? offsetof(struct cpu_state, riscv64_vl)
                                    : offsetof(struct cpu_state, riscv64_vtype));
            gen(state, riscv64_rd_off(rd));
            return 1;
        }
    }
    if (opcode == 0x73) { // the rest of the vector CSR accesses
        extern void gadget_riscv64_vcsr_op(void);
        unsigned csr = insn >> 20;
        gen(state, (unsigned long) gadget_riscv64_vcsr_op);
        gen(state, csr);
        gen(state, f3);
        gen(state, riscv64_rd_off(rd));
        gen(state, (f3 & 4) ? rs1 : riscv64_rs_off(rs1));
        gen(state, (f3 & 3) == 1 || rs1 != 0);
        gen(state, insn);
        gen(state, state->riscv64_orig_ip);
        return 1;
    }
    if (opcode == 0x57 && f3 == 2 && f6 == 0x10 && (rs1 == 0x10 || rs1 == 0x11)) { // vcpop.m, vfirst.m
        extern void gadget_riscv64_vfirst_m(void), gadget_riscv64_vfirst_mm(void),
                gadget_riscv64_vcpop_m(void), gadget_riscv64_vcpop_mm(void);
        unsigned long g = rs1 == 0x11 ? (unmasked ? (unsigned long) gadget_riscv64_vfirst_m : (unsigned long) gadget_riscv64_vfirst_mm)
                                      : (unmasked ? (unsigned long) gadget_riscv64_vcpop_m : (unsigned long) gadget_riscv64_vcpop_mm);
        gen_rv_vgadget(state, g, 2, riscv64_rd_off(rd), VREG(vs2), 0, 0, insn);
        return 1;
    }
    if (opcode == 0x57 && f3 == 2 && f6 == 0x14 && rs1 >= 1 && rs1 <= 3) { // vmsbf/vmsof/vmsif.m
        extern void gadget_riscv64_vmsbf_m(void), gadget_riscv64_vmsof_m(void), gadget_riscv64_vmsif_m(void),
                gadget_riscv64_vmsbf_mm(void), gadget_riscv64_vmsof_mm(void), gadget_riscv64_vmsif_mm(void);
        static void (*const g[2][3])(void) = {
            {gadget_riscv64_vmsbf_m, gadget_riscv64_vmsof_m, gadget_riscv64_vmsif_m},
            {gadget_riscv64_vmsbf_mm, gadget_riscv64_vmsof_mm, gadget_riscv64_vmsif_mm},
        };
        gen_rv_vgadget(state, (unsigned long) g[!unmasked][rs1 - 1], 2, VREG(rd), VREG(vs2), 0, 0, insn);
        return 1;
    }
    if (opcode == 0x57 && f3 == 2 && f6 == 0x12 && rs1 >= 2 && rs1 <= 7 && (unmasked || rd != 0)) {
        extern const unsigned long riscv64_vxt_gadgets[6 * 2 * 4]; // vzext/vsext.vf8/4/2
        static const unsigned char order[6] = {4, 5, 2, 3, 0, 1}; // vs1 2-7 -> zf2 sf2 zf4 sf4 zf8 sf8
        unsigned si = (gvt >> 3) & 7, lmul8 = rv_lmul8(gvt), n = rv_regs(lmul8);
        unsigned f = rs1 <= 3 ? 8 : rs1 <= 5 ? 4 : 2;
        const unsigned long *row = &riscv64_vxt_gadgets[(order[rs1 - 2] * 2 + !unmasked) * 4];
        unsigned long g = row[si];
        bool ok = g != 0 && lmul8 >= f && rd % n == 0;
        for (unsigned k = 0; g == 0 && k < 4; k++)
            g = row[k];
        gen_rv_vgadget(state, g, 4, ok ? gvt : RV_VT_NEVER, VREG(rd), VREG(vs2), 0, insn);
        return 1;
    }
    if (opcode == 0x57 && unmasked) {
        // the ones that do not depend on SEW
        if (f3 == 2 && f6 >= 0x18 && f6 <= 0x1f) { // vmandn.mm ... vmxnor.mm
            extern const unsigned long riscv64_vm_gadgets[8];
            gen_rv_vgadget(state, riscv64_vm_gadgets[f6 - 0x18], 3,
                    VREG(rd), VREG(vs2), VREG(rs1), 0, insn);
            return 1;
        }
        if (f3 == 3 && f6 == 0x27 && (rs1 == 0 || rs1 == 1 || rs1 == 3 || rs1 == 7) &&
                rd % (rs1 + 1) == 0 && vs2 % (rs1 + 1) == 0) { // vmv<nr>r.v
            extern void gadget_riscv64_vmvnr(void);
            gen_rv_vgadget(state, (unsigned long) gadget_riscv64_vmvnr, 3,
                    VREG(rd), VREG(vs2), (rs1 + 1) * 16, 0, insn);
            return 1;
        }
    }
    // The typed gadgets below re-dispatch on the SEW in force when it is not
    // the one they were emitted for, so with no vtype known they can still be
    // emitted for a guess -- except the extensions and indexed loads, whose
    // legality depends on it (with vt still unknown those go to vop).
    if (opcode == 0x57 && !unmasked && f3 == 2 && f6 <= 0x07) { // masked vredsum ... vredmax
        extern const unsigned long riscv64_vredm_gadgets[8 * 4];
        unsigned si = (gvt >> 3) & 7, n = rv_regs(rv_lmul8(gvt));
        gen_rv_vgadget(state, riscv64_vredm_gadgets[f6 * 4 + si], 4,
                vs2 % n == 0 ? gvt : RV_VT_NEVER, VREG(rd), VREG(vs2), VREG(rs1), insn);
        return 1;
    }
    if (opcode == 0x57 && !unmasked && f3 == 2 && f6 == 0x14 && rs1 == 0x11 && vs2 == 0 && rd != 0) { // vid.v, v0.t
        extern const unsigned long riscv64_vidm_gadgets[4];
        unsigned si = (gvt >> 3) & 7, n = rv_regs(rv_lmul8(gvt));
        gen_rv_vgadget(state, riscv64_vidm_gadgets[si], 2, rd % n == 0 ? gvt : RV_VT_NEVER, VREG(rd), 0, 0, insn);
        return 1;
    }
    // the multiplies, multiply-adds and divisions (OPMVV, OPMVX), masked
    // and not
    if (opcode == 0x57 && (f3 == 2 || f3 == 6) && (unmasked || rd != 0)) {
        unsigned si = (gvt >> 3) & 7, n = rv_regs(rv_lmul8(gvt)), kind = f3 == 2 ? 0 : 1;
        bool aligned = rd % n == 0 && vs2 % n == 0 && (kind != 0 || rs1 % n == 0);
        uint64_t src = riscv64_vbin_src(0, kind, f6, rs1);
        int op = riscv64_vbin_mop(f6);
        if (op >= 0) {
            extern const unsigned long riscv64_vbin_gadgets[22 * 3 * 4], riscv64_vbinm_gadgets[23 * 3 * 4];
            const unsigned long *t = unmasked ? riscv64_vbin_gadgets : riscv64_vbinm_gadgets;
            gen_rv_vgadget(state, t[(op * 3 + kind) * 4 + si], 4,
                    aligned ? gvt : RV_VT_NEVER, VREG(rd), VREG(vs2), src, insn);
            return 1;
        }
        int eop = riscv64_vel_op(f6);
        if (eop >= 0) {
            extern const unsigned long riscv64_vel_gadgets[7 * 2 * 2 * 4];
            gen_rv_vgadget(state, riscv64_vel_gadgets[((eop * 2 + kind) * 2 + !unmasked) * 4 + si], 4,
                    aligned ? gvt : RV_VT_NEVER, VREG(rd), VREG(vs2), src, insn);
            return 1;
        }
    }
    // widening and narrowing integer ops (riscv64_vw_gadgets): SEW 8-32,
    // vd (and vs2 for the .w forms and the narrowing shifts) a group of
    // twice LMUL
    if (opcode == 0x57 && (unmasked || rd != 0)) {
        int wop = -1;
        if (f3 == 2 || f3 == 6) {
            static const signed char ops[16] = {0, 1, 2, 3, 4, 5, 6, 7, 8, -1, 9, 10, 11, 12, 13, 14};
            if (f6 >= 0x30 && (f6 != 0x3e || f3 == 6))  // vwmaccus is .vx only
                wop = ops[f6 - 0x30];
        } else if (f3 == 0 || f3 == 3 || f3 == 4) {
            wop = f6 == 0x2c ? 15 : f6 == 0x2d ? 16 : f6 == 0x35 ? 17 : -1;
        }
        if (wop >= 0) {
            extern const unsigned long riscv64_vw_gadgets[18 * 3 * 2 * 4];
            unsigned kind = f3 == 2 || f3 == 0 ? 0 : f3 == 3 ? 2 : 1;
            unsigned si = (gvt >> 3) & 7, lmul8 = rv_lmul8(gvt), n = rv_regs(lmul8), w = rv_regs(lmul8 * 2);
            bool vs2_wide = (wop >= 4 && wop <= 7) || wop == 15 || wop == 16, vd_wide = wop < 15 || wop == 17;
            bool ok = si < 3 && lmul8 < 64 && rd % (vd_wide ? w : n) == 0 &&
                    vs2 % (vs2_wide ? w : n) == 0 && (kind != 0 || rs1 % n == 0);
            uint64_t src = kind == 0 ? VREG(rs1) : kind == 1 ? riscv64_rs_off(rs1) : rs1; // uimm5
            gen_rv_vgadget(state, riscv64_vw_gadgets[((wop * 3 + kind) * 2 + !unmasked) * 4 + (si < 3 ? si : 0)],
                    4, ok ? gvt : RV_VT_NEVER, VREG(rd), VREG(vs2), src, insn);
            return 1;
        }
    }
    // FP (OPFVV, OPFVF) at SEW 32 and 64; other SEWs re-dispatch to a trap
    if (opcode == 0x57 && (f3 == 1 || f3 == 5)) {
        unsigned si = (gvt >> 3) & 7, n = rv_regs(rv_lmul8(gvt)), m = !unmasked, kind = f3 == 1 ? 0 : 1;
        bool fp_sew = si == 2 || si == 3;
        unsigned sidx = fp_sew ? si : 2;
        uint64_t src = kind == 0 ? VREG(rs1) : offsetof(struct cpu_state, riscv64_f) + rs1 * 8;
        int op = -1;
        static const signed char fbin[64] = {
            [0x00] = 1, [0x02] = 2, [0x04] = 7, [0x06] = 8, [0x08] = 9, [0x09] = 10, [0x0a] = 11,
            [0x20] = 5, [0x21] = 6, [0x24] = 4, [0x27] = 3, [0x28] = 18, [0x29] = 19, [0x2a] = 20,
            [0x2b] = 21, [0x2c] = 14, [0x2d] = 15, [0x2e] = 16, [0x2f] = 17,
        }; // op + 1: add sub rsub mul div rdiv min max sgnj sgnjn sgnjx mv sqrt macc nmacc msac nmsac madd nmadd msub nmsub merge
        if (fbin[f6] != 0 && !(kind == 0 && (f6 == 0x21 || f6 == 0x27)))
            op = fbin[f6] - 1;
        else if (f6 == 0x17 && kind == 1)
            op = unmasked ? (vs2 == 0 ? 11 : -1) : 21; // vfmv.v.f / vfmerge.vfm
        else if (f6 == 0x13 && kind == 0 && rs1 == 0)
            op = 12; // vfsqrt.v
        if (op >= 0 && (unmasked || rd != 0 || op == 21)) {
            extern const unsigned long riscv64_vfb_gadgets[22 * 2 * 2 * 4];
            bool mm = op == 21 ? 0 : m; // vfmerge is unmasked-shaped
            bool aligned = fp_sew && rd % n == 0 && vs2 % n == 0 && (kind != 0 || op == 12 || rs1 % n == 0) &&
                    (op != 21 || rd != 0);
            gen_rv_vgadget(state, riscv64_vfb_gadgets[((op * 2 + kind) * 2 + (op == 21 ? 1 : mm)) * 4 + sidx], 4,
                    aligned ? gvt : RV_VT_NEVER, VREG(rd), VREG(vs2), src, insn);
            return 1;
        }
        static const signed char fcmp[8] = {1, 4, 0, 3, 2, 5, 0, 6}; // 0x18-0x1f: eq le - lt ne gt - ge, + 1
        if (f6 >= 0x18 && f6 <= 0x1f && fcmp[f6 - 0x18] && !(kind == 0 && (f6 == 0x1d || f6 == 0x1f))) {
            extern const unsigned long riscv64_vfc_gadgets[6 * 2 * 2 * 4];
            unsigned cop = (unsigned) fcmp[f6 - 0x18] - 1;
            bool aligned = fp_sew && vs2 % n == 0 && (kind != 0 || rs1 % n == 0);
            gen_rv_vgadget(state, riscv64_vfc_gadgets[((cop * 2 + kind) * 2 + m) * 4 + sidx], 4,
                    aligned ? gvt : RV_VT_NEVER, VREG(rd), VREG(vs2), src, insn);
            return 1;
        }
        // VFUNARY0 conversions, VFUNARY1 class/estimates, the reductions and
        // the widening arithmetic: element by element
        if (kind == 0 && f6 == 0x12 && rs1 < 24) {
            extern const unsigned long riscv64_vfcvt_gadgets[24 * 2 * 4];
            const unsigned long *row = &riscv64_vfcvt_gadgets[(rs1 * 2 + m) * 4];
            unsigned w = rv_regs(rv_lmul8(gvt) * 2);
            bool widen = rs1 >= 8 && rs1 < 16, narrow = rs1 >= 16;
            unsigned long g = row[si];
            bool ok = g != 0 && rv_lmul8(gvt) < (widen || narrow ? 64 : 128) &&
                    rd % (widen ? w : n) == 0 && vs2 % (narrow ? w : n) == 0 && (unmasked || rd != 0);
            for (unsigned k = 0; g == 0 && k < 4; k++)
                g = row[k];
            if (g != 0) {
                gen_rv_vgadget(state, g, 4, ok ? gvt : RV_VT_NEVER, VREG(rd), VREG(vs2), 0, insn);
                return 1;
            }
        }
        if (kind == 0 && f6 == 0x13 && (rs1 == 16 || rs1 == 4 || rs1 == 5)) {
            extern const unsigned long riscv64_vfun1_gadgets[3 * 2 * 4];
            unsigned op = rs1 == 16 ? 0 : rs1 == 4 ? 1 : 2;
            bool ok = fp_sew && rd % n == 0 && vs2 % n == 0 && (unmasked || rd != 0);
            gen_rv_vgadget(state, riscv64_vfun1_gadgets[(op * 2 + m) * 4 + sidx], 4,
                    ok ? gvt : RV_VT_NEVER, VREG(rd), VREG(vs2), 0, insn);
            return 1;
        }
        if (kind == 0 && (f6 == 0x01 || f6 == 0x03 || f6 == 0x05 || f6 == 0x07 || f6 == 0x31 || f6 == 0x33)) {
            extern const unsigned long riscv64_vfred_gadgets[4 * 2 * 4];
            unsigned op = f6 >= 0x30 ? 3 : f6 <= 0x03 ? 0 : f6 == 0x05 ? 1 : 2;
            bool ok = (op == 3 ? si == 2 : fp_sew) && vs2 % n == 0;
            gen_rv_vgadget(state, riscv64_vfred_gadgets[(op * 2 + m) * 4 + (op == 3 ? 2 : sidx)], 4,
                    ok ? gvt : RV_VT_NEVER, VREG(rd), VREG(vs2), VREG(rs1), insn);
            return 1;
        }
        static const signed char fwop[16] = {1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 0, 0, 6, 7, 8, 9}; // 0x30-0x3f, + 1
        if (f6 >= 0x30 && fwop[f6 - 0x30] && (unmasked || rd != 0)) {
            extern const unsigned long riscv64_vfw_gadgets[9 * 2 * 2 * 4];
            unsigned op = (unsigned) fwop[f6 - 0x30] - 1, w = rv_regs(rv_lmul8(gvt) * 2);
            bool aw = op == 2 || op == 3;
            bool ok = si == 2 && rv_lmul8(gvt) < 64 && rd % w == 0 && vs2 % (aw ? w : n) == 0 &&
                    (kind != 0 || rs1 % n == 0);
            gen_rv_vgadget(state, riscv64_vfw_gadgets[((op * 2 + kind) * 2 + m) * 4 + 2], 4,
                    ok ? gvt : RV_VT_NEVER, VREG(rd), VREG(vs2), src, insn);
            return 1;
        }
        if (f6 == 0x10 && unmasked && ((kind == 0 && rs1 == 0) || (kind == 1 && vs2 == 0))) {
            extern const unsigned long riscv64_vfmv_gadgets[2 * 4]; // vfmv.f.s / vfmv.s.f
            uint64_t fd = offsetof(struct cpu_state, riscv64_f) + rd * 8;
            gen_rv_vgadget(state, riscv64_vfmv_gadgets[kind * 4 + sidx], 3, fp_sew ? gvt : RV_VT_NEVER,
                    kind == 0 ? fd : VREG(rd), kind == 0 ? VREG(vs2) : src, 0, insn);
            return 1;
        }
    }
    // fixed point (vxrm rounding, vxsat) and the widening integer reductions
    if (opcode == 0x57 && (f3 == 0 || f3 == 3 || f3 == 4 || f3 == 2 || f3 == 6)) {
        unsigned si = (gvt >> 3) & 7, lmul8 = rv_lmul8(gvt), n = rv_regs(lmul8), w = rv_regs(lmul8 * 2);
        unsigned kind = f3 == 0 || f3 == 2 ? 0 : f3 == 3 ? 2 : 1;
        int op = -1;
        if (f3 == 0 || f3 == 3 || f3 == 4) {
            switch (f6) {
            case 0x20: op = 0; break;                     // vsaddu
            case 0x21: op = 1; break;                     // vsadd
            case 0x22: op = kind != 2 ? 2 : -1; break;    // vssubu
            case 0x23: op = kind != 2 ? 3 : -1; break;    // vssub
            case 0x27: op = kind != 2 ? 8 : -1; break;    // vsmul (OPIVI 0x27 is vmv<nr>r)
            case 0x2a: op = 9; break;                     // vssrl
            case 0x2b: op = 10; break;                    // vssra
            case 0x2e: op = 11; break;                    // vnclipu
            case 0x2f: op = 12; break;                    // vnclip
            }
        } else if (f6 >= 0x08 && f6 <= 0x0b) {
            op = 4 + (int) (f6 - 0x08);                   // vaaddu vaadd vasubu vasub
        }
        if (op >= 0 && (unmasked || rd != 0)) {
            extern const unsigned long riscv64_vfx_gadgets[13 * 3 * 2 * 4];
            bool narrow = op >= 11;
            uint64_t src = kind == 0 ? VREG(rs1) : kind == 1 ? riscv64_rs_off(rs1)
                         : op >= 9 ? rs1 : (uint64_t) (((int64_t) rs1 << 59) >> 59);
            bool ok = (!narrow || (si < 3 && lmul8 < 64)) && rd % n == 0 && vs2 % (narrow ? w : n) == 0 &&
                    (kind != 0 || rs1 % n == 0);
            gen_rv_vgadget(state, riscv64_vfx_gadgets[((op * 3 + kind) * 2 + !unmasked) * 4 + (narrow && si == 3 ? 0 : si)],
                    4, ok ? gvt : RV_VT_NEVER, VREG(rd), VREG(vs2), src, insn);
            return 1;
        }
        if (f3 == 0 && (f6 == 0x30 || f6 == 0x31)) { // vwredsumu / vwredsum
            extern const unsigned long riscv64_vwred_gadgets[2 * 2 * 4];
            bool ok = si < 3 && vs2 % n == 0;
            gen_rv_vgadget(state, riscv64_vwred_gadgets[((f6 - 0x30) * 2 + !unmasked) * 4 + (si < 3 ? si : 0)],
                    4, ok ? gvt : RV_VT_NEVER, VREG(rd), VREG(vs2), VREG(rs1), insn);
            return 1;
        }
    }
    // permutations, carries and the Zvbb unary ops, element by element
    if (opcode == 0x57) {
        unsigned si = (gvt >> 3) & 7, n = rv_regs(rv_lmul8(gvt)), m = !unmasked;
        bool vd_ok = rd % n == 0 && (unmasked || rd != 0), vs2_ok = vs2 % n == 0, vs1_ok = rs1 % n == 0;
        unsigned long g = 0;
        uint64_t src = 0;
        bool ok = false;
        if ((f3 == 3 || f3 == 4) && (f6 == 0x0e || f6 == 0x0f)) { // vslideup/vslidedown .vx/.vi
            extern const unsigned long riscv64_vslide_gadgets[2 * 2 * 2 * 4];
            unsigned kind = f3 == 4 ? 0 : 1;
            g = riscv64_vslide_gadgets[(((f6 - 0x0e) * 2 + kind) * 2 + m) * 4 + si];
            src = kind == 0 ? riscv64_rs_off(rs1) : rs1;
            ok = vd_ok && vs2_ok;
        } else if ((f3 == 6 || f3 == 5) && (f6 == 0x0e || f6 == 0x0f)) { // v(f)slide1up/down
            extern const unsigned long riscv64_vslide1_gadgets[2 * 2 * 2 * 4];
            unsigned kind = f3 == 6 ? 0 : 1;
            g = riscv64_vslide1_gadgets[(((f6 - 0x0e) * 2 + kind) * 2 + m) * 4 + si];
            src = kind == 0 ? riscv64_rs_off(rs1) : offsetof(struct cpu_state, riscv64_f) + rs1 * 8;
            ok = vd_ok && vs2_ok && (kind == 0 || si >= 2);
        } else if ((f3 == 0 || f3 == 3 || f3 == 4) && (f6 == 0x0c || (f6 == 0x0e && f3 == 0))) {
            extern const unsigned long riscv64_vgather_gadgets[4 * 2 * 4]; // vrgather(ei16)
            unsigned kind = f6 == 0x0e ? 3 : f3 == 0 ? 0 : f3 == 4 ? 1 : 2;
            g = riscv64_vgather_gadgets[(kind * 2 + m) * 4 + si];
            src = kind == 0 || kind == 3 ? VREG(rs1) : kind == 1 ? riscv64_rs_off(rs1) : rs1;
            ok = vd_ok && vs2_ok && (kind != 0 || vs1_ok);
        } else if (f3 == 2 && f6 == 0x17 && unmasked) { // vcompress.vm
            extern const unsigned long riscv64_vmisc_gadgets[3 * 4];
            g = riscv64_vmisc_gadgets[si];
            src = VREG(rs1);
            ok = vd_ok && vs2_ok;
        } else if (f3 == 2 && f6 == 0x14 && rs1 == 0x10) { // viota.m
            extern const unsigned long riscv64_vmisc_gadgets[3 * 4];
            g = riscv64_vmisc_gadgets[(1 + m) * 4 + si];
            ok = vd_ok;
        } else if ((f3 == 0 || f3 == 3 || f3 == 4) && f6 >= 0x10 && f6 <= 0x13 &&
                !(f3 == 3 && f6 >= 0x12) && (f6 & 1 || !unmasked)) {
            // vadc vmadc vsbc vmsbc (v0 the carry in; vadc/vsbc always have it)
            extern const unsigned long riscv64_vcarry_gadgets[2 * 3 * 3 * 4];
            unsigned kind = f3 == 0 ? 0 : f3 == 4 ? 1 : 2, variant = !(f6 & 1) ? 0 : unmasked ? 1 : 2;
            g = riscv64_vcarry_gadgets[((((f6 - 0x10) >> 1) * 3 + kind) * 3 + variant) * 4 + si];
            src = kind == 0 ? VREG(rs1) : kind == 1 ? riscv64_rs_off(rs1)
                : (uint64_t) (((int64_t) rs1 << 59) >> 59);
            ok = (variant != 0 || (rd % n == 0 && rd != 0)) && vs2_ok && (kind != 0 || vs1_ok);
        } else if (f3 == 2 && f6 == 0x12 && (rs1 == 8 || rs1 == 9 || rs1 == 10 || (rs1 >= 12 && rs1 <= 14))) {
            extern const unsigned long riscv64_vunary_gadgets[6 * 2 * 4]; // Zvbb unary
            unsigned op = rs1 <= 10 ? rs1 - 8 : rs1 - 9;
            g = riscv64_vunary_gadgets[(op * 2 + m) * 4 + si];
            ok = vd_ok && vs2_ok;
        }
        if (g != 0) {
            gen_rv_vgadget(state, g, 4, ok ? gvt : RV_VT_NEVER, VREG(rd), VREG(vs2), src, insn);
            return 1;
        }
    }
    // masked element-wise ops and compares (a masked op's vd is clear of
    // v0, except a mask), and vmerge
    if (opcode == 0x57 && !unmasked && (f3 == 0 || f3 == 3 || f3 == 4)) {
        uint64_t vt = gvt;
        unsigned si = (vt >> 3) & 7, n = rv_regs(rv_lmul8(vt));
        unsigned kind = f3 == 0 ? 0 : f3 == 4 ? 1 : 2;
        int op = riscv64_vbin_op(f6, kind, vs2);
        if (f6 == 0x17)
            op = 22; // vmerge
        uint64_t src = riscv64_vbin_src(op, kind, f6, rs1);
        if (op >= 0 && rd != 0) {
            extern const unsigned long riscv64_vbinm_gadgets[23 * 3 * 4];
            bool aligned = rd % n == 0 && vs2 % n == 0 && (kind != 0 || rs1 % n == 0);
            gen_rv_vgadget(state, riscv64_vbinm_gadgets[(op * 3 + kind) * 4 + si], 4,
                    aligned ? vt : RV_VT_NEVER, VREG(rd), VREG(vs2), src, insn);
            return 1;
        }
        int cop = riscv64_vcmp_op(f6, kind);
        if (cop >= 0) {
            extern const unsigned long riscv64_vcmpm_gadgets[8 * 3 * 4];
            bool aligned = vs2 % n == 0 && (kind != 0 || rs1 % n == 0);
            gen_rv_vgadget(state, riscv64_vcmpm_gadgets[(cop * 3 + kind) * 4 + si], 4,
                    aligned ? vt : RV_VT_NEVER, VREG(rd), VREG(vs2), src, insn);
            return 1;
        }
    }
    if (opcode == 0x57 && unmasked) {
        // typed by SEW; register groups must be aligned to LMUL
        uint64_t vt = gvt;
        unsigned si = (vt >> 3) & 7, lmul8 = rv_lmul8(vt), n = rv_regs(lmul8);
        if (f3 == 0 || f3 == 3 || f3 == 4) { // OPIVV, OPIVI, OPIVX
            unsigned kind = f3 == 0 ? 0 : f3 == 4 ? 1 : 2; // vv, vx, vi
            uint64_t simm = (uint64_t) (((int64_t) rs1 << 59) >> 59);
            int op = riscv64_vbin_op(f6, kind, vs2);
            if (op >= 0) {
                extern const unsigned long riscv64_vbin_gadgets[22 * 3 * 4];
                uint64_t src = riscv64_vbin_src(op, kind, f6, rs1);
                bool aligned = rd % n == 0 && vs2 % n == 0 && (kind != 0 || rs1 % n == 0);
                gen_rv_vgadget(state, riscv64_vbin_gadgets[(op * 3 + kind) * 4 + si], 4,
                        aligned ? vt : RV_VT_NEVER, VREG(rd), VREG(vs2), src, insn);
                return 1;
            }
            int cop = riscv64_vcmp_op(f6, kind);
            if (cop >= 0) { // vmseq ... vmsgt
                extern const unsigned long riscv64_vcmp_gadgets[8 * 3 * 4];
                uint64_t src = kind == 0 ? VREG(rs1) : kind == 1 ? riscv64_rs_off(rs1) : simm;
                bool aligned = vs2 % n == 0 && (kind != 0 || rs1 % n == 0);
                gen_rv_vgadget(state, riscv64_vcmp_gadgets[(cop * 3 + kind) * 4 + si], 4,
                        aligned ? vt : RV_VT_NEVER, VREG(rd), VREG(vs2), src, insn);
                return 1;
            }
        }
        if (f3 == 2) { // OPMVV
            extern const unsigned long riscv64_vscalar_gadgets[12];
            if (f6 <= 0x07) { // vredsum ... vredmax
                extern const unsigned long riscv64_vred_gadgets[8 * 4];
                gen_rv_vgadget(state, riscv64_vred_gadgets[f6 * 4 + si], 4,
                        vs2 % n == 0 ? vt : RV_VT_NEVER, VREG(rd), VREG(vs2), VREG(rs1), insn);
                return 1;
            }
            if (f6 == 0x10 && rs1 == 0) { // vmv.x.s
                gen_rv_vgadget(state, riscv64_vscalar_gadgets[si], 3,
                        vt, riscv64_rd_off(rd), VREG(vs2), 0, insn);
                return 1;
            }
            if (f6 == 0x14 && rs1 == 0x11 && vs2 == 0) { // vid.v
                gen_rv_vgadget(state, riscv64_vscalar_gadgets[8 + si], 2,
                        rd % n == 0 ? vt : RV_VT_NEVER, VREG(rd), 0, 0, insn);
                return 1;
            }
        }
        if (f3 == 6 && f6 == 0x10 && vs2 == 0) { // vmv.s.x
            extern const unsigned long riscv64_vscalar_gadgets[12];
            gen_rv_vgadget(state, riscv64_vscalar_gadgets[4 + si], 3,
                    vt, VREG(rd), riscv64_rs_off(rs1), 0, insn);
            return 1;
        }
    }
    // unmasked unit-stride loads (plain and fault-only-first) and stores,
    // one field: the fast-path gadgets, which fall back to C themselves
    if ((opcode == 0x07 || opcode == 0x27) && (f3 == 0 || f3 >= 5) && (insn >> 25) == 1 &&
            (vs2 == 0 || (opcode == 0x07 && vs2 == 0x10))) {
        extern void gadget_riscv64_vle_fast(void), gadget_riscv64_vse_fast(void);
        unsigned eewb = f3 == 0 ? 1 : f3 == 5 ? 2 : f3 == 6 ? 4 : 8;
        gen(state, (unsigned long) (opcode == 0x07 ? gadget_riscv64_vle_fast : gadget_riscv64_vse_fast));
        gen(state, eewb);
        gen(state, VREG(rd));
        gen(state, riscv64_rs_off(rs1));
        gen(state, insn);
        gen(state, state->riscv64_orig_ip);
        return 1;
    }
    // unmasked indexed loads, one field (vluxei / vloxei), into a vd clear
    // of the index group or the index group itself at the same EEW
    if (opcode == 0x07 && (f3 == 0 || f3 >= 5) && unmasked && (insn >> 28) == 0 &&
            (f6 & 1) && vt != UINT64_MAX) {
        unsigned si = (vt >> 3) & 7, sew = 1 << si, lmul8 = rv_lmul8(vt), n = rv_regs(lmul8);
        unsigned ii = f3 == 0 ? 0 : f3 - 4, isz = 1 << ii;
        unsigned emul8 = lmul8 * isz / sew, iregs = rv_regs(emul8);
        if (lmul8 * isz >= sew && emul8 <= 64 && rd % n == 0 && vs2 % iregs == 0 &&
                (!rv_overlap(rd, n, vs2, iregs) || (rd == vs2 && isz == sew))) {
            extern const unsigned long riscv64_vlx_gadgets[16];
            gen_rv_vgadget(state, riscv64_vlx_gadgets[ii * 4 + si], 4,
                    vt, VREG(rd), VREG(vs2), riscv64_rs_off(rs1), insn);
            return 1;
        }
    }
    // every other load and store: the general memory gadget
    if (opcode == 0x07 || opcode == 0x27) {
        extern void gadget_riscv64_vmem(void);
        gen(state, (unsigned long) gadget_riscv64_vmem);
        gen(state, insn);
        gen(state, state->riscv64_orig_ip);
        return 1;
    }
vop:
    gen(state, (unsigned long) gadget_riscv64_vop);
    gen(state, insn);
    gen(state, state->riscv64_orig_ip);
    return 1;
#undef VREG
}

// Zba, Zbb, Zbs and Zicond (RVA23U64's scalar bit-manipulation; alu.S):
// the gadget for `insn` and its third stream word -- rs2's offset for a
// register form, the immediate (or 0 for a unary op) otherwise -- or NULL
// if `insn` is none of them. Encodings from the ratified spec (Zb* 1.0.0,
// Zicond 1.0.0).
static void (*gen_riscv64_bitmanip(uint32_t insn, uint64_t *word))(void) {
    extern void gadget_riscv64_sh1add_rr(void), gadget_riscv64_sh2add_rr(void),
            gadget_riscv64_sh3add_rr(void), gadget_riscv64_add_uw_rr(void),
            gadget_riscv64_sh1add_uw_rr(void), gadget_riscv64_sh2add_uw_rr(void),
            gadget_riscv64_sh3add_uw_rr(void), gadget_riscv64_slli_uw_ri(void),
            gadget_riscv64_andn_rr(void), gadget_riscv64_orn_rr(void),
            gadget_riscv64_xnor_rr(void), gadget_riscv64_clz_ri(void),
            gadget_riscv64_clzw_ri(void), gadget_riscv64_ctz_ri(void),
            gadget_riscv64_ctzw_ri(void), gadget_riscv64_cpop_ri(void),
            gadget_riscv64_cpopw_ri(void), gadget_riscv64_sext_b_ri(void),
            gadget_riscv64_sext_h_ri(void), gadget_riscv64_zext_h_ri(void),
            gadget_riscv64_rev8_ri(void), gadget_riscv64_orc_b_ri(void),
            gadget_riscv64_max_rr(void), gadget_riscv64_maxu_rr(void),
            gadget_riscv64_min_rr(void), gadget_riscv64_minu_rr(void),
            gadget_riscv64_rol_rr(void), gadget_riscv64_ror_rr(void),
            gadget_riscv64_ror_ri(void), gadget_riscv64_rolw_rr(void),
            gadget_riscv64_rorw_rr(void), gadget_riscv64_rorw_ri(void),
            gadget_riscv64_bclr_rr(void), gadget_riscv64_bset_rr(void),
            gadget_riscv64_binv_rr(void), gadget_riscv64_bext_rr(void),
            gadget_riscv64_bclr_ri(void), gadget_riscv64_bset_ri(void),
            gadget_riscv64_binv_ri(void), gadget_riscv64_bext_ri(void),
            gadget_riscv64_czero_eqz_rr(void), gadget_riscv64_czero_nez_rr(void);
    unsigned op = riscv64_opcode(insn), f3 = riscv64_funct3(insn), f7 = riscv64_funct7(insn);
    unsigned rs2 = riscv64_rs2(insn), f12 = insn >> 20, f6 = insn >> 26;
    unsigned shamt6 = (insn >> 20) & 0x3f, shamt5 = (insn >> 20) & 0x1f;
    *word = riscv64_rs_off(rs2);
    switch (op) {
    case RISCV64_OP_OP:
        switch (f7 << 3 | f3) {
        case 0x10 << 3 | 2: return gadget_riscv64_sh1add_rr;
        case 0x10 << 3 | 4: return gadget_riscv64_sh2add_rr;
        case 0x10 << 3 | 6: return gadget_riscv64_sh3add_rr;
        case 0x20 << 3 | 4: return gadget_riscv64_xnor_rr;
        case 0x20 << 3 | 6: return gadget_riscv64_orn_rr;
        case 0x20 << 3 | 7: return gadget_riscv64_andn_rr;
        case 0x05 << 3 | 4: return gadget_riscv64_min_rr;
        case 0x05 << 3 | 5: return gadget_riscv64_minu_rr;
        case 0x05 << 3 | 6: return gadget_riscv64_max_rr;
        case 0x05 << 3 | 7: return gadget_riscv64_maxu_rr;
        case 0x30 << 3 | 1: return gadget_riscv64_rol_rr;
        case 0x30 << 3 | 5: return gadget_riscv64_ror_rr;
        case 0x24 << 3 | 1: return gadget_riscv64_bclr_rr;
        case 0x24 << 3 | 5: return gadget_riscv64_bext_rr;
        case 0x14 << 3 | 1: return gadget_riscv64_bset_rr;
        case 0x34 << 3 | 1: return gadget_riscv64_binv_rr;
        case 0x07 << 3 | 5: return gadget_riscv64_czero_eqz_rr;
        case 0x07 << 3 | 7: return gadget_riscv64_czero_nez_rr;
        }
        return NULL;
    case RISCV64_OP_OP_32:
        switch (f7 << 3 | f3) {
        case 0x04 << 3 | 0: return gadget_riscv64_add_uw_rr;
        case 0x10 << 3 | 2: return gadget_riscv64_sh1add_uw_rr;
        case 0x10 << 3 | 4: return gadget_riscv64_sh2add_uw_rr;
        case 0x10 << 3 | 6: return gadget_riscv64_sh3add_uw_rr;
        case 0x30 << 3 | 1: return gadget_riscv64_rolw_rr;
        case 0x30 << 3 | 5: return gadget_riscv64_rorw_rr;
        case 0x04 << 3 | 4: // zext.h (RV64: OP-32, rs2 = 0)
            if (rs2 != 0)
                return NULL;
            *word = 0;
            return gadget_riscv64_zext_h_ri;
        }
        return NULL;
    case RISCV64_OP_OP_IMM:
        if (f3 == 1) {
            switch (f12) {
            case 0x600: *word = 0; return gadget_riscv64_clz_ri;
            case 0x601: *word = 0; return gadget_riscv64_ctz_ri;
            case 0x602: *word = 0; return gadget_riscv64_cpop_ri;
            case 0x604: *word = 0; return gadget_riscv64_sext_b_ri;
            case 0x605: *word = 0; return gadget_riscv64_sext_h_ri;
            }
            *word = shamt6;
            switch (f6) {
            case 0x12: return gadget_riscv64_bclr_ri;
            case 0x0a: return gadget_riscv64_bset_ri;
            case 0x1a: return gadget_riscv64_binv_ri;
            }
        } else if (f3 == 5) {
            if (f12 == 0x287) { *word = 0; return gadget_riscv64_orc_b_ri; }
            if (f12 == 0x6b8) { *word = 0; return gadget_riscv64_rev8_ri; }
            *word = shamt6;
            switch (f6) {
            case 0x18: return gadget_riscv64_ror_ri;
            case 0x12: return gadget_riscv64_bext_ri;
            }
        }
        return NULL;
    case RISCV64_OP_OP_IMM_32:
        if (f3 == 1) {
            switch (f12) {
            case 0x600: *word = 0; return gadget_riscv64_clzw_ri;
            case 0x601: *word = 0; return gadget_riscv64_ctzw_ri;
            case 0x602: *word = 0; return gadget_riscv64_cpopw_ri;
            }
            if (f6 == 0x02) { *word = shamt6; return gadget_riscv64_slli_uw_ri; }
        } else if (f3 == 5 && (insn >> 25) == 0x30) {
            *word = shamt5;
            return gadget_riscv64_rorw_ri;
        }
        return NULL;
    }
    return NULL;
}

int gen_step_riscv64(struct gen_state *state, struct tlb *tlb) {
    extern void gadget_riscv64_addi(void);
    extern void gadget_riscv64_add_rr(void);
    extern void gadget_riscv64_add_ri(void);
    extern void gadget_riscv64_and_rr(void);
    extern void gadget_riscv64_and_ri(void);
    extern void gadget_riscv64_or_rr(void);
    extern void gadget_riscv64_or_ri(void);
    extern void gadget_riscv64_xor_rr(void);
    extern void gadget_riscv64_xor_ri(void);
    extern void gadget_riscv64_sll_rr(void);
    extern void gadget_riscv64_sll_ri(void);
    extern void gadget_riscv64_srl_rr(void);
    extern void gadget_riscv64_srl_ri(void);
    extern void gadget_riscv64_sra_rr(void);
    extern void gadget_riscv64_sra_ri(void);
    extern void gadget_riscv64_slt_rr(void);
    extern void gadget_riscv64_slt_ri(void);
    extern void gadget_riscv64_sltu_rr(void);
    extern void gadget_riscv64_sltu_ri(void);
    extern void gadget_riscv64_addw_rr(void);
    extern void gadget_riscv64_addw_ri(void);
    extern void gadget_riscv64_sllw_rr(void);
    extern void gadget_riscv64_sllw_ri(void);
    extern void gadget_riscv64_srlw_rr(void);
    extern void gadget_riscv64_srlw_ri(void);
    extern void gadget_riscv64_sraw_rr(void);
    extern void gadget_riscv64_sraw_ri(void);
    extern void gadget_riscv64_sub_rr(void);
    extern void gadget_riscv64_subw_rr(void);
    extern void gadget_riscv64_mul_rr(void);
    extern void gadget_riscv64_mulw_rr(void);
    extern void gadget_riscv64_mulh_rr(void);
    extern void gadget_riscv64_mulhu_rr(void);
    extern void gadget_riscv64_mulhsu_rr(void);
    extern void gadget_riscv64_div_rr(void);
    extern void gadget_riscv64_divu_rr(void);
    extern void gadget_riscv64_rem_rr(void);
    extern void gadget_riscv64_remu_rr(void);
    extern void gadget_riscv64_divw_rr(void);
    extern void gadget_riscv64_divuw_rr(void);
    extern void gadget_riscv64_remw_rr(void);
    extern void gadget_riscv64_remuw_rr(void);
    extern void gadget_riscv64_beq(void);
    extern void gadget_riscv64_fmadd_d(void);
    extern void gadget_riscv64_fmsub_d(void);
    extern void gadget_riscv64_fnmsub_d(void);
    extern void gadget_riscv64_fnmadd_d(void);
    extern void gadget_riscv64_fmadd_s(void);
    extern void gadget_riscv64_fmsub_s(void);
    extern void gadget_riscv64_fnmsub_s(void);
    extern void gadget_riscv64_fnmadd_s(void);
    extern void gadget_riscv64_fadd_d(void);
    extern void gadget_riscv64_fadd_s(void);
    extern void gadget_riscv64_fsub_d(void);
    extern void gadget_riscv64_fsub_s(void);
    extern void gadget_riscv64_fmul_d(void);
    extern void gadget_riscv64_fmul_s(void);
    extern void gadget_riscv64_fdiv_d(void);
    extern void gadget_riscv64_fdiv_s(void);
    extern void gadget_riscv64_fmin_d(void);
    extern void gadget_riscv64_fmin_s(void);
    extern void gadget_riscv64_fmax_d(void);
    extern void gadget_riscv64_fmax_s(void);
    extern void gadget_riscv64_fsqrt_d(void);
    extern void gadget_riscv64_fsqrt_s(void);
    extern void gadget_riscv64_fsgnj_d(void);
    extern void gadget_riscv64_fsgnj_s(void);
    extern void gadget_riscv64_fsgnjn_d(void);
    extern void gadget_riscv64_fsgnjn_s(void);
    extern void gadget_riscv64_fsgnjx_d(void);
    extern void gadget_riscv64_fsgnjx_s(void);
    extern void gadget_riscv64_feq_d(void);
    extern void gadget_riscv64_feq_s(void);
    extern void gadget_riscv64_flt_d(void);
    extern void gadget_riscv64_flt_s(void);
    extern void gadget_riscv64_fle_d(void);
    extern void gadget_riscv64_fle_s(void);
    extern void gadget_riscv64_fcvt_d_w(void);
    extern void gadget_riscv64_fcvt_s_w(void);
    extern void gadget_riscv64_fcvtn_w_d(void);
    extern void gadget_riscv64_fcvtn_w_s(void);
    extern void gadget_riscv64_fcvtz_w_d(void);
    extern void gadget_riscv64_fcvtz_w_s(void);
    extern void gadget_riscv64_fcvt_d_wu(void);
    extern void gadget_riscv64_fcvt_s_wu(void);
    extern void gadget_riscv64_fcvtn_wu_d(void);
    extern void gadget_riscv64_fcvtn_wu_s(void);
    extern void gadget_riscv64_fcvtz_wu_d(void);
    extern void gadget_riscv64_fcvtz_wu_s(void);
    extern void gadget_riscv64_fcvt_d_l(void);
    extern void gadget_riscv64_fcvt_s_l(void);
    extern void gadget_riscv64_fcvtn_l_d(void);
    extern void gadget_riscv64_fcvtn_l_s(void);
    extern void gadget_riscv64_fcvtz_l_d(void);
    extern void gadget_riscv64_fcvtz_l_s(void);
    extern void gadget_riscv64_fcvt_d_lu(void);
    extern void gadget_riscv64_fcvt_s_lu(void);
    extern void gadget_riscv64_fcvtn_lu_d(void);
    extern void gadget_riscv64_fcvtn_lu_s(void);
    extern void gadget_riscv64_fcvtz_lu_d(void);
    extern void gadget_riscv64_fcvtz_lu_s(void);
    extern void gadget_riscv64_fcvt_d_s(void);
    extern void gadget_riscv64_fcvt_s_d(void);
    extern void gadget_riscv64_fcvtm_w_s(void);
    extern void gadget_riscv64_fcvtm_w_d(void);
    extern void gadget_riscv64_fcvtm_wu_s(void);
    extern void gadget_riscv64_fcvtm_wu_d(void);
    extern void gadget_riscv64_fcvtm_l_s(void);
    extern void gadget_riscv64_fcvtm_l_d(void);
    extern void gadget_riscv64_fcvtm_lu_s(void);
    extern void gadget_riscv64_fcvtm_lu_d(void);
    extern void gadget_riscv64_fcvtp_w_s(void);
    extern void gadget_riscv64_fcvtp_w_d(void);
    extern void gadget_riscv64_fcvtp_wu_s(void);
    extern void gadget_riscv64_fcvtp_wu_d(void);
    extern void gadget_riscv64_fcvtp_l_s(void);
    extern void gadget_riscv64_fcvtp_l_d(void);
    extern void gadget_riscv64_fcvtp_lu_s(void);
    extern void gadget_riscv64_fcvtp_lu_d(void);
    extern void gadget_riscv64_fcvta_w_s(void);
    extern void gadget_riscv64_fcvta_w_d(void);
    extern void gadget_riscv64_fcvta_wu_s(void);
    extern void gadget_riscv64_fcvta_wu_d(void);
    extern void gadget_riscv64_fcvta_l_s(void);
    extern void gadget_riscv64_fcvta_l_d(void);
    extern void gadget_riscv64_fcvta_lu_s(void);
    extern void gadget_riscv64_fcvta_lu_d(void);
    extern void gadget_riscv64_fcvtx_w_s(void);
    extern void gadget_riscv64_fcvtx_w_d(void);
    extern void gadget_riscv64_fcvtx_wu_s(void);
    extern void gadget_riscv64_fcvtx_wu_d(void);
    extern void gadget_riscv64_fcvtx_l_s(void);
    extern void gadget_riscv64_fcvtx_l_d(void);
    extern void gadget_riscv64_fcvtx_lu_s(void);
    extern void gadget_riscv64_fcvtx_lu_d(void);
    extern void gadget_riscv64_rm_set(void);
    extern void gadget_riscv64_rm_restore(void);
    extern void gadget_riscv64_fmv_x_w(void);
    extern void gadget_riscv64_fmv_w_x(void);
    extern void gadget_riscv64_fminm_d(void), gadget_riscv64_fminm_s(void),
            gadget_riscv64_fmaxm_d(void), gadget_riscv64_fmaxm_s(void),
            gadget_riscv64_froundi_d(void), gadget_riscv64_froundi_s(void),
            gadget_riscv64_froundx_d(void), gadget_riscv64_froundx_s(void),
            gadget_riscv64_fleq_d(void), gadget_riscv64_fleq_s(void),
            gadget_riscv64_fltq_d(void), gadget_riscv64_fltq_s(void),
            gadget_riscv64_fcvt_s_h(void), gadget_riscv64_fcvt_d_h(void),
            gadget_riscv64_fcvt_h_s(void), gadget_riscv64_fcvt_h_d(void),
            gadget_riscv64_fmv_x_h(void), gadget_riscv64_fmv_h_x(void),
            gadget_riscv64_flh(void);
    extern void gadget_riscv64_flw(void);
    extern void gadget_riscv64_lr_w(void);
    extern void gadget_riscv64_lr_d(void);
    extern void gadget_riscv64_sc_w(void);
    extern void gadget_riscv64_sc_d(void);
    extern void gadget_riscv64_amoswap_w(void);
    extern void gadget_riscv64_amoswap_d(void);
    extern void gadget_riscv64_amoadd_w(void);
    extern void gadget_riscv64_amoadd_d(void);
    extern void gadget_riscv64_amoxor_w(void);
    extern void gadget_riscv64_amoxor_d(void);
    extern void gadget_riscv64_amoand_w(void);
    extern void gadget_riscv64_amoand_d(void);
    extern void gadget_riscv64_amoor_w(void);
    extern void gadget_riscv64_amoor_d(void);
    extern void gadget_riscv64_amomin_w(void);
    extern void gadget_riscv64_amomin_d(void);
    extern void gadget_riscv64_amomax_w(void);
    extern void gadget_riscv64_amomax_d(void);
    extern void gadget_riscv64_amominu_w(void);
    extern void gadget_riscv64_amominu_d(void);
    extern void gadget_riscv64_amomaxu_w(void);
    extern void gadget_riscv64_amomaxu_d(void);
    extern void gadget_riscv64_lb(void);
    extern void gadget_riscv64_lbu(void);
    extern void gadget_riscv64_lh(void);
    extern void gadget_riscv64_lhu(void);
    extern void gadget_riscv64_lw(void);
    extern void gadget_riscv64_lwu(void);
    extern void gadget_riscv64_ld(void);
    extern void gadget_riscv64_sb(void);
    extern void gadget_riscv64_sh(void);
    extern void gadget_riscv64_sw(void);
    extern void gadget_riscv64_sd(void);
    extern void gadget_riscv64_bne(void);
    extern void gadget_riscv64_blt(void);
    extern void gadget_riscv64_bge(void);
    extern void gadget_riscv64_bltu(void);
    extern void gadget_riscv64_bgeu(void);
    extern void gadget_riscv64_jalr(void);
    state->riscv64_orig_ip = state->riscv64_ip;
    state->orig_ip_extra = 0;

    // Fetch 2 bytes first, then the upper half only for a 4-byte encoding:
    // a compressed instruction may be the last 2 bytes of a mapped page,
    // and reading 4 unconditionally would take a spurious fetch fault on
    // the following unmapped page.
    uint16_t low16;
    if (!tlb_read(tlb, state->riscv64_ip, &low16, sizeof(low16)))
        return gen_riscv64_interrupt_at(state, tlb->fetch_denied ? INT_PF_EXEC : INT_GPF,
                state->riscv64_orig_ip, state->riscv64_orig_ip);
    uint32_t insn;
    unsigned length = riscv64_insn_length(low16);
    if (length == 2) {
        insn = riscv64_expand_rvc(low16);
        if (insn == 0) {
            // reserved/illegal compressed encoding
            uint32_t raw = low16;
            return gen_riscv64_undefined(state, raw);
        }
    } else {
        uint16_t high16;
        if (!tlb_read(tlb, state->riscv64_ip + 2, &high16, sizeof(high16)))
            return gen_riscv64_interrupt_at(state, tlb->fetch_denied ? INT_PF_EXEC : INT_GPF,
                    state->riscv64_orig_ip, state->riscv64_orig_ip + 2);
        insn = (uint32_t) low16 | ((uint32_t) high16 << 16);
    }
    state->riscv64_ip += length;
    if (unlikely(state->jitprof != NULL))
        jitprof_note(state->jitprof, insn);
    // A registered vendor instruction (custom-0..3, jit/riscv64_vendor_ext.c,
    // ISH_RISCV64_VENDOR_EXT=1) compiles as the ratified one it equals.
    {
        unsigned op7 = insn & 0x7f;
        if (op7 == RISCV64_OP_CUSTOM0 || op7 == RISCV64_OP_CUSTOM1 ||
                op7 == RISCV64_OP_CUSTOM2 || op7 == RISCV64_OP_CUSTOM3) {
            extern bool riscv64_vendor_ext_enabled(void);
            extern uint32_t riscv64_vendor_ext_translate(uint32_t insn, const char **mnemonic);
            uint32_t standard = riscv64_vendor_ext_enabled() ? riscv64_vendor_ext_translate(insn, NULL) : 0;
            if (standard != 0)
                insn = standard;
        }
    }
    if (gen_riscv64_try_rcache_run(state, tlb, insn))
        return 1;

    unsigned rd = riscv64_rd(insn);
    unsigned rs1 = riscv64_rs1(insn);
    unsigned funct3 = riscv64_funct3(insn);

    {
        uint64_t word;
        void (*bm)(void) = gen_riscv64_bitmanip(insn, &word);
        if (bm != NULL) {
            gen(state, (unsigned long) bm);
            gen(state, riscv64_rd_off(rd));
            gen(state, riscv64_rs_off(rs1));
            gen(state, word);
            return 1;
        }
    }

    switch (riscv64_opcode(insn)) {
    case RISCV64_OP_LUI:
    case RISCV64_OP_AUIPC: {
        uint64_t value = (uint64_t) riscv64_imm_u(insn);
        if (riscv64_opcode(insn) == RISCV64_OP_AUIPC)
            value += state->riscv64_orig_ip;
        // rd == x0: the value is discarded, so a same-rd fold can't match
        // (rd_off is the zero sink but rs_off(0) is the real zero slot).
        if (rd != 0 && (riscv64_jit_fuse_mask() & JIT_FUSE_RV_FOLD) &&
                gen_riscv64_fold_const(state, tlb, rd, value))
            return 1;
        gen_riscv64_mov_const(state, rd, value);
        return 1;
    }

    case RISCV64_OP_OP_IMM: {
        int64_t imm = riscv64_imm_i(insn);
        if (funct3 == 0) { // addi (li/mv/nop forms included)
            if (rs1 == 0) {
                if (rd != 0 && gen_riscv64_try_li_branch(state, tlb, rd, imm))
                    return 0; // block ends at the branch
                gen_riscv64_mov_const(state, rd, (uint64_t) imm);
            } else {
                extern void gadget_riscv64_addi(void);
                gen(state, (unsigned long) gadget_riscv64_addi);
                gen(state, riscv64_rd_off(rd));
                gen(state, riscv64_rs_off(rs1));
                gen(state, (uint64_t) imm);
            }
            return 1;
        }
        static void (*const op_imm_gadgets[8])(void) = {
            NULL, gadget_riscv64_sll_ri, gadget_riscv64_slt_ri,
            gadget_riscv64_sltu_ri, gadget_riscv64_xor_ri,
            NULL /* srli/srai below */, gadget_riscv64_or_ri,
            gadget_riscv64_and_ri,
        };
        void (*gadget)(void) = op_imm_gadgets[funct3];
        if (funct3 == 7 && rd != 0 && gen_riscv64_try_andi_branch(state, tlb, rd, rs1, imm))
            return 0; // block ends at the branch
        if (funct3 == 1) { // slli: shamt[5:0], upper imm bits must be 0
            if ((imm & ~0x3f) != 0)
                return gen_riscv64_undefined(state, insn);
            imm &= 0x3f;
            if (rd != 0 && gen_riscv64_try_after_slli(state, tlb, rd, rs1, (unsigned) imm))
                return 1;
        } else if (funct3 == 5) { // srli/srai by imm bit 10
            gadget = (imm & 0x400) ? gadget_riscv64_sra_ri : gadget_riscv64_srl_ri;
            if ((imm & ~0x43f) != 0)
                return gen_riscv64_undefined(state, insn);
            imm &= 0x3f;
        }
        gen(state, (unsigned long) gadget);
        gen(state, riscv64_rd_off(rd));
        gen(state, riscv64_rs_off(rs1));
        gen(state, (uint64_t) imm);
        return 1;
    }

    case RISCV64_OP_OP_IMM_32: {
        int64_t imm = riscv64_imm_i(insn);
        void (*gadget)(void);
        switch (funct3) {
        case 0: gadget = gadget_riscv64_addw_ri; break;
        case 1:
            if ((imm & ~0x1f) != 0)
                return gen_riscv64_undefined(state, insn);
            gadget = gadget_riscv64_sllw_ri; break;
        case 5:
            gadget = (imm & 0x400) ? gadget_riscv64_sraw_ri : gadget_riscv64_srlw_ri;
            if ((imm & ~0x41f) != 0)
                return gen_riscv64_undefined(state, insn);
            imm &= 0x1f;
            break;
        default:
            return gen_riscv64_undefined(state, insn);
        }
        gen(state, (unsigned long) gadget);
        gen(state, riscv64_rd_off(rd));
        gen(state, riscv64_rs_off(rs1));
        gen(state, (uint64_t) imm);
        return 1;
    }

    case RISCV64_OP_OP: case RISCV64_OP_OP_32: {
        bool is_w = riscv64_opcode(insn) == RISCV64_OP_OP_32;
        unsigned funct7 = riscv64_funct7(insn);
        void (*gadget)(void) = NULL;
        if (funct7 == 0x00) {
            static void (*const base[8])(void) = {
                gadget_riscv64_add_rr, gadget_riscv64_sll_rr,
                gadget_riscv64_slt_rr, gadget_riscv64_sltu_rr,
                gadget_riscv64_xor_rr, gadget_riscv64_srl_rr,
                gadget_riscv64_or_rr, gadget_riscv64_and_rr,
            };
            static void (*const base_w[8])(void) = {
                gadget_riscv64_addw_rr, gadget_riscv64_sllw_rr,
                NULL, NULL, NULL, gadget_riscv64_srlw_rr, NULL, NULL,
            };
            gadget = is_w ? base_w[funct3] : base[funct3];
        } else if (funct7 == 0x20) {
            if (funct3 == 0)
                gadget = is_w ? gadget_riscv64_subw_rr : gadget_riscv64_sub_rr;
            else if (funct3 == 5)
                gadget = is_w ? gadget_riscv64_sraw_rr : gadget_riscv64_sra_rr;
        } else if (funct7 == 0x01) { // M extension
            static void (*const m[8])(void) = {
                gadget_riscv64_mul_rr, gadget_riscv64_mulh_rr,
                gadget_riscv64_mulhsu_rr, gadget_riscv64_mulhu_rr,
                gadget_riscv64_div_rr, gadget_riscv64_divu_rr,
                gadget_riscv64_rem_rr, gadget_riscv64_remu_rr,
            };
            static void (*const m_w[8])(void) = {
                gadget_riscv64_mulw_rr, NULL, NULL, NULL,
                gadget_riscv64_divw_rr, gadget_riscv64_divuw_rr,
                gadget_riscv64_remw_rr, gadget_riscv64_remuw_rr,
            };
            gadget = is_w ? m_w[funct3] : m[funct3];
        }
        if (gadget == NULL)
            return gen_riscv64_undefined(state, insn);
        if (!is_w && funct7 == 0x00 && funct3 == 0 && rd != 0 &&
                gen_riscv64_try_after_add(state, tlb, rd, rs1, riscv64_rs2(insn)))
            return 1;
        gen(state, (unsigned long) gadget);
        gen(state, riscv64_rd_off(rd));
        gen(state, riscv64_rs_off(rs1));
        gen(state, riscv64_rs_off(riscv64_rs2(insn)));
        return 1;
    }

    case RISCV64_OP_BRANCH: {
        static void (*const branch_gadgets[8])(void) = {
            gadget_riscv64_beq, gadget_riscv64_bne, NULL, NULL,
            gadget_riscv64_blt, gadget_riscv64_bge,
            gadget_riscv64_bltu, gadget_riscv64_bgeu,
        };
        extern void gadget_riscv64_beq_bk(void), gadget_riscv64_bne_bk(void);
        extern void gadget_riscv64_blt_bk(void), gadget_riscv64_bge_bk(void);
        extern void gadget_riscv64_bltu_bk(void), gadget_riscv64_bgeu_bk(void);
        static void (*const branch_gadgets_bk[8])(void) = {
            gadget_riscv64_beq_bk, gadget_riscv64_bne_bk, NULL, NULL,
            gadget_riscv64_blt_bk, gadget_riscv64_bge_bk,
            gadget_riscv64_bltu_bk, gadget_riscv64_bgeu_bk,
        };
        void (*gadget)(void) = (gen_riscv64_branch_backward(insn) ? branch_gadgets_bk
                                                                  : branch_gadgets)[funct3];
        if (gadget == NULL)
            return gen_riscv64_undefined(state, insn);
        guest_addr_t taken = state->riscv64_orig_ip + riscv64_imm_b(insn);
        gen(state, (unsigned long) gadget);
        gen(state, riscv64_rs_off(rs1));
        gen(state, riscv64_rs_off(riscv64_rs2(insn)));
        gen(state, taken | 0x8000000000000000ULL);
        state->jump_ip[0] = state->size - 1;
        gen(state, state->riscv64_ip | 0x8000000000000000ULL);
        state->jump_ip[1] = state->size - 1;
        return 0; // block ends at a conditional branch
    }

    case RISCV64_OP_LOAD: {
        static void (*const load_gadgets[8])(void) = {
            gadget_riscv64_lb, gadget_riscv64_lh, gadget_riscv64_lw,
            gadget_riscv64_ld, gadget_riscv64_lbu, gadget_riscv64_lhu,
            gadget_riscv64_lwu, NULL,
        };
        void (*gadget)(void) = load_gadgets[funct3];
        if (gadget == NULL)
            return gen_riscv64_undefined(state, insn);
        if (funct3 == 3 && gen_riscv64_try_pair(state, tlb, true, riscv64_rd_off(rd), (int) rd,
                rs1, riscv64_imm_i(insn)))
            return 1;
        gen(state, (unsigned long) gadget);
        gen(state, riscv64_rd_off(rd)); // x0 target still faults; sink absorbs it
        gen(state, riscv64_rs_off(rs1));
        gen(state, (uint64_t) riscv64_imm_i(insn));
        gen(state, state->riscv64_orig_ip); // fault-restart pc, ALWAYS last
        return 1;
    }

    case RISCV64_OP_STORE: {
        static void (*const store_gadgets[8])(void) = {
            gadget_riscv64_sb, gadget_riscv64_sh, gadget_riscv64_sw,
            gadget_riscv64_sd, NULL, NULL, NULL, NULL,
        };
        void (*gadget)(void) = store_gadgets[funct3];
        if (gadget == NULL)
            return gen_riscv64_undefined(state, insn);
        if (funct3 == 3 && gen_riscv64_try_pair(state, tlb, false,
                riscv64_rs_off(riscv64_rs2(insn)), -1, rs1, riscv64_imm_s(insn)))
            return 1;
        gen(state, (unsigned long) gadget);
        gen(state, riscv64_rs_off(riscv64_rs2(insn)));
        gen(state, riscv64_rs_off(rs1));
        gen(state, (uint64_t) riscv64_imm_s(insn));
        gen(state, state->riscv64_orig_ip); // fault-restart pc, ALWAYS last
        return 1;
    }

    case RISCV64_OP_AMO: {
        if (funct3 != 2 && funct3 != 3) // W and D only
            return gen_riscv64_undefined(state, insn);
        bool is_d = funct3 == 3;
        unsigned funct5 = riscv64_funct7(insn) >> 2; // aq/rl in bits 1:0, always honored as aq+rl
        unsigned rs2 = riscv64_rs2(insn);
        void (*gadget)(void) = NULL;
        switch (funct5) {
        case 0x02: // lr
            if (rs2 != 0)
                return gen_riscv64_undefined(state, insn);
            gadget = is_d ? gadget_riscv64_lr_d : gadget_riscv64_lr_w;
            break;
        case 0x03: gadget = is_d ? gadget_riscv64_sc_d : gadget_riscv64_sc_w; break;
        case 0x01: gadget = is_d ? gadget_riscv64_amoswap_d : gadget_riscv64_amoswap_w; break;
        case 0x00: gadget = is_d ? gadget_riscv64_amoadd_d : gadget_riscv64_amoadd_w; break;
        case 0x04: gadget = is_d ? gadget_riscv64_amoxor_d : gadget_riscv64_amoxor_w; break;
        case 0x0c: gadget = is_d ? gadget_riscv64_amoand_d : gadget_riscv64_amoand_w; break;
        case 0x08: gadget = is_d ? gadget_riscv64_amoor_d : gadget_riscv64_amoor_w; break;
        case 0x10: gadget = is_d ? gadget_riscv64_amomin_d : gadget_riscv64_amomin_w; break;
        case 0x14: gadget = is_d ? gadget_riscv64_amomax_d : gadget_riscv64_amomax_w; break;
        case 0x18: gadget = is_d ? gadget_riscv64_amominu_d : gadget_riscv64_amominu_w; break;
        case 0x1c: gadget = is_d ? gadget_riscv64_amomaxu_d : gadget_riscv64_amomaxu_w; break;
        default:
            return gen_riscv64_undefined(state, insn);
        }
        gen(state, (unsigned long) gadget);
        gen(state, riscv64_rd_off(rd));
        gen(state, riscv64_rs_off(rs1));
        gen(state, riscv64_rs_off(rs2));
        gen(state, state->riscv64_orig_ip); // fault-restart pc, ALWAYS last
        return 1;
    }

    case RISCV64_OP_LOAD_FP: case RISCV64_OP_STORE_FP: {
        // F/D loads/stores. fld/fsd/fsw reuse the integer gadgets with the
        // f-register slot offset (same byte semantics); flw NaN-boxes.
        bool is_load = riscv64_opcode(insn) == RISCV64_OP_LOAD_FP;
        if (funct3 == 0 || funct3 >= 5) // V loads/stores: EEW 8/16/32/64
            return gen_riscv64_vector(state, insn);
        if (funct3 != 1 && funct3 != 2 && funct3 != 3) // 1: Zfhmin flh/fsh
            return gen_riscv64_undefined(state, insn);
        unsigned long freg_off = offsetof(struct cpu_state, riscv64_f)
            + (is_load ? rd : riscv64_rs2(insn)) * sizeof(qword_t);
        void (*gadget)(void);
        if (is_load)
            gadget = funct3 == 3 ? gadget_riscv64_ld : funct3 == 2 ? gadget_riscv64_flw : gadget_riscv64_flh;
        else
            gadget = funct3 == 3 ? gadget_riscv64_sd : funct3 == 2 ? gadget_riscv64_sw : gadget_riscv64_sh;
        if (funct3 == 3 && gen_riscv64_try_pair(state, tlb, is_load, freg_off, -1, rs1,
                is_load ? riscv64_imm_i(insn) : riscv64_imm_s(insn)))
            return 1;
        gen(state, (unsigned long) gadget);
        gen(state, freg_off);
        gen(state, riscv64_rs_off(rs1));
        gen(state, (uint64_t) (is_load ? riscv64_imm_i(insn) : riscv64_imm_s(insn)));
        gen(state, state->riscv64_orig_ip); // fault-restart pc, ALWAYS last
        return 1;
    }

    case RISCV64_OP_MISC_MEM:
        // FENCE (funct3=0): guest threads are concurrent host threads, so
        // emit a real host barrier. FENCE.I (funct3=1): must invalidate
        // translated blocks — write-driven invalidation only fires on the
        // TLB write-MISS path, so a code rewrite through a still-cached
        // writable TLB entry is invisible and FENCE.I is the guest's only
        // signal (same bug class as arm64's IC IVAU above).
        if (funct3 == 0) {
            extern void gadget_riscv64_fence(void);
            gen(state, (unsigned long) gadget_riscv64_fence);
        } else if (funct3 == 1) {
            extern void gadget_riscv64_fence_i(void);
            gen(state, (unsigned long) gadget_riscv64_fence_i);
        } else if (funct3 == 2) {
            // Zicbom/Zicboz: cbo.inval/clean/flush (imm 0/1/2) have nothing
            // to do over coherent host memory; cbo.zero (imm 4) zeroes the
            // 64-byte block (Zic64b) holding rs1.
            unsigned op = insn >> 20;
            if (rd != 0 || op > 4 || op == 3)
                return gen_riscv64_undefined(state, insn);
            if (op == 4) {
                extern void gadget_riscv64_cbo_zero(void);
                gen(state, (unsigned long) gadget_riscv64_cbo_zero);
                gen(state, riscv64_rs_off(rs1));
                gen(state, state->riscv64_orig_ip); // fault-restart pc, last
            }
        }
        return 1;

    case RISCV64_OP_JALR:
        if (funct3 != 0)
            return gen_riscv64_undefined(state, insn);
        {
            // Single gadget: target computed from rs1 BEFORE the link
            // write, so rd==rs1 (jalr ra, 0(ra)) follows the spec.
            //
            // The _cached variant adds a jit_frame.ret_cache lookup on the
            // computed target and dispatches straight into an already-
            // translated block instead of exiting to C; see jalr_cached in
            // jit/guest-riscv64/alu.S. This is the whole lever: an instrumented
            // count put this engine's JIT->C exits and its jalr count one apart,
            // so essentially every round trip through the frontend is here.
            //
            // Emitted for EVERY jalr, not only the rd==0 return shape. The
            // cache is keyed by the TARGET, not by a recorded call site, so an
            // indirect call (rd!=0) and a `jr`/`jalr x0` tail call are the exact
            // same lookup and want it for the same reason -- a PLT stub or a
            // vtable dispatch lands on a function entry the frontend has
            // dispatched before. Nothing in an entry says "return", so there is
            // nothing to restrict, and restricting it would only forgo hits.
            extern void gadget_riscv64_jalr(void);
            extern void gadget_riscv64_jalr_cached(void);
            gen(state, (unsigned long)
                    ((riscv64_jit_fuse_mask() & JIT_FUSE_RV_RETCACHE)
                     ? gadget_riscv64_jalr_cached : gadget_riscv64_jalr));
            gen(state, riscv64_rd_off(rd));
            gen(state, riscv64_rs_off(rs1));
            gen(state, (uint64_t) riscv64_imm_i(insn));
            gen(state, state->riscv64_ip); // link = pc + length
        }
        return 0; // block ends

    case RISCV64_OP_JAL: {
        int64_t offset = riscv64_imm_j(insn);
        guest_addr_t target = state->riscv64_orig_ip + offset;
        if (rd != 0 && !(riscv64_jit_fuse_mask() & JIT_FUSE_RV_JAL)) {
            // Fusion switched off: emit the link write separately, as this used
            // to. This branch is NOT dead code -- it is the control arm of every
            // A/B -- and omitting it is a miscompile, not a slowdown: `jal ra`
            // that never writes ra sends the callee's `ret` to garbage. Caught
            // exactly that way, by testing the OFF arm.
            gen_riscv64_mov_const(state, rd, state->riscv64_ip);
        } else if (rd != 0) {
            // A call. One fused gadget instead of mov_const + b; see jal_link in
            // jit/guest-riscv64/alu.S. Emits the same tagged target word in the
            // same chainable position as gen_riscv64_branch_to, and records
            // jump_ip[0] the same way, so the frontend's edge patching is
            // unaffected by the fusion.
            extern void gadget_riscv64_jal_link(void);
            gen(state, (unsigned long) gadget_riscv64_jal_link);
            gen(state, riscv64_rd_off(rd));
            gen(state, state->riscv64_ip);  // link = pc + length
            gen(state, target | 0x8000000000000000ULL);
            state->jump_ip[0] = state->size - 1;
            return 0;
        }
        return gen_riscv64_branch_to(state, target);
    }

    case RISCV64_OP_MADD: case RISCV64_OP_MSUB:
    case RISCV64_OP_NMSUB: case RISCV64_OP_NMADD: {
        unsigned fmt = (insn >> 25) & 3;
        if (fmt > 1)
            return gen_riscv64_undefined(state, insn);
        unsigned rs3 = insn >> 27;
        static void (*const fma[4][2])(void) = {
            { gadget_riscv64_fmadd_s, gadget_riscv64_fmadd_d },
            { gadget_riscv64_fmsub_s, gadget_riscv64_fmsub_d },
            { gadget_riscv64_fnmsub_s, gadget_riscv64_fnmsub_d },
            { gadget_riscv64_fnmadd_s, gadget_riscv64_fnmadd_d },
        };
        unsigned op = (riscv64_opcode(insn) - RISCV64_OP_MADD) >> 2;
        if (!gen_riscv64_rm_begin(state, funct3))
            return gen_riscv64_undefined(state, insn);
        gen(state, (unsigned long) fma[op][fmt]);
        gen(state, offsetof(struct cpu_state, riscv64_f) + rd * sizeof(qword_t));
        gen(state, offsetof(struct cpu_state, riscv64_f) + rs1 * sizeof(qword_t));
        gen(state, offsetof(struct cpu_state, riscv64_f) + riscv64_rs2(insn) * sizeof(qword_t));
        gen(state, offsetof(struct cpu_state, riscv64_f) + rs3 * sizeof(qword_t));
        gen_riscv64_rm_end(state, funct3);
        return 1;
    }

    case RISCV64_OP_OP_FP: {
        unsigned funct7 = riscv64_funct7(insn);
        unsigned rs2 = riscv64_rs2(insn);
        bool is_d = funct7 & 1;
        unsigned long fd = offsetof(struct cpu_state, riscv64_f) + rd * sizeof(qword_t);
        unsigned long f1 = offsetof(struct cpu_state, riscv64_f) + rs1 * sizeof(qword_t);
        unsigned long f2 = offsetof(struct cpu_state, riscv64_f) + rs2 * sizeof(qword_t);
        void (*gadget)(void) = NULL;
        unsigned long a = fd, b = f1, c = f2; // default: all-FP operands
        // Whether funct3 is this instruction's rounding mode, and the result
        // can depend on it: arithmetic, and conversions that can round.
        bool rounds = false;
        switch (funct7 & ~1u) {
        case 0x00: gadget = is_d ? gadget_riscv64_fadd_d : gadget_riscv64_fadd_s; rounds = true; break;
        case 0x04: gadget = is_d ? gadget_riscv64_fsub_d : gadget_riscv64_fsub_s; rounds = true; break;
        case 0x08: gadget = is_d ? gadget_riscv64_fmul_d : gadget_riscv64_fmul_s; rounds = true; break;
        case 0x0c: gadget = is_d ? gadget_riscv64_fdiv_d : gadget_riscv64_fdiv_s; rounds = true; break;
        case 0x2c: gadget = is_d ? gadget_riscv64_fsqrt_d : gadget_riscv64_fsqrt_s; rounds = true; break;
        case 0x10:
            switch (funct3) {
            case 0: gadget = is_d ? gadget_riscv64_fsgnj_d : gadget_riscv64_fsgnj_s; break;
            case 1: gadget = is_d ? gadget_riscv64_fsgnjn_d : gadget_riscv64_fsgnjn_s; break;
            case 2: gadget = is_d ? gadget_riscv64_fsgnjx_d : gadget_riscv64_fsgnjx_s; break;
            }
            break;
        case 0x14:
            if (funct3 == 0) gadget = is_d ? gadget_riscv64_fmin_d : gadget_riscv64_fmin_s;
            else if (funct3 == 1) gadget = is_d ? gadget_riscv64_fmax_d : gadget_riscv64_fmax_s;
            else if (funct3 == 2) gadget = is_d ? gadget_riscv64_fminm_d : gadget_riscv64_fminm_s; // Zfa
            else if (funct3 == 3) gadget = is_d ? gadget_riscv64_fmaxm_d : gadget_riscv64_fmaxm_s; // Zfa
            break;
        case 0x50: // fle/flt/feq -> integer rd
            a = riscv64_rd_off(rd);
            switch (funct3) {
            case 0: gadget = is_d ? gadget_riscv64_fle_d : gadget_riscv64_fle_s; break;
            case 1: gadget = is_d ? gadget_riscv64_flt_d : gadget_riscv64_flt_s; break;
            case 2: gadget = is_d ? gadget_riscv64_feq_d : gadget_riscv64_feq_s; break;
            case 4: gadget = is_d ? gadget_riscv64_fleq_d : gadget_riscv64_fleq_s; break; // Zfa
            case 5: gadget = is_d ? gadget_riscv64_fltq_d : gadget_riscv64_fltq_s; break; // Zfa
            }
            break;
        case 0x60: { // fcvt.{w,wu,l,lu}.{s,d}: one variant per rounding mode
            a = riscv64_rd_off(rd);
            // RNE, RTZ, RDN, RUP, RMM, then DYN (funct3 7), which follows frm.
            // RDN, RUP and RMM used to convert as RNE, so floor(2.7) -- glibc
            // uses fcvt.l.d rdn -- came out 3.
#define F2I(m) \
            { { gadget_riscv64_fcvt##m##_w_s, gadget_riscv64_fcvt##m##_wu_s, \
                gadget_riscv64_fcvt##m##_l_s, gadget_riscv64_fcvt##m##_lu_s }, \
              { gadget_riscv64_fcvt##m##_w_d, gadget_riscv64_fcvt##m##_wu_d, \
                gadget_riscv64_fcvt##m##_l_d, gadget_riscv64_fcvt##m##_lu_d } }
            static void (*const f2i[6][2][4])(void) = {
                F2I(n), F2I(z), F2I(m), F2I(p), F2I(a), F2I(x),
            };
#undef F2I
            unsigned mode = funct3 < 5 ? funct3 : funct3 == 7 ? 5 : 6;
            if (rs2 < 4 && mode < 6)
                gadget = f2i[mode][is_d][rs2];
            if (is_d && rs2 == 8 && funct3 == 1) { // Zfa fcvtmod.w.d rd, rs1, rtz
                extern void gadget_riscv64_fcvtmod_w_d(void);
                gadget = gadget_riscv64_fcvtmod_w_d;
            }
            break;
        }
        case 0x68: { // fcvt.{s,d}.{w,wu,l,lu}
            b = riscv64_rs_off(rs1);
            rounds = true;
            static void (*const i2f[2][4])(void) = {
                { gadget_riscv64_fcvt_s_w, gadget_riscv64_fcvt_s_wu,
                  gadget_riscv64_fcvt_s_l, gadget_riscv64_fcvt_s_lu },
                { gadget_riscv64_fcvt_d_w, gadget_riscv64_fcvt_d_wu,
                  gadget_riscv64_fcvt_d_l, gadget_riscv64_fcvt_d_lu },
            };
            if (rs2 < 4)
                gadget = i2f[is_d][rs2];
            break;
        }
        case 0x20: // fcvt.s.d (0x20, rs2=1) / fcvt.d.s (0x21, rs2=0, exact)
            if (!is_d && rs2 == 1) { gadget = gadget_riscv64_fcvt_s_d; rounds = true; }
            else if (is_d && rs2 == 0) gadget = gadget_riscv64_fcvt_d_s;
            // Zfhmin fcvt.s.h / fcvt.d.h (exact)
            else if (rs2 == 2) gadget = is_d ? gadget_riscv64_fcvt_d_h : gadget_riscv64_fcvt_s_h;
            // Zfa fround / froundnx
            else if (rs2 == 4) { gadget = is_d ? gadget_riscv64_froundi_d : gadget_riscv64_froundi_s; rounds = true; }
            else if (rs2 == 5) { gadget = is_d ? gadget_riscv64_froundx_d : gadget_riscv64_froundx_s; rounds = true; }
            break;
        case 0x22: // Zfhmin fcvt.h.s (rs2=0) / fcvt.h.d (rs2=1)
            if (is_d)
                break;
            if (rs2 == 0) { gadget = gadget_riscv64_fcvt_h_s; rounds = true; }
            else if (rs2 == 1) { gadget = gadget_riscv64_fcvt_h_d; rounds = true; }
            break;
        case 0x72: // Zfhmin fmv.x.h
            if (!is_d && funct3 == 0 && rs2 == 0) {
                a = riscv64_rd_off(rd);
                gadget = gadget_riscv64_fmv_x_h;
            }
            break;
        case 0x7a: // Zfhmin fmv.h.x
            if (!is_d && funct3 == 0 && rs2 == 0) {
                b = riscv64_rs_off(rs1);
                gadget = gadget_riscv64_fmv_h_x;
            }
            break;
        case 0x70: // fmv.x.w/.d (rm=0) or fclass (rm=1)
            if (rs2 != 0)
                break;
            if (funct3 == 1) {
                extern void gadget_riscv64_fclass_s(void), gadget_riscv64_fclass_d(void);
                a = riscv64_rd_off(rd);
                gadget = is_d ? gadget_riscv64_fclass_d : gadget_riscv64_fclass_s;
                break;
            }
            if (funct3 == 0) {
                if (!is_d) {
                    a = riscv64_rd_off(rd);
                    gadget = gadget_riscv64_fmv_x_w;
                } else {
                    // pure 64-bit bit copy: reuse the integer addi gadget
                    gen(state, (unsigned long) gadget_riscv64_addi);
                    gen(state, riscv64_rd_off(rd));
                    gen(state, f1);
                    gen(state, 0);
                    return 1;
                }
            }
            break;
        case 0x78: // fmv.w.x (S) / fmv.d.x (D); Zfa fli.s / fli.d (rs2 = 1)
            if (funct3 == 0 && rs2 == 1) {
                // rs1 indexes the Zfa constant table (llvm-mc's, entry for entry)
                static const double fli[32] = {
                    -1.0, 0 /* min normal */, 0x1p-16, 0x1p-15, 0x1p-8, 0x1p-7, 0.0625, 0.125,
                    0.25, 0.3125, 0.375, 0.4375, 0.5, 0.625, 0.75, 0.875,
                    1.0, 1.25, 1.5, 1.75, 2.0, 2.5, 3.0, 4.0,
                    8.0, 16.0, 128.0, 256.0, 32768.0, 65536.0, 0 /* inf */, 0 /* nan */,
                };
                uint64_t v;
                if (is_d) {
                    double d = fli[rs1];
                    memcpy(&v, &d, 8);
                    if (rs1 == 1) v = 0x0010000000000000ull;
                    if (rs1 == 30) v = 0x7ff0000000000000ull;
                    if (rs1 == 31) v = 0x7ff8000000000000ull;
                } else {
                    float f = (float) fli[rs1];
                    uint32_t w;
                    memcpy(&w, &f, 4);
                    if (rs1 == 1) w = 0x00800000u;
                    if (rs1 == 30) w = 0x7f800000u;
                    if (rs1 == 31) w = 0x7fc00000u;
                    v = 0xffffffff00000000ull | w;
                }
                extern void gadget_riscv64_mov_const(void);
                gen(state, (unsigned long) gadget_riscv64_mov_const);
                gen(state, fd);
                gen(state, v);
                return 1;
            }
            if (rs2 != 0)
                break;
            if (funct3 == 0) {
                if (!is_d) {
                    b = riscv64_rs_off(rs1);
                    gadget = gadget_riscv64_fmv_w_x;
                } else {
                    gen(state, (unsigned long) gadget_riscv64_addi);
                    gen(state, fd);
                    gen(state, riscv64_rs_off(rs1));
                    gen(state, 0);
                    return 1;
                }
            }
            break;
        }
        if (gadget == NULL)
            return gen_riscv64_undefined(state, insn);
        if (rounds && !gen_riscv64_rm_begin(state, funct3))
            return gen_riscv64_undefined(state, insn);
        gen(state, (unsigned long) gadget);
        gen(state, a);
        gen(state, b);
        gen(state, c);
        if (rounds)
            gen_riscv64_rm_end(state, funct3);
        return 1;
    }

    case 0x57: // OP-V: vsetvl* and the vector arithmetic
        return gen_riscv64_vector(state, insn);

    case RISCV64_OP_CUSTOM0: case RISCV64_OP_CUSTOM1:
    case RISCV64_OP_CUSTOM2: case RISCV64_OP_CUSTOM3: {
        // Vendor/user extension hook (docs/historical/riscv64_guest_plan.md patch 5b,
        // jit/riscv64_vendor_ext.c). These four opcodes are permanently
        // reserved by the ISA for non-standard use, so consulting a
        // registry here can never shadow a real instruction — see that
        // file's header for the full design and /AOK/docs for the
        // walkthrough. Off by default; falls through to the normal
        // undefined-instruction path (SIGILL) on no match or when disabled,
        // exactly like any other unimplemented encoding.
        // (a registered vendor instruction was rewritten into its ratified
        // equivalent at the fetch above; what reaches here is unregistered)
        return gen_riscv64_undefined(state, insn);
    }

    case RISCV64_OP_SYSTEM:
        if (insn == 0x00000073) { // ecall
            extern void gadget_riscv64_ecall(void);
            gen(state, (unsigned long) gadget_riscv64_ecall);
            gen(state, state->riscv64_ip); // pc after the ecall
            return 0; // block ends: exits to the main loop
        }
        if (insn == 0x00100073) // ebreak
            return gen_riscv64_interrupt_at(state, INT_BREAKPOINT,
                    state->riscv64_orig_ip, state->riscv64_orig_ip);
        // Zawrs: wrs.nto / wrs.sto may complete at once, so they are nops.
        if (insn == 0x00d00073 || insn == 0x01d00073)
            return 1;
        // Zimop: mop.r.n rd, rs1 and mop.rr.n rd, rs1, rs2 write 0 to rd
        // until something gives them a meaning.
        if ((insn & 0xb3c0707f) == 0x81c04073 || (insn & 0xb200707f) == 0x82004073) {
            gen_riscv64_mov_const(state, rd, 0);
            return 1;
        }
        if (funct3 >= 1 && funct3 <= 7 && funct3 != 4) { // csrrw/s/c[i]
            unsigned csr = insn >> 20;
            if (riscv64_vector_csr(csr))
                return gen_riscv64_vector(state, insn);
            bool is_counter = csr == 0xc00 || csr == 0xc01 || csr == 0xc02; // cycle/time/instret
            // csrrs/c(i) with rs1/uimm == 0 is a pure read (this is what the
            // `rdtime`/`csrr` pseudo-ops assemble to); anything else would
            // write, which is illegal for these read-only counters and
            // falls through to gen_riscv64_undefined below.
            bool counter_read_only = is_counter && (funct3 & 3) != 1 && rs1 == 0;
            // 0xcc0, csrrs only: AOK_VCLOCK, the clock only AOK's vDSO reads
            // (vdso/riscv64/vdso.S). rs1 names the clock, rd gets its reading.
            bool vclock = csr == 0xcc0 && funct3 == 2;
            if (csr >= 1 && csr <= 3) { // fflags/frm/fcsr (fp.S)
                extern void gadget_riscv64_csr_fp(void);
                gen(state, (unsigned long) gadget_riscv64_csr_fp);
                gen(state, rd | (rs1 << 5) | (funct3 << 10)
                        | ((unsigned long) csr << 13));
                return 1;
            }
            if (counter_read_only) { // cycle/time/instret (fp.S)
                extern void gadget_riscv64_csr_counter(void);
                gen(state, (unsigned long) gadget_riscv64_csr_counter);
                gen(state, rd);
                return 1;
            }
            if (vclock) { // the vDSO's clock: a kernel service, like a system call
                extern void gadget_riscv64_call_helper(void);
                extern void riscv64_csr_helper(struct cpu_state *cpu, unsigned long arg);
                gen(state, (unsigned long) gadget_riscv64_call_helper);
                gen(state, (unsigned long) riscv64_csr_helper);
                gen(state, rd | (rs1 << 5) | (funct3 << 10)
                        | ((unsigned long) csr << 13));
                return 1;
            }
        }
        return gen_riscv64_undefined(state, insn);

    default:
        return gen_riscv64_undefined(state, insn);
    }
}

#else // !ISH_JIT_RISCV64_GUEST

bool gen_start_riscv64(guest_addr_t addr, struct gen_state *state) {
    if (!gen_start(addr, state))
        return false;
    state->riscv64 = true;
    state->riscv64_ip = addr;
    state->riscv64_orig_ip = addr;
    state->riscv64_vtype = UINT64_MAX;
    state->riscv64_v_off = false;
    return true;
}

int gen_step_riscv64(struct gen_state *state, struct tlb *tlb) {
    (void) tlb;
    die("riscv64 guest binaries are not supported on this host "
        "(no riscv64 guest JIT; pc=%#llx)",
        (unsigned long long) state->riscv64_ip);
}

#endif // ISH_JIT_RISCV64_GUEST
