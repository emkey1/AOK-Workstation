// Part of jit/gen.c, which #includes it here: gen_step64's arms for SETcc, the
// SSE2 and MMX packed-integer ops, shuffles, packed shifts, MMX moves and the
// LOCK unary ops. Not compiled on its own: arms of gen_step64, #included inside
// its body, so they share its locals (insn, next_ip, target_ip, reg, rel8,
// rel32) and its labels.

    // 0F 90+cc SETcc r/m8, register form (mod==3). Must come BEFORE the
    // 0f-rm-helper arm below, which currently claims the whole 0x90-0x9f range
    // and bridges it: SETE/SETNE alone were 5.3% of every amd64 interpreter
    // bridge measured on a threaded workload.
    //
    // The condition encoding is the same one gen_amd64_jcc uses -- base
    // condition in (cc >> 1) & 7, negated by the low bit -- so the gadget table
    // is the jcc table with a set/setn pair per entry. The memory form (mod!=3)
    // keeps bridging for now.
    if (!insn.address_size_prefix && insn.two_byte_opcode && insn.has_modrm &&
            !insn.seg_prefix && !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none &&
            insn.op2 >= 0x90 && insn.op2 <= 0x9f) {
        extern void gadget_amd64_set_o(void), gadget_amd64_set_c(void),
                gadget_amd64_set_z(void), gadget_amd64_set_cz(void),
                gadget_amd64_set_s(void), gadget_amd64_set_p(void),
                gadget_amd64_set_sxo(void), gadget_amd64_set_sxoz(void);
        extern void gadget_amd64_setn_o(void), gadget_amd64_setn_c(void),
                gadget_amd64_setn_z(void), gadget_amd64_setn_cz(void),
                gadget_amd64_setn_s(void), gadget_amd64_setn_p(void),
                gadget_amd64_setn_sxo(void), gadget_amd64_setn_sxoz(void);
        static void (* const set_gadgets[8])(void) = {
            gadget_amd64_set_o, gadget_amd64_set_c, gadget_amd64_set_z, gadget_amd64_set_cz,
            gadget_amd64_set_s, gadget_amd64_set_p, gadget_amd64_set_sxo, gadget_amd64_set_sxoz,
        };
        static void (* const setn_gadgets[8])(void) = {
            gadget_amd64_setn_o, gadget_amd64_setn_c, gadget_amd64_setn_z, gadget_amd64_setn_cz,
            gadget_amd64_setn_s, gadget_amd64_setn_p, gadget_amd64_setn_sxo, gadget_amd64_setn_sxoz,
        };
        unsigned cc = insn.op2 & 0xf;
        if (amd64_modrm_mod(insn.modrm) != 3) {
            // Memory destination: same condition, different gadget family, and
            // the address goes through the standard meta/disp path.
            extern void gadget_amd64_set_o_mem(void), gadget_amd64_set_c_mem(void),
                    gadget_amd64_set_z_mem(void), gadget_amd64_set_cz_mem(void),
                    gadget_amd64_set_s_mem(void), gadget_amd64_set_p_mem(void),
                    gadget_amd64_set_sxo_mem(void), gadget_amd64_set_sxoz_mem(void);
            extern void gadget_amd64_setn_o_mem(void), gadget_amd64_setn_c_mem(void),
                    gadget_amd64_setn_z_mem(void), gadget_amd64_setn_cz_mem(void),
                    gadget_amd64_setn_s_mem(void), gadget_amd64_setn_p_mem(void),
                    gadget_amd64_setn_sxo_mem(void), gadget_amd64_setn_sxoz_mem(void);
            static void (* const setm[8])(void) = {
                gadget_amd64_set_o_mem, gadget_amd64_set_c_mem, gadget_amd64_set_z_mem,
                gadget_amd64_set_cz_mem, gadget_amd64_set_s_mem, gadget_amd64_set_p_mem,
                gadget_amd64_set_sxo_mem, gadget_amd64_set_sxoz_mem,
            };
            static void (* const setnm[8])(void) = {
                gadget_amd64_setn_o_mem, gadget_amd64_setn_c_mem, gadget_amd64_setn_z_mem,
                gadget_amd64_setn_cz_mem, gadget_amd64_setn_s_mem, gadget_amd64_setn_p_mem,
                gadget_amd64_setn_sxo_mem, gadget_amd64_setn_sxoz_mem,
            };
            unsigned long meta, disp;
            if (!gen_amd64_decode_mem_meta(state, tlb, &insn, 8, &meta, &disp, &next_ip)) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            state->amd64_ip = next_ip;
            amd64_jit_debug("setcc-mem ip=%llx cc=%u next=%llx",
                    (unsigned long long) insn.start_ip, cc,
                    (unsigned long long) next_ip);
            gen_amd64_flush_reg_cache(state);
            gen_amd64_flush_rip(state);
            gen(state, (unsigned long) ((cc & 1) ? setnm[(cc >> 1) & 7]
                                                 : setm[(cc >> 1) & 7]));
            gen(state, meta);
            gen(state, disp);
            gen(state, (unsigned long) next_ip);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        if (!gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        unsigned raw_rm = amd64_modrm_rm(insn.modrm);
        bool is_high = !insn.rex.present && raw_rm >= 4;
        unsigned byte_id = is_high ? raw_rm - 4
                                   : (raw_rm | (insn.rex.b ? 8u : 0u));
        state->amd64_ip = next_ip;
        amd64_jit_debug("setcc ip=%llx cc=%u dst=%u(hi%u) next=%llx",
                (unsigned long long) insn.start_ip, cc, byte_id, is_high,
                (unsigned long long) next_ip);
#if defined(__aarch64__)
        if (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_MOVR) {
            // Per condition and register, on the register cache (math.S amd64_scc).
            extern void (*const amd64_scc_gadgets[])(void);
            unsigned reg = byte_id; // ah..bh: rax..rbx
            gen_amd64_r16_enter(state, reg, reg);
            gen(state, (unsigned long) amd64_scc_gadgets[(cc & 15) * 20 + (is_high ? 16 : 0) + byte_id]);
            gen_amd64_r16_wrote(state, reg);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
#endif
        // The gadget reads and writes CPU_amd64_regs directly, so the cached
        // registers must be back in memory first.
        gen_amd64_flush_reg_cache(state);
        gen(state, (unsigned long) ((cc & 1) ? setn_gadgets[(cc >> 1) & 7]
                                             : set_gadgets[(cc >> 1) & 7]));
        gen(state, (unsigned long) (((unsigned long) byte_id << 4) |
                                    ((unsigned long) (is_high ? 1 : 0) << 8)));
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

#if defined(__aarch64__)
    // CMOVcc r, [mem] (0F 40+cc, mod!=3), 16/32/64: the register form's condition
    // gadgets with the source read from memory (gadget_amd64_cmov[n]_<cond>_mem2/4/8).
    if (!insn.address_size_prefix && !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.two_byte_opcode && insn.has_modrm &&
            insn.op2 >= 0x40 && insn.op2 <= 0x4f && amd64_modrm_mod(insn.modrm) != 3) {
        extern void gadget_amd64_cmov_o_mem4(void), gadget_amd64_cmov_c_mem4(void),
                gadget_amd64_cmov_z_mem4(void), gadget_amd64_cmov_cz_mem4(void),
                gadget_amd64_cmov_s_mem4(void), gadget_amd64_cmov_p_mem4(void),
                gadget_amd64_cmov_sxo_mem4(void), gadget_amd64_cmov_sxoz_mem4(void),
                gadget_amd64_cmovn_o_mem4(void), gadget_amd64_cmovn_c_mem4(void),
                gadget_amd64_cmovn_z_mem4(void), gadget_amd64_cmovn_cz_mem4(void),
                gadget_amd64_cmovn_s_mem4(void), gadget_amd64_cmovn_p_mem4(void),
                gadget_amd64_cmovn_sxo_mem4(void), gadget_amd64_cmovn_sxoz_mem4(void),
                gadget_amd64_cmov_o_mem8(void), gadget_amd64_cmov_c_mem8(void),
                gadget_amd64_cmov_z_mem8(void), gadget_amd64_cmov_cz_mem8(void),
                gadget_amd64_cmov_s_mem8(void), gadget_amd64_cmov_p_mem8(void),
                gadget_amd64_cmov_sxo_mem8(void), gadget_amd64_cmov_sxoz_mem8(void),
                gadget_amd64_cmovn_o_mem8(void), gadget_amd64_cmovn_c_mem8(void),
                gadget_amd64_cmovn_z_mem8(void), gadget_amd64_cmovn_cz_mem8(void),
                gadget_amd64_cmovn_s_mem8(void), gadget_amd64_cmovn_p_mem8(void),
                gadget_amd64_cmovn_sxo_mem8(void), gadget_amd64_cmovn_sxoz_mem8(void);
        static void (* const cmovm4[16])(void) = {
            gadget_amd64_cmov_o_mem4, gadget_amd64_cmovn_o_mem4, gadget_amd64_cmov_c_mem4, gadget_amd64_cmovn_c_mem4,
            gadget_amd64_cmov_z_mem4, gadget_amd64_cmovn_z_mem4, gadget_amd64_cmov_cz_mem4, gadget_amd64_cmovn_cz_mem4,
            gadget_amd64_cmov_s_mem4, gadget_amd64_cmovn_s_mem4, gadget_amd64_cmov_p_mem4, gadget_amd64_cmovn_p_mem4,
            gadget_amd64_cmov_sxo_mem4, gadget_amd64_cmovn_sxo_mem4, gadget_amd64_cmov_sxoz_mem4, gadget_amd64_cmovn_sxoz_mem4,
        };
        static void (* const cmovm8[16])(void) = {
            gadget_amd64_cmov_o_mem8, gadget_amd64_cmovn_o_mem8, gadget_amd64_cmov_c_mem8, gadget_amd64_cmovn_c_mem8,
            gadget_amd64_cmov_z_mem8, gadget_amd64_cmovn_z_mem8, gadget_amd64_cmov_cz_mem8, gadget_amd64_cmovn_cz_mem8,
            gadget_amd64_cmov_s_mem8, gadget_amd64_cmovn_s_mem8, gadget_amd64_cmov_p_mem8, gadget_amd64_cmovn_p_mem8,
            gadget_amd64_cmov_sxo_mem8, gadget_amd64_cmovn_sxo_mem8, gadget_amd64_cmov_sxoz_mem8, gadget_amd64_cmovn_sxoz_mem8,
        };
#define CMOVM2(c) extern void gadget_amd64_cmov_##c##_mem2(void), gadget_amd64_cmovn_##c##_mem2(void);
        CMOVM2(o) CMOVM2(c) CMOVM2(z) CMOVM2(cz) CMOVM2(s) CMOVM2(p) CMOVM2(sxo) CMOVM2(sxoz)
#undef CMOVM2
        static void (* const cmovm2[16])(void) = {
            gadget_amd64_cmov_o_mem2, gadget_amd64_cmovn_o_mem2, gadget_amd64_cmov_c_mem2, gadget_amd64_cmovn_c_mem2,
            gadget_amd64_cmov_z_mem2, gadget_amd64_cmovn_z_mem2, gadget_amd64_cmov_cz_mem2, gadget_amd64_cmovn_cz_mem2,
            gadget_amd64_cmov_s_mem2, gadget_amd64_cmovn_s_mem2, gadget_amd64_cmov_p_mem2, gadget_amd64_cmovn_p_mem2,
            gadget_amd64_cmov_sxo_mem2, gadget_amd64_cmovn_sxo_mem2, gadget_amd64_cmov_sxoz_mem2, gadget_amd64_cmovn_sxoz_mem2,
        };
        unsigned cc = insn.op2 & 0xf;
        unsigned size = insn.rex.w ? 64 : insn.operand_size_prefix ? 16 : 32;
        unsigned dst_id = amd64_modrm_reg(insn.modrm) | (insn.rex.r ? 8 : 0);
        unsigned long meta, disp;
        if (!gen_amd64_decode_mem_meta(state, tlb, &insn, size, &meta, &disp, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        state->amd64_ip = next_ip;
        amd64_jit_debug("cmov-mem ip=%llx cc=%x dst=%u size=%u next=%llx",
                (unsigned long long) insn.start_ip, cc, dst_id, size,
                (unsigned long long) next_ip);
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        gen(state, (unsigned long) (size == 64 ? cmovm8[cc] : size == 16 ? cmovm2[cc] : cmovm4[cc]));
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen(state, (unsigned long) dst_id);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }
#endif
#if defined(__aarch64__)
    // lfence / mfence / sfence (0F AE /5,/6,/7, mod==3): ordering only, which the
    // guest's single-threaded-per-cpu view already has; no gadget, just advance.
    if (!insn.address_size_prefix && !insn.lock_prefix && !insn.operand_size_prefix &&
            !insn.seg_prefix && insn.rep_mode == amd64_jit_rep_none && insn.two_byte_opcode &&
            insn.has_modrm && insn.op2 == 0xae && amd64_modrm_mod(insn.modrm) == 3 &&
            amd64_modrm_reg(insn.modrm) >= 5) {
        if (!gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        state->amd64_ip = next_ip;
        amd64_jit_debug("fence-nop ip=%llx next=%llx",
                (unsigned long long) insn.start_ip, (unsigned long long) next_ip);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }
    // Native BSF/BSR (0F BC/BD) r, r/m, 16/32/64, and with REP their TZCNT/LZCNT forms.
    // Register source: gadget_amd64_bitscan_reg; memory: bitscan_mem16/32/64.
    if (!insn.address_size_prefix && !insn.lock_prefix &&
            (insn.rep_mode == amd64_jit_rep_none || insn.rep_mode == amd64_jit_repz) &&
            insn.two_byte_opcode && insn.has_modrm &&
            (insn.op2 == 0xbc || insn.op2 == 0xbd)) {   /* a segment prefix on a register form is ignored */
        unsigned size = insn.rex.w ? 64 : insn.operand_size_prefix ? 16 : 32;
        unsigned dst_id = amd64_modrm_reg(insn.modrm) | (insn.rex.r ? 8 : 0);
        unsigned long is_bsr = insn.op2 == 0xbd ? (1ul << 16) : 0ul;
        unsigned long cz = insn.rep_mode == amd64_jit_repz ? (1ul << 18) : 0ul;   // TZCNT / LZCNT
        if (amd64_modrm_mod(insn.modrm) == 3) {
            unsigned src_id = amd64_modrm_rm(insn.modrm) | (insn.rex.b ? 8 : 0);
            if (!gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip)) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            state->amd64_ip = next_ip;
            amd64_jit_debug("bitscan-reg ip=%llx op2=%02x src=%u dst=%u size=%u next=%llx",
                    (unsigned long long) insn.start_ip, insn.op2, src_id, dst_id, size,
                    (unsigned long long) next_ip);
            gen_amd64_sync_for_regs(state, src_id, dst_id);
            extern void gadget_amd64_bitscan_reg(void);
            gen(state, (unsigned long) gadget_amd64_bitscan_reg);
            gen(state, (unsigned long) src_id | ((unsigned long) dst_id << 4) | is_bsr | cz |
                    (size == 64 ? (1ul << 17) : 0ul) | (size == 16 ? (1ul << 19) : 0ul));
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        unsigned long meta, disp;
        if (!gen_amd64_decode_mem_meta(state, tlb, &insn, size, &meta, &disp, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        state->amd64_ip = next_ip;
        amd64_jit_debug("bitscan-mem ip=%llx op2=%02x dst=%u size=%u next=%llx",
                (unsigned long long) insn.start_ip, insn.op2, dst_id, size,
                (unsigned long long) next_ip);
        gen_amd64_sync_for_dst(state, dst_id);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_bitscan_mem16(void), gadget_amd64_bitscan_mem32(void),
                gadget_amd64_bitscan_mem64(void);
        gen(state, (unsigned long) (size == 64 ? gadget_amd64_bitscan_mem64
                                  : size == 16 ? gadget_amd64_bitscan_mem16
                                               : gadget_amd64_bitscan_mem32));
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen(state, ((unsigned long) dst_id << 4) | is_bsr | cz);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }
    // Native IMUL r, r/m (0F AF) with a memory source, 16/32/64: gadget_amd64_imul_mem16/32/64.
    // (The register form is already native via gadget_amd64_imul_reg.)
    if (!insn.address_size_prefix && !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.two_byte_opcode && insn.has_modrm &&
            insn.op2 == 0xaf && amd64_modrm_mod(insn.modrm) != 3) {
        unsigned size = insn.rex.w ? 64 : insn.operand_size_prefix ? 16 : 32;
        unsigned dst_id = amd64_modrm_reg(insn.modrm) | (insn.rex.r ? 8 : 0);
        unsigned long meta, disp;
        if (!gen_amd64_decode_mem_meta(state, tlb, &insn, size, &meta, &disp, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        state->amd64_ip = next_ip;
        amd64_jit_debug("imul-mem ip=%llx dst=%u size=%u next=%llx",
                (unsigned long long) insn.start_ip, dst_id, size,
                (unsigned long long) next_ip);
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_imul_mem16(void), gadget_amd64_imul_mem32(void),
                gadget_amd64_imul_mem64(void);
        gen(state, (unsigned long) (size == 64 ? gadget_amd64_imul_mem64
                                  : size == 16 ? gadget_amd64_imul_mem16
                                               : gadget_amd64_imul_mem32));
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen(state, (unsigned long) dst_id << 8);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }
#endif
#if defined(__aarch64__)
    // Native BT/BTS/BTR/BTC: 0F BA /4-/7 (imm8 index) and 0F A3/AB/B3/BB (register
    // index), 16/32/64, register and memory operands, LOCK on the memory RMW forms
    // (an exclusive loop, or math.S's x86_lock_rmw when misaligned). CF is the
    // bit; nothing else changes. The memory forms stride by the element part of
    // the sign-extended index; the imm8 form addresses the operand only.
    if (!insn.address_size_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.two_byte_opcode && insn.has_modrm &&
            ((insn.op2 == 0xba && amd64_modrm_reg(insn.modrm) >= 4) ||
             insn.op2 == 0xa3 || insn.op2 == 0xab || insn.op2 == 0xb3 || insn.op2 == 0xbb)) {   /* a segment prefix on a register form is ignored */
        unsigned size = insn.rex.w ? 64 : insn.operand_size_prefix ? 16 : 32;
        bool idx_is_imm = insn.op2 == 0xba;
        unsigned bop = idx_is_imm ? amd64_modrm_reg(insn.modrm) - 4
                     : (insn.op2 == 0xa3 ? 0 : insn.op2 == 0xab ? 1 : insn.op2 == 0xb3 ? 2 : 3);
        unsigned idx_reg = amd64_modrm_reg(insn.modrm) | (insn.rex.r ? 8 : 0);
        unsigned long imm = 0;
        // LOCK is valid on BTS/BTR/BTC to memory only: #UD elsewhere.
        if (insn.lock_prefix && (bop == 0 || amd64_modrm_mod(insn.modrm) == 3)) {
            state->amd64_ip = state->amd64_orig_ip;
            gen_amd64_flush_reg_cache(state);
            gen_amd64_flush_rip(state);
            gen_amd64_raise_gadget(state, INT_UNDEFINED, (unsigned long) state->amd64_orig_ip);
            gen_exit(state);
            return false;
        }
        if (amd64_modrm_mod(insn.modrm) == 3) {
            unsigned rm_id = amd64_modrm_rm(insn.modrm) | (insn.rex.b ? 8 : 0);
            if (!gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip)) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            if (idx_is_imm) {
                uint8_t i;
                if (!tlb_read(tlb, next_ip, &i, sizeof(i))) {
                    state->amd64_ip = state->amd64_orig_ip;
                    state->amd64_fallback_to_interp = true;
                    return false;
                }
                imm = i;
                next_ip += sizeof(i);
            }
            unsigned long packed = (unsigned long) rm_id | ((unsigned long) bop << 4) |
                (size == 64 ? (1ul << 6) : 0ul) | (idx_is_imm ? (1ul << 7) : 0ul) |
                ((unsigned long) idx_reg << 8) | (imm << 16) | (size == 16 ? (1ul << 24) : 0ul);
            state->amd64_ip = next_ip;
            amd64_jit_debug("bt-reg ip=%llx op2=%02x bop=%u rm=%u idx=%u imm=%lu size=%u next=%llx",
                    (unsigned long long) insn.start_ip, insn.op2, bop, rm_id, idx_reg, imm,
                    size, (unsigned long long) next_ip);
            if (bop == 0) // bt: reads the registers, writes only CF
                gen_amd64_writeback_reg_cache(state);
            else
                gen_amd64_flush_reg_cache(state);
            extern void gadget_amd64_bt_reg(void);
            gen(state, (unsigned long) gadget_amd64_bt_reg);
            gen(state, packed);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        unsigned long meta, disp;
        if (!gen_amd64_decode_mem_meta(state, tlb, &insn, size, &meta, &disp, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        if (idx_is_imm) {
            uint8_t i;   // next_ip points at the immediate after the addressing bytes
            if (!tlb_read(tlb, next_ip, &i, sizeof(i))) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            imm = i;
            next_ip += sizeof(i);
        }
        unsigned long packed = ((unsigned long) bop << 4) | (idx_is_imm ? (1ul << 7) : 0ul) |
            ((unsigned long) idx_reg << 8) | (imm << 16) | (insn.lock_prefix ? 1ul : 0ul);
        state->amd64_ip = next_ip;
        amd64_jit_debug("bt-mem ip=%llx op2=%02x bop=%u idx=%u imm=%lu size=%u next=%llx",
                (unsigned long long) insn.start_ip, insn.op2, bop, idx_reg, imm, size,
                (unsigned long long) next_ip);
        gen_amd64_writeback_reg_cache(state);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_bt_mem16(void), gadget_amd64_bt_mem32(void),
                gadget_amd64_bt_mem64(void), gadget_amd64_btx_mem16(void),
                gadget_amd64_btx_mem32(void), gadget_amd64_btx_mem64(void);
        void (*g)(void);
        if (bop == 0)
            g = size == 64 ? gadget_amd64_bt_mem64 : size == 16 ? gadget_amd64_bt_mem16 : gadget_amd64_bt_mem32;
        else
            g = size == 64 ? gadget_amd64_btx_mem64 : size == 16 ? gadget_amd64_btx_mem16 : gadget_amd64_btx_mem32;
        gen(state, (unsigned long) g);
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen(state, packed);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }
#endif
    // SHLD/SHRD (0F A4/A5/AC/AD), 16/32/64, register and memory destinations,
    // imm8 or CL: math.S amd64_dsh_mem* / amd64_dsh_rr*. LOCK is #UD.
    if (!insn.address_size_prefix && insn.rep_mode == amd64_jit_rep_none &&
            insn.two_byte_opcode && insn.has_modrm &&
            (insn.op2 == 0xa4 || insn.op2 == 0xa5 || insn.op2 == 0xac || insn.op2 == 0xad)) {   /* a segment prefix on a register form is ignored */
        if (insn.lock_prefix) {
            state->amd64_ip = state->amd64_orig_ip;
            gen_amd64_flush_reg_cache(state);
            gen_amd64_flush_rip(state);
            gen_amd64_raise_gadget(state, INT_UNDEFINED, (unsigned long) state->amd64_orig_ip);
            gen_exit(state);
            return false;
        }
        unsigned size = insn.rex.w ? 64 : insn.operand_size_prefix ? 16 : 32;
        bool left = insn.op2 == 0xa4 || insn.op2 == 0xa5;
        bool by_cl = insn.op2 == 0xa5 || insn.op2 == 0xad;
        unsigned src_id = amd64_modrm_reg(insn.modrm) | (insn.rex.r ? 8 : 0);
        unsigned long meta = 0, disp = 0;
        bool is_mem = amd64_modrm_mod(insn.modrm) != 3;
        if (is_mem ? !gen_amd64_decode_mem_meta(state, tlb, &insn, size, &meta, &disp, &next_ip)
                   : !gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        unsigned long imm = 0;
        if (!by_cl) {
            uint8_t i;
            if (!tlb_read(tlb, next_ip, &i, sizeof(i))) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            imm = i;
            next_ip += sizeof(i);
        }
        unsigned long packed = (left ? 1ul : 0ul) | (by_cl ? 2ul : 0ul) |
            ((unsigned long) src_id << 4) | (imm << 8);
        state->amd64_ip = next_ip;
        amd64_jit_debug("dsh ip=%llx op2=%02x size=%u mem=%d packed=%lx next=%llx",
                (unsigned long long) insn.start_ip, insn.op2, size, is_mem, packed,
                (unsigned long long) next_ip);
        gen_amd64_flush_reg_cache(state);
        if (is_mem) {
            extern void gadget_amd64_dsh_mem16(void), gadget_amd64_dsh_mem32(void),
                    gadget_amd64_dsh_mem64(void);
            gen_amd64_flush_rip(state);
            gen(state, (unsigned long) (size == 16 ? gadget_amd64_dsh_mem16
                    : size == 32 ? gadget_amd64_dsh_mem32 : gadget_amd64_dsh_mem64));
            gen(state, meta);
            gen(state, disp);
            gen(state, (unsigned long) next_ip);
            gen(state, packed);
        } else {
            extern void gadget_amd64_dsh_rr16(void), gadget_amd64_dsh_rr32(void),
                    gadget_amd64_dsh_rr64(void);
            unsigned dst_id = amd64_modrm_rm(insn.modrm) | (insn.rex.b ? 8 : 0);
            gen(state, (unsigned long) (size == 16 ? gadget_amd64_dsh_rr16
                    : size == 32 ? gadget_amd64_dsh_rr32 : gadget_amd64_dsh_rr64));
            gen(state, packed | ((unsigned long) dst_id << 16));
        }
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }
    // The 0F r/m group is gadgets (CMOVcc, SETcc, BT*, SHLD/SHRD, IMUL, BSF/BSR/
    // TZCNT/LZCNT, CMPXCHG, XADD, the hint NOPs). A LOCK that reaches here is on
    // a form that does not take one: #UD, as on hardware.
    if (!insn.address_size_prefix && insn.lock_prefix &&
            (insn.rep_mode == amd64_jit_rep_none ||
             ((insn.op2 == 0xbc || insn.op2 == 0xbd) && insn.rep_mode == amd64_jit_repz)) &&
            insn.two_byte_opcode && insn.has_modrm &&
            (insn.op2 == 0x1f || (insn.op2 >= 0x40 && insn.op2 <= 0x4f) ||
             (insn.op2 >= 0x90 && insn.op2 <= 0x9f) ||
             (insn.op2 >= 0xa3 && insn.op2 <= 0xa5) || (insn.op2 >= 0xab && insn.op2 <= 0xaf) ||
             insn.op2 == 0xb3 || (insn.op2 >= 0xba && insn.op2 <= 0xbd))) {
        state->amd64_ip = state->amd64_orig_ip;
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        gen_amd64_raise_gadget(state, INT_UNDEFINED, (unsigned long) state->amd64_orig_ip);
        gen_exit(state);
        return false;
    }
    // LDMXCSR / STMXCSR (0F AE /2 /3, memory): math.S amd64_ldmxcsr_m / amd64_stmxcsr_m.
    if (!insn.address_size_prefix && insn.rep_mode == amd64_jit_rep_none && !insn.operand_size_prefix &&
            !insn.lock_prefix && insn.two_byte_opcode && insn.has_modrm && insn.op2 == 0xae &&
            amd64_modrm_mod(insn.modrm) != 3 &&
            (amd64_modrm_reg(insn.modrm) == 2 || amd64_modrm_reg(insn.modrm) == 3)) {
        unsigned long meta, disp;
        if (!gen_amd64_decode_mem_meta(state, tlb, &insn, 32, &meta, &disp, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        state->amd64_ip = next_ip;
        extern void gadget_amd64_ldmxcsr_m(void), gadget_amd64_stmxcsr_m(void);
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        gen(state, (unsigned long) (amd64_modrm_reg(insn.modrm) == 2 ? gadget_amd64_ldmxcsr_m : gadget_amd64_stmxcsr_m));
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }
#if defined(__aarch64__)
    // FXSAVE / FXRSTOR (0F AE /0 /1, memory, REX.W or not -- the 64-bit form
    // differs only in the pointers, which are not kept), XSAVE / XRSTOR (/4
    // /5, the same) and XSAVEOPT (/6: XSAVE's gadget -- its init and modified
    // optimizations let it skip writing, never require it): x87.S.
    if (!insn.address_size_prefix && insn.rep_mode == amd64_jit_rep_none && !insn.operand_size_prefix &&
            !insn.lock_prefix && insn.two_byte_opcode && insn.has_modrm && insn.op2 == 0xae &&
            amd64_modrm_mod(insn.modrm) != 3 && (amd64_modrm_reg(insn.modrm) <= 1 ||
            amd64_modrm_reg(insn.modrm) == 4 || amd64_modrm_reg(insn.modrm) == 5 || amd64_modrm_reg(insn.modrm) == 6)) {
        unsigned long meta, disp;
        if (!gen_amd64_decode_mem_meta(state, tlb, &insn, 64, &meta, &disp, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        state->amd64_ip = next_ip;
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        unsigned reg = amd64_modrm_reg(insn.modrm);
        extern void gadget_amd64_x87m_xsave(void), gadget_amd64_x87m_xrstor(void);
        gen(state, (unsigned long) (reg == 0 ? gadget_amd64_x87m_fxsave : reg == 1 ? gadget_amd64_x87m_fxrstor :
                    reg == 5 ? gadget_amd64_x87m_xrstor : gadget_amd64_x87m_xsave));
        gen(state, reg <= 1 ? meta | AMD64_JIT_MEM_ALIGN16 : meta);   // #GP unless 16-byte aligned (XSAVE's 64: its own)
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }
#endif
    // RDFSBASE, RDGSBASE, WRFSBASE and WRGSBASE (F3 0F AE /0 to /3, register
    // form), as Linux has let programs use them since 5.9: math.S.
    if (insn.two_byte_opcode && insn.has_modrm && insn.op2 == 0xae && insn.rep_mode == amd64_jit_repz &&
            !insn.lock_prefix && amd64_modrm_mod(insn.modrm) == 3 && amd64_modrm_reg(insn.modrm) < 4) {
        extern void gadget_amd64_rdfsbase(void), gadget_amd64_rdgsbase(void),
            gadget_amd64_wrfsbase(void), gadget_amd64_wrgsbase(void);
        static void (*const base_gadgets[4])(void) = {
            gadget_amd64_rdfsbase, gadget_amd64_rdgsbase, gadget_amd64_wrfsbase, gadget_amd64_wrgsbase,
        };
        next_ip = state->amd64_ip + 1;
        state->amd64_ip = next_ip;
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);     // WR's #GP is this instruction's
        gen(state, (unsigned long) base_gadgets[amd64_modrm_reg(insn.modrm)]);
        gen(state, (unsigned long) (amd64_modrm_rm(insn.modrm) | (insn.rex.b ? 8 : 0) | (insn.rex.w ? 16 : 0)));
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }
    // The rest of 0F AE, as an AMD Ryzen takes it (camd): LOCK, F3 on a memory
    // operand or past /3 and 0x66 on any of the arms above are
    // #UD; a fence with a segment prefix is still a fence; CLFLUSH, and
    // CLFLUSHOPT (66), check the line is readable (math.S amd64_clflush);
    // CLWB is #UD, not being advertised.
    if (!insn.address_size_prefix && insn.two_byte_opcode && insn.has_modrm && insn.op2 == 0xae) {
        unsigned reg = amd64_modrm_reg(insn.modrm);
        if (insn.lock_prefix || insn.rep_mode != amd64_jit_rep_none)
            return gen_amd64_ud(state);
        if (amd64_modrm_mod(insn.modrm) == 3) {
            if (reg < 5 || insn.operand_size_prefix)
                return gen_amd64_ud(state);
            if (!gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip)) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            state->amd64_ip = next_ip;
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        if (reg != 7)
            return gen_amd64_ud(state);
        unsigned long meta, disp;
        if (!gen_amd64_decode_mem_meta(state, tlb, &insn, 8, &meta, &disp, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        state->amd64_ip = next_ip;
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_clflush(void);
        gen(state, (unsigned long) gadget_amd64_clflush);
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

#if defined(__aarch64__)
    // Native aarch64 SSE register-register gadgets. These intercept the hottest
    // reg-reg vector ops that would otherwise compile into a per-op C bridge
    // (amd64_jit_0f_vec_rm). Only the exact reg-reg cases matched here are taken
    // natively; every other form (memory operand, MMX no-prefix, other prefixes)
    // falls through to the bridge below. The gadgets touch only cpu->xmm[], so
    // the GPR reg cache is left intact (no flush) and the rip is deferred.
    if (!insn.address_size_prefix && insn.two_byte_opcode && insn.has_modrm &&
            !insn.seg_prefix && !insn.lock_prefix &&
            amd64_modrm_mod(insn.modrm) == 3 &&
            insn.operand_size_prefix && insn.rep_mode == amd64_jit_rep_none &&
            (insn.op2 == 0x6f || insn.op2 == 0xd4 || insn.op2 == 0xfb ||
             insn.op2 == 0xef || insn.op2 == 0x74 || insn.op2 == 0xf8 ||
             insn.op2 == 0xfd || insn.op2 == 0xd9 || insn.op2 == 0xeb ||
             insn.op2 == 0x60 || insn.op2 == 0x61 || insn.op2 == 0x62 ||
             insn.op2 == 0x6c)) {
        // 66 0F /r, mod==3 register-register SSE2 ops (dst=reg, src=rm):
        //   6F movdqa (128-bit copy), D4 paddq, FB psubq (packed 64-bit add/sub),
        //   EF pxor (128-bit XOR — same gadget as xorps, lane width irrelevant),
        //   74 pcmpeqb, F8 psubb (packed-byte; glibc strlen/memchr scan),
        //   FD paddw, D9 psubusw, EB por, 60/61/62/6C punpcklbw/wd/dq/qdq
        //   (the remaining hot bridge ops from the JIT stats histogram)
        extern void gadget_amd64_v_mov128_reg(void);
        extern void gadget_amd64_v_paddq_reg(void);
        extern void gadget_amd64_v_psubq_reg(void);
        extern void gadget_amd64_v_pxor_reg(void);
        extern void gadget_amd64_v_pcmpeqb_reg(void);
        extern void gadget_amd64_v_psubb_reg(void);
        extern void gadget_amd64_v_paddw_reg(void);
        extern void gadget_amd64_v_psubusw_reg(void);
        extern void gadget_amd64_v_por_reg(void);
        extern void gadget_amd64_v_punpcklbw_reg(void);
        extern void gadget_amd64_v_punpcklwd_reg(void);
        extern void gadget_amd64_v_punpckldq_reg(void);
        extern void gadget_amd64_v_punpcklqdq_reg(void);
        void (*gadget)(void) = NULL;
        switch (insn.op2) {
        case 0x6f: gadget = gadget_amd64_v_mov128_reg; break;
        case 0xd4: gadget = gadget_amd64_v_paddq_reg; break;
        case 0xfb: gadget = gadget_amd64_v_psubq_reg; break;
        case 0xef: gadget = gadget_amd64_v_pxor_reg; break;
        case 0x74: gadget = gadget_amd64_v_pcmpeqb_reg; break;
        case 0xf8: gadget = gadget_amd64_v_psubb_reg; break;
        case 0xfd: gadget = gadget_amd64_v_paddw_reg; break;
        case 0xd9: gadget = gadget_amd64_v_psubusw_reg; break;
        case 0xeb: gadget = gadget_amd64_v_por_reg; break;
        case 0x60: gadget = gadget_amd64_v_punpcklbw_reg; break;
        case 0x61: gadget = gadget_amd64_v_punpcklwd_reg; break;
        case 0x62: gadget = gadget_amd64_v_punpckldq_reg; break;
        case 0x6c: gadget = gadget_amd64_v_punpcklqdq_reg; break;
        }
        unsigned reg_id = amd64_modrm_reg(insn.modrm) | (insn.rex.r ? 8 : 0);
        unsigned rm_id = amd64_modrm_rm(insn.modrm) | (insn.rex.b ? 8 : 0);
        if (!gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        state->amd64_ip = next_ip;
        amd64_jit_debug("v-reg op2=%02x ip=%llx src=%u dst=%u next=%llx",
                insn.op2, (unsigned long long) insn.start_ip, rm_id, reg_id,
                (unsigned long long) next_ip);
        gen(state, (unsigned long) gadget);
        gen(state, (unsigned long) (rm_id | (reg_id << 4)));
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    // The SSE2 and MMX packed-integer ops (adds, subtracts, saturating forms,
    // compares, logic, min/max, averages, the multiplies, PMADDWD, PSADBW,
    // unpacks and packs): math.S amd64_vi_*, XMM with 66 and MMX without,
    // register and memory sources. Register forms touch only cpu->xmm/mm, so
    // the GPR cache stays; memory forms flush it and the rip (a fault re-runs).
    if (!insn.address_size_prefix && !insn.lock_prefix && insn.rep_mode == amd64_jit_rep_none &&
            insn.two_byte_opcode && insn.has_modrm) {
#define VI_BOTH(X) X(0x60, punpcklbw) X(0x61, punpcklwd) X(0x62, punpckldq) X(0x63, packsswb) \
        X(0x64, pcmpgtb) X(0x65, pcmpgtw) X(0x66, pcmpgtd) X(0x67, packuswb) X(0x68, punpckhbw) \
        X(0x69, punpckhwd) X(0x6a, punpckhdq) X(0x6b, packssdw) X(0x74, pcmpeqb) X(0x75, pcmpeqw) \
        X(0x76, pcmpeqd) X(0xd4, paddq) X(0xd5, pmullw) X(0xd8, psubusb) X(0xd9, psubusw) \
        X(0xda, pminub) X(0xdb, pand) X(0xdc, paddusb) X(0xdd, paddusw) X(0xde, pmaxub) \
        X(0xdf, pandn) X(0xe0, pavgb) X(0xe3, pavgw) X(0xe4, pmulhuw) X(0xe5, pmulhw) \
        X(0xe8, psubsb) X(0xe9, psubsw) X(0xea, pminsw) X(0xeb, por) X(0xec, paddsb) \
        X(0xed, paddsw) X(0xee, pmaxsw) X(0xef, pxor) X(0xf4, pmuludq) X(0xf5, pmaddwd) \
        X(0xf6, psadbw) X(0xf8, psubb) X(0xf9, psubw) X(0xfa, psubd) X(0xfb, psubq) \
        X(0xfc, paddb) X(0xfd, paddw) X(0xfe, paddd)
#define VI_XMM(X) X(0x6c, punpcklqdq) X(0x6d, punpckhqdq)
#define VI_DECL4(op, n) extern void gadget_amd64_vi_##n##_xr(void), gadget_amd64_vi_##n##_xm(void), \
        gadget_amd64_vi_##n##_mr(void), gadget_amd64_vi_##n##_mm(void);
#define VI_DECL2(op, n) extern void gadget_amd64_vi_##n##_xr(void), gadget_amd64_vi_##n##_xm(void);
        VI_BOTH(VI_DECL4) VI_XMM(VI_DECL2)
#define VI_ROW4(op, n) {op, {gadget_amd64_vi_##n##_xr, gadget_amd64_vi_##n##_xm, \
        gadget_amd64_vi_##n##_mr, gadget_amd64_vi_##n##_mm}},
#define VI_ROW2(op, n) {op, {gadget_amd64_vi_##n##_xr, gadget_amd64_vi_##n##_xm, NULL, NULL}},
        static const struct { uint8_t op2; void (*g[4])(void); } vi[] = { VI_BOTH(VI_ROW4) VI_XMM(VI_ROW2) };
#undef VI_BOTH
#undef VI_XMM
#undef VI_DECL4
#undef VI_DECL2
#undef VI_ROW4
#undef VI_ROW2
        bool xmm = insn.operand_size_prefix, reg = amd64_modrm_mod(insn.modrm) == 3;
        void (*g)(void) = NULL;
        for (unsigned i = 0; i < sizeof(vi) / sizeof(vi[0]); i++)
            if (vi[i].op2 == insn.op2)
                g = vi[i].g[(xmm ? 0 : 2) + (reg ? 0 : 1)];
        if (g != NULL) {
            if (reg) {
                unsigned dst = amd64_modrm_reg(insn.modrm), src = amd64_modrm_rm(insn.modrm);
                if (xmm) {
                    dst |= insn.rex.r ? 8 : 0;
                    src |= insn.rex.b ? 8 : 0;
                }
                if (!gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip)) {
                    state->amd64_ip = state->amd64_orig_ip;
                    state->amd64_fallback_to_interp = true;
                    return false;
                }
                state->amd64_ip = next_ip;
                amd64_jit_debug("vi-reg ip=%llx op2=%02x xmm=%d src=%u dst=%u next=%llx",
                        (unsigned long long) insn.start_ip, insn.op2, xmm, src, dst,
                        (unsigned long long) next_ip);
                gen(state, (unsigned long) g);
                gen(state, (unsigned long) src | ((unsigned long) dst << 4));
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
            unsigned long meta, disp;
            if (!gen_amd64_decode_mem_meta(state, tlb, &insn, xmm ? 128 : 64, &meta, &disp, &next_ip)) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            state->amd64_ip = next_ip;
            amd64_jit_debug("vi-mem ip=%llx op2=%02x xmm=%d next=%llx",
                    (unsigned long long) insn.start_ip, insn.op2, xmm, (unsigned long long) next_ip);
            gen_amd64_flush_reg_cache(state);
            gen_amd64_flush_rip(state);
            gen(state, (unsigned long) g);
            gen(state, meta);
            gen(state, disp);
            gen(state, (unsigned long) next_ip);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
    }

    // ---- shuffles: shufps (0F C6), shufpd (66 0F C6), pshufd (66 0F 70), pshuflw
    // (F2 0F 70), pshufhw (F3 0F 70). The imm8 becomes a 16-byte tbl index vector
    // here, at compile time: tbl2 indexes {dst, src} (0-31), tbl1 the source alone.
    if (!insn.address_size_prefix && insn.two_byte_opcode && insn.has_modrm &&
            !insn.lock_prefix &&
            ((insn.op2 == 0xc6 && insn.rep_mode == amd64_jit_rep_none) ||
             (insn.op2 == 0x70 && (insn.operand_size_prefix ? insn.rep_mode == amd64_jit_rep_none
                                                            : insn.rep_mode != amd64_jit_rep_none)))) {
        // kind: 0 shufps, 1 shufpd, 2 pshufd, 3 pshuflw, 4 pshufhw
        int kind = insn.op2 == 0xc6 ? (insn.operand_size_prefix ? 1 : 0)
                 : (insn.operand_size_prefix ? 2 : (insn.rep_mode == amd64_jit_repnz ? 3 : 4));
        bool two_src = kind <= 1;
        bool is_mem = amd64_modrm_mod(insn.modrm) != 3;
        unsigned reg_id = amd64_modrm_reg(insn.modrm) | (insn.rex.r ? 8 : 0);
        unsigned rm_id = amd64_modrm_rm(insn.modrm) | (insn.rex.b ? 8 : 0);
        unsigned long meta = 0, disp = 0;
        if (is_mem) {
            if (!gen_amd64_decode_mem_meta(state, tlb, &insn, 128, &meta, &disp, &next_ip)) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
        } else if (insn.seg_prefix) {
            goto amd64_bridge_step;
        } else if (!gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        uint8_t imm;
        if (!tlb_read(tlb, next_ip, &imm, sizeof(imm))) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        next_ip += sizeof(imm);
        unsigned long lo, hi;
        x86_shuffle_index(kind, imm, &lo, &hi);
        state->amd64_ip = next_ip;
        amd64_jit_debug("v-shuf kind=%d ip=%llx imm=%02x mem=%d src=%u dst=%u next=%llx",
                kind, (unsigned long long) insn.start_ip, imm, is_mem, rm_id, reg_id,
                (unsigned long long) next_ip);
        extern void gadget_amd64_v_tbl2_reg(void), gadget_amd64_v_tbl2_mem(void),
                gadget_amd64_v_tbl1_reg(void), gadget_amd64_v_tbl1_mem(void);
        if (is_mem) {
            gen_amd64_flush_reg_cache(state);
            gen_amd64_flush_rip(state);
            gen(state, (unsigned long) (two_src ? gadget_amd64_v_tbl2_mem : gadget_amd64_v_tbl1_mem));
            gen(state, meta);
            gen(state, disp);
            gen(state, (unsigned long) next_ip);
        } else {
            gen(state, (unsigned long) (two_src ? gadget_amd64_v_tbl2_reg : gadget_amd64_v_tbl1_reg));
            gen(state, (unsigned long) (rm_id | (reg_id << 4)));
        }
        gen(state, lo);
        gen(state, hi);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    // ---- pextrw r32, xmm, imm8 (66 0F C5, mod==3) / pinsrw xmm, r32|m16, imm8 (66 0F C4).
    if (!insn.address_size_prefix && insn.two_byte_opcode && insn.has_modrm &&
            !insn.lock_prefix && insn.operand_size_prefix && insn.rep_mode == amd64_jit_rep_none &&
            (insn.op2 == 0xc5 || insn.op2 == 0xc4) &&
            (insn.op2 == 0xc4 || amd64_modrm_mod(insn.modrm) == 3)) {
        bool is_mem = amd64_modrm_mod(insn.modrm) != 3;
        unsigned reg_id = amd64_modrm_reg(insn.modrm) | (insn.rex.r ? 8 : 0);
        unsigned rm_id = amd64_modrm_rm(insn.modrm) | (insn.rex.b ? 8 : 0);
        unsigned long meta = 0, disp = 0;
        if (is_mem) {
            if (!gen_amd64_decode_mem_meta(state, tlb, &insn, 16, &meta, &disp, &next_ip)) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
        } else if (insn.seg_prefix) {
            goto amd64_bridge_step;
        } else if (!gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        uint8_t imm;
        if (!tlb_read(tlb, next_ip, &imm, sizeof(imm))) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        next_ip += sizeof(imm);
        unsigned lane = imm & 7;
        state->amd64_ip = next_ip;
        amd64_jit_debug("v-pextr/insrw op2=%02x ip=%llx lane=%u mem=%d rm=%u reg=%u next=%llx",
                insn.op2, (unsigned long long) insn.start_ip, lane, is_mem, rm_id, reg_id,
                (unsigned long long) next_ip);
        extern void gadget_amd64_v_pextrw(void), gadget_amd64_v_pinsrw_reg(void), gadget_amd64_v_pinsrw_mem(void);
        gen_amd64_flush_reg_cache(state);
        if (is_mem) {
            gen_amd64_flush_rip(state);
            gen(state, (unsigned long) gadget_amd64_v_pinsrw_mem);
            gen(state, meta);
            gen(state, disp);
            gen(state, (unsigned long) next_ip);
            gen(state, (unsigned long) lane);
        } else if (insn.op2 == 0xc5) {
            gen(state, (unsigned long) gadget_amd64_v_pextrw);
            gen(state, (unsigned long) (rm_id | (reg_id << 4) | (lane << 8)));
        } else {
            gen(state, (unsigned long) gadget_amd64_v_pinsrw_reg);
            gen(state, (unsigned long) (rm_id | (reg_id << 4) | (lane << 8)));
        }
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    // ---- movhlps (0F 12, mod==3): dst.low = src.high; movlhps (0F 16, mod==3): dst.high = src.low.
    if (!insn.address_size_prefix && insn.two_byte_opcode && insn.has_modrm &&
            !insn.lock_prefix && !insn.seg_prefix && !insn.operand_size_prefix &&
            insn.rep_mode == amd64_jit_rep_none && amd64_modrm_mod(insn.modrm) == 3 &&
            (insn.op2 == 0x12 || insn.op2 == 0x16)) {
        unsigned reg_id = amd64_modrm_reg(insn.modrm) | (insn.rex.r ? 8 : 0);
        unsigned rm_id = amd64_modrm_rm(insn.modrm) | (insn.rex.b ? 8 : 0);
        if (!gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        state->amd64_ip = next_ip;
        amd64_jit_debug("v-movhlps/lhps op2=%02x ip=%llx src=%u dst=%u next=%llx", insn.op2,
                (unsigned long long) insn.start_ip, rm_id, reg_id, (unsigned long long) next_ip);
        extern void gadget_amd64_v_movhlps_reg(void), gadget_amd64_v_movlhps_reg(void);
        gen(state, (unsigned long) (insn.op2 == 0x12 ? gadget_amd64_v_movhlps_reg : gadget_amd64_v_movlhps_reg));
        gen(state, (unsigned long) (rm_id | (reg_id << 4)));
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    // 66 0F D7 pmovmskb r32, xmm, mod==3: pack the 16 byte-MSBs of xmm[rm] into a
    // 16-bit mask in GPR[reg] (zero-extended). Writes a GPR -> flush the reg cache.
    // This + pcmpeqb is the core of glibc's SSE2 strlen/memchr. (No mem form exists.)
    if (!insn.address_size_prefix && insn.two_byte_opcode && insn.has_modrm &&
            !insn.seg_prefix && !insn.lock_prefix &&
            amd64_modrm_mod(insn.modrm) == 3 &&
            insn.operand_size_prefix && insn.rep_mode == amd64_jit_rep_none &&
            insn.op2 == 0xd7) {
        extern void gadget_amd64_v_pmovmskb_reg(void);
        unsigned reg_id = amd64_modrm_reg(insn.modrm) | (insn.rex.r ? 8 : 0);
        unsigned rm_id = amd64_modrm_rm(insn.modrm) | (insn.rex.b ? 8 : 0);
        if (!gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        state->amd64_ip = next_ip;
        amd64_jit_debug("v-pmovmskb ip=%llx xmm=%u gpr=%u next=%llx",
                (unsigned long long) insn.start_ip, rm_id, reg_id,
                (unsigned long long) next_ip);
        gen_amd64_sync_for_dst(state, reg_id);
        gen(state, (unsigned long) gadget_amd64_v_pmovmskb_reg);
        gen(state, (unsigned long) (rm_id | (reg_id << 4)));
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    // The packed shifts, XMM (66) and MMX: by an imm8 (0F 71-73), by a register
    // or memory count (D1-D3, E1-E2, F1-F3), PSRLDQ/PSLLDQ: math.S amd64_vsh_*.
    if (!insn.address_size_prefix && !insn.lock_prefix && insn.rep_mode == amd64_jit_rep_none &&
            insn.two_byte_opcode && insn.has_modrm &&
            ((insn.op2 >= 0x71 && insn.op2 <= 0x73) || (insn.op2 >= 0xd1 && insn.op2 <= 0xd3) ||
             insn.op2 == 0xe1 || insn.op2 == 0xe2 || (insn.op2 >= 0xf1 && insn.op2 <= 0xf3))) {
#define VSH(X) X(psrlw) X(psrld) X(psrlq) X(psraw) X(psrad) X(psllw) X(pslld) X(psllq)
#define VSH_DECL(n) extern void gadget_amd64_vsh_##n##_xi(void), gadget_amd64_vsh_##n##_xr(void), \
        gadget_amd64_vsh_##n##_xm(void), gadget_amd64_vsh_##n##_mi(void), \
        gadget_amd64_vsh_##n##_mr(void), gadget_amd64_vsh_##n##_mm(void);
#define VSH_ROW(n) {gadget_amd64_vsh_##n##_xi, gadget_amd64_vsh_##n##_xr, gadget_amd64_vsh_##n##_xm, \
        gadget_amd64_vsh_##n##_mi, gadget_amd64_vsh_##n##_mr, gadget_amd64_vsh_##n##_mm},
        VSH(VSH_DECL)
        extern void gadget_amd64_vsh_psrldq_xi(void), gadget_amd64_vsh_pslldq_xi(void);
        // rows: psrlw psrld psrlq psraw psrad psllw pslld psllq
        static void (* const vsh[8][6])(void) = { VSH(VSH_ROW) };
#undef VSH
#undef VSH_DECL
#undef VSH_ROW
        bool xmm = insn.operand_size_prefix, reg = amd64_modrm_mod(insn.modrm) == 3;
        int row = -1;
        void (*g)(void) = NULL;
        if (insn.op2 <= 0x73) {
            static const signed char by_reg[3][8] = {
                {-1, -1, 0, -1, 3, -1, 5, -1},       // 71: psrlw psraw psllw
                {-1, -1, 1, -1, 4, -1, 6, -1},       // 72: psrld psrad pslld
                {-1, -1, 2, -2, -1, -1, 7, -3},      // 73: psrlq psrldq psllq pslldq
            };
            row = reg ? by_reg[insn.op2 - 0x71][amd64_modrm_reg(insn.modrm)] : -1;
            if (row == -2 || row == -3)
                g = xmm ? (row == -2 ? gadget_amd64_vsh_psrldq_xi : gadget_amd64_vsh_pslldq_xi) : NULL;
            else if (row >= 0)
                g = vsh[row][xmm ? 0 : 3];
            if (g == NULL) {                         // #UD
                state->amd64_ip = state->amd64_orig_ip;
                gen_amd64_flush_reg_cache(state);
                gen_amd64_flush_rip(state);
                gen_amd64_raise_gadget(state, INT_UNDEFINED, (unsigned long) state->amd64_orig_ip);
                gen_exit(state);
                return false;
            }
            uint8_t imm;
            if (!gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip) ||
                    !tlb_read(tlb, next_ip, &imm, sizeof(imm))) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            next_ip += sizeof(imm);
            unsigned dst = amd64_modrm_rm(insn.modrm) | (xmm && insn.rex.b ? 8 : 0);
            state->amd64_ip = next_ip;
            amd64_jit_debug("vsh-imm ip=%llx op2=%02x xmm=%d dst=%u imm=%u next=%llx",
                    (unsigned long long) insn.start_ip, insn.op2, xmm, dst, imm,
                    (unsigned long long) next_ip);
            gen(state, (unsigned long) g);
            gen(state, (unsigned long) dst | ((unsigned long) imm << 8));
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        row = insn.op2 == 0xd1 ? 0 : insn.op2 == 0xd2 ? 1 : insn.op2 == 0xd3 ? 2 : insn.op2 == 0xe1 ? 3
            : insn.op2 == 0xe2 ? 4 : insn.op2 == 0xf1 ? 5 : insn.op2 == 0xf2 ? 6 : 7;
        g = vsh[row][(xmm ? 0 : 3) + (reg ? 1 : 2)];
        if (reg) {
            unsigned dst = amd64_modrm_reg(insn.modrm), src = amd64_modrm_rm(insn.modrm);
            if (xmm) {
                dst |= insn.rex.r ? 8 : 0;
                src |= insn.rex.b ? 8 : 0;
            }
            if (!gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip)) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            state->amd64_ip = next_ip;
            gen(state, (unsigned long) g);
            gen(state, (unsigned long) src | ((unsigned long) dst << 4));
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        unsigned long meta, disp;
        if (!gen_amd64_decode_mem_meta(state, tlb, &insn, xmm ? 128 : 64, &meta, &disp, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        state->amd64_ip = next_ip;
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        gen(state, (unsigned long) g);
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }


    // 0F 70 pshufd (66) / pshufhw (F3) / pshuflw (F2) xmm, xmm/m128, imm8: the
    // shuffle imm is a compile-time constant, so bake the equivalent 16-byte tbl
    // index mask into the code stream and use the generic tbl gadgets. pshuflw
    // and pshufhw shuffle one 64-bit half and copy the other through (identity
    // indices). MMX pshufw (no prefix) keeps bridging.
    if (!insn.address_size_prefix && insn.two_byte_opcode && insn.has_modrm &&
            !insn.seg_prefix && !insn.lock_prefix &&
            insn.op2 == 0x70 &&
            (insn.operand_size_prefix
                 ? insn.rep_mode == amd64_jit_rep_none
                 : insn.rep_mode != amd64_jit_rep_none)) {
        unsigned reg_id = amd64_modrm_reg(insn.modrm) | (insn.rex.r ? 8 : 0);
        bool is_mem = amd64_modrm_mod(insn.modrm) != 3;
        unsigned long meta = 0, disp = 0;
        unsigned rm_id = 0;
        if (is_mem) {
            if (!gen_amd64_decode_mem_meta(state, tlb, &insn, 128, &meta, &disp, &next_ip)) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
        } else {
            rm_id = amd64_modrm_rm(insn.modrm) | (insn.rex.b ? 8 : 0);
            if (!gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip)) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
        }
        uint8_t imm8;
        if (!tlb_read(tlb, next_ip, &imm8, sizeof(imm8))) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        next_ip += sizeof(uint8_t);
        state->amd64_ip = next_ip;
        uint8_t mask[16];
        if (insn.operand_size_prefix) { // pshufd: four 32-bit lanes
            for (int i = 0; i < 4; i++) {
                unsigned sel = (imm8 >> (2 * i)) & 3;
                for (int b = 0; b < 4; b++)
                    mask[4 * i + b] = (uint8_t) (4 * sel + b);
            }
        } else if (insn.rep_mode == amd64_jit_repz) { // pshufhw: high 4 words
            for (int i = 0; i < 8; i++)
                mask[i] = (uint8_t) i;
            for (int i = 0; i < 4; i++) {
                unsigned sel = (imm8 >> (2 * i)) & 3;
                mask[8 + 2 * i] = (uint8_t) (8 + 2 * sel);
                mask[8 + 2 * i + 1] = (uint8_t) (8 + 2 * sel + 1);
            }
        } else { // pshuflw (F2): low 4 words
            for (int i = 0; i < 4; i++) {
                unsigned sel = (imm8 >> (2 * i)) & 3;
                mask[2 * i] = (uint8_t) (2 * sel);
                mask[2 * i + 1] = (uint8_t) (2 * sel + 1);
            }
            for (int i = 8; i < 16; i++)
                mask[i] = (uint8_t) i;
        }
        unsigned long mask_lo, mask_hi;
        memcpy(&mask_lo, mask, 8);
        memcpy(&mask_hi, mask + 8, 8);
        amd64_jit_debug("v-pshuf ip=%llx form=%s dst=%u imm=%u mem=%d next=%llx",
                (unsigned long long) insn.start_ip,
                insn.operand_size_prefix ? "d" : (insn.rep_mode == amd64_jit_repz ? "hw" : "lw"),
                reg_id, imm8, is_mem, (unsigned long long) next_ip);
        if (is_mem) {
            gen_amd64_flush_reg_cache(state);
            gen_amd64_flush_rip(state);
            extern void gadget_amd64_v_tbl_mem(void);
            gen(state, (unsigned long) gadget_amd64_v_tbl_mem);
            gen(state, meta);
            gen(state, disp);
            gen(state, (unsigned long) next_ip);
            gen(state, mask_lo);
            gen(state, mask_hi);
        } else {
            extern void gadget_amd64_v_tbl_reg(void);
            gen(state, (unsigned long) gadget_amd64_v_tbl_reg);
            gen(state, (unsigned long) (rm_id | (reg_id << 4)));
            gen(state, mask_lo);
            gen(state, mask_hi);
        }
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    // MOVNTI (0F C3 /r, memory only): a plain 32- or 64-bit (REX.W) store of
    // a general register, the non-temporal hint aside -- the mov-store gadget.
    // It was SIGILL. 66 and F2/F3 forms are #UD and are left to the bridge.
    if (!insn.address_size_prefix && insn.two_byte_opcode && insn.has_modrm &&
            !insn.lock_prefix && !insn.operand_size_prefix &&
            insn.rep_mode == amd64_jit_rep_none &&
            amd64_modrm_mod(insn.modrm) != 3 && insn.op2 == 0xc3) {
        unsigned size = insn.rex.w ? 64 : 32;
        unsigned long meta, disp;
        if (!gen_amd64_decode_mem_meta(state, tlb, &insn, size, &meta, &disp, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        state->amd64_ip = next_ip;
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_mov_store32(void), gadget_amd64_mov_store64(void);
        gen(state, (unsigned long) (size == 64 ? gadget_amd64_mov_store64 : gadget_amd64_mov_store32));
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

#endif

    // MMX moves and the MMX odds and ends (no prefix), MOVQ2DQ/MOVDQ2Q (F3/F2
    // 0F D6), MOVNTDQ (66 0F E7), MASKMOVQ/MASKMOVDQU: math.S amd64_mmx_*.
    if ((!insn.address_size_prefix || insn.op2 == 0xf7) && !insn.lock_prefix && insn.two_byte_opcode && insn.has_modrm &&
            (insn.op2 == 0x6e || insn.op2 == 0x6f || insn.op2 == 0x7e || insn.op2 == 0x7f ||
             insn.op2 == 0x70 || insn.op2 == 0xc4 || insn.op2 == 0xc5 || insn.op2 == 0xd6 ||
             insn.op2 == 0xd7 || insn.op2 == 0xe7 || insn.op2 == 0xf7)) {
        bool none = !insn.operand_size_prefix && insn.rep_mode == amd64_jit_rep_none;
        bool p66 = insn.operand_size_prefix && insn.rep_mode == amd64_jit_rep_none;
        bool reg = amd64_modrm_mod(insn.modrm) == 3;
        unsigned r = amd64_modrm_reg(insn.modrm), m = amd64_modrm_rm(insn.modrm);
        unsigned gpr_r = r | (insn.rex.r ? 8 : 0), gpr_m = m | (insn.rex.b ? 8 : 0);
        extern void gadget_amd64_mmx_mov_rr(void), gadget_amd64_mmx_load32(void),
                gadget_amd64_mmx_load64(void), gadget_amd64_mmx_store32(void),
                gadget_amd64_mmx_store64(void), gadget_amd64_mmx_from_gpr(void),
                gadget_amd64_mmx_to_gpr(void), gadget_amd64_mmx_movq2dq(void),
                gadget_amd64_mmx_movdq2q(void), gadget_amd64_mmx_pmovmskb(void),
                gadget_amd64_mmx_pextrw(void), gadget_amd64_mmx_pinsrw_reg(void),
                gadget_amd64_mmx_pinsrw_mem(void), gadget_amd64_mmx_pshufw_reg(void),
                gadget_amd64_mmx_pshufw_mem(void), gadget_amd64_maskmovq(void),
                gadget_amd64_maskmovdqu(void), gadget_amd64_v_store128_mem(void);
        void (*g)(void) = NULL;
        unsigned long packed = 0;
        int gpr = 0;            // 1: the gadget reads a GPR, 2: it writes one, 3: it reads RDI and may fault
        bool has_imm = false;
        if (none && reg && insn.op2 == 0x6f) { g = gadget_amd64_mmx_mov_rr; packed = m | (r << 4); }
        else if (none && reg && insn.op2 == 0x7f) { g = gadget_amd64_mmx_mov_rr; packed = r | (m << 4); }
        else if (none && !reg && insn.op2 == 0x6f) g = gadget_amd64_mmx_load64;
        else if (none && !reg && (insn.op2 == 0x7f || insn.op2 == 0xe7)) g = gadget_amd64_mmx_store64;
        else if (p66 && !reg && insn.op2 == 0xe7) g = gadget_amd64_v_store128_mem;   // MOVNTDQ
        else if (none && insn.op2 == 0x6e) {
            if (reg) { g = gadget_amd64_mmx_from_gpr; packed = gpr_m | ((r & 7) << 4) | (insn.rex.w ? 1ul << 8 : 0); gpr = 1; }
            else g = insn.rex.w ? gadget_amd64_mmx_load64 : gadget_amd64_mmx_load32;
        } else if (none && insn.op2 == 0x7e) {
            if (reg) { g = gadget_amd64_mmx_to_gpr; packed = (r & 7) | (gpr_m << 4) | (insn.rex.w ? 1ul << 8 : 0); gpr = 2; }
            else g = insn.rex.w ? gadget_amd64_mmx_store64 : gadget_amd64_mmx_store32;
        } else if (reg && !insn.operand_size_prefix && insn.rep_mode == amd64_jit_repz && insn.op2 == 0xd6) {
            g = gadget_amd64_mmx_movq2dq; packed = (m & 7) | (gpr_r << 4);            // xmm dst takes REX.R
        } else if (reg && !insn.operand_size_prefix && insn.rep_mode == amd64_jit_repnz && insn.op2 == 0xd6) {
            g = gadget_amd64_mmx_movdq2q; packed = gpr_m | ((r & 7) << 4);            // xmm src takes REX.B
        } else if (none && reg && insn.op2 == 0xd7) {
            g = gadget_amd64_mmx_pmovmskb; packed = (m & 7) | (gpr_r << 4); gpr = 2;
        } else if (none && reg && insn.op2 == 0xc5) {
            g = gadget_amd64_mmx_pextrw; packed = (m & 7) | (gpr_r << 4); gpr = 2; has_imm = true;
        } else if (none && insn.op2 == 0xc4) {
            has_imm = true;
            if (reg) { g = gadget_amd64_mmx_pinsrw_reg; packed = gpr_m | ((r & 7) << 4); gpr = 1; }
            else g = gadget_amd64_mmx_pinsrw_mem;
        } else if (none && insn.op2 == 0x70) {
            has_imm = true;
            if (reg) { g = gadget_amd64_mmx_pshufw_reg; packed = (m & 7) | ((r & 7) << 4); }
            else g = gadget_amd64_mmx_pshufw_mem;
        } else if (reg && insn.op2 == 0xf7 && (none || p66)) {
            g = none ? gadget_amd64_maskmovq : gadget_amd64_maskmovdqu;
            packed = none ? (r | (m << 4)) : (gpr_r | (gpr_m << 4));
            packed |= (insn.address_size_prefix ? 1ul << 8 : 0) |              // [edi], FS/GS
                    (insn.seg_prefix == AMD64_SEG_FS ? 1ul << 9 : 0) | (insn.seg_prefix == AMD64_SEG_GS ? 1ul << 10 : 0);
            gpr = 3;
        }
        if (g != NULL) {
            unsigned long meta = 0, disp = 0;
            if (reg ? !gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip)
                    : !gen_amd64_decode_mem_meta(state, tlb, &insn, insn.op2 == 0xe7 && p66 ? 128 : 64,
                                                 &meta, &disp, &next_ip)) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            uint8_t imm = 0;
            if (has_imm) {
                if (!tlb_read(tlb, next_ip, &imm, sizeof(imm))) {
                    state->amd64_ip = state->amd64_orig_ip;
                    state->amd64_fallback_to_interp = true;
                    return false;
                }
                next_ip += sizeof(imm);
            }
            state->amd64_ip = next_ip;
            amd64_jit_debug("mmx ip=%llx op2=%02x rep=%d p66=%d reg=%d packed=%lx imm=%u next=%llx",
                    (unsigned long long) insn.start_ip, insn.op2, (int) insn.rep_mode,
                    insn.operand_size_prefix, reg, packed, imm, (unsigned long long) next_ip);
            if (reg) {
                if (gpr == 1)
                    gen_amd64_writeback_reg_cache(state);
                else if (gpr >= 2)
                    gen_amd64_flush_reg_cache(state);
                if (gpr == 3)
                    gen_amd64_flush_rip(state);
                if (insn.op2 == 0xc4 || insn.op2 == 0xc5)
                    packed |= (unsigned long) (imm & 3) << 8;
                else if (insn.op2 == 0x70)
                    packed |= (unsigned long) imm << 8;
                gen(state, (unsigned long) g);
                gen(state, packed);
            } else {
                gen_amd64_writeback_reg_cache(state);
                gen_amd64_flush_rip(state);
                gen(state, (unsigned long) g);
                gen(state, meta);
                gen(state, disp);
                gen(state, (unsigned long) next_ip);
                if (has_imm)
                    gen(state, (unsigned long) (insn.op2 == 0xc4 ? (imm & 3) : imm));
            }
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
    }
    // Every valid SSE/MMX shape of these is a gadget arm above; what reaches
    // here is an encoding x86 does not have (F2/F3 on an integer op, a register
    // form of a memory-only op, ...): #UD, as on hardware -- checked form by
    // form against an AMD Ryzen (tests/manual/x86/amd64_sse_ud.c). 0F FF is UD0.
    if (insn.two_byte_opcode &&
            (insn.op2 == 0xff ||
             (insn.has_modrm && !insn.address_size_prefix &&
              ((insn.op2 >= 0x10 && insn.op2 <= 0x17) || (insn.op2 >= 0x28 && insn.op2 <= 0x2f) ||
               (insn.op2 >= 0x50 && insn.op2 <= 0x76) || (insn.op2 >= 0x7c && insn.op2 <= 0x7f) ||
               insn.op2 == 0xc2 || (insn.op2 >= 0xc4 && insn.op2 <= 0xc6) ||
               (insn.op2 >= 0xd0 && insn.op2 <= 0xfe))))) {
        state->amd64_ip = state->amd64_orig_ip;
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        gen_amd64_raise_gadget(state, INT_UNDEFINED, (unsigned long) state->amd64_orig_ip);
        gen_exit(state);
        return false;
    }

#if defined(__aarch64__)
    // Native TEST byte [mem], imm8 (0xf6 /0), mod!=3 -- the #2 byte bridge in cc1
    // (testb $imm,mem). AND for flags, no store, 8-bit logic flag rule. Placed before
    // the grp3-test clause so it intercepts the memory case (which otherwise bridges).
    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            !insn.seg_prefix && !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.has_modrm &&
            amd64_modrm_mod(insn.modrm) != 3 &&
            insn.opcode == 0xf6 && amd64_modrm_reg(insn.modrm) == 0) {
        unsigned long meta, disp;
        if (!gen_amd64_decode_mem_meta(state, tlb, &insn, 8, &meta, &disp, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        uint8_t imm8;
        if (!tlb_read(tlb, next_ip, &imm8, sizeof(imm8))) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        long imm = imm8;
        next_ip += sizeof(imm8);
        state->amd64_ip = next_ip;
        amd64_jit_debug("byte-test-imm-mem ip=%llx imm=%lx meta=%lx disp=%lx next=%llx",
                (unsigned long long) insn.start_ip, (unsigned long) imm,
                meta, disp, (unsigned long long) next_ip);
        if (gen_amd64_byte_imm_mem(state, &insn, meta, disp, next_ip, 1, imm)) {
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        gen_amd64_writeback_reg_cache(state);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_byte_test_imm_mem(void);
        gen(state, (unsigned long) gadget_amd64_byte_test_imm_mem);
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen(state, (unsigned long) imm);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }
#endif

    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.has_modrm &&
            (insn.opcode == 0xf6 || insn.opcode == 0xf7) &&
            amd64_modrm_reg(insn.modrm) == 0) {
        size_t imm_size;
        unsigned size = insn.opcode == 0xf6
            ? 8
            : (insn.rex.w ? 64 : (insn.operand_size_prefix ? 16 : 32));
        if (!gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        imm_size = insn.opcode == 0xf6
            ? sizeof(uint8_t)
            : (insn.operand_size_prefix ? sizeof(uint16_t) : sizeof(uint32_t));
        next_ip += imm_size;
        if (insn.lock_prefix)
            return gen_amd64_ud(state);
        if (amd64_modrm_mod(insn.modrm) == 3) {
            unsigned rm_raw = amd64_modrm_rm(insn.modrm);
            unsigned rm_id = rm_raw | (insn.rex.b ? 8 : 0);
            unsigned long value;
            guest_addr_t imm_ip = state->amd64_ip + 1;
            if (size == 8) {
                uint8_t imm8;
                if (!tlb_read(tlb, imm_ip, &imm8, sizeof(imm8))) {
                    state->amd64_ip = state->amd64_orig_ip;
                    state->amd64_fallback_to_interp = true;
                    return false;
                }
                value = imm8;
            } else if (size == 16) {
                uint16_t imm16;
                if (!tlb_read(tlb, imm_ip, &imm16, sizeof(imm16))) {
                    state->amd64_ip = state->amd64_orig_ip;
                    state->amd64_fallback_to_interp = true;
                    return false;
                }
                value = imm16;
            } else {
                int32_t imm32;
                if (!tlb_read(tlb, imm_ip, &imm32, sizeof(imm32))) {
                    state->amd64_ip = state->amd64_orig_ip;
                    state->amd64_fallback_to_interp = true;
                    return false;
                }
                value = insn.rex.w
                    ? (unsigned long) (qword_t) (sqword_t) imm32
                    : (unsigned long) (uint32_t) imm32;
            }
            if (!(size == 8 && !insn.rex.present && rm_raw >= 4)) {
                state->amd64_ip = next_ip;
                amd64_jit_debug("grp3-test-reg-imm-direct ip=%llx rm=%u size=%u value=%llx next=%llx",
                        (unsigned long long) insn.start_ip,
                        rm_id,
                        size,
                        (unsigned long long) value,
                        (unsigned long long) next_ip);
#if defined(__aarch64__)
                if (size != 16 && (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_ARITHR)) {
                    gen_amd64_test_imm(state, rm_id, size, value);
                    gen_amd64_defer_rip(state, next_ip);
                    return true;
                }
                if (amd64_jit_low8_reg(rm_id)) {
                    extern void gadget_amd64_cached_test_reg_imm(void);
                    gen_amd64_ensure_reg_cache(state);
                    gen(state, (unsigned long) gadget_amd64_cached_test_reg_imm);
                    gen(state, rm_id | ((unsigned long) size << 4));
                    gen(state, value);
                    gen_amd64_defer_rip(state, next_ip);
                    return true;
                }
#endif
                gen_amd64_flush_reg_cache(state);
                extern void gadget_amd64_test_reg_imm(void);
                gen(state, (unsigned long) gadget_amd64_test_reg_imm);
                gen(state, rm_id | ((unsigned long) size << 4));
                gen(state, value);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
#if defined(__aarch64__)
            // The case excluded above: high-byte AH/CH/DH/BH TEST r/m8, imm8 (size==8,
            // !rex, rm_raw>=4). Cache-aware byte gadget reads bits 8-15 of the base reg.
            state->amd64_ip = next_ip;
            unsigned byte_id = rm_raw - 4;
            amd64_jit_debug("byte-test-imm-hi-direct ip=%llx rm=%u value=%llx next=%llx",
                    (unsigned long long) insn.start_ip, byte_id,
                    (unsigned long long) value, (unsigned long long) next_ip);
            extern void gadget_amd64_byte_test_imm_reg(void);
            gen_amd64_ensure_reg_cache(state);
            gen(state, (unsigned long) gadget_amd64_byte_test_imm_reg);
            gen(state, (unsigned long) byte_id | (1ul << 4));
            gen(state, value);
            gen_amd64_defer_rip(state, next_ip);
            return true;
#endif
        }
#if defined(__aarch64__)
        // Native TEST [mem], imm (0xf6 /0 byte, 0xf7 /0 16/32/64), mod!=3, no LOCK:
        // flags only, read path. The immediate follows the addressing bytes. This
        // sits ABOVE the arm's `state->amd64_ip = next_ip`: decode_mem_meta parses
        // from amd64_ip + 1, which must still be the opcode here.
        if (!insn.lock_prefix && amd64_modrm_mod(insn.modrm) != 3) {
            unsigned long meta, disp;
            guest_addr_t mem_next;
            if (!gen_amd64_decode_mem_meta(state, tlb, &insn, size, &meta, &disp, &mem_next)) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            unsigned long value;
            if (size == 8) {
                uint8_t i;
                if (!tlb_read(tlb, mem_next, &i, sizeof(i))) {
                    state->amd64_ip = state->amd64_orig_ip;
                    state->amd64_fallback_to_interp = true;
                    return false;
                }
                value = i;
                mem_next += sizeof(i);
            } else if (size == 16) {
                uint16_t i;
                if (!tlb_read(tlb, mem_next, &i, sizeof(i))) {
                    state->amd64_ip = state->amd64_orig_ip;
                    state->amd64_fallback_to_interp = true;
                    return false;
                }
                value = i;
                mem_next += sizeof(i);
            } else {
                int32_t i;
                if (!tlb_read(tlb, mem_next, &i, sizeof(i))) {
                    state->amd64_ip = state->amd64_orig_ip;
                    state->amd64_fallback_to_interp = true;
                    return false;
                }
                value = insn.rex.w ? (unsigned long) (qword_t) (sqword_t) i
                                   : (unsigned long) (uint32_t) i;
                mem_next += sizeof(i);
            }
            next_ip = mem_next;
            state->amd64_ip = next_ip;
            amd64_jit_debug("test-mem-imm ip=%llx size=%u value=%llx next=%llx",
                    (unsigned long long) insn.start_ip, size, (unsigned long long) value,
                    (unsigned long long) next_ip);
            gen_amd64_writeback_reg_cache(state);
            gen_amd64_flush_rip(state);
            extern void gadget_amd64_test_mem_imm8(void), gadget_amd64_test_mem_imm16(void),
                    gadget_amd64_test_mem_imm32(void), gadget_amd64_test_mem_imm64(void);
            gen(state, (unsigned long) (size == 8 ? gadget_amd64_test_mem_imm8
                                      : size == 16 ? gadget_amd64_test_mem_imm16
                                      : size == 32 ? gadget_amd64_test_mem_imm32
                                                   : gadget_amd64_test_mem_imm64));
            gen(state, meta);
            gen(state, disp);
            gen(state, (unsigned long) next_ip);
            gen(state, value);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
#endif
        state->amd64_ip = state->amd64_orig_ip;   // (the arms above take every shape)
        state->amd64_fallback_to_interp = true;
        return false;
    }

    // LOCK NOT / LOCK NEG now come here too. They used to be excluded, with a
    // comment saying the grp3 helper does not parse a LOCK prefix -- so they
    // fell to amd64_bridge_step and de-JITted their whole block, which was 95%
    // of every interpreter fallback left in a full regression-suite run
    // (6800 of 7009). amd64_jit_grp3_op parses the prefix now and takes the
    // atomic path, so the block survives and the guest keeps its atomicity.
#if defined(__aarch64__)
    // TEST r/m, imm (F6 /0 ib, F7 /0 iz; /1 is the same) with a memory
    // operand, every width: amd64_alu_mem, op 8 (TEST), an immediate source.
    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.has_modrm &&
            (insn.opcode == 0xf6 || insn.opcode == 0xf7) && amd64_modrm_mod(insn.modrm) != 3 &&
            amd64_modrm_reg(insn.modrm) <= 1) {
        unsigned size = insn.opcode == 0xf6 ? 8
            : (insn.rex.w ? 64 : (insn.operand_size_prefix ? 16 : 32));
        unsigned imm_bytes = size == 8 ? 1 : size == 16 ? 2 : 4;
        int r = gen_amd64_alu_mem(state, tlb, &insn, size, 8, false, imm_bytes);
        if (r > 0)
            return true;
        if (r == 0)
            return false;
        state->amd64_ip = state->amd64_orig_ip;
        state->amd64_fallback_to_interp = true;
        return false;
    }
    // NOT/NEG (F6/F7 /2 /3), memory, every width, LOCK: the general ALU.
    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.has_modrm &&
            (insn.opcode == 0xf6 || insn.opcode == 0xf7) && amd64_modrm_mod(insn.modrm) != 3 &&
            (amd64_modrm_reg(insn.modrm) == 2 || amd64_modrm_reg(insn.modrm) == 3)) {
        unsigned size = insn.opcode == 0xf6 ? 8
            : (insn.rex.w ? 64 : (insn.operand_size_prefix ? 16 : 32));
        return gen_amd64_unary(state, tlb, &insn, size, amd64_modrm_reg(insn.modrm) == 2 ? 11 : 10, false);
    }
    // MUL/IMUL/DIV/IDIV with a memory operand (F7 /4-/7, mod != 3), 32/64:
    // gadget_amd64_muldiv_mem32/64, the register gadget's body after a load.
    // FS/GS ride in the meta word. Before the group arm, which advances
    // amd64_ip past the ModRM that gen_amd64_decode_mem_meta needs.
    if (!insn.two_byte_opcode && !insn.address_size_prefix && !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none &&
            insn.has_modrm && (insn.opcode == 0xf6 || insn.opcode == 0xf7) &&
            amd64_modrm_mod(insn.modrm) != 3 && amd64_modrm_reg(insn.modrm) >= 4) {
        unsigned size = insn.opcode == 0xf6 ? 8
            : insn.rex.w ? 64 : insn.operand_size_prefix ? 16 : 32;
        unsigned long meta, disp;
        if (!gen_amd64_decode_mem_meta(state, tlb, &insn, size, &meta, &disp, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        state->amd64_ip = next_ip;
        amd64_jit_debug("muldiv-mem ip=%llx grp=%u size=%u next=%llx",
                (unsigned long long) insn.start_ip, amd64_modrm_reg(insn.modrm), size,
                (unsigned long long) next_ip);
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_muldiv_mem8(void), gadget_amd64_muldiv_mem16(void),
                gadget_amd64_muldiv_mem32(void), gadget_amd64_muldiv_mem64(void);
        gen(state, (unsigned long) (size == 64 ? gadget_amd64_muldiv_mem64 : size == 32 ? gadget_amd64_muldiv_mem32
                : size == 16 ? gadget_amd64_muldiv_mem16 : gadget_amd64_muldiv_mem8));
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen(state, ((unsigned long) amd64_modrm_reg(insn.modrm) << 4) | (size == 64 ? (1ul << 8) : 0ul) |
                (size == 16 ? (1ul << 9) : 0ul));
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }
#endif
    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.has_modrm &&
            (insn.opcode == 0xf6 || insn.opcode == 0xf7) &&
            amd64_modrm_reg(insn.modrm) >= 2) {
        guest_addr_t modrm_ip = state->amd64_ip;
        (void) modrm_ip;
        if (!gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        state->amd64_ip = next_ip;
#if defined(__aarch64__)
        // Every native arm below is a mod==3 (register-operand) form, and LOCK
        // with a register destination is #UD. Skipping them wholesale when the
        // prefix is present keeps that decision in one place and sends the
        // instruction to the helper, which raises the #UD itself.
        if (!insn.lock_prefix) {
        // Native byte NOT (0xf6 /2) / NEG (0xf6 /3), mod==3. Cache-aware; handles AH-BH
        // and r8-r15 byte. NOT writes ~src (no flags); NEG sets sub flags (0 - src).
        if (insn.opcode == 0xf6 && !insn.seg_prefix &&
                amd64_modrm_mod(insn.modrm) == 3 &&
                (amd64_modrm_reg(insn.modrm) == 2 || amd64_modrm_reg(insn.modrm) == 3)) {
            unsigned raw_rm = amd64_modrm_rm(insn.modrm);
            unsigned grp3_rm_id = raw_rm | (insn.rex.b ? 8 : 0);
            bool is_high = !insn.rex.present && raw_rm >= 4;
            unsigned byte_id = is_high ? raw_rm - 4 : grp3_rm_id;
            bool is_neg = amd64_modrm_reg(insn.modrm) == 3;
            unsigned long bpacked = (unsigned long) byte_id |
                ((unsigned long) (is_high ? 1 : 0) << 4) |
                ((unsigned long) (is_neg ? 1 : 0) << 5);
            amd64_jit_debug("byte-grp3-direct ip=%llx neg=%u rm=%u(hi%u) next=%llx",
                    (unsigned long long) insn.start_ip, is_neg, byte_id, is_high,
                    (unsigned long long) next_ip);
            extern void gadget_amd64_byte_grp3(void);
            gen_amd64_ensure_reg_cache(state);
            gen(state, (unsigned long) gadget_amd64_byte_grp3);
            gen(state, bpacked);
            gen_amd64_mark_reg_cache_dirty(state);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        // Native 32/64-bit NOT (0xf7 /2) / NEG (0xf7 /3), mod==3 -- the wider siblings of
        // byte_grp3. Bridged before (ending the JIT block). 16-bit + memory keep bridging.
        if (insn.opcode == 0xf7 && !insn.seg_prefix &&
                amd64_modrm_mod(insn.modrm) == 3 &&
                (amd64_modrm_reg(insn.modrm) == 2 || amd64_modrm_reg(insn.modrm) == 3)) {
            unsigned size = insn.rex.w ? 64 : (insn.operand_size_prefix ? 16 : 32);
            if (size == 32 || size == 64) {
                unsigned rm_id = amd64_modrm_rm(insn.modrm) | (insn.rex.b ? 8 : 0);
                bool is_neg = amd64_modrm_reg(insn.modrm) == 3;
                unsigned long packed = (unsigned long) rm_id |
                    ((unsigned long) (is_neg ? 1 : 0) << 4);
                amd64_jit_debug("grp3-negnot-direct ip=%llx neg=%u rm=%u size=%u next=%llx",
                        (unsigned long long) insn.start_ip, is_neg, rm_id, size,
                        (unsigned long long) next_ip);
                if (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_ARITHR) {
                    // Per register (math.S amd64_neg/not).
                    extern void (*const amd64_neg_gadgets[])(void), (*const amd64_not_gadgets[])(void);
                    gen_amd64_r16_enter(state, rm_id, rm_id);
                    gen(state, (unsigned long) (is_neg ? amd64_neg_gadgets : amd64_not_gadgets)
                            [(size == 64) * 16 + rm_id]);
                    gen_amd64_r16_wrote(state, rm_id);
                    gen_amd64_defer_rip(state, next_ip);
                    return true;
                }
                extern void gadget_amd64_negnot32(void), gadget_amd64_negnot64(void);
                gen_amd64_ensure_reg_cache(state);
                gen(state, (unsigned long) (size == 64
                            ? gadget_amd64_negnot64 : gadget_amd64_negnot32));
                gen(state, packed);
                gen_amd64_mark_reg_cache_dirty(state);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
        }
#endif
#if defined(__aarch64__)
        // Native one-operand MUL/IMUL/DIV/IDIV (0xf7 /4-/7), register operand, 32/64:
        // gadget_amd64_grp3_muldiv: fast paths for the shapes compilers emit, and
        // the rest (128-bit dividends, #DE) in the same gadget. Byte/16-bit forms
        // keep bridging; the memory forms are the muldiv-mem arm above.
        if (insn.opcode == 0xf7 && !insn.seg_prefix && !insn.operand_size_prefix &&
                amd64_modrm_mod(insn.modrm) == 3 && amd64_modrm_reg(insn.modrm) >= 4) {
            unsigned size = insn.rex.w ? 64 : 32;
            unsigned rm_id = amd64_modrm_rm(insn.modrm) | (insn.rex.b ? 8 : 0);
            unsigned long packed = (unsigned long) rm_id |
                ((unsigned long) amd64_modrm_reg(insn.modrm) << 4) |
                (size == 64 ? (1ul << 8) : 0ul);
            amd64_jit_debug("grp3-muldiv ip=%llx grp=%u rm=%u size=%u next=%llx",
                    (unsigned long long) insn.start_ip, amd64_modrm_reg(insn.modrm), rm_id,
                    size, (unsigned long long) next_ip);
            gen_amd64_flush_reg_cache(state);
            gen_amd64_flush_rip(state);
            extern void gadget_amd64_grp3_muldiv(void);
            gen(state, (unsigned long) gadget_amd64_grp3_muldiv);
            gen(state, packed);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        }
#endif
#if defined(__aarch64__)
        if (insn.lock_prefix) {     // #UD (a locked NOT/NEG to memory went to its own arm)
            state->amd64_ip = state->amd64_orig_ip;
            gen_amd64_flush_reg_cache(state);
            gen_amd64_flush_rip(state);
            gen_amd64_raise_gadget(state, INT_UNDEFINED, (unsigned long) state->amd64_orig_ip);
            gen_exit(state);
            return false;
        }
        if (amd64_modrm_mod(insn.modrm) == 3 && amd64_modrm_reg(insn.modrm) >= 4) {
            // MUL/IMUL/DIV/IDIV, register: the shapes the arms above leave
            unsigned size = insn.opcode == 0xf6 ? 8
                : insn.rex.w ? 64 : insn.operand_size_prefix ? 16 : 32;
            unsigned raw_rm = amd64_modrm_rm(insn.modrm);
            unsigned rm_id = raw_rm | (insn.rex.b ? 8 : 0);
            bool hi = size == 8 && !insn.rex.present && raw_rm >= 4;
            if (hi)
                rm_id = raw_rm - 4;
            unsigned long packed = (unsigned long) rm_id |
                ((unsigned long) amd64_modrm_reg(insn.modrm) << 4) |
                (size == 64 ? (1ul << 8) : 0ul) | (size == 16 ? (1ul << 9) : 0ul) |
                (hi ? (1ul << 10) : 0ul);
            amd64_jit_debug("grp3-muldiv-any ip=%llx grp=%u rm=%u size=%u next=%llx",
                    (unsigned long long) insn.start_ip, amd64_modrm_reg(insn.modrm), rm_id,
                    size, (unsigned long long) next_ip);
            gen_amd64_flush_reg_cache(state);
            gen_amd64_flush_rip(state);
            extern void gadget_amd64_grp3_muldiv(void), gadget_amd64_grp3_muldiv_small(void);
            gen(state, (unsigned long) (size >= 32 ? gadget_amd64_grp3_muldiv : gadget_amd64_grp3_muldiv_small));
            gen(state, packed);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        if (amd64_modrm_mod(insn.modrm) == 3 &&
                (amd64_modrm_reg(insn.modrm) == 2 || amd64_modrm_reg(insn.modrm) == 3)) {
            unsigned size = insn.opcode == 0xf6 ? 8
                : (insn.rex.w ? 64 : (insn.operand_size_prefix ? 16 : 32));
            state->amd64_ip = modrm_ip;      // the decoders start at the ModRM
            return gen_amd64_unary(state, tlb, &insn, size,
                    amd64_modrm_reg(insn.modrm) == 2 ? 11 : 10, false);
        }
#endif
        // Every F6/F7 /2-/7 shape returned above.
        state->amd64_ip = state->amd64_orig_ip;
        state->amd64_fallback_to_interp = true;
        return false;
    }

    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.has_modrm &&
            insn.opcode == 0xfe &&
            amd64_modrm_reg(insn.modrm) <= 1) {
        return gen_amd64_unary(state, tlb, &insn, 8, amd64_modrm_reg(insn.modrm) ? 5 : 0, true);
    }
