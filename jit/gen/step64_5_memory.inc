// Part of jit/gen.c, which #includes it here: gen_step64's arms for the ALU and
// MOV with a memory operand, and the rest of the three-byte maps. Not compiled
// on its own: arms of gen_step64, #included inside its body, so they share its
// locals (insn, next_ip, target_ip, reg, rel8, rel32) and its labels.

    // #UD: LOCK on a register operand (the ALU r/m forms, TEST, MOV,
    // MOVSXD) or on MOV, LEA and MOVSXD with memory, and LEA of a register.
    if (!insn.two_byte_opcode && insn.has_modrm &&
            (amd64_modrm_mod(insn.modrm) == 3
                ? (insn.opcode == 0x8d || (insn.lock_prefix &&
                    ((insn.opcode < 0x40 && (insn.opcode & 7) <= 3) || insn.opcode == 0x63 ||
                     (insn.opcode >= 0x84 && insn.opcode <= 0x8b))))
                : (insn.lock_prefix && (insn.opcode == 0x63 || insn.opcode == 0x8d ||
                    (insn.opcode >= 0x88 && insn.opcode <= 0x8b)))))
        return gen_amd64_ud(state);
    if (!insn.two_byte_opcode &&
            !insn.address_size_prefix &&
            !insn.seg_prefix &&
            !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none &&
            insn.has_modrm &&
            amd64_modrm_mod(insn.modrm) == 3) {
        switch (insn.opcode) {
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
        case 0x84:
        case 0x85:
        case 0x88:
        case 0x89:
        case 0x8a:
        case 0x8b: {
            unsigned size = ((insn.opcode & 1) == 0 ||
                    insn.opcode == 0x38 || insn.opcode == 0x3a ||
                    insn.opcode == 0x84 || insn.opcode == 0x88 ||
                    insn.opcode == 0x8a ||
                    insn.opcode == 0x08 || insn.opcode == 0x20)
                ? 8
                : (insn.rex.w ? 64 : (insn.operand_size_prefix ? 16 : 32));
            unsigned reg_id = amd64_modrm_reg(insn.modrm) | (insn.rex.r ? 8 : 0);
            unsigned rm_id = amd64_modrm_rm(insn.modrm) | (insn.rex.b ? 8 : 0);
            unsigned long packed = (unsigned long) insn.opcode |
                ((unsigned long) reg_id << 8) |
                ((unsigned long) rm_id << 12) |
                ((unsigned long) size << 16);
            if (insn.rex.present)
                packed |= 1ul << 24;
            next_ip = state->amd64_ip + 1;
            state->amd64_ip = next_ip;
#if defined(__aarch64__)
            // Native byte (8-bit) ALU reg-reg + TEST (mod==3): ADD/OR/AND/SUB/XOR/CMP
            // (0x00/02/08/0a/20/22/28/2a/30/32/38/3a) and TEST (0x84). These bridged via
            // amd64_jit_reg_reg_op -- byte CMP 0x38 was the top byte reg-reg bridge in cc1.
            // Cache-aware (handles AH-BH and r8-r15 byte); ADC/SBB (0x10-0x1b) keep bridging.
            if (size == 8 &&
                    (insn.opcode == 0x00 || insn.opcode == 0x02 ||
                     insn.opcode == 0x08 || insn.opcode == 0x0a ||
                     insn.opcode == 0x20 || insn.opcode == 0x22 ||
                     insn.opcode == 0x28 || insn.opcode == 0x2a ||
                     insn.opcode == 0x30 || insn.opcode == 0x32 ||
                     insn.opcode == 0x38 || insn.opcode == 0x3a ||
                     insn.opcode == 0x84)) {
                unsigned op = insn.opcode == 0x84 ? 4 : ((insn.opcode >> 3) & 7);
                bool nowrite = insn.opcode == 0x84;
                bool d = (insn.opcode & 2) != 0 && insn.opcode != 0x84;
                unsigned raw_reg = amd64_modrm_reg(insn.modrm);
                unsigned raw_rm = amd64_modrm_rm(insn.modrm);
                bool reg_high = !insn.rex.present && raw_reg >= 4;
                bool rm_high = !insn.rex.present && raw_rm >= 4;
                unsigned reg_bid = reg_high ? raw_reg - 4 : reg_id;
                unsigned rm_bid = rm_high ? raw_rm - 4 : rm_id;
                unsigned dst_id = d ? reg_bid : rm_bid;
                unsigned dst_hi = d ? reg_high : rm_high;
                unsigned src_id = d ? rm_bid : reg_bid;
                unsigned src_hi = d ? rm_high : reg_high;
                if (nowrite && reg_bid == rm_bid && !reg_high && !rm_high &&
                        (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_CMPJCC)) {
                    gen_amd64_test_imm(state, rm_bid, 8, 0xff); // test al, al
                    gen_amd64_defer_rip(state, next_ip);
                    return true;
                }
                unsigned long bpacked = (unsigned long) op |
                    ((unsigned long) dst_id << 4) | ((unsigned long) dst_hi << 8) |
                    ((unsigned long) src_id << 9) | ((unsigned long) src_hi << 13) |
                    ((unsigned long) (nowrite ? 1 : 0) << 16);
                amd64_jit_debug("byte-alu-reg-reg-direct ip=%llx opcode=%02x dst=%u(hi%u) src=%u(hi%u) next=%llx",
                        (unsigned long long) insn.start_ip, insn.opcode,
                        dst_id, dst_hi, src_id, src_hi, (unsigned long long) next_ip);
                extern void gadget_amd64_byte_alu_reg_reg(void);
                gen_amd64_ensure_reg_cache(state);
                gen(state, (unsigned long) gadget_amd64_byte_alu_reg_reg);
                gen(state, bpacked);
                if (op != 7 && !nowrite)
                    gen_amd64_mark_reg_cache_dirty(state);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
#endif
            if ((insn.opcode == 0x85) ||
                    (insn.opcode == 0x84 &&
                     (insn.rex.present ||
                      (amd64_modrm_reg(insn.modrm) < 4 && amd64_modrm_rm(insn.modrm) < 4)))) {
                amd64_jit_debug("test-reg-reg-direct ip=%llx reg=%u rm=%u size=%u next=%llx",
                        (unsigned long long) insn.start_ip,
                        reg_id,
                        rm_id,
                        size,
                        (unsigned long long) next_ip);
#if defined(__aarch64__)
                if (insn.opcode == 0x85 && (size == 32 || size == 64) &&
                        (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_ARITHR)) {
                    // Per register pair, any of the sixteen (math.S amd64_tst).
                    extern void (*const amd64_tst_gadgets[])(void);
                    gen_amd64_r16_enter(state, reg_id, rm_id);
                    gen(state, (unsigned long) amd64_tst_gadgets[((size == 64) * 16 + reg_id) * 16 + rm_id]);
                    state->x86_fuse_op = 7; // fusable with a jcc (amd64_ftr/fti)
                    state->x86_fuse_end = state->size;
                    gen_amd64_defer_rip(state, next_ip);
                    return true;
                }
                if (amd64_jit_low8_reg(reg_id) && amd64_jit_low8_reg(rm_id)) {
                    extern void gadget_amd64_cached_test_reg_reg(void);
                    gen_amd64_ensure_reg_cache(state);
                    gen(state, (unsigned long) gadget_amd64_cached_test_reg_reg);
                    gen(state, rm_id | (reg_id << 4) | ((unsigned long) size << 8));
                    gen_amd64_defer_rip(state, next_ip);
                    return true;
                }
                if (amd64_jit_low8_reg(reg_id) || amd64_jit_low8_reg(rm_id)) {
                    extern void gadget_amd64_hybrid_test_reg_reg(void);
                    gen_amd64_ensure_reg_cache(state);
                    gen(state, (unsigned long) gadget_amd64_hybrid_test_reg_reg);
                    gen(state, rm_id | (reg_id << 4) | ((unsigned long) size << 8));
                    gen_amd64_defer_rip(state, next_ip);
                    return true;
                }
#endif
                gen_amd64_flush_reg_cache(state);
                extern void gadget_amd64_test_reg_reg(void);
                gen(state, (unsigned long) gadget_amd64_test_reg_reg);
                gen(state, rm_id | (reg_id << 4) | ((unsigned long) size << 8));
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
            if ((insn.opcode == 0x31 || insn.opcode == 0x33) &&
                    reg_id == rm_id && size != 8) {
                amd64_jit_debug("xor-zero-direct ip=%llx reg=%u size=%u next=%llx",
                        (unsigned long long) insn.start_ip,
                        reg_id,
                        size,
                        (unsigned long long) next_ip);
#if defined(__aarch64__)
                if ((size == 32 || size == 64) && (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_ARITHR)) {
                    // and reg, 0 per register (math.S amd64_lri): the value
                    // and the flags of xor reg, reg, and its _nf twin.
                    extern void (*const amd64_lri_gadgets[])(void);
                    gen_amd64_r16_enter(state, reg_id, reg_id);
                    gen(state, (unsigned long) amd64_lri_gadgets[(1 * 2 + (size == 64)) * 16 + reg_id]);
                    gen(state, 0);
                    gen_amd64_r16_wrote(state, reg_id);
                    gen_amd64_defer_rip(state, next_ip);
                    return true;
                }
                if (amd64_jit_low8_reg(reg_id)) {
                    extern void gadget_amd64_cached_xor_zero_reg(void);
                    gen_amd64_ensure_reg_cache(state);
                    gen(state, (unsigned long) gadget_amd64_cached_xor_zero_reg);
                    gen(state, reg_id | ((unsigned long) size << 4));
                    gen_amd64_mark_reg_cache_dirty(state);
                    gen_amd64_defer_rip(state, next_ip);
                    return true;
                }
#endif
                gen_amd64_flush_reg_cache(state);
                extern void gadget_amd64_xor_zero_reg(void);
                gen(state, (unsigned long) gadget_amd64_xor_zero_reg);
                gen(state, reg_id | ((unsigned long) size << 4));
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
            if ((insn.opcode >= 0x08 && insn.opcode <= 0x0b) ||
                    (insn.opcode >= 0x20 && insn.opcode <= 0x23) ||
                    (insn.opcode >= 0x30 && insn.opcode <= 0x33)) {
                if (size == 8 && !insn.rex.present &&
                        (amd64_modrm_reg(insn.modrm) >= 4 ||
                         amd64_modrm_rm(insn.modrm) >= 4))
                    goto amd64_bridge_step;
                amd64_jit_debug("logic-reg-reg-direct ip=%llx opcode=%02x reg=%u rm=%u size=%u next=%llx",
                        (unsigned long long) insn.start_ip,
                        insn.opcode,
                        reg_id,
                        rm_id,
                        size,
                        (unsigned long long) next_ip);
#if defined(__aarch64__)
                if ((size == 32 || size == 64) && (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_ARITHR)) {
                    extern void (*const amd64_lrr_gadgets[])(void);
                    unsigned d = (insn.opcode & 2) ? reg_id : rm_id;
                    unsigned sr = (insn.opcode & 2) ? rm_id : reg_id;
                    unsigned op = insn.opcode < 0x20 ? 0 : insn.opcode < 0x30 ? 1 : 2;
                    gen_amd64_r16_enter(state, d, sr);
                    gen(state, (unsigned long) amd64_lrr_gadgets[((op * 2 + (size == 64)) * 16 + d) * 16 + sr]);
                    gen_amd64_r16_wrote(state, d);
                    gen_amd64_defer_rip(state, next_ip);
                    return true;
                }
                if (amd64_jit_low8_reg(reg_id) && amd64_jit_low8_reg(rm_id)) {
                    extern void gadget_amd64_cached_logic_reg_reg(void);
                    gen_amd64_ensure_reg_cache(state);
                    gen(state, (unsigned long) gadget_amd64_cached_logic_reg_reg);
                    gen(state, packed);
                    gen_amd64_mark_reg_cache_dirty(state);
                    gen_amd64_defer_rip(state, next_ip);
                    return true;
                }
                if (amd64_jit_low8_reg(reg_id) || amd64_jit_low8_reg(rm_id)) {
                    extern void gadget_amd64_hybrid_logic_reg_reg(void);
                    unsigned dst_id = (insn.opcode & 2) == 0 ? rm_id : reg_id;
                    gen_amd64_ensure_reg_cache(state);
                    gen(state, (unsigned long) gadget_amd64_hybrid_logic_reg_reg);
                    gen(state, packed);
                    if (amd64_jit_low8_reg(dst_id))
                        gen_amd64_mark_reg_cache_dirty(state);
                    gen_amd64_defer_rip(state, next_ip);
                    return true;
                }
#endif
                gen_amd64_flush_reg_cache(state);
                extern void gadget_amd64_logic_reg_reg(void);
                gen(state, (unsigned long) gadget_amd64_logic_reg_reg);
                gen(state, packed);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
#if defined(__aarch64__)
            // Native 16-bit ALU reg-reg ADD/SUB/CMP (0x01/03/29/2b/39/3b, mod==3). The
            // 32/64 arith clause below gates on size 32/64 (its CF/OF come from the host's
            // 32-bit flags); 16-bit needs the by-hand width-16 flag math in
            // gadget_amd64_w16_alu_reg_reg. 16-bit OR/AND/XOR reg-reg are already native
            // (the logic clause above is size-agnostic), as are TEST (0x85) and xor-zero.
            if (size == 16 &&
                    (insn.opcode <= 0x03 ||
                     (insn.opcode >= 0x28 && insn.opcode <= 0x2b) ||
                     (insn.opcode >= 0x38 && insn.opcode <= 0x3b))) {
                unsigned op = (insn.opcode >> 3) & 7;   /* 0=ADD, 5=SUB, 7=CMP */
                bool d = (insn.opcode & 2) != 0;        /* opcode bit1: dst=reg vs dst=rm */
                unsigned dst_id = d ? reg_id : rm_id;
                unsigned src_id = d ? rm_id : reg_id;
                unsigned long wpacked = (unsigned long) op |
                    ((unsigned long) dst_id << 4) | ((unsigned long) src_id << 8);
                amd64_jit_debug("w16-alu-reg-reg-direct ip=%llx opcode=%02x dst=%u src=%u next=%llx",
                        (unsigned long long) insn.start_ip, insn.opcode,
                        dst_id, src_id, (unsigned long long) next_ip);
                extern void gadget_amd64_w16_alu_reg_reg(void);
                gen_amd64_ensure_reg_cache(state);
                gen(state, (unsigned long) gadget_amd64_w16_alu_reg_reg);
                gen(state, wpacked);
                if (op != 7)
                    gen_amd64_mark_reg_cache_dirty(state);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
#endif
            if ((insn.opcode <= 0x03 ||
                     (insn.opcode >= 0x28 && insn.opcode <= 0x2b) ||
                     (insn.opcode >= 0x38 && insn.opcode <= 0x3b)) &&
                    (size == 32 || size == 64)) {
#if defined(__aarch64__)
                if (insn.opcode < 0x38 && (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_ARITHR)) {
                    // add/sub: one gadget per (op, size, dst, src), any of the
                    // sixteen. CMP stays generic below -- the cmp+jcc fusion
                    // rewrites its words.
                    extern void (*const amd64_arr_gadgets[])(void);
                    unsigned d = (insn.opcode & 2) ? reg_id : rm_id;
                    unsigned sr = (insn.opcode & 2) ? rm_id : reg_id;
                    unsigned op = insn.opcode < 0x28 ? 0 : 1;
                    gen_amd64_r16_enter(state, d, sr);
                    gen(state, (unsigned long) amd64_arr_gadgets[((op * 2 + (size == 64)) * 16 + d) * 16 + sr]);
                    gen_amd64_r16_wrote(state, d);
                    gen_amd64_defer_rip(state, next_ip);
                    return true;
                }
                if (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_ARITHR) {
                    // cmp (add/sub took the arr gadgets above): amd64_crr, any
                    // of the sixteen, fusable with a directly-following jcc
                    // (gen_amd64_try_fuse_jcc, op 5).
                    extern void (*const amd64_crr_gadgets[])(void);
                    unsigned l = (insn.opcode & 2) ? reg_id : rm_id;
                    unsigned r = (insn.opcode & 2) ? rm_id : reg_id;
                    gen_amd64_r16_enter(state, l, r);
                    gen(state, (unsigned long) amd64_crr_gadgets[((size == 64) * 16 + l) * 16 + r]);
                    state->x86_fuse_op = 5;
                    state->x86_fuse_end = state->size;
                    gen_amd64_defer_rip(state, next_ip);
                    return true;
                }
                if (amd64_jit_low8_reg(reg_id) && amd64_jit_low8_reg(rm_id)) {
                    extern void gadget_amd64_cached_arith_reg_reg(void);
                    gen_amd64_ensure_reg_cache(state);
                    gen(state, (unsigned long) gadget_amd64_cached_arith_reg_reg);
                    gen(state, packed);
                    if (insn.opcode < 0x38)
                        gen_amd64_mark_reg_cache_dirty(state);
                    else { // cmp: fusable with a directly-following jcc
                        state->x86_fuse_op = 4;
                        state->x86_fuse_end = state->size;
                    }
                    gen_amd64_defer_rip(state, next_ip);
                    return true;
                }
                // Any operand in r8-r15: flush-style native arith (cached_arith is
                // low-8 only). SHA-512's `add r8,r9` was the top reg-reg C bridge.
                gen_amd64_flush_reg_cache(state);
                extern void gadget_amd64_arith_reg_reg(void);
                gen(state, (unsigned long) gadget_amd64_arith_reg_reg);
                gen(state, packed);
                gen_amd64_defer_rip(state, next_ip);
                return true;
#endif
            }
#if defined(__aarch64__)
            // Native register adc/sbb reg-reg (0x11/13 adc, 0x19/1b sbb), mod==3, 32/64.
            // The memory forms were native (loadop/opstore_addc); the register forms
            // bridged (ending the block) -- multi-precision arith + the sbb-reg-reg
            // carry-materialize idiom. Flush-style, ARM carry trick. Byte (0x10/12/18/1a)
            // + 16-bit keep bridging.
            if ((size == 32 || size == 64) &&
                    (insn.opcode == 0x11 || insn.opcode == 0x13 ||
                     insn.opcode == 0x19 || insn.opcode == 0x1b)) {
                bool is_sbb = insn.opcode >= 0x18;
                bool d = (insn.opcode & 2) != 0;     /* dst=reg vs dst=rm */
                unsigned dst_id = d ? reg_id : rm_id;
                unsigned src_id = d ? rm_id : reg_id;
                unsigned long packed2 = (unsigned long) (is_sbb ? 1 : 0) |
                    ((unsigned long) dst_id << 4) | ((unsigned long) src_id << 8);
                amd64_jit_debug("adcsbb-rr-direct ip=%llx opcode=%02x dst=%u src=%u size=%u next=%llx",
                        (unsigned long long) insn.start_ip, insn.opcode, dst_id, src_id,
                        size, (unsigned long long) next_ip);
                extern void gadget_amd64_adcsbb_rr32(void), gadget_amd64_adcsbb_rr64(void);
                gen_amd64_flush_reg_cache(state);
                gen(state, (unsigned long) (size == 64
                            ? gadget_amd64_adcsbb_rr64 : gadget_amd64_adcsbb_rr32));
                gen(state, packed2);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
#endif
#if defined(__aarch64__)
            // Everything else here -- byte forms with AH..BH, 16-bit, ADC/SBB,
            // TEST, MOV (88-8B) -- through amd64_alu_rr: op 0-7 the ALU, 8
            // TEST, 9 MOV. MOVSXD (63) without REX.W is a MOV: 32 bits
            // zero-extended, or with 0x66 the low word (REX.W took the arm
            // above).
            {
                unsigned op = insn.opcode == 0x63 ? 9 : insn.opcode < 0x40 ? (insn.opcode >> 3) & 7
                            : insn.opcode <= 0x85 ? 8 : 9;
                bool d = op != 8 && (insn.opcode & 2) != 0;
                unsigned raw_reg = amd64_modrm_reg(insn.modrm), raw_rm = amd64_modrm_rm(insn.modrm);
                unsigned dst = d ? reg_id : rm_id, src = d ? rm_id : reg_id;
                unsigned dst_raw = d ? raw_reg : raw_rm, src_raw = d ? raw_rm : raw_reg;
                bool dst_hi = size == 8 && !insn.rex.present && dst_raw >= 4;
                bool src_hi = size == 8 && !insn.rex.present && src_raw >= 4;
                if (dst_hi) dst = dst_raw - 4;
                if (src_hi) src = src_raw - 4;
                unsigned long rr = op | ((unsigned long) dst << 4) | ((unsigned long) dst_hi << 8) |
                    ((unsigned long) src << 12) | ((unsigned long) src_hi << 16);
                amd64_jit_debug("alu-rr ip=%llx opcode=%02x packed=%lx size=%u next=%llx",
                        (unsigned long long) insn.start_ip, insn.opcode, rr, size,
                        (unsigned long long) next_ip);
                extern void gadget_amd64_alu_rr8(void), gadget_amd64_alu_rr16(void),
                        gadget_amd64_alu_rr32(void), gadget_amd64_alu_rr64(void);
                gen_amd64_flush_reg_cache(state);
                gen(state, (unsigned long) (size == 8 ? gadget_amd64_alu_rr8 : size == 16 ? gadget_amd64_alu_rr16
                        : size == 32 ? gadget_amd64_alu_rr32 : gadget_amd64_alu_rr64));
                gen(state, rr);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
#endif
        }
        default:
            break;
        }
    }

    // Native MOV reg<->mem (0x8a/0x8b load, 0x88/0x89 store), mod!=3: the most
    // common memory instruction and flag-free. Like the vector mem ops, the reg
    // cache and rip are flushed so a #PF re-executes -- base/index are read from
    // CPU_amd64_regs and the destination reg is written there too. Per-size gadget
    // keeps the vread/vwrite size literal (correct cross-page staging). The byte
    // gadgets handle the AH/CH/DH/BH high-byte aliasing (modrm.reg 4-7 without REX)
    // via meta's REX_PRESENT bit. The FS and GS prefixes are handled natively --
    // amd64_vmem_addr adds the base for either -- and FS matters more than it
    // sounds: %fs:0x28 is the stack-protector canary and every __thread
    // variable is FS-relative, so this was 12.3% of all interpreter bridges for
    // opcode 8b alone. Address-size forms still bridge.
    // MOVSXD without REX.W is this too: a 32-bit load, or with 0x66 a 16-bit one.
    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.has_modrm &&
            amd64_modrm_mod(insn.modrm) != 3 &&
            (insn.opcode == 0x88 || insn.opcode == 0x89 ||
             insn.opcode == 0x8a || insn.opcode == 0x8b ||
             (insn.opcode == 0x63 && !insn.rex.w))) {
        if (insn.opcode == 0x63)
            insn.opcode = 0x8b;
        bool is_load = insn.opcode == 0x8a || insn.opcode == 0x8b;
        bool is_byte = insn.opcode == 0x88 || insn.opcode == 0x8a;
        unsigned size = is_byte ? 8
            : (insn.rex.w ? 64 : (insn.operand_size_prefix ? 16 : 32));
        unsigned long meta, disp;
        if (!gen_amd64_decode_mem_meta(state, tlb, &insn, size, &meta, &disp, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        state->amd64_ip = next_ip;
        amd64_jit_debug("mov-mem ip=%llx op=%02x load=%d size=%u meta=%lx disp=%lx next=%llx",
                (unsigned long long) insn.start_ip, insn.opcode, is_load, size,
                meta, disp, (unsigned long long) next_ip);
#if defined(__aarch64__)
        // Any register to or from [base + disp] or [rip + disp]: one gadget
        // that keeps the register cache live (math.S amd64_sld/sst; see there
        // for what saves the cache on a fault).
        {
            unsigned mreg = amd64_modrm_reg(insn.modrm) | (insn.rex.r ? 8 : 0);
            unsigned mbase = (unsigned) ((meta >> AMD64_JIT_MEM_BASE_SHIFT) & 0xf);
            bool has_base = (meta & AMD64_JIT_MEM_HAS_BASE) != 0;
            bool rip_rel = (meta & AMD64_JIT_MEM_RIP_REL) != 0;
            unsigned slot;
            unsigned long word;
            (void) mbase; (void) has_base; (void) rip_rel;
            if ((amd64_jit_fuse_mask() & JIT_FUSE_AMD64_MEMR) &&
                    (size == 32 || size == 64 || size == 16 ||
                     (size == 8 && amd64_low_byte_reg(&insn, mreg))) &&
                    gen_amd64_m16_operand(state, &insn, meta, disp, next_ip, &slot, &word)) {
                extern void (*const amd64_smem_gadgets[])(void), (*const amd64_smx_gadgets[])(void);
                state->amd64_deferred_rip_valid = false; // the gadget publishes the rip
                if (size >= 32) {
                    unsigned st = is_load ? 0 : 1, s64 = size == 64;
                    gen(state, (unsigned long) amd64_smem_gadgets[((st * 2 + s64) * 16 + mreg) * 18 + slot]);
                } else {
                    // smx kinds: 0 st16, 2 ld16, 3 st8, 5 ld8
                    unsigned kind = size == 16 ? (is_load ? 2 : 0) : (is_load ? 5 : 3);
                    gen(state, (unsigned long) amd64_smx_gadgets[(kind * 16 + mreg) * 18 + slot]);
                }
                gen(state, word);
                gen(state, (unsigned long) insn.start_ip);
                if (is_load)
                    gen_amd64_r16_wrote(state, mreg);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
        }
#endif
        if (is_load)
            gen_amd64_sync_for_dst(state, (unsigned) (meta >> AMD64_JIT_MEM_REG_SHIFT) & 0xf);
        else
            gen_amd64_writeback_reg_cache(state);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_mov_load8(void), gadget_amd64_mov_load16(void),
                gadget_amd64_mov_load32(void), gadget_amd64_mov_load64(void),
                gadget_amd64_mov_store8(void), gadget_amd64_mov_store16(void),
                gadget_amd64_mov_store32(void), gadget_amd64_mov_store64(void);
        void (*g)(void);
        if (is_load)
            g = size == 8 ? gadget_amd64_mov_load8
              : size == 16 ? gadget_amd64_mov_load16
              : size == 32 ? gadget_amd64_mov_load32 : gadget_amd64_mov_load64;
        else
            g = size == 8 ? gadget_amd64_mov_store8
              : size == 16 ? gadget_amd64_mov_store16
              : size == 32 ? gadget_amd64_mov_store32 : gadget_amd64_mov_store64;
        gen(state, (unsigned long) g);
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    // Native load-op arith: reg <op>= [mem] for the d=1 forms ADD (0x03), SUB (0x2b),
    // CMP (0x3b), mod!=3, 32/64-bit (no 0x66). reg is the dst/lhs, [mem] is the rhs;
    // flags are set eagerly. Mirrors the cached_arith_reg_reg coverage (ADC/SBB and
    // byte forms 0x02/2a/3a keep bridging; 16-bit bridges). Same flush+#PF-reexec
    // discipline as MOV; FS-prefix and address-size forms bridge.
    // An %fs/%gs operand is fine here: the meta word carries it, which both
    // the register-cache gadgets (gen_amd64_m16_operand) and amd64_vmem_addr
    // add the segment base for (the stack protector's %fs:0x28 is the usual one).
    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            !insn.lock_prefix && !insn.operand_size_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.has_modrm &&
            amd64_modrm_mod(insn.modrm) != 3 &&
            (insn.opcode == 0x03 || insn.opcode == 0x2b || insn.opcode == 0x3b)) {
        unsigned size = insn.rex.w ? 64 : 32;
        unsigned long meta, disp;
        if (!gen_amd64_decode_mem_meta(state, tlb, &insn, size, &meta, &disp, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        state->amd64_ip = next_ip;
        amd64_jit_debug("loadop-arith ip=%llx op=%02x size=%u meta=%lx disp=%lx next=%llx",
                (unsigned long long) insn.start_ip, insn.opcode, size,
                meta, disp, (unsigned long long) next_ip);
#if defined(__aarch64__)
        // Any register op [base + disp] or [rip + disp]: one gadget on the
        // live register cache (math.S amd64_slo_*).
        {
            unsigned lreg = amd64_modrm_reg(insn.modrm) | (insn.rex.r ? 8 : 0);
            unsigned lbase = (unsigned) ((meta >> AMD64_JIT_MEM_BASE_SHIFT) & 0xf);
            bool has_base = (meta & AMD64_JIT_MEM_HAS_BASE) != 0;
            bool rip_rel = (meta & AMD64_JIT_MEM_RIP_REL) != 0;
            unsigned slot;
            unsigned long word;
            (void) lbase; (void) has_base; (void) rip_rel;
            if ((amd64_jit_fuse_mask() & JIT_FUSE_AMD64_MEMR) &&
                    gen_amd64_m16_operand(state, &insn, meta, disp, next_ip, &slot, &word)) {
                extern void (*const amd64_slo_gadgets[])(void);
                unsigned op = insn.opcode == 0x03 ? 0 : insn.opcode == 0x2b ? 1 : 2;
                state->amd64_deferred_rip_valid = false; // the gadget publishes the rip
                gen(state, (unsigned long) amd64_slo_gadgets[((op * 2 + (size == 64)) * 16 + lreg) * 18 + slot]);
                gen(state, word);
                gen(state, (unsigned long) insn.start_ip);
                if (op != 2)
                    gen_amd64_r16_wrote(state, lreg);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
        }
#endif
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_loadop_arith32(void), gadget_amd64_loadop_arith64(void);
        gen(state, (unsigned long) (size == 64
                    ? gadget_amd64_loadop_arith64 : gadget_amd64_loadop_arith32));
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    // Native load-op logic: reg <op>= [mem] for OR (0x0b), AND (0x23), XOR (0x33),
    // mod!=3, 32/64-bit (no 0x66). Same as load-op arith but the logic flag rule
    // (CF=OF=0, ZF/SF/PF from result). Byte forms (0x0a/22/32), TEST, 16-bit bridge.
    // An %fs/%gs operand is fine here: the meta word carries it, which both
    // the register-cache gadgets (gen_amd64_m16_operand) and amd64_vmem_addr
    // add the segment base for (the stack protector's %fs:0x28 is the usual one).
    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            !insn.lock_prefix && !insn.operand_size_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.has_modrm &&
            amd64_modrm_mod(insn.modrm) != 3 &&
            (insn.opcode == 0x0b || insn.opcode == 0x23 || insn.opcode == 0x33)) {
        unsigned size = insn.rex.w ? 64 : 32;
        unsigned long meta, disp;
        if (!gen_amd64_decode_mem_meta(state, tlb, &insn, size, &meta, &disp, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        state->amd64_ip = next_ip;
        amd64_jit_debug("loadop-logic ip=%llx op=%02x size=%u meta=%lx disp=%lx next=%llx",
                (unsigned long long) insn.start_ip, insn.opcode, size,
                meta, disp, (unsigned long long) next_ip);
#if defined(__aarch64__)
        {
            // or/and/xor reg, [mem] on the register cache: the load-op family's
            // ops 4-6 (math.S amd64_slo_*).
            unsigned lreg = amd64_modrm_reg(insn.modrm) | (insn.rex.r ? 8 : 0);
            unsigned slot;
            unsigned long word;
            if ((amd64_jit_fuse_mask() & JIT_FUSE_AMD64_MEMR) &&
                    gen_amd64_m16_operand(state, &insn, meta, disp, next_ip, &slot, &word)) {
                extern void (*const amd64_slo_gadgets[])(void);
                unsigned op = insn.opcode == 0x0b ? 4 : insn.opcode == 0x23 ? 5 : 6;
                state->amd64_deferred_rip_valid = false; // the gadget publishes the rip
                gen(state, (unsigned long) amd64_slo_gadgets[((op * 2 + (size == 64)) * 16 + lreg) * 18 + slot]);
                gen(state, word);
                gen(state, (unsigned long) insn.start_ip);
                gen_amd64_r16_wrote(state, lreg);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
        }
#endif
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_loadop_logic32(void), gadget_amd64_loadop_logic64(void);
        gen(state, (unsigned long) (size == 64
                    ? gadget_amd64_loadop_logic64 : gadget_amd64_loadop_logic32));
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    // Native op-store/RMW arith: [mem] <op>= reg for ADD (0x01), SUB (0x29), CMP
    // (0x39), mod!=3, 32/64-bit (no 0x66). [mem] is both source and destination
    // (read-modify-write); modrm.reg is the rhs. Flags eager; CMP is flags-only (no
    // store). Byte forms (0x00/28/38), ADC/SBB, 16-bit, and locked forms keep
    // bridging. Same flush + #PF-reexec discipline (a fault on the store re-reads).
    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            !insn.seg_prefix && !insn.lock_prefix && !insn.operand_size_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.has_modrm &&
            amd64_modrm_mod(insn.modrm) != 3 &&
            (insn.opcode == 0x01 || insn.opcode == 0x29 || insn.opcode == 0x39)) {
        unsigned size = insn.rex.w ? 64 : 32;
        unsigned long meta, disp;
        if (!gen_amd64_decode_mem_meta(state, tlb, &insn, size, &meta, &disp, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        state->amd64_ip = next_ip;
        amd64_jit_debug("opstore-arith ip=%llx op=%02x size=%u meta=%lx disp=%lx next=%llx",
                (unsigned long long) insn.start_ip, insn.opcode, size,
                meta, disp, (unsigned long long) next_ip);
#if defined(__aarch64__)
        if (insn.opcode == 0x39) {
            // cmp [mem], reg reads its memory without writing it: the load-op
            // family's cmpm (math.S amd64_slo_*), on the register cache.
            unsigned creg = amd64_modrm_reg(insn.modrm) | (insn.rex.r ? 8 : 0);
            unsigned slot;
            unsigned long word;
            if ((amd64_jit_fuse_mask() & JIT_FUSE_AMD64_MEMR) &&
                    gen_amd64_m16_operand(state, &insn, meta, disp, next_ip, &slot, &word)) {
                extern void (*const amd64_slo_gadgets[])(void);
                state->amd64_deferred_rip_valid = false; // the gadget publishes the rip
                gen(state, (unsigned long) amd64_slo_gadgets[((3 * 2 + (size == 64)) * 16 + creg) * 18 + slot]);
                gen(state, word);
                gen(state, (unsigned long) insn.start_ip);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
        } else {
            // add/sub [mem], reg on the register cache (math.S amd64_srr).
            unsigned sreg = amd64_modrm_reg(insn.modrm) | (insn.rex.r ? 8 : 0);
            unsigned slot;
            unsigned long word;
            if ((amd64_jit_fuse_mask() & JIT_FUSE_AMD64_MEMR) &&
                    gen_amd64_m16_operand(state, &insn, meta, disp, next_ip, &slot, &word)) {
                extern void (*const amd64_srr_gadgets[])(void);
                unsigned op = insn.opcode == 0x29;
                state->amd64_deferred_rip_valid = false; // the gadget publishes the rip
                gen(state, (unsigned long) amd64_srr_gadgets[((op * 2 + (size == 64)) * 9 +
                        (sreg < 8 ? sreg : 8)) * 18 + slot]);
                gen(state, word);
                gen(state, (unsigned long) insn.start_ip);
                if (sreg >= 8)
                    gen(state, offsetof(struct cpu_state, amd64_regs) + 8 * sreg);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
        }
#endif
        gen_amd64_writeback_reg_cache(state);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_opstore_arith32(void), gadget_amd64_opstore_arith64(void);
        gen(state, (unsigned long) (size == 64
                    ? gadget_amd64_opstore_arith64 : gadget_amd64_opstore_arith32));
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    // Native op-store/RMW logic + TEST: [mem] <op>= reg for OR (0x09), AND (0x21),
    // XOR (0x31) -- read-modify-write -- and TEST (0x85, = [mem] AND reg, flags only,
    // no store), mod!=3, 32/64-bit (no 0x66). Logic flags. Byte forms (0x08/20/30/84),
    // 16-bit, and locked forms keep bridging.
    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            !insn.seg_prefix && !insn.lock_prefix && !insn.operand_size_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.has_modrm &&
            amd64_modrm_mod(insn.modrm) != 3 &&
            (insn.opcode == 0x09 || insn.opcode == 0x21 ||
             insn.opcode == 0x31 || insn.opcode == 0x85)) {
        unsigned size = insn.rex.w ? 64 : 32;
        unsigned long meta, disp;
        if (!gen_amd64_decode_mem_meta(state, tlb, &insn, size, &meta, &disp, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        state->amd64_ip = next_ip;
        amd64_jit_debug("opstore-logic ip=%llx op=%02x size=%u meta=%lx disp=%lx next=%llx",
                (unsigned long long) insn.start_ip, insn.opcode, size,
                meta, disp, (unsigned long long) next_ip);
        gen_amd64_writeback_reg_cache(state);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_opstore_logic32(void), gadget_amd64_opstore_logic64(void);
        gen(state, (unsigned long) (size == 64
                    ? gadget_amd64_opstore_logic64 : gadget_amd64_opstore_logic32));
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    // Native MOVSXD reg64 <- [mem]32 (movslq, 0x63 with REX.W, which beats a
    // 0x66), mod!=3: sign-extend a 32-bit memory operand into a 64-bit
    // register, no flags. FS and GS through the meta word; without REX.W it
    // is a MOV (the mov-mem arm).
    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.has_modrm &&
            amd64_modrm_mod(insn.modrm) != 3 &&
            insn.opcode == 0x63 && insn.rex.w) {
        unsigned long meta, disp;
        if (!gen_amd64_decode_mem_meta(state, tlb, &insn, 32, &meta, &disp, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        state->amd64_ip = next_ip;
        amd64_jit_debug("movsxd-mem ip=%llx meta=%lx disp=%lx next=%llx",
                (unsigned long long) insn.start_ip, meta, disp,
                (unsigned long long) next_ip);
#if defined(__aarch64__)
        {
            // On the register cache: amd64_smx kind 6 (sx32).
            unsigned mreg = (unsigned) ((meta >> AMD64_JIT_MEM_REG_SHIFT) & 0xf);
            unsigned slot;
            unsigned long word;
            if ((amd64_jit_fuse_mask() & JIT_FUSE_AMD64_MEMR) &&
                    gen_amd64_m16_operand(state, &insn, meta, disp, next_ip, &slot, &word)) {
                extern void (*const amd64_smx_gadgets[])(void);
                state->amd64_deferred_rip_valid = false; // the gadget publishes the rip
                gen(state, (unsigned long) amd64_smx_gadgets[(6 * 16 + mreg) * 18 + slot]);
                gen(state, word);
                gen(state, (unsigned long) insn.start_ip);
                gen_amd64_r16_wrote(state, mreg);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
        }
#endif
        gen_amd64_sync_for_dst(state, (unsigned) (meta >> AMD64_JIT_MEM_REG_SHIFT) & 0xf);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_movsxd_mem(void);
        gen(state, (unsigned long) gadget_amd64_movsxd_mem);
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    // Native adc/sbb with a memory operand, 32/64-bit (no 0x66), mod!=3 -- completes
    // the arith family. Load-op (reg <op>= [mem] + carry): ADC 0x13, SBB 0x1b. Op-
    // store/RMW ([mem] <op>= reg + carry): ADC 0x11, SBB 0x19. Carry-in = CPU_cf; the
    // gadgets use ARM adcs/sbcs for the result + CF/OF, and compute AF/ZF/SF/PF via
    // amd64_cached_set_addsub_flags from the original rhs. Byte (0x10/12/18/1a), 16-bit, and
    // locked forms keep bridging.
    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            !insn.seg_prefix && !insn.lock_prefix && !insn.operand_size_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.has_modrm &&
            amd64_modrm_mod(insn.modrm) != 3 &&
            (insn.opcode == 0x13 || insn.opcode == 0x1b ||
             insn.opcode == 0x11 || insn.opcode == 0x19)) {
        bool is_store = insn.opcode == 0x11 || insn.opcode == 0x19;
        unsigned size = insn.rex.w ? 64 : 32;
        unsigned long meta, disp;
        if (!gen_amd64_decode_mem_meta(state, tlb, &insn, size, &meta, &disp, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        state->amd64_ip = next_ip;
        amd64_jit_debug("addc-mem ip=%llx op=%02x store=%d size=%u meta=%lx disp=%lx next=%llx",
                (unsigned long long) insn.start_ip, insn.opcode, is_store, size,
                meta, disp, (unsigned long long) next_ip);
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_loadop_addc32(void), gadget_amd64_loadop_addc64(void),
                gadget_amd64_opstore_addc32(void), gadget_amd64_opstore_addc64(void);
        void (*g)(void);
        if (is_store)
            g = size == 64 ? gadget_amd64_opstore_addc64 : gadget_amd64_opstore_addc32;
        else
            g = size == 64 ? gadget_amd64_loadop_addc64 : gadget_amd64_loadop_addc32;
        gen(state, (unsigned long) g);
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    // Native <alu> reg, r/m -- register destination, memory source: ADD (03),
    // OR (0b), AND (23), SUB (2b), XOR (33), CMP (3b), 32/64-bit, mod!=3.
    // Everything here used to go through amd64_jit_mem_op, which is the only
    // implementation the JIT had for this whole family; `sub 2b` alone was 6.7%
    // of all remaining bridges after the FS work.
    //
    // Memory is READ-ONLY in this direction, so there is no write prep and no
    // store -- much simpler than the imm-to-mem family, and nothing to undo if
    // a write would have faulted. ADC (13) and SBB (1b) are excluded: they take
    // CF as an input, which this shape does not carry. The rm-destination
    // direction (01/09/21/29/31/39) still bridges -- it is a read-modify-write
    // and needs the write path.
    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            !insn.lock_prefix && !insn.operand_size_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.has_modrm &&
            amd64_modrm_mod(insn.modrm) != 3 &&
            insn.opcode < 0x40 && (insn.opcode & 7) == 3 &&
            ((insn.opcode >> 3) & 7) != 2 && ((insn.opcode >> 3) & 7) != 3) {
        unsigned group = (insn.opcode >> 3) & 7;
        unsigned size = insn.rex.w ? 64 : 32;
        unsigned long meta, disp;
        if (!gen_amd64_decode_mem_meta(state, tlb, &insn, size, &meta, &disp, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        extern void gadget_amd64_regmem_arith32(void), gadget_amd64_regmem_arith64(void);
        extern void gadget_amd64_regmem_logic32(void), gadget_amd64_regmem_logic64(void);
        extern void gadget_amd64_regmem_cmp32(void), gadget_amd64_regmem_cmp64(void);
        void (*g)(void);
        if (group == 7)
            g = (size == 64) ? gadget_amd64_regmem_cmp64 : gadget_amd64_regmem_cmp32;
        else if (group == 0 || group == 5)
            g = (size == 64) ? gadget_amd64_regmem_arith64 : gadget_amd64_regmem_arith32;
        else
            g = (size == 64) ? gadget_amd64_regmem_logic64 : gadget_amd64_regmem_logic32;
        state->amd64_ip = next_ip;
        amd64_jit_debug("regmem-alu ip=%llx op=%02x group=%u size=%u next=%llx",
                (unsigned long long) insn.start_ip, insn.opcode, group, size,
                (unsigned long long) next_ip);
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        gen(state, (unsigned long) g);
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen(state, (unsigned long) group);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

#if defined(__aarch64__)
    // Native CMP [mem], reg (0x39), 32/64, mod!=3: flags only, so the read path --
    // the rm-destination direction that the regmem arm leaves out only because the
    // others are RMW.
    // Native CMP r16, [mem] (66 3b), mod!=3: read path, the 16-bit flag rule.
    if (!insn.two_byte_opcode && !insn.address_size_prefix && !insn.lock_prefix &&
            insn.operand_size_prefix && !insn.rex.w && insn.rep_mode == amd64_jit_rep_none &&
            insn.has_modrm && amd64_modrm_mod(insn.modrm) != 3 && insn.opcode == 0x3b) {
        unsigned long meta, disp;
        if (!gen_amd64_decode_mem_meta(state, tlb, &insn, 16, &meta, &disp, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        state->amd64_ip = next_ip;
        amd64_jit_debug("regmem-cmp16 ip=%llx next=%llx",
                (unsigned long long) insn.start_ip, (unsigned long long) next_ip);
        gen_amd64_writeback_reg_cache(state);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_regmem_cmp16(void);
        gen(state, (unsigned long) gadget_amd64_regmem_cmp16);
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }
    if (!insn.two_byte_opcode && !insn.address_size_prefix && !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none &&
            insn.has_modrm && amd64_modrm_mod(insn.modrm) != 3 && insn.opcode == 0x39) {
        unsigned size = insn.rex.w ? 64 : (insn.operand_size_prefix ? 16 : 32);
        unsigned reg_id = amd64_modrm_reg(insn.modrm) | (insn.rex.r ? 8 : 0);
        unsigned long meta, disp;
        if (!gen_amd64_decode_mem_meta(state, tlb, &insn, size, &meta, &disp, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        state->amd64_ip = next_ip;
        amd64_jit_debug("cmp-memreg ip=%llx reg=%u size=%u next=%llx",
                (unsigned long long) insn.start_ip, reg_id, size,
                (unsigned long long) next_ip);
        gen_amd64_writeback_reg_cache(state);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_cmp_memreg32(void), gadget_amd64_cmp_memreg64(void),
                gadget_amd64_cmp_memreg16(void);
        gen(state, (unsigned long) (size == 64 ? gadget_amd64_cmp_memreg64
                                  : size == 16 ? gadget_amd64_cmp_memreg16
                                               : gadget_amd64_cmp_memreg32));
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen(state, (unsigned long) reg_id);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }
#endif
#if defined(__aarch64__)
    // Native byte ALU with a memory operand, mod!=3, no LOCK (locked byte RMW stays on
    // the helper, which does a host atomic):
    //   reg <- mem : 02/0a/22/2a/32/3a  read-only memory    gadget_amd64_byte_alu_regmem
    //   mem <- reg : 00/08/20/28/30     read-modify-write   gadget_amd64_byte_alu_memreg
    //   flags only : 38 CMP, 84 TEST    read-only memory    gadget_amd64_byte_cmp_memreg
    // ADC/SBB (10/12/18/1a) keep bridging: they take CF in, which byte_compute lacks.
    if (!insn.two_byte_opcode && !insn.address_size_prefix && !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.has_modrm &&
            amd64_modrm_mod(insn.modrm) != 3 &&
            (insn.opcode == 0x00 || insn.opcode == 0x02 || insn.opcode == 0x08 ||
             insn.opcode == 0x0a || insn.opcode == 0x20 || insn.opcode == 0x22 ||
             insn.opcode == 0x28 || insn.opcode == 0x2a || insn.opcode == 0x30 ||
             insn.opcode == 0x32 || insn.opcode == 0x38 || insn.opcode == 0x3a ||
             insn.opcode == 0x84)) {
        unsigned group = insn.opcode == 0x84 ? 4 : ((insn.opcode >> 3) & 7);
        bool reg_is_dst = insn.opcode != 0x84 && (insn.opcode & 2) != 0;
        unsigned raw_reg = amd64_modrm_reg(insn.modrm);
        unsigned reg_id = raw_reg | (insn.rex.r ? 8 : 0);
        bool is_high = !insn.rex.present && raw_reg >= 4;
        unsigned slot = is_high ? raw_reg - 4 : reg_id;
        unsigned long meta, disp;
        if (!gen_amd64_decode_mem_meta(state, tlb, &insn, 8, &meta, &disp, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        {
            // cmp/test with a byte register, any of the sixteen low bytes:
            // amd64_scb (op 0 cmp m8,r8 / 1 cmp r8,m8 / 2 test).
            unsigned slot;
            unsigned long word;
            if ((insn.opcode == 0x38 || insn.opcode == 0x3a || insn.opcode == 0x84) &&
                    amd64_low_byte_reg(&insn, reg_id) &&
                    (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_MEMR) &&
                    gen_amd64_m16_operand(state, &insn, meta, disp, next_ip, &slot, &word)) {
                extern void (*const amd64_scb_gadgets[])(void);
                unsigned op = insn.opcode == 0x38 ? 0 : insn.opcode == 0x3a ? 1 : 2;
                state->amd64_ip = next_ip;
                state->amd64_deferred_rip_valid = false; // the gadget publishes the rip
                gen(state, (unsigned long) amd64_scb_gadgets[(op * 16 + reg_id) * 18 + slot]);
                gen(state, word);
                gen(state, (unsigned long) insn.start_ip);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
        }
        extern void gadget_amd64_byte_alu_regmem(void), gadget_amd64_byte_alu_memreg(void),
                gadget_amd64_byte_cmp_memreg(void);
        void (*g)(void);
        if (reg_is_dst)
            g = gadget_amd64_byte_alu_regmem;
        else if (group == 7 || insn.opcode == 0x84)
            g = gadget_amd64_byte_cmp_memreg;
        else
            g = gadget_amd64_byte_alu_memreg;
        unsigned long bpacked = (unsigned long) group | ((unsigned long) slot << 4) |
            ((unsigned long) (is_high ? 1 : 0) << 8);
        state->amd64_ip = next_ip;
        amd64_jit_debug("byte-alu-mem ip=%llx op=%02x grp=%u slot=%u hi=%u next=%llx",
                (unsigned long long) insn.start_ip, insn.opcode, group, slot,
                (unsigned) is_high, (unsigned long long) next_ip);
        if (g == gadget_amd64_byte_alu_regmem)
            gen_amd64_sync_for_dst(state, slot);
        else
            gen_amd64_writeback_reg_cache(state);
        gen_amd64_flush_rip(state);
        gen(state, (unsigned long) g);
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen(state, bpacked);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }
    // Every other ALU r/m form with a memory operand -- 8/16-bit, ADC/SBB,
    // LOCK on the RMW directions, TEST r/m, reg -- through the general
    // amd64_alu_mem gadgets.
    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.has_modrm &&
            amd64_modrm_mod(insn.modrm) != 3 &&
            ((insn.opcode < 0x40 && (insn.opcode & 7) <= 3) ||
             insn.opcode == 0x84 || insn.opcode == 0x85)) {
        bool test = insn.opcode >= 0x84;
        unsigned op = test ? 8 : (insn.opcode >> 3) & 7;
        unsigned size = (insn.opcode & 1) == 0 ? 8
            : (insn.rex.w ? 64 : (insn.operand_size_prefix ? 16 : 32));
        int r = gen_amd64_alu_mem(state, tlb, &insn, size, op,
                !test && (insn.opcode & 2) != 0, 0);
        if (r > 0)
            return true;
        if (r == 0)
            return false;
        state->amd64_ip = state->amd64_orig_ip;
        state->amd64_fallback_to_interp = true;
        return false;
    }
#endif
    // (ALU, TEST, MOV, LEA and MOVSXD with a memory operand are all the arms
    // above; what they decline is 0x67, the interpreter's.)

    // Native imm-to-mem ALU: [mem] <op>= imm for ADD (/0), OR (/1), AND (/4), SUB (/5),
    // XOR (/6) -- RMW -- and CMP (/7) -- flags only, no store -- mod!=3, 32/64-bit
    // (0x81 imm32, 0x83 imm8 sign-extended; no 0x66). CMP [mem],imm was the SHA-512/
    // crypt hot-loop bottleneck (it block-bridged); its flags use the same
    // amd64_cached_set_addsub_flags as native CMP 0x3b/0x39 so they are bit-exact.
    // adc/sbb-imm (/2,/3), byte (0x80) and 16-bit keep bridging.
    // seg_prefix is accepted: amd64_vmem_addr adds the FS or GS base for its bit,
    // and `cmpq $0, %fs:...` / `addl $1, %fs:...` are how TLS flags and counters
    // get touched -- opcode 83 was 5.4% of the remaining bridges.
    // lock_prefix and operand_size_prefix are accepted here and sorted out
    // below: LOCK on the five RMW groups goes to the native LL/SC gadgets,
    // and 0x66 is taken for every group (imm_cmp16, imm_arith16, imm_logic16)
    // except with LOCK. Everything else with either prefix bridges as before.
    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.has_modrm &&
            amd64_modrm_mod(insn.modrm) != 3 &&
            (insn.opcode == 0x81 || insn.opcode == 0x83) &&
            !insn.lock_prefix &&   /* LOCK: the general amd64_alu_mem arm below */
            (amd64_modrm_reg(insn.modrm) == 0 || amd64_modrm_reg(insn.modrm) == 1 ||
             amd64_modrm_reg(insn.modrm) == 4 || amd64_modrm_reg(insn.modrm) == 5 ||
             amd64_modrm_reg(insn.modrm) == 6 || amd64_modrm_reg(insn.modrm) == 7)) {
        unsigned size = insn.rex.w ? 64 : (insn.operand_size_prefix ? 16 : 32);
        unsigned group = amd64_modrm_reg(insn.modrm);
        bool is_logic = group == 1 || group == 4 || group == 6;
        bool is_cmp = group == 7;
        unsigned long meta, disp;
        if (!gen_amd64_decode_mem_meta(state, tlb, &insn, size, &meta, &disp, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        long imm;  // next_ip points at the immediate after the addressing bytes
        if (insn.opcode == 0x83) {
            int8_t imm8;
            if (!tlb_read(tlb, next_ip, &imm8, sizeof(imm8))) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            imm = imm8;
            next_ip += sizeof(imm8);
        } else {
            // With a 0x66 prefix, 0x81 carries an imm16, not an imm32. Reading
            // four bytes here put next_ip two bytes past the instruction and
            // desynced the whole block -- cc1 segfaulted on the very next
            // compile. 0x83 is imm8 at every operand size and never had this.
            if (insn.operand_size_prefix) {
                int16_t imm16;
                if (!tlb_read(tlb, next_ip, &imm16, sizeof(imm16))) {
                    state->amd64_ip = state->amd64_orig_ip;
                    state->amd64_fallback_to_interp = true;
                    return false;
                }
                imm = imm16;
                next_ip += sizeof(imm16);
            } else {
                        int32_t imm32;
            if (!tlb_read(tlb, next_ip, &imm32, sizeof(imm32))) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            imm = imm32;
            next_ip += sizeof(imm32);
            }
        }
        state->amd64_ip = next_ip;
        amd64_jit_debug("imm-alu ip=%llx grp=%u logic=%d cmp=%d size=%u imm=%lx meta=%lx disp=%lx next=%llx",
                (unsigned long long) insn.start_ip, group, is_logic, is_cmp, size,
                (unsigned long) imm, meta, disp, (unsigned long long) next_ip);
#if defined(__aarch64__)
        if (!is_cmp && (size == 32 || size == 64) && !insn.lock_prefix &&
                (group == 0 || group == 1 || group == 4 || group == 5 || group == 6) &&
                (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_MEMR)) {
            // add/or/and/sub/xor [mem], imm on the register cache (math.S
            // amd64_sri, ops add sub or and xor).
            unsigned slot;
            unsigned long word;
            if (gen_amd64_m16_operand(state, &insn, meta, disp, next_ip, &slot, &word)) {
                extern void (*const amd64_sri_gadgets[])(void);
                unsigned op = group == 0 ? 0 : group == 5 ? 1 : group == 1 ? 2 : group == 4 ? 3 : 4;
                state->amd64_deferred_rip_valid = false; // the gadget publishes the rip
                gen(state, (unsigned long) amd64_sri_gadgets[(op * 2 + (size == 64)) * 18 + slot]);
                gen(state, word);
                gen(state, (unsigned long) insn.start_ip);
                gen(state, (unsigned long) imm);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
        }
        if (is_cmp && (size == 32 || size == 64) && !insn.lock_prefix &&
                (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_MEMR)) {
            // cmp [mem], imm on the register cache (math.S amd64_scmi).
            unsigned slot;
            unsigned long word;
            if (gen_amd64_m16_operand(state, &insn, meta, disp, next_ip, &slot, &word)) {
                extern void (*const amd64_scmi_gadgets[])(void);
                state->amd64_deferred_rip_valid = false; // the gadget publishes the rip
                gen(state, (unsigned long) amd64_scmi_gadgets[(size == 64) * 18 + slot]);
                gen(state, word);
                gen(state, (unsigned long) insn.start_ip);
                gen(state, (unsigned long) imm);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
        }
#endif
        gen_amd64_writeback_reg_cache(state);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_imm_arith32(void), gadget_amd64_imm_arith64(void),
                gadget_amd64_imm_logic32(void), gadget_amd64_imm_logic64(void),
                gadget_amd64_imm_cmp32(void), gadget_amd64_imm_cmp64(void);
        if (is_cmp) {
            // CMP: flags only, no store -> imm_cmp gadget (meta/disp/next_ip/imm).
            extern void gadget_amd64_imm_cmp16(void);
            gen(state, (unsigned long) (size == 64 ? gadget_amd64_imm_cmp64
                        : size == 16 ? gadget_amd64_imm_cmp16 : gadget_amd64_imm_cmp32));
            gen(state, meta);
            gen(state, disp);
            gen(state, (unsigned long) next_ip);
            gen(state, (unsigned long) imm);
        } else {
            void (*g)(void);
            extern void gadget_amd64_imm_logic16(void), gadget_amd64_imm_arith16(void);
            if (is_logic)
                g = size == 64 ? gadget_amd64_imm_logic64
                  : size == 16 ? gadget_amd64_imm_logic16 : gadget_amd64_imm_logic32;
            else
                g = size == 64 ? gadget_amd64_imm_arith64
                  : size == 16 ? gadget_amd64_imm_arith16 : gadget_amd64_imm_arith32;
            gen(state, (unsigned long) g);
            gen(state, meta);
            gen(state, disp);
            gen(state, (unsigned long) next_ip);
            gen(state, (unsigned long) imm);
            gen(state, (unsigned long) group);
        }
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    // Native CMP byte [mem], imm8 (0x80 /7), mod!=3 -- the byte sibling of the imm-cmp
    // above and the other crypt hot-loop block-bridge. Flags only, 8-bit. An FS/GS
    // override rides in the meta word (`cmpb $0, %fs:(%rax)`: TLS flags).
    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.has_modrm &&
            amd64_modrm_mod(insn.modrm) != 3 &&
            insn.opcode == 0x80 && amd64_modrm_reg(insn.modrm) == 7) {
        unsigned long meta, disp;
        if (!gen_amd64_decode_mem_meta(state, tlb, &insn, 8, &meta, &disp, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        int8_t imm8;
        if (!tlb_read(tlb, next_ip, &imm8, sizeof(imm8))) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        long imm = imm8;
        next_ip += sizeof(imm8);
        state->amd64_ip = next_ip;
        amd64_jit_debug("imm-cmp8 ip=%llx imm=%lx meta=%lx disp=%lx next=%llx",
                (unsigned long long) insn.start_ip, (unsigned long) imm,
                meta, disp, (unsigned long long) next_ip);
#if defined(__aarch64__)
        if (!insn.seg_prefix && gen_amd64_byte_imm_mem(state, &insn, meta, disp, next_ip, 0, imm)) {
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
#endif
        gen_amd64_writeback_reg_cache(state);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_imm_cmp8(void);
        gen(state, (unsigned long) gadget_amd64_imm_cmp8);
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen(state, (unsigned long) imm);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

#if defined(__aarch64__)
    // Native op byte [mem], imm8 (0x80 /0,/1,/4,/5,/6 = ADD/OR/AND/SUB/XOR), mod!=3 RMW.
    // CMP (/7) is the imm_cmp8 clause above; ADC/SBB (/2,/3) bridge. seg_prefix is
    // accepted: amd64_vmem_addr adds the FS or GS base for its bit in meta, the same
    // way the 32/64 imm-to-mem arm takes it (`orb $1, %fs:...` is a TLS flag set).
    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.has_modrm &&
            amd64_modrm_mod(insn.modrm) != 3 && insn.opcode == 0x80 &&
            (amd64_modrm_reg(insn.modrm) == 0 || amd64_modrm_reg(insn.modrm) == 1 ||
             amd64_modrm_reg(insn.modrm) == 4 || amd64_modrm_reg(insn.modrm) == 5 ||
             amd64_modrm_reg(insn.modrm) == 6)) {
        unsigned group = amd64_modrm_reg(insn.modrm);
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
        amd64_jit_debug("byte-imm-mem ip=%llx grp=%u imm=%lx meta=%lx disp=%lx next=%llx",
                (unsigned long long) insn.start_ip, group, (unsigned long) imm,
                meta, disp, (unsigned long long) next_ip);
        gen_amd64_writeback_reg_cache(state);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_byte_imm_mem(void);
        gen(state, (unsigned long) gadget_amd64_byte_imm_mem);
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen(state, (unsigned long) imm);
        gen(state, (unsigned long) group);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }
#endif

    // Native MOV [mem], imm -- store an immediate (0xc6 imm8, 0xc7 imm32
    // sign-extended). Group 0 only; c6/c7 with a nonzero group is #UD. mod!=3
    // (a register destination is the separate mov_imm_reg path). `movl/movq
    // $imm,(mem)` was ~7% of the remaining bridges. FS accepted; a byte or word
    // store never crosses a page.
    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            !insn.lock_prefix && insn.rep_mode == amd64_jit_rep_none &&
            insn.has_modrm && amd64_modrm_mod(insn.modrm) != 3 &&
            amd64_modrm_reg(insn.modrm) == 0 &&
            (insn.opcode == 0xc6 || insn.opcode == 0xc7)) {
        unsigned size = insn.opcode == 0xc6 ? 8
            : (insn.rex.w ? 64 : (insn.operand_size_prefix ? 16 : 32));
        unsigned long meta, disp;
        if (!gen_amd64_decode_mem_meta(state, tlb, &insn, size, &meta, &disp, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        long imm;
        if (insn.opcode == 0xc6) {
            int8_t imm8;
            if (!tlb_read(tlb, next_ip, &imm8, sizeof(imm8))) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            imm = imm8;
            next_ip += 1;
        } else if (insn.operand_size_prefix) {
            int16_t imm16;
            if (!tlb_read(tlb, next_ip, &imm16, sizeof(imm16))) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            imm = imm16;
            next_ip += 2;
        } else {
            int32_t imm32;
            if (!tlb_read(tlb, next_ip, &imm32, sizeof(imm32))) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            imm = imm32;   // sign-extended to 64 for the c7 REX.W form
            next_ip += 4;
        }
        extern void gadget_amd64_mov_imm_mem8(void), gadget_amd64_mov_imm_mem16(void),
                gadget_amd64_mov_imm_mem32(void), gadget_amd64_mov_imm_mem64(void);
        void (*g)(void) = size == 8 ? gadget_amd64_mov_imm_mem8
            : size == 16 ? gadget_amd64_mov_imm_mem16
            : size == 32 ? gadget_amd64_mov_imm_mem32 : gadget_amd64_mov_imm_mem64;
        state->amd64_ip = next_ip;
        amd64_jit_debug("mov-imm-mem ip=%llx size=%u imm=%lx next=%llx",
                (unsigned long long) insn.start_ip, size, imm,
                (unsigned long long) next_ip);
#if defined(__aarch64__)
        {
            // On the register cache (math.S amd64_ssi).
            unsigned slot;
            unsigned long word;
            if (!insn.lock_prefix && (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_MEMR) &&
                    gen_amd64_m16_operand(state, &insn, meta, disp, next_ip, &slot, &word)) {
                extern void (*const amd64_ssi_gadgets[])(void);
                unsigned si = size == 8 ? 0 : size == 16 ? 1 : size == 32 ? 2 : 3;
                state->amd64_deferred_rip_valid = false; // the gadget publishes the rip
                gen(state, (unsigned long) amd64_ssi_gadgets[si * 18 + slot]);
                gen(state, word);
                gen(state, (unsigned long) insn.start_ip);
                gen(state, (unsigned long) imm);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
        }
#endif
        gen_amd64_writeback_reg_cache(state);
        gen_amd64_flush_rip(state);
        gen(state, (unsigned long) g);
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen(state, (unsigned long) imm);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

#if defined(__aarch64__)
    // <alu> r/m, imm (80/81/83) with a memory operand, every width and group
    // the native arms above leave (8/16-bit, ADC/SBB, LOCK): amd64_alu_mem.
    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.has_modrm &&
            amd64_modrm_mod(insn.modrm) != 3 &&
            (insn.opcode == 0x80 || insn.opcode == 0x81 || insn.opcode == 0x83)) {
        unsigned size = insn.opcode == 0x80 ? 8
            : (insn.rex.w ? 64 : (insn.operand_size_prefix ? 16 : 32));
        unsigned imm_bytes = insn.opcode == 0x81 ? (size == 16 ? 2 : 4) : 1;
        int r = gen_amd64_alu_mem(state, tlb, &insn, size, amd64_modrm_reg(insn.modrm), false, imm_bytes);
        if (r > 0)
            return true;
        if (r == 0)
            return false;
        state->amd64_ip = state->amd64_orig_ip;
        state->amd64_fallback_to_interp = true;
        return false;
    }
#endif
    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.has_modrm &&
            (insn.opcode == 0x80 || insn.opcode == 0x81 ||
             insn.opcode == 0x83 || insn.opcode == 0xc0 ||
             insn.opcode == 0xc1 || insn.opcode == 0xc6 ||
             insn.opcode == 0xc7)) {
        // Memory-form cmp imm (groups /7) is now native above for all of 0x80/0x81/
        // 0x83 (it was the crypt/login hot-loop bottleneck). The remaining memory-form
        // 0x80/0x81/0x83 groups here go through the amd64_jit_modrm_imm helper, which
        // (unlike the old cmp bridge) does not end the JIT block.
        if (!gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        if (insn.opcode == 0x80 || insn.opcode == 0x83 ||
                insn.opcode == 0xc0 || insn.opcode == 0xc1 ||
                insn.opcode == 0xc6) {
            next_ip += sizeof(uint8_t);
        } else {
            next_ip += insn.operand_size_prefix ? sizeof(uint16_t) : sizeof(uint32_t);
        }
        // The arms above take every valid shape; what reaches here is LOCK
        // (only the 80/81/83 memory forms may have it) or C6/C7 /1-/7: #UD.
        return gen_amd64_ud(state);
    }

#if defined(__aarch64__)
    // MOVBE (0F 38 F0 /r, F1 /r; memory only, a register operand #UD; 0x66 a
    // word, REX.W a qword; F2 is CRC32, above, and F3 #UD): math.S
    // amd64_movbe_ld/st.
    if (!insn.address_size_prefix && !insn.lock_prefix && insn.two_byte_opcode && insn.op2 == 0x38 &&
            insn.rep_mode == amd64_jit_rep_none) {
        byte_t op3 = 0, modrm3 = 0;
        if (tlb_read(tlb, state->amd64_ip, &op3, 1) && (op3 == 0xf0 || op3 == 0xf1) &&
                tlb_read(tlb, state->amd64_ip + 1, &modrm3, 1)) {
            if (amd64_modrm_mod(modrm3) == 3)
                return gen_amd64_ud(state);
            struct amd64_jit_insn m3 = insn;
            m3.modrm = modrm3;
            m3.has_modrm = true;
            state->amd64_ip += 1;               // the decoders start at the ModRM
            unsigned size = insn.rex.w ? 64 : insn.operand_size_prefix ? 16 : 32;
            unsigned long meta = 0, disp = 0;
            if (!gen_amd64_decode_mem_meta(state, tlb, &m3, size, &meta, &disp, &next_ip)) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            state->amd64_ip = next_ip;
            extern void gadget_amd64_movbe_ld(void), gadget_amd64_movbe_st(void);
            gen_amd64_flush_reg_cache(state);
            gen_amd64_flush_rip(state);
            gen(state, (unsigned long) (op3 == 0xf0 ? gadget_amd64_movbe_ld : gadget_amd64_movbe_st));
            gen(state, meta);
            gen(state, disp);
            gen(state, (unsigned long) next_ip);
            gen(state, size == 16 ? 1 : size == 32 ? 2 : 3);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
    }
#endif

    // The rest of the three-byte maps (0F 38, 0F 3A): every valid shape AOK
    // advertises is a gadget arm above (SSSE3, SSE4.1, SSE4.2, MOVBE); what
    // reaches here -- SHA and ADX, which CPUID does not advertise,
    // and the encodings x86 does not have -- is #UD, as on a CPU without them
    // (tests/manual/x86/amd64_sse_ud.c checks the maps form by form).
    if (insn.two_byte_opcode && (insn.op2 == 0x38 || insn.op2 == 0x3a) && !insn.address_size_prefix) {
        state->amd64_ip = state->amd64_orig_ip;
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        gen_amd64_raise_gadget(state, INT_UNDEFINED, (unsigned long) state->amd64_orig_ip);
        gen_exit(state);
        return false;
    }
