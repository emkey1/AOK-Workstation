// Part of jit/gen.c, which #includes it here: gen_step_arm64's families for
// moves and arithmetic, general-register loads and stores, and SIMD loads,
// stores and moves. Not compiled on its own: kept in gen.c's translation unit,
// which every part of the translator shares: gen() and the gadget macros inline
// into each emission.

// gen_step_arm64's arms for MOPS, the moves and ADR, and the add/subtract and
// logical families.
static int gen_arm64_moves_arith(struct gen_state *state, struct tlb *tlb, uint32_t insn,
        bool arm64_flags_were_live) {
    // FEAT_MOPS: CPYF* (o0=0) / CPY* (o0=1), op1 = P/M/E stage 0-2, and
    // SET* (o0=0, op1=3, op2<15:14> = stage). 00 011 o0 01 op1 0 Rs op2 01
    // Rn Rd. Any op2 hint (unprivileged, non-temporal) is the same thing
    // for user code. SETG* (o0=1, op1=3) needs MTE: undefined. The
    // register overlaps and 31s the architecture calls CONSTRAINED
    // UNPREDICTABLE are undefined here. The mops gadget (control.S) does the work.
    if ((insn & 0xfb200c00) == 0x19000400) {
        extern void gadget_arm64_mops(void);
        unsigned rd = insn & 0x1f, rn = (insn >> 5) & 0x1f, rs = (insn >> 16) & 0x1f;
        bool o0 = (insn >> 26) & 1;
        unsigned op1 = (insn >> 22) & 3;
        if (op1 == 3) {
            if (o0 || ((insn >> 14) & 3) == 3 || rd == 31 || rn == 31 ||
                    rd == rn || rs == rd || rs == rn)
                return gen_arm64_undefined(state);
        } else if (rd == 31 || rn == 31 || rs == 31 ||
                rd == rn || rs == rd || rs == rn) {
            return gen_arm64_undefined(state);
        }
        gen(state, (unsigned long) gadget_arm64_mops);
        gen(state, insn);
        gen(state, state->arm64_orig_ip);
        return 1;
    }

    // Move wide (immediate): MOVN/MOVZ/MOVK — same mask as
    // emu/arm64_interp.c's arm64_execute() (bits[28:23]=100101).
    if ((insn & 0x1f800000) == 0x12800000) {
        bool sf = (insn >> 31) & 1;
        unsigned opc = (insn >> 29) & 0x3;
        unsigned hw = (insn >> 21) & 0x3;
        uint64_t imm16 = (insn >> 5) & 0xffff;
        unsigned rd = insn & 0x1f;
        if (!sf && hw >= 2) {
            return gen_arm64_undefined(state);
        }
        if (opc == 0b01) {
            return gen_arm64_undefined(state);
        }
        // To XZR it does nothing. HotSpot marks every call it compiles with a
        // NOP and two of these (its "post-call nop"), so Java runs them often.
        if (rd == 31) {
            state->arm64_flags_live = arm64_flags_were_live;
            return 1;
        }
        if (opc != 0b11) {
            // MOVZ/MOVN: the result is fully compile-time known. Fold any
            // immediately-following MOVKs to the same rd/sf into the
            // constant (gcc's standard big-immediate/address build), same
            // lookahead-consume precedent as gen_arm64_peek_bcond. An
            // sf=0 MOVK with hw>=2 is unallocated — decline to fold it so
            // it reaches its own gen_step and takes the undefined path.
            extern void gadget_arm64_mov_const(void);
            uint64_t value = imm16 << (hw * 16);
            if (opc == 0b00)
                value = ~value;
            if (!sf)
                value &= 0xffffffff;
            uint32_t next;
            // gen_arm64_fits_block: stop folding at the page budget — the
            // unconsumed MOVK simply decodes on its own (movk_fast below)
            // in a later step/block, an identical result.
            while (gen_arm64_fits_block(state, state->arm64_ip + 4) &&
                    tlb_read(tlb, state->arm64_ip, &next, sizeof(next)) &&
                    (next & 0x7f800000) == 0x72800000 && // MOVK
                    ((next >> 31) & 1) == (unsigned) sf &&
                    (next & 0x1f) == rd &&
                    (sf || ((next >> 21) & 0x3) < 2)) {
                unsigned hw2 = (next >> 21) & 0x3;
                uint64_t imm2 = (next >> 5) & 0xffff;
                value = (value & ~(0xffffULL << (hw2 * 16))) | (imm2 << (hw2 * 16));
                state->arm64_ip += 4; // consume the MOVK too
            }
            gen(state, (unsigned long) gadget_arm64_mov_const);
            gen(state, offsetof(struct cpu_state, arm64_regs) + rd * 8);
            gen(state, value);
            return 1;
        }
        {
            // MOVK with a runtime-live old value: compile-time-shifted
            // insert under a keep-mask (math.S's movk_fast). The sf=0
            // upper-32 clear rides in the mask.
            extern void gadget_arm64_movk_fast(void);
            uint64_t mask = ~(0xffffULL << (hw * 16));
            if (!sf)
                mask &= 0xffffffff;
            gen(state, (unsigned long) gadget_arm64_movk_fast);
            gen(state, offsetof(struct cpu_state, arm64_regs) + rd * 8);
            gen(state, imm16 << (hw * 16));
            gen(state, mask);
            return 1;
        }
    }

    // ADR/ADRP — mask matches arm64_execute()'s (bits[28:24]=10000). Target
    // is computed here at compile time (PC is compile-time known) rather
    // than by the gadget at runtime — see math.S's adr gadget comment.
    if ((insn & 0x1f000000) == 0x10000000) {
        unsigned rd = insn & 0x1f;
        bool is_adrp = (insn >> 31) & 1;
        int64_t imm = arm64_adr_imm(insn); // shared with emu/arm64_interp.c's decoder
        uint64_t target = is_adrp
            ? (state->arm64_orig_ip & ~(uint64_t) 0xfff) + ((uint64_t) imm << 12)
            : state->arm64_orig_ip + (uint64_t) imm;
        // adrp+add page-address formation: `adrp rd, X; add rd, rd, #lo`
        // completes the target at compile time, so fold the pair into the
        // one adr gadget (measured 1.8-3.8% of static instructions on
        // Alpine aarch64 busybox/musl). Same consumption rules as the
        // other fusions here: page budget checked, and a jump landing on
        // the consumed add just compiles it as its own block. rd==31 is
        // excluded: ADR's 31 is XZR but ADD-immediate's is SP, and the
        // fold's same-register requirement would conflate them.
        uint32_t next;
        if (rd != 31 && gen_arm64_fits_block(state, state->arm64_ip + 4) &&
                tlb_read(tlb, state->arm64_ip, &next, sizeof(next)) &&
                (next & 0xffc00000) == 0x91000000 && // ADD Xd, Xn, #imm12 (sf=1, no S, shift 0)
                (next & 0x1f) == rd && ((next >> 5) & 0x1f) == rd) {
            target += (next >> 10) & 0xfff;
            state->arm64_ip += 4;
        }
        // The address is a constant: mov_const stores it, where the adr
        // gadget unpacks the register and 48 bits of address from one word.
        // (The same 48 bits, so an ADR whose arithmetic wraps reads alike.)
        if (rd != 31 && arm64_fuse_pass_enabled(JIT_FUSE_A64_OSPEC)) {
            extern void gadget_arm64_mov_const(void);
            gen(state, (unsigned long) gadget_arm64_mov_const);
            gen(state, offsetof(struct cpu_state, arm64_regs) + rd * 8);
            gen(state, target & 0xffffffffffffULL);
            return 1;
        }
        gen(state, (unsigned long) gadget_arm64_adr);
        gen(state, (rd & 0x1f) | ((target & 0xffffffffffffULL) << 8));
        return 1;
    }

    // Add/subtract (immediate) — mask matches arm64_execute()'s
    // (bits[28:24]=10001, flattened form). Params packed exactly as
    // jit/guest-arm64/math.S's add_imm/sub_imm gadgets expect
    // (adapted from OpenMinis' math.S): rd | rn<<8 | imm12<<16 | sf<<28 |
    // S<<29 | sh<<30.
    if ((insn & 0x1f000000) == 0x11000000) {
        unsigned rd = insn & 0x1f;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned imm12 = (insn >> 10) & 0xfff;
        bool sh = (insn >> 22) & 1;
        bool S = (insn >> 29) & 1;
        bool op_sub = (insn >> 30) & 1;
        bool sf = (insn >> 31) & 1;
        // Fast path (the specialization pass — see math.S's fast-gadget
        // header): op/width/flags baked at compile time, immediate
        // pre-shifted. SP-involving forms (rd/rn = 31) keep the generic
        // gadget, except the very hot CMP/CMN alias (S=1, rd=31).
        // Offset-fed (alu_spec.S): SP is just another slot, so `add x, sp, #`
        // `mov x, sp` and the writes to SP qualify too. S with rd = 31, CMP, has
        // its own fusion-aware path below.
        if (!S && arm64_fuse_pass_enabled(JIT_FUSE_A64_OSPEC)) {
            extern void gadget_arm64_ospec_addi64(void), gadget_arm64_ospec_addi32(void);
            extern void gadget_arm64_ospec_subi64(void), gadget_arm64_ospec_subi32(void);
            static void (*const t[2][2])(void) = { // [op_sub][sf]
                {gadget_arm64_ospec_addi32, gadget_arm64_ospec_addi64},
                {gadget_arm64_ospec_subi32, gadget_arm64_ospec_subi64}};
            uint64_t imm = (uint64_t) imm12 << (sh ? 12 : 0);
            gen(state, (unsigned long) t[op_sub][sf]);
            gen(state, arm64_xsp_off(rd));
            gen(state, arm64_xsp_off(rn));
            gen(state, imm);
            return 1;
        }
        if (rn != 31 && (rd != 31 || S)) {
            extern void gadget_arm64_addi_fast64(void), gadget_arm64_addi_fast32(void);
            extern void gadget_arm64_subi_fast64(void), gadget_arm64_subi_fast32(void);
            extern void gadget_arm64_addsi_fast64(void), gadget_arm64_addsi_fast32(void);
            extern void gadget_arm64_subsi_fast64(void), gadget_arm64_subsi_fast32(void);
            extern void gadget_arm64_cmpi_fast64(void), gadget_arm64_cmpi_fast32(void);
            extern void gadget_arm64_cmni_fast64(void), gadget_arm64_cmni_fast32(void);
            uint64_t imm = (uint64_t) imm12 << (sh ? 12 : 0);
            if (S && rd == 31) {
                if (op_sub) { // CMP: try single-gadget fusion with a following B.cond
                    extern void *const arm64_fused_cmpi64_table[14];
                    extern void *const arm64_fused_cmpi32_table[14];
                    uint64_t taken, fallthrough;
                    void *fused = gen_arm64_peek_bcond(state, tlb,
                            sf ? arm64_fused_cmpi64_table : arm64_fused_cmpi32_table,
                            &taken, &fallthrough);
                    if (fused != NULL) {
                        gen(state, (unsigned long) fused);
                        gen(state, rn);
                        gen(state, imm);
                        gen(state, taken | 0x8000000000000000ULL);
                        state->jump_ip[0] = state->size - 1;
                        gen(state, fallthrough | 0x8000000000000000ULL);
                        state->jump_ip[1] = state->size - 1;
                        return 0; // the fused pair ends the block
                    }
                }
                {
                    extern void gadget_arm64_ospec_cmpi64(void), gadget_arm64_ospec_cmpi32(void);
                    extern void gadget_arm64_ospec_cmni64(void), gadget_arm64_ospec_cmni32(void);
                    static void (*const ot[2][2])(void) = { // [op_sub][sf]
                        {gadget_arm64_ospec_cmni32, gadget_arm64_ospec_cmni64},
                        {gadget_arm64_ospec_cmpi32, gadget_arm64_ospec_cmpi64}};
                    if (gen_arm64_ospec(state, ot[op_sub][sf], 2, arm64_x_off(rn), imm, 0, 0)) {
                        state->arm64_flags_live = true;
                        return 1;
                    }
                }
                static void *const cmp_t[2][2] = { // [op_sub][sf]
                    {(void *) gadget_arm64_cmni_fast32, (void *) gadget_arm64_cmni_fast64},
                    {(void *) gadget_arm64_cmpi_fast32, (void *) gadget_arm64_cmpi_fast64}};
                gen(state, (unsigned long) cmp_t[op_sub][sf]);
                gen(state, rn);
                gen(state, imm);
                state->arm64_flags_live = true;
                return 1;
            }
            if (S && op_sub) { // SUBS with result (loop counters): try fusion
                extern void *const arm64_fused_subsi64_table[14];
                extern void *const arm64_fused_subsi32_table[14];
                uint64_t taken, fallthrough;
                void *fused = gen_arm64_peek_bcond(state, tlb,
                        sf ? arm64_fused_subsi64_table : arm64_fused_subsi32_table,
                        &taken, &fallthrough);
                if (fused != NULL) {
                    gen(state, (unsigned long) fused);
                    gen(state, rd | ((uint64_t) rn << 8));
                    gen(state, imm);
                    gen(state, taken | 0x8000000000000000ULL);
                    state->jump_ip[0] = state->size - 1;
                    gen(state, fallthrough | 0x8000000000000000ULL);
                    state->jump_ip[1] = state->size - 1;
                    return 0;
                }
            }
            if (S) {
                extern void gadget_arm64_ospec_addsi64(void), gadget_arm64_ospec_addsi32(void);
                extern void gadget_arm64_ospec_subsi64(void), gadget_arm64_ospec_subsi32(void);
                static void (*const ot[2][2])(void) = { // [op_sub][sf]
                    {gadget_arm64_ospec_addsi32, gadget_arm64_ospec_addsi64},
                    {gadget_arm64_ospec_subsi32, gadget_arm64_ospec_subsi64}};
                if (gen_arm64_ospec(state, ot[op_sub][sf], 3, arm64_x_off(rd),
                        arm64_x_off(rn), imm, 0)) {
                    state->arm64_flags_live = true;
                    return 1;
                }
            }
            static void *const t[2][2][2] = { // [op_sub][S][sf]
                {{(void *) gadget_arm64_addi_fast32, (void *) gadget_arm64_addi_fast64},
                 {(void *) gadget_arm64_addsi_fast32, (void *) gadget_arm64_addsi_fast64}},
                {{(void *) gadget_arm64_subi_fast32, (void *) gadget_arm64_subi_fast64},
                 {(void *) gadget_arm64_subsi_fast32, (void *) gadget_arm64_subsi_fast64}}};
            gen(state, (unsigned long) t[op_sub][S][sf]);
            gen(state, rd | ((uint64_t) rn << 8));
            gen(state, imm);
            state->arm64_flags_live = S;
            return 1;
        }
        uint64_t params = rd | ((uint64_t) rn << 8) | ((uint64_t) imm12 << 16)
            | ((uint64_t) sf << 28) | ((uint64_t) S << 29) | ((uint64_t) sh << 30);
        gen(state, (unsigned long) (op_sub ? gadget_arm64_sub_imm : gadget_arm64_add_imm));
        gen(state, params);
        return 1;
    }

    // Logical (immediate): AND/ORR/EOR/ANDS — mask matches
    // arm64_execute()'s (bits[28:23]=100100). The bitmask immediate itself
    // (immN:imms:immr) is decoded once here at compile time via
    // arm64_decode_bitmask_imm (emu/arch/arm64/decode.h, shared with the
    // interpreter -- same "one implementation" discipline as the branch
    // sign-extension fix) and packed into the code stream as a plain
    // 64-bit value; logical.S's gadget never needs to reimplement
    // DecodeBitMasks in assembly. Params: rd | rn<<8 | opc<<16 | sf<<24,
    // then the decoded imm as a second 64-bit word.
    if ((insn & 0x1f800000) == 0x12000000) {
        extern void gadget_arm64_logical_imm(void);
        bool sf = (insn >> 31) & 1;
        unsigned opc = (insn >> 29) & 0x3;
        unsigned N = (insn >> 22) & 1;
        unsigned immr = (insn >> 16) & 0x3f;
        unsigned imms = (insn >> 10) & 0x3f;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        uint64_t imm;
        if ((!sf && N != 0) || !arm64_decode_bitmask_imm(N, imms, immr, sf, &imm)) {
            return gen_arm64_undefined(state);
        }
        // Not with rn = 31: it is XZR here, and the fused gadget would read SP,
        // the slot after x30.
        if (opc == 3 && rn != 31) { // ANDS: try single-gadget fusion with following B.cond
            extern void *const arm64_fused_andsi64_table[14];
            extern void *const arm64_fused_andsi32_table[14];
            uint64_t taken, fallthrough;
            void *fused = gen_arm64_peek_bcond(state, tlb,
                    sf ? arm64_fused_andsi64_table : arm64_fused_andsi32_table,
                    &taken, &fallthrough);
            if (fused != NULL) {
                gen(state, (unsigned long) fused);
                gen(state, rd | ((uint64_t) rn << 8));
                gen(state, imm);
                gen(state, taken | 0x8000000000000000ULL);
                state->jump_ip[0] = state->size - 1;
                gen(state, fallthrough | 0x8000000000000000ULL);
                state->jump_ip[1] = state->size - 1;
                return 0; // the fused pair ends the block
            }
        }
        // Fast path: rn != 31 (not SP/XZR) — opc and sf baked into gadget
        // body, same 16-byte stream as fast_alu_imm (math.S).
        // ANDS with rd=31 (TST) is handled by fast_ands_imm (discards
        // result). AND/ORR/EOR with rd=31 targets SP — the fast gadget
        // handles that too (same SP store as the generic path).
        // Slot-fed, rd = 31 is SP's slot, or for ANDS (TST) the one nothing
        // reads; from XZR the result is a constant (`mov x0, #0xff00ff00...`).
        uint64_t d_slot = opc == 3 ? arm64_xz_dst(rd) : arm64_xsp_off(rd);
        if (rn == 31 && opc != 3 && arm64_fuse_pass_enabled(JIT_FUSE_A64_OSPEC)) {
            extern void gadget_arm64_mov_const(void);
            gen(state, (unsigned long) gadget_arm64_mov_const);
            gen(state, d_slot);
            gen(state, opc == 0 ? 0 : sf ? imm : imm & 0xffffffff);
            return 1;
        }
        if (rn != 31 && arm64_fuse_pass_enabled(JIT_FUSE_A64_OSPEC)) {
            extern void gadget_arm64_ospec_andi64(void), gadget_arm64_ospec_andi32(void);
            extern void gadget_arm64_ospec_orri64(void), gadget_arm64_ospec_orri32(void);
            extern void gadget_arm64_ospec_eori64(void), gadget_arm64_ospec_eori32(void);
            extern void gadget_arm64_ospec_andsi64(void), gadget_arm64_ospec_andsi32(void);
            static void (*const ot[4][2])(void) = { // [opc][sf]
                {gadget_arm64_ospec_andi32, gadget_arm64_ospec_andi64},
                {gadget_arm64_ospec_orri32, gadget_arm64_ospec_orri64},
                {gadget_arm64_ospec_eori32, gadget_arm64_ospec_eori64},
                {gadget_arm64_ospec_andsi32, gadget_arm64_ospec_andsi64}};
            gen(state, (unsigned long) ot[opc][sf]);
            gen(state, d_slot);
            gen(state, arm64_x_off(rn));
            gen(state, imm);
            state->arm64_flags_live = (opc == 3);
            return 1;
        }
        if (rn != 31) {
            extern void gadget_arm64_andi_fast64(void), gadget_arm64_andi_fast32(void);
            extern void gadget_arm64_orri_fast64(void), gadget_arm64_orri_fast32(void);
            extern void gadget_arm64_eori_fast64(void), gadget_arm64_eori_fast32(void);
            extern void gadget_arm64_andsi_fast64(void), gadget_arm64_andsi_fast32(void);
            static void *const t[4][2] = { // [opc][sf]
                {(void *) gadget_arm64_andi_fast32, (void *) gadget_arm64_andi_fast64},
                {(void *) gadget_arm64_orri_fast32, (void *) gadget_arm64_orri_fast64},
                {(void *) gadget_arm64_eori_fast32, (void *) gadget_arm64_eori_fast64},
                {(void *) gadget_arm64_andsi_fast32, (void *) gadget_arm64_andsi_fast64}};
            gen(state, (unsigned long) t[opc][sf]);
            gen(state, rd | ((uint64_t) rn << 8));
            gen(state, imm);
            state->arm64_flags_live = (opc == 3);
            return 1;
        }
        gen(state, (unsigned long) gadget_arm64_logical_imm);
        gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) opc << 16) | ((uint64_t) sf << 24));
        gen(state, imm);
        return 1;
    }

    // Logical (shifted register): AND/ORR/EOR/ANDS/BIC/ORN/EON/BICS,
    // including the "MOV (register)" alias (ORR, Rn=XZR, shift_amount=0).
    // Mask matches bits[28:24]=01010. Params packed to match
    // jit/guest-arm64/dpreg.S's logical_reg gadget (independently
    // written, see that file's header): rd | rn<<5 | rm<<10 |
    // shift_type<<15 | shift_amount<<17 | sf<<23 | opc<<24 | N<<26.
    if ((insn & 0x1f000000) == 0x0a000000) {
        extern void gadget_arm64_logical_reg(void);
        unsigned rd = insn & 0x1f;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned imm6 = (insn >> 10) & 0x3f;
        unsigned rm = (insn >> 16) & 0x1f;
        unsigned N = (insn >> 21) & 1;
        unsigned shift_type = (insn >> 22) & 0x3;
        unsigned opc = (insn >> 29) & 0x3;
        bool sf = (insn >> 31) & 1;
        if (!sf && (imm6 & 0x20)) {
            // 32-bit form only allows a 5-bit shift amount (bit5 of imm6
            // must be 0) -- unallocated otherwise.
            return gen_arm64_undefined(state);
        }
        // Fast paths: the MOV-register alias (ORR, Rn=ZR, shift 0 — the
        // hottest register-form instruction there is) and plain unshifted
        // AND/ORR/EOR/ANDS. Inverted (N=1) and shifted forms fall back.
        if (imm6 == 0 && N == 0 && rd != 31) {
            extern void gadget_arm64_movr_fast64(void), gadget_arm64_movr_fast32(void);
            extern void gadget_arm64_andr_fast64(void), gadget_arm64_andr_fast32(void);
            extern void gadget_arm64_orrr_fast64(void), gadget_arm64_orrr_fast32(void);
            extern void gadget_arm64_eorr_fast64(void), gadget_arm64_eorr_fast32(void);
            extern void gadget_arm64_andsr_fast64(void), gadget_arm64_andsr_fast32(void);
            if (opc == 1 && rn == 31 && rm != 31) { // MOV xd, xm
                extern void gadget_arm64_vspec_umov32(void), gadget_arm64_vspec_umov64(void);
                if (arm64_fuse_pass_enabled(JIT_FUSE_A64_OSPEC)) {
                    gen(state, (unsigned long) (sf ? gadget_arm64_vspec_umov64
                                                   : gadget_arm64_vspec_umov32));
                    gen(state, arm64_x_off(rd));
                    gen(state, arm64_x_off(rm));
                    return 1;
                }
                gen(state, (unsigned long) (sf ? gadget_arm64_movr_fast64
                                               : gadget_arm64_movr_fast32));
                gen(state, rd | ((uint64_t) rm << 8));
                return 1;
            }
            if (rn != 31 && rm != 31) {
                if (opc == 3) { // ANDS: try single-gadget fusion with following B.cond
                    extern void *const arm64_fused_andsr64_table[14];
                    extern void *const arm64_fused_andsr32_table[14];
                    uint64_t taken, fallthrough;
                    void *fused = gen_arm64_peek_bcond(state, tlb,
                            sf ? arm64_fused_andsr64_table : arm64_fused_andsr32_table,
                            &taken, &fallthrough);
                    if (fused != NULL) {
                        gen(state, (unsigned long) fused);
                        gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) rm << 16));
                        gen(state, taken | 0x8000000000000000ULL);
                        state->jump_ip[0] = state->size - 1;
                        gen(state, fallthrough | 0x8000000000000000ULL);
                        state->jump_ip[1] = state->size - 1;
                        return 0; // the fused pair ends the block
                    }
                }
                {
                    extern void gadget_arm64_ospec_andr64(void), gadget_arm64_ospec_andr32(void);
                    extern void gadget_arm64_ospec_orrr64(void), gadget_arm64_ospec_orrr32(void);
                    extern void gadget_arm64_ospec_eorr64(void), gadget_arm64_ospec_eorr32(void);
                    extern void gadget_arm64_ospec_andsr64(void), gadget_arm64_ospec_andsr32(void);
                    static void (*const ot[4][2])(void) = { // [opc][sf]
                        {gadget_arm64_ospec_andr32, gadget_arm64_ospec_andr64},
                        {gadget_arm64_ospec_orrr32, gadget_arm64_ospec_orrr64},
                        {gadget_arm64_ospec_eorr32, gadget_arm64_ospec_eorr64},
                        {gadget_arm64_ospec_andsr32, gadget_arm64_ospec_andsr64}};
                    if (gen_arm64_ospec(state, ot[opc][sf], 3, arm64_x_off(rd),
                            arm64_x_off(rn), arm64_x_off(rm), 0)) {
                        state->arm64_flags_live = opc == 3;
                        return 1;
                    }
                }
                static void *const t[4][2] = { // [opc][sf]
                    {(void *) gadget_arm64_andr_fast32, (void *) gadget_arm64_andr_fast64},
                    {(void *) gadget_arm64_orrr_fast32, (void *) gadget_arm64_orrr_fast64},
                    {(void *) gadget_arm64_eorr_fast32, (void *) gadget_arm64_eorr_fast64},
                    {(void *) gadget_arm64_andsr_fast32, (void *) gadget_arm64_andsr_fast64}};
                gen(state, (unsigned long) t[opc][sf]);
                gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) rm << 16));
                state->arm64_flags_live = opc == 3; // ANDS
                return 1;
            }
        }
        // TST (ANDS XZR, Xn, Xm) register form: same fused_andsr gadgets
        // as the rd!=31 path above — they already handle rd=31 by skipping
        // the result store. TST+B.cond is common (bitmask/pointer-tag
        // checks) and currently falls through to the two-dispatch generic.
        if (imm6 == 0 && N == 0 && rd == 31 && opc == 3
                && rn != 31 && rm != 31) {
            extern void *const arm64_fused_andsr64_table[14];
            extern void *const arm64_fused_andsr32_table[14];
            uint64_t taken, fallthrough;
            void *fused = gen_arm64_peek_bcond(state, tlb,
                    sf ? arm64_fused_andsr64_table : arm64_fused_andsr32_table,
                    &taken, &fallthrough);
            if (fused != NULL) {
                gen(state, (unsigned long) fused);
                gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) rm << 16));
                gen(state, taken | 0x8000000000000000ULL);
                state->jump_ip[0] = state->size - 1;
                gen(state, fallthrough | 0x8000000000000000ULL);
                state->jump_ip[1] = state->size - 1;
                return 0;
            }
        }
        // What is left of the unshifted forms has a register 31, XZR here: MOV
        // from it, TST not fused with a branch.
        if (imm6 == 0 && N == 0 && arm64_fuse_pass_enabled(JIT_FUSE_A64_OSPEC)) {
            extern void gadget_arm64_mov_const(void);
            extern void gadget_arm64_ospec_andr64(void), gadget_arm64_ospec_andr32(void);
            extern void gadget_arm64_ospec_orrr64(void), gadget_arm64_ospec_orrr32(void);
            extern void gadget_arm64_ospec_eorr64(void), gadget_arm64_ospec_eorr32(void);
            extern void gadget_arm64_ospec_andsr64(void), gadget_arm64_ospec_andsr32(void);
            static void (*const zt[4][2])(void) = { // [opc][sf]
                {gadget_arm64_ospec_andr32, gadget_arm64_ospec_andr64},
                {gadget_arm64_ospec_orrr32, gadget_arm64_ospec_orrr64},
                {gadget_arm64_ospec_eorr32, gadget_arm64_ospec_eorr64},
                {gadget_arm64_ospec_andsr32, gadget_arm64_ospec_andsr64}};
            if (opc != 3 && rd == 31)
                return 1; // no result and no flags
            if (opc != 3 && rn == 31 && rm == 31) {
                gen(state, (unsigned long) gadget_arm64_mov_const);
                gen(state, arm64_x_off(rd));
                gen(state, 0);
                return 1;
            }
            gen_arm64_ospec(state, zt[opc][sf], 3, arm64_xz_dst(rd), arm64_xz_src(rn), arm64_xz_src(rm), 0);
            state->arm64_flags_live = opc == 3;
            return 1;
        }
        // The inverted and the shifted forms without flags, slot-fed: BIC,
        // ORN, EON; any of the six with LSL/LSR/ASR/ROR by a constant; MVN.
        if (opc != 3 && rd != 31 && arm64_fuse_pass_enabled(JIT_FUSE_A64_OSPEC)) {
            extern void gadget_arm64_ospec_bicr64(void), gadget_arm64_ospec_bicr32(void), gadget_arm64_ospec_ornr64(void), gadget_arm64_ospec_ornr32(void), gadget_arm64_ospec_eonr64(void), gadget_arm64_ospec_eonr32(void), gadget_arm64_ospec_and_lsl64(void), gadget_arm64_ospec_and_lsl32(void), gadget_arm64_ospec_and_lsr64(void), gadget_arm64_ospec_and_lsr32(void), gadget_arm64_ospec_and_asr64(void), gadget_arm64_ospec_and_asr32(void), gadget_arm64_ospec_and_ror64(void), gadget_arm64_ospec_and_ror32(void), gadget_arm64_ospec_orr_lsl64(void), gadget_arm64_ospec_orr_lsl32(void), gadget_arm64_ospec_orr_lsr64(void), gadget_arm64_ospec_orr_lsr32(void), gadget_arm64_ospec_orr_asr64(void), gadget_arm64_ospec_orr_asr32(void), gadget_arm64_ospec_orr_ror64(void), gadget_arm64_ospec_orr_ror32(void), gadget_arm64_ospec_eor_lsl64(void), gadget_arm64_ospec_eor_lsl32(void), gadget_arm64_ospec_eor_lsr64(void), gadget_arm64_ospec_eor_lsr32(void), gadget_arm64_ospec_eor_asr64(void), gadget_arm64_ospec_eor_asr32(void), gadget_arm64_ospec_eor_ror64(void), gadget_arm64_ospec_eor_ror32(void), gadget_arm64_ospec_bic_lsl64(void), gadget_arm64_ospec_bic_lsl32(void), gadget_arm64_ospec_bic_lsr64(void), gadget_arm64_ospec_bic_lsr32(void), gadget_arm64_ospec_bic_asr64(void), gadget_arm64_ospec_bic_asr32(void), gadget_arm64_ospec_bic_ror64(void), gadget_arm64_ospec_bic_ror32(void), gadget_arm64_ospec_orn_lsl64(void), gadget_arm64_ospec_orn_lsl32(void), gadget_arm64_ospec_orn_lsr64(void), gadget_arm64_ospec_orn_lsr32(void), gadget_arm64_ospec_orn_asr64(void), gadget_arm64_ospec_orn_asr32(void), gadget_arm64_ospec_orn_ror64(void), gadget_arm64_ospec_orn_ror32(void), gadget_arm64_ospec_eon_lsl64(void), gadget_arm64_ospec_eon_lsl32(void), gadget_arm64_ospec_eon_lsr64(void), gadget_arm64_ospec_eon_lsr32(void), gadget_arm64_ospec_eon_asr64(void), gadget_arm64_ospec_eon_asr32(void), gadget_arm64_ospec_eon_ror64(void), gadget_arm64_ospec_eon_ror32(void), gadget_arm64_ospec_mvn64(void), gadget_arm64_ospec_mvn32(void);
            static void (*const sh[6][4][2])(void) = {{{gadget_arm64_ospec_and_lsl32, gadget_arm64_ospec_and_lsl64}, {gadget_arm64_ospec_and_lsr32, gadget_arm64_ospec_and_lsr64}, {gadget_arm64_ospec_and_asr32, gadget_arm64_ospec_and_asr64}, {gadget_arm64_ospec_and_ror32, gadget_arm64_ospec_and_ror64}}, {{gadget_arm64_ospec_orr_lsl32, gadget_arm64_ospec_orr_lsl64}, {gadget_arm64_ospec_orr_lsr32, gadget_arm64_ospec_orr_lsr64}, {gadget_arm64_ospec_orr_asr32, gadget_arm64_ospec_orr_asr64}, {gadget_arm64_ospec_orr_ror32, gadget_arm64_ospec_orr_ror64}}, {{gadget_arm64_ospec_eor_lsl32, gadget_arm64_ospec_eor_lsl64}, {gadget_arm64_ospec_eor_lsr32, gadget_arm64_ospec_eor_lsr64}, {gadget_arm64_ospec_eor_asr32, gadget_arm64_ospec_eor_asr64}, {gadget_arm64_ospec_eor_ror32, gadget_arm64_ospec_eor_ror64}}, {{gadget_arm64_ospec_bic_lsl32, gadget_arm64_ospec_bic_lsl64}, {gadget_arm64_ospec_bic_lsr32, gadget_arm64_ospec_bic_lsr64}, {gadget_arm64_ospec_bic_asr32, gadget_arm64_ospec_bic_asr64}, {gadget_arm64_ospec_bic_ror32, gadget_arm64_ospec_bic_ror64}}, {{gadget_arm64_ospec_orn_lsl32, gadget_arm64_ospec_orn_lsl64}, {gadget_arm64_ospec_orn_lsr32, gadget_arm64_ospec_orn_lsr64}, {gadget_arm64_ospec_orn_asr32, gadget_arm64_ospec_orn_asr64}, {gadget_arm64_ospec_orn_ror32, gadget_arm64_ospec_orn_ror64}}, {{gadget_arm64_ospec_eon_lsl32, gadget_arm64_ospec_eon_lsl64}, {gadget_arm64_ospec_eon_lsr32, gadget_arm64_ospec_eon_lsr64}, {gadget_arm64_ospec_eon_asr32, gadget_arm64_ospec_eon_asr64}, {gadget_arm64_ospec_eon_ror32, gadget_arm64_ospec_eon_ror64}}}; // [op + 3N][shift][sf]
            static void (*const inv[3][2])(void) = {{gadget_arm64_ospec_bicr32, gadget_arm64_ospec_bicr64}, {gadget_arm64_ospec_ornr32, gadget_arm64_ospec_ornr64}, {gadget_arm64_ospec_eonr32, gadget_arm64_ospec_eonr64}}; // [op][sf], N = 1 and no shift
            if (!(opc == 1 && N && imm6 == 0 && rn == 31)) {
                if (imm6 != 0) {
                    gen_arm64_ospec(state, sh[opc + 3 * N][shift_type][sf], 4, arm64_x_off(rd),
                            arm64_xz_src(rn), arm64_xz_src(rm), imm6);
                    return 1;
                }
                if (N) {
                    gen_arm64_ospec(state, inv[opc][sf], 3, arm64_x_off(rd), arm64_xz_src(rn), arm64_xz_src(rm), 0);
                    return 1;
                }
            } else { // MVN: ORN from XZR
                gen_arm64_ospec(state, sf ? gadget_arm64_ospec_mvn64 : gadget_arm64_ospec_mvn32, 2,
                        arm64_x_off(rd), arm64_xz_src(rm), 0, 0);
                return 1;
            }
        }
        uint64_t params = rd | ((uint64_t) rn << 5) | ((uint64_t) rm << 10)
            | ((uint64_t) shift_type << 15) | ((uint64_t) imm6 << 17)
            | ((uint64_t) sf << 23) | ((uint64_t) opc << 24) | ((uint64_t) N << 26);
        gen(state, (unsigned long) gadget_arm64_logical_reg);
        gen(state, params);
        return 1;
    }

    // Add/subtract (shifted register): ADD/SUB/ADDS/SUBS. Mask matches
    // bits[28:24]=01011 with bit21=0 (the extended-register variant has
    // bit21=1 and a different imm6-field meaning, not handled here).
    // Params packed to match dpreg.S's addsub_reg gadget: rd | rn<<5 |
    // rm<<10 | shift_type<<15 | shift_amount<<17 | sf<<23 | op<<24 |
    // S<<26.
    if ((insn & 0x1f200000) == 0x0b000000) {
        extern void gadget_arm64_addsub_reg(void);
        unsigned rd = insn & 0x1f;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned imm6 = (insn >> 10) & 0x3f;
        unsigned rm = (insn >> 16) & 0x1f;
        unsigned shift_type = (insn >> 22) & 0x3;
        bool S = (insn >> 29) & 1;
        bool op_sub = (insn >> 30) & 1;
        bool sf = (insn >> 31) & 1;
        if (shift_type == 3 || (!sf && (imm6 & 0x20))) {
            // shift_type=3 (ROR) is unallocated for add/subtract (only
            // logical allows ROR); 32-bit form only allows a 5-bit shift.
            return gen_arm64_undefined(state);
        }
        // Fast path: unshifted plain-register forms (the vast majority),
        // op/width/flags baked at compile time. rn/rm = 31 (ZR here)
        // falls back to generic; the CMP/CMN alias gets its own gadget.
        if (imm6 == 0 && rn != 31 && rm != 31 && (rd != 31 || S)) {
            extern void gadget_arm64_addr_fast64(void), gadget_arm64_addr_fast32(void);
            extern void gadget_arm64_subr_fast64(void), gadget_arm64_subr_fast32(void);
            extern void gadget_arm64_addsr_fast64(void), gadget_arm64_addsr_fast32(void);
            extern void gadget_arm64_subsr_fast64(void), gadget_arm64_subsr_fast32(void);
            extern void gadget_arm64_cmpr_fast64(void), gadget_arm64_cmpr_fast32(void);
            extern void gadget_arm64_cmnr_fast64(void), gadget_arm64_cmnr_fast32(void);
            if (S && rd == 31) {
                if (op_sub) { // CMP (register): try fusion
                    extern void *const arm64_fused_cmpr64_table[14];
                    extern void *const arm64_fused_cmpr32_table[14];
                    uint64_t taken, fallthrough;
                    void *fused = gen_arm64_peek_bcond(state, tlb,
                            sf ? arm64_fused_cmpr64_table : arm64_fused_cmpr32_table,
                            &taken, &fallthrough);
                    if (fused != NULL) {
                        gen(state, (unsigned long) fused);
                        gen(state, rn | ((uint64_t) rm << 8));
                        gen(state, taken | 0x8000000000000000ULL);
                        state->jump_ip[0] = state->size - 1;
                        gen(state, fallthrough | 0x8000000000000000ULL);
                        state->jump_ip[1] = state->size - 1;
                        return 0;
                    }
                }
                {
                    extern void gadget_arm64_ospec_cmpr64(void), gadget_arm64_ospec_cmpr32(void);
                    extern void gadget_arm64_ospec_cmnr64(void), gadget_arm64_ospec_cmnr32(void);
                    static void (*const ot[2][2])(void) = { // [op_sub][sf]
                        {gadget_arm64_ospec_cmnr32, gadget_arm64_ospec_cmnr64},
                        {gadget_arm64_ospec_cmpr32, gadget_arm64_ospec_cmpr64}};
                    if (gen_arm64_ospec(state, ot[op_sub][sf], 2, arm64_x_off(rn),
                            arm64_x_off(rm), 0, 0)) {
                        state->arm64_flags_live = true;
                        return 1;
                    }
                }
                static void *const cmp_t[2][2] = { // [op_sub][sf]
                    {(void *) gadget_arm64_cmnr_fast32, (void *) gadget_arm64_cmnr_fast64},
                    {(void *) gadget_arm64_cmpr_fast32, (void *) gadget_arm64_cmpr_fast64}};
                gen(state, (unsigned long) cmp_t[op_sub][sf]);
                gen(state, rn | ((uint64_t) rm << 8));
                state->arm64_flags_live = true;
                return 1;
            }
            {
                extern void gadget_arm64_ospec_addr64(void), gadget_arm64_ospec_addr32(void);
                extern void gadget_arm64_ospec_subr64(void), gadget_arm64_ospec_subr32(void);
                extern void gadget_arm64_ospec_addsr64(void), gadget_arm64_ospec_addsr32(void);
                extern void gadget_arm64_ospec_subsr64(void), gadget_arm64_ospec_subsr32(void);
                static void (*const ot[2][2][2])(void) = { // [op_sub][S][sf]
                    {{gadget_arm64_ospec_addr32, gadget_arm64_ospec_addr64},
                     {gadget_arm64_ospec_addsr32, gadget_arm64_ospec_addsr64}},
                    {{gadget_arm64_ospec_subr32, gadget_arm64_ospec_subr64},
                     {gadget_arm64_ospec_subsr32, gadget_arm64_ospec_subsr64}}};
                if (gen_arm64_ospec(state, ot[op_sub][S][sf], 3, arm64_x_off(rd),
                        arm64_x_off(rn), arm64_x_off(rm), 0)) {
                    state->arm64_flags_live = S;
                    return 1;
                }
            }
            static void *const t[2][2][2] = { // [op_sub][S][sf]
                {{(void *) gadget_arm64_addr_fast32, (void *) gadget_arm64_addr_fast64},
                 {(void *) gadget_arm64_addsr_fast32, (void *) gadget_arm64_addsr_fast64}},
                {{(void *) gadget_arm64_subr_fast32, (void *) gadget_arm64_subr_fast64},
                 {(void *) gadget_arm64_subsr_fast32, (void *) gadget_arm64_subsr_fast64}}};
            gen(state, (unsigned long) t[op_sub][S][sf]);
            gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) rm << 16));
            state->arm64_flags_live = S;
            return 1;
        }
        // Unshifted with a register 31, XZR here: NEG, a compare with zero, an
        // ADDS or SUBS for its flags.
        if (imm6 == 0 && arm64_fuse_pass_enabled(JIT_FUSE_A64_OSPEC)) {
            extern void gadget_arm64_ospec_cmpr64(void), gadget_arm64_ospec_cmpr32(void);
            extern void gadget_arm64_ospec_cmnr64(void), gadget_arm64_ospec_cmnr32(void);
            extern void gadget_arm64_ospec_addr64(void), gadget_arm64_ospec_addr32(void);
            extern void gadget_arm64_ospec_subr64(void), gadget_arm64_ospec_subr32(void);
            extern void gadget_arm64_ospec_addsr64(void), gadget_arm64_ospec_addsr32(void);
            extern void gadget_arm64_ospec_subsr64(void), gadget_arm64_ospec_subsr32(void);
            static void (*const zc[2][2])(void) = { // [op_sub][sf]
                {gadget_arm64_ospec_cmnr32, gadget_arm64_ospec_cmnr64},
                {gadget_arm64_ospec_cmpr32, gadget_arm64_ospec_cmpr64}};
            static void (*const zt[2][2][2])(void) = { // [op_sub][S][sf]
                {{gadget_arm64_ospec_addr32, gadget_arm64_ospec_addr64},
                 {gadget_arm64_ospec_addsr32, gadget_arm64_ospec_addsr64}},
                {{gadget_arm64_ospec_subr32, gadget_arm64_ospec_subr64},
                 {gadget_arm64_ospec_subsr32, gadget_arm64_ospec_subsr64}}};
            if (rd != 31)
                gen_arm64_ospec(state, zt[op_sub][S][sf], 3, arm64_x_off(rd), arm64_xz_src(rn), arm64_xz_src(rm), 0);
            else if (S)
                gen_arm64_ospec(state, zc[op_sub][sf], 2, arm64_xz_src(rn), arm64_xz_src(rm), 0, 0);
            state->arm64_flags_live = S;
            return 1;
        }
        if (imm6 != 0 && shift_type == 0 && !S && rd != 31) {
            extern void gadget_arm64_ospec_addr_lsl64(void), gadget_arm64_ospec_addr_lsl32(void);
            extern void gadget_arm64_ospec_subr_lsl64(void), gadget_arm64_ospec_subr_lsl32(void);
            static void (*const ot[2][2])(void) = { // [op_sub][sf]
                {gadget_arm64_ospec_addr_lsl32, gadget_arm64_ospec_addr_lsl64},
                {gadget_arm64_ospec_subr_lsl32, gadget_arm64_ospec_subr_lsl64}};
            if (gen_arm64_ospec(state, ot[op_sub][sf], 4, arm64_x_off(rd),
                    arm64_xz_src(rn), arm64_xz_src(rm), imm6))
                return 1;
        }
        if (imm6 != 0 && (shift_type == 1 || shift_type == 2) && !S && rd != 31) {
            extern void gadget_arm64_ospec_addr_lsr32(void), gadget_arm64_ospec_addr_lsr64(void), gadget_arm64_ospec_addr_asr32(void), gadget_arm64_ospec_addr_asr64(void), gadget_arm64_ospec_subr_lsr32(void), gadget_arm64_ospec_subr_lsr64(void), gadget_arm64_ospec_subr_asr32(void), gadget_arm64_ospec_subr_asr64(void);
            static void (*const ot[2][2][2])(void) = { // [op_sub][asr][sf]
                {{gadget_arm64_ospec_addr_lsr32, gadget_arm64_ospec_addr_lsr64},
                 {gadget_arm64_ospec_addr_asr32, gadget_arm64_ospec_addr_asr64}},
                {{gadget_arm64_ospec_subr_lsr32, gadget_arm64_ospec_subr_lsr64},
                 {gadget_arm64_ospec_subr_asr32, gadget_arm64_ospec_subr_asr64}}};
            if (gen_arm64_ospec(state, ot[op_sub][shift_type == 2][sf], 4, arm64_x_off(rd),
                    arm64_xz_src(rn), arm64_xz_src(rm), imm6))
                return 1;
        }
        uint64_t params = rd | ((uint64_t) rn << 5) | ((uint64_t) rm << 10)
            | ((uint64_t) shift_type << 15) | ((uint64_t) imm6 << 17)
            | ((uint64_t) sf << 23) | ((uint64_t) op_sub << 24) | ((uint64_t) S << 26);
        gen(state, (unsigned long) gadget_arm64_addsub_reg);
        gen(state, params);
        return 1;
    }

    // Add/subtract with carry: ADC/ADCS/SBC/SBCS (and the NGC/NGCS
    // aliases). Mask matches bits[28:21]=11010000 with bits[15:10]=0.
    if ((insn & 0x1fe0fc00) == 0x1a000000) {
        extern void gadget_arm64_adcsbc(void);
        unsigned rd = insn & 0x1f;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rm = (insn >> 16) & 0x1f;
        bool S = (insn >> 29) & 1;
        bool op_sbc = (insn >> 30) & 1;
        bool sf = (insn >> 31) & 1;
        if (rd != 31 && rn != 31 && rm != 31 && arm64_fuse_pass_enabled(JIT_FUSE_A64_OSPEC)) {
            // Slot-fed, and without the reload of the guest's flags when the
            // gadget before left them in the host's (the carry chain of a
            // multi-word add: adds, adcs, adcs...). The host's flags are the
            // guest's after any of these, so the next one may skip it too.
#define A64_ADC(op) extern void gadget_arm64_ospec_##op##64(void), gadget_arm64_ospec_##op##32(void), \
                gadget_arm64_ospec_##op##64_nf(void), gadget_arm64_ospec_##op##32_nf(void);
            A64_ADC(adc) A64_ADC(adcs) A64_ADC(sbc) A64_ADC(sbcs)
#undef A64_ADC
            static void (*const t[2][2][2][2])(void) = { // [sbc][S][sf][flags live]
                {{{gadget_arm64_ospec_adc32, gadget_arm64_ospec_adc32_nf}, {gadget_arm64_ospec_adc64, gadget_arm64_ospec_adc64_nf}},
                 {{gadget_arm64_ospec_adcs32, gadget_arm64_ospec_adcs32_nf}, {gadget_arm64_ospec_adcs64, gadget_arm64_ospec_adcs64_nf}}},
                {{{gadget_arm64_ospec_sbc32, gadget_arm64_ospec_sbc32_nf}, {gadget_arm64_ospec_sbc64, gadget_arm64_ospec_sbc64_nf}},
                 {{gadget_arm64_ospec_sbcs32, gadget_arm64_ospec_sbcs32_nf}, {gadget_arm64_ospec_sbcs64, gadget_arm64_ospec_sbcs64_nf}}}};
            gen(state, (unsigned long) t[op_sbc][S][sf][arm64_flags_were_live]);
            gen(state, arm64_x_off(rd));
            gen(state, arm64_x_off(rn));
            gen(state, arm64_x_off(rm));
            state->arm64_flags_live = true;
            return 1;
        }
        if (rd != 31 && rn != 31 && rm == 31 && arm64_fuse_pass_enabled(JIT_FUSE_A64_OSPEC)) {
            // ... + carry: the second operand XZR.
#define A64_ADCZ(op) extern void gadget_arm64_ospec_##op##z64(void), gadget_arm64_ospec_##op##z32(void), \
                gadget_arm64_ospec_##op##z64_nf(void), gadget_arm64_ospec_##op##z32_nf(void);
            A64_ADCZ(adc) A64_ADCZ(adcs) A64_ADCZ(sbc) A64_ADCZ(sbcs)
#undef A64_ADCZ
            static void (*const t[2][2][2][2])(void) = { // [sbc][S][sf][flags live]
                {{{gadget_arm64_ospec_adcz32, gadget_arm64_ospec_adcz32_nf}, {gadget_arm64_ospec_adcz64, gadget_arm64_ospec_adcz64_nf}},
                 {{gadget_arm64_ospec_adcsz32, gadget_arm64_ospec_adcsz32_nf}, {gadget_arm64_ospec_adcsz64, gadget_arm64_ospec_adcsz64_nf}}},
                {{{gadget_arm64_ospec_sbcz32, gadget_arm64_ospec_sbcz32_nf}, {gadget_arm64_ospec_sbcz64, gadget_arm64_ospec_sbcz64_nf}},
                 {{gadget_arm64_ospec_sbcsz32, gadget_arm64_ospec_sbcsz32_nf}, {gadget_arm64_ospec_sbcsz64, gadget_arm64_ospec_sbcsz64_nf}}}};
            gen(state, (unsigned long) t[op_sbc][S][sf][arm64_flags_were_live]);
            gen(state, arm64_x_off(rd));
            gen(state, arm64_x_off(rn));
            state->arm64_flags_live = true;
            return 1;
        }
        gen(state, (unsigned long) gadget_arm64_adcsbc);
        gen(state, rd | ((uint64_t) rn << 5) | ((uint64_t) rm << 10)
            | ((uint64_t) sf << 15) | ((uint64_t) op_sbc << 16) | ((uint64_t) S << 17));
        return 1;
    }

    // Add/subtract (extended register): ADD/SUB/ADDS/SUBS with an
    // extended Rm operand — the SP-capable register form (bit21=1, which
    // the shifted-register decode above deliberately excludes). Mask
    // matches bits[28:24]=01011 with bit21=1; the `opt` field (bits
    // 23:22) must be 00 (anything else is unallocated).
    if ((insn & 0x1f200000) == 0x0b200000) {
        extern void gadget_arm64_addsub_ext(void);
        unsigned rd = insn & 0x1f;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned imm3 = (insn >> 10) & 0x7;
        unsigned option = (insn >> 13) & 0x7;
        unsigned rm = (insn >> 16) & 0x1f;
        unsigned opt = (insn >> 22) & 0x3;
        bool S = (insn >> 29) & 1;
        bool op_sub = (insn >> 30) & 1;
        bool sf = (insn >> 31) & 1;
        if (opt != 0 || imm3 > 4) {
            return gen_arm64_undefined(state);
        }
        // A compare of SP with a whole register (HotSpot's stack checks).
        if (S && rd == 31 && sf && (option & 3) == 3 && imm3 == 0 && arm64_fuse_pass_enabled(JIT_FUSE_A64_OSPEC)) {
            extern void gadget_arm64_ospec_cmpr64(void), gadget_arm64_ospec_cmnr64(void);
            gen_arm64_ospec(state, op_sub ? gadget_arm64_ospec_cmpr64 : gadget_arm64_ospec_cmnr64, 2,
                    arm64_xsp_off(rn), arm64_xz_src(rm), 0, 0);
            state->arm64_flags_live = true;
            return 1;
        }
        // Slot-fed: no flags, the extends that narrow (option 0-2
        // and 4-6; UXTX/SXTX of a 64-bit add is a shifted add). rd and rn are
        // SP when 31 here, which their slots say.
        if (!S && arm64_fuse_pass_enabled(JIT_FUSE_A64_OSPEC)) {
            extern void gadget_arm64_ospec_add_uxtw64(void), gadget_arm64_ospec_add_sxtw64(void), gadget_arm64_ospec_add_uxtb64(void), gadget_arm64_ospec_add_uxth64(void), gadget_arm64_ospec_add_sxtb64(void), gadget_arm64_ospec_add_sxth64(void), gadget_arm64_ospec_sub_uxtw64(void), gadget_arm64_ospec_sub_sxtw64(void), gadget_arm64_ospec_sub_uxtb64(void), gadget_arm64_ospec_sub_uxth64(void), gadget_arm64_ospec_sub_sxtb64(void), gadget_arm64_ospec_sub_sxth64(void), gadget_arm64_ospec_add_uxtb32(void), gadget_arm64_ospec_add_uxth32(void), gadget_arm64_ospec_add_sxtb32(void), gadget_arm64_ospec_add_sxth32(void), gadget_arm64_ospec_sub_uxtb32(void), gadget_arm64_ospec_sub_uxth32(void), gadget_arm64_ospec_sub_sxtb32(void), gadget_arm64_ospec_sub_sxth32(void);
            extern void gadget_arm64_ospec_addr_lsl64(void), gadget_arm64_ospec_subr_lsl64(void);
            // [op_sub][option]: uxtb uxth uxtw uxtx sxtb sxth sxtw sxtx
            static void (*const e64[2][8])(void) = {
                {gadget_arm64_ospec_add_uxtb64, gadget_arm64_ospec_add_uxth64, gadget_arm64_ospec_add_uxtw64, gadget_arm64_ospec_addr_lsl64,
                 gadget_arm64_ospec_add_sxtb64, gadget_arm64_ospec_add_sxth64, gadget_arm64_ospec_add_sxtw64, gadget_arm64_ospec_addr_lsl64},
                {gadget_arm64_ospec_sub_uxtb64, gadget_arm64_ospec_sub_uxth64, gadget_arm64_ospec_sub_uxtw64, gadget_arm64_ospec_subr_lsl64,
                 gadget_arm64_ospec_sub_sxtb64, gadget_arm64_ospec_sub_sxth64, gadget_arm64_ospec_sub_sxtw64, gadget_arm64_ospec_subr_lsl64}};
            static void (*const e32[2][8])(void) = {
                {gadget_arm64_ospec_add_uxtb32, gadget_arm64_ospec_add_uxth32, NULL, NULL,
                 gadget_arm64_ospec_add_sxtb32, gadget_arm64_ospec_add_sxth32, NULL, NULL},
                {gadget_arm64_ospec_sub_uxtb32, gadget_arm64_ospec_sub_uxth32, NULL, NULL,
                 gadget_arm64_ospec_sub_sxtb32, gadget_arm64_ospec_sub_sxth32, NULL, NULL}};
            void (*spec)(void) = sf ? e64[op_sub][option] : e32[op_sub][option];
            if (spec != NULL) {
                gen_arm64_ospec(state, spec, 4, arm64_xsp_off(rd), arm64_xsp_off(rn), arm64_xz_src(rm), imm3);
                return 1;
            }
        }
        gen(state, (unsigned long) gadget_arm64_addsub_ext);
        gen(state, rd | ((uint64_t) rn << 5) | ((uint64_t) rm << 10)
            | ((uint64_t) option << 15) | ((uint64_t) imm3 << 18)
            | ((uint64_t) sf << 21) | ((uint64_t) op_sub << 22) | ((uint64_t) S << 23));
        return 1;
    }
    return ARM64_NOT_MINE;
}

// gen_step_arm64's arms for general-register loads and stores: pairs, single
// registers, literals.
static int gen_arm64_loads_stores(struct gen_state *state, struct tlb *tlb, uint32_t insn) {
    // Load/store pair (LDP/STP), GPR only (V=0) — mask matches
    // arm64_execute()'s (bits[29:25]=10100, V=bit26=0). Params packed to
    // match jit/guest-arm64/memory.S's ldp64/ldp32/stp64/stp32 gadgets
    // (independently written, see that file's header comment): rt |
    // rt2<<8 | rn<<16 | mode<<24, then the signed scaled offset as a
    // second 64-bit word.
    if ((insn & 0x3a000000) == 0x28000000 && ((insn >> 26) & 1) == 0) {
        unsigned opc = (insn >> 30) & 0x3;
        unsigned mode = (insn >> 23) & 0x7; // 0=non-temporal, 1=post, 2=offset, 3=pre
        bool is_load = (insn >> 22) & 1;
        int32_t imm7 = (insn >> 15) & 0x7f;
        if (imm7 & 0x40)
            imm7 |= ~0x7f; // sign-extend 7 bits
        unsigned rt2 = (insn >> 10) & 0x1f;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rt = insn & 0x1f;
        // opc: 00=32-bit, 10=64-bit, 01=LDPSW (load-only; su/busybox login
        // uses it). opc=01 with a store is unallocated.
        bool is_ldpsw = opc == 0b01;
        // mode 0 is LDNP/STNP (non-temporal pair): architecturally LDP/STP
        // in the offset form (no writeback) plus a cache hint we can't
        // model — lower it to plain offset-mode LDP/STP (optimized memcpy
        // uses it; it used to SIGILL here). No LDPSW non-temporal form
        // exists, so opc=01 stays unallocated there.
        if (mode == 0) {
            if (is_ldpsw) {
                return gen_arm64_undefined(state);
            }
            mode = 2; // offset addressing, no writeback
        }
        if ((opc == 0b11) || (is_ldpsw && !is_load)) {
            return gen_arm64_undefined(state);
        }
        bool sf = opc == 0b10;
        // LDPSW accesses 4-byte elements; the scaled offset uses 4 too.
        int64_t offset = (int64_t) imm7 * (sf ? 8 : 4);
        // Fast path: offset mode (mode 2), not LDPSW. Covers function
        // prologues/epilogues and -O0 stack traffic — the dominant LDP/STP
        // form — and, XZR having slots of its own, clearing 16 bytes.
        uint64_t t_slots = is_load ? arm64_xz_dst(rt) | arm64_xz_dst(rt2) << 16
                                   : arm64_xz_src(rt) | arm64_xz_src(rt2) << 16;
        if (mode == 2 && !is_ldpsw) {
            void *gadget = is_load
                ? gen_arm64_ldp_fast_gadget(sf)
                : gen_arm64_stp_fast_gadget(sf);
            gen(state, (unsigned long) gadget);
            gen(state, t_slots);
            gen(state, gen_arm64_reg_slot(rn));
            gen(state, (uint64_t) offset);
            gen(state, state->arm64_orig_ip);
            return 1;
        }
        // Writeback forms (the "lspec" pass): same stream, rn written back.
        if ((mode == 1 || mode == 3) && !is_ldpsw &&
                (rt == 31 || rt != rn) && (rt2 == 31 || rt2 != rn) && arm64_fuse_pass_enabled(JIT_FUSE_A64_LSPEC)) {
            extern void gadget_arm64_ldp64_post(void), gadget_arm64_ldp64_pre(void);
            extern void gadget_arm64_ldp32_post(void), gadget_arm64_ldp32_pre(void);
            extern void gadget_arm64_stp64_post(void), gadget_arm64_stp64_pre(void);
            extern void gadget_arm64_stp32_post(void), gadget_arm64_stp32_pre(void);
            static void (*const t[2][2][2])(void) = { // [is_load][sf][pre]
                {{gadget_arm64_stp32_post, gadget_arm64_stp32_pre},
                 {gadget_arm64_stp64_post, gadget_arm64_stp64_pre}},
                {{gadget_arm64_ldp32_post, gadget_arm64_ldp32_pre},
                 {gadget_arm64_ldp64_post, gadget_arm64_ldp64_pre}}};
            gen(state, (unsigned long) t[is_load][sf][mode == 3]);
            gen(state, t_slots);
            gen(state, gen_arm64_reg_slot(rn));
            gen(state, (uint64_t) offset);
            gen(state, state->arm64_orig_ip);
            return 1;
        }
        void *gadget;
        if (is_ldpsw) {
            extern void gadget_arm64_ldpsw(void);
            gadget = (void *) gadget_arm64_ldpsw;
        } else {
            gadget = sf
                ? (is_load ? (void *) gadget_arm64_ldp64 : (void *) gadget_arm64_stp64)
                : (is_load ? (void *) gadget_arm64_ldp32 : (void *) gadget_arm64_stp32);
        }
        gen(state, (unsigned long) gadget);
        gen(state, rt | ((uint64_t) rt2 << 8) | ((uint64_t) rn << 16) | ((uint64_t) mode << 24));
        gen(state, (uint64_t) offset);
        gen(state, state->arm64_orig_ip); // fault-restart address (see memory.S's segfault paths)
        return 1;
    }

    // ---- Single-register load/store families -----------------------------
    // Four guest encodings lower to the same generic gadget set in
    // jit/guest-arm64/memory.S (load8..load64 / loads8_32..loads32_64 /
    // store8..store64) via the shared parameter format documented there:
    // [rt | rn<<8 | mode<<16][offset word]. All the per-encoding decode
    // (scaled vs. unscaled immediates, addressing mode, sign-extension
    // width, register-offset extend/shift) happens here, once, at compile
    // time. gadget selection is a (size, opc) table lookup; opc semantics
    // per the ARM ARM: size<3: 0=store, 1=load, 2=LDRS-to-64, 3=LDRS-to-32;
    // size=3: 0=store, 1=load, 2=PRFM (unsigned-imm family only; a hint,
    // lowered to nothing), 3=unallocated.

    // Load/store register (unsigned immediate), GPR only. Mask covers ALL
    // of bits[29:24]=111001, including V=bit26=0 — deliberately stricter
    // than arm64_execute()'s (insn & 0x3b000000) mask, which leaves V
    // unmasked and therefore also matches SIMD loads/stores (a latent
    // interpreter misdecode, moot there since the interpreter is frozen,
    // but not one to replicate here: a SIMD LDR reaching a GPR gadget
    // would silently corrupt a general register).
    if ((insn & 0x3f000000) == 0x39000000) {
        unsigned size = (insn >> 30) & 0x3;
        unsigned opc = (insn >> 22) & 0x3;
        uint64_t imm12 = (insn >> 10) & 0xfff;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rt = insn & 0x1f;
        if (size == 3 && opc == 2)
            return 1; // PRFM: a prefetch hint, architecturally allowed to do nothing
        void *gadget = gen_arm64_ldst_single_gadget(size, opc);
        if (gadget == NULL) {
            return gen_arm64_undefined(state);
        }
        if (opc == 1 && size >= 2 && rt != 31) {
            if (gen_arm64_try_ldst_fusion(state, tlb, size, rt, rn, imm12 << size))
                return 1; // fused -O0 idiom (see memory.S)
            if (gen_arm64_try_ld_cmp_fusion(state, tlb, size, rt, rn, imm12 << size))
                return 0; // fused load+cmp+b.cond ends the block
        }
        // Offset mode, precomputed slot offsets.
        gen(state, (unsigned long) gen_arm64_ldst_single_fast_gadget(size, opc));
        gen(state, opc == 0 ? arm64_xz_src(rt) : arm64_xz_dst(rt));
        gen(state, gen_arm64_reg_slot(rn));
        gen(state, imm12 << size);
        gen(state, state->arm64_orig_ip); // fault-restart address (see memory.S's segfault paths)
        return 1;
    }

    // Load/store register (imm9): LDUR/STUR (unscaled, bits[11:10]=00),
    // post-index (01), LDTR/STTR (10 — unprivileged; identical semantics
    // under emulation, so lowered to a plain mode-0 access), pre-index
    // (11). GPR only (bit26=0 is part of the mask).
    if ((insn & 0x3f200000) == 0x38000000) {
        unsigned size = (insn >> 30) & 0x3;
        unsigned opc = (insn >> 22) & 0x3;
        int64_t imm9 = arm64_sign_extend((insn >> 12) & 0x1ff, 9);
        unsigned insn_mode = (insn >> 10) & 0x3;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rt = insn & 0x1f;
        if (size == 3 && opc == 2)
            return 1; // PRFUM: prefetch hint, lowered to nothing
        // instruction mode bits -> gadget mode: 00/10 -> 0 (no writeback),
        // 01 -> 1 (post-index), 11 -> 2 (pre-index)
        unsigned mode = insn_mode == 1 ? 1 : insn_mode == 3 ? 2 : 0;
        void *gadget = gen_arm64_ldst_single_gadget(size, opc);
        if (gadget == NULL) {
            return gen_arm64_undefined(state);
        }
        uint64_t t_slot = opc == 0 ? arm64_xz_src(rt) : arm64_xz_dst(rt);
        void *wb = mode != 0 && (rt == 31 || rt != rn) ?
            gen_arm64_ldst_lspec_gadget(mode == 1 ? LSPEC_POST : LSPEC_PRE, size, opc) : NULL;
        if (mode == 0) { // LDUR/STUR/LDTR/STTR: same fast form
            gen(state, (unsigned long) gen_arm64_ldst_single_fast_gadget(size, opc));
            gen(state, t_slot);
            gen(state, gen_arm64_reg_slot(rn));
        } else if (wb != NULL) { // post/pre-index: the fast writeback form
            gen(state, (unsigned long) wb);
            gen(state, t_slot);
            gen(state, gen_arm64_reg_slot(rn));
        } else {
            gen(state, (unsigned long) gadget);
            gen(state, rt | ((uint64_t) rn << 8) | ((uint64_t) mode << 16));
        }
        gen(state, (uint64_t) imm9);
        gen(state, state->arm64_orig_ip); // fault-restart address (see memory.S's segfault paths)
        return 1;
    }

    // Load/store register (register offset), GPR only. mode 3: the gadget
    // resolves extend(Rm) << shift at runtime; option/shift are decoded
    // here. Valid options (ARM ARM): 010=UXTW, 011=LSL/UXTX, 110=SXTW,
    // 111=SXTX; anything else is unallocated.
    if ((insn & 0x3f200c00) == 0x38200800) {
        unsigned size = (insn >> 30) & 0x3;
        unsigned opc = (insn >> 22) & 0x3;
        unsigned rm = (insn >> 16) & 0x1f;
        unsigned option = (insn >> 13) & 0x7;
        unsigned S = (insn >> 12) & 1;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rt = insn & 0x1f;
        if (size == 3 && opc == 2)
            return 1; // PRFM (register): prefetch hint, lowered to nothing
        void *gadget = gen_arm64_ldst_single_gadget(size, opc);
        if (gadget == NULL || (option & 0x2) == 0) {
            return gen_arm64_undefined(state);
        }
        unsigned shift = S ? size : 0;
        {
            // option 011 (LSL/UXTX) and 111 (SXTX) use Rm whole.
            unsigned m = (option & 1) ? LSPEC_RXL : (option & 4) ? LSPEC_RXS : LSPEC_RXU;
            void *rx = gen_arm64_ldst_lspec_gadget(m, size, opc);
            if (rx != NULL) {
                gen(state, (unsigned long) rx);
                gen(state, opc == 0 ? arm64_xz_src(rt) : arm64_xz_dst(rt));
                gen(state, gen_arm64_reg_slot(rn));
                gen(state, arm64_xz_src(rm));
                gen(state, shift);
                gen(state, state->arm64_orig_ip);
                return 1;
            }
        }
        gen(state, (unsigned long) gadget);
        gen(state, rt | ((uint64_t) rn << 8) | (3ULL << 16));
        gen(state, rm | ((uint64_t) option << 8) | ((uint64_t) shift << 16));
        gen(state, state->arm64_orig_ip); // fault-restart address (see memory.S's segfault paths)
        return 1;
    }

    // LDR (literal): PC-relative, address fully known at compile time.
    // GPR only (V=bit26=0 in the mask). opc: 00=LDR Wt, 01=LDR Xt,
    // 10=LDRSW, 11=PRFM (hint, lowered to nothing).
    if ((insn & 0x3f000000) == 0x18000000) {
        unsigned opc = (insn >> 30) & 0x3;
        unsigned rt = insn & 0x1f;
        if (opc == 3)
            return 1; // PRFM (literal)
        int64_t offset = arm64_branch_imm19(insn); // same imm19*4 field as branches
        uint64_t addr = state->arm64_orig_ip + (uint64_t) offset;
        // The offset form from a base of 0, so that it has that form's body.
        gen(state, (unsigned long) gen_arm64_ldst_single_fast_gadget(opc == 1 ? 3 : 2, opc == 2 ? 2 : 1));
        gen(state, arm64_xz_dst(rt));
        gen(state, arm64_xz_src(31));
        gen(state, addr);
        gen(state, state->arm64_orig_ip); // fault-restart address (see memory.S's segfault paths)
        return 1;
    }

    // LDR (literal, SIMD&FP): PC-relative load into a V register, the V=1
    // counterpart of the GPR form above (same imm19*4 addressing). opc:
    // 00=LDR St (32-bit), 01=LDR Dt (64-bit), 10=LDR Qt (128-bit),
    // 11=unallocated (unlike the GPR family, there's no PRFM literal here).
    if ((insn & 0x3f000000) == 0x1c000000) {
        extern void gadget_arm64_vload_lit_s(void), gadget_arm64_vload_lit_d(void);
        extern void gadget_arm64_vload_lit_q(void);
        unsigned opc = (insn >> 30) & 0x3;
        unsigned rt = insn & 0x1f;
        if (opc == 3)
            return gen_arm64_undefined(state);
        int64_t offset = arm64_branch_imm19(insn); // same imm19*4 field as branches
        uint64_t addr = state->arm64_orig_ip + (uint64_t) offset;
        if (gen_arm64_vldst_fast_slot(state, 2 + opc, true, rt, arm64_xz_src(31), (int64_t) addr))
            return 1;
        void *gadget = opc == 0 ? (void *) gadget_arm64_vload_lit_s
                     : opc == 1 ? (void *) gadget_arm64_vload_lit_d
                                : (void *) gadget_arm64_vload_lit_q;
        gen(state, (unsigned long) gadget);
        gen(state, rt);
        gen(state, addr);
        gen(state, state->arm64_orig_ip); // fault-restart address (see memory.S's segfault paths)
        return 1;
    }
    return ARM64_NOT_MINE;
}

// gen_step_arm64's arms for SIMD and FP loads and stores, and moves into, out
// of and between vector registers.
static int gen_arm64_simd_moves(struct gen_state *state, uint32_t insn) {
    // ---- SIMD/FP loads/stores and register constants (Phase D) -----------
    // The blocker-driven minimal subset for musl memset/memcpy and
    // compiler-generated struct zeroing — see jit/guest-arm64/simd.S.

    // SIMD/FP load/store (unsigned immediate): V=1 counterpart of the
    // integer family above. Access size is size:opc<1> (B/H/S/D/Q).
    if ((insn & 0x3f000000) == 0x3d000000) {
        unsigned size = (insn >> 30) & 0x3;
        unsigned opc = (insn >> 22) & 0x3;
        uint64_t imm12 = (insn >> 10) & 0xfff;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rt = insn & 0x1f;
        bool is_load;
        int size_log2 = gen_arm64_vldst_size(size, opc, &is_load);
        void *gadget = size_log2 < 0 ? NULL
            : gen_arm64_vldst_single_gadget((unsigned) size_log2, is_load);
        if (gadget == NULL) {
            return gen_arm64_undefined(state);
        }
        if (gen_arm64_vldst_fast(state, (unsigned) size_log2, is_load, rt, rn,
                    (int64_t) (imm12 << size_log2)))
            return 1;
        gen(state, (unsigned long) gadget);
        gen(state, rt | ((uint64_t) rn << 8) | (0ULL << 16));
        gen(state, imm12 << size_log2); // scaled by the ACCESS size, incl. Q's 16
        gen(state, state->arm64_orig_ip); // fault-restart address (see memory.S's segfault paths)
        return 1;
    }

    // SIMD/FP load/store (imm9): unscaled/post-index/pre-index, V=1.
    if ((insn & 0x3f200000) == 0x3c000000) {
        unsigned size = (insn >> 30) & 0x3;
        unsigned opc = (insn >> 22) & 0x3;
        int64_t imm9 = arm64_sign_extend((insn >> 12) & 0x1ff, 9);
        unsigned insn_mode = (insn >> 10) & 0x3;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rt = insn & 0x1f;
        unsigned mode = insn_mode == 1 ? 1 : insn_mode == 3 ? 2 : 0;
        bool is_load;
        int size_log2 = gen_arm64_vldst_size(size, opc, &is_load);
        void *gadget = size_log2 < 0 ? NULL
            : gen_arm64_vldst_single_gadget((unsigned) size_log2, is_load);
        if (gadget == NULL || insn_mode == 2 /* no LDTR/STTR in SIMD space */) {
            return gen_arm64_undefined(state);
        }
        if (mode == 0 && gen_arm64_vldst_fast(state, (unsigned) size_log2, is_load, rt, rn, imm9))
            return 1;   // LDUR/STUR: no writeback
        gen(state, (unsigned long) gadget);
        gen(state, rt | ((uint64_t) rn << 8) | ((uint64_t) mode << 16));
        gen(state, (uint64_t) imm9);
        gen(state, state->arm64_orig_ip); // fault-restart address (see memory.S's segfault paths)
        return 1;
    }

    // SIMD/FP load/store (register offset), V=1.
    if ((insn & 0x3f200c00) == 0x3c200800) {
        unsigned size = (insn >> 30) & 0x3;
        unsigned opc = (insn >> 22) & 0x3;
        unsigned rm = (insn >> 16) & 0x1f;
        unsigned option = (insn >> 13) & 0x7;
        unsigned S = (insn >> 12) & 1;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rt = insn & 0x1f;
        bool is_load;
        int size_log2 = gen_arm64_vldst_size(size, opc, &is_load);
        void *gadget = size_log2 < 0 ? NULL
            : gen_arm64_vldst_single_gadget((unsigned) size_log2, is_load);
        if (gadget == NULL || (option & 0x2) == 0) {
            return gen_arm64_undefined(state);
        }
        unsigned shift = S ? (unsigned) size_log2 : 0;
        // 32/64/128-bit: the offset-fed "lspec" form (memory.S vload_single_rx).
        if (size_log2 >= 2 && arm64_fuse_pass_enabled(JIT_FUSE_A64_LSPEC)) {
            extern void gadget_arm64_vload32_rxl(void), gadget_arm64_vload32_rxs(void), gadget_arm64_vload32_rxu(void);
            extern void gadget_arm64_vload64_rxl(void), gadget_arm64_vload64_rxs(void), gadget_arm64_vload64_rxu(void);
            extern void gadget_arm64_vload128_rxl(void), gadget_arm64_vload128_rxs(void), gadget_arm64_vload128_rxu(void);
            extern void gadget_arm64_vstore32_rxl(void), gadget_arm64_vstore32_rxs(void), gadget_arm64_vstore32_rxu(void);
            extern void gadget_arm64_vstore64_rxl(void), gadget_arm64_vstore64_rxs(void), gadget_arm64_vstore64_rxu(void);
            extern void gadget_arm64_vstore128_rxl(void), gadget_arm64_vstore128_rxs(void), gadget_arm64_vstore128_rxu(void);
            // [load][size 32/64/128][ext LSL/SXTW/UXTW]
            static void (*const rx[2][3][3])(void) = {
                { { gadget_arm64_vstore32_rxl, gadget_arm64_vstore32_rxs, gadget_arm64_vstore32_rxu },
                  { gadget_arm64_vstore64_rxl, gadget_arm64_vstore64_rxs, gadget_arm64_vstore64_rxu },
                  { gadget_arm64_vstore128_rxl, gadget_arm64_vstore128_rxs, gadget_arm64_vstore128_rxu } },
                { { gadget_arm64_vload32_rxl, gadget_arm64_vload32_rxs, gadget_arm64_vload32_rxu },
                  { gadget_arm64_vload64_rxl, gadget_arm64_vload64_rxs, gadget_arm64_vload64_rxu },
                  { gadget_arm64_vload128_rxl, gadget_arm64_vload128_rxs, gadget_arm64_vload128_rxu } },
            };
            // option 011 (LSL/UXTX) and 111 (SXTX) use Rm whole.
            unsigned ext = (option & 1) ? 0 : (option & 4) ? 1 : 2;
            gen(state, (unsigned long) rx[is_load][size_log2 - 2][ext]);
            gen(state, arm64_v_off(rt, 0));
            gen(state, arm64_xsp_off(rn));
            gen(state, arm64_xz_src(rm));
            gen(state, shift);
            gen(state, state->arm64_orig_ip);
            return 1;
        }
        gen(state, (unsigned long) gadget);
        gen(state, rt | ((uint64_t) rn << 8) | (3ULL << 16));
        gen(state, rm | ((uint64_t) option << 8) | ((uint64_t) shift << 16));
        gen(state, state->arm64_orig_ip); // fault-restart address (see memory.S's segfault paths)
        return 1;
    }

    // SIMD/FP load/store pair (LDP/STP, V=1): opc 00=S, 01=D, 10=Q.
    if ((insn & 0x3a000000) == 0x28000000 && ((insn >> 26) & 1) == 1) {
        extern void gadget_arm64_vldp32(void), gadget_arm64_vldp64(void);
        extern void gadget_arm64_vldp128(void);
        extern void gadget_arm64_vstp32(void), gadget_arm64_vstp64(void);
        extern void gadget_arm64_vstp128(void);
        unsigned opc = (insn >> 30) & 0x3;
        unsigned mode = (insn >> 23) & 0x7; // 0=non-temporal, 1=post, 2=offset, 3=pre
        bool is_load = (insn >> 22) & 1;
        int32_t imm7 = (insn >> 15) & 0x7f;
        if (imm7 & 0x40)
            imm7 |= ~0x7f;
        unsigned rt2 = (insn >> 10) & 0x1f;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rt = insn & 0x1f;
        if (opc > 2) {
            return gen_arm64_undefined(state);
        }
        // mode 0 is LDNP/STNP (non-temporal pair, S/D/Q forms): LDP/STP
        // offset form plus an unmodelable cache hint — same lowering as
        // the GPR branch above.
        if (mode == 0)
            mode = 2; // offset addressing, no writeback
        unsigned esize = 4u << opc; // bytes per element: 4/8/16
        int64_t offset = (int64_t) imm7 * esize;
        static void *const vldp_gadgets[3] = {
            (void *) gadget_arm64_vldp32, (void *) gadget_arm64_vldp64,
            (void *) gadget_arm64_vldp128,
        };
        static void *const vstp_gadgets[3] = {
            (void *) gadget_arm64_vstp32, (void *) gadget_arm64_vstp64,
            (void *) gadget_arm64_vstp128,
        };
        if (mode == 2 && arm64_fuse_pass_enabled(JIT_FUSE_A64_LSPEC)) {
            extern void gadget_arm64_vldp32_fast(void), gadget_arm64_vldp64_fast(void);
            extern void gadget_arm64_vldp128_fast(void);
            extern void gadget_arm64_vstp32_fast(void), gadget_arm64_vstp64_fast(void);
            extern void gadget_arm64_vstp128_fast(void);
            static void (*const fast[2][3])(void) = {
                { gadget_arm64_vstp32_fast, gadget_arm64_vstp64_fast, gadget_arm64_vstp128_fast },
                { gadget_arm64_vldp32_fast, gadget_arm64_vldp64_fast, gadget_arm64_vldp128_fast },
            };
            gen(state, (unsigned long) fast[is_load][opc]);
            gen(state, arm64_v_off(rt, 0));
            gen(state, arm64_v_off(rt2, 0));
            gen(state, arm64_xsp_off(rn));
            gen(state, (uint64_t) offset);
            gen(state, state->arm64_orig_ip);
            return 1;
        }
        gen(state, (unsigned long) (is_load ? vldp_gadgets[opc] : vstp_gadgets[opc]));
        gen(state, rt | ((uint64_t) rt2 << 8) | ((uint64_t) rn << 16) | ((uint64_t) mode << 24));
        gen(state, (uint64_t) offset);
        gen(state, state->arm64_orig_ip); // fault-restart address (see memory.S's segfault paths)
        return 1;
    }

    // DUP (general register to all vector lanes) — musl memset's opener.
    if ((insn & 0xbfe0fc00) == 0x0e000c00) {
        extern void gadget_arm64_dup_gen(void);
        unsigned q = (insn >> 30) & 1;
        unsigned imm5 = (insn >> 16) & 0x1f;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        // lowest set bit of imm5 selects the element size
        int size = imm5 & 1 ? 0 : imm5 & 2 ? 1 : imm5 & 4 ? 2 : imm5 & 8 ? 3 : -1;
        if (size < 0 || (size == 3 && !q)) {
            return gen_arm64_undefined(state);
        }
        gen(state, (unsigned long) gadget_arm64_dup_gen);
        gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) size << 16) | ((uint64_t) q << 19));
        return 1;
    }

    // UMOV/SMOV (vector element -> general register). All lowered to an
    // integer load from the V slot at a compile-time byte offset — see
    // simd.S's vext_to_gpr.
    if ((insn & 0xbfe0fc00) == 0x0e003c00 || (insn & 0xbfe0fc00) == 0x0e002c00) {
        extern void gadget_arm64_vext_to_gpr(void);
        bool is_smov = ((insn >> 11) & 0x7) == 0x5; // bits13:11: 111=UMOV, 101=SMOV
        unsigned q = (insn >> 30) & 1;
        unsigned imm5 = (insn >> 16) & 0x1f;
        unsigned vn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        int size = imm5 & 1 ? 0 : imm5 & 2 ? 1 : imm5 & 4 ? 2 : imm5 & 8 ? 3 : -1;
        // UMOV: Q=0 allows B/H/S, Q=1 allows D only (the S-with-Q form is
        // MOV's alias space but unallocated as a distinct transfer).
        // SMOV: Q selects the GPR width; B/H valid either way, S needs Q=1.
        bool valid = size >= 0 &&
            (is_smov ? (size <= 1 || (size == 2 && q))
                     : (q ? size == 3 : size <= 2));
        if (!valid) {
            return gen_arm64_undefined(state);
        }
        unsigned byteoff = (imm5 >> (size + 1)) << size;
        unsigned sf = is_smov ? q : (size == 3);
        if (!is_smov && rd != 31) {
            extern void gadget_arm64_vspec_umov8(void), gadget_arm64_vspec_umov16(void);
            extern void gadget_arm64_vspec_umov32(void), gadget_arm64_vspec_umov64(void);
            static void (*const umov[4])(void) = {
                gadget_arm64_vspec_umov8, gadget_arm64_vspec_umov16,
                gadget_arm64_vspec_umov32, gadget_arm64_vspec_umov64,
            };
            if (gen_arm64_vspec(state, umov[size], arm64_x_off(rd), arm64_v_off(vn, byteoff)))
                return 1;
        }
        gen(state, (unsigned long) gadget_arm64_vext_to_gpr);
        gen(state, rd | ((uint64_t) vn << 8) | ((uint64_t) byteoff << 16)
            | ((uint64_t) size << 24) | ((uint64_t) is_smov << 26) | ((uint64_t) sf << 27));
        return 1;
    }

    // INS (general register -> vector element, preserving other lanes).
    if ((insn & 0xffe0fc00) == 0x4e001c00) {
        extern void gadget_arm64_vins_gpr(void);
        unsigned imm5 = (insn >> 16) & 0x1f;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned vd = insn & 0x1f;
        int size = imm5 & 1 ? 0 : imm5 & 2 ? 1 : imm5 & 4 ? 2 : imm5 & 8 ? 3 : -1;
        if (size < 0) {
            return gen_arm64_undefined(state);
        }
        unsigned byteoff = (imm5 >> (size + 1)) << size;
        if (rn != 31 && gen_arm64_vspec(state, arm64_vspec_ins[size],
                arm64_v_off(vd, byteoff), arm64_x_off(rn)))
            return 1;
        gen(state, (unsigned long) gadget_arm64_vins_gpr);
        gen(state, vd | ((uint64_t) rn << 8) | ((uint64_t) byteoff << 16)
            | ((uint64_t) size << 24));
        return 1;
    }

    // INS (element -> element, other lanes preserved) — OpenMinis L4494.
    if ((insn & 0xffe08400) == 0x6e000400) {
        extern void gadget_arm64_ins_elem(void);
        unsigned imm5 = (insn >> 16) & 0x1f;
        unsigned imm4 = (insn >> 11) & 0xf;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        int size = imm5 & 1 ? 0 : imm5 & 2 ? 1 : imm5 & 4 ? 2 : imm5 & 8 ? 3 : -1;
        if (size < 0)
            return gen_arm64_undefined(state);
        unsigned i1 = imm5 >> (size + 1);
        unsigned i2 = imm4 >> size;
        if (gen_arm64_vspec(state, arm64_vspec_ins[size],
                arm64_v_off(rd, i1 << size), arm64_v_off(rn, i2 << size)))
            return 1;
        gen(state, (unsigned long) gadget_arm64_ins_elem);
        gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) size << 16)
            | ((uint64_t) i1 << 18) | ((uint64_t) i2 << 22));
        return 1;
    }

    // DUP (element -> all vector lanes) — OpenMinis L4420.
    if ((insn & 0xbfe0fc00) == 0x0e000400) {
        extern void gadget_arm64_dup_elem(void);
        unsigned q = (insn >> 30) & 1;
        unsigned imm5 = (insn >> 16) & 0x1f;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        int size = imm5 & 1 ? 0 : imm5 & 2 ? 1 : imm5 & 4 ? 2 : imm5 & 8 ? 3 : -1;
        if (size < 0 || (size == 3 && !q))
            return gen_arm64_undefined(state);
        unsigned lane = imm5 >> (size + 1);
        {
            extern void gadget_arm64_vspec_dup8b(void), gadget_arm64_vspec_dup16b(void);
            extern void gadget_arm64_vspec_dup4h(void), gadget_arm64_vspec_dup8h(void);
            extern void gadget_arm64_vspec_dup2s(void), gadget_arm64_vspec_dup4s(void);
            extern void gadget_arm64_vspec_dup2d(void);
            static void (*const dup[4][2])(void) = { // [size][q]; 1d is rejected above
                {gadget_arm64_vspec_dup8b, gadget_arm64_vspec_dup16b},
                {gadget_arm64_vspec_dup4h, gadget_arm64_vspec_dup8h},
                {gadget_arm64_vspec_dup2s, gadget_arm64_vspec_dup4s},
                {NULL, gadget_arm64_vspec_dup2d},
            };
            if (gen_arm64_vspec(state, dup[size][q], arm64_v_off(rd, 0),
                    arm64_v_off(rn, lane << size)))
                return 1;
        }
        gen(state, (unsigned long) gadget_arm64_dup_elem);
        gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) size << 16)
            | ((uint64_t) lane << 18) | ((uint64_t) q << 22));
        return 1;
    }

    // DUP (element -> scalar, aka MOV Bd/Hd/Sd/Dd, Vn.T[i]) — L4457.
    if ((insn & 0xffe0fc00) == 0x5e000400) {
        extern void gadget_arm64_dup_elem_scalar(void);
        unsigned imm5 = (insn >> 16) & 0x1f;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        int size = imm5 & 1 ? 0 : imm5 & 2 ? 1 : imm5 & 4 ? 2 : imm5 & 8 ? 3 : -1;
        if (size < 0)
            return gen_arm64_undefined(state);
        unsigned lane = imm5 >> (size + 1);
        if (gen_arm64_vspec(state, arm64_vspec_scalar[size], arm64_v_off(rd, 0),
                arm64_v_off(rn, lane << size)))
            return 1;
        gen(state, (unsigned long) gadget_arm64_dup_elem_scalar);
        gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) size << 16)
            | ((uint64_t) lane << 18));
        return 1;
    }

    // EXT (byte-wise extract from a register pair) — OpenMinis L5920.
    if ((insn & 0xbfe08400) == 0x2e000000) {
        extern void gadget_arm64_ext(void);
        unsigned q = (insn >> 30) & 1;
        unsigned rm = (insn >> 16) & 0x1f;
        unsigned imm4 = (insn >> 11) & 0xf;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        if (!q && (imm4 & 8)) // 8B form: index must be < 8
            return gen_arm64_undefined(state);
        if (arm64_fuse_pass_enabled(JIT_FUSE_A64_VSPEC)) {
            // TBL indices over {Vn, Vm} (32 bytes) for each imm4, per Q.
            static uint8_t ext_index[2][16][16] __attribute__((aligned(16)));
            static bool ext_index_ready;
            // Filled once; a racing second filler writes the same bytes.
            if (!__atomic_load_n(&ext_index_ready, __ATOMIC_ACQUIRE)) {
                for (unsigned i = 0; i < 16; i++) {
                    for (unsigned j = 0; j < 16; j++) {
                        ext_index[1][i][j] = (uint8_t) (i + j);   // 16B: straight through
                        unsigned k = i + j;                       // 8B: low halves only
                        ext_index[0][i][j] = j >= 8 ? 0xff : (uint8_t) (k < 8 ? k : k - 8 + 16);
                    }
                }
                __atomic_store_n(&ext_index_ready, true, __ATOMIC_RELEASE);
            }
            extern void gadget_arm64_vspec_ext(void);
            gen(state, (unsigned long) gadget_arm64_vspec_ext);
            gen(state, arm64_v_off(rd, 0));
            gen(state, arm64_v_off(rn, 0));
            gen(state, arm64_v_off(rm, 0));
            gen(state, (unsigned long) ext_index[q][imm4]);
            return 1;
        }
        gen(state, (unsigned long) gadget_arm64_ext);
        gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) rm << 16)
            | ((uint64_t) imm4 << 24) | ((uint64_t) q << 28));
        return 1;
    }

    // TBL/TBX (table lookup, 1-4 consecutive table registers) — L5902.
    if ((insn & 0xbfe08c00) == 0x0e000000) {
        extern void gadget_arm64_vtbl(void), gadget_arm64_vtbx(void);
        unsigned q = (insn >> 30) & 1;
        unsigned rm = (insn >> 16) & 0x1f;
        unsigned len = (insn >> 13) & 3;
        bool is_tbx = (insn >> 12) & 1;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        if (arm64_fuse_pass_enabled(JIT_FUSE_A64_VSPEC)) {
            extern void *const arm64_vspec_tbl_table[2][4][2]; // simd_spec.S
            gen(state, (unsigned long) arm64_vspec_tbl_table[is_tbx][len][q]);
            gen(state, arm64_v_off(rd, 0));
            gen(state, arm64_v_off(rm, 0));
            for (unsigned i = 0; i <= len; i++)
                gen(state, arm64_v_off((rn + i) & 31, 0));
            return 1;
        }
        gen(state, (unsigned long) (is_tbx ? gadget_arm64_vtbx : gadget_arm64_vtbl));
        gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) rm << 16)
            | ((uint64_t) len << 24) | ((uint64_t) q << 26));
        return 1;
    }

    // FMOV, scalar general<->FP forms: same slot-integer-move lowering.
    // To-FP writes zero the rest of the V register (vmov_from_gpr);
    // to-general is a plain extract. The v.d[1] forms move the top half.
    if ((insn & 0xfffffc00) == 0x1e260000    // FMOV Wd, Sn
            || (insn & 0xfffffc00) == 0x9e660000   // FMOV Xd, Dn
            || (insn & 0xfffffc00) == 0x9eae0000) { // FMOV Xd, Vn.D[1]
        extern void gadget_arm64_vext_to_gpr(void);
        unsigned vn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        bool is_64 = (insn >> 31) & 1;
        unsigned byteoff = (insn & 0xfffffc00) == 0x9eae0000 ? 8 : 0;
        if (rd != 31) {
            extern void gadget_arm64_vspec_umov32(void), gadget_arm64_vspec_umov64(void);
            if (gen_arm64_vspec(state, is_64 ? gadget_arm64_vspec_umov64 : gadget_arm64_vspec_umov32,
                    arm64_x_off(rd), arm64_v_off(vn, byteoff)))
                return 1;
        }
        gen(state, (unsigned long) gadget_arm64_vext_to_gpr);
        gen(state, rd | ((uint64_t) vn << 8) | ((uint64_t) byteoff << 16)
            | ((uint64_t) (is_64 ? 3 : 2) << 24));
        return 1;
    }
    if ((insn & 0xfffffc00) == 0x1e270000    // FMOV Sd, Wn
            || (insn & 0xfffffc00) == 0x9e670000) { // FMOV Dd, Xn
        extern void gadget_arm64_vmov_from_gpr(void);
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned vd = insn & 0x1f;
        bool is_64 = (insn >> 31) & 1;
        if (rn != 31 && gen_arm64_vspec(state, arm64_vspec_scalar[is_64 ? 3 : 2],
                arm64_v_off(vd, 0), arm64_x_off(rn)))
            return 1;
        gen(state, (unsigned long) gadget_arm64_vmov_from_gpr);
        gen(state, vd | ((uint64_t) rn << 8) | ((uint64_t) (is_64 ? 3 : 2) << 16));
        return 1;
    }
    if ((insn & 0xfffffc00) == 0x9eaf0000) { // FMOV Vd.D[1], Xn (preserves low half)
        extern void gadget_arm64_vins_gpr(void);
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned vd = insn & 0x1f;
        if (rn != 31 && gen_arm64_vspec(state, arm64_vspec_ins[3], arm64_v_off(vd, 8),
                arm64_x_off(rn)))
            return 1;
        gen(state, (unsigned long) gadget_arm64_vins_gpr);
        gen(state, vd | ((uint64_t) rn << 8) | (8ULL << 16) | (3ULL << 24));
        return 1;
    }
    return ARM64_NOT_MINE;
}
