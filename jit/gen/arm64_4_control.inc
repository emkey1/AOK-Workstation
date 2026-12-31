// Part of jit/gen.c, which #includes it here: gen_step_arm64's families for
// branches, the rest of data processing, and system instructions. Not compiled
// on its own: kept in gen.c's translation unit, which every part of the
// translator shares: gen() and the gadget macros inline into each emission.

// gen_step_arm64's arms for branches and SVC.
static int gen_arm64_branches(struct gen_state *state, uint32_t insn,
        bool arm64_flags_were_live) {
    // B, BL — mask matches arm64_execute()'s (bits[30:26]=00101). Target
    // computed at compile time (PC-relative, compile-time-known). Branches
    // always end the block — see control.S's header comment on why these
    // gadgets exit to C via jit_ret rather than inline-chaining.
    if ((insn & 0x7c000000) == 0x14000000) {
        bool is_bl = (insn >> 31) & 1;
        // Real bug caught by testing: an earlier version reimplemented this
        // sign extension inline as `(raw << 2) | (~0u << 27)` cast to
        // int64_t — since the intermediate OR is computed in uint32_t, the
        // cast to int64_t zero-extends (source is unsigned) instead of
        // sign-extending, corrupting every negative (backward) branch
        // target by +2^32. Fixed by calling the already-correct
        // arm64_branch_imm26 (emu/arch/arm64/decode.h), used successfully
        // by the interpreter — one implementation, not two chances to get
        // the sign extension wrong.
        int64_t offset = arm64_branch_imm26(insn);
        uint64_t target = state->arm64_orig_ip + (uint64_t) offset;
        // Targets are emitted TAGGED (bit 63 set) and their stream indices
        // recorded in jump_ip[] so the C loop can patch them into direct
        // block-to-block links — see control.S's chaining header.
        if (is_bl) {
            gen(state, (unsigned long) gadget_arm64_bl);
            gen(state, target | 0x8000000000000000ULL);
            state->jump_ip[0] = state->size - 1;
            gen(state, state->arm64_ip); // return address
        } else {
            gen(state, (unsigned long) gadget_arm64_b);
            gen(state, target | 0x8000000000000000ULL);
            state->jump_ip[0] = state->size - 1;
        }
        return 0;
    }

    // B.cond — mask matches arm64_execute()'s (bits[31:25]=0101010, bit4=0).
    if ((insn & 0xff000010) == 0x54000000) {
        uint32_t cond = insn & 0xf;
        int64_t offset = arm64_branch_imm19(insn);
        uint64_t taken = state->arm64_orig_ip + (uint64_t) offset;
        uint64_t fallthrough = state->arm64_ip;
        static void *const bcond_gadgets[16] = {
            [0] = (void *) gadget_arm64_bcond_eq, [1] = (void *) gadget_arm64_bcond_ne,
            [2] = (void *) gadget_arm64_bcond_cs, [3] = (void *) gadget_arm64_bcond_cc,
            [4] = (void *) gadget_arm64_bcond_mi, [5] = (void *) gadget_arm64_bcond_pl,
            [6] = (void *) gadget_arm64_bcond_vs, [7] = (void *) gadget_arm64_bcond_vc,
            [8] = (void *) gadget_arm64_bcond_hi, [9] = (void *) gadget_arm64_bcond_ls,
            [10] = (void *) gadget_arm64_bcond_ge, [11] = (void *) gadget_arm64_bcond_lt,
            [12] = (void *) gadget_arm64_bcond_gt, [13] = (void *) gadget_arm64_bcond_le,
            [14] = (void *) gadget_arm64_b, [15] = (void *) gadget_arm64_b, // AL/NV: always taken
        };
        extern void gadget_arm64_bcond_nf_eq(void), gadget_arm64_bcond_nf_ne(void);
        extern void gadget_arm64_bcond_nf_cs(void), gadget_arm64_bcond_nf_cc(void);
        extern void gadget_arm64_bcond_nf_mi(void), gadget_arm64_bcond_nf_pl(void);
        extern void gadget_arm64_bcond_nf_vs(void), gadget_arm64_bcond_nf_vc(void);
        extern void gadget_arm64_bcond_nf_hi(void), gadget_arm64_bcond_nf_ls(void);
        extern void gadget_arm64_bcond_nf_ge(void), gadget_arm64_bcond_nf_lt(void);
        extern void gadget_arm64_bcond_nf_gt(void), gadget_arm64_bcond_nf_le(void);
        static void *const bcond_nf_gadgets[14] = {
            (void *) gadget_arm64_bcond_nf_eq, (void *) gadget_arm64_bcond_nf_ne,
            (void *) gadget_arm64_bcond_nf_cs, (void *) gadget_arm64_bcond_nf_cc,
            (void *) gadget_arm64_bcond_nf_mi, (void *) gadget_arm64_bcond_nf_pl,
            (void *) gadget_arm64_bcond_nf_vs, (void *) gadget_arm64_bcond_nf_vc,
            (void *) gadget_arm64_bcond_nf_hi, (void *) gadget_arm64_bcond_nf_ls,
            (void *) gadget_arm64_bcond_nf_ge, (void *) gadget_arm64_bcond_nf_lt,
            (void *) gadget_arm64_bcond_nf_gt, (void *) gadget_arm64_bcond_nf_le,
        };
        if (cond >= 14) {
            // Always-taken: just an unconditional branch to the target.
            gen(state, (unsigned long) gadget_arm64_b);
            gen(state, taken | 0x8000000000000000ULL);
            state->jump_ip[0] = state->size - 1;
        } else if (arm64_flags_were_live) {
            // Compare+branch fusion: host NZCV is still live from the
            // immediately preceding fast flag-setting gadget — branch on
            // it directly, skipping load_flags' serializing msr nzcv.
            gen(state, (unsigned long) bcond_nf_gadgets[cond]);
            gen(state, taken | 0x8000000000000000ULL);
            state->jump_ip[0] = state->size - 1;
            gen(state, fallthrough | 0x8000000000000000ULL);
            state->jump_ip[1] = state->size - 1;
            return 0;
        } else {
            gen(state, (unsigned long) bcond_gadgets[cond]);
            gen(state, taken | 0x8000000000000000ULL);
            state->jump_ip[0] = state->size - 1;
            gen(state, fallthrough | 0x8000000000000000ULL);
            state->jump_ip[1] = state->size - 1;
        }
        return 0;
    }

    // CBZ, CBNZ — mask matches arm64_execute()'s (bits[30:25]=011010).
    if ((insn & 0x7e000000) == 0x34000000) {
        bool sf = (insn >> 31) & 1;
        bool is_cbnz = (insn >> 24) & 1;
        unsigned rt = insn & 0x1f;
        int64_t offset = arm64_branch_imm19(insn);
        uint64_t taken = state->arm64_orig_ip + (uint64_t) offset;
        uint64_t fallthrough = state->arm64_ip;
        if (rt != 31 && arm64_fuse_pass_enabled(JIT_FUSE_A64_OSPEC)) {
            extern void gadget_arm64_cbz_x(void), gadget_arm64_cbz_w(void);
            extern void gadget_arm64_cbnz_x(void), gadget_arm64_cbnz_w(void);
            extern void gadget_arm64_cbz_x_bk(void), gadget_arm64_cbz_w_bk(void);
            extern void gadget_arm64_cbnz_x_bk(void), gadget_arm64_cbnz_w_bk(void);
            static void (*const cb[2][2][2])(void) = { // [bk][cbnz][sf]
                {{gadget_arm64_cbz_w, gadget_arm64_cbz_x}, {gadget_arm64_cbnz_w, gadget_arm64_cbnz_x}},
                {{gadget_arm64_cbz_w_bk, gadget_arm64_cbz_x_bk},
                 {gadget_arm64_cbnz_w_bk, gadget_arm64_cbnz_x_bk}},
            };
            bool bk = offset < 0 && arm64_fuse_pass_enabled(JIT_FUSE_A64_BTFN);
            gen(state, (unsigned long) cb[bk][is_cbnz][sf]);
            gen(state, arm64_x_off(rt));
        } else {
            gen(state, (unsigned long) (is_cbnz ? gadget_arm64_cbnz : gadget_arm64_cbz));
            gen(state, rt | ((uint64_t) sf << 8));
        }
        gen(state, taken | 0x8000000000000000ULL);
        state->jump_ip[0] = state->size - 1;
        gen(state, fallthrough | 0x8000000000000000ULL);
        state->jump_ip[1] = state->size - 1;
        return 0;
    }

    // TBZ, TBNZ — mask matches arm64_execute()'s (bits[30:25]=011011).
    if ((insn & 0x7e000000) == 0x36000000) {
        bool is_tbnz = (insn >> 24) & 1;
        unsigned b5 = (insn >> 31) & 1;
        unsigned b40 = (insn >> 19) & 0x1f;
        unsigned bit_pos = (b5 << 5) | b40;
        unsigned rt = insn & 0x1f;
        int64_t offset = arm64_branch_imm14(insn);
        uint64_t taken = state->arm64_orig_ip + (uint64_t) offset;
        uint64_t fallthrough = state->arm64_ip;
        if (rt != 31 && arm64_fuse_pass_enabled(JIT_FUSE_A64_OSPEC)) {
            extern void gadget_arm64_tb_z(void), gadget_arm64_tb_nz(void);
            extern void gadget_arm64_tb_z_bk(void), gadget_arm64_tb_nz_bk(void);
            bool bk = offset < 0 && arm64_fuse_pass_enabled(JIT_FUSE_A64_BTFN);
            gen(state, (unsigned long) (bk ? (is_tbnz ? gadget_arm64_tb_nz_bk : gadget_arm64_tb_z_bk)
                                           : (is_tbnz ? gadget_arm64_tb_nz : gadget_arm64_tb_z)));
            gen(state, arm64_x_off(rt));
            gen(state, 1ULL << bit_pos);
        } else {
            gen(state, (unsigned long) (is_tbnz ? gadget_arm64_tbnz : gadget_arm64_tbz));
            gen(state, rt | ((uint64_t) bit_pos << 8));
        }
        gen(state, taken | 0x8000000000000000ULL);
        state->jump_ip[0] = state->size - 1;
        gen(state, fallthrough | 0x8000000000000000ULL);
        state->jump_ip[1] = state->size - 1;
        return 0;
    }

    // BR, BLR, RET, and the pointer-authenticating forms that branch to the
    // same place here (bits[31:25]=1101011).
    if ((insn & 0xfe000000) == 0xd6000000) {
        unsigned opc = (insn >> 21) & 0xf;
        unsigned rn = (insn >> 5) & 0x1f;
        // Only allocated encodings branch. This arm used to read opc and Rn
        // and nothing else, so every other bit pattern ran as a branch, and
        // RETAA/RETAB (opc=2, Rn=11111) ran as RET through register 31: pc 0,
        // SIGSEGV, and nothing in dmesg to say why. GCC and Clang end every
        // function with RETAA once the target is Armv8.3 and
        // -mbranch-protection=standard is on, as Debian, Ubuntu and Fedora
        // build. Nothing signs a pointer here (PACIASP/AUTIASP are no-ops in
        // the hint space), so there is nothing to authenticate:
        //   RETAA/RETAB          (0xd65f0bff, key B 0xd65f0fff) = RET x30
        //   BRAAZ/BRABZ Xn       (0xd61f081f | Rn<<5, key B bit 10) = BR Xn
        //   BLRAAZ/BLRABZ Xn     (0xd63f081f | Rn<<5, key B bit 10) = BLR Xn
        // BRAA/BLRAA/ERETAA (opc 8 and up, a modifier register) stay SIGILL:
        // ordinary Linux code does not use them.
        uint32_t plain = insn & 0xfffffc1f;  // BR/BLR/RET Xn: op2=11111, op3=0, op4=0
        uint32_t pac = insn & 0xfffffbff;    // key bit cleared
        if ((pac & 0xfffffc1f) == 0xd61f081f || (pac & 0xfffffc1f) == 0xd63f081f) {
            // BRAAZ/BRABZ, BLRAAZ/BLRABZ: as BR/BLR, through Rn
        } else if (pac == 0xd65f0bff) {
            rn = 30; // RETAA/RETAB
        } else if (plain != 0xd61f0000 && plain != 0xd63f0000 && plain != 0xd65f0000) {
            return gen_arm64_undefined(state);
        }
        // These three are the whole of this engine's remaining exits to C --
        // every compile-time-target edge already chains. The _cached variants
        // add a jit_frame.ret_cache lookup on the computed target and dispatch
        // straight into an already-translated block; see ret_cache_dispatch in
        // jit/guest-arm64/control.S. Gated so both arms live in one binary
        // (/proc/ish/arm64_jit_fuse retcache), with the OFF arm byte-for-byte
        // the gadget that shipped before. All THREE get it, not just ret: br is
        // PLT and switch-table dispatch, blr is every indirect call, and the
        // cache is keyed by target rather than by call site, so they are the
        // identical lookup. On riscv64 the indirect half was worth 3.4x on its
        // own, i.e. far more than the returns.
        extern void gadget_arm64_br_cached(void);
        extern void gadget_arm64_blr_cached(void);
        extern void gadget_arm64_ret_cached(void);
        // The _cached gadgets take the register as its cpu_state offset; a
        // branch through XZR (to address 0) has no slot and is the plain one.
        bool retcache = (arm64_jit_fuse_mask() & JIT_FUSE_A64_RETCACHE) != 0 && rn != 31;
        switch (opc) {
        case 0: // BR
            gen(state, (unsigned long) (retcache ? gadget_arm64_br_cached
                                                 : gadget_arm64_br));
            gen(state, retcache ? arm64_x_off(rn) : rn);
            break;
        case 1: // BLR
            gen(state, (unsigned long) (retcache ? gadget_arm64_blr_cached
                                                 : gadget_arm64_blr));
            gen(state, retcache ? arm64_x_off(rn) : rn);
            gen(state, state->arm64_ip); // return address
            break;
        case 2: // RET
            gen(state, (unsigned long) (retcache ? gadget_arm64_ret_cached
                                                 : gadget_arm64_ret));
            gen(state, retcache ? arm64_x_off(rn) : rn);
            break;
        default:
            return gen_arm64_undefined(state);
        }
        return 0;
    }

    // SVC — fixed encoding, matches arm64_execute()'s mask.
    if ((insn & 0xffe0001f) == 0xd4000001) {
        gen(state, (unsigned long) gadget_arm64_svc);
        gen(state, state->arm64_ip); // next instruction, already advanced above
        return 0; // block ends: SVC always exits to the main loop
    }
    return ARM64_NOT_MINE;
}

// gen_step_arm64's arms for bitfields, EXTR, conditional select and compare,
// and the 1-, 2- and 3-source data processing.
static int gen_arm64_dp_more(struct gen_state *state, uint32_t insn, bool arm64_flags_were_live) {
    // ---- Integer data-processing batch 2 (jit/guest-arm64/dpextra.S) -----

    // Bitfield: SBFM/BFM/UBFM (and all their aliases: LSL/LSR/ASR
    // immediate, UBFX/SBFX/BFI/BFXIL, SXTB/SXTH/SXTW/UXTB/UXTH). L and S
    // are the compile-time double-shift parameters — see dpextra.S's
    // header for the lowering and its verification against the ARM ARM.
    if ((insn & 0x1f800000) == 0x13000000) {
        extern void gadget_arm64_sbfm(void), gadget_arm64_ubfm(void);
        extern void gadget_arm64_bfm(void);
        bool sf = (insn >> 31) & 1;
        unsigned opc = (insn >> 29) & 0x3;
        unsigned N = (insn >> 22) & 1;
        unsigned immr = (insn >> 16) & 0x3f;
        unsigned imms = (insn >> 10) & 0x3f;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        if (opc == 3 || N != sf || (!sf && ((immr | imms) & 0x20))) {
            return gen_arm64_undefined(state);
        }
        unsigned R = sf ? 64 : 32;
        unsigned L = R - 1 - imms;
        unsigned S = (L + immr) % R;
        uint64_t params = rd | ((uint64_t) rn << 8) | ((uint64_t) sf << 16)
            | ((uint64_t) L << 24) | ((uint64_t) S << 32);
        if (opc == 1) { // BFM: also needs the insert mask
            unsigned width = imms >= immr ? imms - immr + 1 : imms + 1;
            unsigned lsbpos = imms >= immr ? 0 : R - immr;
            uint64_t M = (width >= 64 ? ~0ULL : (1ULL << width) - 1) << lsbpos;
            gen(state, (unsigned long) gadget_arm64_bfm);
            gen(state, params);
            gen(state, M);
        } else {
            extern void gadget_arm64_ospec_ubfm64(void), gadget_arm64_ospec_ubfm32(void);
            extern void gadget_arm64_ospec_sbfm64(void), gadget_arm64_ospec_sbfm32(void);
            void (*spec)(void) = opc == 0
                ? (sf ? gadget_arm64_ospec_sbfm64 : gadget_arm64_ospec_sbfm32)
                : (sf ? gadget_arm64_ospec_ubfm64 : gadget_arm64_ospec_ubfm32);
            if (gen_arm64_ospec(state, spec, 4, arm64_xz_dst(rd), arm64_xz_src(rn), L, S))
                return 1;
            gen(state, (unsigned long) (opc == 0 ? gadget_arm64_sbfm : gadget_arm64_ubfm));
            gen(state, params);
        }
        return 1;
    }

    // EXTR (and the ROR-immediate alias, Rn==Rm).
    if ((insn & 0x1f800000) == 0x13800000) {
        extern void gadget_arm64_extr(void);
        bool sf = (insn >> 31) & 1;
        unsigned op21 = (insn >> 29) & 0x3;
        unsigned N = (insn >> 22) & 1;
        unsigned o0 = (insn >> 21) & 1;
        unsigned rm = (insn >> 16) & 0x1f;
        unsigned imms = (insn >> 10) & 0x3f;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        if (op21 != 0 || N != sf || o0 != 0 || (!sf && (imms & 0x20))) {
            return gen_arm64_undefined(state);
        }
        if (rn == rm && rd != 31 && rn != 31 && arm64_fuse_pass_enabled(JIT_FUSE_A64_OSPEC)) {
            // ROR by a constant: the rotate of every hash.
            extern void gadget_arm64_ospec_ror64(void), gadget_arm64_ospec_ror32(void);
            gen_arm64_ospec(state, sf ? gadget_arm64_ospec_ror64 : gadget_arm64_ospec_ror32, 3,
                    arm64_x_off(rd), arm64_x_off(rn), imms, 0);
            return 1;
        }
        gen(state, (unsigned long) gadget_arm64_extr);
        gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) rm << 16)
            | ((uint64_t) sf << 24) | ((uint64_t) imms << 32));
        return 1;
    }

    // Conditional select: CSEL/CSINC/CSINV/CSNEG (and CSET/CSETM/CINC/
    // CINV/CNEG aliases, which are just these with Rn=Rm=ZR and/or the
    // condition inverted — handled naturally by the decode). Emitted as a
    // [cond_<cc> gadget][csel gadget] pair — see dpextra.S's header for
    // the w10 handoff convention.
    if ((insn & 0x3fe00800) == 0x1a800000) {
        extern void gadget_arm64_csel(void);
        bool sf = (insn >> 31) & 1;
        unsigned op = (((insn >> 30) & 1) << 1) | ((insn >> 10) & 1);
        unsigned rm = (insn >> 16) & 0x1f;
        unsigned cond = (insn >> 12) & 0xf;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        if (cond < 14 && arm64_fuse_pass_enabled(JIT_FUSE_A64_OSPEC)) {
            // The condition in the gadget, XZR's slot for CSET's operands.
            gen_arm64_ospec(state, arm64_csel_table[cond][op][sf][arm64_flags_were_live], 3,
                    arm64_xz_dst(rd), arm64_xz_src(rn), arm64_xz_src(rm), 0);
            state->arm64_flags_live = true; // (it reloads them when they were not)
            return 1;
        }
        gen(state, (unsigned long) gen_arm64_cond_gadget(cond));
        gen(state, (unsigned long) gadget_arm64_csel);
        gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) rm << 16)
            | ((uint64_t) sf << 24) | ((uint64_t) op << 25));
        return 1;
    }

    // Conditional compare: CCMP/CCMN, immediate and register forms. Same
    // [cond gadget][consumer] pair as CSEL.
    if ((insn & 0x3fe00410) == 0x3a400000) {
        extern void gadget_arm64_ccmp(void);
        bool sf = (insn >> 31) & 1;
        bool is_cmn = !((insn >> 30) & 1); // op=0: CCMN (adds), op=1: CCMP (subs)
        bool is_imm = (insn >> 11) & 1;
        unsigned val = (insn >> 16) & 0x1f; // imm5 or Rm
        unsigned cond = (insn >> 12) & 0xf;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned nzcv = insn & 0xf;
        if (cond < 14 && !is_cmn && arm64_fuse_pass_enabled(JIT_FUSE_A64_OSPEC)) {
            gen_arm64_ospec(state, arm64_ccmp_table[cond][is_imm][sf][arm64_flags_were_live], 3,
                    arm64_xz_src(rn), is_imm ? val : arm64_xz_src(val), (uint64_t) nzcv << 28, 0);
            return 1;
        }
        gen(state, (unsigned long) gen_arm64_cond_gadget(cond));
        gen(state, (unsigned long) gadget_arm64_ccmp);
        gen(state, rn | ((uint64_t) val << 8) | ((uint64_t) is_imm << 16)
            | ((uint64_t) is_cmn << 17) | ((uint64_t) sf << 18) | ((uint64_t) nzcv << 19));
        return 1;
    }

    // Data-processing (2 source): UDIV/SDIV/LSLV/LSRV/ASRV/RORV, plus the
    // CRC32{B,H,W,X}/CRC32C{B,H,W,X} opcodes (0x10-0x17; ID_AA64ISAR0/
    // HWCAP advertise them, computed natively when the host has FEAT_CRC32
    // — A10+ — and in C otherwise). PACGA stays unimplemented.
    if ((insn & 0x7fe00000) == 0x1ac00000) {
        extern void gadget_arm64_dp2src(void);
        extern void gadget_arm64_crc32(void);
        bool sf = (insn >> 31) & 1;
        unsigned opcode = (insn >> 10) & 0x3f;
        unsigned rm = (insn >> 16) & 0x1f;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        if (opcode >= 0x10 && opcode <= 0x17) {
            // CRC32: sz = opcode<1:0> (b/h/w/x), C variant = opcode<2>.
            // The X form requires sf=1, the others sf=0.
            extern void gadget_arm64_crc32_soft(void);
            unsigned crc_sz = opcode & 3;
            bool crc_c = opcode & 4;
            if ((crc_sz == 3) != sf)
                return gen_arm64_undefined(state);
            gen(state, (unsigned long) (arm64_host_has_crc32
                    ? gadget_arm64_crc32 : gadget_arm64_crc32_soft));
            gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) rm << 16)
                | ((uint64_t) crc_sz << 24) | ((uint64_t) crc_c << 26));
            return 1;
        }
        // opcode -> gadget op: 000010 UDIV, 000011 SDIV, 001000 LSLV,
        // 001001 LSRV, 001010 ASRV, 001011 RORV
        int op = opcode == 0x02 ? 0 : opcode == 0x03 ? 1
               : opcode == 0x08 ? 2 : opcode == 0x09 ? 3
               : opcode == 0x0a ? 4 : opcode == 0x0b ? 5 : -1;
        if (op < 0) {
            return gen_arm64_undefined(state);
        }
        {
            extern void gadget_arm64_ospec_udiv64(void), gadget_arm64_ospec_udiv32(void);
            extern void gadget_arm64_ospec_sdiv64(void), gadget_arm64_ospec_sdiv32(void);
            extern void gadget_arm64_ospec_lslv64(void), gadget_arm64_ospec_lslv32(void);
            extern void gadget_arm64_ospec_lsrv64(void), gadget_arm64_ospec_lsrv32(void);
            extern void gadget_arm64_ospec_asrv64(void), gadget_arm64_ospec_asrv32(void);
            extern void gadget_arm64_ospec_rorv64(void), gadget_arm64_ospec_rorv32(void);
            static void (*const t[6][2])(void) = { // [op][sf]
                {gadget_arm64_ospec_udiv32, gadget_arm64_ospec_udiv64},
                {gadget_arm64_ospec_sdiv32, gadget_arm64_ospec_sdiv64},
                {gadget_arm64_ospec_lslv32, gadget_arm64_ospec_lslv64},
                {gadget_arm64_ospec_lsrv32, gadget_arm64_ospec_lsrv64},
                {gadget_arm64_ospec_asrv32, gadget_arm64_ospec_asrv64},
                {gadget_arm64_ospec_rorv32, gadget_arm64_ospec_rorv64}};
            if (gen_arm64_ospec(state, t[op][sf], 3, arm64_xz_dst(rd), arm64_xz_src(rn), arm64_xz_src(rm), 0))
                return 1;
        }
        gen(state, (unsigned long) gadget_arm64_dp2src);
        gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) rm << 16)
            | ((uint64_t) sf << 24) | ((uint64_t) op << 25));
        return 1;
    }

    // Data-processing (1 source): RBIT/REV16/REV32/REV/CLZ/CLS.
    if ((insn & 0x7fe00000) == 0x5ac00000) {
        extern void gadget_arm64_dp1src(void);
        bool sf = (insn >> 31) & 1;
        unsigned opcode2 = (insn >> 16) & 0x1f;
        unsigned opcode = (insn >> 10) & 0x3f;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        // opcode -> gadget op (same numbering): 0 RBIT, 1 REV16,
        // 2 REV32(x)/REV(w), 3 REV(x, 64-bit only), 4 CLZ, 5 CLS
        if (opcode2 != 0 || opcode > 5 || (opcode == 3 && !sf)) {
            return gen_arm64_undefined(state);
        }
        {
            extern void gadget_arm64_ospec_rbit64(void), gadget_arm64_ospec_rbit32(void), gadget_arm64_ospec_rev16_64(void);
            extern void gadget_arm64_ospec_rev16_32(void), gadget_arm64_ospec_rev32_64(void), gadget_arm64_ospec_rev32(void);
            extern void gadget_arm64_ospec_rev64(void), gadget_arm64_ospec_clz64(void), gadget_arm64_ospec_clz32(void);
            extern void gadget_arm64_ospec_cls64(void), gadget_arm64_ospec_cls32(void);
            static void (*const t[6][2])(void) = { // [opcode][sf]
                {gadget_arm64_ospec_rbit32, gadget_arm64_ospec_rbit64},
                {gadget_arm64_ospec_rev16_32, gadget_arm64_ospec_rev16_64}, // REV16
                {gadget_arm64_ospec_rev32, gadget_arm64_ospec_rev32_64},  // REV Wd, REV32 Xd
                {NULL, gadget_arm64_ospec_rev64},
                {gadget_arm64_ospec_clz32, gadget_arm64_ospec_clz64},
                {gadget_arm64_ospec_cls32, gadget_arm64_ospec_cls64}};
            if (gen_arm64_ospec(state, t[opcode][sf], 2, arm64_xz_dst(rd), arm64_xz_src(rn), 0, 0))
                return 1;
        }
        gen(state, (unsigned long) gadget_arm64_dp1src);
        gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) sf << 16)
            | ((uint64_t) opcode << 17));
        return 1;
    }

    // Data-processing (3 source): MADD/MSUB (and the MUL/MNEG aliases),
    // SMADDL/SMSUBL/UMADDL/UMSUBL (and SMULL/UMULL), SMULH/UMULH.
    if ((insn & 0x7f000000) == 0x1b000000) {
        extern void gadget_arm64_dp3src(void);
        bool sf = (insn >> 31) & 1;
        unsigned op31 = (insn >> 21) & 0x7;
        unsigned o0 = (insn >> 15) & 1;
        unsigned rm = (insn >> 16) & 0x1f;
        unsigned ra = (insn >> 10) & 0x1f;
        unsigned rn = (insn >> 5) & 0x1f;
        unsigned rd = insn & 0x1f;
        // (op31, o0) -> gadget op: see dpextra.S. Widening/high forms
        // require sf=1 (the sf=0 encodings are unallocated).
        int op = -1;
        if (op31 == 0)
            op = o0 ? 1 : 0; // MSUB : MADD
        else if (op31 == 1 && sf)
            op = o0 ? 3 : 2; // SMSUBL : SMADDL
        else if (op31 == 2 && !o0 && sf)
            op = 4; // SMULH
        else if (op31 == 5 && sf)
            op = o0 ? 6 : 5; // UMSUBL : UMADDL
        else if (op31 == 6 && !o0 && sf)
            op = 7; // UMULH
        if (op < 0) {
            return gen_arm64_undefined(state);
        }
        if (arm64_fuse_pass_enabled(JIT_FUSE_A64_OSPEC)) {
            // Slot-fed forms of the common ones: MUL, MADD and MSUB (MNEG:
            // XZR's slot is the addend), UMULH/SMULH, UMULL/SMULL.
            extern void gadget_arm64_ospec_mul64(void), gadget_arm64_ospec_mul32(void);
            extern void gadget_arm64_ospec_umulh(void), gadget_arm64_ospec_smulh(void);
            extern void gadget_arm64_ospec_madd64(void), gadget_arm64_ospec_madd32(void);
            extern void gadget_arm64_ospec_msub64(void), gadget_arm64_ospec_msub32(void);
            extern void gadget_arm64_ospec_umull(void), gadget_arm64_ospec_smull(void);
            void (*spec)(void) = NULL;
            bool addend = false;
            if (op == 0 && ra == 31)
                spec = sf ? gadget_arm64_ospec_mul64 : gadget_arm64_ospec_mul32;
            else if (op == 0 || op == 1) {
                spec = op == 0 ? (sf ? gadget_arm64_ospec_madd64 : gadget_arm64_ospec_madd32)
                               : (sf ? gadget_arm64_ospec_msub64 : gadget_arm64_ospec_msub32);
                addend = true;
            } else if (op == 4)
                spec = gadget_arm64_ospec_smulh; // (ra is ignored: must-be-ones in the encoding)
            else if (op == 7)
                spec = gadget_arm64_ospec_umulh;
            else if (op == 2 && ra == 31)
                spec = gadget_arm64_ospec_smull;
            else if (op == 5 && ra == 31)
                spec = gadget_arm64_ospec_umull;
            if (spec != NULL) {
                gen(state, (unsigned long) spec);
                gen(state, arm64_xz_dst(rd));
                gen(state, arm64_xz_src(rn));
                gen(state, arm64_xz_src(rm));
                if (addend)
                    gen(state, arm64_xz_src(ra));
                return 1;
            }
        }
        gen(state, (unsigned long) gadget_arm64_dp3src);
        gen(state, rd | ((uint64_t) rn << 8) | ((uint64_t) rm << 16)
            | ((uint64_t) ra << 24) | ((uint64_t) sf << 32) | ((uint64_t) op << 33));
        return 1;
    }
    return ARM64_NOT_MINE;
}

// gen_step_arm64's arms for hints, barriers, cache maintenance, system
// registers and BRK.
static int gen_arm64_system(struct gen_state *state, uint32_t insn) {
    // Hint space (NOP/YIELD/WFE/WFI/SEV/SEVL/BTI/PACIASP...): all
    // architecturally allowed to behave as NOP for userspace emulation.
    if ((insn & 0xfffff01f) == 0xd503201f)
        return 1;

    // CLREX: clears the exclusive monitor. Must be matched BEFORE the
    // barrier space below — 0xd503305f fits the barrier mask (CRm is a
    // don't-care there) and used to decode as a plain DMB, leaving the
    // reservation armed across the CLREX (spurious STXR success).
    if ((insn & 0xfffff0ff) == 0xd503305f) {
        extern void gadget_arm64_clrex(void);
        gen(state, (unsigned long) gadget_arm64_clrex);
        return 1;
    }

    // Barrier space (DSB/DMB/ISB/SB...): one full-strength host barrier
    // covers all of them — see dpextra.S.
    if ((insn & 0xfffff01f) == 0xd503301f) {
        extern void gadget_arm64_barrier(void);
        gen(state, (unsigned long) gadget_arm64_barrier);
        return 1;
    }

    // EL0 cache maintenance (SYS op1=3, CRn=C7): IC IVAU and the DC
    // clean/invalidate-by-VA family, which Linux exposes to userspace via
    // SCTLR_EL1.{UCI} and __clear_cache/__aarch64_sync_cache_range emits
    // after runtime code generation (first seen: syslog-ng). Translated-
    // block invalidation here is driven by the guest's WRITES to code
    // pages, which have already happened by the time the cache ops run,
    // so these are architecturally safe no-ops — same self-modifying-code
    // model as the x86 guests, no gadget emitted (hint-space precedent
    // above). Whitelisted CRm values only; unallocated encodings stay
    // UNDEFINED. DC ZVA (CRm=4) shares this op1/CRn/op2 space but is a
    // real memory write, not a hint, so it gets a gadget of its own below.
    // EL1-only maintenance ops have op1!=3 and never match this mask.
    if ((insn & 0xfffff0e0) == 0xd50b7020) {
        unsigned crm = (insn >> 8) & 0xf;
        if (crm == 0x5) {
            // IC IVAU must NOT be a no-op: write-driven block invalidation
            // only fires on the TLB write-MISS path, so a code rewrite
            // through a still-cached writable TLB entry is invisible and
            // this instruction is the guest's only invalidation signal.
            // Leaving it out let V8's recycled code addresses keep running
            // their stale old translation (npm install died ~50% of runs);
            // distilled A/B: tests/manual/arm64/smc_stale_block.c. Xt=31
            // is XZR (VA 0): architecturally valid but nothing compiles
            // from page 0, keep it a no-op.
            unsigned rt = insn & 0x1f;
            if (rt != 31) {
                extern void gadget_arm64_ic_ivau(void);
                gen(state, (unsigned long) gadget_arm64_ic_ivau);
                gen(state, rt);
            }
            return 1;
        }
        if (crm == 0x4) {
            // DC ZVA: zero the naturally-aligned block containing the VA
            // in Xt. This used to fall through to SIGILL, which was only
            // defensible while DCZID_EL0 advertised DZP=1 — it no longer
            // does (see the MRS below), so the guest is entitled to
            // execute this and needs a real gadget. Xt=31 is XZR (VA 0),
            // an ordinary faulting write, handled inside the gadget.
            extern void gadget_arm64_dc_zva(void);
            gen(state, (unsigned long) gadget_arm64_dc_zva);
            gen(state, insn & 0x1f);
            gen(state, state->arm64_orig_ip); // fault-restart address (see memory.S's segfault paths)
            return 1;
        }
        if (crm == 0xa || crm == 0xb ||  // DC CVAC, DC CVAU
            crm == 0xc || crm == 0xd ||  // DC CVAP, DC CVADP
            crm == 0xe)                  // DC CIVAC
            return 1;
        // fall through: EL1-only ops reject below
    }

    // MRS/MSR TPIDR_EL0 — the TLS base register (see cpu_state.arm64_tpidr).
    if ((insn & 0xffffffe0) == 0xd53bd040) {
        extern void gadget_arm64_vspec_umov64(void); // a move, from tpidr's slot
        if (gen_arm64_ospec(state, gadget_arm64_vspec_umov64, 2, arm64_xz_dst(insn & 0x1f),
                offsetof(struct cpu_state, arm64_tpidr), 0, 0))
            return 1;
        extern void gadget_arm64_mrs_tpidr(void);
        gen(state, (unsigned long) gadget_arm64_mrs_tpidr);
        gen(state, insn & 0x1f);
        return 1;
    }
    if ((insn & 0xffffffe0) == 0xd51bd040) {
        extern void gadget_arm64_msr_tpidr(void);
        gen(state, (unsigned long) gadget_arm64_msr_tpidr);
        gen(state, insn & 0x1f);
        return 1;
    }

    // MRS/MSR FPCR and FPSR, through emu/fpenv.c (see dpextra.S).
    if ((insn & 0xffffffe0) == 0xd53b4400) {
        extern void gadget_arm64_mrs_fpcr(void);
        gen(state, (unsigned long) gadget_arm64_mrs_fpcr);
        gen(state, insn & 0x1f);
        return 1;
    }
    if ((insn & 0xffffffe0) == 0xd51b4400) {
        extern void gadget_arm64_msr_fpcr(void);
        gen(state, (unsigned long) gadget_arm64_msr_fpcr);
        gen(state, insn & 0x1f);
        return 1;
    }
    if ((insn & 0xffffffe0) == 0xd53b4420) {
        extern void gadget_arm64_mrs_fpsr(void);
        gen(state, (unsigned long) gadget_arm64_mrs_fpsr);
        gen(state, insn & 0x1f);
        return 1;
    }
    if ((insn & 0xffffffe0) == 0xd51b4420) {
        extern void gadget_arm64_msr_fpsr(void);
        gen(state, (unsigned long) gadget_arm64_msr_fpsr);
        gen(state, insn & 0x1f);
        return 1;
    }

    // MRS of constant system registers, via the generic mrs_const gadget:
    // CTR_EL0 (cache-line geometry: 64-byte I/D lines, PIPT, the standard
    // QEMU-user value) and DCZID_EL0.
    //
    // DCZID_EL0 reads 0x4: DZP=0 (DC ZVA permitted) and BS=4, i.e. a
    // 64-byte block — BS is log2 of the block size in 4-byte words, and
    // 64 bytes is what every real AArch64 core reports. It must stay in
    // sync with ARM64_DCZVA_BYTES (jit/guest-arm64/gadgets.h), which is
    // what the DC ZVA gadget actually zeroes.
    //
    // This used to report DZP=1 to avoid implementing DC ZVA at all.
    // Linux sets SCTLR_EL1.DZE, so DZP reads 0 at EL0 on every aarch64
    // Linux box, and software is entitled to assume it never sees the
    // other value: HotSpot leaves VM_Version::_zva_length at 0 when DZP
    // is set but still honours UseBlockZeroing (default on), then emits
    // `and Xd, Xn, #(zva_length - 1)` — a mask of all ones, which is not
    // an encodable AArch64 logical immediate. The JVM died in its own
    // assembler before reaching any Java code (issue #542).
    if ((insn & 0xffffffe0) == 0xd53b0020 || (insn & 0xffffffe0) == 0xd53b00e0) {
        extern void gadget_arm64_mrs_const(void);
        bool is_ctr = (insn & 0xffffffe0) == 0xd53b0020;
        gen(state, (unsigned long) gadget_arm64_mrs_const);
        gen(state, insn & 0x1f);
        gen(state, is_ctr ? 0x8444c004ULL : 0x4ULL);
        return 1;
    }

    // MRS Xt, NZCV / MSR NZCV, Xt (compiler-generated flag save/restore;
    // ported from OpenMinis d53b4200/d51b4200).
    if ((insn & 0xffffffe0) == 0xd53b4200) {
        extern void gadget_arm64_mrs_nzcv(void);
        gen(state, (unsigned long) gadget_arm64_mrs_nzcv);
        gen(state, insn & 0x1f);
        return 1;
    }
    if ((insn & 0xffffffe0) == 0xd51b4200) {
        extern void gadget_arm64_msr_nzcv(void);
        gen(state, (unsigned long) gadget_arm64_msr_nzcv);
        gen(state, insn & 0x1f);
        return 1;
    }

    // MSR DIT, Xt (d51b4220): data-independent timing hint the Go runtime
    // toggles around async preemption — a no-op under emulation
    // (OpenMinis treats it the same way).
    if ((insn & 0xffffffe0) == 0xd51b4220)
        return 1; // emit nothing; fall through to the next instruction

    // MRS Xt, S3_3_C15_C0_0: AOK_VCLOCK, the clock register only AOK's vDSO
    // reads (vdso/arm64/vdso.S). Unlike any architected MRS it reads Xt too:
    // Wt names a clock, and Xt comes back as that clock's reading in ns, or
    // with bit 63 set when the vDSO has to make the system call instead.
    if ((insn & 0xffffffe0) == 0xd53bf000) {
        extern void gadget_arm64_mrs_vclock(void);
        gen(state, (unsigned long) gadget_arm64_mrs_vclock);
        gen(state, insn & 0x1f);
        return 1;
    }

    // MRS Xt, CNTVCT_EL0 (virtual counter) / CNTFRQ_EL0 (frequency):
    // runtime monotonic nanoseconds + constant 1 GHz.
    if ((insn & 0xffffffe0) == 0xd53be040) {
        extern void gadget_arm64_mrs_cntvct(void);
        gen(state, (unsigned long) gadget_arm64_mrs_cntvct);
        gen(state, insn & 0x1f);
        return 1;
    }
    if ((insn & 0xffffffe0) == 0xd53be000) {
        extern void gadget_arm64_mrs_const(void);
        gen(state, (unsigned long) gadget_arm64_mrs_const);
        gen(state, insn & 0x1f);
        gen(state, 1000000000ULL);
        return 1;
    }

    // MRS of the CPU-feature ID registers (Linux traps and emulates these
    // for EL0, so real binaries do read them — musl/glibc feature probes).
    // Values advertise exactly what this JIT implements: base FP+AdvSIMD
    // (PFR0), AES+PMULL / SHA1 / SHA2+SHA512 / SHA3 / CRC32 / LSE atomics
    // (ISAR0), LRCPC2 (ISAR1), MOPS (ISAR2), and simd_ext.S's
    // and simd_half.S's. SHA512/SHA3/CRC32 hold on every host: gadgets fall back to
    // soft implementations where the host instruction is missing. The
    // rest read as zero. Ported from OpenMinis' d5300000 sysreg fallback,
    // with the values matched to OUR feature set rather than theirs.
    // Kept in sync with AT_HWCAP (kernel/exec.c).
    if ((insn & 0xfff00000) == 0xd5300000) {
        unsigned op1 = (insn >> 16) & 7, crn = (insn >> 12) & 0xf;
        unsigned crm = (insn >> 8) & 0xf, op2 = (insn >> 5) & 7;
        uint64_t value;
        bool known = true;
        if (op1 == 0 && crn == 0 && crm == 4 && op2 == 0)
            value = 0x110011; // ID_AA64PFR0_EL1: EL0/EL1 AArch64, FP=1, AdvSIMD=1 (with halves)
        else if (op1 == 0 && crn == 0 && crm == 4 && (op2 == 1 || op2 == 4))
            value = 0;    // ID_AA64PFR1_EL1 / ID_AA64ZFR0_EL1
        else if (op1 == 0 && crn == 0 && crm == 6 && op2 == 0)
            // ID_AA64ISAR0_EL1: AES=2(+PMULL) SHA1=1 SHA2=2(+SHA512)
            // CRC32=1 Atomics=2(LSE) RDM=1 SHA3=1 DP=1 TS=2(FlagM2)
            value = 0x10212120 | (1ULL << 32) | (1ULL << 44) | (2ULL << 52);
        else if (op1 == 0 && crn == 0 && crm == 6 && op2 == 1)
            // ID_AA64ISAR1_EL1: LRCPC=2, LDAPR (the LSE arm above) and
            // LDAPUR/STLUR (the arm after it); JSCVT=1 FCMA=1 FRINTTS=1 I8MM=1
            value = (1ULL << 12) | (1ULL << 16) | (2ULL << 20) | (1ULL << 32) | (1ULL << 52);
        else if (op1 == 0 && crn == 0 && crm == 6 && op2 == 2)
            // ID_AA64ISAR2_EL1: MOPS=1 (jit/arm64_mops.c)
            value = arm64_mops_advertised() ? 1ULL << 16 : 0;
        else if (op1 == 0 && crn == 0 && crm == 7 && (op2 == 0 || op2 == 1 || op2 == 2))
            value = 0;    // ID_AA64MMFR0/1/2_EL1
        else if (op1 == 0 && crn == 0 && crm == 5 && (op2 == 0 || op2 == 1))
            value = 0;    // ID_AA64DFR0/1_EL1
        else if (op1 == 0 && crn == 0 && crm == 0 && op2 == 0)
            // MIDR_EL1: who this CPU is. Not the silicon underneath: a
            // program that takes the answer for an Apple M1 (LLVM's JIT does,
            // from /proc/cpuinfo's copy of these fields) generates M1
            // instructions this guest does not have -- llvmpipe died of
            // SIGILL on a half-precision FADD. Implementer 0 is the code Arm
            // reserves for software, as QEMU's own CPU uses; ARM64_GUEST_MIDR
            // (emu/cpu.h) is shared with fs/proc/root.c.
            value = ARM64_GUEST_MIDR;
        else if (op1 == 0 && crn == 0 && crm == 0 && op2 == 5)
            value = 0x80000000; // MPIDR_EL1: Linux's SYS_MPIDR_SAFE_VAL for EL0
        else if (op1 == 0 && crn == 0 && crm == 0 && op2 == 6)
            value = 0;          // REVIDR_EL1: implementation defined, 0 to EL0
        else if (op1 == 0 && crn == 0 && crm >= 4 && crm <= 7)
            // The rest of the AArch64 ID space reads as zero, as Linux's
            // emulate_sys_reg gives EL0 for a register it keeps no value for.
            value = 0;
        else
            known = false;
        if (known) {
            extern void gadget_arm64_mrs_const(void);
            gen(state, (unsigned long) gadget_arm64_mrs_const);
            gen(state, insn & 0x1f);
            gen(state, value);
            return 1;
        }
        // unknown system register: fall through to SIGILL below
    }

    // BRK #imm16: debug breakpoint -> SIGTRAP (__builtin_trap, abort
    // fast-paths, debuggers). Ported from OpenMinis' d4200000 branch.
    if ((insn & 0xffe0001f) == 0xd4200000) {
        extern void gadget_arm64_interrupt(void);
        gen(state, (unsigned long) gadget_arm64_interrupt);
        gen(state, INT_BREAKPOINT);
        gen(state, state->arm64_orig_ip);
        gen(state, state->arm64_orig_ip);
        return 0;
    }
    return ARM64_NOT_MINE;
}
