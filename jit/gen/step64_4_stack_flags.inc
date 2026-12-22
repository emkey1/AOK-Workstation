// Part of jit/gen.c, which #includes it here: gen_step64's arms for the stack,
// the flag instructions, LEA, MOVSXD and the register ALU forms. Not compiled
// on its own: arms of gen_step64, #included inside its body, so they share its
// locals (insn, next_ip, target_ip, reg, rel8, rel32) and its labels.

    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.has_modrm &&
            insn.opcode == 0xff) {
        unsigned group = amd64_modrm_reg(insn.modrm);
        guest_addr_t ff_modrm_ip = state->amd64_ip;
        (void) ff_modrm_ip;
        if (!gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        // Native memory-indirect call (/2) and jmp (/4): mod!=3, target is the
        // 8-byte value read from the effective address -- PLT stubs
        // `jmp/call *off(%rip)` and vtable/function-pointer dispatch, the common
        // real-code case. gen_amd64_decode_mem_meta needs amd64_ip still at the
        // opcode, so this runs before the advance below. Always 64-bit: a 0x66
        // is taken as Intel takes it, ignored (the TLS general-dynamic sequence's
        // `data16 rex.W call *__tls_get_addr@GOTPCREL(%rip)` has one; an AMD
        // would make a near branch without REX.W 16-bit). FS and GS go through
        // the meta word; 0x67 is refused by gen_amd64_decode_mem_meta, and LOCK
        // is #UD below. rip is flushed so a #PF on the load/push re-executes.
        if ((group == 2 || group == 4) && amd64_modrm_mod(insn.modrm) != 3 &&
                !insn.lock_prefix) {
            unsigned long meta, disp;
            if (!gen_amd64_decode_mem_meta(state, tlb, &insn, 64, &meta, &disp, &next_ip)) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            state->amd64_ip = next_ip;
#if defined(__aarch64__)
            {
                // On the register cache, entering the target through the
                // return cache (math.S amd64_sjmpm/scallm). Ends the block like
                // a jmp, so the cache is synced first -- before the operand,
                // whose amd64_ea gadget leaves x3 for the jump gadget.
                unsigned slot;
                unsigned long word;
                if (!state->single_step &&
                        (amd64_jit_fuse_mask() & (JIT_FUSE_AMD64_RETCACHE | JIT_FUSE_AMD64_MEMR)) ==
                        (JIT_FUSE_AMD64_RETCACHE | JIT_FUSE_AMD64_MEMR) &&
                        !insn.address_size_prefix && !(meta & (AMD64_JIT_MEM_FS | AMD64_JIT_MEM_GS))) {
                    gen_amd64_sync_reg_cache(state, false);
                    if (gen_amd64_m16_operand(state, &insn, meta, disp, next_ip, &slot, &word)) {
                        extern void (*const amd64_sjmpm_gadgets[])(void), (*const amd64_scallm_gadgets[])(void);
                        state->amd64_deferred_rip_valid = false; // the gadget publishes the rip
                        gen(state, (unsigned long) (group == 4 ? amd64_sjmpm_gadgets : amd64_scallm_gadgets)[slot]);
                        gen(state, word);
                        gen(state, (unsigned long) insn.start_ip);
                        if (group == 2)
                            gen(state, (unsigned long) next_ip);
                        return false;
                    }
                }
            }
#endif
            gen_amd64_flush_reg_cache(state);
            gen_amd64_flush_rip(state);
            if (group == 4) {
                amd64_jit_debug("jmp-indir-mem ip=%llx meta=%lx disp=%lx next=%llx",
                        (unsigned long long) insn.start_ip, meta, disp,
                        (unsigned long long) next_ip);
                extern void gadget_amd64_jmp_indir_mem(void);
                gen(state, (unsigned long) gadget_amd64_jmp_indir_mem);
            } else {
                amd64_jit_debug("call-indir-mem ip=%llx meta=%lx disp=%lx next=%llx",
                        (unsigned long long) insn.start_ip, meta, disp,
                        (unsigned long long) next_ip);
                extern void gadget_amd64_call_indir_mem(void);
                gen(state, (unsigned long) gadget_amd64_call_indir_mem);
            }
            gen(state, meta);
            gen(state, disp);
            gen(state, (unsigned long) next_ip);
            return false;
        }
        // Native INC (/0) / DEC (/1) [mem]: mod!=3, 32/64-bit. Read-modify-write that
        // preserves CF (the gadget snapshots and restores it around the add/sub flags),
        // as the interpreter does. No 0x66 (16-bit OF needs a sub-32
        // width-correct overflow), no FS-prefix (vmem_addr can't add the TLS base), no
        // lock (atomic path bridges), no rex.r (keeps the reg field == the group so the
        // gadget reads is_dec from meta bit 8 bit-exactly). Runs before the amd64_ip
        // advance because decode_mem_meta needs amd64_ip at the opcode.
        if ((group == 0 || group == 1) && amd64_modrm_mod(insn.modrm) != 3 &&
                !insn.lock_prefix && !insn.operand_size_prefix &&
                !insn.seg_prefix && !insn.rex.r) {
            unsigned size = insn.rex.w ? 64 : 32;
            unsigned long meta, disp;
            if (!gen_amd64_decode_mem_meta(state, tlb, &insn, size, &meta, &disp, &next_ip)) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            state->amd64_ip = next_ip;
            amd64_jit_debug("incdec-mem ip=%llx grp=%u size=%u meta=%lx disp=%lx next=%llx",
                    (unsigned long long) insn.start_ip, group, size,
                    meta, disp, (unsigned long long) next_ip);
#if defined(__aarch64__)
            {
                // On the register cache: amd64_sim_* (any base, indexed too).
                unsigned slot;
                unsigned long word;
                if ((amd64_jit_fuse_mask() & JIT_FUSE_AMD64_MEMR) &&
                        gen_amd64_m16_operand(state, &insn, meta, disp, next_ip, &slot, &word)) {
                    extern void (*const amd64_sim_gadgets[])(void);
                    state->amd64_deferred_rip_valid = false; // the gadget publishes the rip
                    gen(state, (unsigned long) amd64_sim_gadgets[(group * 2 + (size == 64)) * 18 + slot]);
                    gen(state, word);
                    gen(state, (unsigned long) insn.start_ip);
                    gen_amd64_defer_rip(state, next_ip);
                    return true;
                }
            }
#endif
            gen_amd64_writeback_reg_cache(state);
            gen_amd64_flush_rip(state);
            extern void gadget_amd64_incdec_mem32(void), gadget_amd64_incdec_mem64(void);
            gen(state, (unsigned long) (size == 64
                        ? gadget_amd64_incdec_mem64 : gadget_amd64_incdec_mem32));
            gen(state, meta);
            gen(state, disp);
            gen(state, (unsigned long) next_ip);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        // PUSH r/m (FF /6), 64-bit or with 0x66 16-bit: a memory operand through
        // gadget_amd64_push_rm_mem64/16 (FS/GS fine: the meta word carries
        // them), a register through the plain push gadgets. LOCK is #UD: the
        // bridge raises it.
        if (group == 6 && !insn.lock_prefix && !insn.address_size_prefix &&
                insn.rep_mode == amd64_jit_rep_none) {
            bool w16 = insn.operand_size_prefix && !insn.rex.w;
            if (amd64_modrm_mod(insn.modrm) == 3) {
                unsigned long rm = amd64_modrm_rm(insn.modrm) | (insn.rex.b ? 8 : 0);
                state->amd64_ip = next_ip;
                gen_amd64_flush_reg_cache(state);
                gen_amd64_flush_rip(state);
                extern void gadget_amd64_push_reg(void), gadget_amd64_push16_reg(void);
                gen(state, (unsigned long) (w16 ? gadget_amd64_push16_reg : gadget_amd64_push_reg));
                gen(state, rm);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
            unsigned long meta, disp;
            if (!gen_amd64_decode_mem_meta(state, tlb, &insn, w16 ? 16 : 64, &meta, &disp, &next_ip)) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            state->amd64_ip = next_ip;
            amd64_jit_debug("push-rm ip=%llx meta=%lx disp=%lx next=%llx",
                    (unsigned long long) insn.start_ip, meta, disp, (unsigned long long) next_ip);
            gen_amd64_flush_reg_cache(state);
            gen_amd64_flush_rip(state);
            extern void gadget_amd64_push_rm_mem16(void), gadget_amd64_push_rm_mem64(void);
            gen(state, (unsigned long) (w16 ? gadget_amd64_push_rm_mem16 : gadget_amd64_push_rm_mem64));
            gen(state, meta);
            gen(state, disp);
            gen(state, (unsigned long) next_ip);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        state->amd64_ip = next_ip;
        // Native register-indirect call (/2) and jmp (/4): mod==3, target =
        // regs[rm]. Always 64-bit in long mode (a 0x66 ignored, as above).
        if ((group == 2 || group == 4) && amd64_modrm_mod(insn.modrm) == 3 &&
                !insn.lock_prefix) {
            unsigned long rm = amd64_modrm_rm(insn.modrm);
            if (insn.rex.b)
                rm |= 8;
#if defined(__aarch64__)
            if (!state->single_step &&
                    (amd64_jit_fuse_mask() & (JIT_FUSE_AMD64_RETCACHE | JIT_FUSE_AMD64_MEMR)) ==
                    (JIT_FUSE_AMD64_RETCACHE | JIT_FUSE_AMD64_MEMR)) {
                // On the register cache, entering the target through the
                // return cache (math.S amd64_sjmpr/scallr).
                extern void (*const amd64_sjmpr_gadgets[])(void), (*const amd64_scallr_gadgets[])(void);
                gen_amd64_sync_reg_cache(state, false);
                state->amd64_deferred_rip_valid = false; // the gadget publishes the rip
                if (group == 4) {
                    gen(state, (unsigned long) amd64_sjmpr_gadgets[rm]);
                } else {
                    gen(state, (unsigned long) amd64_scallr_gadgets[rm]);
                    gen(state, (unsigned long) next_ip);
                }
                gen(state, (unsigned long) insn.start_ip);
                return false;
            }
#endif
            gen_amd64_flush_reg_cache(state);
            if (group == 4) {
                amd64_jit_debug("jmp-indir-reg ip=%llx rm=%lu",
                        (unsigned long long) insn.start_ip, rm);
                state->amd64_deferred_rip_valid = false;
                extern void gadget_amd64_jmp_indir_reg(void);
                gen(state, (unsigned long) gadget_amd64_jmp_indir_reg);
                gen(state, rm);
                gen(state, (unsigned long) insn.start_ip);  // #GP rip if non-canonical
            } else {
                amd64_jit_debug("call-indir-reg ip=%llx rm=%lu next=%llx",
                        (unsigned long long) insn.start_ip, rm,
                        (unsigned long long) next_ip);
                gen_amd64_flush_rip(state);
                extern void gadget_amd64_call_indir_reg(void);
                gen(state, (unsigned long) gadget_amd64_call_indir_reg);
                gen(state, rm);
                gen(state, (unsigned long) next_ip);
            }
            return false;
        }
#if defined(__aarch64__)
        // Native INC (/0) / DEC (/1) on a REGISTER (mod==3), 32/64-bit. The
        // counterpart of the incdec-mem path above, and the hotter one: long mode
        // reuses the one-byte 0x40+r inc/dec encodings as the REX prefixes, so
        // every `incq %rax` in compiled code arrives here as FF /0 mod==3. It was
        // the last hot FF form still bridging to amd64_jit_ff_group, which is the
        // single largest amd64 bridge helper (1.85% self time, measured in
        // 2abe9a1f); the bridge additionally forced a gadget_amd64_set_rip
        // dispatch on every execution, because the helper re-decodes its own
        // instruction out of guest memory at CPU_amd64_rip.
        //
        // Register-only, so the gadget cannot fault and the rip may be DEFERRED
        // rather than published -- that deferral is where the set_rip saving comes
        // from, and it is only sound because there is no #PF re-execution path
        // through this instruction.
        //
        // Declined (the bridge stays the oracle): 0x66, because 16-bit OF needs a
        // width-correct sub-32 overflow, exactly as for the mem form; lock, which
        // is #UD on a register operand and must keep raising it from the helper;
        // and rex.r, which amd64_decode_modrm folds into modrm.reg -- that would
        // make the helper see a group of 8/9 where this path would execute an
        // INC, so it must not be claimed here. rex.b is fine: it extends rm, and
        // the hybrid gadget accessors cover r8-r15 out of CPU_amd64_regs. The FS
        // prefix has no effect on a register operand, but is declined too rather
        // than reasoned about. Gated by /proc/ish/amd64_jit_fuse incdec_reg.
        if (group <= 1 && amd64_modrm_mod(insn.modrm) == 3 &&
                !insn.lock_prefix && !insn.operand_size_prefix &&
                !insn.seg_prefix && !insn.rex.r &&
                (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_INCDEC_REG)) {
            unsigned long rm = amd64_modrm_rm(insn.modrm);
            if (insn.rex.b)
                rm |= 8;
            unsigned size = insn.rex.w ? 64 : 32;
            amd64_jit_debug("incdec-reg ip=%llx grp=%u rm=%lu size=%u next=%llx",
                    (unsigned long long) insn.start_ip, group, rm, size,
                    (unsigned long long) next_ip);
            if (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_INCDECR) {
                extern void (*const amd64_idr_gadgets[])(void);
                gen_amd64_r16_enter(state, (unsigned) rm, (unsigned) rm);
                gen(state, (unsigned long) amd64_idr_gadgets[(group * 2 + (size == 64)) * 16 + rm]);
                gen_amd64_r16_wrote(state, (unsigned) rm);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
            extern void gadget_amd64_incdec_reg32(void), gadget_amd64_incdec_reg64(void);
            gen_amd64_ensure_reg_cache(state);
            gen(state, (unsigned long) (size == 64
                        ? gadget_amd64_incdec_reg64 : gadget_amd64_incdec_reg32));
            gen(state, rm | ((unsigned long) group << 8));   // group 1 == is_dec
            gen_amd64_mark_reg_cache_dirty(state);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        if (group <= 1) { // INC/DEC: every other shape
            state->amd64_ip = ff_modrm_ip;   // the decoders start at the ModRM
            return gen_amd64_unary(state, tlb, &insn,
                    insn.rex.w ? 64 : insn.operand_size_prefix ? 16 : 32, group ? 5 : 0, true);
        }
#endif
        // What is left: a 0x67 memory form (the interpreter's, as every 0x67
        // memory form is), and #UD -- LOCK on CALL/JMP/PUSH, far CALL/JMP (/3
        // /5: never in Linux user code; a real CPU would load a selector), /7.
        if (insn.address_size_prefix && amd64_modrm_mod(insn.modrm) != 3 && !insn.lock_prefix &&
                (group == 2 || group == 4 || group == 6)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        amd64_jit_debug("ff-group-ud ip=%llx modrm=%02x", (unsigned long long) insn.start_ip, insn.modrm);
        state->amd64_ip = state->amd64_orig_ip;
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        gen_amd64_raise_gadget(state, INT_UNDEFINED, (unsigned long) state->amd64_orig_ip);
        gen_exit(state);
        return false;
    }

    if (amd64_jit_one_byte_plain_prefixes(&insn) &&
            insn.opcode >= 0xb0 && insn.opcode <= 0xb7) {
        uint8_t imm8;
        unsigned long reg_size;
        reg = (unsigned long) (insn.opcode - 0xb0);
        if (insn.rex.b)
            reg |= 8;
        if (!tlb_read(tlb, state->amd64_ip, &imm8, sizeof(imm8))) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        next_ip = state->amd64_ip + sizeof(imm8);
        state->amd64_ip = next_ip;
        reg_size = reg | (8ul << 8);
        if (insn.rex.present)
            reg_size |= 1ul << 16;
        if (insn.rex.present || insn.opcode <= 0xb3) {
            amd64_jit_debug("mov-imm8-reg-direct ip=%llx reg=%lu value=%x next=%llx",
                    (unsigned long long) insn.start_ip,
                    reg,
                    imm8,
                    (unsigned long long) next_ip);
#if defined(__aarch64__)
            if (amd64_jit_low8_reg((unsigned) reg)) {
                extern void gadget_amd64_cached_mov_imm_reg(void);
                gen_amd64_ensure_reg_cache(state);
                gen(state, (unsigned long) gadget_amd64_cached_mov_imm_reg);
                gen(state, reg | (8ul << 4));
                gen(state, (unsigned long) imm8);
                gen_amd64_mark_reg_cache_dirty(state);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
#endif
            gen_amd64_flush_reg_cache(state);
            extern void gadget_amd64_mov_imm8_reg(void);
            gen(state, (unsigned long) gadget_amd64_mov_imm8_reg);
            gen(state, reg);
            gen(state, (unsigned long) imm8);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        // AH..BH (B4-B7 without REX): amd64_alu_ri8, MOV (op 9), the high byte.
        amd64_jit_debug("mov-imm8-high ip=%llx reg=%lu value=%x next=%llx",
                (unsigned long long) insn.start_ip, reg, imm8, (unsigned long long) next_ip);
        (void) reg_size;
        gen_amd64_alu_ri(state, &insn, 8, 9, (unsigned) (insn.opcode - 0xb0), imm8, 0);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            !insn.seg_prefix && !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none &&
            insn.opcode >= 0xb8 && insn.opcode <= 0xbf) {
        uint64_t value;
        uint32_t imm32;
        uint16_t imm16;
        unsigned size = insn.rex.w ? 64 : (insn.operand_size_prefix ? 16 : 32);
        reg = (unsigned long) (insn.opcode - 0xb8);
        if (insn.rex.b)
            reg |= 8;
        if (size == 64) {
            if (!tlb_read(tlb, state->amd64_ip, &value, sizeof(value))) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            next_ip = state->amd64_ip + sizeof(value);
        } else if (size == 16) {
            if (!tlb_read(tlb, state->amd64_ip, &imm16, sizeof(imm16))) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            value = imm16;
            next_ip = state->amd64_ip + sizeof(imm16);
        } else {
            if (!tlb_read(tlb, state->amd64_ip, &imm32, sizeof(imm32))) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            value = imm32;
            next_ip = state->amd64_ip + sizeof(imm32);
        }
        state->amd64_ip = next_ip;
        amd64_jit_debug("mov-imm-reg-direct ip=%llx reg=%lu size=%u value=%llx next=%llx",
                (unsigned long long) insn.start_ip,
                reg,
                size,
                (unsigned long long) value,
                (unsigned long long) next_ip);
#if defined(__aarch64__)
        if (gen_amd64_mov_imm(state, (unsigned) reg, size, value)) {
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        if (amd64_jit_low8_reg((unsigned) reg)) {
            extern void gadget_amd64_cached_mov_imm_reg(void);
            gen_amd64_ensure_reg_cache(state);
            gen(state, (unsigned long) gadget_amd64_cached_mov_imm_reg);
            gen(state, reg | ((unsigned long) size << 4));
            gen(state, (unsigned long) value);
            gen_amd64_mark_reg_cache_dirty(state);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
#endif
        gen_amd64_flush_reg_cache(state);
        extern void gadget_amd64_mov_imm_reg(void);
        gen(state, (unsigned long) gadget_amd64_mov_imm_reg);
        gen(state, reg | ((unsigned long) size << 4));
        gen(state, (unsigned long) value);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    if (amd64_jit_push_pop_prefixes_ok(&insn) &&
            insn.opcode >= 0x50 && insn.opcode <= 0x57) {
        reg = (unsigned long) (insn.opcode - 0x50);
        if (insn.rex.b)
            reg |= 8;
        next_ip = insn.end_ip;
        amd64_jit_debug("push-reg ip=%llx reg=%lu next=%llx",
                (unsigned long long) insn.start_ip,
                reg,
                (unsigned long long) next_ip);
        state->amd64_ip = next_ip;
#if defined(__aarch64__)
        if (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_MEMR) {
            // On the register cache (rsp is x27): amd64_spush_<reg>.
            extern void (*const amd64_spush_gadgets[])(void);
            gen_amd64_ensure_reg_cache(state);
            state->amd64_deferred_rip_valid = false; // the gadget publishes the rip
            gen(state, (unsigned long) amd64_spush_gadgets[reg]);
            gen(state, (unsigned long) insn.start_ip);
            gen_amd64_mark_reg_cache_dirty(state);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
#endif
        // Native 64-bit stack push. Flush the reg cache + rip so the gadget reads
        // guest registers from CPU_amd64_regs and a #PF re-executes this insn.
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_push_reg(void);
        gen(state, (unsigned long) gadget_amd64_push_reg);
        gen(state, reg);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    if (amd64_jit_push_pop_prefixes_ok(&insn) &&
            insn.opcode >= 0x58 && insn.opcode <= 0x5f) {
        reg = (unsigned long) (insn.opcode - 0x58);
        if (insn.rex.b)
            reg |= 8;
        next_ip = insn.end_ip;
        amd64_jit_debug("pop-reg ip=%llx reg=%lu next=%llx",
                (unsigned long long) insn.start_ip,
                reg,
                (unsigned long long) next_ip);
        state->amd64_ip = next_ip;
#if defined(__aarch64__)
        if (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_MEMR) {
            // On the register cache (rsp is x27): amd64_spop_<reg>.
            extern void (*const amd64_spop_gadgets[])(void);
            gen_amd64_ensure_reg_cache(state);
            state->amd64_deferred_rip_valid = false; // the gadget publishes the rip
            gen(state, (unsigned long) amd64_spop_gadgets[reg]);
            gen(state, (unsigned long) insn.start_ip);
            gen_amd64_mark_reg_cache_dirty(state);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
#endif
        // Native 64-bit stack pop. Same reg-cache/rip flush contract as push.
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_pop_reg(void);
        gen(state, (unsigned long) gadget_amd64_pop_reg);
        gen(state, reg);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    // PUSH/POP r (50-5F) with 0x66 or REX.W, which the arms above leave out:
    // 0x66 alone is a 16-bit push/pop (gadget_amd64_push16_reg/pop16_reg),
    // REX.W -- which wins over 0x66 -- the 64-bit one.
    if (!insn.two_byte_opcode && !insn.address_size_prefix && !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none &&
            (insn.operand_size_prefix || insn.rex.w) &&
            insn.opcode >= 0x50 && insn.opcode <= 0x5f) {
        bool is_push = insn.opcode <= 0x57;
        reg = (unsigned long) ((insn.opcode & 7) | (insn.rex.b ? 8 : 0));
        next_ip = insn.end_ip;
        state->amd64_ip = next_ip;
        amd64_jit_debug("%s ip=%llx reg=%lu size=%d next=%llx", is_push ? "push-reg-x" : "pop-reg-x",
                (unsigned long long) insn.start_ip, reg, insn.rex.w ? 64 : 16,
                (unsigned long long) next_ip);
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_push_reg(void), gadget_amd64_pop_reg(void);
        extern void gadget_amd64_push16_reg(void), gadget_amd64_pop16_reg(void);
        if (insn.rex.w)
            gen(state, (unsigned long) (is_push ? gadget_amd64_push_reg : gadget_amd64_pop_reg));
        else
            gen(state, (unsigned long) (is_push ? gadget_amd64_push16_reg : gadget_amd64_pop16_reg));
        gen(state, reg);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    // PUSH imm16 (66 68 iw / 66 6A ib, sign-extended to 16 bits).
    if (!insn.two_byte_opcode && !insn.address_size_prefix && !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.operand_size_prefix && !insn.rex.w &&
            (insn.opcode == 0x68 || insn.opcode == 0x6a)) {
        uint16_t imm = 0;
        if (insn.opcode == 0x68) {
            if (!tlb_read(tlb, state->amd64_ip, &imm, 2)) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            next_ip = state->amd64_ip + 2;
        } else {
            if (!tlb_read(tlb, state->amd64_ip, &rel8, 1)) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            imm = (uint16_t) (int16_t) rel8;
            next_ip = state->amd64_ip + 1;
        }
        state->amd64_ip = next_ip;
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_push16_imm(void);
        gen(state, (unsigned long) gadget_amd64_push16_imm);
        gen(state, (unsigned long) imm);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    // POP r/m (8F /0), 64-bit or 16-bit: gadget_amd64_pop_rm_mem64/16 or
    // pop_rm_reg64/16. LOCK, or a reg field other than 0 (AMD's XOP), is #UD.
    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.has_modrm &&
            insn.opcode == 0x8f) {
        if (insn.lock_prefix || amd64_modrm_reg(insn.modrm) != 0) {
            state->amd64_ip = state->amd64_orig_ip;
            gen_amd64_flush_reg_cache(state);
            gen_amd64_flush_rip(state);
            gen_amd64_raise_gadget(state, INT_UNDEFINED, (unsigned long) state->amd64_orig_ip);
            gen_exit(state);
            return false;
        }
        bool w16 = insn.operand_size_prefix;
        if (amd64_modrm_mod(insn.modrm) == 3) {
            if (!gen_amd64_decode_rm_extent(state, tlb, &insn, &next_ip)) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            state->amd64_ip = next_ip;
            gen_amd64_flush_reg_cache(state);
            gen_amd64_flush_rip(state);
            extern void gadget_amd64_pop_rm_reg16(void), gadget_amd64_pop_rm_reg64(void);
            gen(state, (unsigned long) (w16 ? gadget_amd64_pop_rm_reg16 : gadget_amd64_pop_rm_reg64));
            gen(state, (unsigned long) (amd64_modrm_rm(insn.modrm) | (insn.rex.b ? 8 : 0)));
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        unsigned long meta, disp;
        if (!gen_amd64_decode_mem_meta(state, tlb, &insn, w16 ? 16 : 64, &meta, &disp, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        state->amd64_ip = next_ip;
        amd64_jit_debug("pop-rm ip=%llx next=%llx",
                (unsigned long long) insn.start_ip, (unsigned long long) next_ip);
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_pop_rm_mem16(void), gadget_amd64_pop_rm_mem64(void);
        gen(state, (unsigned long) (w16 ? gadget_amd64_pop_rm_mem16 : gadget_amd64_pop_rm_mem64));
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    if (amd64_jit_one_byte_plain_prefixes(&insn) &&
            (insn.opcode == 0x68 || insn.opcode == 0x6a)) {
        unsigned long value;
        if (insn.opcode == 0x68) {
            int32_t imm32;
            if (!tlb_read(tlb, state->amd64_ip, &imm32, sizeof(imm32))) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            value = (unsigned long) (qword_t) (sqword_t) imm32;
            next_ip = state->amd64_ip + sizeof(imm32);
        } else {
            int8_t imm8;
            if (!tlb_read(tlb, state->amd64_ip, &imm8, sizeof(imm8))) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            value = (unsigned long) (qword_t) (sqword_t) imm8;
            next_ip = state->amd64_ip + sizeof(imm8);
        }
        state->amd64_ip = next_ip;
        amd64_jit_debug("push-imm ip=%llx value=%llx next=%llx",
                (unsigned long long) insn.start_ip,
                (unsigned long long) value,
                (unsigned long long) next_ip);
        // Native push of a sign-extended 64-bit immediate (value computed above).
#if defined(__aarch64__)
        if (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_MEMR) {
            extern void gadget_amd64_spushi(void);
            gen_amd64_ensure_reg_cache(state);
            state->amd64_deferred_rip_valid = false; // the gadget publishes the rip
            gen(state, (unsigned long) gadget_amd64_spushi);
            gen(state, value);
            gen(state, (unsigned long) insn.start_ip);
            gen_amd64_mark_reg_cache_dirty(state);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
#endif
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_push_imm(void);
        gen(state, (unsigned long) gadget_amd64_push_imm);
        gen(state, value);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    // PUSHF (9C) / POPF (9D), 64-bit or, with 0x66, 16-bit: gadget_amd64_pushf64/
    // pushf16 and popf64/popf16. A LOCK is #UD (it reaches the interpreter).
    if (!insn.two_byte_opcode && !insn.address_size_prefix && !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none &&
            (insn.opcode == 0x9c || insn.opcode == 0x9d)) {
        next_ip = insn.end_ip;
        state->amd64_ip = next_ip;
        amd64_jit_debug("%s ip=%llx next=%llx", insn.opcode == 0x9c ? "pushf" : "popf",
                (unsigned long long) insn.start_ip, (unsigned long long) next_ip);
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_pushf64(void), gadget_amd64_pushf16(void);
        extern void gadget_amd64_popf64(void), gadget_amd64_popf16(void);
        bool w16 = insn.operand_size_prefix;
        gen(state, (unsigned long) (insn.opcode == 0x9c
                ? (w16 ? gadget_amd64_pushf16 : gadget_amd64_pushf64)
                : (w16 ? gadget_amd64_popf16 : gadget_amd64_popf64)));
        if (insn.opcode == 0x9d)
            gen(state, (unsigned long) next_ip);   // where a TF-setting POPF leaves to
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

#if defined(__aarch64__)
    // Native SAHF (0x9e) / LAHF (0x9f). One byte, no operand, no memory; they only move
    // bits between AH (rax bits 8-15) and the low-byte flags (SF/ZF/AF/PF/CF). Neither
    // was implemented in the amd64 engine before -- the interp lacked case 0x9e/0x9f and
    // the JIT had no gadget, so guest sahf/lahf SIGILL'd. Flush-style (like the rotate/
    // shift-count gadgets): flush the reg cache so the gadget reads/writes rax + the
    // eager flags straight from CPU state.
    if (amd64_jit_one_byte_plain_prefixes(&insn) &&
            (insn.opcode == 0x9e || insn.opcode == 0x9f)) {
        next_ip = insn.end_ip;
        state->amd64_ip = next_ip;
        amd64_jit_debug("flag-ah-op ip=%llx op=%02x next=%llx",
                (unsigned long long) insn.start_ip, insn.opcode,
                (unsigned long long) next_ip);
        gen_amd64_flush_reg_cache(state);
        extern void gadget_amd64_sahf(void), gadget_amd64_lahf(void);
        gen(state, (unsigned long) (insn.opcode == 0x9e
                    ? gadget_amd64_sahf : gadget_amd64_lahf));
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }
#endif

    // Native carry-flag ops: CLC (0xf8), STC (0xf9), CMC (0xf5). One byte, no operand,
    // no memory, no register -- only CF changes. Cached-style (no flush): the gadget
    // rewrites CPU_cf + eflags bit0 and the reg cache stays live. Previously these
    // bridged, forcing an interp fallback for the rest of the block (bignum stc;adc).
    if (amd64_jit_one_byte_plain_prefixes(&insn) &&
            (insn.opcode == 0xf8 || insn.opcode == 0xf9 || insn.opcode == 0xf5)) {
        next_ip = insn.end_ip;
        state->amd64_ip = next_ip;
        amd64_jit_debug("carry-flag-op ip=%llx op=%02x next=%llx",
                (unsigned long long) insn.start_ip, insn.opcode,
                (unsigned long long) next_ip);
        extern void gadget_amd64_clc(void), gadget_amd64_stc(void), gadget_amd64_cmc(void);
        gen(state, (unsigned long) (insn.opcode == 0xf8 ? gadget_amd64_clc
                    : insn.opcode == 0xf9 ? gadget_amd64_stc
                    : gadget_amd64_cmc));
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    // Native direction-flag ops: CLD (0xfc), STD (0xfd). Only DF (eflags bit10) and
    // df_offset change, exactly the interp (cld: df=0/off=+1; std: df=1/off=-1). These
    // touch only shared CPU state, so reuse the i386 gadget_cld/gadget_std (byte-
    // identical: ldr/bic|orr DF_FLAG/str eflags + str +-1 to df_offset, gret 0); no
    // reg-cache flush. Previously bridged -> interp fallback for the rest of the block
    // (any function that does cld;...;rep movs, i.e. most of glibc's mem/str routines).
    if (amd64_jit_one_byte_plain_prefixes(&insn) &&
            (insn.opcode == 0xfc || insn.opcode == 0xfd)) {
        next_ip = insn.end_ip;
        state->amd64_ip = next_ip;
        amd64_jit_debug("df-flag-op ip=%llx op=%02x next=%llx",
                (unsigned long long) insn.start_ip, insn.opcode,
                (unsigned long long) next_ip);
        extern void gadget_cld(void), gadget_std(void);
        gen(state, (unsigned long) (insn.opcode == 0xfc ? gadget_cld : gadget_std));
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    if (!insn.two_byte_opcode && !insn.operand_size_prefix &&
            !insn.address_size_prefix && !insn.seg_prefix &&
            !insn.lock_prefix && !insn.rex.present &&
            insn.rep_mode == amd64_jit_repz && insn.opcode == 0x90) {
        next_ip = insn.end_ip;
        state->amd64_ip = next_ip;
        amd64_jit_debug("pause-direct ip=%llx next=%llx",
                (unsigned long long) insn.start_ip,
                (unsigned long long) next_ip);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            !insn.seg_prefix && !insn.lock_prefix && !insn.rex.present &&
            insn.rep_mode == amd64_jit_rep_none && insn.opcode == 0x90) {
        next_ip = insn.end_ip;
        state->amd64_ip = next_ip;
        amd64_jit_debug("nop90-direct ip=%llx next=%llx",
                (unsigned long long) insn.start_ip,
                (unsigned long long) next_ip);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            !insn.seg_prefix && !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none &&
            insn.opcode >= 0x90 && insn.opcode <= 0x97) {
        unsigned size = insn.rex.w ? 64 : (insn.operand_size_prefix ? 16 : 32);
        reg = (unsigned long) (insn.opcode - 0x90);
        if (insn.rex.b)
            reg |= 8;
        next_ip = insn.end_ip;
        state->amd64_ip = next_ip;
        amd64_jit_debug("xchg-rax-direct ip=%llx reg=%lu size=%u next=%llx",
                (unsigned long long) insn.start_ip,
                reg,
                size,
                (unsigned long long) next_ip);
#if defined(__aarch64__)
        // reg 0 (90 without REX.B) is nop, not xchg eax, eax: left to the gadget below.
        if (reg != 0 && (size == 32 || size == 64) &&
                (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_MOVR)) {
            extern void (*const amd64_xchg_gadgets[])(void);
            gen_amd64_ensure_reg_cache(state);
            gen(state, (unsigned long) amd64_xchg_gadgets[(size == 64) * 16 + reg]);
            gen_amd64_mark_reg_cache_dirty(state);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
#endif
        gen_amd64_flush_reg_cache(state);
        extern void gadget_amd64_xchg_rax_reg(void);
        gen(state, (unsigned long) gadget_amd64_xchg_rax_reg);
        gen(state, reg | ((unsigned long) size << 4));
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    // LEA accepts a 0x67 address-size prefix as long as the OPERAND size is not
    // 64. Under 0x67 the address is (base32 + (index32<<scale) + disp) mod 2^32,
    // and addition and left-shift are congruent mod 2^32 -- so the low 32 bits
    // of that are identical to the low 32 bits of the untruncated 64-bit
    // computation the existing gadget already does. LEA writes only `size`
    // bits and a 32-bit x86 write zero-extends, so for size 32 and 16 the
    // result is bit-identical with no gadget change at all. Only REX.W would
    // actually differ, and that form is left to the bridge.
    if (!insn.two_byte_opcode &&
            (!insn.address_size_prefix || !insn.rex.w) &&
            !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none &&
            insn.has_modrm && amd64_modrm_mod(insn.modrm) != 3 &&
            insn.opcode == 0x8d) {
        unsigned size = insn.rex.w ? 64 : (insn.operand_size_prefix ? 16 : 32);
        unsigned long meta;
        unsigned long disp;
        if (!gen_amd64_decode_mem_meta(state, tlb, &insn, size, &meta, &disp,
                &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        meta &= ~(AMD64_JIT_MEM_FS | AMD64_JIT_MEM_GS);    // an address: no segment base
        state->amd64_ip = next_ip;
        amd64_jit_debug("lea-reg-mem-direct ip=%llx meta=%lx disp=%lx next=%llx",
                (unsigned long long) insn.start_ip,
                meta,
                disp,
                (unsigned long long) next_ip);
#if defined(__aarch64__)
        // [base + disp] with a cached base, or [rip + disp], into a cached
        // destination: one specialised gadget (math.S amd64_lea*, amd64_movi*).
        {
            unsigned lea_dst = (unsigned) ((meta >> AMD64_JIT_MEM_REG_SHIFT) & 0xf);
            unsigned lea_base = (unsigned) ((meta >> AMD64_JIT_MEM_BASE_SHIFT) & 0xf);
            bool has_base = (meta & AMD64_JIT_MEM_HAS_BASE) != 0;
            bool has_index = (meta & AMD64_JIT_MEM_HAS_INDEX) != 0;
            bool rip_rel = (meta & AMD64_JIT_MEM_RIP_REL) != 0;
            unsigned slot;
            unsigned long word;
            (void) lea_base; (void) has_base; (void) has_index; (void) rip_rel;
            if ((size == 32 || size == 64) && (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_MOVR) &&
                    gen_amd64_m16_operand(state, &insn, meta, disp, next_ip, &slot, &word)) {
                extern void (*const amd64_lea_gadgets[])(void);
                gen(state, (unsigned long) amd64_lea_gadgets[((size == 64) * 16 + lea_dst) * 18 + slot]);
                gen(state, word);
                gen_amd64_r16_wrote(state, lea_dst);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
        }
        extern void gadget_amd64_cached_lea_reg_mem(void);
        gen_amd64_ensure_reg_cache(state);
        gen(state, (unsigned long) gadget_amd64_cached_lea_reg_mem);
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        if (amd64_jit_low8_reg((unsigned) ((meta >> AMD64_JIT_MEM_REG_SHIFT) & 0xf)))
            gen_amd64_mark_reg_cache_dirty(state);
        gen_amd64_defer_rip(state, next_ip);
        return true;
#else
        gen_amd64_flush_reg_cache(state);
        extern void gadget_amd64_lea_reg_mem(void);
        gen(state, (unsigned long) gadget_amd64_lea_reg_mem);
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen_amd64_defer_rip(state, next_ip);
        return true;
#endif
    }

#if defined(__aarch64__)
    // Shifts and rotates with a memory operand -- by 1, CL or imm8 (D0-D3,
    // C0/C1), every width and group, FS/GS fine: math.S's amd64_shift_mem*.
    if (!insn.two_byte_opcode && !insn.address_size_prefix && !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none &&
            insn.has_modrm && amd64_modrm_mod(insn.modrm) != 3 &&
            ((insn.opcode >= 0xd0 && insn.opcode <= 0xd3) ||
             insn.opcode == 0xc0 || insn.opcode == 0xc1)) {
        unsigned size = (insn.opcode & 1) == 0 ? 8
            : insn.rex.w ? 64 : insn.operand_size_prefix ? 16 : 32;
        unsigned long meta, disp;
        if (!gen_amd64_decode_mem_meta(state, tlb, &insn, size, &meta, &disp, &next_ip)) {
            state->amd64_ip = state->amd64_orig_ip;
            state->amd64_fallback_to_interp = true;
            return false;
        }
        unsigned long kind = insn.opcode <= 0xd1 && insn.opcode >= 0xd0 ? 0
                           : insn.opcode >= 0xd2 ? 1 : 2;
        unsigned long imm = 0;
        if (kind == 2) {
            uint8_t b;
            if (!tlb_read(tlb, next_ip, &b, 1)) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            imm = b;
            next_ip += 1;
        }
        state->amd64_ip = next_ip;
        unsigned long packed = (unsigned long) amd64_modrm_reg(insn.modrm) | (kind << 3) | (imm << 8);
        amd64_jit_debug("shift-mem ip=%llx opcode=%02x packed=%lx next=%llx",
                (unsigned long long) insn.start_ip, insn.opcode, packed, (unsigned long long) next_ip);
        gen_amd64_flush_reg_cache(state);
        gen_amd64_flush_rip(state);
        extern void gadget_amd64_shift_mem8(void), gadget_amd64_shift_mem16(void),
                gadget_amd64_shift_mem32(void), gadget_amd64_shift_mem64(void);
        gen(state, (unsigned long) (size == 8 ? gadget_amd64_shift_mem8 : size == 16 ? gadget_amd64_shift_mem16
                : size == 32 ? gadget_amd64_shift_mem32 : gadget_amd64_shift_mem64));
        gen(state, meta);
        gen(state, disp);
        gen(state, (unsigned long) next_ip);
        gen(state, packed);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }
#endif

    if (!insn.two_byte_opcode && insn.lock_prefix && insn.has_modrm &&
            amd64_modrm_mod(insn.modrm) == 3 &&
            (insn.opcode == 0xd0 || insn.opcode == 0xd1 ||
             insn.opcode == 0xd2 || insn.opcode == 0xd3))
        return gen_amd64_ud(state);
    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none &&
            insn.has_modrm && amd64_modrm_mod(insn.modrm) == 3 &&
            (insn.opcode == 0xd0 || insn.opcode == 0xd1 ||
             insn.opcode == 0xd2 || insn.opcode == 0xd3)) {
        unsigned size = (insn.opcode == 0xd0 || insn.opcode == 0xd2)
            ? 8
            : (insn.rex.w ? 64 : (insn.operand_size_prefix ? 16 : 32));
        unsigned group = amd64_modrm_reg(insn.modrm);
        unsigned rm_id = amd64_modrm_rm(insn.modrm) | (insn.rex.b ? 8 : 0);
        unsigned long count = (insn.opcode == 0xd0 || insn.opcode == 0xd1) ? 1ul : (1ul << 63);
        unsigned long packed = (unsigned long) insn.opcode |
            ((unsigned long) group << 8) |
            ((unsigned long) rm_id << 12) |
            ((unsigned long) size << 16);
        if (insn.rex.present)
            packed |= 1ul << 24;
        (void) count;
        (void) packed;
        next_ip = state->amd64_ip + 1;
        state->amd64_ip = next_ip;
        if ((group == 4 || group == 5 || group == 7) &&
                (size == 32 || size == 64)) {
#if defined(__aarch64__)
            if (insn.opcode == 0xd1 && (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_SHIFTR)) {
                extern void (*const amd64_shi_gadgets[])(void);
                unsigned op = group == 4 ? 0 : group == 5 ? 1 : 2;
                gen_amd64_r16_enter(state, rm_id, rm_id);
                gen(state, (unsigned long) amd64_shi_gadgets[(op * 2 + (size == 64)) * 16 + rm_id]);
                gen(state, 1);
                gen_amd64_r16_wrote(state, rm_id);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
            if (amd64_jit_low8_reg(rm_id)) {
                extern void gadget_amd64_cached_shift_reg_count(void);
                gen_amd64_ensure_reg_cache(state);
                gen(state, (unsigned long) gadget_amd64_cached_shift_reg_count);
                gen(state, packed);
                gen(state, count);
                gen_amd64_mark_reg_cache_dirty(state);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
#endif
        }
#if defined(__aarch64__)
        // Native reg,CL (0xd3) / reg,1 (0xd1), 32/64-bit, flush style. Covers what the
        // cached low-8 shift path above does NOT: ROL/ROR (group 0/1) for ALL regs (they
        // had no native path -- always bridged), and SHL/SHR/SAR (group 4/5/7) for the
        // high regs r8-r15. Byte (0xd0/0xd2, size 8), 16-bit, RCL/RCR (group 2/3, through
        // CF) keep bridging. Count source: use_cl bit (set for 0xd3 = CL, clear for 0xd1 =
        // literal 1) packed at bit 8; rm bits 0-3, group bits 4-7.
        if (size == 32 || size == 64) {
            unsigned long rcount = (unsigned long) rm_id |
                ((unsigned long) group << 4) |
                ((insn.opcode == 0xd3) ? (1ul << 8) : 0ul);
            if (group == 0 || group == 1) {
                amd64_jit_debug("rotate-count ip=%llx op=%02x grp=%u rm=%u size=%u next=%llx",
                        (unsigned long long) insn.start_ip, insn.opcode, group, rm_id,
                        size, (unsigned long long) next_ip);
                gen_amd64_sync_for_regs(state, insn.opcode == 0xd3 ? amd64_rcx : rm_id, rm_id);
                extern void gadget_amd64_rotate_count32(void), gadget_amd64_rotate_count64(void);
                gen(state, (unsigned long) (size == 64
                            ? gadget_amd64_rotate_count64 : gadget_amd64_rotate_count32));
                gen(state, rcount);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
            if (group == 4 || group == 5 || group == 7) {
                amd64_jit_debug("shift-count ip=%llx op=%02x grp=%u rm=%u size=%u next=%llx",
                        (unsigned long long) insn.start_ip, insn.opcode, group, rm_id,
                        size, (unsigned long long) next_ip);
                gen_amd64_sync_for_regs(state, insn.opcode == 0xd3 ? amd64_rcx : rm_id, rm_id);
                extern void gadget_amd64_shift_count32(void), gadget_amd64_shift_count64(void);
                gen(state, (unsigned long) (size == 64
                            ? gadget_amd64_shift_count64 : gadget_amd64_shift_count32));
                gen(state, rcount);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
        }
        // Byte SHL/SHR/SAR r/m8 by 1 (0xd0) or CL (0xd2), mod==3, flush style. The
        // gadget forms the byte pointer itself: AH/CH/DH/BH are byte 1 of the slot
        // four below when no REX is present. ROL/ROR/RCL/RCR bytes keep bridging.
        // 16-bit SHL/SHR/SAR by 1 (66 d1) or CL (66 d3), mod==3: gadget_amd64_shift16.
        if (size == 16 && (group == 4 || group == 5 || group == 7)) {
            unsigned long p16 = (unsigned long) rm_id | ((unsigned long) group << 4) |
                (1ul << 8) | ((insn.opcode == 0xd3) ? (1ul << 17) : 0ul);
            amd64_jit_debug("shift16-count ip=%llx op=%02x grp=%u rm=%u next=%llx",
                    (unsigned long long) insn.start_ip, insn.opcode, group, rm_id,
                    (unsigned long long) next_ip);
            gen_amd64_sync_for_regs(state, insn.opcode == 0xd3 ? amd64_rcx : rm_id, rm_id);
            extern void gadget_amd64_shift16(void);
            gen(state, (unsigned long) gadget_amd64_shift16);
            gen(state, p16);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        if (size == 8 && (group == 4 || group == 5 || group == 7)) {
            unsigned raw_rm = amd64_modrm_rm(insn.modrm);
            bool is_high = !insn.rex.present && raw_rm >= 4;
            unsigned slot = is_high ? raw_rm - 4 : rm_id;
            unsigned long p8 = (unsigned long) slot |
                ((unsigned long) group << 4) |
                (1ul << 8) |                      // the literal 1 (0xd0); ignored for CL
                (is_high ? (1ul << 16) : 0ul) |
                ((insn.opcode == 0xd2) ? (1ul << 17) : 0ul);
            amd64_jit_debug("shift8-count ip=%llx op=%02x grp=%u slot=%u hi=%u next=%llx",
                    (unsigned long long) insn.start_ip, insn.opcode, group, slot,
                    (unsigned) is_high, (unsigned long long) next_ip);
            gen_amd64_sync_for_regs(state, insn.opcode == 0xd2 ? amd64_rcx : slot, slot);
            extern void gadget_amd64_shift8(void);
            gen(state, (unsigned long) gadget_amd64_shift8);
            gen(state, p8);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
#endif
#if defined(__aarch64__)
        {
            // Every register form the arms above leave: math.S's amd64_shift_rr*.
            unsigned raw_rm = amd64_modrm_rm(insn.modrm);
            bool is_high = size == 8 && !insn.rex.present && raw_rm >= 4;
            unsigned slot = is_high ? raw_rm - 4 : rm_id;
            unsigned long packed = (unsigned long) group |
                ((unsigned long) (insn.opcode >= 0xd2 ? 1 : 0) << 3) |
                ((unsigned long) slot << 16) | (is_high ? (1ul << 20) : 0ul);
            amd64_jit_debug("shift-rr ip=%llx opcode=%02x packed=%lx size=%u next=%llx",
                    (unsigned long long) insn.start_ip, insn.opcode, packed, size,
                    (unsigned long long) next_ip);
            gen_amd64_flush_reg_cache(state);
            extern void gadget_amd64_shift_rr8(void), gadget_amd64_shift_rr16(void),
                    gadget_amd64_shift_rr32(void), gadget_amd64_shift_rr64(void);
            gen(state, (unsigned long) (size == 8 ? gadget_amd64_shift_rr8 : size == 16 ? gadget_amd64_shift_rr16
                    : size == 32 ? gadget_amd64_shift_rr32 : gadget_amd64_shift_rr64));
            gen(state, packed);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
#endif
    }

    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            !insn.seg_prefix && !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none &&
            insn.has_modrm && amd64_modrm_mod(insn.modrm) == 3 &&
            (insn.opcode == 0x88 || insn.opcode == 0x8a) &&
            // Without a REX prefix, encodings 4-7 name AH/CH/DH/BH rather
            // than SPL/BPL/SIL/DIL, and the gadget below cannot express that.
            // This used to be a `goto amd64_bridge_step` INSIDE the arm, which
            // meant the arm claimed the instruction and then de-JITted the
            // whole block -- 72% of the remaining fallbacks, and none of them
            // for want of an implementation. Excluding the case here instead
            // lets it fall through to the mod==3 reg-reg switch further down,
            // whose 0x88/0x8a entries reach amd64_jit_reg_reg_op; that helper
            // already implements high-byte semantics exactly
            // (amd64_reg_set_encoded8/amd64_reg_get_encoded8) and already
            // receives the REX_PRESENT bit that selects them. It costs a C
            // call and keeps the block compiled, which is the trade that
            // matters.
            !(!insn.rex.present && (amd64_modrm_reg(insn.modrm) >= 4 ||
                                    amd64_modrm_rm(insn.modrm) >= 4))) {
        unsigned reg_raw = amd64_modrm_reg(insn.modrm);
        unsigned rm_raw = amd64_modrm_rm(insn.modrm);
        unsigned reg_id = reg_raw | (insn.rex.r ? 8 : 0);
        unsigned rm_id = rm_raw | (insn.rex.b ? 8 : 0);
        unsigned src_id = insn.opcode == 0x88 ? reg_id : rm_id;
        unsigned dst_id = insn.opcode == 0x88 ? rm_id : reg_id;
        unsigned long packed = src_id | (dst_id << 4);
        (void) reg_raw; (void) rm_raw;
        next_ip = state->amd64_ip + 1;
        state->amd64_ip = next_ip;
        amd64_jit_debug("mov8-reg-reg-direct ip=%llx src=%u dst=%u next=%llx",
                (unsigned long long) insn.start_ip,
                src_id,
                dst_id,
                (unsigned long long) next_ip);
#if defined(__aarch64__)
        if (amd64_jit_low8_reg(src_id) && amd64_jit_low8_reg(dst_id)) {
            extern void gadget_amd64_cached_mov_reg_reg(void);
            gen_amd64_ensure_reg_cache(state);
            gen(state, (unsigned long) gadget_amd64_cached_mov_reg_reg);
            gen(state, packed | (8ul << 8));
            gen_amd64_mark_reg_cache_dirty(state);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        if (amd64_jit_low8_reg(src_id) || amd64_jit_low8_reg(dst_id)) {
            extern void gadget_amd64_hybrid_mov_reg_reg(void);
            gen_amd64_ensure_reg_cache(state);
            gen(state, (unsigned long) gadget_amd64_hybrid_mov_reg_reg);
            gen(state, packed | (8ul << 8));
            if (amd64_jit_low8_reg(dst_id))
                gen_amd64_mark_reg_cache_dirty(state);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
#endif
        gen_amd64_flush_reg_cache(state);
        extern void gadget_amd64_mov8_reg_reg(void);
        gen(state, (unsigned long) gadget_amd64_mov8_reg_reg);
        gen(state, packed);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    // Only the REX.W form goes direct: the movsxd gadgets implement 64-bit
    // semantics only. 16/32-bit movsxd falls through to the reg-reg helper.
    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            !insn.seg_prefix && !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none && insn.rex.w &&
            insn.has_modrm && amd64_modrm_mod(insn.modrm) == 3 &&
            insn.opcode == 0x63) {
        unsigned size = 64;
        unsigned src_id = amd64_modrm_rm(insn.modrm) | (insn.rex.b ? 8 : 0);
        unsigned dst_id = amd64_modrm_reg(insn.modrm) | (insn.rex.r ? 8 : 0);
        next_ip = state->amd64_ip + 1;
        state->amd64_ip = next_ip;
        amd64_jit_debug("movsxd-reg-reg-direct ip=%llx src=%u dst=%u size=%u next=%llx",
                (unsigned long long) insn.start_ip,
                src_id,
                dst_id,
                size,
                (unsigned long long) next_ip);
#if defined(__aarch64__)
        if (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_MOVR) {
            // Per register pair: amd64_mx kind 9 (sd).
            extern void (*const amd64_mx_gadgets[])(void);
            gen_amd64_r16_enter(state, dst_id, src_id);
            gen(state, (unsigned long) amd64_mx_gadgets[(9 * 16 + dst_id) * 16 + src_id]);
            gen_amd64_r16_wrote(state, dst_id);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
#endif
        gen_amd64_flush_reg_cache(state);
        extern void gadget_amd64_movsxd_reg_reg(void);
        gen(state, (unsigned long) gadget_amd64_movsxd_reg_reg);
        gen(state, src_id | (dst_id << 4) | ((unsigned long) size << 8));
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    if (!insn.two_byte_opcode && !insn.address_size_prefix &&
            !insn.seg_prefix && !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none &&
            insn.has_modrm && amd64_modrm_mod(insn.modrm) == 3 &&
            (insn.opcode == 0x89 || insn.opcode == 0x8b)) {
        unsigned size = insn.rex.w ? 64 : (insn.operand_size_prefix ? 16 : 32);
        unsigned reg_id = amd64_modrm_reg(insn.modrm) | (insn.rex.r ? 8 : 0);
        unsigned rm_id = amd64_modrm_rm(insn.modrm) | (insn.rex.b ? 8 : 0);
        unsigned src_id = insn.opcode == 0x89 ? reg_id : rm_id;
        unsigned dst_id = insn.opcode == 0x89 ? rm_id : reg_id;
        unsigned long packed = src_id | (dst_id << 4);
        next_ip = state->amd64_ip + 1;
        state->amd64_ip = next_ip;
        amd64_jit_debug("mov%u-reg-reg-direct ip=%llx src=%u dst=%u next=%llx",
                size,
                (unsigned long long) insn.start_ip,
                src_id,
                dst_id,
                (unsigned long long) next_ip);
#if defined(__aarch64__)
        // One gadget per (size, dst, src) with no operand word (math.S
        // amd64_movr*): no run-time register selection at all.
        if ((size == 32 || size == 64) && (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_MOVR) &&
                (amd64_jit_low8_reg(src_id) || amd64_jit_low8_reg(dst_id))) {
            extern void (*const amd64_movr_gadgets[])(void);
            gen_amd64_ensure_reg_cache(state);
            gen(state, (unsigned long) amd64_movr_gadgets[(size == 64 ? 256 : 0) + dst_id * 16 + src_id]);
            if (amd64_jit_low8_reg(dst_id))
                gen_amd64_mark_reg_cache_dirty(state);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        if (amd64_jit_low8_reg(src_id) && amd64_jit_low8_reg(dst_id)) {
            extern void gadget_amd64_cached_mov_reg_reg(void);
            gen_amd64_ensure_reg_cache(state);
            gen(state, (unsigned long) gadget_amd64_cached_mov_reg_reg);
            gen(state, packed | ((unsigned long) size << 8));
            gen_amd64_mark_reg_cache_dirty(state);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        if (amd64_jit_low8_reg(src_id) || amd64_jit_low8_reg(dst_id)) {
            extern void gadget_amd64_hybrid_mov_reg_reg(void);
            gen_amd64_ensure_reg_cache(state);
            gen(state, (unsigned long) gadget_amd64_hybrid_mov_reg_reg);
            gen(state, packed | ((unsigned long) size << 8));
            if (amd64_jit_low8_reg(dst_id))
                gen_amd64_mark_reg_cache_dirty(state);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
#endif
        gen_amd64_sync_for_regs(state, src_id, dst_id);
        extern void gadget_amd64_mov16_reg_reg(void);
        extern void gadget_amd64_mov32_reg_reg(void);
        extern void gadget_amd64_mov64_reg_reg(void);
        gen(state, size == 64
                ? (unsigned long) gadget_amd64_mov64_reg_reg
                : size == 32
                ? (unsigned long) gadget_amd64_mov32_reg_reg
                : (unsigned long) gadget_amd64_mov16_reg_reg);
        gen(state, packed);
        gen_amd64_defer_rip(state, next_ip);
        return true;
    }

    // (An FS/GS prefix means nothing to a register operand, and REX.R
    // nothing to these, whose reg field is the operation: both are taken.)
    if (!insn.two_byte_opcode &&
            !insn.address_size_prefix &&
            !insn.lock_prefix &&
            insn.rep_mode == amd64_jit_rep_none &&
            insn.has_modrm &&
            amd64_modrm_mod(insn.modrm) == 3 &&
            (insn.opcode == 0x80 || insn.opcode == 0x81 ||
             insn.opcode == 0x83 || insn.opcode == 0xc0 ||
             insn.opcode == 0xc1 || insn.opcode == 0xc6 ||
             insn.opcode == 0xc7)) {
        unsigned size = (insn.opcode == 0x80 || insn.opcode == 0xc0 ||
                insn.opcode == 0xc6)
            ? 8
            : (insn.rex.w ? 64 : (insn.operand_size_prefix ? 16 : 32));
        unsigned group = amd64_modrm_reg(insn.modrm);
        unsigned rm_id = amd64_modrm_rm(insn.modrm) | (insn.rex.b ? 8 : 0);
        unsigned long value;
        unsigned long packed;
        guest_addr_t imm_ip = state->amd64_ip + 1;

        if ((insn.opcode == 0xc6 || insn.opcode == 0xc7) && group != 0)
            return gen_amd64_ud(state);     // (C6/C7 F8 are XABORT/XBEGIN: no RTM)

        if (insn.opcode == 0x80 || insn.opcode == 0xc0 ||
                insn.opcode == 0xc1 || insn.opcode == 0xc6) {
            uint8_t imm8;
            if (!tlb_read(tlb, imm_ip, &imm8, sizeof(imm8))) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            value = imm8;
            next_ip = imm_ip + sizeof(imm8);
        } else if (insn.opcode == 0x83) {
            int8_t imm8;
            if (!tlb_read(tlb, imm_ip, &imm8, sizeof(imm8))) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            value = (unsigned long) (qword_t) (sqword_t) imm8;
            next_ip = imm_ip + sizeof(imm8);
        } else if (size == 16) {
            uint16_t imm16;
            if (!tlb_read(tlb, imm_ip, &imm16, sizeof(imm16))) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            value = (unsigned long) imm16;
            next_ip = imm_ip + sizeof(imm16);
        } else {
            int32_t imm32;
            if (!tlb_read(tlb, imm_ip, &imm32, sizeof(imm32))) {
                state->amd64_ip = state->amd64_orig_ip;
                state->amd64_fallback_to_interp = true;
                return false;
            }
            if (insn.opcode == 0xc7 && !insn.rex.w)
                value = (unsigned long) (uint32_t) imm32;
            else
                value = (unsigned long) (qword_t) (sqword_t) imm32;
            next_ip = imm_ip + sizeof(imm32);
        }

        state->amd64_ip = next_ip;
        packed = (unsigned long) insn.opcode |
            ((unsigned long) group << 8) |
            ((unsigned long) rm_id << 12) |
            ((unsigned long) size << 16);
        if (insn.rex.present)
            packed |= 1ul << 24;
#if defined(__aarch64__)
        // Native byte (8-bit) ALU r/m8, imm8 (0x80 /0,/1,/4,/5,/6,/7), mod==3 -- the #1
        // byte bridge in cc1 (amd64_jit_reg_imm_op/modrm_imm). ADD/OR/AND/SUB/XOR/CMP.
        // Cache-aware, handles AH-BH and r8-r15 byte. ADC/SBB (/2,/3) keep bridging.
        if (insn.opcode == 0x80 &&
                (group == 0 || group == 1 || group == 4 ||
                 group == 5 || group == 6 || group == 7)) {
            unsigned raw_rm = amd64_modrm_rm(insn.modrm);
            bool is_high = !insn.rex.present && raw_rm >= 4;
            unsigned byte_id = is_high ? raw_rm - 4 : rm_id;
            unsigned long bpacked = (unsigned long) group |
                ((unsigned long) byte_id << 4) | ((unsigned long) (is_high ? 1 : 0) << 8);
            amd64_jit_debug("byte-alu-reg-imm-direct ip=%llx group=%u rm=%u(hi%u) value=%llx next=%llx",
                    (unsigned long long) insn.start_ip, group, byte_id, is_high,
                    (unsigned long long) value, (unsigned long long) next_ip);
            if (group == 7 && !is_high && (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_CMPJCC)) {
                gen_amd64_cmp_imm(state, byte_id, 8, value);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
            extern void gadget_amd64_byte_alu_reg_imm(void);
            gen_amd64_ensure_reg_cache(state);
            gen(state, (unsigned long) gadget_amd64_byte_alu_reg_imm);
            gen(state, bpacked);
            gen(state, value);
            if (group != 7)
                gen_amd64_mark_reg_cache_dirty(state);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        // Native 16-bit ALU r/m16, imm16 (0x81) / imm8-sign-ext (0x83), mod==3, ARITH
        // ADD/SUB/CMP (groups 0/5/7). The 32/64 arith clause below gates on size 32/64
        // (its CF/OF come from the host's 32-bit flags); 16-bit needs the by-hand width-16
        // flag math in gadget_amd64_w16_alu_reg_imm. 16-bit OR/AND/XOR (1/4/6) are already
        // native via the size-agnostic logic-reg-imm clause; ADC/SBB (2/3) bridge.
        if ((insn.opcode == 0x81 || insn.opcode == 0x83) && size == 16 &&
                (group == 0 || group == 5 || group == 7)) {
            unsigned long wpacked = (unsigned long) group | ((unsigned long) rm_id << 4);
            amd64_jit_debug("w16-alu-reg-imm-direct ip=%llx group=%u rm=%u value=%llx next=%llx",
                    (unsigned long long) insn.start_ip, group, rm_id,
                    (unsigned long long) value, (unsigned long long) next_ip);
            extern void gadget_amd64_w16_alu_reg_imm(void);
            gen_amd64_ensure_reg_cache(state);
            gen(state, (unsigned long) gadget_amd64_w16_alu_reg_imm);
            gen(state, wpacked);
            gen(state, value);
            if (group != 7)
                gen_amd64_mark_reg_cache_dirty(state);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
#endif
        // (MOV to AH..BH is amd64_alu_ri8's, below.)
        if (insn.opcode == 0xc6 && (insn.rex.present || amd64_modrm_rm(insn.modrm) < 4)) {
            state->amd64_ip = next_ip;
            amd64_jit_debug("mov-imm8-rmreg-direct ip=%llx rm=%u value=%llx next=%llx",
                    (unsigned long long) insn.start_ip,
                    rm_id,
                    (unsigned long long) value,
                    (unsigned long long) next_ip);
#if defined(__aarch64__)
            if (amd64_jit_low8_reg(rm_id)) {
                extern void gadget_amd64_cached_mov_imm_reg(void);
                gen_amd64_ensure_reg_cache(state);
                gen(state, (unsigned long) gadget_amd64_cached_mov_imm_reg);
                gen(state, rm_id | (8ul << 4));
                gen(state, value);
                gen_amd64_mark_reg_cache_dirty(state);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
#endif
            gen_amd64_flush_reg_cache(state);
            extern void gadget_amd64_mov_imm8_reg(void);
            gen(state, (unsigned long) gadget_amd64_mov_imm8_reg);
            gen(state, rm_id);
            gen(state, value);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        if (insn.opcode == 0xc7) {
            state->amd64_ip = next_ip;
            amd64_jit_debug("mov-imm-rmreg-direct ip=%llx rm=%u size=%u value=%llx next=%llx",
                    (unsigned long long) insn.start_ip,
                    rm_id,
                    size,
                    (unsigned long long) value,
                    (unsigned long long) next_ip);
#if defined(__aarch64__)
            if (gen_amd64_mov_imm(state, rm_id, size, value)) {
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
            if (amd64_jit_low8_reg(rm_id)) {
                extern void gadget_amd64_cached_mov_imm_reg(void);
                gen_amd64_ensure_reg_cache(state);
                gen(state, (unsigned long) gadget_amd64_cached_mov_imm_reg);
                gen(state, rm_id | ((unsigned long) size << 4));
                gen(state, value);
                gen_amd64_mark_reg_cache_dirty(state);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
#endif
            gen_amd64_flush_reg_cache(state);
            extern void gadget_amd64_mov_imm_reg(void);
            gen(state, (unsigned long) gadget_amd64_mov_imm_reg);
            gen(state, rm_id | ((unsigned long) size << 4));
            gen(state, value);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        if ((insn.opcode == 0x80 || insn.opcode == 0x81 ||
                    insn.opcode == 0x83) &&
                (group == 0 || group == 5 || group == 7) &&
                (size == 32 || size == 64)) {
#if defined(__aarch64__)
            if (group != 7 && (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_ARITHR)) {
                extern void (*const amd64_ari_gadgets[])(void);
                gen_amd64_r16_enter(state, rm_id, rm_id);
                gen(state, (unsigned long) amd64_ari_gadgets[((group == 0 ? 0 : 1) * 2 + (size == 64)) * 16 + rm_id]);
                gen(state, value);
                gen_amd64_r16_wrote(state, rm_id);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
            if (group == 7 && (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_ARITHR)) {
                // cmp reg, imm (add/sub took the ari gadgets above)
                gen_amd64_cmp_imm(state, rm_id, size, value);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
            if (amd64_jit_low8_reg(rm_id)) {
                extern void gadget_amd64_cached_arith_reg_imm(void);
                gen_amd64_ensure_reg_cache(state);
                gen(state, (unsigned long) gadget_amd64_cached_arith_reg_imm);
                gen(state, packed);
                gen(state, value);
                if (group != 7)
                    gen_amd64_mark_reg_cache_dirty(state);
                else { // cmp: fusable with a directly-following jcc
                    state->x86_fuse_op = 3;
                    state->x86_fuse_end = state->size;
                }
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
            // Any operand in r8-r15: flush-style native arith reg-imm (cached is
            // low-8 only; arith had no flush fallback, unlike logic_reg_imm).
            gen_amd64_flush_reg_cache(state);
            extern void gadget_amd64_arith_reg_imm(void);
            gen(state, (unsigned long) gadget_amd64_arith_reg_imm);
            gen(state, packed);
            gen(state, value);
            gen_amd64_defer_rip(state, next_ip);
            return true;
#endif
        }
#if defined(__aarch64__)
        // Native register adc/sbb reg-imm (0x81 /2,/3 + 0x83 sign-ext), mod==3, 32/64.
        // Group 2=ADC, 3=SBB bridged before (the arith clause above is groups 0/5/7).
        // Flush-style, ARM carry trick. 16-bit + byte (0x80) keep bridging.
        if ((insn.opcode == 0x81 || insn.opcode == 0x83) &&
                (group == 2 || group == 3) && (size == 32 || size == 64)) {
            bool is_sbb = group == 3;
            unsigned long packed2 = (unsigned long) (is_sbb ? 1 : 0) |
                ((unsigned long) rm_id << 4);
            amd64_jit_debug("adcsbb-ri-direct ip=%llx grp=%u rm=%u size=%u value=%llx next=%llx",
                    (unsigned long long) insn.start_ip, group, rm_id, size,
                    (unsigned long long) value, (unsigned long long) next_ip);
            extern void gadget_amd64_adcsbb_ri32(void), gadget_amd64_adcsbb_ri64(void);
            gen_amd64_flush_reg_cache(state);
            gen(state, (unsigned long) (size == 64
                        ? gadget_amd64_adcsbb_ri64 : gadget_amd64_adcsbb_ri32));
            gen(state, packed2);
            gen(state, value);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
#endif
#if defined(__aarch64__)
        // Byte SHL/SHR/SAR r/m8, imm8 (0xc0 /4,/5,/7), mod==3: gadget_amd64_shift8 with
        // the count in the packed word (masked by 31 there, as the hardware does).
        // 16-bit SHL/SHR/SAR r/m16, imm8 (66 c1 /4,/5,/7), mod==3.
        if (insn.opcode == 0xc1 && size == 16 && (group == 4 || group == 5 || group == 7)) {
            unsigned long p16 = (unsigned long) rm_id | ((unsigned long) group << 4) |
                ((value & 0xff) << 8);
            amd64_jit_debug("shift16-imm ip=%llx grp=%u rm=%u imm=%llx next=%llx",
                    (unsigned long long) insn.start_ip, group, rm_id,
                    (unsigned long long) value, (unsigned long long) next_ip);
            gen_amd64_sync_for_regs(state, rm_id, rm_id);
            extern void gadget_amd64_shift16(void);
            gen(state, (unsigned long) gadget_amd64_shift16);
            gen(state, p16);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        if (insn.opcode == 0xc0 && (group == 4 || group == 5 || group == 7)) {
            unsigned raw_rm = amd64_modrm_rm(insn.modrm);
            bool is_high = !insn.rex.present && raw_rm >= 4;
            unsigned slot = is_high ? raw_rm - 4 : rm_id;
            unsigned long p8 = (unsigned long) slot |
                ((unsigned long) group << 4) |
                ((value & 0xff) << 8) |
                (is_high ? (1ul << 16) : 0ul);
            amd64_jit_debug("shift8-imm ip=%llx grp=%u slot=%u hi=%u imm=%llx next=%llx",
                    (unsigned long long) insn.start_ip, group, slot, (unsigned) is_high,
                    (unsigned long long) value, (unsigned long long) next_ip);
            gen_amd64_sync_for_regs(state, slot, slot);
            extern void gadget_amd64_shift8(void);
            gen(state, (unsigned long) gadget_amd64_shift8);
            gen(state, p8);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
#endif
        if ((insn.opcode == 0xc0 || insn.opcode == 0xc1) &&
                (group == 4 || group == 5 || group == 7) &&
                (size == 32 || size == 64)) {
#if defined(__aarch64__)
            unsigned long masked = value & (size == 64 ? 0x3f : 0x1f);
            if (insn.opcode == 0xc1 && masked != 0 && (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_SHIFTR)) {
                extern void (*const amd64_shi_gadgets[])(void);
                unsigned op = group == 4 ? 0 : group == 5 ? 1 : 2;
                gen_amd64_r16_enter(state, rm_id, rm_id);
                gen(state, (unsigned long) amd64_shi_gadgets[(op * 2 + (size == 64)) * 16 + rm_id]);
                gen(state, masked);
                gen_amd64_r16_wrote(state, rm_id);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
            if (amd64_jit_low8_reg(rm_id)) {
                extern void gadget_amd64_cached_shift_reg_count(void);
                gen_amd64_ensure_reg_cache(state);
                gen(state, (unsigned long) gadget_amd64_cached_shift_reg_count);
                gen(state, packed);
                gen(state, value);
                gen_amd64_mark_reg_cache_dirty(state);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
#endif
        }
        // ROL (/0) / ROR (/1) reg, imm8 (0xc1), 32/64-bit -- native, the SHA-512 hot
        // op (Sigma/sigma ror-chains) that was bridging via amd64_jit_reg_imm_op.
        // Flush style so it handles r8-r15 (where SHA-512 lives), not just the cache.
        // RCL/RCR (/2,/3, carry-rotates) and byte/16-bit keep bridging.
#if defined(__aarch64__)
        if (insn.opcode == 0xc1 && (group == 0 || group == 1) &&
                (size == 32 || size == 64)) {
            extern void gadget_amd64_rotate_imm32(void), gadget_amd64_rotate_imm64(void);
            amd64_jit_debug("rotate-imm ip=%llx rm=%u sub=%u size=%u imm=%llx next=%llx",
                    (unsigned long long) insn.start_ip, rm_id, group, size,
                    (unsigned long long) value, (unsigned long long) next_ip);
            unsigned eff = (unsigned) (value & (size - 1));
            if (eff != 0 && (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_SHIFTR)) {
                // Per register (math.S amd64_roi): a right-rotate amount, bit 8
                // for a rotate by one.
                extern void (*const amd64_roi_gadgets[])(void);
                unsigned amt = group == 0 ? size - eff : eff;
                gen_amd64_r16_enter(state, rm_id, rm_id);
                gen(state, (unsigned long) amd64_roi_gadgets[(group * 2 + (size == 64)) * 16 + rm_id]);
                gen(state, (unsigned long) (amt | ((eff == 1 ? 1u : 0u) << 8)));
                gen_amd64_r16_wrote(state, rm_id);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
            gen_amd64_sync_for_regs(state, rm_id, rm_id);
            gen(state, (unsigned long) (size == 64
                        ? gadget_amd64_rotate_imm64 : gadget_amd64_rotate_imm32));
            gen(state, (unsigned long) (rm_id | (group << 4) | ((value & 0xff) << 8)));
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
        // SHL (/4) / SHR (/5) / SAR (/7) reg, imm8 (0xc1), 32/64-bit -- native for
        // HIGH regs (r8-r15); the cached_shift clause above already took the low-8
        // case and returned, so this catches the r8-r15 shifts that were bridging
        // (SHA-512's sigma `shr r8,imm`). Flush style, same flag math as cached_shift.
        if (insn.opcode == 0xc1 && (group == 4 || group == 5 || group == 7) &&
                (size == 32 || size == 64)) {
            extern void gadget_amd64_shift_imm32(void), gadget_amd64_shift_imm64(void);
            amd64_jit_debug("shift-imm-hi ip=%llx rm=%u grp=%u size=%u imm=%llx next=%llx",
                    (unsigned long long) insn.start_ip, rm_id, group, size,
                    (unsigned long long) value, (unsigned long long) next_ip);
            gen_amd64_sync_for_regs(state, rm_id, rm_id);
            gen(state, (unsigned long) (size == 64
                        ? gadget_amd64_shift_imm64 : gadget_amd64_shift_imm32));
            gen(state, (unsigned long) (rm_id | (group << 4) | ((value & 0xff) << 8)));
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
#endif
        if ((insn.opcode == 0x80 || insn.opcode == 0x81 ||
                    insn.opcode == 0x83) &&
                (group == 1 || group == 4 || group == 6) &&
                !(size == 8 && !insn.rex.present &&
                    amd64_modrm_rm(insn.modrm) >= 4)) {
            amd64_jit_debug("logic-reg-imm-direct ip=%llx opcode=%02x group=%u rm=%u size=%u value=%llx next=%llx",
                    (unsigned long long) insn.start_ip,
                    insn.opcode,
                    group,
                    rm_id,
                    size,
                    (unsigned long long) value,
                    (unsigned long long) next_ip);
#if defined(__aarch64__)
            if ((size == 32 || size == 64) && (amd64_jit_fuse_mask() & JIT_FUSE_AMD64_ARITHR)) {
                extern void (*const amd64_lri_gadgets[])(void);
                unsigned op = group == 1 ? 0 : group == 4 ? 1 : 2;
                gen_amd64_r16_enter(state, rm_id, rm_id);
                gen(state, (unsigned long) amd64_lri_gadgets[(op * 2 + (size == 64)) * 16 + rm_id]);
                gen(state, value);
                gen_amd64_r16_wrote(state, rm_id);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
            if (amd64_jit_low8_reg(rm_id)) {
                extern void gadget_amd64_cached_logic_reg_imm(void);
                gen_amd64_ensure_reg_cache(state);
                gen(state, (unsigned long) gadget_amd64_cached_logic_reg_imm);
                gen(state, packed);
                gen(state, value);
                gen_amd64_mark_reg_cache_dirty(state);
                gen_amd64_defer_rip(state, next_ip);
                return true;
            }
#endif
            gen_amd64_flush_reg_cache(state);
            extern void gadget_amd64_logic_reg_imm(void);
            gen(state, (unsigned long) gadget_amd64_logic_reg_imm);
            gen(state, packed);
            gen(state, value);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
#if defined(__aarch64__)
        {
            // Every form the arms above leave (8-bit with AH..BH, 16-bit,
            // ADC/SBB, MOV imm to AH..BH, C0/C1 shifts): amd64_alu_ri* (op 0-7 the
            // ALU, 9 MOV) and amd64_shift_rr*.
            unsigned raw_rm = amd64_modrm_rm(insn.modrm);
            bool is_high = size == 8 && !insn.rex.present && raw_rm >= 4;
            unsigned slot = is_high ? raw_rm - 4 : rm_id;
            gen_amd64_flush_reg_cache(state);
            if (insn.opcode == 0xc0 || insn.opcode == 0xc1) {
                unsigned long sp = (unsigned long) group | (2ul << 3) | ((value & 0xff) << 8) |
                    ((unsigned long) slot << 16) | (is_high ? (1ul << 20) : 0ul);
                extern void gadget_amd64_shift_rr8(void), gadget_amd64_shift_rr16(void),
                        gadget_amd64_shift_rr32(void), gadget_amd64_shift_rr64(void);
                gen(state, (unsigned long) (size == 8 ? gadget_amd64_shift_rr8 : size == 16 ? gadget_amd64_shift_rr16
                        : size == 32 ? gadget_amd64_shift_rr32 : gadget_amd64_shift_rr64));
                gen(state, sp);
            } else {
                unsigned op = (insn.opcode == 0xc6 || insn.opcode == 0xc7) ? 9 : group;
                unsigned long rp = op | ((unsigned long) slot << 4) | (is_high ? (1ul << 8) : 0ul);
                extern void gadget_amd64_alu_ri8(void), gadget_amd64_alu_ri16(void),
                        gadget_amd64_alu_ri32(void), gadget_amd64_alu_ri64(void);
                gen(state, (unsigned long) (size == 8 ? gadget_amd64_alu_ri8 : size == 16 ? gadget_amd64_alu_ri16
                        : size == 32 ? gadget_amd64_alu_ri32 : gadget_amd64_alu_ri64));
                gen(state, rp);
                gen(state, value);
            }
            amd64_jit_debug("reg-imm ip=%llx opcode=%02x group=%u size=%u next=%llx",
                    (unsigned long long) insn.start_ip, insn.opcode, group, size,
                    (unsigned long long) next_ip);
            gen_amd64_defer_rip(state, next_ip);
            return true;
        }
#endif
    }
