// Part of emu/amd64_interp.c, which #includes it here:
// amd64_step_to_interrupt's arms for the rest of the one-byte map, #included in
// its switch. Not compiled on its own: kept in amd64_interp.c's translation
// unit, whose static helpers inline into the interpreter's hot path.

    case 0xd8:
    case 0xd9:
    case 0xda:
    case 0xdb:
    case 0xdc:
    case 0xdd:
    case 0xde:
    case 0xdf:
        return amd64_handle_x87(cpu, tlb, saved_rip, rex, seg_prefix, opcode);
    case 0x00:
    case 0x01:
    case 0x02:
    case 0x08:
    case 0x10:
    case 0x11:
    case 0x12:
    case 0x18:
    case 0x19:
    case 0x1a:
    case 0x20:
    case 0x21:
    case 0x22:
    case 0x09:
    case 0x0a:
    case 0x0b:
    case 0x03:
    case 0x13:
    case 0x1b:
    case 0x23:
    case 0x28:
    case 0x2a:
    case 0x2b:
    case 0x29:
    case 0x30:
    case 0x31:
    case 0x32:
    case 0x33:
    case 0x39:
    case 0x3b:
    case 0x85:
    case 0x86:
    case 0x87:
    case 0x88:
    case 0x89:
    case 0x8a:
    case 0x8b:
    case 0x8d:
    case 0x63:
    case 0x69:
    case 0x6b: {
        struct amd64_modrm modrm;
        qword_t lhs, rhs, result;
        if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
            cpu->amd64_rip = saved_rip;
            cpu->segfault_addr = saved_rip;
            return INT_GPF;
        }
        // LOCK <alu> [mem], reg -- the 00/08/10/18/20/28/30 byte forms and
        // their 01/09/... word forms, which are the only ones in this switch
        // that both write memory and accept a LOCK prefix. Handled here rather
        // than in each case below because the atomic form is one operation,
        // not the read/compute/write pair the unlocked cases are.
        //
        // These used to fall through to the plain cases and lose updates
        // outright: unlike xadd/cmpxchg/inc/dec nothing here ever took
        // atomic_l_lock, so `lock addl %reg, (mem)` dropped 3876 of 200000
        // increments across four guest threads. (LOCK with a register
        // destination, and on the reg-destination 02/03/... directions, is #UD
        // on hardware; the JIT rejects it and the unlocked path below is
        // reached only without the prefix.)
        if (lock_prefix && !modrm.is_reg &&
                (opcode & 7) <= 1 && opcode < 0x38) {
            unsigned alu_size = (opcode & 1) == 0 ? 8 : op_size;
            unsigned alu_op = (opcode >> 3) & 7;
            qword_t addr = amd64_effective_addr(cpu, &modrm, seg_prefix);
            rhs = alu_size == 8
                ? amd64_reg_get_encoded8(cpu, modrm.reg, modrm.rex_present)
                : amd64_reg_get(cpu, modrm.reg, alu_size);
            if (!amd64_locked_alu(cpu, tlb, addr, alu_size, alu_op, rhs))
                goto amd64_gpf_restore;
            break;
        }
        switch (opcode) {
        case 0x00:
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 8, &lhs))
                goto amd64_gpf_restore;
            rhs = amd64_reg_get_encoded8(cpu, modrm.reg, modrm.rex_present);
            result = amd64_trunc(lhs + rhs, 8);
            if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, 8, result))
                goto amd64_gpf_restore;
            amd64_set_add_flags(cpu, lhs, rhs, result, 8);
            break;
        case 0x01:
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, op_size, &lhs))
                goto amd64_gpf_restore;
            rhs = amd64_reg_get(cpu, modrm.reg, op_size);
            result = amd64_trunc(lhs + rhs, op_size);
            if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, op_size, result))
                goto amd64_gpf_restore;
            amd64_set_add_flags(cpu, lhs, rhs, result, op_size);
            break;
        case 0x02:
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 8, &rhs))
                goto amd64_gpf_restore;
            lhs = amd64_reg_get_encoded8(cpu, modrm.reg, modrm.rex_present);
            result = amd64_trunc(lhs + rhs, 8);
            amd64_reg_set_encoded8(cpu, modrm.reg, modrm.rex_present, result);
            amd64_set_add_flags(cpu, lhs, rhs, result, 8);
            break;
        case 0x08:
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 8, &lhs))
                goto amd64_gpf_restore;
            rhs = amd64_reg_get_encoded8(cpu, modrm.reg, modrm.rex_present);
            result = amd64_trunc(lhs | rhs, 8);
            if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, 8, result))
                goto amd64_gpf_restore;
            amd64_set_logic_flags(cpu, result, 8);
            break;
        case 0x10: {
            unsigned carry_in = cpu->cf;
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 8, &lhs))
                goto amd64_gpf_restore;
            rhs = amd64_reg_get_encoded8(cpu, modrm.reg, modrm.rex_present);
            result = amd64_trunc(lhs + rhs + carry_in, 8);
            if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, 8, result))
                goto amd64_gpf_restore;
            amd64_set_adc_flags(cpu, lhs, rhs, carry_in, result, 8);
            break;
        }
        case 0x11: {
            unsigned carry_in = cpu->cf;
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, op_size, &lhs))
                goto amd64_gpf_restore;
            rhs = amd64_reg_get(cpu, modrm.reg, op_size);
            result = amd64_trunc(lhs + rhs + carry_in, op_size);
            if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, op_size, result))
                goto amd64_gpf_restore;
            amd64_set_adc_flags(cpu, lhs, rhs, carry_in, result, op_size);
            break;
        }
        case 0x12: {
            unsigned carry_in = cpu->cf;
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 8, &rhs))
                goto amd64_gpf_restore;
            lhs = amd64_reg_get_encoded8(cpu, modrm.reg, modrm.rex_present);
            result = amd64_trunc(lhs + rhs + carry_in, 8);
            amd64_reg_set_encoded8(cpu, modrm.reg, modrm.rex_present, result);
            amd64_set_adc_flags(cpu, lhs, rhs, carry_in, result, 8);
            break;
        }
        case 0x18: {
            unsigned carry_in = cpu->cf;
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 8, &lhs))
                goto amd64_gpf_restore;
            rhs = amd64_reg_get_encoded8(cpu, modrm.reg, modrm.rex_present);
            result = amd64_trunc(lhs - rhs - carry_in, 8);
            if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, 8, result))
                goto amd64_gpf_restore;
            amd64_set_sbb_flags(cpu, lhs, rhs, carry_in, result, 8);
            break;
        }
        case 0x19: {
            unsigned carry_in = cpu->cf;
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, op_size, &lhs))
                goto amd64_gpf_restore;
            rhs = amd64_reg_get(cpu, modrm.reg, op_size);
            result = amd64_trunc(lhs - rhs - carry_in, op_size);
            if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, op_size, result))
                goto amd64_gpf_restore;
            amd64_set_sbb_flags(cpu, lhs, rhs, carry_in, result, op_size);
            break;
        }
        case 0x1a: {
            unsigned carry_in = cpu->cf;
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 8, &rhs))
                goto amd64_gpf_restore;
            lhs = amd64_reg_get_encoded8(cpu, modrm.reg, modrm.rex_present);
            result = amd64_trunc(lhs - rhs - carry_in, 8);
            amd64_reg_set_encoded8(cpu, modrm.reg, modrm.rex_present, result);
            amd64_set_sbb_flags(cpu, lhs, rhs, carry_in, result, 8);
            break;
        }
        case 0x20:
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 8, &lhs))
                goto amd64_gpf_restore;
            rhs = amd64_reg_get_encoded8(cpu, modrm.reg, modrm.rex_present);
            result = amd64_trunc(lhs & rhs, 8);
            if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, 8, result))
                goto amd64_gpf_restore;
            amd64_set_logic_flags(cpu, result, 8);
            break;
        case 0x21:
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, op_size, &lhs))
                goto amd64_gpf_restore;
            rhs = amd64_reg_get(cpu, modrm.reg, op_size);
            result = amd64_trunc(lhs & rhs, op_size);
            if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, op_size, result))
                goto amd64_gpf_restore;
            amd64_set_logic_flags(cpu, result, op_size);
            break;
        case 0x22:
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 8, &rhs))
                goto amd64_gpf_restore;
            lhs = amd64_reg_get_encoded8(cpu, modrm.reg, modrm.rex_present);
            result = amd64_trunc(lhs & rhs, 8);
            amd64_reg_set_encoded8(cpu, modrm.reg, modrm.rex_present, result);
            amd64_set_logic_flags(cpu, result, 8);
            break;
        case 0x09:
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, op_size, &lhs))
                goto amd64_gpf_restore;
            rhs = amd64_reg_get(cpu, modrm.reg, op_size);
            result = amd64_trunc(lhs | rhs, op_size);
            if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, op_size, result))
                goto amd64_gpf_restore;
            amd64_set_logic_flags(cpu, result, op_size);
            break;
        case 0x0a:
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 8, &rhs))
                goto amd64_gpf_restore;
            lhs = amd64_reg_get_encoded8(cpu, modrm.reg, modrm.rex_present);
            result = amd64_trunc(lhs | rhs, 8);
            amd64_reg_set_encoded8(cpu, modrm.reg, modrm.rex_present, result);
            amd64_set_logic_flags(cpu, result, 8);
            break;
        case 0x0b:
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, op_size, &rhs))
                goto amd64_gpf_restore;
            lhs = amd64_reg_get(cpu, modrm.reg, op_size);
            result = amd64_trunc(lhs | rhs, op_size);
            amd64_reg_set(cpu, modrm.reg, op_size, result);
            amd64_set_logic_flags(cpu, result, op_size);
            break;
        case 0x03:
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, op_size, &rhs))
                goto amd64_gpf_restore;
            lhs = amd64_reg_get(cpu, modrm.reg, op_size);
            result = amd64_trunc(lhs + rhs, op_size);
            amd64_reg_set(cpu, modrm.reg, op_size, result);
            amd64_set_add_flags(cpu, lhs, rhs, result, op_size);
            break;
        case 0x13: {
            unsigned carry_in = cpu->cf;
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, op_size, &rhs))
                goto amd64_gpf_restore;
            lhs = amd64_reg_get(cpu, modrm.reg, op_size);
            result = amd64_trunc(lhs + rhs + carry_in, op_size);
            amd64_reg_set(cpu, modrm.reg, op_size, result);
            amd64_set_adc_flags(cpu, lhs, rhs, carry_in, result, op_size);
            break;
        }
        case 0x1b: {
            unsigned carry_in = cpu->cf;
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, op_size, &rhs))
                goto amd64_gpf_restore;
            lhs = amd64_reg_get(cpu, modrm.reg, op_size);
            result = amd64_trunc(lhs - rhs - carry_in, op_size);
            amd64_reg_set(cpu, modrm.reg, op_size, result);
            amd64_set_sbb_flags(cpu, lhs, rhs, carry_in, result, op_size);
            break;
        }
        case 0x23:
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, op_size, &rhs))
                goto amd64_gpf_restore;
            lhs = amd64_reg_get(cpu, modrm.reg, op_size);
            result = amd64_trunc(lhs & rhs, op_size);
            amd64_reg_set(cpu, modrm.reg, op_size, result);
            amd64_set_logic_flags(cpu, result, op_size);
            break;
        case 0x28:
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 8, &lhs))
                goto amd64_gpf_restore;
            rhs = amd64_reg_get_encoded8(cpu, modrm.reg, modrm.rex_present);
            result = amd64_trunc(lhs - rhs, 8);
            if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, 8, result))
                goto amd64_gpf_restore;
            amd64_set_sub_flags(cpu, lhs, rhs, result, 8);
            break;
        case 0x2b:
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, op_size, &rhs))
                goto amd64_gpf_restore;
            lhs = amd64_reg_get(cpu, modrm.reg, op_size);
            result = amd64_trunc(lhs - rhs, op_size);
            amd64_reg_set(cpu, modrm.reg, op_size, result);
            amd64_set_sub_flags(cpu, lhs, rhs, result, op_size);
            break;
        case 0x29:
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, op_size, &lhs))
                goto amd64_gpf_restore;
            rhs = amd64_reg_get(cpu, modrm.reg, op_size);
            result = amd64_trunc(lhs - rhs, op_size);
            if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, op_size, result))
                goto amd64_gpf_restore;
            amd64_set_sub_flags(cpu, lhs, rhs, result, op_size);
            break;
        case 0x2a:
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 8, &rhs))
                goto amd64_gpf_restore;
            lhs = amd64_reg_get_encoded8(cpu, modrm.reg, modrm.rex_present);
            result = amd64_trunc(lhs - rhs, 8);
            amd64_reg_set_encoded8(cpu, modrm.reg, modrm.rex_present, result);
            amd64_set_sub_flags(cpu, lhs, rhs, result, 8);
            break;
        case 0x30:
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 8, &lhs))
                goto amd64_gpf_restore;
            rhs = amd64_reg_get_encoded8(cpu, modrm.reg, modrm.rex_present);
            result = amd64_trunc(lhs ^ rhs, 8);
            if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, 8, result))
                goto amd64_gpf_restore;
            amd64_set_logic_flags(cpu, result, 8);
            break;
        case 0x31:
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, op_size, &lhs))
                goto amd64_gpf_restore;
            rhs = amd64_reg_get(cpu, modrm.reg, op_size);
            result = amd64_trunc(lhs ^ rhs, op_size);
            if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, op_size, result))
                goto amd64_gpf_restore;
            amd64_set_logic_flags(cpu, result, op_size);
            break;
        case 0x32:
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 8, &rhs))
                goto amd64_gpf_restore;
            lhs = amd64_reg_get_encoded8(cpu, modrm.reg, modrm.rex_present);
            result = amd64_trunc(lhs ^ rhs, 8);
            amd64_reg_set_encoded8(cpu, modrm.reg, modrm.rex_present, result);
            amd64_set_logic_flags(cpu, result, 8);
            break;
        case 0x33:
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, op_size, &rhs))
                goto amd64_gpf_restore;
            lhs = amd64_reg_get(cpu, modrm.reg, op_size);
            result = amd64_trunc(lhs ^ rhs, op_size);
            amd64_reg_set(cpu, modrm.reg, op_size, result);
            amd64_set_logic_flags(cpu, result, op_size);
            break;
        case 0x39:
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, op_size, &lhs))
                goto amd64_gpf_restore;
            rhs = amd64_reg_get(cpu, modrm.reg, op_size);
            result = amd64_trunc(lhs - rhs, op_size);
            amd64_set_sub_flags(cpu, lhs, rhs, result, op_size);
            if (!modrm.is_reg) {
                qword_t addr = amd64_effective_addr(cpu, &modrm, seg_prefix);
                amd64_trace_cc1_cmp_probe(cpu, saved_rip, addr, lhs, rhs, result, op_size);
            }
            break;
        case 0x3b:
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, op_size, &rhs))
                goto amd64_gpf_restore;
            lhs = amd64_reg_get(cpu, modrm.reg, op_size);
            result = amd64_trunc(lhs - rhs, op_size);
            amd64_set_sub_flags(cpu, lhs, rhs, result, op_size);
            break;
        case 0x85:
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, op_size, &lhs))
                goto amd64_gpf_restore;
            rhs = amd64_reg_get(cpu, modrm.reg, op_size);
            amd64_set_logic_flags(cpu, lhs & rhs, op_size);
            break;
        case 0x86:
        case 0x87: {
            unsigned xchg_size = opcode == 0x86 ? 8 : op_size;
            rhs = opcode == 0x86 ? amd64_reg_get_encoded8(cpu, modrm.reg, modrm.rex_present)
                                 : amd64_reg_get(cpu, modrm.reg, xchg_size);
            if (!modrm.is_reg) {
                // XCHG with a memory operand is atomic whether or not a LOCK
                // prefix is present -- it is the store half of every spinlock.
                qword_t addr = amd64_effective_addr(cpu, &modrm, seg_prefix);
                if (!amd64_locked_xchg(cpu, tlb, addr, xchg_size, rhs, &lhs))
                    goto amd64_gpf_restore;
            } else {
                if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, xchg_size, &lhs))
                    goto amd64_gpf_restore;
                if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, xchg_size, rhs))
                    goto amd64_gpf_restore;
            }
            if (opcode == 0x86)
                amd64_reg_set_encoded8(cpu, modrm.reg, modrm.rex_present, lhs);
            else
                amd64_reg_set(cpu, modrm.reg, xchg_size, lhs);
            break;
        }
        case 0x88:
            rhs = amd64_reg_get_encoded8(cpu, modrm.reg, modrm.rex_present);
            if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, 8, rhs))
                goto amd64_gpf_restore;
            break;
        case 0x89:
            rhs = amd64_reg_get(cpu, modrm.reg, op_size);
            if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, op_size, rhs))
                goto amd64_gpf_restore;
            if (!modrm.is_reg && op_size == 64)
                amd64_trace_qword_store(cpu, saved_rip, opcode,
                        amd64_effective_addr(cpu, &modrm, seg_prefix), rhs);
            break;
        case 0x8a:
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 8, &rhs))
                goto amd64_gpf_restore;
            amd64_reg_set_encoded8(cpu, modrm.reg, modrm.rex_present, rhs);
            break;
        case 0x8b:
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, op_size, &rhs))
                goto amd64_gpf_restore;
            if (!modrm.is_reg && op_size == 64)
                amd64_trace_cc1_slot_probe(cpu, saved_rip, amd64_effective_addr(cpu, &modrm, seg_prefix), rhs);
            amd64_reg_set(cpu, modrm.reg, op_size, rhs);
            break;
        case 0x8d:
            if (modrm.is_reg)
                return INT_UNDEFINED;
            // The effective address alone: a segment override adds no base.
            amd64_reg_set(cpu, modrm.reg, op_size,
                    amd64_effective_addr(cpu, &modrm, AMD64_SEG_NONE));
            break;
        case 0x63:
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, rex.w ? 32 : op_size, &rhs))
                goto amd64_gpf_restore;
            amd64_reg_set(cpu, modrm.reg, op_size,
                    (qword_t) amd64_sign_extend(rhs, rex.w ? 32 : op_size));
            break;
        case 0x69:
        case 0x6b: {
            sqword_t src_signed;
            sqword_t imm_signed;
            // Fetch the immediate before touching the r/m operand: a
            // RIP-relative operand resolves against the END of the
            // instruction, and the fetch cursor only reaches it once the
            // immediate has been consumed.
            if (opcode == 0x69) {
                if (op_size == 16) {
                    int16_t imm16;
                    if (!amd64_fetch(cpu, tlb, &imm16, sizeof(imm16))) {
                        cpu->amd64_rip = saved_rip;
                        cpu->segfault_addr = saved_rip;
                        return INT_GPF;
                    }
                    imm_signed = imm16;
                } else {
                    int32_t imm32;
                    if (!amd64_fetch(cpu, tlb, &imm32, sizeof(imm32))) {
                        cpu->amd64_rip = saved_rip;
                        cpu->segfault_addr = saved_rip;
                        return INT_GPF;
                    }
                    imm_signed = imm32;
                }
            } else {
                int8_t imm8;
                if (!amd64_fetch(cpu, tlb, &imm8, sizeof(imm8))) {
                    cpu->amd64_rip = saved_rip;
                    cpu->segfault_addr = saved_rip;
                    return INT_GPF;
                }
                imm_signed = imm8;
            }
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, op_size, &rhs))
                goto amd64_gpf_restore;
            src_signed = amd64_sign_extend(rhs, op_size);
            if (op_size == 64) {
                __int128_t full = (__int128_t) src_signed * (__int128_t) imm_signed;
                result = (qword_t) full;
                amd64_reg_set(cpu, modrm.reg, op_size, result);
                amd64_set_mul_flags(cpu, full != (__int128_t) (sqword_t) (uint64_t) result);
            } else {
                int64_t full = (int64_t) src_signed * (int64_t) imm_signed;
                result = amd64_trunc((qword_t) full, op_size);
                amd64_reg_set(cpu, modrm.reg, op_size, result);
                amd64_set_mul_flags(cpu, full != (int64_t) amd64_sign_extend(result, op_size));
            }
            break;
        }
        }
        break;
    }
    case 0x50 ... 0x57: {
        unsigned reg = (opcode - 0x50) | (rex.b ? 8 : 0);
        unsigned push_size = operand_size_prefix ? 16 : 64;
        qword_t value = amd64_reg_get(cpu, reg, push_size);
        if (!amd64_push_size(cpu, tlb, push_size, value))
            goto amd64_gpf_restore;
        break;
    }
    case 0x58 ... 0x5f: {
        unsigned reg = (opcode - 0x58) | (rex.b ? 8 : 0);
        unsigned pop_size = operand_size_prefix ? 16 : 64;
        qword_t value;
        if (!amd64_pop_size(cpu, tlb, pop_size, &value))
            goto amd64_gpf_restore;
        amd64_reg_set(cpu, reg, pop_size, value);
        break;
    }
    case 0x9c: {
        unsigned push_size = operand_size_prefix ? 16 : 64;
        collapse_flags(cpu);
        if (!amd64_push_size(cpu, tlb, push_size, cpu->eflags))
            goto amd64_gpf_restore;
        break;
    }
    case 0x9d: {
        unsigned pop_size = operand_size_prefix ? 16 : 64;
        qword_t value;
        if (!amd64_pop_size(cpu, tlb, pop_size, &value))
            goto amd64_gpf_restore;
        amd64_popf_apply(cpu, value, pop_size);
        break;
    }
    case 0x9e: { // sahf: SF,ZF,AF,PF,CF <- AH; OF and the rest preserved.
        byte_t ah = (cpu->amd64_regs[amd64_rax] >> 8) & 0xff;
        cpu->cf = ah & 1;
        cpu->pf = (ah >> 2) & 1;
        cpu->af = (ah >> 4) & 1;
        cpu->zf = (ah >> 6) & 1;
        cpu->sf = (ah >> 7) & 1;
        cpu->zf_res = cpu->sf_res = cpu->pf_res = cpu->af_ops = 0;
        break;
    }
    case 0x9f: { // lahf: AH <- SF:ZF:0:AF:0:PF:1:CF (the low byte of EFLAGS).
        byte_t ah = (SF << 7) | (ZF << 6) | (AF << 4) | (PF << 2) | (1 << 1) | (CF << 0);
        cpu->amd64_regs[amd64_rax] =
            (cpu->amd64_regs[amd64_rax] & ~0xff00ULL) | ((qword_t) ah << 8);
        break;
    }
    case 0x8c:
    case 0x8e: {
        int intr = amd64_sreg_op(cpu, tlb, opcode, false, rex, operand_size_prefix,
                seg_prefix, lock_prefix, saved_rip);
        if (intr != INT_NONE)
            return intr;
        break;
    }
    case 0xcf: {
        int intr = amd64_iret_op(cpu, tlb, rex, operand_size_prefix, lock_prefix,
                saved_rip);
        if (intr != INT_NONE)
            return intr;
        break;
    }
    case 0x8f: {
        struct amd64_modrm modrm;
        qword_t value;
        unsigned pop_size = operand_size_prefix ? 16 : 64;
        if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
            cpu->amd64_rip = saved_rip;
            cpu->segfault_addr = saved_rip;
            return INT_GPF;
        }
        if (modrm.reg != 0)
            return INT_UNDEFINED;
        // As the POP r/m gadget does (#487, math.S amd64_pop_rm_mem): amd64_pop_size() commits
        // the RSP advance on a successful read, before the destination write
        // below is attempted. If that write then faults, restore RSP here too
        // -- otherwise the re-executed instruction pops from the wrong (already
        // advanced) stack slot instead of retrying the original one.
        {
            qword_t rsp_before_pop = cpu->amd64_regs[amd64_rsp];
            if (!amd64_pop_size(cpu, tlb, pop_size, &value))
                goto amd64_gpf_restore;
            if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, pop_size, value)) {
                cpu->amd64_regs[amd64_rsp] = rsp_before_pop;
                goto amd64_gpf_restore;
            }
        }
        break;
    }
    case 0x68: {
        unsigned push_size = operand_size_prefix ? 16 : 64;
        qword_t value;
        if (push_size == 16) {
            uint16_t imm16;
            if (!amd64_fetch(cpu, tlb, &imm16, sizeof(imm16))) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            value = imm16;
        } else {
            int32_t imm32;
            if (!amd64_fetch(cpu, tlb, &imm32, sizeof(imm32))) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            value = (qword_t) (sqword_t) imm32;
        }
        if (!amd64_push_size(cpu, tlb, push_size, value))
            goto amd64_gpf_restore;
        break;
    }
    case 0x6a: {
        unsigned push_size = operand_size_prefix ? 16 : 64;
        int8_t imm8;
        if (!amd64_fetch(cpu, tlb, &imm8, sizeof(imm8))) {
            cpu->amd64_rip = saved_rip;
            cpu->segfault_addr = saved_rip;
            return INT_GPF;
        }
        if (!amd64_push_size(cpu, tlb, push_size, (qword_t) amd64_sign_extend((uint8_t) imm8, 8)))
            goto amd64_gpf_restore;
        break;
    }
    case 0x84: {
        struct amd64_modrm modrm;
        qword_t lhs, rhs;
        if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
            cpu->amd64_rip = saved_rip;
            cpu->segfault_addr = saved_rip;
            return INT_GPF;
        }
        if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 8, &lhs))
            goto amd64_gpf_restore;
        rhs = amd64_reg_get_encoded8(cpu, modrm.reg, modrm.rex_present);
        amd64_set_logic_flags(cpu, lhs & rhs, 8);
        break;
    }
    case 0x38:
    case 0x3a: {
        struct amd64_modrm modrm;
        qword_t lhs, rhs;
        if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
            cpu->amd64_rip = saved_rip;
            cpu->segfault_addr = saved_rip;
            return INT_GPF;
        }
        if (opcode == 0x38) {
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 8, &lhs))
                goto amd64_gpf_restore;
            rhs = amd64_reg_get_encoded8(cpu, modrm.reg, modrm.rex_present);
        } else {
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 8, &rhs))
                goto amd64_gpf_restore;
            lhs = amd64_reg_get_encoded8(cpu, modrm.reg, modrm.rex_present);
        }
        amd64_set_sub_flags(cpu, lhs, rhs, amd64_trunc(lhs - rhs, 8), 8);
        break;
    }
    case 0xf6:
    case 0xf7: {
        struct amd64_modrm modrm;
        unsigned size = opcode == 0xf6 ? 8 : op_size;
        int result;
        if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
            cpu->amd64_rip = saved_rip;
            cpu->segfault_addr = saved_rip;
            return INT_GPF;
        }
        if (modrm.reg == 0) {
            qword_t lhs, rhs;
            if (opcode == 0xf6) {
                uint8_t imm8;
                if (!amd64_fetch(cpu, tlb, &imm8, sizeof(imm8))) {
                    cpu->amd64_rip = saved_rip;
                    cpu->segfault_addr = saved_rip;
                    return INT_GPF;
                }
                rhs = imm8;
            } else {
                if (size == 16) {
                    uint16_t imm16;
                    if (!amd64_fetch(cpu, tlb, &imm16, sizeof(imm16))) {
                        cpu->amd64_rip = saved_rip;
                        cpu->segfault_addr = saved_rip;
                        return INT_GPF;
                    }
                    rhs = imm16;
                } else {
                    int32_t imm32;
                    if (!amd64_fetch(cpu, tlb, &imm32, sizeof(imm32))) {
                        cpu->amd64_rip = saved_rip;
                        cpu->segfault_addr = saved_rip;
                        return INT_GPF;
                    }
                    rhs = rex.w ? (qword_t) (sqword_t) imm32 : (uint32_t) imm32;
                }
            }
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, size, &lhs))
                goto amd64_gpf_restore;
            amd64_set_logic_flags(cpu, lhs & rhs, size);
            break;
        }
        // LOCK NOT (/2) / LOCK NEG (/3) on memory: the only two group-3
        // members that write their operand, and so the only ones a LOCK
        // prefix is legal on. Nothing here was ever atomic.
        if (lock_prefix && !modrm.is_reg &&
                (modrm.reg == 2 || modrm.reg == 3)) {
            qword_t addr = amd64_effective_addr(cpu, &modrm, seg_prefix);
            qword_t old_val, new_val;
            if (!amd64_locked_negnot(cpu, tlb, addr, size, modrm.reg == 3,
                        &old_val, &new_val))
                goto amd64_gpf_restore;
            if (modrm.reg == 3)
                amd64_set_sub_flags(cpu, 0, old_val, new_val, size);
            break;
        }
        // A LOCK prefix that reached here has a register destination, or names
        // a group member that cannot take one. Real hardware raises #UD for
        // both -- measured, with a probe that executes a hand-assembled
        // `f0 f7 d0` and reports the signal: `lock not %eax`, `lock neg %eax`
        // and `lock inc %eax` all SIGILL on an x86_64 host. This engine used to
        // ignore the prefix and execute the operation non-atomically, which is
        // a state no real CPU produces and which disagrees with the JIT (its
        // F6/F7 arms raise #UD), so the two engines would answer differently
        // for the same bytes.
        if (lock_prefix)
            return INT_UNDEFINED;
        result = amd64_grp3_muldiv(cpu, tlb, &modrm, seg_prefix, size);
        if (result == INT_PF)
            goto amd64_gpf_restore;
        if (result != INT_NONE)
            return result;
        break;
    }
    case 0x70 ... 0x7f: {
        int8_t rel8;
        if (!amd64_fetch(cpu, tlb, &rel8, sizeof(rel8))) {
            cpu->amd64_rip = saved_rip;
            cpu->segfault_addr = saved_rip;
            return INT_GPF;
        }
        bool taken = amd64_cond_eval(cpu, opcode & 0xf);
        if (amd64_as_alu_stderr_enabled() &&
                current != NULL &&
                current->abi == GUEST_ABI_AMD64 &&
                strcmp(current->comm, "as") == 0) {
            fprintf(stderr,
                    "amd64 as jcc8: rip=%#llx cc=%u taken=%u target=%#llx cf=%u zf=%u sf=%u of=%u pf=%u af=%u\n",
                    (unsigned long long) saved_rip,
                    opcode & 0xf,
                    taken,
                    (unsigned long long) (cpu->amd64_rip + rel8),
                    cpu->cf, cpu->zf, cpu->sf, cpu->of, cpu->pf, cpu->af);
        }
        amd64_trace_cc1_va_list_branch_probe(cpu, saved_rip, taken, cpu->amd64_rip + rel8, "jcc");
        if (taken) {
            qword_t target = cpu->amd64_rip + rel8;
            int target_interrupt = amd64_validate_transfer_target(cpu, tlb, saved_rip, target, "jcc");
            if (target_interrupt != INT_NONE)
                return target_interrupt;
            cpu->amd64_rip = target;
        }
        break;
    }
    case 0x80:
    case 0xc0:
    case 0x81:
    case 0x83:
    case 0xc1:
    case 0xc6:
    case 0xc7: {
        struct amd64_modrm modrm;
        qword_t lhs, rhs, result;
        unsigned rm_size = (opcode == 0x80 || opcode == 0xc0) ? 8 : op_size;
        if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
            cpu->amd64_rip = saved_rip;
            cpu->segfault_addr = saved_rip;
            return INT_GPF;
        }
        if ((opcode == 0xc6 || opcode == 0xc7) && modrm.reg != 0)
            return INT_UNDEFINED;
        if (opcode == 0xc6) {
            uint8_t imm8;
            if (!amd64_fetch(cpu, tlb, &imm8, sizeof(imm8))) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, 8, imm8))
                goto amd64_gpf_restore;
            break;
        }
        if (opcode == 0xc0 || opcode == 0xc1) {
            uint8_t imm8;
            unsigned count, effective_count;
            if (!amd64_fetch(cpu, tlb, &imm8, sizeof(imm8))) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            count = imm8 & (rm_size == 64 ? 0x3f : 0x1f);
            if (modrm.reg == 6) // SAL, the other encoding of SHL
                modrm.reg = 4;
            effective_count = (modrm.reg == 0 || modrm.reg == 1) ? count :
                ((modrm.reg == 2 || modrm.reg == 3) ? amd64_rotate_carry_count(rm_size, count) : count);
            if (effective_count == 0) {
                amd64_shift_by_zero(cpu, &modrm, rm_size);
                break;
            }
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, rm_size, &lhs))
                goto amd64_gpf_restore;
            switch (modrm.reg) {
            case 0:
            case 1:
                result = amd64_rotate_value(lhs, rm_size, count, modrm.reg);
                break;
            case 2:
            case 3:
                result = amd64_rotate_carry_value(cpu, lhs, rm_size, count, modrm.reg);
                break;
            case 4:
                result = amd64_trunc(lhs << count, rm_size);
                break;
            case 5:
                result = amd64_trunc(amd64_trunc(lhs, rm_size) >> count, rm_size);
                break;
            case 7:
                result = amd64_trunc((qword_t) (amd64_sign_extend(lhs, rm_size) >> count), rm_size);
                break;
            default:
                return INT_UNDEFINED;
            }
            if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, rm_size, result))
                goto amd64_gpf_restore;
            if (modrm.reg == 0 || modrm.reg == 1)
                amd64_set_rotate_flags(cpu, result, rm_size, count, modrm.reg);
            else if (modrm.reg != 2 && modrm.reg != 3)
                amd64_set_shift_flags(cpu, lhs, result, rm_size, count, modrm.reg);
            break;
        }
        if (opcode == 0x80) {
            uint8_t imm8;
            if (!amd64_fetch(cpu, tlb, &imm8, sizeof(imm8))) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            rhs = imm8;
        } else if (opcode == 0x83) {
            int8_t imm8;
            if (!amd64_fetch(cpu, tlb, &imm8, sizeof(imm8))) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            rhs = (qword_t) amd64_sign_extend((uint8_t) imm8, 8);
        } else if (op_size == 16 && (opcode == 0x81 || opcode == 0xc7)) {
            uint16_t imm16;
            if (!amd64_fetch(cpu, tlb, &imm16, sizeof(imm16))) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            rhs = imm16;
        } else {
            int32_t imm32;
            if (!amd64_fetch(cpu, tlb, &imm32, sizeof(imm32))) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            rhs = opcode == 0xc7 && !rex.w ? (uint32_t) imm32 : (qword_t) (sqword_t) imm32;
        }
        if (opcode == 0xc6 || opcode == 0xc7) {
            if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, op_size, rhs))
                goto amd64_gpf_restore;
            if (!modrm.is_reg && op_size == 64)
                amd64_trace_qword_store(cpu, saved_rip, opcode,
                        amd64_effective_addr(cpu, &modrm, seg_prefix), rhs);
            break;
        }

        // LOCK <alu> [mem], imm. Neither the lock prefix nor any atomicity
        // was ever honoured here. /7 is CMP, which writes nothing and cannot
        // be locked.
        if (lock_prefix && !modrm.is_reg &&
                (opcode == 0x80 || opcode == 0x81 || opcode == 0x83) &&
                modrm.reg != 7) {
            qword_t addr = amd64_effective_addr(cpu, &modrm, seg_prefix);
            if (!amd64_locked_alu(cpu, tlb, addr, rm_size, modrm.reg, rhs))
                goto amd64_gpf_restore;
            break;
        }

        if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, rm_size, &lhs))
            goto amd64_gpf_restore;

        bool trace_as_alu = amd64_as_alu_stderr_enabled() &&
            current != NULL &&
            current->abi == GUEST_ABI_AMD64 &&
            strcmp(current->comm, "as") == 0 &&
            (opcode == 0x81 || opcode == 0x83) &&
            modrm.is_reg &&
            rm_size == 32;
        if (trace_as_alu) {
            uint8_t insn_bytes[8] = {};
            bool have_insn_bytes = amd64_trace_read_guest(saved_rip, insn_bytes, sizeof(insn_bytes));
            fprintf(stderr,
                    "amd64 as alu: pre rip=%#llx subop=%u rm=%u lhs=%#llx rhs=%#llx cf=%u zf=%u sf=%u of=%u pf=%u af=%u%s\n",
                    (unsigned long long) saved_rip,
                    modrm.reg,
                    modrm.rm,
                    (unsigned long long) lhs,
                    (unsigned long long) rhs,
                    cpu->cf, cpu->zf, cpu->sf, cpu->of, cpu->pf, cpu->af,
                    have_insn_bytes ? "" : " bytes=?");
            if (have_insn_bytes) {
                fprintf(stderr,
                        "amd64 as alu: bytes=%02x %02x %02x %02x %02x %02x %02x %02x\n",
                        insn_bytes[0], insn_bytes[1], insn_bytes[2], insn_bytes[3],
                        insn_bytes[4], insn_bytes[5], insn_bytes[6], insn_bytes[7]);
            }
        }

        switch (modrm.reg) {
        case 0:
            result = amd64_trunc(lhs + rhs, rm_size);
            if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, rm_size, result))
                goto amd64_gpf_restore;
            amd64_set_add_flags(cpu, lhs, rhs, result, rm_size);
            break;
        case 1:
            result = amd64_trunc(lhs | rhs, rm_size);
            if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, rm_size, result))
                goto amd64_gpf_restore;
            amd64_set_logic_flags(cpu, result, rm_size);
            break;
        case 2: {
            unsigned carry_in = cpu->cf;
            result = amd64_trunc(lhs + rhs + carry_in, rm_size);
            if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, rm_size, result))
                goto amd64_gpf_restore;
            amd64_set_adc_flags(cpu, lhs, rhs, carry_in, result, rm_size);
            break;
        }
        case 3: {
            unsigned carry_in = cpu->cf;
            result = amd64_trunc(lhs - rhs - carry_in, rm_size);
            if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, rm_size, result))
                goto amd64_gpf_restore;
            amd64_set_sbb_flags(cpu, lhs, rhs, carry_in, result, rm_size);
            break;
        }
        case 4:
            result = amd64_trunc(lhs & rhs, rm_size);
            if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, rm_size, result))
                goto amd64_gpf_restore;
            amd64_set_logic_flags(cpu, result, rm_size);
            break;
        case 5:
            result = amd64_trunc(lhs - rhs, rm_size);
            if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, rm_size, result))
                goto amd64_gpf_restore;
            amd64_set_sub_flags(cpu, lhs, rhs, result, rm_size);
            break;
        case 6:
            result = amd64_trunc(lhs ^ rhs, rm_size);
            if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, rm_size, result))
                goto amd64_gpf_restore;
            amd64_set_logic_flags(cpu, result, rm_size);
            break;
        case 7:
            result = amd64_trunc(lhs - rhs, rm_size);
            amd64_set_sub_flags(cpu, lhs, rhs, result, rm_size);
            break;
        default:
            return INT_UNDEFINED;
        }
        if (trace_as_alu) {
            fprintf(stderr,
                    "amd64 as alu: post rip=%#llx subop=%u rm=%u result=%#llx reg=%#llx cf=%u zf=%u sf=%u of=%u pf=%u af=%u\n",
                    (unsigned long long) saved_rip,
                    modrm.reg,
                    modrm.rm,
                    (unsigned long long) result,
                    (unsigned long long) amd64_reg_get(cpu, modrm.rm, rm_size),
                    cpu->cf, cpu->zf, cpu->sf, cpu->of, cpu->pf, cpu->af);
        }
        break;
    }
    case 0x90 ... 0x97: {
        unsigned reg = (opcode - 0x90) | (rex.b ? 8 : 0);
        if (reg != amd64_rax) {
            qword_t lhs = amd64_reg_get(cpu, amd64_rax, op_size);
            qword_t rhs = amd64_reg_get(cpu, reg, op_size);
            amd64_reg_set(cpu, amd64_rax, op_size, rhs);
            amd64_reg_set(cpu, reg, op_size, lhs);
        }
        break;
    }
    case 0x9b:
        // FWAIT/WAIT: wait for pending x87 exceptions. The emulator raises FPU
        // exceptions synchronously and has none pending here, so it is a no-op.
        // musl's printf double->long-double path (fldl; fwait; fstpt) needs it.
        break;
    case 0x98:
        if (rex.w) {
            amd64_reg_set(cpu, amd64_rax, 64, (qword_t) (sqword_t) (int32_t) amd64_reg_get(cpu, amd64_rax, 32));
        } else if (operand_size_prefix) {
            // cbw: sign-extend AL into AX. Reinterpret the byte as signed first;
            // (int16_t) alone treats 0x80 as +128, not -128.
            amd64_reg_set(cpu, amd64_rax, 16, (word_t) (int16_t) (int8_t) amd64_reg_get(cpu, amd64_rax, 8));
        } else {
            amd64_reg_set(cpu, amd64_rax, 32, (dword_t) (int16_t) amd64_reg_get(cpu, amd64_rax, 16));
        }
        break;
    case 0x99:
        if (rex.w) {
            amd64_reg_set(cpu, amd64_rdx, 64,
                    ((sqword_t) amd64_reg_get(cpu, amd64_rax, 64) < 0) ? ~0ull : 0);
        } else if (operand_size_prefix) {
            amd64_reg_set(cpu, amd64_rdx, 16,
                    ((int16_t) amd64_reg_get(cpu, amd64_rax, 16) < 0) ? 0xffff : 0);
        } else {
            amd64_reg_set(cpu, amd64_rdx, 32,
                    ((int32_t) amd64_reg_get(cpu, amd64_rax, 32) < 0) ? 0xffffffffu : 0);
        }
        break;
    case 0x1f: {
        // Toolchains use 0f 1f /0 for alignment NOPs. Be tolerant if dispatch
        // lands on the second byte and consume the ModRM form here as well.
        struct amd64_modrm modrm;
        if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
            cpu->amd64_rip = saved_rip;
            cpu->segfault_addr = saved_rip;
            return INT_GPF;
        }
        if (modrm.reg != 0)
            return INT_UNDEFINED;
        break;
    }
    case 0x04:
    case 0x05:
    case 0x0c:
    case 0x0d:
    case 0x14:
    case 0x15:
    case 0x1c:
    case 0x1d:
    case 0x24:
    case 0x25:
    case 0x2c:
    case 0x2d:
    case 0x34:
    case 0x35:
    case 0x3c:
    case 0x3d: {
        unsigned size = (opcode & 0x1) == 0 ? 8 : op_size;
        qword_t lhs = amd64_reg_get(cpu, amd64_rax, size);
        qword_t rhs;
        qword_t result;
        unsigned carry_in;
        if (!amd64_fetch_accum_imm(cpu, tlb, size, true, &rhs)) {
            cpu->amd64_rip = saved_rip;
            cpu->segfault_addr = saved_rip;
            return INT_GPF;
        }
        switch (opcode) {
        case 0x04:
        case 0x05:
            result = amd64_trunc(lhs + rhs, size);
            amd64_reg_set(cpu, amd64_rax, size, result);
            amd64_set_add_flags(cpu, lhs, rhs, result, size);
            break;
        case 0x0c:
        case 0x0d:
            result = amd64_trunc(lhs | rhs, size);
            amd64_reg_set(cpu, amd64_rax, size, result);
            amd64_set_logic_flags(cpu, result, size);
            break;
        case 0x14:
        case 0x15:
            carry_in = cpu->cf;
            result = amd64_trunc(lhs + rhs + carry_in, size);
            amd64_reg_set(cpu, amd64_rax, size, result);
            amd64_set_adc_flags(cpu, lhs, rhs, carry_in, result, size);
            break;
        case 0x1c:
        case 0x1d:
            carry_in = cpu->cf;
            result = amd64_trunc(lhs - rhs - carry_in, size);
            amd64_reg_set(cpu, amd64_rax, size, result);
            amd64_set_sbb_flags(cpu, lhs, rhs, carry_in, result, size);
            break;
        case 0x24:
        case 0x25:
            result = amd64_trunc(lhs & rhs, size);
            amd64_reg_set(cpu, amd64_rax, size, result);
            amd64_set_logic_flags(cpu, result, size);
            break;
        case 0x2c:
        case 0x2d:
            result = amd64_trunc(lhs - rhs, size);
            amd64_reg_set(cpu, amd64_rax, size, result);
            amd64_set_sub_flags(cpu, lhs, rhs, result, size);
            break;
        case 0x34:
        case 0x35:
            result = amd64_trunc(lhs ^ rhs, size);
            amd64_reg_set(cpu, amd64_rax, size, result);
            amd64_set_logic_flags(cpu, result, size);
            break;
        case 0x3c:
        case 0x3d:
            result = amd64_trunc(lhs - rhs, size);
            amd64_set_sub_flags(cpu, lhs, rhs, result, size);
            break;
        default:
            return INT_UNDEFINED;
        }
        break;
    }
    case 0xa9: {
        qword_t lhs = amd64_reg_get(cpu, amd64_rax, op_size);
        qword_t rhs;
        if (!amd64_fetch_accum_imm(cpu, tlb, op_size, true, &rhs)) {
            cpu->amd64_rip = saved_rip;
            cpu->segfault_addr = saved_rip;
            return INT_GPF;
        }
        amd64_set_logic_flags(cpu, lhs & rhs, op_size);
        break;
    }
    case 0xa8: {
        uint8_t imm8;
        qword_t lhs = amd64_reg_get(cpu, amd64_rax, 8);
        if (!amd64_fetch(cpu, tlb, &imm8, sizeof(imm8))) {
            cpu->amd64_rip = saved_rip;
            cpu->segfault_addr = saved_rip;
            return INT_GPF;
        }
        amd64_set_logic_flags(cpu, lhs & imm8, 8);
        break;
    }
    case 0xb0 ... 0xb7: {
        unsigned reg = (opcode - 0xb0) | (rex.b ? 8 : 0);
        uint8_t imm8;
        if (!amd64_fetch(cpu, tlb, &imm8, sizeof(imm8))) {
            cpu->amd64_rip = saved_rip;
            cpu->segfault_addr = saved_rip;
            return INT_GPF;
        }
        amd64_reg_set_encoded8(cpu, reg, rex.present, imm8);
        break;
    }
    case 0xb8 ... 0xbf: {
        unsigned reg = (opcode - 0xb8) | (rex.b ? 8 : 0);
        if (rex.w) {
            uint64_t imm64;
            if (!amd64_fetch_u64(cpu, tlb, &imm64)) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            amd64_reg_set(cpu, reg, 64, imm64);
        } else if (operand_size_prefix) {
            uint16_t imm16;
            if (!amd64_fetch(cpu, tlb, &imm16, sizeof(imm16))) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            amd64_reg_set(cpu, reg, 16, imm16);
        } else {
            uint32_t imm32;
            if (!amd64_fetch_u32(cpu, tlb, &imm32)) {
                cpu->amd64_rip = saved_rip;
                cpu->segfault_addr = saved_rip;
                return INT_GPF;
            }
            amd64_reg_set(cpu, reg, 32, imm32);
        }
        break;
    }
    case 0xc2: {
        uint16_t imm16;
        qword_t target;
        if (!amd64_fetch(cpu, tlb, &imm16, sizeof(imm16))) {
            cpu->amd64_rip = saved_rip;
            cpu->segfault_addr = saved_rip;
            return INT_GPF;
        }
        if (!amd64_pop(cpu, tlb, &target))
            goto amd64_gpf_restore;
        qword_t old_rsp = cpu->amd64_regs[amd64_rsp];
        cpu->amd64_regs[amd64_rsp] = old_rsp + imm16;
        amd64_trace_suspicious_rsp_write(cpu, old_rsp, cpu->amd64_regs[amd64_rsp], 64);
        amd64_trace_cc1_xfer_probe(cpu, tlb, saved_rip, target, "ret-imm");
        {
            int target_interrupt = amd64_validate_transfer_target(cpu, tlb, saved_rip, target, "ret");
            if (target_interrupt != INT_NONE)
                return target_interrupt;
        }
        cpu->amd64_rip = target;
        break;
    }
    case 0xc3: {
        qword_t target;
        if (!amd64_pop(cpu, tlb, &target))
            goto amd64_gpf_restore;
        amd64_trace_cc1_xfer_probe(cpu, tlb, saved_rip, target, "ret");
        {
            int target_interrupt = amd64_validate_transfer_target(cpu, tlb, saved_rip, target, "ret");
            if (target_interrupt != INT_NONE)
                return target_interrupt;
        }
        cpu->amd64_rip = target;
        break;
    }
    case 0xc9: {
        unsigned pop_size = operand_size_prefix ? 16 : 64;
        qword_t value;
        qword_t old_rsp = cpu->amd64_regs[amd64_rsp];
        cpu->amd64_regs[amd64_rsp] = cpu->amd64_regs[amd64_rbp];
        amd64_trace_suspicious_rsp_write(cpu, old_rsp, cpu->amd64_regs[amd64_rsp], 64);
        amd64_trace_as_stack(amd64_as_stack_leave, pop_size, old_rsp, cpu->amd64_regs[amd64_rsp],
                cpu->amd64_regs[amd64_rbp]);
        if (!amd64_pop_size(cpu, tlb, pop_size, &value))
            goto amd64_gpf_restore;
        amd64_reg_set(cpu, amd64_rbp, pop_size, value);
        break;
    }
    // int3: the standard x86/x86_64 software breakpoint instruction (what gdb
    // itself plants for every software breakpoint on this architecture, and
    // what its own linux_ptrace_test_ret_to_nx startup self-test executes to
    // probe host ptrace/NX behavior). Missing here entirely -- unlike the
    // shared i386 decoder (emu/decode.h's "case 0xcc: INT(INT_BREAKPOINT)"),
    // which already handles it -- so it fell through to the default
    // unrecognized-opcode path and raised SIGILL instead of SIGTRAP. rip is
    // already past this single opcode byte by this point (same as the other
    // no-operand opcodes above), matching real int3's "trap reports PC after
    // the instruction" semantics; kernel/calls.c's existing INT_BREAKPOINT
    // case delivers SIGTRAP/TRAP_BRKPT_ at current_fault_ip(cpu), which reads
    // amd64_rip for this ABI.
    case 0xcc:
        return INT_BREAKPOINT;
    // int imm8. Linux's 64-bit IDT lets user mode through only the #BP (3)
    // and #OF (4) gates, as traps reported after the instruction; every other
    // vector is #GP with error code vector * 8 + 2 (IDT, EXT clear), reported
    // AT the instruction (camd; tests/manual/x86/gpf_siginfo.c). It was
    // SIGILL for every vector. int $0x80 is left undefined: on a 64-bit
    // kernel it is the 32-bit compat syscall gate, which this engine does
    // not provide.
    case 0xcd: {
        byte_t vector;
        if (!amd64_fetch_u8(cpu, tlb, &vector))
            return INT_PF;
        if (vector == 3)
            return INT_BREAKPOINT;
        if (vector == 4)
            return INT_OVERFLOW;
        if (vector == 0x80)
            return INT_UNDEFINED;
        cpu->amd64_rip = cpu->amd64_current_insn_rip;
        amd64_sync_legacy_regs(cpu);
        return INT_GPF_CODE(vector * 8 + 2);
    }
    case 0xf4:
        return INT_PRIV;
    case 0xf5:
        cpu->cf = !cpu->cf;
        cpu->cf_bit = cpu->cf;
        break;
    case 0xf8:
        cpu->cf = 0;
        cpu->cf_bit = 0;
        break;
    case 0xf9:
        cpu->cf = 1;
        cpu->cf_bit = 1;
        break;
    case 0xfa:
    case 0xfb:
        return INT_PRIV;
    case 0xfc:
        cpu->df = 0;
        cpu->df_offset = 1;
        break;
    case 0xfd:
        cpu->df = 1;
        cpu->df_offset = -1;
        break;
    case 0xd0:
    case 0xd1:
    case 0xd2:
    case 0xd3: {
        struct amd64_modrm modrm;
        qword_t lhs, result;
        unsigned count, effective_count;
        unsigned rm_size = (opcode == 0xd0 || opcode == 0xd2) ? 8 : op_size;
        if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
            cpu->amd64_rip = saved_rip;
            cpu->segfault_addr = saved_rip;
            return INT_GPF;
        }
        if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, rm_size, &lhs))
            goto amd64_gpf_restore;
        count = (opcode == 0xd0 || opcode == 0xd1) ? 1 :
            (amd64_reg_get(cpu, amd64_rcx, 8) & (rm_size == 64 ? 0x3f : 0x1f));
        // rotates: a full turn (masked count a nonzero multiple of the operand
        // size) leaves the value unchanged but still updates CF/OF, so gate on
        // the masked count, not count % size.
        if (modrm.reg == 6) // SAL, the other encoding of SHL
            modrm.reg = 4;
        effective_count = (modrm.reg == 0 || modrm.reg == 1) ? count :
            ((modrm.reg == 2 || modrm.reg == 3) ? amd64_rotate_carry_count(rm_size, count) : count);
        bool trace_as_shift = amd64_as_alu_stderr_enabled() &&
            current != NULL &&
            current->abi == GUEST_ABI_AMD64 &&
            strcmp(current->comm, "as") == 0 &&
            modrm.is_reg &&
            rm_size == 32;
        if (trace_as_shift) {
            uint8_t insn_bytes[8] = {};
            bool have_insn_bytes = amd64_trace_read_guest(saved_rip, insn_bytes, sizeof(insn_bytes));
            fprintf(stderr,
                    "amd64 as shift: pre rip=%#llx subop=%u rm=%u lhs=%#llx count=%u effective=%u cf=%u zf=%u sf=%u of=%u pf=%u af=%u%s\n",
                    (unsigned long long) saved_rip,
                    modrm.reg,
                    modrm.rm,
                    (unsigned long long) lhs,
                    count,
                    effective_count,
                    cpu->cf, cpu->zf, cpu->sf, cpu->of, cpu->pf, cpu->af,
                    have_insn_bytes ? "" : " bytes=?");
            if (have_insn_bytes) {
                fprintf(stderr,
                        "amd64 as shift: bytes=%02x %02x %02x %02x %02x %02x %02x %02x\n",
                        insn_bytes[0], insn_bytes[1], insn_bytes[2], insn_bytes[3],
                        insn_bytes[4], insn_bytes[5], insn_bytes[6], insn_bytes[7]);
            }
        }
        if (effective_count == 0) {
            amd64_shift_by_zero(cpu, &modrm, rm_size);
            break;
        }
        switch (modrm.reg) {
        case 0:
        case 1:
            result = amd64_rotate_value(lhs, rm_size, count, modrm.reg);
            break;
        case 2:
        case 3:
            result = amd64_rotate_carry_value(cpu, lhs, rm_size, count, modrm.reg);
            break;
        case 4:
            result = amd64_trunc(lhs << count, rm_size);
            break;
        case 5:
            result = amd64_trunc(amd64_trunc(lhs, rm_size) >> count, rm_size);
            break;
        case 7:
            result = amd64_trunc((qword_t) (amd64_sign_extend(lhs, rm_size) >> count), rm_size);
            break;
        default:
            return INT_UNDEFINED;
        }
        if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, rm_size, result))
            goto amd64_gpf_restore;
        if (modrm.reg == 0 || modrm.reg == 1)
            amd64_set_rotate_flags(cpu, result, rm_size, count, modrm.reg);
        else if (modrm.reg != 2 && modrm.reg != 3)
            amd64_set_shift_flags(cpu, lhs, result, rm_size, count, modrm.reg);
        if (trace_as_shift) {
            fprintf(stderr,
                    "amd64 as shift: post rip=%#llx subop=%u rm=%u result=%#llx reg=%#llx cf=%u zf=%u sf=%u of=%u pf=%u af=%u\n",
                    (unsigned long long) saved_rip,
                    modrm.reg,
                    modrm.rm,
                    (unsigned long long) result,
                    (unsigned long long) amd64_reg_get(cpu, modrm.rm, rm_size),
                    cpu->cf, cpu->zf, cpu->sf, cpu->of, cpu->pf, cpu->af);
        }
        break;
    }
    case 0xe8: {
        int32_t rel32;
        if (!amd64_fetch(cpu, tlb, &rel32, sizeof(rel32))) {
            cpu->amd64_rip = saved_rip;
            cpu->segfault_addr = saved_rip;
            return INT_GPF;
        }
        qword_t return_rip = cpu->amd64_rip;
        qword_t target = return_rip + rel32;
        {
            int target_interrupt = amd64_validate_transfer_target(cpu, tlb, saved_rip, target, "call");
            if (target_interrupt != INT_NONE)
                return target_interrupt;
        }
        if (!amd64_push(cpu, tlb, return_rip))
            goto amd64_gpf_restore;
        cpu->amd64_rip = target;
        break;
    }
    case 0xe9: {
        int32_t rel32;
        if (!amd64_fetch(cpu, tlb, &rel32, sizeof(rel32))) {
            cpu->amd64_rip = saved_rip;
            cpu->segfault_addr = saved_rip;
            return INT_GPF;
        }
        qword_t target = cpu->amd64_rip + rel32;
        {
            int target_interrupt = amd64_validate_transfer_target(cpu, tlb, saved_rip, target, "jmp");
            if (target_interrupt != INT_NONE)
                return target_interrupt;
        }
        amd64_trace_cc1_va_list_branch_probe(cpu, saved_rip, true, target, "jmp-rel32");
        cpu->amd64_rip = target;
        break;
    }
    case 0xeb: {
        int8_t rel8;
        if (!amd64_fetch(cpu, tlb, &rel8, sizeof(rel8))) {
            cpu->amd64_rip = saved_rip;
            cpu->segfault_addr = saved_rip;
            return INT_GPF;
        }
        qword_t target = cpu->amd64_rip + rel8;
        {
            int target_interrupt = amd64_validate_transfer_target(cpu, tlb, saved_rip, target, "jmp");
            if (target_interrupt != INT_NONE)
                return target_interrupt;
        }
        cpu->amd64_rip = target;
        break;
    }
    case 0xe3: {
        int8_t rel8;
        qword_t count;
        if (!amd64_fetch(cpu, tlb, &rel8, sizeof(rel8))) {
            cpu->amd64_rip = saved_rip;
            cpu->segfault_addr = saved_rip;
            return INT_GPF;
        }
        count = cpu->amd64_address_size_prefix
                ? amd64_reg_get(cpu, amd64_rcx, 32)
                : amd64_reg_get(cpu, amd64_rcx, 64);
        if (count == 0) {
            qword_t target = cpu->amd64_rip + rel8;
            int target_interrupt = amd64_validate_transfer_target(cpu, tlb, saved_rip, target, "jcxz");
            if (target_interrupt != INT_NONE)
                return target_interrupt;
            cpu->amd64_rip = target;
        }
        break;
    }
    case 0xe0:   // loopne/loopnz: dec (R|E)CX; branch if count!=0 && ZF==0
    case 0xe1:   // loope/loopz:   dec (R|E)CX; branch if count!=0 && ZF==1
    case 0xe2: { // loop:          dec (R|E)CX; branch if count!=0
        int8_t rel8;
        if (!amd64_fetch(cpu, tlb, &rel8, sizeof(rel8))) {
            cpu->amd64_rip = saved_rip;
            cpu->segfault_addr = saved_rip;
            return INT_GPF;
        }
        unsigned csize = cpu->amd64_address_size_prefix ? 32 : 64;
        qword_t count = amd64_reg_get(cpu, amd64_rcx, csize);
        count = (csize == 32) ? (qword_t) (dword_t) (count - 1) : (count - 1);
        amd64_reg_set(cpu, amd64_rcx, csize, count);  // loop does NOT touch flags
        bool take = count != 0;
        if (opcode == 0xe1)
            take = take && ZF;
        else if (opcode == 0xe0)
            take = take && !ZF;
        if (take) {
            qword_t target = cpu->amd64_rip + rel8;
            int ti = amd64_validate_transfer_target(cpu, tlb, saved_rip, target, "loop");
            if (ti != INT_NONE)
                return ti;
            cpu->amd64_rip = target;
        }
        break;
    }
    case 0xd7: { // xlatb: AL = [(R|E)BX + AL], in DS or the override's segment
        qword_t base = cpu->amd64_address_size_prefix
                ? amd64_reg_get(cpu, amd64_rbx, 32)
                : amd64_reg_get(cpu, amd64_rbx, 64);
        qword_t addr = base + (amd64_reg_get(cpu, amd64_rax, 64) & 0xff) +
                amd64_seg_base(cpu, seg_prefix);
        qword_t value;
        if (!amd64_mem_read_value(cpu, tlb, addr, 8, &value)) {
            cpu->amd64_rip = saved_rip;
            amd64_sync_legacy_regs(cpu);
            return INT_PF;
        }
        cpu->amd64_regs[amd64_rax] =
            (cpu->amd64_regs[amd64_rax] & ~0xffULL) | (value & 0xff);
        break;
    }
    case 0xfe: {
        struct amd64_modrm modrm;
        qword_t lhs, result;
        if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
            cpu->amd64_rip = saved_rip;
            cpu->segfault_addr = saved_rip;
            return INT_GPF;
        }
        switch (modrm.reg) {
        case 0:
        case 1: {
            bool is_inc = modrm.reg == 0;
            bool saved_cf = cpu->cf;
            if (lock_prefix && !modrm.is_reg) {
                qword_t addr = amd64_effective_addr(cpu, &modrm, seg_prefix);
                if (!amd64_locked_incdec(cpu, tlb, addr, 8, is_inc))
                    goto amd64_gpf_restore;
                break;
            }
            // LOCK with a register destination is #UD on real hardware
            // (measured: `lock inc %eax` SIGILLs on x86_64), and the JIT
            // already raises it. Executing it non-atomically instead is a
            // state no CPU produces.
            if (lock_prefix)
                return INT_UNDEFINED;
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 8, &lhs))
                goto amd64_gpf_restore;
            result = is_inc ? amd64_trunc(lhs + 1, 8) : amd64_trunc(lhs - 1, 8);
            if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, 8, result))
                goto amd64_gpf_restore;
            if (is_inc)
                amd64_set_add_flags(cpu, lhs, 1, result, 8);
            else
                amd64_set_sub_flags(cpu, lhs, 1, result, 8);
            cpu->cf = saved_cf;
            collapse_flags(cpu);
            break;
        }
        default:
            return INT_UNDEFINED;
        }
        break;
    }
    case 0xff: {
        struct amd64_modrm modrm;
        qword_t value, lhs, result;
        if (!amd64_decode_modrm(cpu, tlb, rex, &modrm)) {
            cpu->amd64_rip = saved_rip;
            cpu->segfault_addr = saved_rip;
            return INT_GPF;
        }
        switch (modrm.reg) {
        case 0:
        case 1: {
            bool is_inc = modrm.reg == 0;
            bool saved_cf = cpu->cf;
            if (lock_prefix && !modrm.is_reg) {
                qword_t addr = amd64_effective_addr(cpu, &modrm, seg_prefix);
                if (!amd64_locked_incdec(cpu, tlb, addr, op_size, is_inc))
                    goto amd64_gpf_restore;
                break;
            }
            // LOCK with a register destination is #UD on real hardware
            // (measured: `lock inc %eax` SIGILLs on x86_64), and the JIT
            // already raises it. Executing it non-atomically instead is a
            // state no CPU produces.
            if (lock_prefix)
                return INT_UNDEFINED;
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, op_size, &lhs))
                goto amd64_gpf_restore;
            result = is_inc ? amd64_trunc(lhs + 1, op_size) : amd64_trunc(lhs - 1, op_size);
            if (!amd64_write_rm(cpu, tlb, &modrm, seg_prefix, op_size, result))
                goto amd64_gpf_restore;
            if (is_inc)
                amd64_set_add_flags(cpu, lhs, 1, result, op_size);
            else
                amd64_set_sub_flags(cpu, lhs, 1, result, op_size);
            cpu->cf = saved_cf;
            collapse_flags(cpu);
            break;
        }
        case 2: {
            qword_t return_rip = cpu->amd64_rip;
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &value))
                goto amd64_gpf_restore;
            {
                int target_interrupt = amd64_validate_transfer_target(cpu, tlb, saved_rip, value, "call-rm64");
                if (target_interrupt != INT_NONE)
                    return target_interrupt;
            }
            if (!amd64_push(cpu, tlb, return_rip))
                goto amd64_gpf_restore;
            amd64_trace_cc1_xfer_probe(cpu, tlb, saved_rip, value, "call-rm64");
            cpu->amd64_rip = value;
            break;
        }
        case 4:
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix, 64, &value))
                goto amd64_gpf_restore;
            {
                int target_interrupt = amd64_validate_transfer_target(cpu, tlb, saved_rip, value, "jmp-rm64");
                if (target_interrupt != INT_NONE)
                    return target_interrupt;
            }
            amd64_trace_cc1_xfer_probe(cpu, tlb, saved_rip, value, "jmp-rm64");
            cpu->amd64_rip = value;
            break;
        case 6:
            if (!amd64_read_rm(cpu, tlb, &modrm, seg_prefix,
                    operand_size_prefix ? 16 : 64, &value))
                goto amd64_gpf_restore;
            if (!amd64_push_size(cpu, tlb, operand_size_prefix ? 16 : 64, value))
                goto amd64_gpf_restore;
            break;
        default:
            return INT_UNDEFINED;
        }
        break;
    }
