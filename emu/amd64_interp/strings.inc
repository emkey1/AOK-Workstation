// Part of emu/amd64_interp.c, which #includes it here: the string instructions,
// with the fast REP forms. Not compiled on its own: kept in amd64_interp.c's
// translation unit, whose static helpers inline into the interpreter's hot
// path.

static inline void amd64_bump_string_reg(struct cpu_state *cpu, unsigned reg, unsigned size) {
    qword_t delta = size / 8;
    if (cpu->amd64_address_size_prefix) {
        uint32_t value = (uint32_t) cpu->amd64_regs[reg];
        value = !cpu->df ? value + (uint32_t) delta : value - (uint32_t) delta;
        amd64_reg_set(cpu, reg, 32, value);
        return;
    }
    if (!cpu->df)
        cpu->amd64_regs[reg] += delta;
    else
        cpu->amd64_regs[reg] -= delta;
}

static inline qword_t amd64_string_addr(const struct cpu_state *cpu, unsigned reg) {
    if (cpu->amd64_address_size_prefix)
        return (uint32_t) cpu->amd64_regs[reg];
    return cpu->amd64_regs[reg];
}

// Forward, page-batched REP movs/stos -- the hot musl memcpy/memset path. Moves
// whole runs within a page via memmove/memset on the host backing instead of one
// guest element per TLB lookup (~15x on amd64 memset/memcpy). 64-bit addressing
// only (what musl's str ops use); stops -- leaving rcx/rdi/rsi at the boundary
// for the per-element loop to finish or fault -- on an inaccessible/COW page or a
// forward-overlapping movs run. cpu->df == 0 (forward) is checked by the caller.
// Returns true if a poke arrived partway through, with rcx/rsi/rdi left as the
// restart state so the caller can rewind rip and let the instruction resume.
static inline bool amd64_rep_string_fast(struct cpu_state *cpu, struct tlb *tlb,
        unsigned elem_size, byte_t opcode) {
    bool poked = false;
    bool is_movs = (opcode == 0xa4 || opcode == 0xa5);
    qword_t rcx = cpu->amd64_regs[amd64_rcx];
    qword_t rdi = cpu->amd64_regs[amd64_rdi];
    qword_t rsi = cpu->amd64_regs[amd64_rsi];
    qword_t rax = cpu->amd64_regs[amd64_rax];

    while (rcx != 0) {
        qword_t run = (PAGE_SIZE - PGOFFSET(rdi)) / elem_size; // whole elems in dst page
        if (run > rcx)
            run = rcx;
        if (is_movs) {
            qword_t src_room = (PAGE_SIZE - PGOFFSET(rsi)) / elem_size;
            if (run > src_room)
                run = src_room;
        }
        // memmove matches x86 ascending semantics only when the run does not
        // forward-overlap; defer those (and an element straddling a page, run==0)
        // to the precise per-element loop.
        bool overlap_smear = is_movs && rdi > rsi && (rdi - rsi) < run * elem_size;
        if (run < 1 || overlap_smear)
            break;
        char *dst = (char *) __tlb_write_ptr(tlb, rdi);
        if (dst == NULL)
            break; // unmapped / read-only (COW): let amd64_mem_write fault it
        if (is_movs) {
            char *src = (char *) __tlb_read_ptr(tlb, rsi);
            if (src == NULL)
                break;
            memmove(dst, src, (size_t) run * elem_size);
            rsi += run * elem_size;
        } else {
            switch (elem_size) {
            case 1: memset(dst, (int) (rax & 0xff), (size_t) run); break;
            case 2: { uint16_t v = (uint16_t) rax; for (qword_t i = 0; i < run; i++) ((uint16_t *) dst)[i] = v; break; }
            case 4: { uint32_t v = (uint32_t) rax; for (qword_t i = 0; i < run; i++) ((uint32_t *) dst)[i] = v; break; }
            default: { uint64_t v = rax;            for (qword_t i = 0; i < run; i++) ((uint64_t *) dst)[i] = v; break; }
            }
        }
        rdi += run * elem_size;
        rcx -= run;

        // Once per page-run, and only after progress has been made.
        if (rcx != 0 && cpu->poked_ptr != NULL &&
                __atomic_load_n(cpu->poked_ptr, __ATOMIC_RELAXED)) {
            poked = true;
            break;
        }
    }
    cpu->amd64_regs[amd64_rcx] = rcx;
    cpu->amd64_regs[amd64_rdi] = rdi;
    cpu->amd64_regs[amd64_rsi] = rsi;
    return poked;
}

static inline int amd64_string_op(struct cpu_state *cpu, struct tlb *tlb,
        qword_t saved_rip, byte_t opcode, unsigned size, enum amd64_rep_mode rep_mode,
        enum amd64_seg seg_prefix) {
    unsigned count_size = cpu->amd64_address_size_prefix ? 32 : 64;
    qword_t count = rep_mode == AMD64_REP_NONE ? 1 : amd64_reg_get(cpu, amd64_rcx, count_size);
    // An FS or GS override moves the DS:RSI operand -- the MOVS and LODS
    // source, the first CMPS operand. The ES:RDI one cannot be overridden.
    qword_t src_base = amd64_seg_base(cpu, seg_prefix);

    // Bulk fast path for forward 64-bit REP movs/stos; falls through to the
    // per-element loop for any tail (overlap / page-straddle / fault element).
    // It reads the source at RSI itself, so a MOVS with a based source stays
    // on the per-element path.
    if (rep_mode != AMD64_REP_NONE && count > 1 && !cpu->df &&
            !cpu->amd64_address_size_prefix &&
            (opcode == 0xa4 || opcode == 0xa5 || opcode == 0xaa || opcode == 0xab) &&
            (src_base == 0 || opcode == 0xaa || opcode == 0xab)) {
        bool poked = amd64_rep_string_fast(cpu, tlb, size / 8, opcode);
        count = amd64_reg_get(cpu, amd64_rcx, count_size);
        if (count == 0) {
            amd64_sync_legacy_regs(cpu);
            return INT_NONE;
        }
        if (poked) {
            // See the long note in the per-element loop below for why this is
            // INT_TIMER and not INT_NONE.
            cpu->amd64_rip = saved_rip;
            amd64_sync_legacy_regs(cpu);
            return INT_TIMER;
        }
    }

    unsigned rep_since_poke_check = 0;
    while (count != 0) {
        qword_t value;
        switch (opcode) {
        case 0xa4:
        case 0xa5:
            if (!amd64_mem_read(cpu, tlb, amd64_string_addr(cpu, amd64_rsi) + src_base, &value, size / 8))
                goto amd64_string_pf;
            if (!amd64_mem_write(cpu, tlb, amd64_string_addr(cpu, amd64_rdi), &value, size / 8))
                goto amd64_string_pf;
            amd64_bump_string_reg(cpu, amd64_rsi, size);
            amd64_bump_string_reg(cpu, amd64_rdi, size);
            break;
        case 0xaa:
        case 0xab:
            value = amd64_reg_get(cpu, amd64_rax, size);
            qword_t guest_addr = amd64_string_addr(cpu, amd64_rdi);
            if (!amd64_mem_write(cpu, tlb, guest_addr, &value, size / 8))
                goto amd64_string_pf;
            amd64_bump_string_reg(cpu, amd64_rdi, size);
            break;
        case 0xac:
        case 0xad:
            if (!amd64_mem_read(cpu, tlb, amd64_string_addr(cpu, amd64_rsi) + src_base, &value, size / 8))
                goto amd64_string_pf;
            amd64_reg_set(cpu, amd64_rax, size, value);
            amd64_bump_string_reg(cpu, amd64_rsi, size);
            break;
        case 0xae:
        case 0xaf: {
            qword_t lhs = amd64_reg_get(cpu, amd64_rax, size);
            qword_t rhs;
            if (!amd64_mem_read(cpu, tlb, amd64_string_addr(cpu, amd64_rdi), &rhs, size / 8))
                goto amd64_string_pf;
            amd64_set_sub_flags(cpu, lhs, rhs, lhs - rhs, size);
            amd64_bump_string_reg(cpu, amd64_rdi, size);
            break;
        }
        default: {
            qword_t lhs;
            qword_t rhs;
            if (!amd64_mem_read(cpu, tlb, amd64_string_addr(cpu, amd64_rsi) + src_base, &lhs, size / 8))
                goto amd64_string_pf;
            if (!amd64_mem_read(cpu, tlb, amd64_string_addr(cpu, amd64_rdi), &rhs, size / 8))
                goto amd64_string_pf;
            amd64_set_sub_flags(cpu, lhs, rhs, lhs - rhs, size);
            amd64_bump_string_reg(cpu, amd64_rsi, size);
            amd64_bump_string_reg(cpu, amd64_rdi, size);
            break;
        }
        }

        if (rep_mode != AMD64_REP_NONE) {
            count--;
            amd64_reg_set(cpu, amd64_rcx, count_size, count);
            if (opcode == 0xa6 || opcode == 0xa7 || opcode == 0xae || opcode == 0xaf) {
                if (rep_mode == AMD64_REPZ && !cpu->zf)
                    break;
                if (rep_mode == AMD64_REPNZ && cpu->zf)
                    break;
            }

            // x86 makes REP interruptible BETWEEN iterations. Only forward
            // movs/stos reach the bulk fast path above; everything else --
            // backward reps, and every scas/cmps/lods -- runs its whole count
            // right here, and this loop had no way out. Measured on a 96 MB
            // buffer with a 1ms repeating timer: backward `rep movsb` 2694ms
            // and ONE signal, `repne scasb` 3772ms, `repe cmpsb` 4542ms. For
            // those multi-second windows the thread could take no signal (no
            // SIGKILL, no SIGSTOP) and could not see the swap pager's throttle
            // poke -- which this loop is itself the thing that provokes.
            //
            // rcx/rsi/rdi were written back above by amd64_reg_set and
            // amd64_bump_string_reg, so they are already the restart state x86
            // defines for #PF. Rewinding rip to the instruction is therefore
            // all that is needed, and re-executing resumes where this stopped.
            //
            // INT_TIMER, NOT INT_NONE, and that is the whole trick. When this
            // was also the JIT's bridge (the string gadgets in math.S replace
            // it), INT_NONE told the gadget chain "this instruction retired,
            // go to the next one" -- so it advanced past the rep and the
            // rewind of cpu->amd64_rip was simply ignored.
            // Returning INT_NONE here abandoned the rep mid-copy instead of
            // resuming it -- measured as a 96 MB backward movsb finishing in
            // 1.5ms with 95% of the destination still holding its old bytes.
            // A non-NONE interrupt makes the JIT leave and re-dispatch from
            // cpu->amd64_rip, which is why amd64_gpf_restore returns INT_PF
            // rather than INT_NONE for the same rewind.
            //
            // Checked once per 1024 elements so the cost stays off the hot
            // path, and only while count != 0, so a yield can never happen
            // without progress having been made. Measured cost on the
            // per-element path: within noise of the unfixed build.
            if (count != 0 && (++rep_since_poke_check & 1023) == 0 &&
                    cpu->poked_ptr != NULL &&
                    __atomic_load_n(cpu->poked_ptr, __ATOMIC_RELAXED)) {
                cpu->amd64_rip = saved_rip;
                amd64_sync_legacy_regs(cpu);
                return INT_TIMER;
            }
        } else {
            break;
        }
    }
    amd64_sync_legacy_regs(cpu);
    return INT_NONE;

amd64_string_pf:
    cpu->amd64_rip = saved_rip;
    return INT_PF;
}
