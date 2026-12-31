// Part of kernel/signal.c, which #includes it here: building each guest's signal frame, and the arm64, riscv64 and ppc64 sigreturns.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

static guest_addr_t sigreturn_trampoline(const char *name) {
    addr_t sigreturn_addr = vdso_symbol(name);
    if (sigreturn_addr == 0) {
        die("sigreturn not found in vdso, this should never happen");
    }
    return current->mm->vdso + sigreturn_addr;
}

static guest_addr_t signal_restorer(const struct sigaction_ *action, bool rt) {
    if (current->abi == GUEST_ABI_AMD64)
        return action->restorer;
    return sigreturn_trampoline(rt ? "__kernel_rt_sigreturn" : "__kernel_sigreturn");
}

static bool signal_should_capture_trap_state(int sig) {
    return signal_is_synchronous_trap(sig);
}

static qword_t signal_trap_error(struct cpu_state *cpu) {
    switch (cpu->trapno) {
        case INT_PF: {
            // X86_PF_USER always; WRITE for a store; INSTR for a fetch; PROT
            // (present) when the page is populated with some access -- not
            // for PROT_NONE and not for a page never touched, which Linux has
            // no PTE for (camd, both ABIs: a read of PROT_NONE is 0x4, a store
            // to an untouched read-only page 0x6, to a touched one 0x7, a
            // fetch from an unmapped page 0x14, from a mapped non-exec one
            // 0x15). This used to guess INSTR from "not a write, page not
            // executable", which called every PROT_NONE read a fetch and
            // missed a fetch from nothing.
            qword_t err = 0x4;
            if (cpu->segfault_was_write)
                err |= 0x2;
            // A fetch faults at the instruction pointer, or on a page the
            // instruction runs onto: within 15 bytes of it.
            guest_addr_t ip = current->abi == GUEST_ABI_AMD64 ? cpu->amd64_rip : cpu->eip;
            if (!cpu->segfault_was_write && cpu->segfault_addr - ip < 15)
                err |= 0x10;
            mem_read_lock_quiesce_aware(current->mem);
            struct pt_entry *pt = mem_pt(current->mem, PAGE(cpu->segfault_addr));
            // Populated = touched since it was mapped (PT_TOUCHED, the RSS
            // bit): an mprotect'd lazy range has entries before any access.
            if (pt != NULL && (pt->flags & P_RWX) != 0 && (pt->accessed & PT_TOUCHED))
                err |= 0x1;
            mem_read_unlock_quiesce_aware(current->mem);
            return err;
        }
        // The #GP's error code: a selector, an `int n` gate, or 0.
        case INT_GPF:
            return cpu->gp_error_code;
        default:
            return 0;
    }
}

// The mask a signal frame keeps for sigreturn to put back: Linux's
// sigmask_to_save. The first handler after a sigsuspend-like call is set up
// with that call's temporary mask still in force (receive_signals), and it is
// the mask from before the call that its sigreturn restores.
static sigset_t_ sigmask_to_save(void) {
    return current->has_saved_mask ? current->saved_mask : current->blocked;
}

// Linux x86 starts a signal handler with the FPU in its initial state
// (fpu__clear_user_states): x87 control word 0x37f, an empty stack, SSE
// round-to-nearest with every exception masked, and no flags -- and, as
// Linux's fpu__clear_user_states leaves every XSAVE component, the x87
// registers empty and every vector and opmask register zero. The state the
// handler interrupted is in the frame, and sigreturn puts it back. arm64 and
// riscv64 hand the handler FPCR/FPSR and fcsr as they were, so this is x86's.
static void x86_signal_handler_fpu_init(struct cpu_state *cpu) {
    xsave_init_state(cpu);
}

// Linux's handle_signal: a handler starts with DF, RF and TF clear; the frame
// keeps what the interrupted code had. A handler entered with DF set ran its
// string instructions backwards, and one entered with the guest's own TF set
// (a POPF) single-stepped itself into a SIGTRAP it had blocked. A tracer's
// PTRACE_SINGLESTEP keeps stepping into the handler.
static void x86_signal_handler_flags_init(struct cpu_state *cpu) {
    cpu->df = 0;
    cpu->df_offset = 1;
    cpu->eflags &= ~(1u << 16);   // RF
    if (!current->ptrace_singlestep)
        cpu->tf = 0;
}

// The i386 signal frame's FPU state, laid out as Linux does it: the legacy
// FNSAVE-style header, then an FXSAVE image, placed ABOVE the frame with the
// FXSAVE half 64-byte aligned (fpu__alloc_mathframe), sigcontext.fpstate
// pointing at the header, and magic 0 to say the FXSAVE part follows. There
// was none at all before, so a handler that used floating point -- or just
// changed the rounding mode -- left that behind for the code it interrupted.
#define I386_FPSTATE_LEGACY_SIZE offsetof(struct fpstate_, _fxsr_env)
static_assert(sizeof(struct fpstate_) - I386_FPSTATE_LEGACY_SIZE == sizeof(struct fxsave_area),
        "i386 fpstate FXSAVE part");

static void setup_i386_fpstate(struct fpstate_ *fpstate, struct cpu_state *cpu) {
    memset(fpstate, 0, sizeof(*fpstate));
    fpstate->cw = 0xffff0000u | cpu->fcw;
    fpstate->sw = 0xffff0000u | cpu->fsw;
    fpstate->tag = 0xffff0000u | x87_full_tag(cpu);
    for (int i = 0; i < 8; i++) {
        float80 value = cpu->fp[(cpu->top + i) % 8];
        for (int j = 0; j < 4; j++)
            fpstate->st[i].significand[j] = (word_t) (value.signif >> (j * 16));
        fpstate->st[i].exponent = value.signExp;
    }
    fpstate->status = cpu->fsw;
    fpstate->magic = 0;
    struct fxsave_area fx;
    fxsave_fill(cpu, &fx, 8);
    memcpy(fpstate->_fxsr_env, &fx, sizeof(fx));
}

static void restore_i386_fpstate(struct fpstate_ *fpstate, struct cpu_state *cpu) {
    if (fpstate->magic == 0xffff) {
        // Legacy state only, as a non-FXSR kernel would have written it.
        word_t cw = (word_t) fpstate->cw;
        fpu_ldcw16(cpu, &cw);
        cpu->fsw = (word_t) fpstate->sw;
        cpu_x87_top_sync(cpu);
        cpu->x87_valid = x87_valid_from_full_tag((word_t) fpstate->tag);
        for (int i = 0; i < 8; i++) {
            float80 value = {0};
            for (int j = 0; j < 4; j++)
                value.signif |= (uint64_t) fpstate->st[i].significand[j] << (j * 16);
            value.signExp = fpstate->st[i].exponent;
            cpu->fp[(cpu->top + i) % 8] = value;
        }
        return;
    }
    struct fxsave_area fx;
    memcpy(&fx, fpstate->_fxsr_env, sizeof(fx));
    fxsave_restore(cpu, &fx, 8);
    cpu->mxcsr &= 0xffff;
}

// ---- The XSAVE math frame (Linux's arch/x86/kernel/fpu/signal.c) ----
// Above the signal frame: the whole state as XSAVE writes it (emu/xsave.h),
// 64-byte aligned, struct _fpx_sw_bytes in the legacy area's software bytes
// (464-511) and FP_XSTATE_MAGIC2 just past the image -- which is how a libc
// or a sigreturn knows the extended state is there. An i386 frame has the
// FNSAVE-style header (struct fpstate_'s first 112 bytes) below the image,
// and sigcontext.fpstate points at the header; an amd64 one at the image.
// (tools/ptraceomatic sets xsave_extra to mirror a host kernel's frame and
// keeps the FXSAVE-only frame that goes with it.)
#define FP_XSTATE_MAGIC1_ 0x46505853u
#define FP_XSTATE_MAGIC2_ 0x46505845u
#define X86_MATHFRAME_SIZE_ (XSAVE_SIZE_ + 4)

static size_t x86_sigframe_max_size(bool ia32) {
    size_t frame = ia32 ? (sizeof(struct rt_sigframe_) > sizeof(struct sigframe_) ?
            sizeof(struct rt_sigframe_) : sizeof(struct sigframe_)) : sizeof(struct rt_sigframe_amd64);
    return X86_MATHFRAME_SIZE_ + 63 + (ia32 ? I386_FPSTATE_LEGACY_SIZE : 0) + frame + 16 + 8;
}

// A frame on the altstack that does not fit in it -- it would run below
// ss_sp -- is Linux's get_sigframe failure: SIGSEGV, rather than the bytes
// under the altstack overwritten. An AVX-512 frame is larger than
// MINSIGSTKSZ (AT_MINSIGSTKSZ says how large), as on hardware.
static bool x86_frame_overruns_altstack(bool to_altstack, guest_addr_t frame_sp) {
    if (!current->altstack || xsave_extra)
        return false;
    if (!to_altstack && !is_on_altstack(current_user_sp(current), current))
        return false;
    return frame_sp < current->altstack;
}

static guest_addr_t x86_alloc_mathframe(guest_addr_t sp, bool ia32, guest_addr_t *buf_fx) {
    sp -= X86_MATHFRAME_SIZE_;
    sp &= ~(guest_addr_t) 0x3f;
    *buf_fx = sp;
    if (ia32)
        sp -= I386_FPSTATE_LEGACY_SIZE;
    return sp;
}

static int x86_write_mathframe(guest_addr_t buf_fx, bool ia32, struct cpu_state *cpu) {
    uint8_t img[X86_MATHFRAME_SIZE_];
    xsave_fill(cpu, img, ia32 ? 8 : 16);
    dword_t magic1 = FP_XSTATE_MAGIC1_, magic2 = FP_XSTATE_MAGIC2_, size = XSAVE_SIZE_;
    dword_t extended = X86_MATHFRAME_SIZE_ + (ia32 ? I386_FPSTATE_LEGACY_SIZE : 0);
    qword_t xfeatures = XCR0_SUPPORTED_;
    memcpy(img + 464, &magic1, 4);
    memcpy(img + 468, &extended, 4);
    memcpy(img + 472, &xfeatures, 8);
    memcpy(img + 480, &size, 4);
    memcpy(img + XSAVE_SIZE_, &magic2, 4);
    if (ia32) {
        struct fpstate_ fpstate;
        setup_i386_fpstate(&fpstate, cpu);
        if (user_write(buf_fx - I386_FPSTATE_LEGACY_SIZE, &fpstate, I386_FPSTATE_LEGACY_SIZE))
            return -1;
    }
    return user_write(buf_fx, img, sizeof(img)) ? -1 : 0;
}

// sigreturn's: an fpstate of 0 initializes every component (Linux's
// fpu__clear_user_states). An image without both magics is FXSAVE only: x87
// and SSE from it, MXCSR's reserved bits dropped, the rest initialized. With
// them, the components the software bytes' xfeatures and the header's
// XSTATE_BV both name are loaded and the rest initialized, as XRSTOR does;
// one XRSTOR would #GP on is -1, as is one that cannot be read: SIGSEGV. On
// i386 the x87 environment and registers come from the FNSAVE header, as
// Linux's convert_to_fxsr takes them.
static int x86_restore_mathframe(guest_addr_t fpstate, bool ia32, struct cpu_state *cpu) {
    if (fpstate == 0) {
        xsave_init_state(cpu);
        return 0;
    }
    guest_addr_t buf_fx = fpstate;
    struct fpstate_ hdr;
    if (ia32) {
        if (user_read(fpstate, &hdr, I386_FPSTATE_LEGACY_SIZE))
            return -1;
        if (hdr.magic == 0xffff) {
            restore_i386_fpstate(&hdr, cpu);
            return 0;
        }
        buf_fx += I386_FPSTATE_LEGACY_SIZE;
    }
    uint8_t img[X86_MATHFRAME_SIZE_];
    memset(img, 0, sizeof(img));
    if (user_read(buf_fx, img, XSAVE_LEGACY_SIZE_))
        return -1;
    dword_t magic1, extended, size;
    qword_t xfeatures;
    memcpy(&magic1, img + 464, 4);
    memcpy(&extended, img + 468, 4);
    memcpy(&xfeatures, img + 472, 8);
    memcpy(&size, img + 480, 4);
    bool fx_only = magic1 != FP_XSTATE_MAGIC1_ || size < XSAVE_LEGACY_SIZE_ + XSAVE_HEADER_SIZE_ ||
            size > XSAVE_SIZE_ || size > extended;
    if (!fx_only) {
        dword_t magic2;
        if (user_get(buf_fx + size, magic2))
            return -1;
        fx_only = magic2 != FP_XSTATE_MAGIC2_;
    }
    if (!fx_only && user_read(buf_fx + XSAVE_LEGACY_SIZE_, img + XSAVE_LEGACY_SIZE_, size - XSAVE_LEGACY_SIZE_))
        return -1;
    if (ia32) {
        struct fxsave_area fx;
        memcpy(&fx, img, sizeof(fx));
        fx.fcw = (word_t) hdr.cw;
        fx.fsw = (word_t) hdr.sw;
        fx.ftw = x87_valid_from_full_tag((word_t) hdr.tag);
        for (int i = 0; i < 8; i++) {
            memcpy(fx.st[i].significand, hdr.st[i].significand, sizeof(fx.st[i].significand));
            fx.st[i].exponent = hdr.st[i].exponent;
        }
        memcpy(img, &fx, sizeof(fx));
    }
    qword_t bv;
    if (fx_only) {
        memset(img + XSAVE_LEGACY_SIZE_, 0, XSAVE_SIZE_ - XSAVE_LEGACY_SIZE_);
        bv = XCR0_X87_ | XCR0_SSE_;
        dword_t mxcsr;
        memcpy(&mxcsr, img + 24, 4);
        mxcsr &= 0xffff;
        memcpy(img + 24, &mxcsr, 4);
    } else {
        if (xsave_check(img, XCR0_SUPPORTED_))
            return -1;
        memcpy(&bv, img + XSAVE_LEGACY_SIZE_, 8);
        bv &= xfeatures;
    }
    memcpy(img + XSAVE_LEGACY_SIZE_, &bv, 8);
    xsave_restore(cpu, img, XCR0_SUPPORTED_, ia32 ? 8 : 16);
    return 0;
}

static void setup_sigcontext(struct sigcontext_ *sc, struct cpu_state *cpu, int sig) {
    sc->ax = cpu->eax;
    sc->bx = cpu->ebx;
    sc->cx = cpu->ecx;
    sc->dx = cpu->edx;
    sc->di = cpu->edi;
    sc->si = cpu->esi;
    sc->bp = cpu->ebp;
    sc->sp = sc->sp_at_signal = cpu->esp;
    sc->ip = cpu->eip;
    collapse_flags(cpu);
    sc->flags = cpu->eflags;
    sc->trapno = signal_should_capture_trap_state(sig) ? cpu->trapno : 0;
    sc->err = signal_should_capture_trap_state(sig) ? (dword_t) signal_trap_error(cpu) : 0;
    if (sc->trapno == INT_PF)
        cpu->pf_cr2 = cpu->segfault_addr;
    sc->cr2 = (dword_t) cpu->pf_cr2;
    sc->gs = i386_sreg_read(cpu, AMD64_SREG_GS);
    sc->fs = i386_sreg_read(cpu, AMD64_SREG_FS);
    sc->es = i386_sreg_read(cpu, AMD64_SREG_ES);
    sc->ds = i386_sreg_read(cpu, AMD64_SREG_DS);
    sc->cs = i386_sreg_read(cpu, AMD64_SREG_CS);
    sc->ss = i386_sreg_read(cpu, AMD64_SREG_SS);
    sc->oldmask = sigmask_to_save() & 0xffffffff;
}

static void setup_sigframe(struct siginfo_ *info, struct sigframe_ *frame) {
    frame->restorer = (addr_t) signal_restorer(&current->sighand->action[info->sig], false);
    frame->sig = info->sig;
    setup_sigcontext(&frame->sc, &current->cpu, info->sig);
    frame->extramask = sigmask_to_save() >> 32;

    static const struct {
        uint16_t popmov;
        uint32_t nr_sigreturn;
        uint16_t int80;
    } __attribute__((packed)) retcode = {
        .popmov = 0xb858,
        .nr_sigreturn = 113,
        .int80 = 0x80cd,
    };
    memcpy(frame->retcode, &retcode, sizeof(retcode));
}

static void setup_rt_sigframe(struct siginfo_ *info, struct rt_sigframe_ *frame) {
    frame->restorer = (addr_t) signal_restorer(&current->sighand->action[info->sig], true);
    frame->sig = info->sig;
    siginfo_to_i386_user(&frame->info, info);
    frame->uc.flags = xsave_extra ? 0 : 1;  // UC_FP_XSTATE: the math frame has XSAVE state
    frame->uc.link = 0;
    altstack_to_i386_user(current, &frame->uc.stack);
    setup_sigcontext(&frame->uc.mcontext, &current->cpu, info->sig);
    frame->uc.sigmask = sigmask_to_save();

    static const struct {
        uint8_t mov;
        uint32_t nr_rt_sigreturn;
        uint16_t int80;
        uint8_t pad;
    } __attribute__((packed)) rt_retcode = {
        .mov = 0xb8,
        .nr_rt_sigreturn = 173,
        .int80 = 0x80cd,
    };
    memcpy(frame->retcode, &rt_retcode, sizeof(rt_retcode));
}

static void setup_amd64_mcontext(struct amd64_mcontext_ *mcontext, struct cpu_state *cpu) {
    memset(mcontext, 0, sizeof(*mcontext));
    mcontext->gregs[AMD64_GREG_R8] = cpu->amd64_regs[amd64_r8];
    mcontext->gregs[AMD64_GREG_R9] = cpu->amd64_regs[amd64_r9];
    mcontext->gregs[AMD64_GREG_R10] = cpu->amd64_regs[amd64_r10];
    mcontext->gregs[AMD64_GREG_R11] = cpu->amd64_regs[amd64_r11];
    mcontext->gregs[AMD64_GREG_R12] = cpu->amd64_regs[amd64_r12];
    mcontext->gregs[AMD64_GREG_R13] = cpu->amd64_regs[amd64_r13];
    mcontext->gregs[AMD64_GREG_R14] = cpu->amd64_regs[amd64_r14];
    mcontext->gregs[AMD64_GREG_R15] = cpu->amd64_regs[amd64_r15];
    mcontext->gregs[AMD64_GREG_RDI] = cpu->amd64_regs[amd64_rdi];
    mcontext->gregs[AMD64_GREG_RSI] = cpu->amd64_regs[amd64_rsi];
    mcontext->gregs[AMD64_GREG_RBP] = cpu->amd64_regs[amd64_rbp];
    mcontext->gregs[AMD64_GREG_RBX] = cpu->amd64_regs[amd64_rbx];
    mcontext->gregs[AMD64_GREG_RDX] = cpu->amd64_regs[amd64_rdx];
    mcontext->gregs[AMD64_GREG_RAX] = cpu->amd64_regs[amd64_rax];
    mcontext->gregs[AMD64_GREG_RCX] = cpu->amd64_regs[amd64_rcx];
    mcontext->gregs[AMD64_GREG_RSP] = cpu->amd64_regs[amd64_rsp];
    mcontext->gregs[AMD64_GREG_RIP] = cpu->amd64_rip;
    collapse_flags(cpu);
    mcontext->gregs[AMD64_GREG_EFL] = cpu->eflags;
    // Linux x86_64 REG_CSGSFS packs CS, GS, FS and SS, a word each. The GS
    // and FS words are always 0 (x64 setup_sigcontext writes 0, whatever
    // selectors are loaded), and SS is there because the frame says
    // UC_SIGCONTEXT_SS.
    mcontext->gregs[AMD64_GREG_CSGSFS] =
        AMD64_SEL_USER_CS |
        ((qword_t) AMD64_SEL_USER_DS << 48);
    mcontext->gregs[AMD64_GREG_ERR] = signal_trap_error(cpu);
    mcontext->gregs[AMD64_GREG_TRAPNO] = 0;
    mcontext->gregs[AMD64_GREG_OLDMASK] = sigmask_to_save();
}

static void setup_amd64_fpstate(struct amd64_fpstate_ *fpstate, struct cpu_state *cpu) {
    memset(fpstate, 0, sizeof(*fpstate));
    fpstate->cwd = cpu->fcw;
    fpstate->swd = cpu->fsw;
    // The real MXCSR -- rounding mode and flags -- not the power-on value this
    // used to write, which sigreturn then did not restore either.
    fpstate->mxcsr = cpu->mxcsr;
    fpstate->mxcr_mask = 0xffff;
    fpstate->twd = cpu->x87_valid;

    // ST(0) first, as FXSAVE lays the registers out; the tag is physical.
    for (int i = 0; i < 8; i++) {
        const float80 value = cpu->fp[(cpu->top + i) & 7];
        for (int j = 0; j < 4; j++)
            fpstate->st[i].significand[j] = (word_t) (value.signif >> (j * 16));
        fpstate->st[i].exponent = value.signExp;
    }

    for (int i = 0; i < 16; i++)
        for (int j = 0; j < 4; j++)
            fpstate->xmm[i].element[j] = cpu->xmm[i].u32[j];
}

static void setup_rt_sigframe_amd64(struct siginfo_ *info, struct rt_sigframe_amd64 *frame) {
    memset(frame, 0, sizeof(*frame));
    // All three, as Linux sets them for a 64-bit frame.
    frame->uc.flags = AMD64_UC_FP_XSTATE | AMD64_UC_SIGCONTEXT_SS |
        AMD64_UC_STRICT_RESTORE_SS;
    frame->uc.link = 0;
    frame->uc.stack = (struct amd64_stack_t_marshaled) {
        .stack = current->altstack,
        .flags = current_altstack_flags(current),
        .size = current->altstack_size,
    };
    setup_amd64_mcontext(&frame->uc.mcontext, &current->cpu);
    setup_amd64_fpstate(&frame->uc.fpregs_mem, &current->cpu);
    if (signal_should_capture_trap_state(info->sig)) {
        frame->uc.mcontext.gregs[AMD64_GREG_TRAPNO] = current->cpu.trapno;
        if (current->cpu.trapno == INT_PF)
            current->cpu.pf_cr2 = current->cpu.segfault_addr;
    }
    frame->uc.mcontext.gregs[AMD64_GREG_CR2] = current->cpu.pf_cr2;
    frame->uc.sigmask = sigmask_to_save();
    siginfo_to_amd64_user(&frame->info, info);

    static const struct {
        uint8_t mov_rax_imm32;
        uint32_t nr_rt_sigreturn;
        uint16_t syscall;
    } __attribute__((packed)) rt_retcode = {
        .mov_rax_imm32 = 0xb8,
        .nr_rt_sigreturn = 15,
        .syscall = 0x050f,
    };
    memcpy(frame->retcode, &rt_retcode, sizeof(rt_retcode));
}

static void setup_rt_sigframe_arm64(struct siginfo_ *info, struct rt_sigframe_arm64 *frame) {
    struct cpu_state *cpu = &current->cpu;
    memset(frame, 0, sizeof(*frame));
    siginfo_to_amd64_user(&frame->info, info); // generic 64-bit siginfo layout, same on arm64
    frame->uc.flags = 0;
    frame->uc.link = 0;
    frame->uc.stack = (struct amd64_stack_t_marshaled) {
        .stack = current->altstack,
        .flags = current_altstack_flags(current),
        .size = current->altstack_size,
    };
    frame->uc.sigmask = sigmask_to_save();

    struct arm64_mcontext_ *mc = &frame->uc.mcontext;
    mc->fault_address = info->sig == SIGSEGV_ || info->sig == SIGBUS_ ? info->fault.addr : 0;
    for (int i = 0; i < 31; i++)
        mc->regs[i] = cpu->arm64_regs[i];
    mc->sp = cpu->arm64_sp;
    mc->pc = cpu->arm64_pc;
    mc->pstate = cpu->arm64_nzcv; // NZCV in bits 31:28, the only PSTATE this port models

    // Context-record chain in __reserved: fpsimd_context, then a null
    // terminator (the kernel always writes fpsimd first; unwinders and
    // sigsetjmp paths expect to find it).
    struct arm64_fpsimd_context_ fpsimd = {
        .magic = ARM64_FPSIMD_MAGIC,
        .size = sizeof(fpsimd),
        .fpsr = cpu->arm64_fpsr,
        .fpcr = cpu->arm64_fpcr,
    };
    memcpy(fpsimd.vregs, cpu->arm64_v, sizeof(fpsimd.vregs));
    memcpy(mc->reserved, &fpsimd, sizeof(fpsimd));
    // terminator: magic 0, size 0 — already zero from the memset

    // Trampoline: movz x8, #__NR_rt_sigreturn (139) ; svc #0
    frame->retcode[0] = 0xd2800008u | (139u << 5);
    frame->retcode[1] = 0xd4000001u;
}

static void restore_arm64_mcontext(struct rt_sigframe_arm64 *frame, struct cpu_state *cpu) {
    struct arm64_mcontext_ *mc = &frame->uc.mcontext;
    for (int i = 0; i < 31; i++)
        cpu->arm64_regs[i] = mc->regs[i];
    cpu->arm64_sp = mc->sp;
    cpu->arm64_pc = mc->pc;
    cpu->arm64_nzcv = (dword_t) mc->pstate & 0xf0000000u;

    // Restore FP state if the handler's frame still carries the fpsimd
    // record (it might have been overwritten by a longjmp-mangled frame;
    // treat a missing record as "leave FP state alone", like the kernel's
    // optional-record parsing).
    struct arm64_fpsimd_context_ fpsimd;
    memcpy(&fpsimd, mc->reserved, sizeof(fpsimd));
    if (fpsimd.magic == ARM64_FPSIMD_MAGIC && fpsimd.size == sizeof(fpsimd)) {
        cpu->arm64_fpsr = fpsimd.fpsr;
        cpu->arm64_fpcr = fpsimd.fpcr;
        memcpy(cpu->arm64_v, fpsimd.vregs, sizeof(fpsimd.vregs));
    }
}

qword_t sys_rt_sigreturn_arm64(void) {
    struct cpu_state *cpu = &current->cpu;
    struct rt_sigframe_arm64 frame;
    // At handler entry SP = &frame; the handler's return through the
    // trampoline restores SP to exactly that point before the SVC.
    guest_addr_t frame_addr = cpu->arm64_sp;
    if (user_get(frame_addr, frame)) {
        deliver_signal(current, SIGSEGV_, SIGINFO_NIL);
        return _EFAULT;
    }

    restore_arm64_mcontext(&frame, cpu);

    lock(&current->sighand->lock, 0);
    restore_altstack(frame_addr, frame.uc.stack.stack,
            frame.uc.stack.size, frame.uc.stack.flags);
    sigmask_set(frame.uc.sigmask);
    unlock(&current->sighand->lock);
    return 0;
}


static void setup_rt_sigframe_riscv64(struct siginfo_ *info, struct rt_sigframe_riscv64 *frame) {
    struct cpu_state *cpu = &current->cpu;
    memset(frame, 0, sizeof(*frame));
    siginfo_to_amd64_user(&frame->info, info);
    frame->uc.flags = 0;
    frame->uc.link = 0;
    frame->uc.stack = (struct amd64_stack_t_marshaled) {
        .stack = current->altstack,
        .flags = current_altstack_flags(current),
        .size = current->altstack_size,
    };
    frame->uc.sigmask = sigmask_to_save();

    struct riscv64_mcontext_ *mc = &frame->uc.mcontext;
    mc->pc = cpu->riscv64_pc;
    for (int i = 1; i < 32; i++)
        mc->regs[i - 1] = cpu->riscv64_regs[i];
    for (int i = 0; i < 32; i++)
        mc->f[i] = cpu->riscv64_f[i];
    mc->fcsr = cpu->riscv64_fcsr;

    // V: the header in sc_extdesc.hdr (the FP union's last 8 bytes), the
    // record after the ucontext (see struct riscv64_v_record_).
    dword_t vhdr[2] = {RISCV64_V_MAGIC, 8 + 48 + 512};
    memcpy(mc->fp_pad + sizeof(mc->fp_pad) - 8, vhdr, 8);
    frame->v.vstart = cpu->riscv64_vstart;
    frame->v.vl = cpu->riscv64_vl;
    frame->v.vtype = cpu->riscv64_vtype;
    frame->v.vcsr = cpu->riscv64_vxrm << 1 | cpu->riscv64_vxsat;
    frame->v.vlenb = 16;
    // v.datap is filled in once the frame's address is known
    memcpy(frame->v.vregs, cpu->riscv64_v, sizeof(frame->v.vregs));

    // Trampoline: li a7, 139 (addi a7, x0, 139) ; ecall
    frame->retcode[0] = 0x08b00893u;
    frame->retcode[1] = 0x00000073u;
}

static void restore_riscv64_mcontext(struct rt_sigframe_riscv64 *frame, struct cpu_state *cpu) {
    struct riscv64_mcontext_ *mc = &frame->uc.mcontext;
    cpu->riscv64_pc = mc->pc;
    for (int i = 1; i < 32; i++)
        cpu->riscv64_regs[i] = mc->regs[i - 1];
    for (int i = 0; i < 32; i++)
        cpu->riscv64_f[i] = mc->f[i];
    cpu->riscv64_fcsr = mc->fcsr;
    // V, if the frame still carries its record; the registers come from
    // where datap points, as Linux reads them.
    dword_t vhdr[2];
    memcpy(vhdr, mc->fp_pad + sizeof(mc->fp_pad) - 8, 8);
    if (vhdr[0] == RISCV64_V_MAGIC && vhdr[1] == 8 + 48 + 512) {
        uint8_t vregs[sizeof(frame->v.vregs)];
        if (user_read(frame->v.datap, vregs, sizeof(vregs)) == 0) {
            memcpy(cpu->riscv64_v, vregs, sizeof(vregs));
            cpu->riscv64_vstart = frame->v.vstart;
            cpu->riscv64_vl = frame->v.vl;
            cpu->riscv64_vtype = frame->v.vtype;
            cpu->riscv64_vxrm = (frame->v.vcsr >> 1) & 3;
            cpu->riscv64_vxsat = frame->v.vcsr & 1;
            // The frame is the guest's to rewrite: see emu/cpu.h.
            riscv64_vstate_sanitize(cpu);
        }
    }
}

qword_t sys_rt_sigreturn_riscv64(void) {
    struct cpu_state *cpu = &current->cpu;
    struct rt_sigframe_riscv64 frame;
    // At handler entry SP = &frame; the trampoline ecall happens with SP
    // restored to exactly that point (same contract as arm64).
    guest_addr_t frame_addr = cpu->riscv64_regs[riscv64_sp];
    if (user_get(frame_addr, frame)) {
        deliver_signal(current, SIGSEGV_, SIGINFO_NIL);
        return _EFAULT;
    }

    restore_riscv64_mcontext(&frame, cpu);

    lock(&current->sighand->lock, 0);
    restore_altstack(frame_addr, frame.uc.stack.stack,
            frame.uc.stack.size, frame.uc.stack.flags);
    sigmask_set(frame.uc.sigmask);
    unlock(&current->sighand->lock);
    return 0;
}

// XER and CR as one register each, from and to the words the gadgets keep
// (emu/cpu.h): XER's SO 31, OV 30, CA 29, OV32 19, CA32 18 and the rest as
// written; CR field n in bits 31-4n down to 28-4n.
qword_t ppc64_xer_get(const struct cpu_state *cpu) {
    return (qword_t) ((cpu->ppc64_so & 1) << 31 | (cpu->ppc64_ov & 1) << 30 |
            (cpu->ppc64_ca & 1) << 29 | (cpu->ppc64_ov32 & 1) << 19 |
            (cpu->ppc64_ca32 & 1) << 18 | (cpu->ppc64_xer_rest & ~0xe00c0000u));
}

void ppc64_xer_set(struct cpu_state *cpu, qword_t xer) {
    cpu->ppc64_so = (xer >> 31) & 1;
    cpu->ppc64_ov = (xer >> 30) & 1;
    cpu->ppc64_ca = (xer >> 29) & 1;
    cpu->ppc64_ov32 = (xer >> 19) & 1;
    cpu->ppc64_ca32 = (xer >> 18) & 1;
    cpu->ppc64_xer_rest = (dword_t) xer & ~0xe00c0000u;
}

dword_t ppc64_cr_get(const struct cpu_state *cpu) {
    dword_t cr = 0;
    for (int i = 0; i < 8; i++)
        cr |= (cpu->ppc64_cr[i] & 0xf) << (28 - 4 * i);
    return cr;
}

void ppc64_cr_set(struct cpu_state *cpu, dword_t cr) {
    for (int i = 0; i < 8; i++)
        cpu->ppc64_cr[i] = (cr >> (28 - 4 * i)) & 0xf;
}

// The register state into a sigcontext whose guest address is mc_addr
// (regs and v_regs point into it there).
static void ppc64_mcontext_save(struct ppc64_sigcontext_ *mc, guest_addr_t mc_addr,
        const struct cpu_state *cpu) {
    for (int i = 0; i < 32; i++)
        mc->gp_regs[i] = cpu->ppc64_gpr[i];
    mc->gp_regs[PPC64_PT_NIP] = cpu->ppc64_pc;
    mc->gp_regs[PPC64_PT_MSR] = PPC64_USER_MSR | PPC64_MSR_FE(cpu);
    mc->gp_regs[PPC64_PT_ORIG_GPR3] = cpu->ppc64_orig_gpr3;
    mc->gp_regs[PPC64_PT_CTR] = cpu->ppc64_ctr;
    mc->gp_regs[PPC64_PT_LINK] = cpu->ppc64_lr;
    mc->gp_regs[PPC64_PT_XER] = ppc64_xer_get(cpu);
    mc->gp_regs[PPC64_PT_CCR] = ppc64_cr_get(cpu);
    mc->gp_regs[PPC64_PT_SOFTE] = 1;
    mc->regs = mc_addr + offsetof(struct ppc64_sigcontext_, gp_regs);
    for (int i = 0; i < 32; i++)
        mc->fp_regs[i] = cpu->ppc64_vsr[i].qw[1];
    mc->fp_regs[32] = cpu->ppc64_fpscr;
    guest_addr_t vmx = mc_addr + offsetof(struct ppc64_sigcontext_, vmx_reserve);
    guest_addr_t vregs = (vmx + 15) & ~(guest_addr_t) 15;
    mc->v_regs = vregs;
    char *v = (char *) mc->vmx_reserve + (vregs - vmx);
    memcpy(v, &cpu->ppc64_vsr[32], 32 * 16);
    memcpy(v + 32 * 16, &cpu->ppc64_vscr, 4);
    memcpy(v + 33 * 16, &cpu->ppc64_vrsave, 4);
    for (int i = 0; i < 32; i++)
        memcpy(v + 34 * 16 + i * 8, &cpu->ppc64_vsr[i].qw[0], 8);
}

static void ppc64_mcontext_restore(const struct ppc64_sigcontext_ *mc, guest_addr_t mc_addr,
        struct cpu_state *cpu) {
    for (int i = 0; i < 32; i++)
        cpu->ppc64_gpr[i] = mc->gp_regs[i];
    cpu->ppc64_pc = mc->gp_regs[PPC64_PT_NIP];
    cpu->ppc64_ctr = mc->gp_regs[PPC64_PT_CTR];
    cpu->ppc64_lr = mc->gp_regs[PPC64_PT_LINK];
    ppc64_xer_set(cpu, mc->gp_regs[PPC64_PT_XER]);
    ppc64_cr_set(cpu, (dword_t) mc->gp_regs[PPC64_PT_CCR]);
    for (int i = 0; i < 32; i++)
        cpu->ppc64_vsr[i].qw[1] = mc->fp_regs[i];
    cpu->ppc64_fpscr = (dword_t) mc->fp_regs[32];
    // The vector registers come from where v_regs points, as Linux reads
    // them, and only when the saved MSR says they were saved.
    qword_t msr = mc->gp_regs[PPC64_PT_MSR];
    guest_addr_t vmx = mc_addr + offsetof(struct ppc64_sigcontext_, vmx_reserve);
    // v_regs is the guest's number: its offset into the reserve is what is
    // bounded, since v_regs + size wraps for a pointer near the top.
    qword_t v_off = mc->v_regs - vmx;
    if (mc->v_regs >= vmx && v_off <= sizeof(mc->vmx_reserve) - (34 * 16 + 32 * 8)) {
        const char *v = (const char *) mc->vmx_reserve + v_off;
        if (msr & PPC64_MSR_VEC) {
            memcpy(&cpu->ppc64_vsr[32], v, 32 * 16);
            memcpy(&cpu->ppc64_vscr, v + 32 * 16, 4);
            memcpy(&cpu->ppc64_vrsave, v + 33 * 16, 4);
        }
        if (msr & PPC64_MSR_VSX)
            for (int i = 0; i < 32; i++)
                memcpy(&cpu->ppc64_vsr[i].qw[0], v + 34 * 16 + i * 8, 8);
    }
}

static void setup_rt_sigframe_ppc64(struct siginfo_ *info, struct rt_sigframe_ppc64 *frame,
        guest_addr_t frame_addr) {
    struct cpu_state *cpu = &current->cpu;
    memset(frame, 0, sizeof(*frame));
    siginfo_to_amd64_user(&frame->info, info);
    frame->uc.stack = (struct amd64_stack_t_marshaled) {
        .stack = current->altstack,
        .flags = current_altstack_flags(current),
        .size = current->altstack_size,
    };
    frame->uc.sigmask = sigmask_to_save();
    struct ppc64_sigcontext_ *mc = &frame->uc.mcontext;
    mc->signal = info->sig;
    mc->oldmask = frame->uc.sigmask;
    ppc64_mcontext_save(mc, frame_addr + offsetof(struct rt_sigframe_ppc64, uc.mcontext), cpu);
    frame->pinfo = frame_addr + offsetof(struct rt_sigframe_ppc64, info);
    frame->puc = frame_addr + offsetof(struct rt_sigframe_ppc64, uc);
    // Linux's setup_trampoline, for a process with no [sigpage]
    frame->tramp[0] = 0x4e800421u; // bctrl
    frame->tramp[1] = 0x38210080u; // addi r1, r1, 128
    frame->tramp[2] = 0x380000acu; // li r0, 172
    frame->tramp[3] = 0x44000002u; // sc
}

qword_t sys_rt_sigreturn_ppc64(void) {
    struct cpu_state *cpu = &current->cpu;
    // The trampoline popped the handler's dummy frame: r1 is the frame, whose
    // first member is the ucontext.
    guest_addr_t uc_addr = cpu->ppc64_gpr[1];
    struct ppc64_ucontext_ uc;
    if (user_get(uc_addr, uc)) {
        deliver_signal(current, SIGSEGV_, SIGINFO_NIL);
        return _EFAULT;
    }
    ppc64_mcontext_restore(&uc.mcontext, uc_addr + offsetof(struct ppc64_ucontext_, mcontext), cpu);

    lock(&current->sighand->lock, 0);
    restore_altstack(uc_addr, uc.stack.stack, uc.stack.size, uc.stack.flags);
    sigmask_set(uc.sigmask);
    unlock(&current->sighand->lock);
    // Every register is the frame's, r3 and CR0 with them: nothing is
    // written back as a result.
    return 0;
}

size_t signal_frame_max_size(int abi) {
    switch ((enum guest_abi) abi) {
        case GUEST_ABI_ARM64: return sizeof(struct rt_sigframe_arm64) + 16;
        case GUEST_ABI_RISCV64: return sizeof(struct rt_sigframe_riscv64) + 16;
        case GUEST_ABI_PPC64: return sizeof(struct rt_sigframe_ppc64) + PPC64_SIGNAL_FRAMESIZE + 16;
        default: return x86_sigframe_max_size(abi == GUEST_ABI_I386);
    }
}
