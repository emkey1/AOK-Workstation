// Part of kernel/signal.c, which #includes it here: the i386 and amd64 sigreturns.
// Not compiled on its own: the parts share the file's static state and
// helpers, which one translation unit keeps private and inlinable.

// *gp_error is -1 when the frame's CS and SS can be returned to, and otherwise
// the error code of the #GP the IRET to them takes: Linux takes them, and the
// IRET faults.
static int restore_sigcontext(struct sigcontext_ *context, struct cpu_state *cpu,
        int *gp_error) {
    if (x86_restore_mathframe(context->fpstate, true, cpu))
        return _EFAULT;
    cpu->eax = context->ax;
    cpu->ebx = context->bx;
    cpu->ecx = context->cx;
    cpu->edx = context->dx;
    cpu->edi = context->di;
    cpu->esi = context->si;
    cpu->ebp = context->bp;
    cpu->esp = context->sp;
    cpu->eip = context->ip;
    collapse_flags(cpu);

    // Use AC, RF, OF, DF, TF, SF, ZF, AF, PF, CF
#define USE_FLAGS 0b1010000110111010101
    cpu->eflags = (context->flags & USE_FLAGS) | (cpu->eflags & ~USE_FLAGS);
    expand_flags(cpu);
    cpu->df_offset = cpu->df ? -1 : 1;

    // reload_segments, then the return to the frame's CS and SS.
    i386_sreg_sigreturn(cpu, AMD64_SREG_GS, context->gs);
    i386_sreg_sigreturn(cpu, AMD64_SREG_FS, context->fs);
    i386_sreg_sigreturn(cpu, AMD64_SREG_DS, context->ds);
    i386_sreg_sigreturn(cpu, AMD64_SREG_ES, context->es);
    *gp_error = i386_sreg_sigreturn_cs_ss(cpu, context->cs, context->ss);
    return 0;
}

// The IRET to a frame's bad CS or SS is a #GP at the task's restored state:
// SIGSEGV, si_code SI_KERNEL, reported where it would have resumed, with
// REG_ERR the error code i386_sreg_sigreturn_cs_ss worked out.
static void i386_sigreturn_gpf(struct cpu_state *cpu, word_t error_code) {
    cpu->trapno = INT_GPF;
    cpu->gp_error_code = error_code;
    cpu->segfault_addr = 0;
    cpu->segfault_was_write = false;
    struct siginfo_ info = {.code = SI_KERNEL_};
    deliver_signal(current, SIGSEGV_, info);
}

static void sync_i386_shadows_from_amd64(struct cpu_state *cpu) {
    cpu->eax = (dword_t) cpu->amd64_regs[amd64_rax];
    cpu->ebx = (dword_t) cpu->amd64_regs[amd64_rbx];
    cpu->ecx = (dword_t) cpu->amd64_regs[amd64_rcx];
    cpu->edx = (dword_t) cpu->amd64_regs[amd64_rdx];
    cpu->esi = (dword_t) cpu->amd64_regs[amd64_rsi];
    cpu->edi = (dword_t) cpu->amd64_regs[amd64_rdi];
    cpu->ebp = (dword_t) cpu->amd64_regs[amd64_rbp];
    cpu->esp = (dword_t) cpu->amd64_regs[amd64_rsp];
    cpu->eip = (dword_t) cpu->amd64_rip;
}

static void restore_amd64_mcontext(struct amd64_mcontext_ *mcontext, struct cpu_state *cpu) {
    cpu->amd64_regs[amd64_r8] = mcontext->gregs[AMD64_GREG_R8];
    cpu->amd64_regs[amd64_r9] = mcontext->gregs[AMD64_GREG_R9];
    cpu->amd64_regs[amd64_r10] = mcontext->gregs[AMD64_GREG_R10];
    cpu->amd64_regs[amd64_r11] = mcontext->gregs[AMD64_GREG_R11];
    cpu->amd64_regs[amd64_r12] = mcontext->gregs[AMD64_GREG_R12];
    cpu->amd64_regs[amd64_r13] = mcontext->gregs[AMD64_GREG_R13];
    cpu->amd64_regs[amd64_r14] = mcontext->gregs[AMD64_GREG_R14];
    cpu->amd64_regs[amd64_r15] = mcontext->gregs[AMD64_GREG_R15];
    cpu->amd64_regs[amd64_rdi] = mcontext->gregs[AMD64_GREG_RDI];
    cpu->amd64_regs[amd64_rsi] = mcontext->gregs[AMD64_GREG_RSI];
    cpu->amd64_regs[amd64_rbp] = mcontext->gregs[AMD64_GREG_RBP];
    cpu->amd64_regs[amd64_rbx] = mcontext->gregs[AMD64_GREG_RBX];
    cpu->amd64_regs[amd64_rdx] = mcontext->gregs[AMD64_GREG_RDX];
    cpu->amd64_regs[amd64_rax] = mcontext->gregs[AMD64_GREG_RAX];
    cpu->amd64_regs[amd64_rcx] = mcontext->gregs[AMD64_GREG_RCX];
    cpu->amd64_regs[amd64_rsp] = mcontext->gregs[AMD64_GREG_RSP];
    cpu->amd64_rip = mcontext->gregs[AMD64_GREG_RIP];
    cpu->trapno = (dword_t) mcontext->gregs[AMD64_GREG_TRAPNO];
    cpu->segfault_addr = mcontext->gregs[AMD64_GREG_CR2];

    // The flags a program could have set itself, and no others, as the i386
    // restore above has it (Linux's FIX_EFLAGS): the whole word was taken
    // from the frame, so a handler could hand its interrupted code an I/O
    // privilege level of 3 or the nested-task flag, which pushf then showed.
    collapse_flags(cpu);
    cpu->eflags = ((dword_t) mcontext->gregs[AMD64_GREG_EFL] & USE_FLAGS) |
            (cpu->eflags & ~USE_FLAGS);
    expand_flags(cpu);
    cpu->df_offset = cpu->df ? -1 : 1;

    sync_i386_shadows_from_amd64(cpu);
}

dword_t sys_rt_sigreturn(void) {
    struct cpu_state *cpu = &current->cpu;
    if (current->abi == GUEST_ABI_AMD64)
        return (dword_t) sys_rt_sigreturn_amd64();

    struct rt_sigframe_ frame;
    int gp_error;
    // esp points past the first field of the frame
    if (user_get(cpu->esp - offsetof(struct rt_sigframe_, sig), frame)) {
        deliver_signal(current, SIGSEGV_, SIGINFO_NIL);
        return _EFAULT;
    }
    if (restore_sigcontext(&frame.uc.mcontext, cpu, &gp_error)) {
        deliver_signal(current, SIGSEGV_, SIGINFO_NIL);
        return _EFAULT;
    }

    lock(&current->sighand->lock, 0);
    restore_altstack(cpu->esp, frame.uc.stack.stack, frame.uc.stack.size, frame.uc.stack.flags);
    sigmask_set(frame.uc.sigmask);
    unlock(&current->sighand->lock);
    if (gp_error >= 0)
        i386_sigreturn_gpf(cpu, (word_t) gp_error);
    return cpu->eax;
}

qword_t sys_rt_sigreturn_amd64(void) {
    struct cpu_state *cpu = &current->cpu;
    struct rt_sigframe_amd64 frame;
    guest_addr_t frame_addr = cpu->amd64_regs[amd64_rsp] - offsetof(struct rt_sigframe_amd64, uc);
    if (user_get(frame_addr, frame)) {
        deliver_signal(current, SIGSEGV_, SIGINFO_NIL);
        return _EFAULT;
    }

    restore_amd64_mcontext(&frame.uc.mcontext, cpu);
    if (x86_restore_mathframe(frame.uc.mcontext.fpstate, false, cpu)) {
        deliver_signal(current, SIGSEGV_, SIGINFO_NIL);
        return _EFAULT;
    }

    lock(&current->sighand->lock, 0);
    restore_altstack(cpu->amd64_regs[amd64_rsp], frame.uc.stack.stack,
            frame.uc.stack.size, frame.uc.stack.flags);
    sigmask_set(frame.uc.sigmask);
    unlock(&current->sighand->lock);

    // The return to the frame's CS and SS (CSGSFS: CS in bits 0-15, SS in
    // 48-63). Anything but the 64-bit user CS 0x33 and data SS 0x2b is a
    // #GP at the restored rip, with the error code Linux reports (camd,
    // tests/manual/x86/gpf_siginfo.c): CS's selector if CS is bad -- 0 for
    // the 32-bit user CS 0x23 -- else SS's; 0 whenever SS names the LDT
    // (espfix, as on i386). It was ignored and the task resumed normally.
    word_t cs = (word_t) (frame.uc.mcontext.gregs[AMD64_GREG_CSGSFS] | 3);
    word_t ss = (word_t) ((frame.uc.mcontext.gregs[AMD64_GREG_CSGSFS] >> 48) | 3);
    if (cs != AMD64_SEL_USER_CS || ss != AMD64_SEL_USER_DS) {
        word_t err;
        if (ss & 4)
            err = 0;
        else if (cs != AMD64_SEL_USER_CS)
            err = cs == 0x23 ? 0 : cs & 0xfffc;
        else
            err = ss & 0xfffc;
        i386_sigreturn_gpf(cpu, err);
    }
    return cpu->amd64_regs[amd64_rax];
}

dword_t sys_sigreturn(void) {
    struct cpu_state *cpu = &current->cpu;
    struct sigframe_ frame;
    int gp_error;
    // esp points past the first two fields of the frame
    if (user_get(cpu->esp - offsetof(struct sigframe_, sc), frame)) {
        deliver_signal(current, SIGSEGV_, SIGINFO_NIL);
        return _EFAULT;
    }
    if (restore_sigcontext(&frame.sc, cpu, &gp_error)) {
        deliver_signal(current, SIGSEGV_, SIGINFO_NIL);
        return _EFAULT;
    }

    lock(&current->sighand->lock, 0);
    sigset_t_ oldmask = ((sigset_t_) frame.extramask << 32) | frame.sc.oldmask;
    sigmask_set(oldmask);
    unlock(&current->sighand->lock);
    if (gp_error >= 0)
        i386_sigreturn_gpf(cpu, (word_t) gp_error);
    return cpu->eax;
}
