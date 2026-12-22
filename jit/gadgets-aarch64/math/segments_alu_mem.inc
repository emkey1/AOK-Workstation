# Part of math.S, which #includes it here: segment registers, the ALU with a
# memory operand, and shifts and rotates. Not assembled on its own: the pieces
# share math.S's macros, defined as it goes, and its AMD64_NF switch, so they
# are assembled in order as one file into libish_emu_math.

# ---------------------------------------------------------------------------
# Segment registers on amd64: MOV r/m, Sreg (8C), MOV Sreg, r/m (8E), PUSH and
# POP FS and GS (0F A0 A1 A8 A9) -- what a 64-bit Linux task sees, as
# emu/amd64_interp.c's amd64_sreg_op sets out (measured on camd): CS reads
# 0x33 and SS 0x2b; ES, DS, FS and GS what was last loaded (cpu->amd64_sreg).
# A load must be a selector Linux's GDT makes loadable -- SS 0x2b only; the
# others null or GDT entries 4, 5, 6 and 15 at any RPL -- else #GP with the
# selector's index and TI as the error code. A load into FS or GS sets that
# base to 0 (every loadable descriptor's base, and a null selector's on the
# Intel CPU AOK reports). gen.c has flushed the register cache and the rip.
# ---------------------------------------------------------------------------

// (emu/cpu.h's, which assembly cannot include)
#define AMD64_SREG_CS 1
#define AMD64_SREG_SS 2
#define AMD64_SREG_FS 4
#define AMD64_SREG_GS 5
#define AMD64_SEL_USER_CS 0x33
#define AMD64_SEL_USER_DS 0x2b

// w10 = the selector Sreg w0 reads. Clobbers x10.
.macro amd64_sreg_get
    mov  w10, AMD64_SEL_USER_CS
    cmp  w0, AMD64_SREG_CS
    b.eq .Lsg\@
    mov  w10, AMD64_SEL_USER_DS
    cmp  w0, AMD64_SREG_SS
    b.eq .Lsg\@
    mov  x10, CPU_amd64_sreg         /* (past an add's 12-bit immediate) */
    add  x10, x10, x0, lsl 1
    ldrh w10, [_cpu, x10]
.Lsg\@:
.endm

// Selector w10 into Sreg w0, or #GP. Clobbers x11.
.macro amd64_sreg_set
    cmp  w0, AMD64_SREG_SS
    b.ne .Lss1\@
    cmp  w10, AMD64_SEL_USER_DS
    b.ne amd64_sreg_gp
    b    .Lss9\@                    /* SS: it reads 0x2b anyway */
.Lss1\@:
    tbnz w10, 2, amd64_sreg_gp       /* an LDT selector: none here */
    lsr  w11, w10, 3
    cbz  w11, .Lss2\@                /* null */
    cmp  w11, 4
    b.lo amd64_sreg_gp
    cmp  w11, 6
    b.ls .Lss2\@
    cmp  w11, 15
    b.ne amd64_sreg_gp
.Lss2\@:
    mov  x11, CPU_amd64_sreg
    add  x11, x11, x0, lsl 1
    strh w10, [_cpu, x11]
    cmp  w0, AMD64_SREG_FS
    b.ne .Lss3\@
    str  xzr, [_cpu, CPU_tls_ptr]
    b    .Lss9\@
.Lss3\@:
    cmp  w0, AMD64_SREG_GS
    b.ne .Lss9\@
    str  xzr, [_cpu, CPU_amd64_gs_base]
.Lss9\@:
.endm

// #GP(w10 & 0xfffc) at the instruction (SIGSEGV, SI_KERNEL).
amd64_sreg_gp:
    str  xzr, [_cpu, CPU_segfault_addr]
    strb wzr, [_cpu, CPU_segfault_was_write]
    strb wzr, [_cpu, CPU_segfault_reported]
    and  w10, w10, 0xfffc
    mov  x0, INT_GPF_CODE_BASE
    orr  x0, x0, x10
    b    jit_exit

# MOV reg, Sreg: [sreg | dst << 4 | size << 8]: 16 bits keep the rest of the
# register, 32 and 64 zero-extend. gret 1.
.gadget amd64_sreg_to_reg
    ldr  x8, [_ip]
    and  w0, w8, 7
    amd64_sreg_get
    ubfx x9, x8, 4, 4
    ubfx x12, x8, 8, 7
    add  x13, _cpu, CPU_amd64_regs
    cmp  x12, 16
    b.ne 1f
    ldr  x14, [x13, x9, lsl 3]
    bfi  x14, x10, 0, 16
    mov  x10, x14
1:  str  x10, [x13, x9, lsl 3]
    gret_nomem 1

# MOV [mem], Sreg: two bytes, whatever the operand size. [meta][disp][next_ip]
# [sreg]. gret 4.
.gadget amd64_sreg_to_mem
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
    amd64_vwrite_prep 2, sreg_st
    ldr  x0, [_ip, 24]
    amd64_sreg_get
    strh w10, [x9]
    amd64_vwrite_done 2, sreg_st
    gret 4
    amd64_vwrite_bullshit 2, sreg_st

# MOV Sreg, reg: the low word. [sreg | src << 4]. gret 1.
.gadget amd64_sreg_from_reg
    ldr  x8, [_ip]
    and  w0, w8, 7
    ubfx x9, x8, 4, 4
    add  x13, _cpu, CPU_amd64_regs
    add  x13, x13, x9, lsl 3
    ldrh w10, [x13]
    amd64_sreg_set
    gret 1

# MOV Sreg, [mem]: two bytes. [meta][disp][next_ip][sreg]. gret 4.
.gadget amd64_sreg_from_mem
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
    amd64_vread_prep 2, sreg_ld
    ldrh w10, [x9]
    ldr  x0, [_ip, 24]
    amd64_sreg_set
    gret 4
    amd64_vread_bullshit 2, sreg_ld

# PUSH FS/GS: eight bytes, the selector zero-extended, or two with 0x66.
# POP FS/GS: eight (or two), the low word loaded; a #GP leaves RSP as it was.
# [sreg]. gret 1.
.macro amd64_gen_sreg_stack bytes
.gadget amd64_push_sreg\bytes
    ldr  x0, [_ip]
    amd64_sreg_get
    add  x14, _cpu, CPU_amd64_regs
    ldr  x9, [x14, 4*8]
    sub  x9, x9, \bytes
    amd64_vwrite_prep \bytes, push_sreg\bytes
.if \bytes == 2
    strh w10, [x9]
.else
    str  x10, [x9]
.endif
    amd64_vwrite_done \bytes, push_sreg\bytes
    add  x14, _cpu, CPU_amd64_regs
    ldr  x8, [x14, 4*8]
    sub  x8, x8, \bytes
    str  x8, [x14, 4*8]
    gret 1
    amd64_vwrite_bullshit \bytes, push_sreg\bytes

.gadget amd64_pop_sreg\bytes
    add  x14, _cpu, CPU_amd64_regs
    ldr  x9, [x14, 4*8]
    amd64_vread_prep \bytes, pop_sreg\bytes
    ldrh w10, [x9]
    ldr  x0, [_ip]
    amd64_sreg_set
    add  x14, _cpu, CPU_amd64_regs
    ldr  x8, [x14, 4*8]
    add  x8, x8, \bytes
    str  x8, [x14, 4*8]
    gret 1
    amd64_vread_bullshit \bytes, pop_sreg\bytes
.endm
amd64_gen_sreg_stack 2
amd64_gen_sreg_stack 8

# IRET (CF): IRETQ with REX.W, IRETD, IRETW with 0x66 -- from user mode a
# same-privilege return popping five slots of the operand size: RIP, CS,
# RFLAGS, RSP, SS (emu/amd64_interp.c's amd64_iret_op has camd's
# measurements). All five are read first (a fault in any is #PF, RSP as it
# was); then CS must be 0x33 and SS 0x2b in their low words, else #GP with
# that selector's index and TI (CS first; 0x23, which would leave 64-bit
# mode, is #GP(0)); a non-canonical RIP is #GP(0). RFLAGS goes in under
# POPF's rule. Nothing may sit on the stack across the reads (a fault leaves
# the gadget), so what is kept lives in the registers the read path
# preserves: x3 RIP; x0 CS | SS << 16 | RFLAGS << 32; x10 the guest RSP, then
# the new one. Ends the block. No operands.
.macro amd64_iret_slot bytes, i, id
    add  x9, x10, \i * \bytes
    amd64_vread_prep \bytes, \id
.if \bytes == 2
    ldrh w13, [x9]
.elseif \bytes == 4
    ldr  w13, [x9]
.else
    ldr  x13, [x9]
.endif
.endm
.macro amd64_gen_iret bytes, writable_hi
.gadget amd64_iret\bytes
    add  x14, _cpu, CPU_amd64_regs
    ldr  x10, [x14, 4*8]
    amd64_iret_slot \bytes, 1, iret\bytes\()_cs
    and  x0, x13, 0xffff
    amd64_iret_slot \bytes, 4, iret\bytes\()_ss
    and  x13, x13, 0xffff
    orr  x0, x0, x13, lsl 16
    amd64_iret_slot \bytes, 2, iret\bytes\()_fl
    mov  w13, w13
    orr  x0, x0, x13, lsl 32
    amd64_iret_slot \bytes, 0, iret\bytes\()_ip
    mov  x3, x13
    amd64_iret_slot \bytes, 3, iret\bytes\()_sp
    mov  x10, x13
    and  w13, w0, 0xffff
    cmp  w13, AMD64_SEL_USER_CS
    b.eq 1f
    mov  w10, w13
    cmp  w13, 0x23
    csel w10, wzr, w10, eq
    b    amd64_sreg_gp
1:  ubfx w13, w0, 16, 16
    cmp  w13, AMD64_SEL_USER_DS
    b.eq 2f
    mov  w10, w13
    b    amd64_sreg_gp
2:  sbfx x12, x3, 0, 48
    cmp  x12, x3
    b.ne amd64_branch_noncanonical
    lsr  x13, x0, 32                 /* RFLAGS: POPF's rule */
    ldr  w11, [_cpu, CPU_eflags]
    mov  w12, 0x4dd5
    movk w12, \writable_hi, lsl 16
    bic  w11, w11, w12
    and  w13, w13, w12
    orr  w11, w11, w13
    str  w11, [_cpu, CPU_eflags]
    and  w13, w11, 1
    strb w13, [_cpu, CPU_cf]
    ubfx w13, w11, 11, 1
    strb w13, [_cpu, CPU_of]
    strb wzr, [_cpu, CPU_flags_res]
    add  x14, _cpu, CPU_amd64_regs
    str  x10, [x14, 4*8]
    str  x3, [_cpu, CPU_amd64_rip]
    str  w3, [_cpu, CPU_eip]
    tbz  w11, 8, 3f                  /* TF: single-step from the target */
    mov  w0, INT_TIMER
    b    jit_exit
3:  b    jit_ret
    amd64_vread_bullshit \bytes, iret\bytes\()_cs
    amd64_vread_bullshit \bytes, iret\bytes\()_ss
    amd64_vread_bullshit \bytes, iret\bytes\()_fl
    amd64_vread_bullshit \bytes, iret\bytes\()_ip
    amd64_vread_bullshit \bytes, iret\bytes\()_sp
.endm
amd64_gen_iret 8, 0x24
amd64_gen_iret 4, 0x24
amd64_gen_iret 2, 0

# CLFLUSH / CLFLUSHOPT (0F AE /7, memory). Guest memory has one coherent view,
# so there is nothing to write back -- but the line must be mapped and
# readable, or it is a #PF, as on x86. Operands: [meta][disp][next_ip]. gret 3.
.gadget amd64_clflush
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
    amd64_vread_prep 1, clflush
    gret 3
    amd64_vread_bullshit 1, clflush

# CMPXCHG8B (0F C7 /1): compare EDX:EAX with the 8-byte operand; equal, store
# ECX:EBX there and set ZF; else load it into EDX:EAX (each half
# zero-extended) and clear ZF. No other flag changes; atomic, LOCK or not --
# an exclusive CAS when aligned, x86_lock_rmw when not.
# Operands: [meta][disp][next_ip]. gret 3.
.gadget amd64_cmpxchg8b_mem
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
    tst  x9, 7
    b.ne 8f
    amd64_vwrite_prep 8, cmpxchg8b
    add  x14, _cpu, CPU_amd64_regs
    ldr  w10, [x14]                  /* expected: edx:eax */
    ldr  w12, [x14, 16]
    orr  x10, x10, x12, lsl 32
    ldr  w3, [x14, 24]               /* desired: ecx:ebx */
    ldr  w12, [x14, 8]
    orr  x3, x3, x12, lsl 32
1:  ldaxr x13, [x9]
    cmp  x13, x10
    b.ne 2f
    stlxr w11, x3, [x9]
    cbnz w11, 1b
    b    4f
2:  clrex
4:  cmp  x13, x10
    cset w16, eq
    amd64_set_zf_only
    cbnz w16, 5f
    add  x14, _cpu, CPU_amd64_regs
    mov  w15, w13
    str  x15, [x14]                  /* rax = the low half, zero-extended */
    lsr  x15, x13, 32
    str  x15, [x14, 16]              /* rdx = the high half */
5:  gret 3
8:  /* misaligned: x86_lock_rmw(cpu, tlb, addr, 8, CMPXCHG, desired,
       expected, &old), as amd64_cmpxchg_mem64 does */
    add  x14, _cpu, CPU_amd64_regs
    ldr  w6, [x14]
    ldr  w12, [x14, 16]
    orr  x6, x6, x12, lsl 32
    ldr  w5, [x14, 24]
    ldr  w12, [x14, 8]
    orr  x5, x5, x12, lsl 32
    sub  sp, sp, 16
    mov  x7, sp
    save_c
    mov  x0, _cpu
    sub  x1, _tlb, TLB_entries
    mov  x2, x9
    mov  x3, 8
    mov  x4, 13
    bl   NAME(x86_lock_rmw)
    mov  x19, x0
    restore_c
    ldr  x13, [sp]
    add  sp, sp, 16
    cbnz w19, 9f
    add  x14, _cpu, CPU_amd64_regs
    ldr  w10, [x14]
    ldr  w12, [x14, 16]
    orr  x10, x10, x12, lsl 32
    b    4b
9:  mov  x0, x19                     /* INT_PF, segfault_addr already set */
    b    jit_exit
    amd64_vwrite_bullshit 8, cmpxchg8b

# CMPXCHG16B (REX.W 0F C7 /1): the same with RDX:RAX and RCX:RBX and a
# 16-byte operand, which must be 16-byte aligned (#GP: the meta word's ALIGN16
# bit, in amd64_vmem_addr). A pair load is single-copy atomic only with a
# successful store-exclusive, so a mismatch stores the old value back (as x86
# itself writes the operand back) and retries if that fails.
# Operands: [meta][disp][next_ip]. gret 3.
.gadget amd64_cmpxchg16b_mem
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
    amd64_vwrite_prep 16, cmpxchg16b
    add  x14, _cpu, CPU_amd64_regs
    ldr  x10, [x14]                  /* expected: rdx:rax */
    ldr  x12, [x14, 16]
    ldr  x3, [x14, 24]               /* desired: rcx:rbx */
    ldr  x4, [x14, 8]
1:  ldaxp x13, x15, [x9]
    cmp  x13, x10
    ccmp x15, x12, 0, eq
    b.ne 2f
    stlxp w11, x3, x4, [x9]
    cbnz w11, 1b
    mov  w16, 1
    b    4f
2:  stlxp w11, x13, x15, [x9]
    cbnz w11, 1b
    mov  w16, 0
4:  amd64_set_zf_only
    cbnz w16, 5f
    add  x14, _cpu, CPU_amd64_regs
    str  x13, [x14]
    str  x15, [x14, 16]
5:  gret 3
    amd64_vwrite_bullshit 16, cmpxchg16b

# XADD [mem], reg (0F C0, 0F C1), 8/16/32/64, with or without LOCK (atomic
# either way): [mem] += reg, reg = the old value, the flags those of the ADD.
# Aligned: a host exclusive add loop; misaligned: x86_lock_rmw.
# Operands: [meta][disp][next_ip]. gret 3.
.macro amd64_gen_xadd_mem name, vbytes, bits
.gadget amd64_\name
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
.if \vbytes > 1
    tst  x9, (\vbytes - 1)
    b.ne 8f
.endif
    amd64_vwrite_prep \vbytes, \name
    amd64_meta_reg_value \vbytes, 10 /* the addend */
.if \vbytes == 1
1:  ldaxrb w13, [x9]
    add  w11, w13, w10
    stlxrb w12, w11, [x9]
.elseif \vbytes == 2
1:  ldaxrh w13, [x9]
    add  w11, w13, w10
    stlxrh w12, w11, [x9]
.elseif \vbytes == 4
1:  ldaxr w13, [x9]
    add  w11, w13, w10
    stlxr w12, w11, [x9]
.else
1:  ldaxr x13, [x9]
    add  x11, x13, x10
    stlxr w12, x11, [x9]
.endif
    cbnz w12, 1b
4:  mov  x7, x13                     /* the old value */
    amd64_sized_addsub_flags add, \bits
    amd64_meta_reg_write \vbytes, 7
    gret 3

.if \vbytes > 1
8:  /* misaligned: x86_lock_rmw(cpu, tlb, addr, size, ADD, reg, 0, &old) */
    amd64_meta_reg_value \vbytes, 5
    sub  sp, sp, 16
    mov  x7, sp                      /* &old */
    save_c
    mov  x0, _cpu
    sub  x1, _tlb, TLB_entries
    mov  x2, x9
    mov  x3, \vbytes
    mov  x4, 0
    mov  x6, 0
    bl   NAME(x86_lock_rmw)
    mov  x19, x0
    restore_c
    ldr  x13, [sp]
    add  sp, sp, 16
    cbnz w19, 9f
    amd64_meta_reg_value \vbytes, 10
    b    4b
9:  mov  x0, x19
    b    jit_exit
.endif
    amd64_vwrite_bullshit \vbytes, \name
.endm
amd64_gen_xadd_mem xadd_mem8, 1, 8
amd64_gen_xadd_mem xadd_mem16, 2, 16
amd64_gen_xadd_mem xadd_mem32, 4, 32
amd64_gen_xadd_mem xadd_mem64, 8, 64

# ===========================================================================
# amd64 ALU with a memory operand, every width and form the narrower native
# families leave out: ADD OR ADC SBB AND SUB XOR CMP, and TEST (op 8), on
# r/m, reg / reg, r/m / r/m, imm, 8/16/32/64 bits, with LOCK on the RMW
# directions (an exclusive loop, or x86_lock_rmw when misaligned). The
# flags are computed at the operand width: the operands go at the top of 64
# bits so the host's carry and overflow are the width's; ADC fills the bits
# below with ones so its carry-in ripples into the operand (SBB's borrow
# does on its own), and the carry-in is read once, before any LOCK retry
# rewrites CF.
# The register cache is flushed before: x24-x26 are free.
# Operands: [meta][disp][next_ip][packed][imm], packed = op (0-3) |
# reg destination (4) | immediate source (5) | lock (6). gret 5.
# ===========================================================================

# x13 lhs, x10 rhs (zero-extended from \bits), op in x24, carry-in in x26 ->
# x15 the result (zero-extended), flags set. Ops: 0-7 the ALU (ADD OR ADC SBB
# AND SUB XOR CMP), 8 TEST, 10 NEG (0 - lhs; x13/x10 become 0/lhs), 11 NOT
# (no flags). x24 bit 24 keeps CF (INC, DEC: ADD/SUB 1). Clobbers x4-x7, x11,
# x12, x14, x16, x17.
.macro amd64_alu_op bits
    and  x7, x24, 0xf
    cmp  x7, 10
    b.ne .Lao_notneg_\@
    mov  x10, x13                    /* NEG: SUB from 0 */
    mov  x13, 0
    mov  x7, 5
    b    .Lao_go_\@
.Lao_notneg_\@:
    cmp  x7, 11
    b.ne .Lao_go_\@
    mvn  x15, x13                    /* NOT: no flags */
.if \bits < 64
    and  x15, x15, ((1 << \bits) - 1)
.endif
    b    .Lao_end_\@
.Lao_go_\@:
    cmp  x7, 1
    b.eq .Lao_or_\@
    cmp  x7, 4
    b.eq .Lao_and_\@
    cmp  x7, 8
    b.eq .Lao_and_\@                 /* TEST */
    cmp  x7, 6
    b.eq .Lao_xor_\@
    lsl  x4, x13, (64 - \bits)
    lsl  x5, x10, (64 - \bits)
    mov  x6, 0                       /* the carry into the operation */
    cmp  x7, 2
    b.eq .Lao_adc_\@
    cmp  x7, 3
    b.eq .Lao_sbb_\@
    cmp  x7, 0
    b.ne .Lao_sub_\@
    adds x7, x4, x5                  /* ADD */
    cset w14, cs
    cset w16, vs
    b    .Lao_arith_\@
.Lao_adc_\@:
    mov  x6, x26
.if \bits < 64
    cbz  x6, .Lao_adc1_\@
    orr  x4, x4, ((1 << (64 - \bits)) - 1)
.Lao_adc1_\@:
.endif
    cmp  x6, 1                       /* C = carry-in */
    adcs x7, x4, x5
    cset w14, cs
    cset w16, vs
    b    .Lao_arith_\@
.Lao_sbb_\@:
    mov  x6, x26                     /* the borrow ripples up through the */
    negs xzr, x6                     /* zero low bits: C = !carry-in */
    sbcs x7, x4, x5
    cset w14, cc
    cset w16, vs
    b    .Lao_arith_\@
.Lao_sub_\@:                         /* SUB, CMP */
    subs x7, x4, x5
    cset w14, cc
    cset w16, vs
.Lao_arith_\@:
    lsr  x15, x7, (64 - \bits)
    amd64_cached_set_addsub_flags (\bits - 1)
    b    .Lao_done_\@
.Lao_or_\@:
    orr  x15, x13, x10
    b    .Lao_logic_\@
.Lao_and_\@:
    and  x15, x13, x10
    b    .Lao_logic_\@
.Lao_xor_\@:
    eor  x15, x13, x10
.Lao_logic_\@:
    mov  x11, \bits
    amd64_cached_set_logic_flags x15, x11
.Lao_done_\@:
    tbz  x24, 24, .Lao_end_\@
    strb w26, [_cpu, CPU_cf]         /* INC/DEC: CF as it was */
    ldr  w17, [_cpu, CPU_eflags]
    bfi  w17, w26, 0, 1
    str  w17, [_cpu, CPU_eflags]
.Lao_end_\@:
.endm

.macro amd64_alu_load vb, n
.if \vb == 1
    ldrb w\n, [x9]
.elseif \vb == 2
    ldrh w\n, [x9]
.elseif \vb == 4
    ldr  w\n, [x9]
.else
    ldr  x\n, [x9]
.endif
.endm
.macro amd64_alu_store vb, n
.if \vb == 1
    strb w\n, [x9]
.elseif \vb == 2
    strh w\n, [x9]
.elseif \vb == 4
    str  w\n, [x9]
.else
    str  x\n, [x9]
.endif
.endm

.macro amd64_gen_alu_mem name, vb, bits
.gadget amd64_\name
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr                  /* x9 = guest address */
    ldr  x24, [_ip, 24]              /* packed */
    ldrb w26, [_cpu, CPU_cf]         /* the carry-in, once */
    cmp  w26, 0
    cset x26, ne
    tbz  x24, 5, 1f
    ldr  x10, [_ip, 32]              /* rhs: the immediate */
.if \bits < 64
    and  x10, x10, ((1 << \bits) - 1)
.endif
    b    2f
1:
    amd64_meta_reg_value \vb, 10     /* rhs: the register */
2:  mov  x25, x10
    mov  x0, x9                      /* the guest address, across the preps */
    tbnz x24, 4, 50f                 /* register destination */
    and  x8, x24, 0xf
    cmp  x8, 7
    b.eq 40f                         /* CMP, TEST: read only */
    cmp  x8, 8
    b.eq 40f
    tbnz x24, 6, 60f                 /* LOCK */
    amd64_vread_prep \vb, \name\()_r
    amd64_alu_load \vb, 13
    mov  x10, x25
    amd64_alu_op \bits
    mov  x10, x15                    /* the result, across the write prep */
    mov  x9, x0
    amd64_vwrite_prep \vb, \name\()_w
    amd64_alu_store \vb, 10
    amd64_vwrite_done \vb, \name\()_w
    gret 5
40:
    amd64_vread_prep \vb, \name\()_c
    amd64_alu_load \vb, 13
    mov  x10, x25
    amd64_alu_op \bits
    gret 5
50: /* reg <op>= [mem]: the memory value is the rhs */
    amd64_vread_prep \vb, \name\()_d
    amd64_alu_load \vb, 10
    amd64_meta_reg_value \vb, 13
    amd64_alu_op \bits
    and  x8, x24, 0xf
    cmp  x8, 7
    b.hs 51f
    mov  x10, x15                    /* the macro uses x15 itself */
    amd64_meta_reg_write \vb, 10
51: gret 5
60: /* LOCK */
.if \vb > 1
    tst  x9, (\vb - 1)
    b.ne 70f
.endif
    amd64_vwrite_prep \vb, \name\()_l
61:
.if \vb == 1
    ldaxrb w13, [x9]
.elseif \vb == 2
    ldaxrh w13, [x9]
.elseif \vb == 4
    ldaxr w13, [x9]
.else
    ldaxr x13, [x9]
.endif
    mov  x10, x25
    amd64_alu_op \bits
.if \vb == 1
    stlxrb w12, w15, [x9]
.elseif \vb == 2
    stlxrh w12, w15, [x9]
.elseif \vb == 4
    stlxr w12, w15, [x9]
.else
    stlxr w12, x15, [x9]
.endif
    cbnz w12, 61b
    gret 5
.if \vb > 1
70: /* misaligned LOCK: x86_lock_rmw(cpu, tlb, addr, size, op, rhs, cin, &old) */
    sub  sp, sp, 16
    mov  x7, sp
    save_c
    mov  x0, _cpu
    sub  x1, _tlb, TLB_entries
    mov  x2, x9
    mov  x3, \vb
    and  x4, x24, 0xf
    mov  x5, x25
    mov  x6, x26
    bl   NAME(x86_lock_rmw)
    mov  x19, x0
    restore_c
    ldr  x13, [sp]
    add  sp, sp, 16
    cbnz w19, 79f
    mov  x10, x25
    amd64_alu_op \bits               /* the flags of what was stored */
    gret 5
79: mov  x0, x19
    b    jit_exit
.endif
    amd64_vread_bullshit \vb, \name\()_r
    amd64_vwrite_bullshit \vb, \name\()_w
    amd64_vread_bullshit \vb, \name\()_c
    amd64_vread_bullshit \vb, \name\()_d
    amd64_vwrite_bullshit \vb, \name\()_l
.endm
amd64_gen_alu_mem alu_mem8, 1, 8
amd64_gen_alu_mem alu_mem16, 2, 16
amd64_gen_alu_mem alu_mem32, 4, 32
amd64_gen_alu_mem alu_mem64, 8, 64

# The same ALU, TEST and MOV (op 9) between two registers, every width the
# native register families leave out (8-bit with AH..BH, 16-bit, ADC/SBB).
# Operand: [packed], packed = op (0-3) | dst (4-7) | dst is AH..BH (8) |
# src (12-15) | src is AH..BH (16). gret 1. The alu_ri* variants take an
# immediate source instead: [packed][imm], gret 2.
.macro amd64_rr_read vb, n, sh
    ubfx x12, x24, (\sh), 4
    ldr  x\n, [x14, x12, lsl 3]
.if \vb == 1
    tbz  x24, (\sh + 4), .Lrr_lo_\@
    ubfx x\n, x\n, 8, 8
    b    .Lrr_done_\@
.Lrr_lo_\@:
    and  x\n, x\n, 0xff
.Lrr_done_\@:
.elseif \vb == 2
    and  x\n, x\n, 0xffff
.elseif \vb == 4
    mov  w\n, w\n
.endif
.endm
.macro amd64_gen_alu_rr name, vb, bits, imm=0
.gadget amd64_\name
    ldr  x24, [_ip]
    ldrb w26, [_cpu, CPU_cf]
    cmp  w26, 0
    cset x26, ne
    add  x14, _cpu, CPU_amd64_regs
    amd64_rr_read \vb, 13, 4         /* dst: the lhs */
.if \imm
    ldr  x10, [_ip, 8]               /* src: the immediate */
.if \bits < 64
    and  x10, x10, ((1 << \bits) - 1)
.endif
.else
    amd64_rr_read \vb, 10, 12        /* src: the rhs */
.endif
    and  x8, x24, 0xf
    cmp  x8, 9
    b.eq 1f
    amd64_alu_op \bits
    and  x8, x24, 0xf
    cmp  x8, 7
    b.eq 9f                          /* CMP, TEST: flags only */
    cmp  x8, 8
    b.eq 9f
    b    2f
1:  mov  x15, x10                    /* MOV: no flags */
2:  add  x14, _cpu, CPU_amd64_regs
    ubfx x12, x24, 4, 4
    ldr  x11, [x14, x12, lsl 3]
.if \vb == 1
    tbz  x24, 8, 3f
    bfi  x11, x15, 8, 8
    b    4f
3:  bfi  x11, x15, 0, 8
4:
.elseif \vb == 2
    bfi  x11, x15, 0, 16
.elseif \vb == 4
    mov  w11, w15
.else
    mov  x11, x15
.endif
    str  x11, [x14, x12, lsl 3]
9:
.if \imm
    gret_nomem 2
.else
    gret_nomem 1
.endif
.endm
amd64_gen_alu_rr alu_ri8, 1, 8, 1
amd64_gen_alu_rr alu_ri16, 2, 16, 1
amd64_gen_alu_rr alu_ri32, 4, 32, 1
amd64_gen_alu_rr alu_ri64, 8, 64, 1
amd64_gen_alu_rr alu_rr8, 1, 8
amd64_gen_alu_rr alu_rr16, 2, 16
amd64_gen_alu_rr alu_rr32, 4, 32
amd64_gen_alu_rr alu_rr64, 8, 64

# Write x\n into the register named by packed field \sh (AH..BH flag at
# \sh + 4 for a byte): 8/16 keep the rest, 32 zero-extends. x14 = the
# register file. Clobbers x11 x12.
.macro amd64_rr_write vb, n, sh
    ubfx x12, x24, (\sh), 4
    ldr  x11, [x14, x12, lsl 3]
.if \vb == 1
    tbz  x24, (\sh + 4), .Lrw_lo_\@
    bfi  x11, x\n, 8, 8
    b    .Lrw_done_\@
.Lrw_lo_\@:
    bfi  x11, x\n, 0, 8
.Lrw_done_\@:
.elseif \vb == 2
    bfi  x11, x\n, 0, 16
.elseif \vb == 4
    mov  w11, w\n
.else
    mov  x11, x\n
.endif
    str  x11, [x14, x12, lsl 3]
.endm

# CMPXCHG r/m, r and XADD r/m, r with a register destination (0F B0/B1,
# C0/C1, mod 3). [packed] as amd64_alu_rr's: dst (4-7) | dst AH..BH (8) |
# src (12-15) | src AH..BH (16). gret 1.
# CMPXCHG: the flags of CMP acc, dst; equal, dst = src; not, the
# accumulator = dst (AL/AX keep the rest of RAX, EAX zero-extends). Only the
# register written changes: a successful 32-bit compare leaves RAX's top
# half, a failed one the destination's (hardware: an AMD Ryzen).
.macro amd64_gen_cmpxchg_rr name, vb, bits
.gadget amd64_\name
    ldr  x24, [_ip]
    add  x14, _cpu, CPU_amd64_regs
    ldr  x13, [x14]                  /* the accumulator */
.if \vb == 1
    and  x13, x13, 0xff
.elseif \vb == 2
    and  x13, x13, 0xffff
.elseif \vb == 4
    mov  w13, w13
.endif
    amd64_rr_read \vb, 10, 4         /* dst */
    mov  x25, x10
    mov  x26, x13
    amd64_sized_addsub_flags sub, \bits
    add  x14, _cpu, CPU_amd64_regs
    cmp  x26, x25
    b.ne 1f
    amd64_rr_read \vb, 10, 12        /* src */
    amd64_rr_write \vb, 10, 4
    gret_nomem 1
1:  ldr  x11, [x14]
.if \vb == 1
    bfi  x11, x25, 0, 8
.elseif \vb == 2
    bfi  x11, x25, 0, 16
.elseif \vb == 4
    mov  w11, w25
.else
    mov  x11, x25
.endif
    str  x11, [x14]
    gret_nomem 1
.endm
amd64_gen_cmpxchg_rr cmpxchg_rr8, 1, 8
amd64_gen_cmpxchg_rr cmpxchg_rr16, 2, 16
amd64_gen_cmpxchg_rr cmpxchg_rr32, 4, 32
amd64_gen_cmpxchg_rr cmpxchg_rr64, 8, 64

# XADD: sum = dst + src with ADD's flags; src = the old dst, then dst = sum
# (so `xadd r, r` leaves the sum).
.macro amd64_gen_xadd_rr name, vb, bits
.gadget amd64_\name
    ldr  x24, [_ip]
    add  x14, _cpu, CPU_amd64_regs
    amd64_rr_read \vb, 13, 4         /* dst */
    amd64_rr_read \vb, 10, 12        /* src */
    mov  x25, x13
    amd64_sized_addsub_flags add, \bits
    mov  x26, x15
    add  x14, _cpu, CPU_amd64_regs
    amd64_rr_write \vb, 25, 12
    amd64_rr_write \vb, 26, 4
    gret_nomem 1
.endm
amd64_gen_xadd_rr xadd_rr8, 1, 8
amd64_gen_xadd_rr xadd_rr16, 2, 16
amd64_gen_xadd_rr xadd_rr32, 4, 32
amd64_gen_xadd_rr xadd_rr64, 8, 64

# XCHG reg, [mem] (86, 87), 8/16/32/64 -- implicitly locked whether or not
# the prefix is written, so the spinlock-release idiom. Aligned: a host
# exclusive swap; misaligned: x86_lock_rmw. The old value goes
# to the register (8/16 keep the rest, AH..BH for a byte; 32 zero-extends).
# [meta][disp][next_ip], gret 3.
.macro amd64_gen_xchg_mem name, vb
.gadget amd64_\name
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
.if \vb > 1
    tst  x9, (\vb - 1)
    b.ne 8f
.endif
    amd64_vwrite_prep \vb, \name
    amd64_meta_reg_value \vb, 10
    dmb  ish
.if \vb == 1
1:  ldaxrb w13, [x9]
    stlxrb w11, w10, [x9]
.elseif \vb == 2
1:  ldaxrh w13, [x9]
    stlxrh w11, w10, [x9]
.elseif \vb == 4
1:  ldaxr w13, [x9]
    stlxr w11, w10, [x9]
.else
1:  ldaxr x13, [x9]
    stlxr w11, x10, [x9]
.endif
    cbnz w11, 1b
    dmb  ish
    mov  x7, x13
    amd64_meta_reg_write \vb, 7
    gret 3
.if \vb > 1
8:  /* misaligned: x86_lock_rmw(cpu, tlb, addr, size, XCHG, value, 0, &old) */
    amd64_meta_reg_value \vb, 5
    sub  sp, sp, 16
    mov  x7, sp
    save_c
    mov  x0, _cpu
    sub  x1, _tlb, TLB_entries
    mov  x2, x9
    mov  x3, \vb
    mov  x4, 12
    mov  x6, 0
    bl   NAME(x86_lock_rmw)
    mov  x19, x0
    restore_c
    ldr  x7, [sp]
    add  sp, sp, 16
    cbnz w19, 9f
    amd64_meta_reg_write \vb, 7
    gret 3
9:  mov  x0, x19
    b    jit_exit
.endif
    amd64_vwrite_bullshit \vb, \name
.endm
amd64_gen_xchg_mem xchg_mem8, 1
amd64_gen_xchg_mem xchg_mem16, 2
amd64_gen_xchg_mem xchg_mem32, 4
amd64_gen_xchg_mem xchg_mem64, 8

# ===========================================================================
# Shifts and rotates, every width and count source the native shift family
# leaves out (memory operands, 8/16-bit, RCL/RCR): ROL ROR RCL RCR SHL SHR SAL
# (/6, as SHL -- what the hardware does) SAR, by 1 (D0/D1), CL (D2/D3) or
# imm8 (C0/C1). The count is masked to 5 bits (6 for 64); a masked count of 0
# changes nothing (a memory operand is still read). SHL/SHR/SAR set CF to
# the last bit out (SAR past the width: the sign), OF for a count of 1 (else
# 0), AF 0 and ZF/SF/PF from the result; ROL/ROR set CF, and OF for a count
# of 1, and nothing else; RCL/RCR rotate through CF, by count mod 9/17 for
# 8/16 bits.
# ===========================================================================

# x13 value (zero-extended from \bits), x6 the masked count (nonzero), x24
# bits 0-2 the subop -> x15 the result, flags. Clobbers x4, x5, x7, x10-x12,
# x14, x16, x17.
.macro amd64_shift_core bits
    and  x7, x24, 7
    cmp  x7, 2
    b.lo .Lsh_rot_\@
    cmp  x7, 4
    b.lo .Lsh_rc_\@
    cmp  x7, 5
    b.eq .Lsh_shr_\@
    cmp  x7, 7
    b.eq .Lsh_sar_\@
    /* SHL / SAL */
    lsl  x15, x13, x6
.if \bits < 64
    and  x15, x15, ((1 << \bits) - 1)
.endif
    mov  x14, 0                      /* CF: bit (bits - count), 0 past it */
    cmp  x6, \bits
    b.hi 1f
    mov  x4, \bits
    sub  x4, x4, x6
    lsr  x14, x13, x4
    and  x14, x14, 1
1:  mov  x16, 0                      /* OF (count 1): MSB(result) ^ CF */
    cmp  x6, 1
    b.ne .Lsh_flags_\@
    ubfx x16, x15, (\bits - 1), 1
    eor  x16, x16, x14
    b    .Lsh_flags_\@
.Lsh_shr_\@:
    lsr  x15, x13, x6
    mov  x14, 0
    cmp  x6, \bits
    b.hi 2f
    sub  x4, x6, 1
    lsr  x14, x13, x4
    and  x14, x14, 1
2:  mov  x16, 0
    cmp  x6, 1
    b.ne .Lsh_flags_\@
    ubfx x16, x13, (\bits - 1), 1    /* OF: the original MSB */
    b    .Lsh_flags_\@
.Lsh_sar_\@:
.if \bits < 64
    sbfx x4, x13, 0, \bits
.else
    mov  x4, x13
.endif
    asr  x15, x4, x6
.if \bits < 64
    and  x15, x15, ((1 << \bits) - 1)
.endif
    sub  x5, x6, 1
    asr  x14, x4, x5                 /* the last bit out; the sign past the width */
    and  x14, x14, 1
    mov  x16, 0
.Lsh_flags_\@:
    mov  x11, \bits
    mov  x5, x14                     /* the logic-flag macro uses w16/w17 */
    mov  x12, x16
    amd64_cached_set_logic_flags x15, x11   /* CF OF AF 0, ZF SF PF */
    strb w5, [_cpu, CPU_cf]
    strb w12, [_cpu, CPU_of]
    ldr  w16, [_cpu, CPU_eflags]
    orr  w16, w16, w5
    orr  w16, w16, w12, lsl 11
    str  w16, [_cpu, CPU_eflags]
    b    .Lsh_done_\@
.Lsh_rot_\@:                         /* ROL / ROR on the width */
    and  x4, x6, (\bits - 1)         /* count % bits */
    mov  x15, x13
    cbz  x4, 3f
    mov  x5, \bits
    sub  x5, x5, x4
    cbnz x7, 31f
    lsl  x10, x13, x4                /* ROL */
    lsr  x11, x13, x5
    b    32f
31: lsr  x10, x13, x4                /* ROR */
    lsl  x11, x13, x5
32: orr  x15, x10, x11
.if \bits < 64
    and  x15, x15, ((1 << \bits) - 1)
.endif
3:  cbnz x7, 33f
    and  x14, x15, 1                 /* ROL: CF = LSB; OF = MSB ^ CF */
    ubfx x16, x15, (\bits - 1), 1
    eor  x16, x16, x14
    b    34f
33: ubfx x14, x15, (\bits - 1), 1    /* ROR: CF = MSB; OF = MSB ^ MSB-1 */
    ubfx x16, x15, (\bits - 2), 1
    eor  x16, x16, x14
34: strb w14, [_cpu, CPU_cf]
    ldr  w17, [_cpu, CPU_eflags]
    bic  w17, w17, 1
    orr  w17, w17, w14
    cmp  x6, 1
    b.ne 35f
    strb w16, [_cpu, CPU_of]
    bic  w17, w17, (1 << 11)
    orr  w17, w17, w16, lsl 11
35: str  w17, [_cpu, CPU_eflags]
    b    .Lsh_done_\@
.Lsh_rc_\@:                          /* RCL / RCR, a bit at a time */
    mov  x4, x6
.if \bits < 32
    mov  x5, (\bits + 1)
    udiv x10, x4, x5
    msub x4, x10, x5, x4             /* count mod bits+1 */
.endif
    mov  x15, x13
    cbz  x4, .Lsh_done_\@            /* nothing changes */
    ldrb w14, [_cpu, CPU_cf]
    cmp  w14, 0
    cset x14, ne
    mov  x10, x4
4:  cmp  x7, 2
    b.ne 41f
    ubfx x11, x15, (\bits - 1), 1    /* RCL: the MSB goes out */
    lsl  x15, x15, 1
    orr  x15, x15, x14
    b    42f
41: and  x11, x15, 1                 /* RCR: the LSB goes out */
    lsr  x15, x15, 1
    orr  x15, x15, x14, lsl #(\bits - 1)
42:
.if \bits < 64
    and  x15, x15, ((1 << \bits) - 1)
.endif
    mov  x14, x11
    subs x10, x10, 1
    b.ne 4b
    strb w14, [_cpu, CPU_cf]
    ldr  w17, [_cpu, CPU_eflags]
    bic  w17, w17, 1
    orr  w17, w17, w14
    cmp  x4, 1
    b.ne 45f
    cmp  x7, 2
    b.ne 43f
    ubfx x16, x15, (\bits - 1), 1    /* RCL OF: MSB ^ CF */
    eor  x16, x16, x14
    b    44f
43: ubfx x16, x15, (\bits - 1), 1    /* RCR OF: MSB ^ MSB-1 */
    ubfx x11, x15, (\bits - 2), 1
    eor  x16, x16, x11
44: strb w16, [_cpu, CPU_of]
    bic  w17, w17, (1 << 11)
    orr  w17, w17, w16, lsl 11
45: str  w17, [_cpu, CPU_eflags]
.Lsh_done_\@:
.endm

# The count: packed bits 3-4 = 0 one, 1 CL, 2 the imm in bits 8-15; masked.
# -> x6. Clobbers x8.
.macro amd64_shift_count bits
    ubfx x8, x24, 3, 2
    mov  x6, 1
    cbz  x8, .Lsc_m_\@
    ubfx x6, x24, 8, 8
    cmp  x8, 2
    b.eq .Lsc_m_\@
    ldrb w6, [_cpu, CPU_amd64_regs + 8]   /* CL */
.Lsc_m_\@:
.if \bits == 64
    and  x6, x6, 63
.else
    and  x6, x6, 31
.endif
.endm

# Memory: [meta][disp][next_ip][packed], packed = subop (0-2) | count kind
# (3-4) | imm count (8-15). gret 4.
.macro amd64_gen_shift_mem name, vb, bits
.gadget amd64_\name
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
    ldr  x24, [_ip, 24]
    mov  x0, x9
    amd64_vread_prep \vb, \name\()_r
    amd64_alu_load \vb, 13
    amd64_shift_count \bits
    cbz  x6, 9f                      /* a masked count of 0: nothing */
    amd64_shift_core \bits
    mov  x10, x15
    mov  x9, x0
    amd64_vwrite_prep \vb, \name\()_w
    amd64_alu_store \vb, 10
    amd64_vwrite_done \vb, \name\()_w
9:  gret 4
    amd64_vread_bullshit \vb, \name\()_r
    amd64_vwrite_bullshit \vb, \name\()_w
.endm
amd64_gen_shift_mem shift_mem8, 1, 8
amd64_gen_shift_mem shift_mem16, 2, 16
amd64_gen_shift_mem shift_mem32, 4, 32
amd64_gen_shift_mem shift_mem64, 8, 64

# Register: [packed], packed as above | reg (16-19) | AH..BH (20). gret 1.
.macro amd64_gen_shift_rr name, vb, bits
.gadget amd64_\name
    ldr  x24, [_ip]
    add  x14, _cpu, CPU_amd64_regs
    ubfx x12, x24, 16, 4
    ldr  x13, [x14, x12, lsl 3]
.if \vb == 1
    tbz  x24, 20, 1f
    lsr  x13, x13, 8
1:  and  x13, x13, 0xff
.elseif \vb == 2
    and  x13, x13, 0xffff
.elseif \vb == 4
    mov  w13, w13
.endif
    amd64_shift_count \bits
    mov  x15, x13                    /* a count of 0: the value, unchanged -- */
    cbz  x6, 8f                      /* but a 32-bit register is still written */
    amd64_shift_core \bits
8:  add  x14, _cpu, CPU_amd64_regs
    ubfx x12, x24, 16, 4
    ldr  x11, [x14, x12, lsl 3]
.if \vb == 1
    tbz  x24, 20, 2f
    bfi  x11, x15, 8, 8
    b    3f
2:  bfi  x11, x15, 0, 8
3:
.elseif \vb == 2
    bfi  x11, x15, 0, 16
.elseif \vb == 4
    mov  w11, w15
.else
    mov  x11, x15
.endif
    str  x11, [x14, x12, lsl 3]
9:  gret_nomem 1
.endm
amd64_gen_shift_rr shift_rr8, 1, 8
amd64_gen_shift_rr shift_rr16, 2, 16
amd64_gen_shift_rr shift_rr32, 4, 32
amd64_gen_shift_rr shift_rr64, 8, 64

# SHLD/SHRD (0F A4/A5/AC/AD): dst <<= count shifting in the top of src, or
# >>= shifting in the bottom of it. The count (imm8 or CL) is masked to 5
# bits, 6 at 64; a masked count of 0 changes nothing (a 32-bit register is
# still written, zero-extended, as on hardware). Past 16 at 16 bits the SDM
# leaves the result undefined. CF is the last bit shifted out of dst; OF
# (defined for a count of 1) is MSB(result) ^ MSB(dst); SF ZF PF from the
# result; AF undefined (0 here).
# In: x13 = dst, x10 = src (both masked to the width), x6 = count (nonzero),
# x24 bit 0 = SHLD. Out: x15 = the result. Clobbers x4 x5 x11 x12 x14 x16 x17.
.macro amd64_dsh_core bits
    tbz  x24, 0, .Ldsh_r_\@
.if \bits == 64
    mov  x4, 64
    sub  x4, x4, x6
    lsl  x15, x13, x6
    lsr  x5, x10, x4
    orr  x15, x15, x5
    lsr  x14, x13, x4                /* CF: dst bit (64 - count) */
.else
    lsl  x4, x13, (64 - \bits)       /* dst:src at the top of a 64-bit word */
    orr  x4, x4, x10, lsl #(64 - 2 * \bits)
    lsl  x15, x4, x6
    lsr  x15, x15, (64 - \bits)
    mov  x5, 64
    sub  x5, x5, x6
    lsr  x14, x4, x5                 /* CF: the last bit out of the top */
.endif
    b    .Ldsh_f_\@
.Ldsh_r_\@:
.if \bits == 64
    mov  x4, 64
    sub  x4, x4, x6
    lsr  x15, x13, x6
    lsl  x5, x10, x4
    orr  x15, x15, x5
    sub  x4, x6, 1
    lsr  x14, x13, x4                /* CF: dst bit (count - 1) */
.else
    orr  x4, x13, x10, lsl \bits     /* src:dst */
    lsr  x15, x4, x6
    and  x15, x15, ((1 << \bits) - 1)
    sub  x5, x6, 1
    lsr  x14, x4, x5
.endif
.Ldsh_f_\@:
    and  x14, x14, 1
    eor  x16, x15, x13
    ubfx x16, x16, (\bits - 1), 1    /* OF: the sign changed */
    mov  x11, \bits
    mov  x5, x14                     /* the logic-flag macro uses w16/w17 */
    mov  x12, x16
    amd64_cached_set_logic_flags x15, x11   /* CF OF AF 0, ZF SF PF */
    strb w5, [_cpu, CPU_cf]
    strb w12, [_cpu, CPU_of]
    ldr  w16, [_cpu, CPU_eflags]
    orr  w16, w16, w5
    orr  w16, w16, w12, lsl 11
    str  w16, [_cpu, CPU_eflags]
.endm

# The count: packed bit 1 = CL, else the imm8 in bits 8-15; masked. -> x6.
.macro amd64_dsh_count bits
    ubfx x6, x24, 8, 8
    tbz  x24, 1, .Ldc_\@
    ldrb w6, [_cpu, CPU_amd64_regs + 8]   /* CL */
.Ldc_\@:
.if \bits == 64
    and  x6, x6, 63
.else
    and  x6, x6, 31
.endif
.endm

.macro amd64_dsh_mask vb, n
.if \vb == 2
    and  x\n, x\n, 0xffff
.elseif \vb == 4
    mov  w\n, w\n
.endif
.endm

# Memory destination: [meta][disp][next_ip][packed], packed = SHLD (0) | CL (1) |
# src register (4-7) | imm8 (8-15). gret 4.
.macro amd64_gen_dsh_mem name, vb, bits
.gadget amd64_\name
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
    ldr  x24, [_ip, 24]
    ubfx x12, x24, 4, 4
    add  x14, _cpu, CPU_amd64_regs
    ldr  x25, [x14, x12, lsl 3]      /* src: x25 survives the preps */
    mov  x0, x9
    amd64_vread_prep \vb, \name\()_r
    amd64_alu_load \vb, 13
    amd64_dsh_count \bits
    cbz  x6, 9f                      /* a masked count of 0: nothing */
    mov  x10, x25
    amd64_dsh_mask \vb, 10
    amd64_dsh_core \bits
    mov  x10, x15
    mov  x9, x0
    amd64_vwrite_prep \vb, \name\()_w
    amd64_alu_store \vb, 10
    amd64_vwrite_done \vb, \name\()_w
9:  gret 4
    amd64_vread_bullshit \vb, \name\()_r
    amd64_vwrite_bullshit \vb, \name\()_w
.endm
amd64_gen_dsh_mem dsh_mem16, 2, 16
amd64_gen_dsh_mem dsh_mem32, 4, 32
amd64_gen_dsh_mem dsh_mem64, 8, 64

# Register destination: [packed], packed as above | dst register (16-19). gret 1.
.macro amd64_gen_dsh_rr name, vb, bits
.gadget amd64_\name
    ldr  x24, [_ip]
    add  x14, _cpu, CPU_amd64_regs
    ubfx x12, x24, 16, 4
    ldr  x13, [x14, x12, lsl 3]
    ubfx x11, x24, 4, 4
    ldr  x10, [x14, x11, lsl 3]
    amd64_dsh_mask \vb, 13
    amd64_dsh_mask \vb, 10
    amd64_dsh_count \bits
    mov  x15, x13                    /* a count of 0: the value, unchanged -- */
    cbz  x6, 8f                      /* but a 32-bit register is still written */
    amd64_dsh_core \bits
8:  add  x14, _cpu, CPU_amd64_regs
    ubfx x12, x24, 16, 4
.if \vb == 2
    ldr  x11, [x14, x12, lsl 3]
    bfi  x11, x15, 0, 16
    str  x11, [x14, x12, lsl 3]
.else
    str  x15, [x14, x12, lsl 3]      /* 32-bit: x15 is zero-extended already */
.endif
    gret_nomem 1
.endm
amd64_gen_dsh_rr dsh_rr16, 2, 16
amd64_gen_dsh_rr dsh_rr32, 4, 32
amd64_gen_dsh_rr dsh_rr64, 8, 64

amd64_gen_imm_arith imm_arith32, 4, 31
amd64_gen_imm_arith imm_arith64, 8, 63

# amd64 imm-to-mem logic RMW: [mem] <op>= imm for OR (group /1), AND (/4), XOR (/6),
# mod!=3, 32/64. Like imm_arith but logic flags (CF=OF=0, ZF/SF/PF from result). The
# sign-extended immediate is operand 3; group is operand 4. TEST imm (0xf6/0xf7) is a
# different opcode and bridges. Operands: meta/disp/next_ip/imm/group -> gret 5.
.macro amd64_gen_imm_logic name, vbytes, ssize
.gadget amd64_\name
    ldr  x8, [_ip]                   /* meta */
    ldr  x9, [_ip, 8]                /* disp */
    amd64_vmem_addr                  /* x9 = guest effective address */
    mov  x0, x9                      /* x0 = guest addr (survives both preps) */
    amd64_vread_prep \vbytes, \name\()_r   /* x9 = host read addr */
.if \vbytes == 4
    ldr  w13, [x9]                   /* lhs = [mem] (32-bit) */
.else
    ldr  x13, [x9]                   /* lhs = [mem] (64-bit) */
.endif
    ldr  x10, [_ip, 24]             /* rhs = immediate (sign-extended) */
    ldr  x9, [_ip, 32]             /* group: 1=or, 4=and, 6=xor */
    cmp  x9, 4
    b.eq 1f
    cmp  x9, 6
    b.eq 2f
    orr  x15, x13, x10               /* OR (group /1) */
    b    3f
1:  and  x15, x13, x10
    b    3f
2:  eor  x15, x13, x10
3:
.if \vbytes == 4
    mov  w15, w15
.endif
    mov  x11, \ssize
    amd64_cached_set_logic_flags x15, x11
    mov  x10, x15                    /* result -> x10 (survives the write prep) */
    mov  x9, x0                      /* guest addr -> x9 */
    amd64_vwrite_prep \vbytes, \name\()_w
.if \vbytes == 4
    str  w10, [x9]
.else
    str  x10, [x9]
.endif
    amd64_vwrite_done \vbytes, \name\()_w
    gret 5
    amd64_vread_bullshit \vbytes, \name\()_r
    amd64_vwrite_bullshit \vbytes, \name\()_w
.endm

amd64_gen_imm_logic imm_logic32, 4, 32
amd64_gen_imm_logic imm_logic64, 8, 64

# amd64 CMP [mem], imm (group /7, 0x81/0x83), mod!=3, 32/64 -- the no-store sibling of
# imm_arith: read [mem]=lhs, subtract the immediate, set eager flags, write NOTHING.
# This is the SHA-512/crypt hot-loop bottleneck that was bridged (block-ending) for
# glibc/musl startup safety; the flags use the SAME amd64_cached_set_addsub_flags as
# native CMP 0x3b/0x39, so they are bit-exact by construction. Single vread (no dual
# prep, no write). Operands: meta(0)/disp(8)/next_ip(16)/imm(24) -> gret 4.
.macro amd64_gen_imm_cmp name, vbytes, sbit
.gadget amd64_\name
    ldr  x8, [_ip]                   /* meta */
    ldr  x9, [_ip, 8]                /* disp */
    amd64_vmem_addr                  /* x9 = effective address */
    amd64_vread_prep \vbytes, \name  /* x9 = host addr of [mem] */
.if \vbytes == 2
    /* 16-bit: compare in a 32-bit register on zero-extended halves; CF is the
       unsigned borrow out of bit 16 and OF the signed overflow at bit 15, both
       read from the 16-bit result rather than the host's 32-bit flags. */
    ldrh w13, [x9]                   /* lhs = [mem] (16-bit, zero-extended) */
    ldr  x10, [_ip, 24]             /* rhs = immediate (sign-extended) */
    and  w10, w10, 0xffff
    sub  w15, w13, w10
    lsr  w14, w15, 16               /* borrow: bit 16 set iff lhs < rhs */
    and  w14, w14, 1
    eor  w16, w13, w10               /* OF = (lhs^rhs) & (lhs^res), bit 15 */
    eor  w17, w13, w15
    and  w16, w16, w17
    lsr  w16, w16, 15
    and  w16, w16, 1
    and  w15, w15, 0xffff
.elseif \vbytes == 4
    ldr  w13, [x9]                   /* lhs = [mem] (32-bit) */
    ldr  x10, [_ip, 24]             /* rhs = immediate */
    mov  w13, w13
    mov  w10, w10
    subs w15, w13, w10
    cset w14, cc
    cset w16, vs
    mov  w15, w15
.else
    ldr  x13, [x9]                   /* lhs = [mem] (64-bit) */
    ldr  x10, [_ip, 24]             /* rhs = immediate */
    subs x15, x13, x10
    cset w14, cc
    cset w16, vs
.endif
    amd64_cached_set_addsub_flags \sbit
    gret 4
    amd64_vread_bullshit \vbytes, \name
.endm

amd64_gen_imm_cmp imm_cmp32, 4, 31
# 16-bit CMP [mem], imm (66 83 /7): 28 bridge sites, purely the operand-size form.
amd64_gen_imm_cmp imm_cmp16, 2, 15
amd64_gen_imm_cmp imm_cmp64, 8, 63

# amd64 CMP byte [mem], imm8 (0x80 /7), mod!=3 -- the byte sibling of imm_cmp, the
# other crypt hot-loop block-bridge. No store. 8-bit flags: operands are zero-extended
# to 0-255 so the 32-bit subs borrow == the 8-bit borrow (CF via cc); the 8-bit signed
# overflow (OF) is computed by hand ((lhs^rhs)&(lhs^res)&0x80); AF/ZF/SF/PF come from
# amd64_cached_set_addsub_flags with the 8-bit result and sign_bit=7. No encoded8
# concern -- the operand is memory. Operands: meta(0)/disp(8)/next_ip(16)/imm(24).
.gadget amd64_imm_cmp8
    ldr  x8, [_ip]                   /* meta */
    ldr  x9, [_ip, 8]                /* disp */
    amd64_vmem_addr                  /* x9 = effective address */
    amd64_vread_prep 1, imm_cmp8     /* x9 = host addr of the byte */
    ldrb w13, [x9]                   /* lhs = [mem] byte (0-255) */
    ldr  x10, [_ip, 24]             /* imm */
    and  w10, w10, 0xff              /* rhs = imm & 0xff */
    subs w15, w13, w10               /* 0-255 operands: 32-bit borrow == 8-bit borrow */
    cset w14, cc                     /* CF (borrow) */
    and  w15, w15, 0xff              /* 8-bit result */
    eor  w12, w13, w10               /* OF = (lhs^rhs) & (lhs^res) & 0x80 */
    eor  w17, w13, w15
    and  w12, w12, w17
    tst  w12, 0x80
    cset w16, ne                     /* OF */
    amd64_cached_set_addsub_flags 7
    gret 4
    amd64_vread_bullshit 1, imm_cmp8
