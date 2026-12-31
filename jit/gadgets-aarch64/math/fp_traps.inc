# ===========================================================================
# Unmasked SSE and AVX floating-point exceptions (#XM), both x86 guests.
#
# The gadgets do their arithmetic with every exception masked and leave what
# it raised in the host's FPSR (and, for DE and what FTZ does, in MXCSR). Once
# a process has unmasked one, jit.fp_traps is set, its blocks are translated
# again, and every instruction that can raise something sits between these two:
#
#   x86_xm_before [word]      keeps what the instruction may write
#   x86_xm_after  [word][ip]  an unmasked exception: puts all of that back and
#                             leaves with INT_XM at ip, MXCSR holding what
#                             x86 reports
#
# so nobody else pays, and nothing depends on the host's own FP traps. With
# everything masked again, each is a load and a test.
#
# What x86 reports (SDM Vol. 1 11.5.2, 11.5.3): the exceptions found before
# computing (IE, DE, ZE) come first, and with one of those unmasked nothing is
# computed, so OE, UE and PE are not reported. With UE unmasked, a tiny result
# raises it even when exact, and FTZ does nothing. One thing differs from the
# hardware: with OE or UE unmasked, PE is that of the result as the masked
# operation rounds it, not of the one with its exponent wrapped.
#
# Not undone: VCVTPS2PH's store to memory.
#
# Word: [destination vector register (0-4) | amd64 (5) | what an exact tiny
#        result would be: 0 nothing, 1 single, 2 double, 3 half (6-7) | its
#        width: 0 one element, 1 128, 2 256, 3 512 (8-9) | the EVEX opmask
#        (10-12) | writes an MMX register (13)]
# ===========================================================================

#define XM_MXCSR (LOCAL_xm + 0)              /* MXCSR and the sticky flags before */
#define XM_FLAGS (LOCAL_xm + 8)              /* eflags, cf and of, res, op1, op2, flags_res */
#define XM_GPR (LOCAL_xm + 32)
#define XM_VEC (LOCAL_xm + 160)
#define XM_K (LOCAL_xm + 224)
#define XM_FP (LOCAL_xm + 288)

# \out = the host's flags in \in as MXCSR's. Clobbers \t.
.macro xm_fold out, in, t
    and  \out, \in, 1                    /* IOC -> IE */
    ubfx \t, \in, 7, 1                   /* IDC -> DE */
    orr  \out, \out, \t, lsl 1
    ubfx \t, \in, 1, 4                   /* DZC OFC UFC IXC -> ZE OE UE PE */
    orr  \out, \out, \t, lsl 2
.endm
.macro xm_addr out, off
    mov  \out, \off
    add  \out, _cpu, \out
.endm
.macro xm_copy64 to, from                /* clobbers v0-v3 */
    ldp  q0, q1, [\from]
    ldp  q2, q3, [\from, 32]
    stp  q0, q1, [\to]
    stp  q2, q3, [\to, 32]
.endm

.gadget x86_xm_before
    ldr  w12, [_cpu, CPU_mxcsr]
    mvn  w13, w12
    ubfx w13, w13, 7, 6                  /* the unmasked ones */
    cbz  w13, 9f
    x87_settle_first
    mrs  x14, fpsr
    xm_fold w15, w14, w16
    orr  w15, w15, w12
    xm_addr x10, XM_MXCSR
    str  w15, [x10]
    # What is unmasked must start clear, so that what is set after is this
    # instruction's; and FTZ is not for an unmasked underflow. Rare: the rest
    # of MXCSR waits in mxcsr_held, where fpenv_exit finds it if the
    # instruction faults.
    and  w16, w15, 0x3f
    and  w16, w16, w13
    ubfx w17, w12, 15, 1
    and  w17, w17, w13, lsr 4
    orr  w16, w16, w17
    cbz  w16, 1f
    str  w15, [_cpu, CPU_mxcsr_held]
    and  w12, w12, ~0x3f
    bic  w12, w12, w17, lsl 15
    str  w12, [_cpu, CPU_mxcsr]
    msr  fpsr, xzr
1:  ldr  x8, [_ip]
    ldr  w9, [_cpu, CPU_eflags]
    ldrb w11, [_cpu, CPU_cf]
    ldrb w12, [_cpu, CPU_of]
    orr  w11, w11, w12, lsl 8
    stp  w9, w11, [x10, (XM_FLAGS - XM_MXCSR)]
    ldr  w9, [_cpu, CPU_res]
    ldr  w11, [_cpu, CPU_op1]
    stp  w9, w11, [x10, (XM_FLAGS - XM_MXCSR + 8)]
    ldr  w9, [_cpu, CPU_op2]
    ldrb w11, [_cpu, CPU_flags_res]
    stp  w9, w11, [x10, (XM_FLAGS - XM_MXCSR + 16)]
    xm_addr x10, XM_GPR
    tbnz x8, 5, 2f
    stp  x20, x21, [x10]                 /* i386's registers are here */
    stp  x22, x23, [x10, 16]
    stp  x24, x25, [x10, 32]
    stp  x26, x27, [x10, 48]
    b    3f
2:  add  x11, _cpu, CPU_amd64_regs       /* amd64's written back by gen.c */
    xm_copy64 x10, x11
    add  x10, x10, 64
    add  x11, x11, 64
    xm_copy64 x10, x11
3:  and  w10, w8, 31
    xm_addr x12, XM_VEC
    mov  w13, 0
4:  evx_qaddr x14, w10, w13
    ldr  q0, [x14]
    str  q0, [x12], 16
    add  w13, w13, 1
    cmp  w13, 4
    b.lo 4b
    xm_addr x10, XM_K
    xm_addr x11, CPU_avx512_k
    xm_copy64 x10, x11
    tbz  x8, 13, 9f
    xm_addr x10, XM_FP
    xm_addr x11, CPU_fp
    xm_copy64 x10, x11
    add  x10, x10, 64
    add  x11, x11, 64
    xm_copy64 x10, x11
9:  gret_nomem 1

.gadget x86_xm_after
    ldr  w12, [_cpu, CPU_mxcsr]
    mvn  w13, w12
    ubfx w13, w13, 7, 6
    cbz  w13, 9f
    mrs  x14, fpsr
    xm_fold w15, w14, w16
    orr  w15, w15, w12
    and  w15, w15, 0x3f
    ldr  x8, [_ip]
    tbz  w13, 4, x86_xm_check
    ubfx w9, w8, 6, 2
    cbnz w9, x86_xm_tiny
x86_xm_check:
    tst  w15, w13
    b.ne x86_xm_raise
    ldr  w9, [_cpu, CPU_mxcsr_held]
    cbz  w9, 9f
    orr  w9, w9, w15
    str  w9, [_cpu, CPU_mxcsr]
    str  wzr, [_cpu, CPU_mxcsr_held]
    msr  fpsr, xzr
9:  gret_nomem 2

# UE unmasked: is any element of the result, nonzero, below the smallest
# normal? Exact ones the host says nothing of. w9: the element type.
x86_xm_tiny:
    mov  w6, w15                         /* (evx_qaddr clobbers x15) */
    and  w10, w8, 31
    ubfx w16, w8, 8, 2
    mov  w17, 1
    lsl  w17, w17, w16
    lsr  w17, w17, 1                     /* quarters; 0: one element */
    ubfx w11, w8, 10, 3
    mov  x7, -1                          /* the elements the opmask leaves */
    cbz  w11, 1f
    xm_addr x7, CPU_avx512_k
    ldr  x7, [x7, x11, lsl 3]
1:  cbnz w17, 2f
    mov  w17, 1
    and  x7, x7, 1
2:  mov  w16, 0
3:  evx_qaddr x14, w10, w16
    ldr  q0, [x14]
    cmp  w9, 2
    b.hi 5f
    b.eq 4f
    movi v1.4s, 0x7f, msl 16             /* single: the mantissa */
    movi v2.4s, 0xff, lsl 24
    mvni v3.4s, 0x80, lsl 24
    and  v2.16b, v2.16b, v3.16b
    movi v3.4s, 0x80, lsl 16
    orr  v2.16b, v2.16b, v3.16b          /* 0x7f800000 */
    cmtst v1.4s, v0.4s, v1.4s
    cmtst v2.4s, v0.4s, v2.4s
    bic  v0.16b, v1.16b, v2.16b
    adr  x11, xm_bits32
    ldr  q3, [x11]
    dup  v2.4s, w7
    cmtst v2.4s, v2.4s, v3.4s
    lsr  x7, x7, 4
    b    6f
4:  mov  x11, 0x000fffffffffffff
    dup  v1.2d, x11
    mov  x11, 0x7ff0000000000000
    dup  v2.2d, x11
    cmtst v1.2d, v0.2d, v1.2d
    cmtst v2.2d, v0.2d, v2.2d
    bic  v0.16b, v1.16b, v2.16b
    adr  x11, xm_bits64
    ldr  q3, [x11]
    dup  v2.2d, x7
    cmtst v2.2d, v2.2d, v3.2d
    lsr  x7, x7, 2
    b    6f
5:  mov  w11, 0x03ff
    dup  v1.8h, w11
    movi v2.8h, 0x7c, lsl 8
    cmtst v1.8h, v0.8h, v1.8h
    cmtst v2.8h, v0.8h, v2.8h
    bic  v0.16b, v1.16b, v2.16b
    adr  x11, xm_bits16
    ldr  q3, [x11]
    dup  v2.8h, w7
    cmtst v2.8h, v2.8h, v3.8h
    lsr  x7, x7, 8
6:  and  v0.16b, v0.16b, v2.16b
    umaxv b0, v0.16b
    umov w11, v0.b[0]
    cbz  w11, 7f
    orr  w6, w6, 0x10
7:  add  w16, w16, 1
    cmp  w16, w17
    b.lo 3b
    mov  w15, w6
    b    x86_xm_check
.balign 16
xm_bits32: .long 1, 2, 4, 8
xm_bits64: .quad 1, 2
xm_bits16: .hword 1, 2, 4, 8, 16, 32, 64, 128

# w12 MXCSR, w13 what is unmasked, w15 what was raised, x8 the word.
x86_xm_raise:
    and  w14, w13, 7
    tst  w15, w14
    b.eq 1f
    and  w15, w15, 7
1:  xm_addr x10, XM_MXCSR
    ldr  w9, [x10]                       /* as it was, sticky flags too */
    orr  w9, w9, w15
    str  w9, [_cpu, CPU_mxcsr]
    str  wzr, [_cpu, CPU_mxcsr_held]
    msr  fpsr, xzr
    ldp  w9, w11, [x10, (XM_FLAGS - XM_MXCSR)]
    str  w9, [_cpu, CPU_eflags]
    strb w11, [_cpu, CPU_cf]
    lsr  w11, w11, 8
    strb w11, [_cpu, CPU_of]
    ldp  w9, w11, [x10, (XM_FLAGS - XM_MXCSR + 8)]
    str  w9, [_cpu, CPU_res]
    str  w11, [_cpu, CPU_op1]
    ldp  w9, w11, [x10, (XM_FLAGS - XM_MXCSR + 16)]
    str  w9, [_cpu, CPU_op2]
    strb w11, [_cpu, CPU_flags_res]
    and  w10, w8, 31
    xm_addr x12, XM_VEC
    mov  w13, 0
2:  evx_qaddr x14, w10, w13
    ldr  q0, [x12], 16
    str  q0, [x14]
    add  w13, w13, 1
    cmp  w13, 4
    b.lo 2b
    xm_addr x10, XM_K
    xm_addr x11, CPU_avx512_k
    xm_copy64 x11, x10
    tbz  x8, 13, 3f
    xm_addr x10, XM_FP
    xm_addr x11, CPU_fp
    xm_copy64 x11, x10
    add  x10, x10, 64
    add  x11, x11, 64
    xm_copy64 x11, x10
3:  xm_addr x10, XM_GPR
    ldr  x9, [_ip, 8]
    tbnz x8, 5, 4f
    ldp  x20, x21, [x10]
    ldp  x22, x23, [x10, 16]
    ldp  x24, x25, [x10, 32]
    ldp  x26, x27, [x10, 48]
    b    5f
4:  add  x11, _cpu, CPU_amd64_regs
    xm_copy64 x11, x10
    add  x10, x10, 64
    add  x11, x11, 64
    xm_copy64 x11, x10
    str  x9, [_cpu, CPU_amd64_rip]
5:  mov  eip, w9
    mov  x0, INT_XM
    b    jit_exit

# After LDMXCSR, FXRSTOR or XRSTOR in a block translated without the pair
# above: [the next instruction | (1 for amd64, 2 for amd64 with its register
# cache live) << 56]. An exception unmasked leaves for C, which sets
# jit.fp_traps and drops every block (jit.c jit_fp_traps_on).
.gadget x86_xm_enabled
    ldr  w12, [_cpu, CPU_mxcsr]
    mvn  w13, w12
    tst  w13, (0x3f << 7)
    b.ne 1f
    gret_nomem 1
1:  ldr  x8, [_ip]
    ubfx x9, x8, 0, 48
    lsr  x8, x8, 56
    cbz  w8, 3f
    str  x9, [_cpu, CPU_amd64_rip]
    tbz  w8, 1, 3f
    add  x10, _cpu, CPU_amd64_regs
    stp  x20, x22, [x10]
    stp  x23, x21, [x10, 16]
    stp  x27, x26, [x10, 32]
    stp  x24, x25, [x10, 48]
3:  mov  eip, w9
    mov  x0, INT_TIMER
    b    jit_exit
