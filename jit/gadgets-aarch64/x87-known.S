# x87 with the stack's place worked out when the block is translated, i386.
#
# Compiled code has the x87 stack in one state each time it comes to a given
# instruction, so the translator (gen/x87_known.inc) takes TOP and the tags as
# they are when it translates a block, follows them through it, and gives each
# instruction its registers outright. That is a guess about the next time, so
# the gadget compares it with the truth -- TOP and the tags at once, in one
# load -- and one that does not hold costs time, never an answer:
#
#   [kx_<op>][K]...[<op>, as emitted without this][its words]
#
# The gadget here does the whole instruction (or run, as in x87-chain.S) if
# the guess holds and everything is easy, and steps over the ordinary one.
# Otherwise it changes nothing and goes on to it.
#
#   K  bits 0-15   what CPU_x87_valid and CPU_x87_top must hold (a halfword)
#      16-31       what they hold after
#      32-47       offset in cpu_state of register A, the one read, or read
#      48-63       and written; and of register B, the other, or the one pushed
#
# With no tags to test and no numbers to add up, what is left is the
# arithmetic, the check that an operand is a double, and the result's range.
# Everything is as x87-dbl.S has it, C1 included.

.macro kx_wait miss
    ldrh w10, [_cpu, CPU_fsw]
    tbnz w10, 7, \miss
.endm
# x0 = K, at [_ip, \at]; w16 = the mode
.macro kx_guard miss, at=0
    ldr x0, [_ip, \at]
    ldrh w8, [_cpu, CPU_x87_valid]
    ldrb w16, [_cpu, CPU_x87_mode]
    cmp w8, w0, uxth
    b.ne \miss
    tbz w16, XD_ARMED, \miss
.endm
.macro kx_a p
    ubfx \p, x0, 32, 16
    add \p, _cpu, \p
.endm
.macro kx_b p
    lsr \p, x0, 48
    add \p, _cpu, \p
.endm
.macro kx_stack
    lsr w8, w0, 16
    strh w8, [_cpu, CPU_x87_valid]
.endm
# The operation whose operands were \a and \b, xc_bin's last
.macro kx_rec a, b
    str \a, [_cpu, CPU_x87_rec]
    str \b, [_cpu, CPU_x87_rec + 8]
    mov w6, (XD_OP + xc_opn)
    xd_lazy w6
.endm
.macro kx_c1_0
    mov w6, XD_C1_0
    xd_lazy w6
.endm

# [K][<op>][word]. The whole of a register form: a miss runs what follows K.
.macro kx_reg_end
9:  gret_nomem 1
.endm

.macro kx_rr op
.gadget kx_\op\()_rr
    kx_wait 9f
    kx_guard 9f
    kx_a x12
    kx_b x13
    xd_ldd d0, x12, 9f
    xd_ldd d1, x13, 9f
    tbz w16, XD_DBL, 1f
    xc_bin \op, d2, d0, d1, 0, 9f
    str d2, [x12]
    kx_stack
    kx_rec d0, d1
    gret_nomem 3
1:  tbz w16, XD_SGL, 9f
    xc_bin \op, d2, d0, d1, 1, 9f
    str d2, [x12]
    kx_stack
    kx_rec d0, d1
    gret_nomem 3
    kx_reg_end
.endm
.irp op, add, sub, subr, mul, div, divr
    kx_rr \op
.endr

.gadget kx_com_rr
    kx_wait 9f
    kx_guard 9f
    kx_a x12
    kx_b x13
    xd_ldd d0, x12, 9f
    xd_ldd d1, x13, 9f
    xd_compare
    kx_stack
    gret_nomem 3
    kx_reg_end

.macro kx_comi
    kx_wait 9f
    kx_guard 9f
    kx_a x12
    kx_b x13
    xd_ldd d0, x12, 9f
    xd_ldd d1, x13, 9f
    kx_stack
    xd_comi_flags
.endm
.gadget kx_comi_rr
    kx_comi
    gret_nomem 3
    kx_reg_end
# [K][<fcomi>][word][jmp_<cond>][taken][else]
.irp cond, c, z, cz
.gadget kx_comi_j_\cond
    kx_comi
    .ifc \cond,c
        b.mi 1f
    .endif
    .ifc \cond,z
        b.eq 1f
    .endif
    .ifc \cond,cz
        b.ls 1f
    .endif
    ldr _ip, [_ip, 40]
    chain_ip
1:  ldr _ip, [_ip, 32]
    chain_ip
    kx_reg_end
.endr

# The copies move a register as it is, 80 bits or a double.
.gadget kx_fld_rr
    kx_wait 9f
    kx_guard 9f
    kx_a x12
    kx_b x13
    ldr q0, [x12]
    str q0, [x13]
    kx_stack
    kx_c1_0
    gret_nomem 3
    kx_reg_end
.gadget kx_fst_rr
    kx_wait 9f
    kx_guard 9f
    kx_a x12
    kx_b x13
    ldr q0, [x12]
    str q0, [x13]
    kx_stack
    kx_c1_0
    gret_nomem 3
    kx_reg_end
.gadget kx_fxch
    kx_wait 9f
    kx_guard 9f
    kx_a x12
    kx_b x13
    ldr q0, [x12]
    ldr q1, [x13]
    str q0, [x13]
    str q1, [x12]
    kx_c1_0
    gret_nomem 3
    kx_reg_end

.macro kx_sign name, op, imm
.gadget kx_\name
    kx_wait 9f
    kx_guard 9f
    kx_a x12
    ldp x5, x10, [x12]
    tbz x10, 63, 9f
    \op x5, x5, \imm
    str x5, [x12]
    kx_c1_0
    gret_nomem 3
    kx_reg_end
.endm
kx_sign fchs, eor, 0x8000000000000000
kx_sign fabs, and, 0x7fffffffffffffff

.macro kx_const name, value
.gadget kx_\name
    kx_wait 9f
    kx_guard 9f
    kx_b x13
    mov x5, \value
    mov x6, XD_MARK
    stp x5, x6, [x13]
    kx_stack
    kx_c1_0
    gret_nomem 3
    kx_reg_end
.endm
kx_const fld1, 0x3ff0000000000000
kx_const fldz, 0

# The memory forms: [K][orig_ip][<op>][orig_ip], the address in _addr, which
# the ordinary gadget wants back. A fault finds _ip at orig_ip, as ever.
.macro kx_mprep type, bits, id
    kx_wait .Lkxw_\id
    add _ip, _ip, 8
    mov x13, _xaddr
    \type\()_prep \bits, kx_\id
.endm
.macro kx_mem_end type, bits, id
.Lkxs_\id:
    mov _xaddr, x13
    gret_nomem 1
.Lkxw_\id:
    gret_nomem 2
    \type\()_bullshit \bits, kx_\id
.endm

.macro kx_marith op, kind, bits
.gadget kx_\op\()_\kind
    kx_mprep read, \bits, \op\()_\kind
    mov x9, _xaddr
    kx_guard .Lkxs_\op\()_\kind, -8
    kx_a x12
    xd_ldd d0, x12, .Lkxs_\op\()_\kind
    xd_ldm \kind, 1, .Lkxs_\op\()_\kind
    tbz w16, XD_DBL, 1f
    xc_bin \op, d2, d0, d1, 0, .Lkxs_\op\()_\kind
    str d2, [x12]
    kx_rec d0, d1
    gret 3
1:  tbz w16, XD_SGL, .Lkxs_\op\()_\kind
    xc_bin \op, d2, d0, d1, 1, .Lkxs_\op\()_\kind
    str d2, [x12]
    kx_rec d0, d1
    gret 3
    kx_mem_end read, \bits, \op\()_\kind
.endm
.irp op, add, sub, subr, mul, div, divr
    kx_marith \op, f32, 32
    kx_marith \op, f64, 64
    kx_marith \op, i32, 32
.endr

.macro kx_mcom kind, bits
.gadget kx_com_\kind
    kx_mprep read, \bits, com_\kind
    mov x9, _xaddr
    kx_guard .Lkxs_com_\kind, -8
    kx_a x12
    xd_ldd d0, x12, .Lkxs_com_\kind
    xd_ldm \kind, 1, .Lkxs_com_\kind
    xd_compare
    kx_stack
    gret 3
    kx_mem_end read, \bits, com_\kind
.endm
kx_mcom f32, 32
kx_mcom f64, 64

.macro kx_mld kind, bits
.gadget kx_ld_\kind
    kx_mprep read, \bits, ld_\kind
    mov x9, _xaddr
    kx_guard .Lkxs_ld_\kind, -8
    xd_ldm \kind, 1, .Lkxs_ld_\kind
    kx_b x12
    mov x6, XD_MARK
    str d1, [x12]
    str x6, [x12, 8]
    kx_stack
    kx_c1_0
    gret 3
    kx_mem_end read, \bits, ld_\kind
.endm
kx_mld f32, 32
kx_mld f64, 64
kx_mld i16, 16
kx_mld i32, 32
kx_mld i64, 64

# One gadget stores and pops, or not: K says.
.macro kx_mst kind, bits, st
.gadget kx_st_\kind
    kx_mprep write, \bits, st_\kind
    mov x19, _xaddr
    kx_guard .Lkxs_st_\kind, -8
    kx_a x12
    xd_ldd d0, x12, .Lkxs_st_\kind
    xdc_\kind .Lkxs_st_\kind
    \st
    x87m_wdone i386, \bits, kx_st_\kind
    ldr x0, [_ip, -8]
    kx_stack
    and w7, w7, 1
    add w7, w7, XD_C1_0
    xd_lazy w7
    gret 3
    kx_mem_end write, \bits, st_\kind
.endm
kx_mst f32, 32, x87s_w
kx_mst f64, 64, x87s_x
kx_mst i16, 16, x87s_h
kx_mst i32, 32, x87s_w
kx_mst i64, 64, x87s_x

# The runs of x87-chain.S. A is the multiply's register operand, B where the
# product goes; K2 bits 0-15 the third instruction's register, and 16-31 the
# multiply's other one, if that is not memory.
#   memory first: [K][K2][orig_ip] and the run as it was; else [K][K2] and that
.macro kx_chain_body push, op3, sgl, slow, words, mem
    xc_bin mul, d2, d0, d1, \sgl, \slow
    .ifb \op3
        str d2, [x12]
        .if \push
            mov x6, XD_MARK
            str x6, [x12, 8]
        .endif
        kx_stack
        kx_rec d0, d1
    .else
        and x11, x4, 0xffff
        add x11, _cpu, x11
        xd_ldd d3, x11, \slow
        xc_bin \op3, d4, d3, d2, \sgl, \slow
        str d2, [x12]
        .if \push
            mov x6, XD_MARK
            str x6, [x12, 8]
        .else
            kx_stack
        .endif
        str d4, [x11]
        kx_rec d3, d2
    .endif
    .if \mem
        gret \words
    .else
        gret_nomem \words
    .endif
.endm
.macro kx_chain name, kind, bits, push, words, op3
.gadget kx_\name
    .if \bits
        kx_wait .Lkxw_\name
        add _ip, _ip, 16
        mov x13, _xaddr
        read_prep \bits, kx_\name
        mov x9, _xaddr
        kx_guard .Lkxs_\name, -16
        ldr x4, [_ip, -8]
        xd_ldm \kind, 1, .Lkxs_\name
        kx_a x11
        kx_b x12
        xd_ldd d0, x11, .Lkxs_\name
    .else
        kx_wait .Lkxs_\name
        kx_guard .Lkxs_\name
        ldr x4, [_ip, 8]
        kx_a x11
        kx_b x12
        xd_ldd d0, x11, .Lkxs_\name
        ubfx x5, x4, 16, 16         // the other operand: what was loaded, if so
        add x13, _cpu, x5
        xd_ldd d1, x13, .Lkxs_\name
    .endif
    tbz w16, XD_DBL, 1f
    kx_chain_body \push, \op3, 0, .Lkxs_\name, \words, \bits
1:  tbz w16, XD_SGL, .Lkxs_\name
    kx_chain_body \push, \op3, 1, .Lkxs_\name, \words, \bits
.Lkxs_\name:
    .if \bits
        mov _xaddr, x13
        gret_nomem 1
.Lkxw_\name:
        gret_nomem 3
        read_bullshit \bits, kx_\name
    .else
        gret_nomem 2
    .endif
.endm
kx_chain ldmul_f32, f32, 32, 1, 5
kx_chain ldmul_f64, f64, 64, 1, 5
kx_chain ldmul_rr, rr, 0, 1, 6
.irp op, add, sub, subr
    kx_chain ldmul\op\()_f32, f32, 32, 1, 7, \op
    kx_chain ldmul\op\()_f64, f64, 64, 1, 7, \op
    kx_chain ldmul\op\()_rr, rr, 0, 1, 8, \op
    kx_chain mul\op\()_f32, f32, 32, 0, 5, \op
    kx_chain mul\op\()_f64, f64, 64, 0, 5, \op
    kx_chain mul\op\()_rr, rr, 0, 0, 6, \op
.endr

# Two instructions the second of which has the memory operand. If that faults,
# the first must be seen to be done, so these want the address in the TLB
# already, and leave everything else to the gadgets one at a time:
#
#   [these][K][skip][the first, as above][the second, as above]
#
# skip: bytes from its own word to what follows the pair.
.macro kx_skip
    ldr x10, [_ip, 8]
    add _ip, _ip, 8
    add _ip, _ip, x10
    gret
.endm
# x9 = the host's address for the guest's in \w (\x), which is kept; or \miss
.macro kx_fast type, bits, miss, w=w3, x=x3
    and w8, \w, 0xfff
    cmp x8, (0x1000-(\bits/8))
    b.hi \miss
    .ifc \type,write
        ldr x9, [_tlb, (-TLB_entries+TLB_mmu)]
        ldr x8, [_tlb, (-TLB_entries+TLB_mem_changes)]
        ldr x10, [x9, MMU_changes]
        cmp x8, x10
        b.ne \miss
        ldrb w9, [x9, MMU_requires_write_revalidate]
        cbnz w9, \miss
    .endif
    and w8, \w, 0xfffff000
    ubfx x9, \x, 12, TLB_BITS
    eor x9, x9, \x, lsr #(12 + TLB_BITS)
    mov w10, TLB_ENTRY_SIZE
    madd x9, x9, x10, _tlb
    .ifc \type,read
        ldr w10, [x9, TLB_ENTRY_page]
    .else
        ldr w10, [x9, TLB_ENTRY_page_if_writable]
    .endif
    cmp w8, w10
    b.ne \miss
    .ifc \type,write
        str w8, [_tlb, (-TLB_entries+TLB_dirty_page)]
    .endif
    ldr x10, [x9, TLB_ENTRY_data_minus_addr]
    add x9, x10, \x, uxtx
.endm

# FXCH ST(i) (A = ST(0), B = ST(i)); FST or FSTP m
.macro kx_xst kind, bits, st
.gadget kx_xst_\kind
    kx_wait 9f
    kx_guard 9f
    kx_fast write, \bits, 9f
    mov x19, x9
    kx_a x12
    kx_b x13
    xd_ldd d0, x13, 9f
    xdc_\kind 9f
    \st
    ldr q16, [x12]
    ldr q17, [x13]
    str q16, [x13]
    str q17, [x12]
    ldr x0, [_ip]
    kx_stack
    and w7, w7, 1
    add w7, w7, XD_C1_0
    xd_lazy w7
    kx_skip
9:  gret_nomem 2
.endm
kx_xst f32, 32, x87s_w
kx_xst f64, 64, x87s_x

# FXCH ST(i); F<op> m32
.macro kx_xarith op
.gadget kx_x\op\()_f32
    kx_wait 9f
    kx_guard 9f
    kx_fast read, 32, 9f
    kx_a x12
    kx_b x13
    xd_ldd d0, x13, 9f
    xd_ldm f32, 1, 9f
    tbz w16, XD_DBL, 1f
    xc_bin \op, d2, d0, d1, 0, 9f
    kx_xarith_end
1:  tbz w16, XD_SGL, 9f
    xc_bin \op, d2, d0, d1, 1, 9f
    kx_xarith_end
9:  gret_nomem 2
.endm
.macro kx_xarith_end
    ldr q16, [x12]
    str q16, [x13]
    mov x6, XD_MARK
    str d2, [x12]
    str x6, [x12, 8]
    kx_rec d0, d1
    kx_skip
.endm
.irp op, add, sub, subr, mul
    kx_xarith \op
.endr

# FLD m32; FMUL ST(0), ST(i); FADDP ST(1), ST(0); FADD m32: the last term of a
# matrix by a vector. Both operands are off one base register, and the second
# has to be in the first's page, whose translation it then uses.
#   [this][K][K2][skip][orig_ip][the run of three][the fourth]
# K2 as above, and in bits 32-63 the second's distance from the first.
.macro kx_quad_end sgl
    xc_bin mul, d2, d0, d1, \sgl, .Lkxs_quad
    xc_bin add, d4, d3, d2, \sgl, .Lkxs_quad
    xc_bin add, d6, d4, d7, \sgl, .Lkxs_quad
    mov x6, XD_MARK
    str d2, [x12]
    str x6, [x12, 8]
    str d6, [x11]
    kx_rec d4, d7
    ldr x10, [_ip, -8]
    add _ip, _ip, x10
    gret
.endm
.gadget kx_ldmuladdadd_f32
    kx_wait .Lkxw_quad
    add _ip, _ip, 24
    mov x13, _xaddr
    read_prep 32, kx_quad
    mov x9, _xaddr
    kx_guard .Lkxs_quad, -24
    ldr x4, [_ip, -16]
    and x5, x13, 0xfff
    add x14, x5, x4, asr 32
    cmp x5, 0xffc
    b.hi .Lkxs_quad
    cmp x14, 0xffc                  // (unsigned: before the page too)
    b.hi .Lkxs_quad
    xd_ldm f32, 1, .Lkxs_quad
    dmb ishld                       // the guest's loads in order
    add x9, x9, x4, asr 32
    xd_ldm f32, 7, .Lkxs_quad
    kx_a x14
    kx_b x12
    xd_ldd d0, x14, .Lkxs_quad
    and x11, x4, 0xffff
    add x11, _cpu, x11
    xd_ldd d3, x11, .Lkxs_quad
    tbz w16, XD_DBL, 1f
    kx_quad_end 0
1:  tbz w16, XD_SGL, .Lkxs_quad
    kx_quad_end 1
.Lkxs_quad:
    mov _xaddr, x13
    gret_nomem 1
.Lkxw_quad:
    gret_nomem 4
    read_bullshit 32, kx_quad

# FLD m32; FLD m32, each off a base register: [fold_kx_ld2_<base>_<base>]
# [the two displacements][K][skip][the first][the second], A and B the
# registers pushed. The prologue leaves the addresses in _addr and w14.
.gadget kx_ld2_f32
    kx_wait 9f
    kx_guard 9f
    kx_fast read, 32, 9f
    xd_ldm f32, 1, 9f
    dmb ishld                       // the guest's loads in order
    kx_fast read, 32, 9f, w14, x14
    xd_ldm f32, 7, 9f
    kx_a x12
    kx_b x13
    mov x6, XD_MARK
    str d1, [x12]
    str x6, [x12, 8]
    str d7, [x13]
    str x6, [x13, 8]
    kx_stack
    kx_c1_0
    kx_skip
9:  gret_nomem 2

.macro kx_ld2_one n1, r1, n2, r2
.gadget fold_kx_ld2_\n1\()_\n2
    ldr x14, [_ip], 8
    add _addr, w14, \r1
    lsr x14, x14, 32
    add w14, w14, \r2
    b NAME(gadget_kx_ld2_f32)
    .pushsection_rodata
    .quad NAME(gadget_fold_kx_ld2_\n1\()_\n2)
    .popsection
.endm
.macro kx_ld2_row n1, r1
    kx_ld2_one \n1, \r1, reg_a, eax
    kx_ld2_one \n1, \r1, reg_c, ecx
    kx_ld2_one \n1, \r1, reg_d, edx
    kx_ld2_one \n1, \r1, reg_b, ebx
    kx_ld2_one \n1, \r1, reg_sp, esp
    kx_ld2_one \n1, \r1, reg_bp, ebp
    kx_ld2_one \n1, \r1, reg_si, esi
    kx_ld2_one \n1, \r1, reg_di, edi
.endm
# by the first's base times 8, and the second's, in modrm order
.pushsection_rodata
.balign 8
.global.name kx_ld2_table
.popsection
kx_ld2_row reg_a, eax
kx_ld2_row reg_c, ecx
kx_ld2_row reg_d, edx
kx_ld2_row reg_b, ebx
kx_ld2_row reg_sp, esp
kx_ld2_row reg_bp, ebp
kx_ld2_row reg_si, esi
kx_ld2_row reg_di, edi
