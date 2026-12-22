# Part of math.S, which #includes it here: the string instructions, misaligned
# LOCK, the system-descriptor instructions, CPUID and XLAT, the stack and
# indirect branches, and the memory MOV and ALU forms. Not assembled on its
# own: the pieces share math.S's macros, defined as it goes, and its AMD64_NF
# switch, so they are assembled in order as one file into libish_emu_math.

# ===========================================================================
# amd64 string instructions: MOVS STOS LODS SCAS CMPS, 1/2/4/8 bytes, with or
# without REP/REPE (F3) / REPNE (F2), the 0x67 address size (ESI/EDI/ECX, a
# 32-bit update), and an FS/GS override on the DS:RSI operand (MOVS, LODS,
# CMPS; ES:RDI cannot be overridden). DF picks the direction. Per element
# through the read/write preps, with RCX/RSI/RDI written back after each one:
# a fault leaves them as the restart state with rip at the instruction. A REP
# checks for a poke every 256 elements and leaves at the instruction, so it
# stays interruptible. Forward REP MOVS/STOS with 64-bit addressing moves a
# page span at a time instead (a MOVS whose destination overlaps the source
# ahead of it -- the byte-smearing case -- stays per element).
# The register cache is flushed before, so x20-x26 hold the loop state:
# x20 count, x21 rsi, x22 rdi, x23 step (+-size), x24 packed, x25 rax,
# x26 the poke countdown.
# Code stream: [packed][start_ip][next_ip], packed = rep (0-1: 0 none, 1 F3,
# 2 F2) | addr32 (2) | fs (3) | gs (4). gret 3.

# x9 += the source segment's base
.macro amd64_str_seg
    tbz  x24, 3, .Lss_fs_\@
    ldr  x8, [_cpu, CPU_tls_ptr]
    add  x9, x9, x8
.Lss_fs_\@:
    tbz  x24, 4, .Lss_gs_\@
    ldr  x8, [_cpu, CPU_amd64_gs_base]
    add  x9, x9, x8
.Lss_gs_\@:
.endm

.macro amd64_str_load vb, n, src
.if \vb == 1
    ldrb w\n, [\src]
.elseif \vb == 2
    ldrh w\n, [\src]
.elseif \vb == 4
    ldr  w\n, [\src]
.else
    ldr  x\n, [\src]
.endif
.endm

# CMP lhs (x13), rhs (x10), both zero-extended from \bits -> flags; x15 =
# the result.
.macro amd64_str_cmp_flags bits
.if \bits == 64
    subs x15, x13, x10
    cset w14, cc
    cset w16, vs
.else
    lsl  x4, x13, (64 - \bits)
    lsl  x5, x10, (64 - \bits)
    subs x6, x4, x5
    cset w14, cc
    cset w16, vs
    lsr  x15, x6, (64 - \bits)
.endif
    amd64_cached_set_addsub_flags (\bits - 1)
.endm

# The registers back to CPU state: RSI, RDI, and RCX under a REP; 32-bit
# under 0x67.
.macro amd64_str_store_regs
    tbz  x24, 2, .Lsr_64_\@
    mov  w20, w20
    mov  w21, w21
    mov  w22, w22
.Lsr_64_\@:
    add  x14, _cpu, CPU_amd64_regs
    str  x21, [x14, 6*8]
    str  x22, [x14, 7*8]
    tst  x24, 3
    b.eq .Lsr_norep_\@
    str  x20, [x14, 1*8]
.Lsr_norep_\@:
.endm

.macro amd64_gen_string op, vb, bits, lg
.gadget amd64_str_\op\vb
    ldr  x24, [_ip]
    add  x14, _cpu, CPU_amd64_regs
    ldr  x20, [x14, 1*8]
    ldr  x21, [x14, 6*8]
    ldr  x22, [x14, 7*8]
    ldr  x25, [x14]
    tbz  x24, 2, 1f
    mov  w20, w20
    mov  w21, w21
    mov  w22, w22
1:  ldr  w8, [_cpu, CPU_eflags]
    mov  x23, \vb
    tbz  w8, 10, 2f
    neg  x23, x23
2:  mov  x26, 256
    tst  x24, 3
    b.eq 30f                         /* no REP: one element */

.ifc \op,movs
    /* forward REP MOVS, 64-bit addressing, no source override: page spans */
    tbnz x23, 63, 20f
    tst  x24, (4 | 8 | 16)
    b.ne 20f
40: cbz  x20, 90f
    and  x8, x22, 0xfff
    mov  x9, 0x1000
    sub  x9, x9, x8                  /* bytes to the destination's page end */
    and  x8, x21, 0xfff
    mov  x10, 0x1000
    sub  x10, x10, x8
    cmp  x9, x10
    csel x9, x9, x10, lo             /* the nearer page end */
    lsr  x9, x9, \lg
    cmp  x9, x20
    csel x9, x9, x20, lo             /* x9 = whole elements in this span */
    cbz  x9, 20f                     /* an element straddles a page */
    lsl  x26, x9, \lg   /* bytes */
    cmp  x22, x21                    /* destination ahead of the source and */
    b.ls 41f                         /* inside this span: element by element */
    sub  x8, x22, x21
    cmp  x8, x26
    b.lo 20f
41: mov  x9, x21
    amd64_vread_prep 1, str_\op\vb\()_bs
    mov  x10, x9                     /* host source (x10 survives a C call) */
    mov  x9, x22
    amd64_vwrite_prep 1, str_\op\vb\()_bd
    mov  x11, x26
    bl   amd64_str_copy              /* x9 <- x10, x11 bytes */
    lsr  x8, x26, \lg
    sub  x20, x20, x8
    add  x21, x21, x26
    add  x22, x22, x26
    amd64_str_store_regs
    cbz  x20, 90f
    ldr  x8, [_cpu, CPU_poked_ptr]
    ldrb w8, [x8]
    cbnz w8, 80f
    b    40b
.endif
.ifc \op,stos
    /* forward REP STOS, 64-bit addressing: page spans */
    tbnz x23, 63, 20f
    tst  x24, 4
    b.ne 20f
    /* the pattern, the accumulator's low \vb bytes over 8 */
.if \vb == 1
    and  x8, x25, 0xff
    mov  x9, 0x0101010101010101
    mul  x8, x8, x9
.elseif \vb == 2
    and  x8, x25, 0xffff
    mov  x9, 0x0001000100010001
    mul  x8, x8, x9
.elseif \vb == 4
    mov  w8, w25
    orr  x8, x8, x8, lsl 32
.else
    mov  x8, x25
.endif
    mov  x3, x8                      /* x3 survives a C call */
40: cbz  x20, 90f
    and  x8, x22, 0xfff
    mov  x9, 0x1000
    sub  x9, x9, x8
    lsr  x9, x9, \lg
    cmp  x9, x20
    csel x9, x9, x20, lo
    cbz  x9, 20f
    lsl  x26, x9, \lg
    mov  x9, x22
    amd64_vwrite_prep 1, str_\op\vb\()_bd
    mov  x11, x26
    bl   amd64_str_fill              /* x9, x11 bytes of the pattern x3 */
    lsr  x8, x26, \lg
    sub  x20, x20, x8
    add  x22, x22, x26
    amd64_str_store_regs
    cbz  x20, 90f
    ldr  x8, [_cpu, CPU_poked_ptr]
    ldrb w8, [x8]
    cbnz w8, 80f
    b    40b
.endif

    /* REP, element by element */
20: mov  x26, 256
21: cbz  x20, 90f
30: /* one element */
.ifc \op,movs
    mov  x9, x21
    amd64_str_seg
    amd64_vread_prep \vb, str_\op\vb\()_r
    amd64_str_load \vb, 10, x9
    mov  x9, x22
    amd64_vwrite_prep \vb, str_\op\vb\()_w
.if \vb == 1
    strb w10, [x9]
.elseif \vb == 2
    strh w10, [x9]
.elseif \vb == 4
    str  w10, [x9]
.else
    str  x10, [x9]
.endif
    amd64_vwrite_done \vb, str_\op\vb\()_w
    add  x21, x21, x23
    add  x22, x22, x23
.endif
.ifc \op,stos
    mov  x9, x22
    amd64_vwrite_prep \vb, str_\op\vb\()_w
.if \vb == 1
    strb w25, [x9]
.elseif \vb == 2
    strh w25, [x9]
.elseif \vb == 4
    str  w25, [x9]
.else
    str  x25, [x9]
.endif
    amd64_vwrite_done \vb, str_\op\vb\()_w
    add  x22, x22, x23
.endif
.ifc \op,lods
    mov  x9, x21
    amd64_str_seg
    amd64_vread_prep \vb, str_\op\vb\()_r
    amd64_str_load \vb, 10, x9
.if \vb == 1
    bfi  x25, x10, 0, 8
.elseif \vb == 2
    bfi  x25, x10, 0, 16
.elseif \vb == 4
    mov  w25, w10
.else
    mov  x25, x10
.endif
    add  x14, _cpu, CPU_amd64_regs
    str  x25, [x14]
    add  x21, x21, x23
.endif
.ifc \op,scas
    mov  x9, x22
    amd64_vread_prep \vb, str_\op\vb\()_r
    amd64_str_load \vb, 10, x9
.if \vb == 8
    mov  x13, x25
.elseif \vb == 4
    mov  w13, w25
.elseif \vb == 2
    and  x13, x25, 0xffff
.else
    and  x13, x25, 0xff
.endif
    amd64_str_cmp_flags \bits
    add  x22, x22, x23
.endif
.ifc \op,cmps
    mov  x9, x21
    amd64_str_seg
    amd64_vread_prep \vb, str_\op\vb\()_r
    amd64_str_load \vb, 3, x9        /* x3: the next prep leaves it alone */
    mov  x9, x22
    amd64_vread_prep \vb, str_\op\vb\()_r2
    amd64_str_load \vb, 10, x9
    mov  x13, x3
    amd64_str_cmp_flags \bits
    add  x21, x21, x23
    add  x22, x22, x23
.endif
    tst  x24, 3
    b.eq 31f
    sub  x20, x20, 1
31: amd64_str_store_regs
    tst  x24, 3
    b.eq 90f                         /* no REP: done */
.ifin(\op, scas,cmps)
    tbnz x24, 1, 32f
    cbnz x15, 90f                    /* REPE: stop when not equal */
    b    33f
32: cbz  x15, 90f                    /* REPNE: stop when equal */
33:
.endifin
    subs x26, x26, 1
    b.ne 21b
    mov  x26, 256
    cbz  x20, 90f
    ldr  x8, [_cpu, CPU_poked_ptr]
    ldrb w8, [x8]
    cbz  w8, 21b
80: /* poked with elements left: leave at the instruction, the registers
       being its restart state */
    ldr  x8, [_ip, 8]
    str  x8, [_cpu, CPU_amd64_rip]
    str  w8, [_cpu, CPU_eip]
    b    jit_ret
90: gret 3
.ifin(\op, movs,lods,scas,cmps)
    amd64_vread_bullshit \vb, str_\op\vb\()_r
.endifin
.ifc \op,cmps
    amd64_vread_bullshit \vb, str_\op\vb\()_r2
.endif
.ifin(\op, movs,stos)
    amd64_vwrite_bullshit \vb, str_\op\vb\()_w
    amd64_vwrite_bullshit 1, str_\op\vb\()_bd
.endifin
.ifc \op,movs
    amd64_vread_bullshit 1, str_\op\vb\()_bs
.endif
.endm

# x11 bytes, host x10 -> host x9, lowest first: right for a destination at or
# below the source (each chunk is loaded before the stores that could reach
# it). Clobbers x9-x12, q0-q3. (Also the i386 REP MOVS gadgets', string.S.)
.global.name x86_str_copy
amd64_str_copy:
1:  cmp  x11, 64
    b.lo 2f
    ldp  q0, q1, [x10]
    ldp  q2, q3, [x10, 32]
    add  x10, x10, 64
    stp  q0, q1, [x9]
    stp  q2, q3, [x9, 32]
    add  x9, x9, 64
    sub  x11, x11, 64
    b    1b
2:  cmp  x11, 8
    b.lo 3f
    ldr  x12, [x10], 8
    str  x12, [x9], 8
    sub  x11, x11, 8
    b    2b
3:  cbz  x11, 4f
    ldrb w12, [x10], 1
    strb w12, [x9], 1
    sub  x11, x11, 1
    b    3b
4:  ret

# x11 bytes at host x9 with the 8-byte pattern x3 (phase from the start).
# Clobbers x9, x11, x12, q0. (Also the i386 REP STOS gadgets'.)
.global.name x86_str_fill
amd64_str_fill:
    dup  v0.2d, x3
1:  cmp  x11, 64
    b.lo 2f
    stp  q0, q0, [x9]
    stp  q0, q0, [x9, 32]
    add  x9, x9, 64
    sub  x11, x11, 64
    b    1b
2:  mov  x12, x3
3:  cmp  x11, 8
    b.lo 4f
    str  x12, [x9], 8
    sub  x11, x11, 8
    b    3b
4:  cbz  x11, 5f
    strb w12, [x9], 1
    lsr  x12, x12, 8
    sub  x11, x11, 1
    b    4b
5:  ret

# ---- misaligned LOCK -------------------------------------------------------
# x86_lock_rmw's parts. The block is x17:x16 (high:low), x15 the operand's
# bit offset in it (0-120), x14 its mask. A shift by 64 - n is done as
# (v >> 1) >> (63 - n) -- or << -- which is right at n = 0 too, where a single
# shift would take the count mod 64.
.macro x86_lock_extract              /* x9 = the operand */
    cmp  x15, 64
    b.hs 1f
    lsr  x9, x16, x15
    lsl  x0, x17, 1
    mov  x1, 63
    sub  x1, x1, x15
    lsl  x0, x0, x1
    orr  x9, x9, x0
    b    2f
1:  sub  x1, x15, 64
    lsr  x9, x17, x1
2:  and  x9, x9, x14
.endm
.macro x86_lock_insert               /* x4:x3 = the block with x10 put in */
    cmp  x15, 64
    b.hs 1f
    lsl  x0, x14, x15
    bic  x3, x3, x0
    lsl  x0, x10, x15
    orr  x3, x3, x0
    mov  x1, 63
    sub  x1, x1, x15
    lsr  x0, x14, 1
    lsr  x0, x0, x1
    bic  x4, x4, x0
    lsr  x0, x10, 1
    lsr  x0, x0, x1
    orr  x4, x4, x0
    b    2f
1:  sub  x1, x15, 64
    lsl  x0, x14, x1
    bic  x4, x4, x0
    lsl  x0, x10, x1
    orr  x4, x4, x0
2:
.endm
# x14 = the operand mask; x12 = rhs + carry-in (ADC/SBB); x13 = the bit
# (BTS/BTR/BTC); aux masked, for CMPXCHG's compare. After the C calls, which
# may clobber x9-x15. Clobbers x0, x1.
.macro x86_lock_consts
    mov  x14, -1
    cmp  w22, 8
    b.eq 1f
    lsl  w0, w22, 3
    mov  x1, 1
    lsl  x1, x1, x0
    sub  x14, x1, 1
1:  and  x25, x25, x14
    add  x12, x24, x25
    lsl  w0, w22, 3
    sub  w0, w0, 1
    and  x0, x24, x0
    mov  x13, 1
    lsl  x13, x13, x0
.endm
.macro x86_lock_apply                /* x10 = op w23 on the operand x9 */
    adr  x11, 1f
    add  x11, x11, x23, lsl 4
    br   x11
    .balign 16
1:  add  x10, x9, x24                /* 0 ADD */
    b    2f
    nop N nop
    orr  x10, x9, x24                /* 1 OR */
    b    2f
    nop N nop
    add  x10, x9, x12                /* 2 ADC: rhs + carry-in */
    b    2f
    nop N nop
    sub  x10, x9, x12                /* 3 SBB */
    b    2f
    nop N nop
    and  x10, x9, x24                /* 4 AND */
    b    2f
    nop N nop
    sub  x10, x9, x24                /* 5 SUB */
    b    2f
    nop N nop
    eor  x10, x9, x24                /* 6 XOR */
    b    2f
    nop N nop
    add  x10, x9, 1                  /* 7 INC */
    b    2f
    nop N nop
    sub  x10, x9, 1                  /* 8 DEC */
    b    2f
    nop N nop
    mov  x10, x9                     /* 9: none */
    b    2f
    nop N nop
    neg  x10, x9                     /* 10 NEG */
    b    2f
    nop N nop
    mvn  x10, x9                     /* 11 NOT */
    b    2f
    nop N nop
    mov  x10, x24                    /* 12 XCHG */
    b    2f
    nop N nop
    cmp  x9, x25                     /* 13 CMPXCHG */
    csel x10, x24, x9, eq
    b    2f
    nop
    orr  x10, x9, x13                /* 14 BTS */
    b    2f
    nop N nop
    bic  x10, x9, x13                /* 15 BTR */
    b    2f
    nop N nop
    eor  x10, x9, x13                /* 16 BTC */
    b    2f
    nop N nop
2:  and  x10, x10, x14
.endm

# int x86_lock_rmw(struct cpu_state *cpu, struct tlb *tlb, guest_addr_t addr,
#     unsigned size, unsigned op, qword_t rhs, qword_t aux, qword_t *old_out)
#
# A LOCK read-modify-write of `size` bytes (2, 4 or 8) at a misaligned guest
# address, which the gadgets' ldaxr/stlxr cannot take (a misaligned exclusive
# faults the host). x86 makes it atomic all the same, against every access to
# those bytes, and the i386 ABI makes it ordinary: it aligns 64-bit fields to
# 4 bytes (Python 3.14's atomics sit at block offset 4 in steady state). Two
# ways, as the comment over "Misaligned LOCK" in emu/tlb.c explains:
#   * inside one 16-byte block: a compare-exchange of the whole block that
#     changes only the operand's bytes (ldaxp/stlxp), atomic against plain
#     stores, host atomics and other processes alike;
#   * straddling two blocks (maybe two pages): emu/tlb.c's split lock, this
#     address space's lock taken as a writer (x86_lock_split_begin/_end),
#     with the operation done here in between.
# The operation (op, x86's group numbering where it has one): 0 ADD, 1 OR,
# 2 ADC, 3 SBB, 4 AND, 5 SUB, 6 XOR, 7 INC, 8 DEC, 10 NEG, 11 NOT, 12 XCHG
# (store rhs), 13 CMPXCHG (store rhs where the operand equals aux, else
# store it back), 14 BTS, 15 BTR, 16 BTC (bit rhs mod the width); aux is the
# carry-in for ADC/SBB. *old_out = what the operand held (zero-extended):
# callers take the flags from it. Returns 0, or INT_PF with cpu->segfault_*
# set -- a fault, or a split that could not get the lock in time, which
# resolves to nothing and runs the instruction again.
.global.name x86_lock_rmw
    stp  x29, x30, [sp, -96]!
    mov  x29, sp
    stp  x19, x20, [sp, 16]
    stp  x21, x22, [sp, 32]
    stp  x23, x24, [sp, 48]
    stp  x25, x26, [sp, 64]
    str  x27, [sp, 80]
    mov  x19, x0                     /* cpu */
    mov  x20, x1                     /* tlb */
    mov  x21, x2                     /* addr */
    mov  w22, w3                     /* size */
    mov  w23, w4                     /* op */
    mov  x24, x5                     /* rhs */
    mov  x25, x6                     /* aux */
    mov  x26, x7                     /* old_out */
    cmp  w23, 16
    mov  w0, 9                       /* an unknown op stores the operand back */
    csel w23, w0, w23, hi
    dmb  ish
    and  x0, x21, 15
    add  x0, x0, x22
    cmp  x0, 16
    b.hi 50f

    /* one 16-byte block: on one page, as is its host copy */
    mov  x0, x20
    and  x1, x21, ~15
    bl   NAME(tlb_write_ptr_slow)
    cbz  x0, 90f
    mov  x27, x0                     /* the block */
    x86_lock_consts
    ubfiz x15, x21, 3, 4             /* the operand's bit offset in it */
    ldp  x16, x17, [x27]             /* a guess: a wrong one fails the exchange */
10: x86_lock_extract
    x86_lock_apply
    mov  x3, x16
    mov  x4, x17
    x86_lock_insert
20: ldaxp x5, x6, [x27]
    cmp  x5, x16
    ccmp x6, x17, 0, eq
    b.ne 21f
    stlxp w0, x3, x4, [x27]
    cbz  w0, 30f
21: clrex
    mov  x16, x5
    mov  x17, x6
    b    10b
30: dmb  ish
    str  x9, [x26]
    mov  w0, 0
    b    99f

    /* straddling: the split lock, held from begin to end */
50: sub  sp, sp, 32
    mov  x0, x19
    mov  x1, x20
    mov  x2, x21
    mov  w3, w22
    mov  x4, sp
    bl   NAME(x86_lock_split_begin)
    cbnz w0, 59f
    ldp  x16, x17, [sp]              /* the bytes on the first page; the rest */
    ldr  x3, [sp, 16]                /* how many are on the first page */
    x86_lock_consts
    mov  x9, 0
    mov  x2, 0
51: cmp  x2, x3
    b.hs 52f
    ldrb w4, [x16, x2]
    b    53f
52: sub  x5, x2, x3
    ldrb w4, [x17, x5]
53: lsl  x5, x2, 3
    lsl  x4, x4, x5
    orr  x9, x9, x4
    add  x2, x2, 1
    cmp  x2, x22
    b.lo 51b
    x86_lock_apply
    mov  x2, 0
54: lsl  x5, x2, 3
    lsr  x4, x10, x5
    cmp  x2, x3
    b.hs 55f
    strb w4, [x16, x2]
    b    56f
55: sub  x5, x2, x3
    strb w4, [x17, x5]
56: add  x2, x2, 1
    cmp  x2, x22
    b.lo 54b
    mov  x27, x9                     /* the old value, across the call */
    mov  x0, x20
    bl   NAME(x86_lock_split_end)
    add  sp, sp, 32
    dmb  ish
    str  x27, [x26]
    mov  w0, 0
    b    99f
59: add  sp, sp, 32                  /* INT_PF, cpu->segfault_* set */
    b    99f

90: ldr  x0, [x20, TLB_segfault_addr]
    str  x0, [x19, CPU_segfault_addr]
    mov  w0, 1
    strb w0, [x19, CPU_segfault_was_write]
    mov  w0, INT_PF
99: ldr  x27, [sp, 80]
    ldp  x25, x26, [sp, 64]
    ldp  x23, x24, [sp, 48]
    ldp  x21, x22, [sp, 32]
    ldp  x19, x20, [sp, 16]
    ldp  x29, x30, [sp], 96
    ret

# ---- the system-descriptor instructions -----------------------------------
# x86_seg_desc: what LAR, LSL, VERR and VERW find for a selector in the GDT a
# task on Linux 5.10 x86_64 sees (emu/i386_sreg.c has the table): entry 4
# 0x23 (32-bit code), 5 0x2b (data), 6 0x33 (64-bit code), 12-14 the TLS
# entries set_thread_area fills (fill_ldt's descriptor: type 1 | !read_exec_
# only << 1 | contents << 2, DPL 3, P = !seg_not_present, AVL = useable, D =
# seg_32bit, G = limit_in_pages), and 15 0x7b CPUNODE (read-only data, D, the
# limit getcpu's (node << 12) | cpu). Everything else -- null, the LDT (no
# task has one), the kernel's, TSS and LDT descriptors (DPL 0, which CPL 3
# never passes), past entry 15, an empty TLS entry -- is not found.
# In: w0 = selector, x1 = cpu. Out: w0 = 1 found / 0 not; w4 = LAR's result,
# descriptor bits 8-23 -- limit 19:16 included, which the SDM leaves undefined
# and hardware returns (camd); w5 = LSL's limit (scaled by G). Leaf; clobbers
# x6, x7.
.global.name x86_seg_desc
    tbnz w0, 2, 9f
    ubfx w6, w0, 3, 13
    cmp  w6, 4
    b.eq 4f
    cmp  w6, 5
    b.eq 5f
    cmp  w6, 6
    b.eq 6f
    cmp  w6, 15
    b.eq 7f
    sub  w6, w6, 12
    cmp  w6, 3
    b.hs 9f
    mov  w7, 12                      /* sizeof(struct i386_tls_desc) */
    mul  w6, w6, w7
    add  x6, x1, x6
    mov  x7, CPU_i386_tls
    add  x6, x6, x7
    ldr  w7, [x6, 8]                 /* flags; 0 = empty */
    cbz  w7, 9f
    ldr  w5, [x6, 4]                 /* limit */
    and  w4, w5, 0xf0000             /* limit 19:16 */
    ubfx w6, w7, 1, 2                /* contents */
    lsl  w6, w6, 2
    orr  w6, w6, 1                   /* accessed */
    tst  w7, 0x08                    /* read_exec_only */
    b.ne 1f
    orr  w6, w6, 2
1:  orr  w4, w4, w6, lsl 8
    orr  w4, w4, 0x7000              /* S, DPL 3 */
    tst  w7, 0x20                    /* seg_not_present */
    b.ne 1f
    orr  w4, w4, 0x8000
1:  tst  w7, 0x40                    /* useable */
    b.eq 1f
    orr  w4, w4, 0x100000
1:  tst  w7, 0x01                    /* seg_32bit */
    b.eq 1f
    orr  w4, w4, 0x400000
1:  tst  w7, 0x10                    /* limit_in_pages */
    b.eq 1f
    orr  w4, w4, 0x800000
    lsl  w5, w5, 12
    orr  w5, w5, 0xfff
1:  mov  w0, 1
    ret
4:  mov  w4, 0xfb00                  /* __USER32_CS */
    movk w4, 0xcf, lsl 16
    b    8f
5:  mov  w4, 0xf300                  /* __USER_DS */
    movk w4, 0xcf, lsl 16
    b    8f
6:  mov  w4, 0xfb00                  /* __USER_CS */
    movk w4, 0xaf, lsl 16
8:  mov  w5, -1
    mov  w0, 1
    ret
7:  ldr  w5, [x1, CPU_tsc_aux]       /* CPUNODE */
    and  w4, w5, 0xf0000
    mov  w6, 0xf500
    orr  w4, w4, w6
    orr  w4, w4, 0x400000
    mov  w0, 1
    ret
9:  mov  w0, 0
    ret

# ZF for each of the four, from x86_seg_desc's answer (w0, w4): LAR and LSL
# a found descriptor; VERR one that is data, or readable code; VERW writable
# data. (Every found one passes the privilege check: DPL 3, and nothing here
# is conforming code.) In: w0, w4, w6 = 0 LAR, 1 LSL, 2 VERR, 3 VERW.
# Out: w16 = ZF. Leaf; clobbers x7.
.global.name x86_seg_zf
    mov  w16, w0
    cmp  w6, 2
    b.lo 1f
    ubfx w7, w4, 8, 4                /* type: bit 3 code, bit 1 R (code) / W (data) */
    b.ne 2f
    tbz  w7, 3, 1f                   /* VERR: data is readable */
    tbnz w7, 1, 1f                   /* readable code */
    mov  w16, 0
    ret
2:  tbnz w7, 3, 3f                   /* VERW: never code */
    tbnz w7, 1, 1f                   /* writable data */
3:  mov  w16, 0
1:  ret

# int x86_umip_put(struct cpu_state *cpu, struct tlb *tlb, guest_addr_t addr,
#     qword_t lo, qword_t hi, unsigned size)
#
# The spoofed result of SGDT, SIDT, SMSW, SLDT or STR with a memory operand:
# size (2, 6 or 10) bytes of hi:lo, little-endian, at addr -- copy_to_user in
# Linux's fixup_umip_exception, so the bytes on the first page are written
# even when the next page fails. Returns 0, or INT_PF with segfault_addr the
# byte that failed and umip_report set to report the operand's first byte
# (emu/cpu.h).
.global.name x86_umip_put
    stp  x29, x30, [sp, -80]!
    mov  x29, sp
    stp  x19, x20, [sp, 16]
    stp  x21, x22, [sp, 32]
    stp  x23, x24, [sp, 48]
    str  x25, [sp, 64]
    mov  x19, x0
    mov  x20, x1
    mov  x21, x2
    mov  x22, x3
    mov  x23, x4
    mov  w24, w5
    mov  x0, x20
    mov  x1, x21
    bl   NAME(tlb_write_ptr_slow)
    cbz  x0, 8f
    and  x9, x21, 0xfff
    mov  x25, 0x1000
    sub  x25, x25, x9                /* bytes to the page's end */
    cmp  x25, x24
    csel x25, x25, x24, lo           /* those on the first page */
    mov  x12, 0
    bl   1f
    cmp  x25, x24
    b.eq 7f
    mov  x0, x20
    add  x1, x21, x25
    bl   NAME(tlb_write_ptr_slow)
    cbz  x0, 9f
    sub  x0, x0, x25                 /* so [x0 + i] is byte i */
    mov  x12, x25
    mov  x25, x24
    bl   1f
7:  mov  w0, 0
    b    99f
    /* bytes x12 .. x25 - 1 to x0 + i */
1:  cmp  x12, 8
    b.hs 2f
    lsl  x13, x12, 3
    lsr  x13, x22, x13
    b    3f
2:  sub  x13, x12, 8
    lsl  x13, x13, 3
    lsr  x13, x23, x13
3:  strb w13, [x0, x12]
    add  x12, x12, 1
    cmp  x12, x25
    b.lo 1b
    ret
8:  mov  x1, x21                     /* the first byte failed */
    b    90f
9:  add  x1, x21, x25                /* the second page's */
90: str  x1, [x20, TLB_segfault_addr]
    str  x1, [x19, CPU_segfault_addr]
    mov  w0, 1
    strb w0, [x19, CPU_segfault_was_write]
    mov  x9, CPU_umip_report
    strb w0, [x19, x9]
    mov  x9, CPU_umip_report_addr
    str  x21, [x19, x9]
    mov  w0, INT_PF
99: ldr  x25, [sp, 64]
    ldp  x23, x24, [sp, 48]
    ldp  x21, x22, [sp, 32]
    ldp  x19, x20, [sp, 16]
    ldp  x29, x30, [sp], 80
    ret

# SGDT/SIDT (0F 01 /0, /1), SMSW (0F 01 /4), SLDT and STR (0F 00 /0, /1) with
# a memory operand, as Linux 5.10 spoofs them on a UMIP processor (umip.c):
# the warning, then [size bytes of hi:lo] at the address. gen.c makes the
# value: a zero limit and 0xfffffffffffe0000 (GDT) or 0xffffffffffff0000
# (IDT) for SGDT/SIDT; two bytes of CR0_STATE 0x80050033, of 0, or of
# GDT_ENTRY_TSS * 8 = 0x40 for the others. A fault: SIGSEGV/SEGV_MAPERR at
# the operand (the instruction not done). The rip was flushed to the
# instruction. [meta][disp][next_ip][lo][hi][size | inst << 8][ip], gret 7.
.gadget amd64_umip_mem
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
    mov  x19, x9
    save_c
    add  x14, _cpu, CPU_amd64_regs
    ldr  x3, [x14, 4 * 8]            /* rsp */
    ldr  x2, [_ip, 48]
    ldr  x9, [_ip, 40]
    lsr  w9, w9, 8
    mov  x0, _cpu
    mov  w1, w9
    bl   NAME(x86_umip_warn)
    restore_c
    save_c
    ldr  x3, [_ip, 24]
    ldr  x4, [_ip, 32]
    ldr  x5, [_ip, 40]
    and  w5, w5, 0xff
    mov  x0, _cpu
    sub  x1, _tlb, TLB_entries
    mov  x2, x19
    bl   NAME(x86_umip_put)
    mov  x19, x0
    restore_c
    cbnz w19, 1f
    gret 7
1:  mov  x0, x19
    b    jit_exit

# SMSW, SLDT and STR with a register operand: the warning, then the operand
# size's bytes of the value into the register -- Linux memcpys them into the
# saved register, so a 32-bit result leaves the upper half as it was, unlike
# the hardware's own 32-bit write. [reg][value][bytes | inst << 8][ip], gret 4.
.gadget amd64_umip_reg
    save_c
    add  x14, _cpu, CPU_amd64_regs
    ldr  x3, [x14, 4 * 8]
    ldr  x2, [_ip, 24]
    ldr  x9, [_ip, 16]
    lsr  w9, w9, 8
    mov  x0, _cpu
    mov  w1, w9
    bl   NAME(x86_umip_warn)
    restore_c
    ldr  x9, [_ip]
    ldr  x10, [_ip, 8]
    ldr  x11, [_ip, 16]
    and  w11, w11, 0xff
    add  x14, _cpu, CPU_amd64_regs
    add  x14, x14, x9, lsl 3
    cmp  w11, 2
    b.ne 1f
    strh w10, [x14]
    gret 4
1:  cmp  w11, 4
    b.ne 2f
    str  w10, [x14]
    gret 4
2:  str  x10, [x14]
    gret 4

# LAR (0F 02), LSL (0F 03), VERR and VERW (0F 00 /4, /5): the selector from a
# 16-bit register or memory operand, x86_seg_desc's answer, ZF (nothing else);
# LAR and LSL write the access rights or limit only when ZF is set -- 16 bits
# (the upper bits kept) or 32 and 64 (zero-extended). [meta][disp][next_ip]
# [kind], gret 4: kind bits 0-1 the instruction (LAR, LSL, VERR, VERW), bit 2
# a memory operand, 4-7 the source register, 8-11 the destination, 12-15 its
# size in bytes.
.gadget amd64_seg_desc
    ldr  x15, [_ip, 24]
    tbz  x15, 2, 1f
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
    amd64_vread_prep 2, seg_desc
    ldrh w0, [x9]
    b    2f
1:  ubfx x9, x15, 4, 4
    add  x14, _cpu, CPU_amd64_regs
    add  x14, x14, x9, lsl 3
    ldrh w0, [x14]
2:  ldr  x15, [_ip, 24]
    bl   NAME(x86_seg_desc)
    and  w6, w15, 3
    bl   NAME(x86_seg_zf)
    cbz  w16, 5f
    cmp  w6, 1
    b.hi 5f
    csel w4, w5, w4, eq              /* LSL: the limit */
    ubfx x9, x15, 8, 4
    ubfx x10, x15, 12, 4
    add  x14, _cpu, CPU_amd64_regs
    add  x14, x14, x9, lsl 3
    cmp  w10, 2
    b.ne 4f
    strh w4, [x14]
    b    5f
4:  str  x4, [x14]                   /* w4 written: zero-extended */
5:  ldrb w11, [_cpu, CPU_flags_res]  /* ZF alone (amd64_set_zf_only, below) */
    bic  w11, w11, ZF_RES
    strb w11, [_cpu, CPU_flags_res]
    ldr  w11, [_cpu, CPU_eflags]
    bic  w11, w11, ZF_FLAG
    orr  w11, w11, w16, lsl 6
    str  w11, [_cpu, CPU_eflags]
    gret 4
    amd64_vread_bullshit 2, seg_desc

.irp op, movs,stos,lods,scas,cmps
amd64_gen_string \op, 1, 8, 0
amd64_gen_string \op, 2, 16, 1
amd64_gen_string \op, 4, 32, 2
amd64_gen_string \op, 8, 64, 3
.endr

# CPUID (0F A2): cpuid_lookup (misc.S) on the amd64 table; the four results
# are 32-bit writes, zero-extended. [table], gret 1. XGETBV (0F 01 D0):
# EDX:EAX = XCR0 for ECX = 0, else #GP at the instruction (gen.c flushed rip
# to it). [xcr0], gret 1.
.gadget amd64_cpuid
    ldr  x10, [_ip]
    add  x14, _cpu, CPU_amd64_regs
    ldr  w8, [x14]
    ldr  w9, [x14, 1*8]
    bl   cpuid_lookup
    add  x15, _cpu, CPU_amd64_regs
    str  x11, [x15]                  /* the w writes zeroed the upper halves */
    str  x13, [x15, 1*8]
    str  x14, [x15, 2*8]
    str  x12, [x15, 3*8]
    gret 1
# An exception the instruction raises: [interrupt][rip] -- rip the
# instruction's for a fault (#UD, #GP), past it for a trap (INT3, INT 3/4).
# What the kernel delivers (kernel/calls.c) reads amd64_rip; no fault
# address.
.gadget amd64_raise
    ldr  x8, [_ip, 8]
    str  x8, [_cpu, CPU_amd64_rip]
    str  xzr, [_cpu, CPU_segfault_addr]
    strb wzr, [_cpu, CPU_segfault_was_write]
    strb wzr, [_cpu, CPU_segfault_reported]
    ldr  x0, [_ip]
    b    jit_exit

# XLAT (D7): AL = [RBX + AL zero-extended] -- [EBX + AL] truncated to 32 bits
# with 0x67 (bit 0) -- plus FS's or GS's base (bits 33, 36, as meta has
# them). [flags], gret 1; rip flushed to the instruction for a fault.
.gadget amd64_xlat
    ldr  x8, [_ip]
    add  x11, _cpu, CPU_amd64_regs
    ldr  x9, [x11, 3 * 8]
    ldrb w10, [x11]
    add  x9, x9, x10
    tbz  x8, 0, 1f
    mov  w9, w9
1:  tbz  x8, 33, 2f
    ldr  x14, [_cpu, CPU_tls_ptr]
    add  x9, x9, x14
2:  tbz  x8, 36, 3f
    ldr  x14, [_cpu, CPU_amd64_gs_base]
    add  x9, x9, x14
3:  amd64_vread_prep 1, xlat
    ldrb w12, [x9]
    add  x11, _cpu, CPU_amd64_regs
    strb w12, [x11]
    gret 1
    amd64_vread_bullshit 1, xlat

.gadget amd64_xgetbv
    add  x14, _cpu, CPU_amd64_regs
    ldr  w9, [x14, 1*8]
    cbnz w9, 1f
    ldr  x8, [_ip]
    mov  w10, w8
    str  x10, [x14]
    lsr  x8, x8, 32
    str  x8, [x14, 2*8]
    gret 1
1:  str  xzr, [_cpu, CPU_segfault_addr]
    strb wzr, [_cpu, CPU_segfault_was_write]
    strb wzr, [_cpu, CPU_segfault_reported]
    mov  x0, INT_GPF
    b    jit_exit

# PUSH r/m (FF /6), memory operand, 64-bit or, with 0x66, 16-bit: the operand
# is read at its address (computed before RSP moves -- `push (%rsp)` pushes
# what RSP pointed at), then pushed; RSP is committed after the store, so a
# fault on either access re-executes cleanly. [meta][disp][next_ip], gret 3.
.macro amd64_gen_push_rm_mem name, vbytes
.gadget amd64_\name
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
    amd64_vread_prep \vbytes, \name\()_r
.if \vbytes == 2
    ldrh w10, [x9]
.else
    ldr  x10, [x9]
.endif
    add  x14, _cpu, CPU_amd64_regs
    ldr  x9, [x14, 4*8]
    sub  x9, x9, \vbytes
    amd64_vwrite_prep \vbytes, \name\()_w
.if \vbytes == 2
    strh w10, [x9]
.else
    str  x10, [x9]
.endif
    amd64_vwrite_done \vbytes, \name\()_w
    add  x14, _cpu, CPU_amd64_regs
    ldr  x8, [x14, 4*8]
    sub  x8, x8, \vbytes
    str  x8, [x14, 4*8]
    gret 3
    amd64_vread_bullshit \vbytes, \name\()_r
    amd64_vwrite_bullshit \vbytes, \name\()_w
.endm
amd64_gen_push_rm_mem push_rm_mem16, 2
amd64_gen_push_rm_mem push_rm_mem64, 8


# amd64 leave (0xc9): mov rsp, rbp ; pop rbp. RBP is regs[5]. The pop reads from
# [RBP] (the new RSP), then RSP = RBP + 8 and RBP = the popped value. RSP/RBP are
# committed only after the read succeeds, so a page fault re-executes cleanly.
# 64-bit only; the 0x66 (16-bit) form stays bridged. No operands.
.gadget amd64_leave
    add  x14, _cpu, CPU_amd64_regs
    ldr  x9, [x14, 5*8]               /* x9 = RBP = read address */
    amd64_vread_prep 8, leave
    ldr  x11, [x9]                    /* x11 = popped value (new RBP) */
    add  x14, _cpu, CPU_amd64_regs
    ldr  x8, [x14, 5*8]               /* re-read old RBP */
    add  x8, x8, 8                    /* new RSP = old RBP + 8 */
    str  x8, [x14, 4*8]              /* regs[rsp] = old_rbp + 8 */
    str  x11, [x14, 5*8]             /* regs[rbp] = popped value */
    gret 0
    amd64_vread_bullshit 8, leave

# A branch target must be canonical (bits 63-47 all equal). A non-canonical
# one is #GP(0) on the branch itself -- rip at the jmp/call/ret, no stack
# change -- as Linux reports it (camd; tests/manual/x86/gpf_siginfo.c); it was
# reported at the target. Every gadget below checks before committing
# anything, with rip already flushed to the instruction (jmp_indir_reg stores
# it from its own operand).
.macro amd64_branch_canonical reg
    sbfx x12, \reg, 0, 48
    cmp  x12, \reg
    b.ne amd64_branch_noncanonical
.endm

amd64_branch_noncanonical:
    str  xzr, [_cpu, CPU_segfault_addr]
    strb wzr, [_cpu, CPU_segfault_was_write]
    strb wzr, [_cpu, CPU_segfault_reported]
    mov  x0, INT_GPF
    b    jit_exit

# amd64 ret (0xc3): pop the 64-bit return address into RIP and exit the block;
# the main loop then finds/runs the target block (indirect target, so no static
# link). Saves the gadget->C->gadget round-trip the bridge paid. A page fault on
# the stack read re-executes the ret (rip flushed). RSP is committed only after
# the read succeeds. No operands; ends the block via jit_ret (no gret).
.gadget amd64_ret
    add  x14, _cpu, CPU_amd64_regs
    ldr  x9, [x14, 4*8]               /* x9 = RSP = read address */
    amd64_vread_prep 8, ret
    ldr  x10, [x9]                    /* x10 = return address (popped) */
    amd64_branch_canonical x10
    add  x14, _cpu, CPU_amd64_regs
    ldr  x8, [x14, 4*8]
    add  x8, x8, 8
    str  x8, [x14, 4*8]              /* RSP += 8 */
    str  x10, [_cpu, CPU_amd64_rip]  /* rip = target */
    str  w10, [_cpu, CPU_eip]        /* mirror low 32 bits, as amd64_jmp does */
    b    jit_ret
    amd64_vread_bullshit 8, ret

# RET imm16 (C2 iw): RET, then RSP += imm16 on top of the 8 the pop takes. The
# target is checked the way RET checks it, before RSP moves. Operand: [imm].
.gadget amd64_ret_imm
    add  x14, _cpu, CPU_amd64_regs
    ldr  x9, [x14, 4*8]
    amd64_vread_prep 8, ret_imm
    ldr  x10, [x9]
    amd64_branch_canonical x10
    add  x14, _cpu, CPU_amd64_regs
    ldr  x8, [x14, 4*8]
    ldr  x11, [_ip]
    add  x8, x8, 8
    add  x8, x8, x11
    str  x8, [x14, 4*8]
    str  x10, [_cpu, CPU_amd64_rip]
    str  w10, [_cpu, CPU_eip]
    b    jit_ret
    amd64_vread_bullshit 8, ret_imm

# POP r/m (8F /0), 64-bit or, with 0x66, 16-bit. A memory destination's
# address is computed with RSP already advanced (the SDM's rule, which `pop
# off(%rsp)` depends on), but RSP is committed only once the store has worked:
# a faulting store re-executes from the original slot -- musl's sigsetjmp does
# `popq off(%rdi)` into a jmp_buf that may not be touched yet. A register
# destination takes the value after RSP moves, so `pop %rsp` loads it.
# Memory: [meta][disp][next_ip], gret 3. Register: [reg], gret 1.
.macro amd64_gen_pop_rm_mem name, vbytes
.gadget amd64_\name
    add  x14, _cpu, CPU_amd64_regs
    ldr  x9, [x14, 4*8]
    amd64_vread_prep \vbytes, \name\()_r
.if \vbytes == 2
    ldrh w10, [x9]
.else
    ldr  x10, [x9]
.endif
    add  x14, _cpu, CPU_amd64_regs
    ldr  x3, [x14, 4*8]              /* RSP as it was */
    add  x4, x3, \vbytes
    str  x4, [x14, 4*8]              /* advanced, for the address only */
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
    add  x14, _cpu, CPU_amd64_regs
    str  x3, [x14, 4*8]              /* back, until the store has worked */
    amd64_vwrite_prep \vbytes, \name\()_w
.if \vbytes == 2
    strh w10, [x9]
.else
    str  x10, [x9]
.endif
    amd64_vwrite_done \vbytes, \name\()_w
    add  x14, _cpu, CPU_amd64_regs
    ldr  x3, [x14, 4*8]
    add  x3, x3, \vbytes
    str  x3, [x14, 4*8]
    gret 3
    amd64_vread_bullshit \vbytes, \name\()_r
    amd64_vwrite_bullshit \vbytes, \name\()_w
.endm
amd64_gen_pop_rm_mem pop_rm_mem16, 2
amd64_gen_pop_rm_mem pop_rm_mem64, 8
.macro amd64_gen_pop_rm_reg name, vbytes
.gadget amd64_\name
    add  x14, _cpu, CPU_amd64_regs
    ldr  x9, [x14, 4*8]
    amd64_vread_prep \vbytes, \name
.if \vbytes == 2
    ldrh w10, [x9]
.else
    ldr  x10, [x9]
.endif
    add  x14, _cpu, CPU_amd64_regs
    ldr  x8, [x14, 4*8]
    add  x8, x8, \vbytes
    str  x8, [x14, 4*8]
    ldr  x11, [_ip]
.if \vbytes == 2
    ldr  x12, [x14, x11, lsl 3]
    bfi  x12, x10, 0, 16
    str  x12, [x14, x11, lsl 3]
.else
    str  x10, [x14, x11, lsl 3]
.endif
    gret 1
    amd64_vread_bullshit \vbytes, \name
.endm
amd64_gen_pop_rm_reg pop_rm_reg16, 2
amd64_gen_pop_rm_reg pop_rm_reg64, 8

# amd64 indirect jmp, register form (0xff /4, mod==3): rip = regs[rm], exit. No
# memory access. Operand 0 = rm register number (0-15). Always 64-bit in long mode.
.gadget amd64_jmp_indir_reg
    ldr  x8, [_ip]
    add  x14, _cpu, CPU_amd64_regs
    ldr  x10, [x14, x8, lsl 3]       /* target = regs[rm] */
    sbfx x12, x10, 0, 48
    cmp  x12, x10
    b.eq 1f
    ldr  x11, [_ip, 8]               /* the jmp's own rip (operand 1) */
    str  x11, [_cpu, CPU_amd64_rip]
    str  w11, [_cpu, CPU_eip]
    b    amd64_branch_noncanonical
1:
    str  x10, [_cpu, CPU_amd64_rip]
    str  w10, [_cpu, CPU_eip]
    b    jit_ret

# amd64 indirect call, register form (0xff /2, mod==3): push the return address
# and set rip = regs[rm]. The target is read BEFORE the push (x86 order; matters
# for `call *%rsp`). Operand 0 = rm reg number, operand 1 = next_ip (return addr).
# rip flushed so a #PF on the push re-executes the call.
.gadget amd64_call_indir_reg
    add  x14, _cpu, CPU_amd64_regs
    ldr  x8, [_ip]
    ldr  x10, [x14, x8, lsl 3]       /* x10 = target = regs[rm] (survives prep) */
    amd64_branch_canonical x10
    ldr  x9, [x14, 4*8]              /* RSP */
    sub  x9, x9, 8                   /* new RSP = store address */
    amd64_vwrite_prep 8, call_ir
    ldr  x11, [_ip, 8]               /* return address (operand 1) */
    str  x11, [x9]                   /* push return address */
    amd64_vwrite_done 8, call_ir
    add  x14, _cpu, CPU_amd64_regs
    ldr  x8, [x14, 4*8]
    sub  x8, x8, 8
    str  x8, [x14, 4*8]             /* RSP -= 8 */
    str  x10, [_cpu, CPU_amd64_rip]  /* rip = target (read before the push) */
    str  w10, [_cpu, CPU_eip]
    b    jit_ret
    amd64_vwrite_bullshit 8, call_ir

# amd64 indirect jmp, memory form (0xff /4, mod!=3): the target is the 8-byte value
# at the effective address -- this is the PLT thunk `jmp *off(%rip)` and vtable/
# function-pointer dispatch. rip = *(u64 *)addr, then exit. meta(op0)/disp(op1)
# describe the addressing mode and next_ip(op2) is the rip-relative base consumed by
# amd64_vmem_addr (FS and GS included). rip is flushed by gen.c so a #PF on the
# target load re-executes.
.gadget amd64_jmp_indir_mem
    ldr  x8, [_ip]                   /* meta */
    ldr  x9, [_ip, 8]                /* disp */
    amd64_vmem_addr                  /* x9 = effective address */
    amd64_vread_prep 8, jmp_im       /* x9 = host addr of the target */
    ldr  x10, [x9]                   /* target = *(u64 *)addr */
    amd64_branch_canonical x10
    str  x10, [_cpu, CPU_amd64_rip]
    str  w10, [_cpu, CPU_eip]
    b    jit_ret
    amd64_vread_bullshit 8, jmp_im

# amd64 indirect call, memory form (0xff /2, mod!=3): read the 8-byte target from the
# effective address FIRST (x86 order), then push the return address and set rip. Two
# faulting accesses -- the target load (id call_im) and the push (id call_im_w). x10
# holds the target across the push's vwrite_prep (preserved by save_c). RSP is
# committed only after the push store and rip is flushed by gen.c, so a #PF on either
# access cleanly re-executes the whole instruction.
.gadget amd64_call_indir_mem
    ldr  x8, [_ip]                   /* meta */
    ldr  x9, [_ip, 8]                /* disp */
    amd64_vmem_addr                  /* x9 = effective address */
    amd64_vread_prep 8, call_im      /* x9 = host addr of the target */
    ldr  x10, [x9]                   /* x10 = target (survives the push prep) */
    amd64_branch_canonical x10
    add  x14, _cpu, CPU_amd64_regs
    ldr  x9, [x14, 4*8]              /* RSP */
    sub  x9, x9, 8                   /* new RSP = push store address */
    amd64_vwrite_prep 8, call_im_w
    ldr  x11, [_ip, 16]              /* return address (operand 2 = next_ip) */
    str  x11, [x9]                   /* push return address */
    amd64_vwrite_done 8, call_im_w
    add  x14, _cpu, CPU_amd64_regs
    ldr  x8, [x14, 4*8]
    sub  x8, x8, 8
    str  x8, [x14, 4*8]             /* RSP -= 8 (commit after the store) */
    str  x10, [_cpu, CPU_amd64_rip]  /* rip = target (read before the push) */
    str  w10, [_cpu, CPU_eip]
    b    jit_ret
    amd64_vread_bullshit 8, call_im
    amd64_vwrite_bullshit 8, call_im_w

# amd64 MOV reg<-[mem] (0x8b), mod!=3: load \vbytes from the effective address into
# the modrm.reg register with amd64 size semantics (32-bit zero-extends the upper 32,
# 16-bit merges the low 16 and preserves the rest). The reg cache is flushed by gen.c,
# so base/index come from CPU_amd64_regs and the destination is written there too (a
# #PF re-executes via the flushed rip). meta(op0)/disp(op1) describe the addressing
# mode; next_ip(op2) is amd64_vmem_addr's rip base. A per-size gadget keeps the
# vread_prep size literal (correct cross-page staging). Byte (0x8a) keeps bridging --
# its modrm.reg encodes AH/CH/DH/BH without REX (amd64_reg_get_encoded8).
.macro amd64_gen_mov_load name, vbytes
.gadget amd64_\name
    ldr  x8, [_ip]                   /* meta */
    ldr  x9, [_ip, 8]                /* disp */
    ubfx x10, x8, 8, 4               /* dest reg id (survives prep via save_c) */
    amd64_vmem_addr                  /* x9 = effective address */
    amd64_vread_prep \vbytes, \name  /* x9 = host addr of the source */
    add  x13, _cpu, CPU_amd64_regs
    add  x13, x13, x10, lsl 3        /* &regs[dest] */
.if \vbytes == 2
    ldrh w10, [x9]
    strh w10, [x13]                  /* merge low 16, preserve upper */
.elseif \vbytes == 4
    ldr  w10, [x9]
    str  x10, [x13]                  /* 32-bit load zero-extends; full slot store */
.else
    ldr  x10, [x9]
    str  x10, [x13]
.endif
    gret 3
    amd64_vread_bullshit \vbytes, \name
.endm

# amd64 MOV [mem]<-reg (0x89), mod!=3: store the low \vbytes of the modrm.reg register
# to the effective address. Reg cache flushed by gen.c (source read from
# CPU_amd64_regs). The source value lives in x10 across vwrite_prep (only x10 survives
# a prep slow-path bl); rip flushed so a #PF on the store re-executes. Byte (0x88)
# keeps bridging (AH/CH/DH/BH encoding).
.macro amd64_gen_mov_store name, vbytes
.gadget amd64_\name
    ldr  x8, [_ip]                   /* meta */
    ldr  x9, [_ip, 8]                /* disp */
    ubfx x10, x8, 8, 4               /* source reg id */
    amd64_vmem_addr                  /* x9 = effective address */
    add  x11, _cpu, CPU_amd64_regs
    ldr  x10, [x11, x10, lsl 3]      /* x10 = source value (survives prep) */
    amd64_vwrite_prep \vbytes, \name /* x9 = host write addr */
.if \vbytes == 2
    strh w10, [x9]
.elseif \vbytes == 4
    str  w10, [x9]
.else
    str  x10, [x9]
.endif
    amd64_vwrite_done \vbytes, \name
    gret 3
    amd64_vwrite_bullshit \vbytes, \name
.endm

amd64_gen_mov_load  mov_load16,  2
amd64_gen_mov_load  mov_load32,  4
amd64_gen_mov_load  mov_load64,  8
amd64_gen_mov_store mov_store16, 2
amd64_gen_mov_store mov_store32, 4
amd64_gen_mov_store mov_store64, 8

# amd64 MOV reg8<-[mem] (0x8a), mod!=3: load one byte into the modrm.reg byte
# register. Byte registers alias: without REX, reg 4-7 are AH/CH/DH/BH = the HIGH
# byte (bits 8-15) of regs[reg-4]; otherwise the low byte of regs[reg]. Computing a
# BYTE POINTER up front (&regs[reg], or &regs[reg-4]+1 for the high-byte case) makes
# a single strb handle both. The byte ptr is held in x10 across the prep (only x10
# survives a slow-path bl). meta bit34 = REX_PRESENT. Cache+rip flushed by gen.c.
.gadget amd64_mov_load8
    ldr  x8, [_ip]                   /* meta */
    ldr  x9, [_ip, 8]                /* disp */
    ubfx x12, x8, 8, 4               /* reg id */
    add  x10, _cpu, CPU_amd64_regs
    add  x10, x10, x12, lsl 3        /* &regs[reg] (low-byte address) */
    tbnz x8, 34, 1f                  /* REX present -> low byte */
    cmp  x12, 4
    b.lo 1f                          /* reg 0-3 -> low byte */
    sub  x10, x10, 4*8               /* reg 4-7, no REX: &regs[reg-4]... */
    add  x10, x10, 1                 /* ...+1 = AH/CH/DH/BH high byte */
1:
    amd64_vmem_addr                  /* x9 = effective address */
    amd64_vread_prep 1, mov_load8    /* x9 = host addr of the source byte */
    ldrb w11, [x9]
    strb w11, [x10]                  /* write the byte (low or high), preserve rest */
    gret 3
    amd64_vread_bullshit 1, mov_load8

# amd64 MOV [mem]<-reg8 (0x88), mod!=3: store one byte from the modrm.reg byte
# register (AH/CH/DH/BH high-byte aliasing as above). The source byte is read through
# the same byte pointer into x10 (survives the vwrite_prep), then stored.
.gadget amd64_mov_store8
    ldr  x8, [_ip]                   /* meta */
    ldr  x9, [_ip, 8]                /* disp */
    ubfx x12, x8, 8, 4               /* reg id */
    add  x11, _cpu, CPU_amd64_regs
    add  x11, x11, x12, lsl 3        /* &regs[reg] (low-byte address) */
    tbnz x8, 34, 1f
    cmp  x12, 4
    b.lo 1f
    sub  x11, x11, 4*8
    add  x11, x11, 1                 /* AH/CH/DH/BH high byte */
1:
    ldrb w10, [x11]                  /* x10 = source byte (survives prep) */
    amd64_vmem_addr                  /* x9 = effective address */
    amd64_vwrite_prep 1, mov_store8  /* x9 = host write addr */
    strb w10, [x9]
    amd64_vwrite_done 1, mov_store8
    gret 3
    amd64_vwrite_bullshit 1, mov_store8

# amd64 load-op arith: reg <op>= [mem] (d=1 forms ADD 0x03 / SUB 0x2b / CMP 0x3b),
# mod!=3, sizes 32/64. The reg operand (modrm.reg) is the destination/lhs and the
# memory operand is the rhs. Mirrors gadget_amd64_cached_arith_reg_reg but reads the
# rhs from memory and runs in flush style (cache flushed by gen.c -> regs in memory,
# #PF re-executes). Sets CF/OF/AF/ZF/SF/PF eagerly via amd64_cached_set_addsub_flags
# (lhs=x13, rhs=x10, result=x15, cf=x14, of=x16; the macro touches x12/x17 only, so
# opcode (x9) and dst id (x8) survive it). CMP (opcode>=0x38) sets flags but does not
# write the destination. Byte forms (0x02/2a/3a) and ADC/SBB bridge (parity with the
# reg-reg native path); 16-bit (0x66) bridges. opcode|regid packed in x10 survives
# the prep (only x10 does). Operands: meta(0)/disp(1)/next_ip(2).
.macro amd64_gen_loadop_arith name, vbytes, sbit
.gadget amd64_\name
    ldr  x8, [_ip]                   /* meta */
    ldr  x9, [_ip, 8]                /* disp */
    and  x10, x8, 0xfff              /* opcode|regid<<8 (survives prep) */
    amd64_vmem_addr                  /* x9 = effective address */
    amd64_vread_prep \vbytes, \name  /* x9 = host addr of the rhs */
.if \vbytes == 4
    ldr  w11, [x9]                   /* rhs = [mem] (32-bit) */
.else
    ldr  x11, [x9]                   /* rhs = [mem] (64-bit) */
.endif
    and  x9, x10, 0xff               /* x9 = opcode */
    ubfx x8, x10, 8, 4               /* x8 = dst reg id */
    add  x13, _cpu, CPU_amd64_regs
    ldr  x13, [x13, x8, lsl 3]       /* x13 = lhs = dst reg value */
    mov  x10, x11                    /* x10 = rhs */
.if \vbytes == 4
    mov  w13, w13                    /* truncate lhs to 32 */
    mov  w10, w10                    /* truncate rhs to 32 */
    cmp  x9, 0x28
    b.hs 1f
    adds w15, w13, w10
    cset w14, cs
    cset w16, vs
    b    2f
1:  subs w15, w13, w10
    cset w14, cc
    cset w16, vs
2:  mov  w15, w15                    /* zero-extend 32-bit result */
.else
    cmp  x9, 0x28
    b.hs 1f
    adds x15, x13, x10
    cset w14, cs
    cset w16, vs
    b    2f
1:  subs x15, x13, x10
    cset w14, cc
    cset w16, vs
2:
.endif
    amd64_cached_set_addsub_flags \sbit
    cmp  x9, 0x38                    /* CMP (>=0x38): flags only, no write */
    b.hs 3f
    add  x13, _cpu, CPU_amd64_regs
.if \vbytes == 4
    ubfx x12, x15, 0, 32             /* 32-bit write zero-extends the upper 32 */
    str  x12, [x13, x8, lsl 3]
.else
    str  x15, [x13, x8, lsl 3]
.endif
3:  gret 3
    amd64_vread_bullshit \vbytes, \name
.endm

amd64_gen_loadop_arith loadop_arith32, 4, 31
amd64_gen_loadop_arith loadop_arith64, 8, 63
.set AMD64_NF, 1
amd64_gen_loadop_arith loadop_arith32_nf, 4, 31
amd64_gen_loadop_arith loadop_arith64_nf, 8, 63
.set AMD64_NF, 0

# amd64 load-op logic: reg <op>= [mem] (d=1 forms OR 0x0b / AND 0x23 / XOR 0x33),
# mod!=3, sizes 32/64. reg is dst/lhs, [mem] is rhs. Like loadop_arith but with the
# logic flag rule (CF=OF=0, AF undefined, ZF/SF/PF from the result) via
# amd64_cached_set_logic_flags (it reads the result in x15 and the size in a reg).
# Byte forms (0x0a/22/32) + TEST + 16-bit bridge. Operands: meta(0)/disp(1)/next_ip(2).
.macro amd64_gen_loadop_logic name, vbytes, ssize
.gadget amd64_\name
    ldr  x8, [_ip]                   /* meta */
    ldr  x9, [_ip, 8]                /* disp */
    and  x10, x8, 0xfff              /* opcode|regid<<8 (survives prep) */
    amd64_vmem_addr                  /* x9 = effective address */
    amd64_vread_prep \vbytes, \name  /* x9 = host addr of the rhs */
.if \vbytes == 4
    ldr  w11, [x9]                   /* rhs = [mem] (32-bit) */
.else
    ldr  x11, [x9]                   /* rhs = [mem] (64-bit) */
.endif
    and  x9, x10, 0xff               /* x9 = opcode */
    ubfx x8, x10, 8, 4               /* x8 = dst reg id */
    add  x13, _cpu, CPU_amd64_regs
    ldr  x13, [x13, x8, lsl 3]       /* x13 = lhs = dst reg value */
    cmp  x9, 0x23
    b.eq 1f                          /* AND */
    cmp  x9, 0x33
    b.eq 2f                          /* XOR */
    orr  x15, x13, x11               /* OR (0x0b) */
    b    3f
1:  and  x15, x13, x11
    b    3f
2:  eor  x15, x13, x11
3:
.if \vbytes == 4
    mov  w15, w15                    /* zero-extend 32-bit result */
.endif
    mov  x11, \ssize                 /* size in a reg for the flag macro */
    amd64_cached_set_logic_flags x15, x11
    add  x13, _cpu, CPU_amd64_regs
.if \vbytes == 4
    ubfx x12, x15, 0, 32
    str  x12, [x13, x8, lsl 3]
.else
    str  x15, [x13, x8, lsl 3]
.endif
    gret 3
    amd64_vread_bullshit \vbytes, \name
.endm

amd64_gen_loadop_logic loadop_logic32, 4, 32
amd64_gen_loadop_logic loadop_logic64, 8, 64

# amd64 op-store/RMW arith: [mem] <op>= reg (d=0 forms ADD 0x01 / SUB 0x29 / CMP
# 0x39), mod!=3, sizes 32/64. [mem] is BOTH source (lhs) and destination; reg
# (modrm.reg) is the rhs. Read-modify-write: vread the old [mem], compute + set flags
# eagerly, then (unless CMP) vwrite the result back. Two preps on the same address,
# so the guest addr lives in x0 across both (x0 is saved by save_c and untouched by
# the prep fast paths) and the result moves to x10 before the write (x15 is NOT saved
# across a prep). Flags are set before the store, matching the bridge: a #PF on the
# store re-executes the whole insn (the re-read is idempotent). CMP (0x39) sets flags
# only. Byte (0x00/28/38), ADC/SBB, 16-bit, locked forms bridge. opcode|regid packed
# in x10 survives the read prep. Operands: meta(0)/disp(1)/next_ip(2).
.macro amd64_gen_opstore_arith name, vbytes, sbit
.gadget amd64_\name
    ldr  x8, [_ip]                   /* meta */
    ldr  x9, [_ip, 8]                /* disp */
    and  x10, x8, 0xfff              /* opcode|regid<<8 (survives read prep) */
    amd64_vmem_addr                  /* x9 = guest effective address */
    mov  x0, x9                      /* x0 = guest addr (survives both preps) */
    amd64_vread_prep \vbytes, \name\()_r   /* x9 = host read addr */
.if \vbytes == 4
    ldr  w13, [x9]                   /* lhs = [mem] (old, 32-bit) */
.else
    ldr  x13, [x9]                   /* lhs = [mem] (old, 64-bit) */
.endif
    and  x9, x10, 0xff               /* x9 = opcode */
    ubfx x12, x10, 8, 4              /* x12 = reg id (rhs source) */
    add  x11, _cpu, CPU_amd64_regs
    ldr  x10, [x11, x12, lsl 3]      /* x10 = rhs = reg value */
.if \vbytes == 4
    mov  w13, w13
    mov  w10, w10
    cmp  x9, 0x28
    b.hs 1f
    adds w15, w13, w10
    cset w14, cs
    cset w16, vs
    b    2f
1:  subs w15, w13, w10
    cset w14, cc
    cset w16, vs
2:  mov  w15, w15
.else
    cmp  x9, 0x28
    b.hs 1f
    adds x15, x13, x10
    cset w14, cs
    cset w16, vs
    b    2f
1:  subs x15, x13, x10
    cset w14, cc
    cset w16, vs
2:
.endif
    amd64_cached_set_addsub_flags \sbit
    cmp  x9, 0x38                    /* CMP (>=0x38): flags only, no store */
    b.hs 3f
    mov  x10, x15                    /* result -> x10 (survives the write prep) */
    mov  x9, x0                      /* guest addr -> x9 */
    amd64_vwrite_prep \vbytes, \name\()_w  /* x9 = host write addr */
.if \vbytes == 4
    str  w10, [x9]
.else
    str  x10, [x9]
.endif
    amd64_vwrite_done \vbytes, \name\()_w
3:  gret 3
    amd64_vread_bullshit \vbytes, \name\()_r
    amd64_vwrite_bullshit \vbytes, \name\()_w
.endm

amd64_gen_opstore_arith opstore_arith32, 4, 31
amd64_gen_opstore_arith opstore_arith64, 8, 63
.set AMD64_NF, 1
amd64_gen_opstore_arith opstore_arith32_nf, 4, 31
amd64_gen_opstore_arith opstore_arith64_nf, 8, 63
.set AMD64_NF, 0

# amd64 op-store/RMW logic + TEST: [mem] <op>= reg for OR (0x09), AND (0x21), XOR
# (0x31), and TEST (0x85 = [mem] AND reg, flags only, NO write), mod!=3, sizes 32/64.
# Same RMW frame as opstore_arith (guest addr in x0 across both preps; result -> x10
# before the store) with the logic flag rule via amd64_cached_set_logic_flags. OR/AND/
# XOR write the result back; TEST computes the AND for flags and skips the store.
# Byte forms (0x08/20/30/84), 16-bit, locked bridge. Operands: meta(0)/disp(1)/next(2).
.macro amd64_gen_opstore_logic name, vbytes, ssize
.gadget amd64_\name
    ldr  x8, [_ip]                   /* meta */
    ldr  x9, [_ip, 8]                /* disp */
    and  x10, x8, 0xfff              /* opcode|regid<<8 (survives read prep) */
    amd64_vmem_addr                  /* x9 = guest effective address */
    mov  x0, x9                      /* x0 = guest addr (survives both preps) */
    amd64_vread_prep \vbytes, \name\()_r   /* x9 = host read addr */
.if \vbytes == 4
    ldr  w13, [x9]                   /* lhs = [mem] (32-bit) */
.else
    ldr  x13, [x9]                   /* lhs = [mem] (64-bit) */
.endif
    and  x9, x10, 0xff               /* x9 = opcode */
    ubfx x12, x10, 8, 4              /* x12 = reg id (rhs) */
    add  x11, _cpu, CPU_amd64_regs
    ldr  x10, [x11, x12, lsl 3]      /* x10 = rhs = reg value */
    cmp  x9, 0x21
    b.eq 1f                          /* AND (0x21) */
    cmp  x9, 0x85
    b.eq 1f                          /* TEST (0x85) = AND */
    cmp  x9, 0x31
    b.eq 2f                          /* XOR (0x31) */
    orr  x15, x13, x10               /* OR (0x09) */
    b    3f
1:  and  x15, x13, x10
    b    3f
2:  eor  x15, x13, x10
3:
.if \vbytes == 4
    mov  w15, w15                    /* zero-extend 32-bit result */
.endif
    mov  x11, \ssize
    amd64_cached_set_logic_flags x15, x11
    cmp  x9, 0x85                    /* TEST: flags only, no store */
    b.eq 4f
    mov  x10, x15                    /* result -> x10 (survives the write prep) */
    mov  x9, x0                      /* guest addr -> x9 */
    amd64_vwrite_prep \vbytes, \name\()_w
.if \vbytes == 4
    str  w10, [x9]
.else
    str  x10, [x9]
.endif
    amd64_vwrite_done \vbytes, \name\()_w
4:  gret 3
    amd64_vread_bullshit \vbytes, \name\()_r
    amd64_vwrite_bullshit \vbytes, \name\()_w
.endm

amd64_gen_opstore_logic opstore_logic32, 4, 32
amd64_gen_opstore_logic opstore_logic64, 8, 64

# amd64 INC/DEC [mem] (0xff /0 = inc, /1 = dec), mod!=3, sizes 32/64. Read-modify-write
# on the SAME address (guest addr in x0 across both preps; result -> x10 before the
# store), exactly the opstore_arith frame. INC = lhs+1, DEC = lhs-1. Flags match the
# interpreter's: set the full add/sub flags for rhs=1, then
# RESTORE CF -- inc/dec preserve CF. CF is eager (CPU_cf byte + eflags bit0), so we
# snapshot it after the read (w9) and rewrite both after the flag macro. OF/AF/ZF/SF/PF
# come from adds/subs at native width (32/64 -> V is correct); the computed CF in x14 is
# discarded by the restore. is_dec = the reg-field low bit (meta bit 8); gen.c gates the
# group to 0/1 with !rex.r so the reg field is exactly the group. Byte (0xfe) and 16-bit
# (0x66) bridge -- their OF needs a
# sub-32 width-correct overflow that adds/subs don't give. Operands: meta(0)/disp(1)/
# next_ip(2).
.macro amd64_gen_incdec_mem name, vbytes, sbit
.gadget amd64_\name
    ldr  x8, [_ip]                   /* meta (opcode bits0-7, reg bits8-11) */
    ldr  x9, [_ip, 8]                /* disp */
    ubfx x10, x8, 8, 1               /* x10 = is_dec = reg low bit (survives read prep) */
    amd64_vmem_addr                  /* x9 = guest effective address */
    mov  x0, x9                      /* x0 = guest addr (survives both preps) */
    amd64_vread_prep \vbytes, \name\()_r   /* x9 = host read addr */
.if \vbytes == 4
    ldr  w13, [x9]                   /* lhs = [mem] (old, 32-bit) */
.else
    ldr  x13, [x9]                   /* lhs = [mem] (old, 64-bit) */
.endif
    ldrb w9, [_cpu, CPU_cf]          /* snapshot CF (eager) before the flag macro */
.if \vbytes == 4
    mov  w13, w13                    /* truncate lhs to 32 */
    cbnz w10, 1f
    adds w15, w13, 1                 /* INC: lhs + 1 */
    cset w14, cs
    cset w16, vs
    b    2f
1:  subs w15, w13, 1                 /* DEC: lhs - 1 */
    cset w14, cc
    cset w16, vs
2:  mov  w15, w15                    /* zero-extend 32-bit result */
.else
    cbnz x10, 1f
    adds x15, x13, 1                 /* INC: lhs + 1 */
    cset w14, cs
    cset w16, vs
    b    2f
1:  subs x15, x13, 1                 /* DEC: lhs - 1 */
    cset w14, cc
    cset w16, vs
2:
.endif
    mov  x10, 1                      /* rhs = 1 (AF: lhs ^ 1 ^ result, bit 4) */
    amd64_cached_set_addsub_flags \sbit
    strb w9, [_cpu, CPU_cf]          /* restore CF: inc/dec preserve it */
    ldr  w17, [_cpu, CPU_eflags]
    bic  w17, w17, 1
    orr  w17, w17, w9
    str  w17, [_cpu, CPU_eflags]
    mov  x10, x15                    /* result -> x10 (survives the write prep) */
    mov  x9, x0                      /* guest addr -> x9 */
    amd64_vwrite_prep \vbytes, \name\()_w  /* x9 = host write addr */
.if \vbytes == 4
    str  w10, [x9]
.else
    str  x10, [x9]
.endif
    amd64_vwrite_done \vbytes, \name\()_w
    gret 3
    amd64_vread_bullshit \vbytes, \name\()_r
    amd64_vwrite_bullshit \vbytes, \name\()_w
.endm

amd64_gen_incdec_mem incdec_mem32, 4, 31
amd64_gen_incdec_mem incdec_mem64, 8, 63

# amd64 INC (FF /0) / DEC (FF /1) on a REGISTER operand (mod==3) -- the form the
# memory gadgets above could not take, and the one that actually runs hot: in long
# mode the one-byte 0x40+r encodings are the REX prefixes, so EVERY `incq %rax` is
# FF /0 mod==3 (musl's __init_libc basename loop is the documented example).
# Previously this bridged to amd64_jit_ff_group, which cost three things per
# execution: a gadget_amd64_set_rip dispatch (the helper re-decodes at
# CPU_amd64_rip, so the bridge emitter must flush the deferred rip), the bridge
# dispatch, and a C helper that re-walked prefixes and re-decoded the modrm the
# translator had already decoded. This gadget removes all three.
#
# Register-only: it cannot fault, which is why the emitter may DEFER the rip
# instead of publishing it (the whole set_rip saving) -- there is no re-execution
# path that needs an accurate rip mid-instruction.
#
# The reg id is a runtime operand word rather than a table index, using the same
# hybrid accessors as amd64_hybrid_mov_reg_reg: ids 0-7 hit the x20-x27 register
# cache, 8-15 fall through to CPU_amd64_regs. One gadget per size covers all 16
# registers, so no 2-D table (16 regs x REX would be 256+ entries).
#
# Flags are the incdec_mem block verbatim, including the part that is the classic
# emulator bug: INC/DEC set OF/SF/ZF/AF/PF but leave CF ALONE. CF is eager here
# (the authoritative CPU_cf byte plus eflags bit 0, per the clc/stc gadgets), so
# it is snapshotted before the add/sub flag macro and both halves are restored
# after -- missing either half leaves a `stc; incq; jc` reading the wrong carry.
#   operand 0: packed -- rm id bits 0-3, is_dec bit 8
.macro amd64_gen_incdec_reg name, sbit, size
.gadget amd64_\name
    ldr  x8, [_ip]                   /* packed operand */
    and  x9, x8, 0xf                 /* x9 = reg id (0-15), must survive to the write */
    ubfx x10, x8, 8, 1               /* x10 = is_dec (x10 is reused as rhs below) */
    amd64_read_low_or_mem x9, x13    /* x13 = lhs (flag macro reads it) */
    ldrb w11, [_cpu, CPU_cf]         /* snapshot CF before the flag macro rewrites it */
.if \size == 32
    mov  w13, w13                    /* truncate lhs to 32 */
    cbnz w10, 1f
    adds w15, w13, 1                 /* INC: lhs + 1 */
    cset w14, cs
    cset w16, vs
    b    2f
1:  subs w15, w13, 1                 /* DEC: lhs - 1 */
    cset w14, cc
    cset w16, vs
2:  mov  w15, w15                    /* zero-extend the 32-bit result */
.else
    cbnz x10, 1f
    adds x15, x13, 1                 /* INC: lhs + 1 */
    cset w14, cs
    cset w16, vs
    b    2f
1:  subs x15, x13, 1                 /* DEC: lhs - 1 */
    cset w14, cc
    cset w16, vs
2:
.endif
    mov  x10, 1                      /* rhs = 1 (AF: lhs ^ 1 ^ result, bit 4) */
    amd64_cached_set_addsub_flags \sbit
.if AMD64_NF == 0
    strb w11, [_cpu, CPU_cf]         /* restore CF byte: inc/dec preserve it */
    ldr  w17, [_cpu, CPU_eflags]
    bic  w17, w17, 1
    orr  w17, w17, w11               /* and restore eflags bit 0 (the pushfq image) */
    str  w17, [_cpu, CPU_eflags]
.endif
    mov  x11, \size                  /* the hybrid write takes its size in a register */
    amd64_write_low_or_mem x9, x15, x11
    gret_nomem 1
.endm

amd64_gen_incdec_reg incdec_reg32, 31, 32
amd64_gen_incdec_reg incdec_reg64, 63, 64
.set AMD64_NF, 1
amd64_gen_incdec_reg incdec_reg32_nf, 31, 32
amd64_gen_incdec_reg incdec_reg64_nf, 63, 64
.set AMD64_NF, 0

# amd64 carry-flag ops: CLC (0xf8), STC (0xf9), CMC (0xf5). One byte, no operand, no
# memory, no register -- they ONLY touch CF (interp 0xf8/f9/f5: cpu->cf + cpu->cf_bit).
# CF is eager: the byte CPU_cf (authoritative, read by the CF macro / adc/sbb gadgets)
# plus eflags bit0 (cf_bit, the pushfq image). Each gadget rewrites both and leaves
# OF/ZF/SF/PF/AF untouched. Cached-style (no reg-cache flush) -- they never fault and
# never read/write GPRs, so the x20-x27 cache stays live across them. x16/x17 are
# inter-gadget scratch. No operands -> gret 0. Previously bridged: stc/clc/cmc forced an
# interp fallback for the rest of the block, hurting bignum/multi-precision asm
# (stc;...;adc chains).
.gadget amd64_clc
    strb wzr, [_cpu, CPU_cf]         /* CF byte = 0 */
    ldr  w17, [_cpu, CPU_eflags]
    bic  w17, w17, 1                 /* eflags bit0 = 0 */
    str  w17, [_cpu, CPU_eflags]
    gret_nomem 0

.gadget amd64_stc
    mov  w16, 1
    strb w16, [_cpu, CPU_cf]         /* CF byte = 1 */
    ldr  w17, [_cpu, CPU_eflags]
    orr  w17, w17, 1                 /* eflags bit0 = 1 */
    str  w17, [_cpu, CPU_eflags]
    gret_nomem 0

.gadget amd64_cmc
    ldrb w16, [_cpu, CPU_cf]
    eor  w16, w16, 1                 /* CF = !CF */
    strb w16, [_cpu, CPU_cf]
    ldr  w17, [_cpu, CPU_eflags]
    bic  w17, w17, 1
    orr  w17, w17, w16               /* eflags bit0 = new CF */
    str  w17, [_cpu, CPU_eflags]
    gret_nomem 0

# amd64 MOVSXD reg64 <- [mem]32 (movslq, 0x63 with REX.W), mod!=3: sign-extend a
# 32-bit memory operand into a 64-bit register. No flags. gen.c only routes the
# REX.W form here (the rare non-W 0x63 bridges). dst reg id in x10 survives the prep;
# ldrsw does the 32->64 sign extend. Operands: meta(0)/disp(1)/next_ip(2).
.gadget amd64_movsxd_mem
    ldr  x8, [_ip]                   /* meta */
    ldr  x9, [_ip, 8]                /* disp */
    ubfx x10, x8, 8, 4               /* dst reg id (survives prep) */
    amd64_vmem_addr                  /* x9 = effective address */
    amd64_vread_prep 4, movsxd_mem   /* x9 = host addr of the 32-bit source */
    ldrsw x11, [x9]                  /* sign-extend 32 -> 64 */
    add  x13, _cpu, CPU_amd64_regs
    str  x11, [x13, x10, lsl 3]      /* write the full 64-bit register */
    gret 3
    amd64_vread_bullshit 4, movsxd_mem

# amd64 MOVZX/MOVSX reg <- [mem]: 0F B6 (movzbl/q), B7 (movzwl/q), BE (movsbl/q),
# BF (movswl/q), mod!=3, dst 32/64. Zero- (B6/B7) or sign-extend (BE/BF) a 1- or
# 2-byte memory operand into the dst register. NO FLAGS. Flush style (covers r8-r15
# dst). gen.c packs into meta: dst reg id at bits 8-11 (as usual), is_signed at bit 40,
# dst64 (REX.W) at bit 41 -- free high bits (vmem_addr/decode_mem_meta only use 0-34).
# dst regid + the 2 flag bits are folded into x10 to survive the read prep (only x10/x0
# do). movzx is just ldrb/ldrh (already zero-extends to 64, correct for both dst sizes
# since a 32-bit x86 write zero-extends). movsx: sxt to W (movs_l) zeroes the upper 32
# = the x86 32-bit-write rule; sxt to X (movs_q, REX.W) sign-extends to 64.
# Operands: meta(0)/disp(1)/next_ip(2).
.macro amd64_gen_movx_mem name, vb
.gadget amd64_\name
    ldr  x8, [_ip]                   /* meta */
    ldr  x9, [_ip, 8]                /* disp */
    ubfx x10, x8, 8, 4               /* dst reg id */
    ubfx x11, x8, 40, 3              /* signed (bit0) | dst64 (bit1) | dst16 (bit2) */
    orr  x10, x10, x11, lsl 8        /* pack regid | flags<<8 (survives prep) */
    amd64_vmem_addr                  /* x9 = effective address */
    amd64_vread_prep \vb, \name      /* x9 = host addr of the source */
.if \vb == 1
    ldrb w11, [x9]                   /* zero-extended byte */
.else
    ldrh w11, [x9]                   /* zero-extended half */
.endif
    ubfx x12, x10, 8, 3              /* flags */
    and  x10, x10, 0xf               /* dst reg id */
    tbz  x12, 0, 9f                  /* unsigned (movzx): already zero-extended */
    tbnz x12, 1, 8f                  /* signed + dst64 */
.if \vb == 1
    sxtb w11, w11                    /* movsbl: sign-extend byte -> 32 (zeroes upper 32) */
.else
    sxth w11, w11                    /* movswl */
.endif
    b    9f
8:
.if \vb == 1
    sxtb x11, w11                    /* movsbq: sign-extend byte -> 64 */
.else
    sxth x11, w11                    /* movswq */
.endif
9:  add  x13, _cpu, CPU_amd64_regs
    tbz  x12, 2, 10f
    ldr  x14, [x13, x10, lsl 3]      /* 16-bit dst (0x66): the low word only */
    bfi  x14, x11, 0, 16
    mov  x11, x14
10: str  x11, [x13, x10, lsl 3]      /* write dst (full 64-bit slot) */
    gret 3
    amd64_vread_bullshit \vb, \name
.endm

amd64_gen_movx_mem movx_mem8, 1
amd64_gen_movx_mem movx_mem16, 2

# amd64 load-op adc/sbb: reg <op>= [mem] + carry (ADC 0x13 / SBB 0x1b), mod!=3, 32/64.
# reg=dst/lhs, [mem]=rhs, carry-in = CPU_cf. ARM adcs/sbcs do the carry arithmetic
# directly: set the ARM C flag from cf (cmp cf,1 => C=cf for adc; subs xzr,xzr,cf =>
# C=!cf for sbb, since ARM SBC uses C as "no borrow"), then adcs/sbcs sets the result
# + C (=x86 CF for adc, =!borrow for sbb) + V (=x86 OF). AF/ZF/SF/PF via
# amd64_cached_set_addsub_flags, which derives AF as bit 4 of (lhs ^ rhs ^ res) from
# the original rhs in x10 -- the result already carries cf in, so folding cf into rhs
# would corrupt AF (fixed alongside the interp adc/sbb helper).
.macro amd64_gen_loadop_addc name, vbytes, sbit
.gadget amd64_\name
    ldr  x8, [_ip]                   /* meta */
    ldr  x9, [_ip, 8]                /* disp */
    and  x10, x8, 0xfff              /* opcode|regid<<8 (survives prep) */
    amd64_vmem_addr                  /* x9 = effective address */
    amd64_vread_prep \vbytes, \name  /* x9 = host addr of the rhs */
.if \vbytes == 4
    ldr  w11, [x9]                   /* rhs = [mem] (32-bit) */
.else
    ldr  x11, [x9]                   /* rhs = [mem] (64-bit) */
.endif
    and  x9, x10, 0xff               /* x9 = opcode */
    ubfx x8, x10, 8, 4               /* x8 = dst reg id */
    add  x12, _cpu, CPU_amd64_regs
    ldr  x13, [x12, x8, lsl 3]       /* x13 = lhs = dst reg value */
    mov  x10, x11                    /* x10 = rhs */
    ldrb w12, [_cpu, CPU_cf]         /* x12 = carry-in (0/1) */
.if \vbytes == 4
    mov  w13, w13
    mov  w10, w10
.endif
    cmp  x9, 0x18
    b.hs 1f                          /* SBB (0x1b) */
    cmp  x12, 1                      /* ARM C = cf */
.if \vbytes == 4
    adcs w15, w13, w10
.else
    adcs x15, x13, x10
.endif
    cset w14, cs                     /* CF */
    cset w16, vs                     /* OF */
    b    2f
1:  subs xzr, xzr, x12               /* ARM C = !cf */
.if \vbytes == 4
    sbcs w15, w13, w10
.else
    sbcs x15, x13, x10
.endif
    cset w14, cc                     /* CF (borrow) */
    cset w16, vs                     /* OF */
2:
.if \vbytes == 4
    mov  w15, w15                    /* zero-extend 32-bit result for the flag macro */
.endif
    amd64_cached_set_addsub_flags \sbit  /* AF from original rhs (x10), not rhs+cf */
    add  x12, _cpu, CPU_amd64_regs
.if \vbytes == 4
    ubfx x13, x15, 0, 32
    str  x13, [x12, x8, lsl 3]
.else
    str  x15, [x12, x8, lsl 3]
.endif
    gret 3
    amd64_vread_bullshit \vbytes, \name
.endm

amd64_gen_loadop_addc loadop_addc32, 4, 31
amd64_gen_loadop_addc loadop_addc64, 8, 63

# amd64 op-store/RMW adc/sbb: [mem] <op>= reg + carry (ADC 0x11 / SBB 0x19), mod!=3,
# 32/64. Same carry handling as loadop_addc but [mem] is lhs+dest (RMW): guest addr in
# x0 across both preps, result -> x10 before the store. carry-in read after the read
# prep; flags (incl. the new CF) written before the store.
.macro amd64_gen_opstore_addc name, vbytes, sbit
.gadget amd64_\name
    ldr  x8, [_ip]                   /* meta */
    ldr  x9, [_ip, 8]                /* disp */
    and  x10, x8, 0xfff              /* opcode|regid<<8 (survives read prep) */
    amd64_vmem_addr                  /* x9 = guest effective address */
    mov  x0, x9                      /* x0 = guest addr (survives both preps) */
    amd64_vread_prep \vbytes, \name\()_r   /* x9 = host read addr */
.if \vbytes == 4
    ldr  w13, [x9]                   /* lhs = [mem] (32-bit) */
.else
    ldr  x13, [x9]                   /* lhs = [mem] (64-bit) */
.endif
    and  x9, x10, 0xff               /* x9 = opcode */
    ubfx x12, x10, 8, 4              /* x12 = reg id (rhs) */
    add  x11, _cpu, CPU_amd64_regs
    ldr  x10, [x11, x12, lsl 3]      /* x10 = rhs = reg value */
    ldrb w12, [_cpu, CPU_cf]         /* x12 = carry-in (0/1) */
.if \vbytes == 4
    mov  w13, w13
    mov  w10, w10
.endif
    cmp  x9, 0x18
    b.hs 1f                          /* SBB (0x19) */
    cmp  x12, 1                      /* ARM C = cf */
.if \vbytes == 4
    adcs w15, w13, w10
.else
    adcs x15, x13, x10
.endif
    cset w14, cs
    cset w16, vs
    b    2f
1:  subs xzr, xzr, x12               /* ARM C = !cf */
.if \vbytes == 4
    sbcs w15, w13, w10
.else
    sbcs x15, x13, x10
.endif
    cset w14, cc
    cset w16, vs
2:
.if \vbytes == 4
    mov  w15, w15                    /* zero-extend 32-bit result for the flag macro */
.endif
    amd64_cached_set_addsub_flags \sbit  /* AF from original rhs (x10), not rhs+cf */
    mov  x10, x15                    /* result -> x10 (survives the write prep) */
    mov  x9, x0                      /* guest addr -> x9 */
    amd64_vwrite_prep \vbytes, \name\()_w
.if \vbytes == 4
    str  w10, [x9]
.else
    str  x10, [x9]
.endif
    amd64_vwrite_done \vbytes, \name\()_w
    gret 3
    amd64_vread_bullshit \vbytes, \name\()_r
    amd64_vwrite_bullshit \vbytes, \name\()_w
.endm

amd64_gen_opstore_addc opstore_addc32, 4, 31
amd64_gen_opstore_addc opstore_addc64, 8, 63

# amd64 REGISTER adc/sbb -- reg-reg (0x11/13 adc, 0x19/1b sbb) + reg-imm (0x81/83 /2 adc,
# /3 sbb), mod==3, 32/64. The memory forms were already native (loadop/opstore_addc); the
# register forms bridged (ending the block) -- they appear in multi-precision arithmetic
# and the `sbb reg,reg` carry-materialize idiom. Same ARM carry trick as loadop_addc: set
# ARM C from CPU_cf (cmp cf,1 => C=cf for adc; subs xzr,xzr,cf => C=!cf for sbb), then
# adcs/sbcs gives result + CF + V(=OF). AF from the ORIGINAL rhs (x10), never rhs+cf.
# Flush-style (gen.c flushes the reg cache; lhs/rhs/dst are in CPU_amd64_regs).
# reg-reg packed: is_sbb(0) | dst_id(4-7) | src_id(8-11).
.macro amd64_gen_adcsbb_rr name, vbytes, sbit
.gadget amd64_\name
    ldr  x8, [_ip]
    add  x12, _cpu, CPU_amd64_regs
    ubfx x9, x8, 4, 4                /* dst id */
    ldr  x13, [x12, x9, lsl 3]       /* lhs = dst */
    ubfx x11, x8, 8, 4               /* src id */
    ldr  x10, [x12, x11, lsl 3]      /* rhs = src */
    ldrb w12, [_cpu, CPU_cf]         /* carry-in */
.if \vbytes == 4
    mov  w13, w13
    mov  w10, w10
.endif
    tbnz x8, 0, 1f                   /* SBB? */
    cmp  x12, 1                      /* ADC: ARM C = cf */
.if \vbytes == 4
    adcs w15, w13, w10
.else
    adcs x15, x13, x10
.endif
    cset w14, cs
    cset w16, vs
    b    2f
1:  subs xzr, xzr, x12               /* SBB: ARM C = !cf */
.if \vbytes == 4
    sbcs w15, w13, w10
.else
    sbcs x15, x13, x10
.endif
    cset w14, cc
    cset w16, vs
2:
.if \vbytes == 4
    mov  w15, w15
.endif
    amd64_cached_set_addsub_flags \sbit
    add  x12, _cpu, CPU_amd64_regs
    ubfx x9, x8, 4, 4
.if \vbytes == 4
    ubfx x13, x15, 0, 32
    str  x13, [x12, x9, lsl 3]
.else
    str  x15, [x12, x9, lsl 3]
.endif
    gret_nomem 1
.endm
amd64_gen_adcsbb_rr adcsbb_rr32, 4, 31
amd64_gen_adcsbb_rr adcsbb_rr64, 8, 63

# reg-imm adc/sbb. packed: is_sbb(0) | rm_id(4-7); imm (sign-extended by gen.c) operand 1.
.macro amd64_gen_adcsbb_ri name, vbytes, sbit
.gadget amd64_\name
    ldr  x8, [_ip]
    ldr  x10, [_ip, 8]               /* rhs = imm */
    add  x12, _cpu, CPU_amd64_regs
    ubfx x9, x8, 4, 4                /* rm id */
    ldr  x13, [x12, x9, lsl 3]       /* lhs = rm */
    ldrb w12, [_cpu, CPU_cf]         /* carry-in */
.if \vbytes == 4
    mov  w13, w13
    mov  w10, w10
.endif
    tbnz x8, 0, 1f
    cmp  x12, 1                      /* ADC: ARM C = cf */
.if \vbytes == 4
    adcs w15, w13, w10
.else
    adcs x15, x13, x10
.endif
    cset w14, cs
    cset w16, vs
    b    2f
1:  subs xzr, xzr, x12               /* SBB: ARM C = !cf */
.if \vbytes == 4
    sbcs w15, w13, w10
.else
    sbcs x15, x13, x10
.endif
    cset w14, cc
    cset w16, vs
2:
.if \vbytes == 4
    mov  w15, w15
.endif
    amd64_cached_set_addsub_flags \sbit
    add  x12, _cpu, CPU_amd64_regs
    ubfx x9, x8, 4, 4
.if \vbytes == 4
    ubfx x13, x15, 0, 32
    str  x13, [x12, x9, lsl 3]
.else
    str  x15, [x12, x9, lsl 3]
.endif
    gret_nomem 2
.endm
amd64_gen_adcsbb_ri adcsbb_ri32, 4, 31
amd64_gen_adcsbb_ri adcsbb_ri64, 8, 63

# amd64 imm-to-mem arith RMW: [mem] <op>= imm for ADD (group /0) and SUB (group /5),
# mod!=3, 32/64. The immediate (sign-extended to 64 by gen.c) is operand 3; the group
# (0=add, 5=sub) is operand 4. Same dual-prep RMW frame as opstore_arith (addr in x0,
# result in x10 across both preps) with eager addsub flags. cmp (group /7) is kept on
# the interpreter (glibc/musl startup), and adc/sbb-imm + byte/16-bit bridge.
# Operands: meta(0)/disp(8)/next_ip(16)/imm(24)/group(32) -> gret 5.
.macro amd64_gen_imm_arith name, vbytes, sbit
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
    ldr  x10, [_ip, 24]             /* rhs = immediate */
    ldr  x9, [_ip, 32]             /* group: 0=add, 5=sub */
.if \vbytes == 4
    mov  w13, w13
    mov  w10, w10
    cmp  x9, 0
    b.eq 1f
    subs w15, w13, w10
    cset w14, cc
    cset w16, vs
    b    2f
1:  adds w15, w13, w10
    cset w14, cs
    cset w16, vs
2:  mov  w15, w15
.else
    cmp  x9, 0
    b.eq 1f
    subs x15, x13, x10
    cset w14, cc
    cset w16, vs
    b    2f
1:  adds x15, x13, x10
    cset w14, cs
    cset w16, vs
2:
.endif
    amd64_cached_set_addsub_flags \sbit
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

# <alu> reg, r/m -- REGISTER destination, memory source: 0x03 add, 0x0b or,
# 0x23 and, 0x2b sub, 0x33 xor, 0x3b cmp.
#
# Simpler than the imm-to-mem family above because memory is READ-ONLY here:
# no write prep, no store, and nothing to undo if the write would have faulted.
# `sub 2b` alone was 6.7% of all remaining interpreter bridges after the FS
# work, because every one of these had to go through amd64_jit_mem_op.
#
# Register contract for the flag macros: x13 = lhs (the register), x10 = rhs
# (the memory value), x15 = result, w14 = CF, w16 = OF. Same as the imm family,
# with lhs and rhs swapped in origin -- there the memory operand is the
# destination, here it is the source.
#
# meta must be re-read from [_ip] after amd64_vread_prep, which clobbers x8.
# Operands: [meta][disp][next_ip][group]. gret 4.
.macro amd64_gen_regmem_arith name, vbytes, sbit
.gadget amd64_\name
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
    amd64_vread_prep \vbytes, \name
.if \vbytes == 4
    ldr  w10, [x9]
.else
    ldr  x10, [x9]
.endif
    ldr  x8, [_ip]
    ubfx x12, x8, 8, 4
    add  x14, _cpu, CPU_amd64_regs
    ldr  x13, [x14, x12, lsl 3]
    ldr  x9, [_ip, 24]
.if \vbytes == 4
    mov  w13, w13
    mov  w10, w10
    cmp  x9, 0
    b.eq 1f
    subs w15, w13, w10
    cset w14, cc
    cset w16, vs
    b    2f
1:  adds w15, w13, w10
    cset w14, cs
    cset w16, vs
2:  mov  w15, w15
.else
    cmp  x9, 0
    b.eq 1f
    subs x15, x13, x10
    cset w14, cc
    cset w16, vs
    b    2f
1:  adds x15, x13, x10
    cset w14, cs
    cset w16, vs
2:
.endif
    amd64_cached_set_addsub_flags \sbit
    ldr  x8, [_ip]
    ubfx x12, x8, 8, 4
    add  x14, _cpu, CPU_amd64_regs
    str  x15, [x14, x12, lsl 3]
    gret 4
    amd64_vread_bullshit \vbytes, \name
.endm

# CMP reg, r/m (0x3b): identical to the subtract above but with no write back.
.macro amd64_gen_regmem_cmp name, vbytes, sbit
.gadget amd64_\name
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
    amd64_vread_prep \vbytes, \name
.if \vbytes == 4
    ldr  w10, [x9]
.else
    ldr  x10, [x9]
.endif
    ldr  x8, [_ip]
    ubfx x12, x8, 8, 4
    add  x14, _cpu, CPU_amd64_regs
    ldr  x13, [x14, x12, lsl 3]
.if \vbytes == 4
    mov  w13, w13
    mov  w10, w10
    subs w15, w13, w10
    cset w14, cc
    cset w16, vs
    mov  w15, w15
.else
    subs x15, x13, x10
    cset w14, cc
    cset w16, vs
.endif
    amd64_cached_set_addsub_flags \sbit
    gret 4
    amd64_vread_bullshit \vbytes, \name
.endm

# <logic> reg, r/m: 0x0b or, 0x23 and, 0x33 xor. Clears CF and OF.
.macro amd64_gen_regmem_logic name, vbytes, ssize
.gadget amd64_\name
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
    amd64_vread_prep \vbytes, \name
.if \vbytes == 4
    ldr  w10, [x9]
.else
    ldr  x10, [x9]
.endif
    ldr  x8, [_ip]
    ubfx x12, x8, 8, 4
    add  x14, _cpu, CPU_amd64_regs
    ldr  x13, [x14, x12, lsl 3]
    ldr  x9, [_ip, 24]
    cmp  x9, 4
    b.eq 1f
    cmp  x9, 6
    b.eq 2f
    orr  x15, x13, x10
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
    ldr  x8, [_ip]
    ubfx x12, x8, 8, 4
    add  x14, _cpu, CPU_amd64_regs
    str  x15, [x14, x12, lsl 3]
    gret 4
    amd64_vread_bullshit \vbytes, \name
.endm

amd64_gen_regmem_arith regmem_arith32, 4, 31
amd64_gen_regmem_arith regmem_arith64, 8, 63
amd64_gen_regmem_cmp   regmem_cmp32,   4, 31
amd64_gen_regmem_cmp   regmem_cmp64,   8, 63
amd64_gen_regmem_logic regmem_logic32, 4, 32
amd64_gen_regmem_logic regmem_logic64, 8, 64



# MOV [mem], imm -- store an immediate: 0xc7 (imm32, sign-extended to the
# operand size) and 0xc6 (imm8). A pure store, so no read prep, no flags -- the
# single most common thing after a load, struct-field init and zeroing. `movl
# $imm,(mem)` / `movq $imm,(mem)` were ~7% of the remaining bridges (opcode c7,
# memory forms). Operands: [meta][disp][next_ip][imm]. gret 4.
.macro amd64_gen_mov_imm_mem name, vbytes
.gadget amd64_\name
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr
    amd64_vwrite_prep \vbytes, \name
    ldr  x10, [_ip, 24]              /* imm (already sign-extended by gen.c) */
.if \vbytes == 1
    strb w10, [x9]
.elseif \vbytes == 2
    strh w10, [x9]
.elseif \vbytes == 4
    str  w10, [x9]
.else
    str  x10, [x9]
.endif
    amd64_vwrite_done \vbytes, \name
    gret 4
    amd64_vwrite_bullshit \vbytes, \name
.endm

amd64_gen_mov_imm_mem mov_imm_mem8,  1
amd64_gen_mov_imm_mem mov_imm_mem16, 2
amd64_gen_mov_imm_mem mov_imm_mem32, 4
amd64_gen_mov_imm_mem mov_imm_mem64, 8

# The source register of an r/m, reg form, \vb bytes wide, into x\n: the reg
# field (meta bits 8-11); for a byte, AH/CH/DH/BH when it is 4-7 and there is
# no REX (meta bit 34). Clobbers x12, x14.
.macro amd64_meta_reg_value vb, n
    ldr  x\n, [_ip]
    ubfx x12, x\n, 8, 4
    add  x14, _cpu, CPU_amd64_regs
.if \vb == 1
    tbnz x\n, 34, .Lmrv_low_\@
    cmp  x12, 4
    b.lo .Lmrv_low_\@
    sub  x12, x12, 4
    ldr  x\n, [x14, x12, lsl 3]
    ubfx x\n, x\n, 8, 8
    b    .Lmrv_done_\@
.Lmrv_low_\@:
    ldr  x\n, [x14, x12, lsl 3]
    and  x\n, x\n, 0xff
.elseif \vb == 2
    ldr  x\n, [x14, x12, lsl 3]
    and  x\n, x\n, 0xffff
.elseif \vb == 4
    add  x12, x14, x12, lsl 3        /* a w load cannot scale by 8 */
    ldr  w\n, [x12]
.else
    ldr  x\n, [x14, x12, lsl 3]
.endif
.Lmrv_done_\@:
.endm

# Write x\n (\vb bytes) to the register a meta word's reg field names, the
# same byte rules; 8 and 16 keep the rest, 32 zero-extends. Clobbers x8, x12,
# x14, x15 -- so \n must not be 8, 12, 14 or 15.
.macro amd64_meta_reg_write vb, n
    ldr  x8, [_ip]
    ubfx x12, x8, 8, 4
    add  x14, _cpu, CPU_amd64_regs
.if \vb == 1
    tbnz x8, 34, .Lmrw_low_\@
    cmp  x12, 4
    b.lo .Lmrw_low_\@
    sub  x12, x12, 4
    ldr  x15, [x14, x12, lsl 3]
    bfi  x15, x\n, 8, 8
    b    .Lmrw_st_\@
.Lmrw_low_\@:
    ldr  x15, [x14, x12, lsl 3]
    bfi  x15, x\n, 0, 8
.elseif \vb == 2
    ldr  x15, [x14, x12, lsl 3]
    bfi  x15, x\n, 0, 16
.elseif \vb == 4
    mov  w15, w\n
.else
    mov  x15, x\n
.endif
.Lmrw_st_\@:
    str  x15, [x14, x12, lsl 3]
.endm

# The flags of lhs (x13) <add|sub> rhs (x10), both zero-extended from \bits:
# CF and OF by putting the operands at the top of 64 bits; x15 = the result.
.macro amd64_sized_addsub_flags op, bits
.if \bits == 64
    \op\()s x15, x13, x10
.else
    lsl  x4, x13, (64 - \bits)
    lsl  x5, x10, (64 - \bits)
    \op\()s x6, x4, x5
.endif
.ifc \op,sub
    cset w14, cc
.else
    cset w14, cs
.endif
    cset w16, vs
.if \bits != 64
    lsr  x15, x6, (64 - \bits)
.endif
    amd64_cached_set_addsub_flags (\bits - 1)
.endm

# CMPXCHG [mem], reg (0F B0, 0F B1), 8/16/32/64 -- the atomic compare-exchange
# every mutex and lock-free structure is built on. Aligned (the case compilers
# produce, and every byte): a host exclusive compare-and-swap at the
# write-prepped host address (ARMv8.0: ldaxr/stlxr). Misaligned: x86_lock_rmw
# (below), the shared misaligned-LOCK primitive -- a 16-byte block CAS, or
# this address space's split lock for an operand that straddles blocks. Either
# way the result is the old value; the flags are CMP rax, old; a failed
# compare loads it into the accumulator (AL/AX keep the rest of RAX, EAX
# zero-extends), a successful one leaves it alone. A page that is not
# writable faults even when the compare fails, as on x86. LOCK changes
# nothing a single thread can see; the swap is atomic anyway.
# Operands: [meta][disp][next_ip][size]. gret 4.
.macro amd64_gen_cmpxchg_mem name, vbytes, bits
.gadget amd64_\name
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    amd64_vmem_addr                  /* x9 = guest effective address */
.if \vbytes > 1
    tst  x9, (\vbytes - 1)
    b.ne 8f
.endif
    amd64_vwrite_prep \vbytes, \name
    amd64_meta_reg_value \vbytes, 3  /* desired: the source register */
    add  x14, _cpu, CPU_amd64_regs
    ldr  x10, [x14]                  /* expected: rax */
.if \vbytes == 1
    and  x10, x10, 0xff
1:  ldaxrb w13, [x9]
    cmp  w13, w10
    b.ne 2f
    stlxrb w11, w3, [x9]
.elseif \vbytes == 2
    and  x10, x10, 0xffff
1:  ldaxrh w13, [x9]
    cmp  w13, w10
    b.ne 2f
    stlxrh w11, w3, [x9]
.elseif \vbytes == 4
    mov  w10, w10
1:  ldaxr w13, [x9]
    cmp  w13, w10
    b.ne 2f
    stlxr w11, w3, [x9]
.else
1:  ldaxr x13, [x9]
    cmp  x13, x10
    b.ne 2f
    stlxr w11, x3, [x9]
.endif
    cbnz w11, 1b
    b    4f
2:  clrex
4:  mov  x7, x13                     /* the old value (zero-extended) */
    mov  x13, x10                    /* CMP rax, old: lhs rax, rhs old */
    mov  x10, x7
    amd64_sized_addsub_flags sub, \bits
    cbz  x15, 5f                     /* equal: swapped, the accumulator stays */
    add  x14, _cpu, CPU_amd64_regs
.if \vbytes == 1
    ldr  x15, [x14]
    bfi  x15, x7, 0, 8
    str  x15, [x14]
.elseif \vbytes == 2
    ldr  x15, [x14]
    bfi  x15, x7, 0, 16
    str  x15, [x14]
.else
    str  x7, [x14]                   /* rax = old (zero-extended for 32) */
.endif
5:  gret 4

.if \vbytes > 1
8:  /* misaligned: x86_lock_rmw(cpu, tlb, addr, size, CMPXCHG, desired,
       expected, &old). _cpu is x1 and _tlb x2: read them before they are
       argument registers. */
    amd64_meta_reg_value \vbytes, 5
    add  x14, _cpu, CPU_amd64_regs
    ldr  x6, [x14]                   /* expected: rax (the engine masks it) */
    sub  sp, sp, 16
    mov  x7, sp                      /* &old: this slot, above save_c's frame */
    save_c
    mov  x0, _cpu
    sub  x1, _tlb, TLB_entries
    mov  x2, x9
    mov  x3, \vbytes
    mov  x4, 13
    bl   NAME(x86_lock_rmw)
    mov  x19, x0
    restore_c
    ldr  x13, [sp]
    add  sp, sp, 16
    cbnz w19, 9f
    add  x14, _cpu, CPU_amd64_regs
    ldr  x10, [x14]
.if \vbytes == 2
    and  x10, x10, 0xffff
.elseif \vbytes == 4
    mov  w10, w10
.endif
    b    4b
9:  mov  x0, x19                     /* INT_PF, segfault_addr already set */
    b    jit_exit
.endif
    amd64_vwrite_bullshit \vbytes, \name
.endm
amd64_gen_cmpxchg_mem cmpxchg_mem8, 1, 8
amd64_gen_cmpxchg_mem cmpxchg_mem16, 2, 16
amd64_gen_cmpxchg_mem cmpxchg_mem32, 4, 32
amd64_gen_cmpxchg_mem cmpxchg_mem64, 8, 64

# ZF (and no other flag) = w16: the eflags bit, the lazy one cleared.
.macro amd64_set_zf_only
    ldrb w11, [_cpu, CPU_flags_res]
    bic  w11, w11, ZF_RES
    strb w11, [_cpu, CPU_flags_res]
    ldr  w11, [_cpu, CPU_eflags]
    bic  w11, w11, ZF_FLAG
    orr  w11, w11, w16, lsl 6
    str  w11, [_cpu, CPU_eflags]
.endm
