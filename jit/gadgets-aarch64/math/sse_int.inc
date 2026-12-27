# Part of math.S, which #includes it here: amd64 SSE register and memory moves,
# the SSE2 and MMX packed-integer operations, MMX moves, PTEST, PEXTR, PINSR
# and CRC32. Not assembled on its own: the pieces share math.S's macros,
# defined as it goes, and its AMD64_NF switch, so they are assembled in order
# as one file into libish_emu_math.

# ---------------------------------------------------------------------------
# amd64 native SSE register-register gadgets.
#
# These replace the per-op C bridge (amd64_jit_0f_vec_rm) for the hottest
# register-register vector ops. They touch only cpu->xmm[] (and the operand
# word), never the GPR reg-cache (x20-x27) or _ip/_cpu/_tlb, so gen.c does NOT
# flush the reg cache around them. No memory operand => no TLB/prep => x8-x15
# are all free scratch (same as the amd64_*_reg_reg GPR gadgets above).
#
# Operand word layout (one gadget slot): src xmm id in bits 0-3, dst xmm id in
# bits 4-7. cpu->xmm[i] lives at CPU_xmm + i*16.
# ---------------------------------------------------------------------------

# movdqa/movdqu xmm1, xmm2 (66/F3 0F 6F, mod==3): cpu->xmm[dst] = cpu->xmm[src]
.gadget amd64_v_mov128_reg
    ldr x8, [_ip]
    and x9, x8, 0xf
    ubfx x10, x8, 4, 4
    add x11, _cpu, CPU_xmm
    add x9, x11, x9, lsl 4
    add x10, x11, x10, lsl 4
    ldp x12, x13, [x9]
    stp x12, x13, [x10]
    gret_nomem 1

# Register-register binary op over the two 64-bit lanes of an xmm:
# cpu->xmm[dst] = cpu->xmm[dst] OP cpu->xmm[src]. 64-bit-lane integer ops
# (paddq/psubq) and the 128-bit bitwise ops (pxor/pand/por/pandn) all reduce to
# two independent 64-bit ops on the lane pair. \rev swaps the operands so pandn
# (result = ~dst & src) maps to bic Rd, src, dst.
.macro amd64_v_lane64_binop name, insn, rev=0
    .gadget amd64_v_\name\()_reg
        ldr x8, [_ip]
        and x9, x8, 0xf
        ubfx x10, x8, 4, 4
        add x11, _cpu, CPU_xmm
        add x9, x11, x9, lsl 4
        add x10, x11, x10, lsl 4
        ldp x12, x13, [x10]
        ldp x14, x15, [x9]
        .if \rev
            \insn x12, x14, x12
            \insn x13, x15, x13
        .else
            \insn x12, x12, x14
            \insn x13, x13, x15
        .endif
        stp x12, x13, [x10]
        gret_nomem 1
.endm

# 66 0F D4 paddq
amd64_v_lane64_binop paddq, add
# 66 0F FB psubq
amd64_v_lane64_binop psubq, sub
# 0F 57 xorps / 66 0F 57 xorpd: 128-bit bitwise XOR (two 64-bit lanes)
amd64_v_lane64_binop pxor, eor


# Packed byte op over the full 16 bytes of an xmm: cpu->xmm[dst] = xmm[dst] OP
# xmm[src], via a single NEON .16b instruction. Used for the glibc strlen/memchr
# SSE2 byte-scan that dominates crypt/login (pcmpeqb + psubb). Touches only
# cpu->xmm[] (no reg cache flush). Operand word: src id bits 0-3, dst id bits 4-7.
.macro amd64_v_neon16_binop name, op
    .gadget amd64_v_\name\()_reg
        ldr x8, [_ip]
        and x9, x8, 0xf
        ubfx x10, x8, 4, 4
        add x11, _cpu, CPU_xmm
        add x9, x11, x9, lsl 4
        add x10, x11, x10, lsl 4
        ldr q0, [x10]
        ldr q1, [x9]
        \op v0.16b, v0.16b, v1.16b
        str q0, [x10]
        gret_nomem 1
.endm

# 66 0F F8 psubb: packed subtract of 16 bytes
amd64_v_neon16_binop psubb, sub
# 66 0F 74 pcmpeqb: per-byte compare-equal -> 0xFF/0x00
amd64_v_neon16_binop pcmpeqb, cmeq

# Same reg-reg shape as amd64_v_neon16_binop but with the NEON arrangement as a
# parameter, for lane widths other than bytes. dst = dst OP src; operand word:
# src id bits 0-3, dst id bits 4-7. These are the remaining hot SSE2 integer
# ops from the JIT bridge histogram (glibc's SSE2 str*/mem* and zlib's
# adler32/crc paths): interleaves, packed word arith, and 128-bit OR.
.macro amd64_v_neon_binop name, op, arr
    .gadget amd64_v_\name\()_reg
        ldr x8, [_ip]
        and x9, x8, 0xf
        ubfx x10, x8, 4, 4
        add x11, _cpu, CPU_xmm
        add x9, x11, x9, lsl 4
        add x10, x11, x10, lsl 4
        ldr q0, [x10]
        ldr q1, [x9]
        \op v0.\arr, v0.\arr, v1.\arr
        str q0, [x10]
        gret_nomem 1
.endm

# 66 0F FD paddw: packed 16-bit add
amd64_v_neon_binop paddw, add, 8h
# 66 0F D9 psubusw: packed 16-bit subtract with unsigned saturation
amd64_v_neon_binop psubusw, uqsub, 8h
# 66 0F EB por: 128-bit bitwise OR
amd64_v_neon_binop por, orr, 16b
# 66 0F 60/61/62/6C punpcklbw/wd/dq/qdq: interleave low elements, dst first.
# x86 PUNPCKL* takes dst[0], src[0], dst[1], src[1], ... from the LOW halves --
# exactly NEON zip1 with Vn=dst, Vm=src at the matching lane width.
amd64_v_neon_binop punpcklbw, zip1, 16b
amd64_v_neon_binop punpcklwd, zip1, 8h
amd64_v_neon_binop punpckldq, zip1, 4s
amd64_v_neon_binop punpcklqdq, zip1, 2d

# movq xmm, xmm (F3 0F 7E mod==3, or 66 0F D6 mod==3 with src/dst swapped by
# gen.c's operand packing): copy the low 64 bits, zero the high 64. Operand:
# src id bits 0-3, dst id bits 4-7.
# movd/movq r/m, xmm (66 0F 7E), mod==3: store the low 32 (movd) or 64 (movq,
# REX.W bit 8) bits of xmm[src] into a GPR. The 32-bit form zero-extends into
# the full 64-bit register (all 32-bit GPR writes do). Writes a GPR, so gen.c
# flushes the reg cache first (flush also invalidates -- same contract as
# gadget_amd64_arith_reg_reg). Operand: GPR dst id bits 0-3, xmm src id bits
# 4-7, REX.W bit 8.
# Generic 16-byte shuffle: dst = tbl(src, mask), mask baked into the code
# stream by gen.c at translation time (the shuffle imm8 is a compile-time
# constant). tbl yields 0 for any index byte >= 16, which encodes the
# zero-fill of pslldq/psrldq and makes one gadget serve pshufd, pshuflw,
# pshufhw (identity indices for the untouched half), and both byte shifts.
# Operands: [src | dst<<4][mask bytes 0-7][mask bytes 8-15].
.gadget amd64_v_tbl_reg
    ldr x8, [_ip]
    and x9, x8, 0xf
    ubfx x10, x8, 4, 4
    add x11, _cpu, CPU_xmm
    add x9, x11, x9, lsl 4
    add x10, x11, x10, lsl 4
    ldr q0, [x9]
    ldr q1, [_ip, 8]
    tbl v0.16b, {v0.16b}, v1.16b
    str q0, [x10]
    gret_nomem 3

# movd/movq xmm, r/m (66 0F 6E), reg-reg: load a 32-bit (movd) or 64-bit (movq,
# REX.W bit 8) GPR into the low lane of xmm[dst] and ZERO the rest of the 128 bits.
# Reads a GPR, so gen.c flushes the reg cache first. Operand: GPR src id bits 0-3,
# xmm dst id bits 4-7, REX.W bit 8.
# pmovmskb r32, xmm (66 0F D7), reg-reg: pack the most-significant bit of each of
# the 16 bytes of xmm[src] into a 16-bit mask in GPR[dst] (zero-extended). The
# core of glibc's SSE2 strlen/memchr (after pcmpeqb). Standard NEON coalesce:
# isolate each byte's MSB, then shift-right-accumulate to gather bytes 0-7 into
# byte 0 and bytes 8-15 into byte 8. Writes a GPR, so gen.c flushes the reg cache.
# Operand: xmm src id bits 0-3, GPR dst id bits 4-7.
.gadget amd64_v_pmovmskb_reg
    ldr x8, [_ip]
    and x9, x8, 0xf
    ubfx x10, x8, 4, 4
    add x11, _cpu, CPU_xmm
    add x9, x11, x9, lsl 4
    ldr q0, [x9]
    ushr v0.16b, v0.16b, 7
    usra v0.8h, v0.8h, 7
    usra v0.4s, v0.4s, 14
    usra v0.2d, v0.2d, 28
    umov w14, v0.b[0]
    umov w15, v0.b[8]
    orr w14, w14, w15, lsl 8
    add x13, _cpu, CPU_amd64_regs
    str x14, [x13, x10, lsl 3]
    gret_nomem 1



# ---------------------------------------------------------------------------
# Native amd64 SSE memory load/store.
#
# Unlike the i386 SSE path, amd64 guest addresses are 47-bit, so the 32-bit
# _addr(w3)-based read_prep/handlers cannot be used. These gadgets compute the
# full 64-bit effective address (reusing the meta/disp encoding produced by
# gen_amd64_decode_mem_meta, same bit layout the LEA gadget uses) and resolve it
# through a 64-bit TLB fast path, falling to the C slow helpers (which already
# take a 64-bit guest_addr_t) on miss/cross-page, and to a controlled INT_PF
# exit on a real fault.
#
# Contract from gen.c: the reg cache is FLUSHED first (so cpu->amd64_regs is
# current for the address read AND correct for fault re-execution, since save_regs
# only mirrors the cache to the i386 slots), and the rip is FLUSHED first (so
# cpu->amd64_rip already points at this instruction for a fault). Operands:
#   [_ip,0]=meta  [_ip,8]=disp  [_ip,16]=next_ip (rip-relative addend).  gret 3.
# Register use: x9=address (-> host ptr), x10=xmm id (survives via save_c),
# x8/x11/x12/x13/x14/x15/x0 scratch; never touches x20-x27 (the flushed cache).
# ---------------------------------------------------------------------------



.global amd64_vmem_read_miss
amd64_vmem_read_miss:
    save_c
    sub x0, _tlb, TLB_entries
    mov x1, x9
    mov x2, xzr
    bl NAME(tlb_handle_miss)
    mov x19, x0
    restore_c
    cbz x19, amd64_vmem_segfault_read
    mov x9, x19
    ret

.global amd64_vmem_crosspage_read
amd64_vmem_crosspage_read:
    save_c
    sub x0, _tlb, TLB_entries
    mov x2, LOCAL_value
    add x2, _cpu, x2
    mov x1, x9
    mov x3, x19
    bl NAME(__tlb_read_cross_page)
    mov x19, x0
    restore_c
    cbz x19, amd64_vmem_segfault_read
    mov x9, LOCAL_value
    add x9, _cpu, x9
    ret

# A page-crossing read-modify-write (x9 = address, x19 = size): both pages
# resolved for writing, then the operand in LOCAL_value, and its address where
# amd64_vmem_crosspage_write wants it. A page that cannot be written, or read,
# is a write fault, as x86 reports it, before anything has changed.
.global amd64_vmem_crosspage_rmw
amd64_vmem_crosspage_rmw:
    str x9, [_cpu, LOCAL_value_addr]
    save_c
    sub x0, _tlb, TLB_entries        /* _cpu is x1 and _tlb x2: both now */
    mov x3, LOCAL_value
    add x3, _cpu, x3
    stp x9, x3, [sp, -32]!
    stp x19, x0, [sp, 16]
    mov x1, x9
    bl NAME(tlb_write_ptr_slow)
    cbz x0, 1f
    ldr x1, [sp]
    add x1, x1, 0xfff
    and x1, x1, 0xfffffffffffff000
    ldr x0, [sp, 24]
    bl NAME(tlb_write_ptr_slow)
    cbz x0, 1f
    ldp x1, x2, [sp]
    ldr x3, [sp, 16]
    ldr x0, [sp, 24]
    bl NAME(__tlb_read_cross_page)
1:  mov x19, x0
    add sp, sp, 32
    restore_c
    cbz x19, amd64_vmem_segfault_write
    mov x9, LOCAL_value
    add x9, _cpu, x9
    ret

.global amd64_vmem_segfault_read
amd64_vmem_segfault_read:
    ldr x8, [_tlb, (-TLB_entries+TLB_segfault_addr)]
    str x8, [_cpu, CPU_segfault_addr]
    strb wzr, [_cpu, CPU_segfault_was_write]
    mov x0, INT_PF
    b jit_exit


.global amd64_vmem_misaligned
amd64_vmem_misaligned:
    str  xzr, [_cpu, CPU_segfault_addr]
    strb wzr, [_cpu, CPU_segfault_was_write]
    strb wzr, [_cpu, CPU_segfault_reported]
    mov  x0, INT_GPF
    b    jit_exit




.global amd64_vmem_write_resolve
amd64_vmem_write_resolve:
    save_c
    sub  x0, _tlb, TLB_entries
    mov  x1, x9
    bl   NAME(tlb_write_ptr_slow)
    mov  x19, x0
    restore_c
    cbz  x19, amd64_vmem_segfault_write
    mov  x9, x19
    ret

.global amd64_vmem_write_miss
amd64_vmem_write_miss:
    save_c
    sub  x0, _tlb, TLB_entries
    mov  x1, x9
    mov  x2, 1
    bl   NAME(tlb_handle_miss)
    mov  x19, x0
    restore_c
    cbz  x19, amd64_vmem_segfault_write
    mov  x9, x19
    ret

.global amd64_vmem_crosspage_write
amd64_vmem_crosspage_write:
    save_c
    sub  x0, _tlb, TLB_entries
    mov x2, LOCAL_value
    add x2, _cpu, x2
    ldr  x1, [_cpu, LOCAL_value_addr]
    mov  x3, x19
    bl   NAME(__tlb_write_cross_page)
    mov  x19, x0
    restore_c
    cbz  x19, amd64_vmem_segfault_write
    ret

.global amd64_vmem_segfault_write
amd64_vmem_segfault_write:
    ldr  x8, [_tlb, (-TLB_entries+TLB_segfault_addr)]
    str  x8, [_cpu, CPU_segfault_addr]
    mov  w8, 1
    strb w8, [_cpu, CPU_segfault_was_write]
    mov  x0, INT_PF
    b    jit_exit

# movaps/movups m128, xmm (0F 29 / 0F 11): [addr] = cpu->xmm[reg]
.gadget amd64_v_store128_mem
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 4
    amd64_vmem_addr
    amd64_vwrite_prep 16, store128
    add  x14, _cpu, CPU_xmm
    add  x14, x14, x10, lsl 4
    ldp  x12, x13, [x14]
    stp  x12, x13, [x9]
    amd64_vwrite_done 16, store128
    gret 3
    amd64_vwrite_bullshit 16, store128

# ===========================================================================
# The SSE2 and MMX packed-integer ops, every one, register and memory
# sources (math.S amd64_vi_*). Four gadgets per op:
#   _xr  XMM reg:  [packed = src (0-3) | dst (4-7)], gret 1
#   _xm  XMM mem:  [meta][disp][next_ip], dst in meta 8-11, gret 3
#   _mr  MMX reg:  [packed = src (0-2) | dst (4-6)], gret 1
#   _mm  MMX mem:  [meta][disp][next_ip], dst in meta 8-10, gret 3
# The body works on v0 (dst) and v1 (src) into v0, temps v2-v5; `kind`
# picks the shape (bin: op dst, dst, src at the arrangement; binr: op dst,
# src, dst; dq: 64-bit lanes, scalar at MMX width; the rest are named).
# MMX registers are cpu->mm[], apart from the x87 stack, as everywhere in
# AOK; nothing here touches the x87 tag word.
# ===========================================================================

.macro vi_body kind, op, arr, q
.ifc \kind,bin
    \op  v0.\arr, v0.\arr, v1.\arr
.endif
.ifc \kind,binr
    \op  v0.\arr, v1.\arr, v0.\arr
.endif
.ifc \kind,dq
  .if \q
    \op  v0.2d, v0.2d, v1.2d
  .else
    \op  d0, d0, d1
  .endif
.endif
.ifc \kind,mulh                      /* PMULHW (smull) / PMULHUW (umull) */
    \op  v2.4s, v0.4h, v1.4h
  .if \q
    \op\()2 v3.4s, v0.8h, v1.8h
  .endif
    shrn v0.4h, v2.4s, 16
  .if \q
    shrn2 v0.8h, v3.4s, 16
  .endif
.endif
.ifc \kind,madd                      /* PMADDWD */
    smull v2.4s, v0.4h, v1.4h
  .if \q
    smull2 v3.4s, v0.8h, v1.8h
    addp v0.4s, v2.4s, v3.4s
  .else
    addp v0.4s, v2.4s, v2.4s
  .endif
.endif
.ifc \kind,muludq                    /* PMULUDQ: the even dwords */
  .if \q
    xtn  v2.2s, v0.2d
    xtn  v3.2s, v1.2d
    umull v0.2d, v2.2s, v3.2s
  .else
    umull v0.2d, v0.2s, v1.2s
  .endif
.endif
.ifc \kind,sad                       /* PSADBW: per quadword */
  .if \q
    uabd v2.16b, v0.16b, v1.16b
    uaddlp v2.8h, v2.16b
    uaddlp v2.4s, v2.8h
    uaddlp v0.2d, v2.4s
  .else
    uabd v2.8b, v0.8b, v1.8b
    uaddlp v2.4h, v2.8b
    uaddlp v2.2s, v2.4h
    uaddlp v0.1d, v2.2s
  .endif
.endif
.ifc \kind,packbw                    /* PACKSSWB (sqxtn) / PACKUSWB (sqxtun) */
  .if \q
    \op  v0.8b, v0.8h
    \op\()2 v0.16b, v1.8h
  .else
    mov  v0.d[1], v1.d[0]
    \op  v0.8b, v0.8h
  .endif
.endif
.ifc \kind,packwd                    /* PACKSSDW */
  .if \q
    \op  v0.4h, v0.4s
    \op\()2 v0.8h, v1.4s
  .else
    mov  v0.d[1], v1.d[0]
    \op  v0.4h, v0.4s
  .endif
.endif
.endm

.macro amd64_vi name, kind, op, a16, a8
.gadget amd64_vi_\name\()_xr
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 4
    add  x11, _cpu, CPU_xmm
    add  x9, x11, x9, lsl 4
    add  x10, x11, x10, lsl 4
    ldr  q0, [x10]
    ldr  q1, [x9]
    vi_body \kind, \op, \a16, 1
    str  q0, [x10]
    gret_nomem 1
.gadget amd64_vi_\name\()_xm
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 4
    amd64_vmem_addr
    amd64_vread_prep 16, vi_\name\()_xm
    ldr  q1, [x9]
    add  x14, _cpu, CPU_xmm
    add  x14, x14, x10, lsl 4
    ldr  q0, [x14]
    vi_body \kind, \op, \a16, 1
    str  q0, [x14]
    gret 3
    amd64_vread_bullshit 16, vi_\name\()_xm
.ifnc \a8,-
.gadget amd64_vi_\name\()_mr
    ldr  x8, [_ip]
    and  x9, x8, 7
    ubfx x10, x8, 4, 3
    add  x11, _cpu, CPU_fp
    add  x9, x11, x9, lsl 4
    add  x10, x11, x10, lsl 4
    ldr  d0, [x10]
    ldr  d1, [x9]
    vi_body \kind, \op, \a8, 0
    str  d0, [x10]
    gret_nomem 1
.gadget amd64_vi_\name\()_mm
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 3
    amd64_vmem_addr
    amd64_vread_prep 8, vi_\name\()_mm
    ldr  d1, [x9]
    add  x14, _cpu, CPU_fp
    add  x14, x14, x10, lsl 4
    ldr  d0, [x14]
    vi_body \kind, \op, \a8, 0
    str  d0, [x14]
    gret 3
    amd64_vread_bullshit 8, vi_\name\()_mm
.endif
.endm

amd64_vi paddb, bin, add, 16b, 8b
amd64_vi paddw, bin, add, 8h, 4h
amd64_vi paddd, bin, add, 4s, 2s
amd64_vi paddq, dq, add, 2d, 1d
amd64_vi psubb, bin, sub, 16b, 8b
amd64_vi psubw, bin, sub, 8h, 4h
amd64_vi psubd, bin, sub, 4s, 2s
amd64_vi psubq, dq, sub, 2d, 1d
amd64_vi paddsb, bin, sqadd, 16b, 8b
amd64_vi paddsw, bin, sqadd, 8h, 4h
amd64_vi paddusb, bin, uqadd, 16b, 8b
amd64_vi paddusw, bin, uqadd, 8h, 4h
amd64_vi psubsb, bin, sqsub, 16b, 8b
amd64_vi psubsw, bin, sqsub, 8h, 4h
amd64_vi psubusb, bin, uqsub, 16b, 8b
amd64_vi psubusw, bin, uqsub, 8h, 4h
amd64_vi pcmpeqb, bin, cmeq, 16b, 8b
amd64_vi pcmpeqw, bin, cmeq, 8h, 4h
amd64_vi pcmpeqd, bin, cmeq, 4s, 2s
amd64_vi pcmpgtb, bin, cmgt, 16b, 8b
amd64_vi pcmpgtw, bin, cmgt, 8h, 4h
amd64_vi pcmpgtd, bin, cmgt, 4s, 2s
amd64_vi pand, bin, and, 16b, 8b
amd64_vi pandn, binr, bic, 16b, 8b
amd64_vi por, bin, orr, 16b, 8b
amd64_vi pxor, bin, eor, 16b, 8b
amd64_vi pminub, bin, umin, 16b, 8b
amd64_vi pmaxub, bin, umax, 16b, 8b
amd64_vi pminsw, bin, smin, 8h, 4h
amd64_vi pmaxsw, bin, smax, 8h, 4h
amd64_vi pavgb, bin, urhadd, 16b, 8b
amd64_vi pavgw, bin, urhadd, 8h, 4h
amd64_vi pmullw, bin, mul, 8h, 4h
amd64_vi pmulhw, mulh, smull, -, x
amd64_vi pmulhuw, mulh, umull, -, x
amd64_vi pmuludq, muludq, -, -, x
amd64_vi pmaddwd, madd, -, -, x
amd64_vi psadbw, sad, -, -, x
amd64_vi punpcklbw, bin, zip1, 16b, 8b
amd64_vi punpcklwd, bin, zip1, 8h, 4h
amd64_vi punpckldq, bin, zip1, 4s, 2s
amd64_vi punpckhbw, bin, zip2, 16b, 8b
amd64_vi punpckhwd, bin, zip2, 8h, 4h
amd64_vi punpckhdq, bin, zip2, 4s, 2s
amd64_vi punpcklqdq, bin, zip1, 2d, -
amd64_vi punpckhqdq, bin, zip2, 2d, -
amd64_vi packsswb, packbw, sqxtn, -, x
amd64_vi packuswb, packbw, sqxtun, -, x
amd64_vi packssdw, packwd, sqxtn, -, x

# ---- SSSE3 / SSE4.1 integer ops (0F 38), as more amd64_vi_* kinds: the same
# four gadgets per op (XMM/MMX x register/memory), the same layouts.
.macro vi38_body kind, op, arr, q
.ifc \kind,pshufb                        /* index & 0x0f (0x07 for MMX); bit 7 -> 0 */
  .if \q
    movi v3.16b, 0x8f
    and  v3.16b, v1.16b, v3.16b
    tbl  v0.16b, {v0.16b}, v3.16b
  .else
    movi v3.8b, 0x87
    and  v3.8b, v1.8b, v3.8b
    tbl  v0.8b, {v0.16b}, v3.8b
  .endif
.endif
.ifc \kind,hpair                         /* the even elements OP the odd: PHADDSW, PHSUB* */
    uzp1 v2.\arr, v0.\arr, v1.\arr
    uzp2 v3.\arr, v0.\arr, v1.\arr
    \op  v0.\arr, v2.\arr, v3.\arr
.endif
.ifc \kind,maddubs                       /* unsigned dst bytes x signed src bytes, pairs, saturated */
    uxtl v2.8h, v0.8b
    sxtl v4.8h, v1.8b
    mul  v2.8h, v2.8h, v4.8h
  .if \q
    uxtl2 v3.8h, v0.16b
    sxtl2 v5.8h, v1.16b
    mul  v3.8h, v3.8h, v5.8h
    uzp1 v4.8h, v2.8h, v3.8h
    uzp2 v5.8h, v2.8h, v3.8h
    sqadd v0.8h, v4.8h, v5.8h
  .else
    uzp1 v4.8h, v2.8h, v2.8h
    uzp2 v5.8h, v2.8h, v2.8h
    sqadd v0.4h, v4.4h, v5.4h
  .endif
.endif
.ifc \kind,mulhrs                        /* (a*b + 0x4000) >> 15, truncated (no saturation) */
    smull v2.4s, v0.4h, v1.4h
    rshrn v4.4h, v2.4s, 15
  .if \q
    smull2 v3.4s, v0.8h, v1.8h
    rshrn2 v4.8h, v3.4s, 15
  .endif
    mov  v0.16b, v4.16b
.endif
.ifc \kind,sign                          /* src < 0 ? -dst : src == 0 ? 0 : dst */
    cmlt v2.\arr, v1.\arr, 0
    cmeq v3.\arr, v1.\arr, 0
    neg  v4.\arr, v0.\arr
    bit  v0.16b, v4.16b, v2.16b
    bic  v0.16b, v0.16b, v3.16b
.endif
.ifc \kind,abs                           /* of the source; -128 stays 0x80 */
    abs  v0.\arr, v1.\arr
.endif
.ifc \kind,muldq                         /* PMULDQ: the even dwords, signed */
    xtn  v2.2s, v0.2d
    xtn  v3.2s, v1.2d
    smull v0.2d, v2.2s, v3.2s
.endif
.ifc \kind,minpos                        /* PHMINPOSUW: {min, its lowest index, 0...} of src */
    uminv h2, v1.8h
    dup  v3.8h, v2.h[0]
    cmeq v3.8h, v1.8h, v3.8h
    movi v4.16b, 0
    movz x9, 0x0000
    movk x9, 0x0001, lsl 16
    movk x9, 0x0002, lsl 32
    movk x9, 0x0003, lsl 48
    mov  v4.d[0], x9
    movz x9, 0x0004
    movk x9, 0x0005, lsl 16
    movk x9, 0x0006, lsl 32
    movk x9, 0x0007, lsl 48
    mov  v4.d[1], x9                     /* 0 1 ... 7 */
    orn  v4.16b, v4.16b, v3.16b          /* not equal: 0xffff */
    uminv h4, v4.8h
    movi v0.16b, 0
    mov  v0.h[0], v2.h[0]
    mov  v0.h[1], v4.h[0]
.endif
.ifc \kind,blendv                        /* PBLENDVB / BLENDVPS / BLENDVPD: by xmm0's signs */
    add  x9, _cpu, CPU_xmm
    ldr  q3, [x9]
    cmlt v3.\arr, v3.\arr, 0
    bit  v0.16b, v1.16b, v3.16b
.endif
.endm

.macro amd64_vi38 name, kind, op, a16, a8
.gadget amd64_vi_\name\()_xr
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 4
    add  x11, _cpu, CPU_xmm
    add  x9, x11, x9, lsl 4
    add  x10, x11, x10, lsl 4
    ldr  q0, [x10]
    ldr  q1, [x9]
    vi38_body \kind, \op, \a16, 1
    str  q0, [x10]
    gret_nomem 1
.gadget amd64_vi_\name\()_xm
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 4
    amd64_vmem_addr
    amd64_vread_prep 16, vi_\name\()_xm
    ldr  q1, [x9]
    add  x14, _cpu, CPU_xmm
    add  x14, x14, x10, lsl 4
    ldr  q0, [x14]
    vi38_body \kind, \op, \a16, 1
    str  q0, [x14]
    gret 3
    amd64_vread_bullshit 16, vi_\name\()_xm
.ifnc \a8,-
.gadget amd64_vi_\name\()_mr
    ldr  x8, [_ip]
    and  x9, x8, 7
    ubfx x10, x8, 4, 3
    add  x11, _cpu, CPU_fp
    add  x9, x11, x9, lsl 4
    add  x10, x11, x10, lsl 4
    ldr  d0, [x10]
    ldr  d1, [x9]
    vi38_body \kind, \op, \a8, 0
    str  d0, [x10]
    gret_nomem 1
.gadget amd64_vi_\name\()_mm
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 3
    amd64_vmem_addr
    amd64_vread_prep 8, vi_\name\()_mm
    ldr  d1, [x9]
    add  x14, _cpu, CPU_fp
    add  x14, x14, x10, lsl 4
    ldr  d0, [x14]
    vi38_body \kind, \op, \a8, 0
    str  d0, [x14]
    gret 3
    amd64_vread_bullshit 8, vi_\name\()_mm
.endif
.endm

amd64_vi38 pshufb, pshufb, -, 16b, 8b
amd64_vi phaddw, bin, addp, 8h, 4h
amd64_vi phaddd, bin, addp, 4s, 2s
amd64_vi38 phaddsw, hpair, sqadd, 8h, 4h
amd64_vi38 phsubw, hpair, sub, 8h, 4h
amd64_vi38 phsubd, hpair, sub, 4s, 2s
amd64_vi38 phsubsw, hpair, sqsub, 8h, 4h
amd64_vi38 pmaddubsw, maddubs, -, -, x
amd64_vi38 pmulhrsw, mulhrs, -, -, x
amd64_vi38 psignb, sign, -, 16b, 8b
amd64_vi38 psignw, sign, -, 8h, 4h
amd64_vi38 psignd, sign, -, 4s, 2s
amd64_vi38 pabsb, abs, -, 16b, 8b
amd64_vi38 pabsw, abs, -, 8h, 4h
amd64_vi38 pabsd, abs, -, 4s, 2s
amd64_vi38 pmuldq, muldq, -, -, -
amd64_vi pcmpeqq, bin, cmeq, 2d, -
amd64_vi pcmpgtq, bin, cmgt, 2d, -
amd64_vi packusdw, packwd, sqxtun, -, -
amd64_vi pminsb, bin, smin, 16b, -
amd64_vi pminsd, bin, smin, 4s, -
amd64_vi pminuw, bin, umin, 8h, -
amd64_vi pminud, bin, umin, 4s, -
amd64_vi pmaxsb, bin, smax, 16b, -
amd64_vi pmaxsd, bin, smax, 4s, -
amd64_vi pmaxuw, bin, umax, 8h, -
amd64_vi pmaxud, bin, umax, 4s, -
amd64_vi pmulld, bin, mul, 4s, -
amd64_vi38 phminposuw, minpos, -, -, -
amd64_vi38 pblendvb, blendv, -, 16b, -
amd64_vi38 blendvps, blendv, -, 4s, -
amd64_vi38 blendvpd, blendv, -, 2d, -

# ---- the SHA instructions (0F 38 C8-CD here, 0F 3A CC below), XMM with no
# prefix, on the host's own (every arm64 device has them). x86 numbers the
# state and the message from the top lane down for SHA-1 and mixes the two
# halves for SHA-256; ARM's lane 0 is always A, E or the first word. ----
.arch_extension sha2
.macro sha_rev d, s                      /* lanes 3 2 1 0 */
    rev64 \d\().4s, \s\().4s
    ext  \d\().16b, \d\().16b, \d\().16b, 8
.endm
.macro sha_body kind
.ifc \kind,1nexte                        /* rol30(A) + the top word: the E four rounds on */
    dup  v2.4s, v0.s[3]
    sha1h s2, s2
    movi v3.4s, 0
    mov  v3.s[3], v2.s[0]
    add  v0.4s, v1.4s, v3.4s
.endif
.ifc \kind,1msg1
    ext  v2.16b, v1.16b, v0.16b, 8
    eor  v0.16b, v0.16b, v2.16b
.endif
.ifc \kind,1msg2                         /* sha1su1's last lane takes the first's result, as here */
    sha_rev v2, v0
    sha_rev v3, v1
    sha1su1 v2.4s, v3.4s
    sha_rev v0, v2
.endif
# Two rounds: ARM's instructions do four. After those C and D are the A of
# rounds two and one, and G and H the E, which the last two words do not reach.
.ifc \kind,256rnds2
    ldr  q4, [_cpu, CPU_xmm]             /* XMM0: the two words with their constants */
    zip2 v2.2d, v1.2d, v0.2d
    zip1 v3.2d, v1.2d, v0.2d
    rev64 v2.4s, v2.4s                   /* A B C D */
    rev64 v3.4s, v3.4s                   /* E F G H */
    mov  v5.16b, v2.16b
    sha256h q2, q3, v4.4s
    sha256h2 q3, q5, v4.4s
    zip2 v0.2d, v3.2d, v2.2d
    rev64 v0.4s, v0.4s
.endif
.ifc \kind,256msg1
    sha256su0 v0.4s, v1.4s
.endif
.ifc \kind,256msg2                       /* sha256su1 without the word it adds from W[t-7] */
    movi v3.4s, 0
    sha256su1 v0.4s, v3.4s, v1.4s
    ext  v3.16b, v3.16b, v1.16b, 4
    sub  v0.4s, v0.4s, v3.4s
.endif
.endm
.macro amd64_visha kind
.gadget amd64_vi_sha\kind\()_xr
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 4
    add  x11, _cpu, CPU_xmm
    add  x9, x11, x9, lsl 4
    add  x10, x11, x10, lsl 4
    ldr  q0, [x10]
    ldr  q1, [x9]
    sha_body \kind
    str  q0, [x10]
    gret_nomem 1
.gadget amd64_vi_sha\kind\()_xm
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 4
    amd64_vmem_addr
    amd64_vread_prep 16, vi_sha\kind\()_xm
    ldr  q1, [x9]
    add  x14, _cpu, CPU_xmm
    add  x14, x14, x10, lsl 4
    ldr  q0, [x14]
    sha_body \kind
    str  q0, [x14]
    gret 3
    amd64_vread_bullshit 16, vi_sha\kind\()_xm
.endm
amd64_visha 1nexte
amd64_visha 1msg1
amd64_visha 1msg2
amd64_visha 256rnds2
amd64_visha 256msg1
amd64_visha 256msg2

# PMOVSX / PMOVZX (66 0F 38 20-25, 30-35): the low lanes widened. reg [src |
# dst], gret 1; mem [meta][disp][next_ip] reading only what is widened, gret 3.
.macro amd64_vmovx name, vb, s, steps:vararg
.gadget amd64_vi_\name\()_xr
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 4
    add  x11, _cpu, CPU_xmm
    add  x9, x11, x9, lsl 4
    add  x10, x11, x10, lsl 4
    ldr  q1, [x9]
    vmovx_chain \s, \steps
    str  q0, [x10]
    gret_nomem 1
.gadget amd64_vi_\name\()_xm
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 4
    amd64_vmem_addr
    amd64_vread_prep \vb, vi_\name\()_xm
.if \vb == 8
    ldr  d1, [x9]
.elseif \vb == 4
    ldr  s1, [x9]
.else
    ldr  h1, [x9]
.endif
    add  x14, _cpu, CPU_xmm
    add  x14, x14, x10, lsl 4
    vmovx_chain \s, \steps
    str  q0, [x14]
    gret 3
    amd64_vread_bullshit \vb, vi_\name\()_xm
.endm
# a chain of widenings: v1 -> v0 (8b->8h, 4h->4s, 2s->2d as given)
.macro vmovx_chain s, a1, a2, b1=, b2=, c1=, c2=
.ifc \s,s
    sxtl v0.\a1, v1.\a2
  .ifnb \b1
    sxtl v0.\b1, v0.\b2
  .endif
  .ifnb \c1
    sxtl v0.\c1, v0.\c2
  .endif
.else
    uxtl v0.\a1, v1.\a2
  .ifnb \b1
    uxtl v0.\b1, v0.\b2
  .endif
  .ifnb \c1
    uxtl v0.\c1, v0.\c2
  .endif
.endif
.endm
amd64_vmovx pmovsxbw, 8, s, 8h, 8b
amd64_vmovx pmovsxbd, 4, s, 8h, 8b, 4s, 4h
amd64_vmovx pmovsxbq, 2, s, 8h, 8b, 4s, 4h, 2d, 2s
amd64_vmovx pmovsxwd, 8, s, 4s, 4h
amd64_vmovx pmovsxwq, 4, s, 4s, 4h, 2d, 2s
amd64_vmovx pmovsxdq, 8, s, 2d, 2s
amd64_vmovx pmovzxbw, 8, z, 8h, 8b
amd64_vmovx pmovzxbd, 4, z, 8h, 8b, 4s, 4h
amd64_vmovx pmovzxbq, 2, z, 8h, 8b, 4s, 4h, 2d, 2s
amd64_vmovx pmovzxwd, 8, z, 4s, 4h
amd64_vmovx pmovzxwq, 4, z, 4s, 4h, 2d, 2s
amd64_vmovx pmovzxdq, 8, z, 2d, 2s

# ---- the 0F 3A immediate ops (amd64_v3a_*): PALIGNR (XMM, MMX), PBLENDW,
# BLENDPS, BLENDPD, MPSADBW. reg [src (0-3) | dst (4-7) | imm (8-15)], gret 1;
# mem [meta][disp][next_ip][imm], gret 4. imm in w12; v0 dst, v1 src.
.macro v3a_body kind, q
.ifc \kind,palignr                       /* (dst:src) >> 8*imm, the low half; past it, 0 */
  .if \q
    cmp  w12, 32
    mov  w9, 32
    csel w12, w9, w12, hi
    movz x9, 0x0100
    movk x9, 0x0302, lsl 16
    movk x9, 0x0504, lsl 32
    movk x9, 0x0706, lsl 48
    mov  v4.d[0], x9
    movz x9, 0x0908
    movk x9, 0x0b0a, lsl 16
    movk x9, 0x0d0c, lsl 32
    movk x9, 0x0f0e, lsl 48
    mov  v4.d[1], x9
    dup  v5.16b, w12
    add  v4.16b, v4.16b, v5.16b
    mov  v6.16b, v1.16b
    mov  v7.16b, v0.16b
    tbl  v0.16b, {v6.16b, v7.16b}, v4.16b
  .else
    cmp  w12, 16
    mov  w9, 16
    csel w12, w9, w12, hi
    movz x9, 0x0100
    movk x9, 0x0302, lsl 16
    movk x9, 0x0504, lsl 32
    movk x9, 0x0706, lsl 48
    fmov d4, x9
    dup  v5.8b, w12
    add  v4.8b, v4.8b, v5.8b
    mov  v6.d[0], v1.d[0]
    mov  v6.d[1], v0.d[0]
    tbl  v0.8b, {v6.16b}, v4.8b
  .endif
.endif
.ifc \kind,blendw                        /* imm bit i: lane i from src */
    movz x9, 0x0001
    movk x9, 0x0002, lsl 16
    movk x9, 0x0004, lsl 32
    movk x9, 0x0008, lsl 48
    mov  v4.d[0], x9
    movz x9, 0x0010
    movk x9, 0x0020, lsl 16
    movk x9, 0x0040, lsl 32
    movk x9, 0x0080, lsl 48
    mov  v4.d[1], x9
    dup  v3.8h, w12
    cmtst v3.8h, v3.8h, v4.8h
    bit  v0.16b, v1.16b, v3.16b
.endif
.ifc \kind,blendps
    and  w12, w12, 0xf
    movz x9, 0x0001
    movk x9, 0x0002, lsl 32
    mov  v4.d[0], x9
    movz x9, 0x0004
    movk x9, 0x0008, lsl 32
    mov  v4.d[1], x9
    dup  v3.4s, w12
    cmtst v3.4s, v3.4s, v4.4s
    bit  v0.16b, v1.16b, v3.16b
.endif
.ifc \kind,blendpd
    and  w12, w12, 3
    mov  x9, 1
    mov  v4.d[0], x9
    mov  x9, 2
    mov  v4.d[1], x9
    dup  v3.2d, x12
    cmtst v3.2d, v3.2d, v4.2d
    bit  v0.16b, v1.16b, v3.16b
.endif
.ifc \kind,mpsadbw                       /* 8 sums of |dst[off+i+j] - src[so+j]|, j < 4 */
    ubfx w9, w12, 2, 1
    lsl  w9, w9, 2                       /* the dst offset: 0 or 4 */
    dup  v5.16b, w9
    movz x9, 0x0100
    movk x9, 0x0302, lsl 16
    movk x9, 0x0201, lsl 32
    movk x9, 0x0403, lsl 48
    mov  v4.d[0], x9
    movz x9, 0x0302
    movk x9, 0x0504, lsl 16
    movk x9, 0x0403, lsl 32
    movk x9, 0x0605, lsl 48
    mov  v4.d[1], x9                     /* 0 1 2 3 1 2 3 4 2 3 4 5 3 4 5 6 */
    add  v4.16b, v4.16b, v5.16b
    tbl  v2.16b, {v0.16b}, v4.16b        /* windows 0-3 */
    movi v5.16b, 4
    add  v4.16b, v4.16b, v5.16b
    tbl  v3.16b, {v0.16b}, v4.16b        /* windows 4-7 */
    and  w9, w12, 3
    lsl  w9, w9, 2                       /* the src offset */
    dup  v5.16b, w9
    movz x9, 0x0100
    movk x9, 0x0302, lsl 16
    movk x9, 0x0100, lsl 32
    movk x9, 0x0302, lsl 48
    mov  v4.d[0], x9
    mov  v4.d[1], x9
    add  v4.16b, v4.16b, v5.16b
    tbl  v6.16b, {v1.16b}, v4.16b        /* src[so..so+3], four times */
    uabd v2.16b, v2.16b, v6.16b
    uabd v3.16b, v3.16b, v6.16b
    uaddlp v2.8h, v2.16b
    uaddlp v3.8h, v3.16b
    uaddlp v2.4s, v2.8h
    uaddlp v3.4s, v3.8h
    xtn  v0.4h, v2.4s
    xtn2 v0.8h, v3.4s
.endif
.ifc \kind,sha1rnds4                     /* four rounds of the function imm8 bits 0-1 pick, with its constant */
    sha_rev v2, v0                       /* A B C D */
    sha_rev v3, v1                       /* the words, E already in the first */
    adr  x9, sha1_k
    and  w12, w12, 3
    ldr  w9, [x9, w12, uxtw 2]
    dup  v4.4s, w9
    add  v3.4s, v3.4s, v4.4s
    movi v5.4s, 0
    tbnz w12, 0, 1f
    tbnz w12, 1, 2f
    sha1c q2, s5, v3.4s
    b    3f
1:  sha1p q2, s5, v3.4s
    b    3f
2:  sha1m q2, s5, v3.4s
3:  sha_rev v0, v2
.endif
.endm
.balign 4
sha1_k:
    .word 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xca62c1d6

.macro amd64_v3a name, kind, mmx
.gadget amd64_v3a_\name\()_xr
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 4
    ubfx w12, w8, 8, 8
    add  x11, _cpu, CPU_xmm
    add  x9, x11, x9, lsl 4
    add  x10, x11, x10, lsl 4
    ldr  q0, [x10]
    ldr  q1, [x9]
    v3a_body \kind, 1
    str  q0, [x10]
    gret_nomem 1
.gadget amd64_v3a_\name\()_xm
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 4
    amd64_vmem_addr
    amd64_vread_prep 16, v3a_\name\()_xm
    ldr  q1, [x9]
    add  x14, _cpu, CPU_xmm
    add  x14, x14, x10, lsl 4
    ldr  q0, [x14]
    ldr  w12, [_ip, 24]
    v3a_body \kind, 1
    str  q0, [x14]
    gret 4
    amd64_vread_bullshit 16, v3a_\name\()_xm
.if \mmx
.gadget amd64_v3a_\name\()_mr
    ldr  x8, [_ip]
    and  x9, x8, 7
    ubfx x10, x8, 4, 3
    ubfx w12, w8, 8, 8
    add  x11, _cpu, CPU_fp
    add  x9, x11, x9, lsl 4
    add  x10, x11, x10, lsl 4
    ldr  d0, [x10]
    ldr  d1, [x9]
    v3a_body \kind, 0
    str  d0, [x10]
    gret_nomem 1
.gadget amd64_v3a_\name\()_mm
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 3
    amd64_vmem_addr
    amd64_vread_prep 8, v3a_\name\()_mm
    ldr  d1, [x9]
    add  x14, _cpu, CPU_fp
    add  x14, x14, x10, lsl 4
    ldr  d0, [x14]
    ldr  w12, [_ip, 24]
    v3a_body \kind, 0
    str  d0, [x14]
    gret 4
    amd64_vread_bullshit 8, v3a_\name\()_mm
.endif
.endm
amd64_v3a palignr, palignr, 1
amd64_v3a pblendw, blendw, 0
amd64_v3a blendps, blendps, 0
amd64_v3a blendpd, blendpd, 0
amd64_v3a mpsadbw, mpsadbw, 0
amd64_v3a sha1rnds4, sha1rnds4, 0

# ---- PTEST, PEXTR*/EXTRACTPS, PINSR*/INSERTPS, CRC32 (amd64_s4_*) ----

# PTEST xmm, xmm/m128 (66 0F 38 17): ZF = !(dst & src), CF = !(~dst & src);
# AF OF PF SF cleared. reg [src | dst], gret 1; mem [meta][disp][next_ip], gret 3.
.macro s4_ptest_body
    and  v2.16b, v0.16b, v1.16b
    bic  v3.16b, v1.16b, v0.16b
    umaxv b2, v2.16b
    umaxv b3, v3.16b
    fmov w12, s2
    fmov w13, s3
    cmp  w12, 0
    cset w12, eq                         /* ZF */
    cmp  w13, 0
    cset w13, eq                         /* CF */
    lsl  w17, w12, 6
    strb w17, [_cpu, CPU_eflags]
    strb w13, [_cpu, CPU_cf]
    strb wzr, [_cpu, CPU_of]
    strb wzr, [_cpu, CPU_flags_res]
.endm
.gadget amd64_s4_ptest_r
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 4
    add  x11, _cpu, CPU_xmm
    add  x9, x11, x9, lsl 4
    add  x10, x11, x10, lsl 4
    ldr  q0, [x10]
    ldr  q1, [x9]
    s4_ptest_body
    gret_nomem 1
.gadget amd64_s4_ptest_m
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 4
    amd64_vmem_addr
    amd64_vread_prep 16, s4_ptest_m
    ldr  q1, [x9]
    add  x14, _cpu, CPU_xmm
    add  x14, x14, x10, lsl 4
    ldr  q0, [x14]
    s4_ptest_body
    gret 3
    amd64_vread_bullshit 16, s4_ptest_m

# PEXTRB/W/D/Q, EXTRACTPS: lane imm of xmm -> a GPR (zero-extended to 64 when
# the GPR is written) or memory. reg [xmm (0-3) | gpr (4-7) | lane (8-11)],
# gret 1; mem [meta][disp][next_ip][lane], the xmm in meta 8-11, gret 4.
.macro amd64_s4_pextr name, vb, lsh
.gadget amd64_s4_\name\()_r
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 4
    ubfx x12, x8, 8, 4
    add  x11, _cpu, CPU_xmm
    add  x9, x11, x9, lsl 4
.if \vb == 1
    ldrb w13, [x9, x12]
.elseif \vb == 2
    ldrh w13, [x9, x12, lsl 1]
.elseif \vb == 4
    ldr  w13, [x9, x12, lsl 2]
.else
    ldr  x13, [x9, x12, lsl 3]
.endif
    add  x11, _cpu, CPU_amd64_regs
    str  x13, [x11, x10, lsl 3]
    gret_nomem 1
.gadget amd64_s4_\name\()_m
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 4
    amd64_vmem_addr
    amd64_vwrite_prep \vb, s4_\name\()_m
    ldr  x12, [_ip, 24]
    add  x14, _cpu, CPU_xmm
    add  x14, x14, x10, lsl 4
.if \vb == 1
    ldrb w13, [x14, x12]
    strb w13, [x9]
.elseif \vb == 2
    ldrh w13, [x14, x12, lsl 1]
    strh w13, [x9]
.elseif \vb == 4
    ldr  w13, [x14, x12, lsl 2]
    str  w13, [x9]
.else
    ldr  x13, [x14, x12, lsl 3]
    str  x13, [x9]
.endif
    amd64_vwrite_done \vb, s4_\name\()_m
    gret 4
    amd64_vwrite_bullshit \vb, s4_\name\()_m
.endm
amd64_s4_pextr pextrb, 1
amd64_s4_pextr pextrw, 2
amd64_s4_pextr pextrd, 4
amd64_s4_pextr pextrq, 8

# PINSRB/D/Q: a GPR (its low bytes) or memory -> lane imm. reg [gpr (0-3) |
# xmm (4-7) | lane (8-11)], gret 1; mem [meta][disp][next_ip][lane], gret 4.
.macro amd64_s4_pinsr name, vb
.gadget amd64_s4_\name\()_r
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 4
    ubfx x12, x8, 8, 4
    add  x11, _cpu, CPU_amd64_regs
    ldr  x13, [x11, x9, lsl 3]
    add  x11, _cpu, CPU_xmm
    add  x10, x11, x10, lsl 4
.if \vb == 1
    strb w13, [x10, x12]
.elseif \vb == 4
    str  w13, [x10, x12, lsl 2]
.else
    str  x13, [x10, x12, lsl 3]
.endif
    gret_nomem 1
.gadget amd64_s4_\name\()_m
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 4
    amd64_vmem_addr
    amd64_vread_prep \vb, s4_\name\()_m
.if \vb == 1
    ldrb w13, [x9]
.elseif \vb == 4
    ldr  w13, [x9]
.else
    ldr  x13, [x9]
.endif
    ldr  x12, [_ip, 24]
    add  x14, _cpu, CPU_xmm
    add  x14, x14, x10, lsl 4
.if \vb == 1
    strb w13, [x14, x12]
.elseif \vb == 4
    str  w13, [x14, x12, lsl 2]
.else
    str  x13, [x14, x12, lsl 3]
.endif
    gret 4
    amd64_vread_bullshit \vb, s4_\name\()_m
.endm
amd64_s4_pinsr pinsrb, 1
amd64_s4_pinsr pinsrd, 4
amd64_s4_pinsr pinsrq, 8

# INSERTPS xmm, xmm/m32, imm8: dst lane imm[5:4] = src lane imm[7:6] (or the
# m32), then the lanes in imm[3:0] zeroed. reg [src | dst | imm (8-15)],
# gret 1; mem [meta][disp][next_ip][imm], gret 4.
.macro s4_insertps_tail                  /* w13 = the dword, w12 = imm, x14 = &xmm[dst] */
    ubfx x9, x12, 4, 2
    str  w13, [x14, x9, lsl 2]
    tbz  w12, 0, 1f
    str  wzr, [x14]
1:  tbz  w12, 1, 2f
    str  wzr, [x14, 4]
2:  tbz  w12, 2, 3f
    str  wzr, [x14, 8]
3:  tbz  w12, 3, 4f
    str  wzr, [x14, 12]
4:
.endm
.gadget amd64_s4_insertps_r
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 4
    ubfx w12, w8, 8, 8
    add  x11, _cpu, CPU_xmm
    add  x9, x11, x9, lsl 4
    add  x14, x11, x10, lsl 4
    ubfx x13, x12, 6, 2
    ldr  w13, [x9, x13, lsl 2]
    s4_insertps_tail
    gret_nomem 1
.gadget amd64_s4_insertps_m
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 4
    amd64_vmem_addr
    amd64_vread_prep 4, s4_insertps_m
    ldr  w13, [x9]
    ldr  w12, [_ip, 24]
    add  x14, _cpu, CPU_xmm
    add  x14, x14, x10, lsl 4
    s4_insertps_tail
    gret 4
    amd64_vread_bullshit 4, s4_insertps_m

# CRC32 r32/r64, r/m8/16/32/64 (F2 0F 38 F0/F1): CRC32C accumulated into the
# low 32 bits of the destination, the result zero-extended. reg [src gpr
# (0-3) | dst gpr (4-7) | size log2 (8-9) | src AH..BH (10)], gret 1; mem
# [meta][disp][next_ip][size log2], the dst in meta 8-11, gret 4. The _soft
# twins compute it a bit at a time, for hosts without FEAT_CRC32.
.macro s4_crc_native                     /* w13 crc, x12 data, x9 = size log2 */
    cmp  x9, 2
    b.eq 2f
    b.hi 3f
    cbnz x9, 1f
    crc32cb w13, w13, w12
    b    4f
1:  crc32ch w13, w13, w12
    b    4f
2:  crc32cw w13, w13, w12
    b    4f
3:  crc32cx w13, w13, x12
4:
.endm
.macro s4_crc_soft                       /* bitwise, reflected, poly 0x82f63b78 */
    mov  x15, 8
    lsl  x15, x15, x9                    /* the bit count */
    movz w16, 0x3b78
    movk w16, 0x82f6, lsl 16
1:  eor  w17, w13, w12
    and  w17, w17, 1
    lsr  w13, w13, 1
    neg  w17, w17
    and  w17, w17, w16
    eor  w13, w13, w17
    lsr  x12, x12, 1
    subs x15, x15, 1
    b.ne 1b
.endm
.macro amd64_s4_crc soft
.gadget amd64_s4_crc32\soft\()_r
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 4
    add  x11, _cpu, CPU_amd64_regs
    ldr  x12, [x11, x9, lsl 3]
    tbz  x8, 10, 1f
    lsr  x12, x12, 8
1:  ldr  x13, [x11, x10, lsl 3]          /* the crc: its low half */
    ubfx x9, x8, 8, 2
.ifb \soft
    s4_crc_native
.else
    s4_crc_soft
.endif
    str  x13, [x11, x10, lsl 3]          /* w13: the upper half zero */
    gret_nomem 1
.gadget amd64_s4_crc32\soft\()_m
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 4
    amd64_vmem_addr
    ldr  x11, [_ip, 24]
    cmp  x11, 2
    b.eq 2f
    b.hi 3f
    cbnz x11, 1f
    amd64_vread_prep 1, s4_crc32\soft\()_m1
    ldrb w12, [x9]
    b    5f
1:  amd64_vread_prep 2, s4_crc32\soft\()_m2
    ldrh w12, [x9]
    b    5f
2:  amd64_vread_prep 4, s4_crc32\soft\()_m4
    ldr  w12, [x9]
    b    5f
3:  amd64_vread_prep 8, s4_crc32\soft\()_m8
    ldr  x12, [x9]
5:  add  x11, _cpu, CPU_amd64_regs
    ldr  x13, [x11, x10, lsl 3]
    ldr  x9, [_ip, 24]
.ifb \soft
    s4_crc_native
.else
    s4_crc_soft
.endif
    str  x13, [x11, x10, lsl 3]
    gret 4
    amd64_vread_bullshit 1, s4_crc32\soft\()_m1
    amd64_vread_bullshit 2, s4_crc32\soft\()_m2
    amd64_vread_bullshit 4, s4_crc32\soft\()_m4
    amd64_vread_bullshit 8, s4_crc32\soft\()_m8
.endm
.arch_extension crc
amd64_s4_crc
amd64_s4_crc _soft

# MOVBE (0F 38 F0 /r, a load; F1 /r, a store; memory only): the operand moved
# byte-reversed. [meta][disp][next_ip][1 a word, 2 a dword, 3 a qword],
# gret 4; the register is meta's (bits 8-11). A word load keeps the
# register's upper bits, a dword one zeroes them; no flags.
.gadget amd64_movbe_ld
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 4
    amd64_vmem_addr
    ldr  x11, [_ip, 24]
    cmp  x11, 2
    b.eq 2f
    b.hi 3f
    amd64_vread_prep 2, movbe_ld2
    ldrh w12, [x9]
    rev16 w12, w12
    add  x11, _cpu, CPU_amd64_regs
    add  x11, x11, x10, lsl 3
    strh w12, [x11]
    gret 4
2:  amd64_vread_prep 4, movbe_ld4
    ldr  w12, [x9]
    rev  w12, w12
    add  x11, _cpu, CPU_amd64_regs
    str  x12, [x11, x10, lsl 3]
    gret 4
3:  amd64_vread_prep 8, movbe_ld8
    ldr  x12, [x9]
    rev  x12, x12
    add  x11, _cpu, CPU_amd64_regs
    str  x12, [x11, x10, lsl 3]
    gret 4
    amd64_vread_bullshit 2, movbe_ld2
    amd64_vread_bullshit 4, movbe_ld4
    amd64_vread_bullshit 8, movbe_ld8
.gadget amd64_movbe_st
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 4
    amd64_vmem_addr
    ldr  x11, [_ip, 24]
    cmp  x11, 2
    b.eq 2f
    b.hi 3f
    amd64_vwrite_prep 2, movbe_st2
    add  x11, _cpu, CPU_amd64_regs
    ldr  x12, [x11, x10, lsl 3]
    rev16 w12, w12
    strh w12, [x9]
    amd64_vwrite_done 2, movbe_st2
    gret 4
2:  amd64_vwrite_prep 4, movbe_st4
    add  x11, _cpu, CPU_amd64_regs
    ldr  x12, [x11, x10, lsl 3]
    rev  w12, w12
    str  w12, [x9]
    amd64_vwrite_done 4, movbe_st4
    gret 4
3:  amd64_vwrite_prep 8, movbe_st8
    add  x11, _cpu, CPU_amd64_regs
    ldr  x12, [x11, x10, lsl 3]
    rev  x12, x12
    str  x12, [x9]
    amd64_vwrite_done 8, movbe_st8
    gret 4
    amd64_vwrite_bullshit 2, movbe_st2
    amd64_vwrite_bullshit 4, movbe_st4
    amd64_vwrite_bullshit 8, movbe_st8




# The packed shifts, XMM and MMX: PSRLW/D/Q, PSRAW/D, PSLLW/D/Q by an imm8
# (0F 71-73 /2 /4 /6) or by the low quadword of a register or memory
# operand (0F D1-D3, E1-E2, F1-F3), and PSRLDQ/PSLLDQ (66 0F 73 /3 /7). A
# count past the lane width clears the lane -- or, for PSRA, fills it with
# the sign -- whatever its upper bits (the whole 64-bit count counts).
# Gadgets per op: _xi [dst (0-3) | imm (8-15)], _xr [src (0-3) | dst (4-7)],
# _xm [meta][disp][next_ip] (an m128 count), and the MMX _mi/_mr/_mm.
# gret 1 / 1 / 3.

# v0 shifted by x10 (the count) per lane: kind srl/sra/sll, lane bits L,
# arrangement arr (8h 4s 2d / 4h 2s 1d). Clobbers x10, v2.
.macro vsh_body kind, L, arr
    cmp  x10, (\L - 1)
.ifc \kind,sra
    b.ls 1f
    mov  x10, (\L - 1)               /* past the width: all sign */
1:  neg  x10, x10
.else
    b.ls 1f
    movi v0.16b, 0                    /* past the width: all zero */
    b    2f
1:
  .ifc \kind,srl
    neg  x10, x10
  .endif
.endif
.ifc \arr,1d
    fmov d2, x10
  .ifc \kind,sra
    sshl d0, d0, d2
  .else
    ushl d0, d0, d2
  .endif
.else
  .if \L == 64
    dup  v2.\arr, x10
  .else
    dup  v2.\arr, w10
  .endif
  .ifc \kind,sra
    sshl v0.\arr, v0.\arr, v2.\arr
  .else
    ushl v0.\arr, v0.\arr, v2.\arr
  .endif
.endif
2:
.endm

.macro amd64_vsh name, kind, L, a16, a8
.gadget amd64_vsh_\name\()_xi
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 8, 8
    add  x11, _cpu, CPU_xmm
    add  x9, x11, x9, lsl 4
    ldr  q0, [x9]
    vsh_body \kind, \L, \a16
    str  q0, [x9]
    gret_nomem 1
.gadget amd64_vsh_\name\()_xr
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x11, x8, 4, 4
    add  x12, _cpu, CPU_xmm
    add  x13, x12, x9, lsl 4
    ldr  x10, [x13]                  /* the count: src's low quadword */
    add  x9, x12, x11, lsl 4
    ldr  q0, [x9]
    vsh_body \kind, \L, \a16
    str  q0, [x9]
    gret_nomem 1
.gadget amd64_vsh_\name\()_xm
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 4
    amd64_vmem_addr
    amd64_vread_prep 16, vsh_\name\()_xm
    add  x14, _cpu, CPU_xmm
    add  x14, x14, x10, lsl 4
    ldr  x10, [x9]                   /* the count: the low quadword of the m128 */
    ldr  q0, [x14]
    vsh_body \kind, \L, \a16
    str  q0, [x14]
    gret 3
    amd64_vread_bullshit 16, vsh_\name\()_xm
.gadget amd64_vsh_\name\()_mi
    ldr  x8, [_ip]
    and  x9, x8, 7
    ubfx x10, x8, 8, 8
    add  x11, _cpu, CPU_fp
    add  x9, x11, x9, lsl 4
    ldr  d0, [x9]
    vsh_body \kind, \L, \a8
    str  d0, [x9]
    gret_nomem 1
.gadget amd64_vsh_\name\()_mr
    ldr  x8, [_ip]
    and  x9, x8, 7
    ubfx x11, x8, 4, 3
    add  x12, _cpu, CPU_fp
    add  x16, x12, x9, lsl 4
    ldr  x10, [x16]
    add  x9, x12, x11, lsl 4
    ldr  d0, [x9]
    vsh_body \kind, \L, \a8
    str  d0, [x9]
    gret_nomem 1
.gadget amd64_vsh_\name\()_mm
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 3
    amd64_vmem_addr
    amd64_vread_prep 8, vsh_\name\()_mm
    add  x14, _cpu, CPU_fp
    add  x14, x14, x10, lsl 4
    ldr  x10, [x9]
    ldr  d0, [x14]
    vsh_body \kind, \L, \a8
    str  d0, [x14]
    gret 3
    amd64_vread_bullshit 8, vsh_\name\()_mm
.endm
amd64_vsh psrlw, srl, 16, 8h, 4h
amd64_vsh psrld, srl, 32, 4s, 2s
amd64_vsh psrlq, srl, 64, 2d, 1d
amd64_vsh psraw, sra, 16, 8h, 4h
amd64_vsh psrad, sra, 32, 4s, 2s
amd64_vsh psllw, sll, 16, 8h, 4h
amd64_vsh pslld, sll, 32, 4s, 2s
amd64_vsh psllq, sll, 64, 2d, 1d

# PSRLDQ / PSLLDQ xmm, imm8: whole bytes, through a table lookup on the byte
# indices i + n (right) or i - n (left); a count past 15 clears it all.
# [dst (0-3) | n (8-15)], gret 1.
.macro amd64_vsh_dq name, right
.gadget amd64_vsh_\name\()_xi
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 8, 8
    add  x11, _cpu, CPU_xmm
    add  x9, x11, x9, lsl 4
    ldr  q0, [x9]
    cmp  x10, 15
    b.ls 1f
    movi v0.16b, 0
    b    2f
1:  adr  x11, 3f
    ldr  q2, [x11]                   /* 0, 1, ... 15 */
    dup  v3.16b, w10
.if \right
    add  v2.16b, v2.16b, v3.16b      /* past 15: tbl gives 0 */
.else
    sub  v2.16b, v2.16b, v3.16b      /* below 0 wraps past 15 */
.endif
    tbl  v0.16b, {v0.16b}, v2.16b
2:  str  q0, [x9]
    gret_nomem 1
.balign 16
3:  .byte 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
.endm
amd64_vsh_dq psrldq, 1
amd64_vsh_dq pslldq, 0

# ===========================================================================
# MMX moves and the MMX forms of the integer odds and ends (cpu->mm[]; MMX
# register numbers ignore REX). Register forms that touch only mm/xmm leave
# the GPR cache alone; GPR forms are flush style (gen.c writes the cache back
# or flushes it); memory forms are [meta][disp][next_ip] with the mm number in
# meta bits 8-10.
# ===========================================================================

# MOVQ mm, mm (0F 6F / 0F 7F, mod 3): [src (0-2) | dst (4-6)], gret 1
.gadget amd64_mmx_mov_rr
    ldr  x8, [_ip]
    and  x9, x8, 7
    ubfx x10, x8, 4, 3
    add  x11, _cpu, CPU_fp
    add  x16, x11, x9, lsl 4
    ldr  x12, [x16]
    add  x16, x11, x10, lsl 4
    str  x12, [x16]
    gret_nomem 1

# mm <- m64 / zero-extended m32 (MOVQ 0F 6F, MOVD/MOVQ 0F 6E). gret 3
.macro amd64_mmx_load name, vb
.gadget amd64_mmx_\name
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 3
    amd64_vmem_addr
    amd64_vread_prep \vb, mmx_\name
.if \vb == 4
    ldr  w12, [x9]
.else
    ldr  x12, [x9]
.endif
    add  x11, _cpu, CPU_fp
    add  x16, x11, x10, lsl 4
    str  x12, [x16]
    gret 3
    amd64_vread_bullshit \vb, mmx_\name
.endm
amd64_mmx_load load32, 4
amd64_mmx_load load64, 8

# m64 / m32 <- mm (MOVQ 0F 7F, MOVNTQ 0F E7, MOVD/MOVQ 0F 7E). gret 3
.macro amd64_mmx_store name, vb
.gadget amd64_mmx_\name
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 3
    amd64_vmem_addr
    amd64_vwrite_prep \vb, mmx_\name
    add  x11, _cpu, CPU_fp
    add  x16, x11, x10, lsl 4
    ldr  x12, [x16]
.if \vb == 4
    str  w12, [x9]
.else
    str  x12, [x9]
.endif
    amd64_vwrite_done \vb, mmx_\name
    gret 3
    amd64_vwrite_bullshit \vb, mmx_\name
.endm
amd64_mmx_store store32, 4
amd64_mmx_store store64, 8

# MOVD/MOVQ mm, r32/r64 (0F 6E mod 3): [gpr (0-3) | mm (4-6) | 64-bit (8)], gret 1
.gadget amd64_mmx_from_gpr
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 3
    add  x11, _cpu, CPU_amd64_regs
    ldr  x12, [x11, x9, lsl 3]
    tbnz x8, 8, 1f
    mov  w12, w12
1:  add  x11, _cpu, CPU_fp
    add  x16, x11, x10, lsl 4
    str  x12, [x16]
    gret_nomem 1

# MOVD/MOVQ r32/r64, mm (0F 7E mod 3): [mm (0-2) | gpr (4-7) | 64-bit (8)], gret 1
.gadget amd64_mmx_to_gpr
    ldr  x8, [_ip]
    and  x9, x8, 7
    ubfx x10, x8, 4, 4
    add  x11, _cpu, CPU_fp
    add  x16, x11, x9, lsl 4
    ldr  x12, [x16]
    tbnz x8, 8, 1f
    mov  w12, w12                    /* a 32-bit GPR write zero-extends */
1:  add  x11, _cpu, CPU_amd64_regs
    str  x12, [x11, x10, lsl 3]
    gret_nomem 1

# MOVQ2DQ xmm, mm (F3 0F D6): [mm (0-2) | xmm (4-7)]; MOVDQ2Q mm, xmm (F2 0F D6):
# [xmm (0-3) | mm (4-6)]. gret 1
.gadget amd64_mmx_movq2dq
    ldr  x8, [_ip]
    and  x9, x8, 7
    ubfx x10, x8, 4, 4
    add  x11, _cpu, CPU_fp
    add  x16, x11, x9, lsl 4
    ldr  d0, [x16]        /* the upper half is zeroed */
    add  x11, _cpu, CPU_xmm
    add  x11, x11, x10, lsl 4
    str  q0, [x11]
    gret_nomem 1
.gadget amd64_mmx_movdq2q
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 3
    add  x11, _cpu, CPU_xmm
    add  x11, x11, x9, lsl 4
    ldr  x12, [x11]
    add  x11, _cpu, CPU_fp
    add  x16, x11, x10, lsl 4
    str  x12, [x16]
    gret_nomem 1

# PMOVMSKB r32, mm (0F D7): the eight sign bits. [mm (0-2) | gpr (4-7)], gret 1
.gadget amd64_mmx_pmovmskb
    ldr  x8, [_ip]
    and  x9, x8, 7
    ubfx x10, x8, 4, 4
    add  x11, _cpu, CPU_fp
    add  x16, x11, x9, lsl 4
    ldr  d0, [x16]
    ushr v0.8b, v0.8b, 7
    usra v0.4h, v0.4h, 7
    usra v0.2s, v0.2s, 14
    usra d0, d0, 28
    umov w14, v0.b[0]
    add  x11, _cpu, CPU_amd64_regs
    str  x14, [x11, x10, lsl 3]
    gret_nomem 1

# PEXTRW r32, mm, imm8 (0F C5): [mm (0-2) | gpr (4-7) | lane (8-9)], gret 1
.gadget amd64_mmx_pextrw
    ldr  x8, [_ip]
    and  x9, x8, 7
    ubfx x10, x8, 4, 4
    ubfx x12, x8, 8, 2
    add  x11, _cpu, CPU_fp
    add  x11, x11, x9, lsl 4
    ldrh w13, [x11, x12, lsl 1]
    add  x11, _cpu, CPU_amd64_regs
    str  x13, [x11, x10, lsl 3]
    gret_nomem 1

# PINSRW mm, r32/m16, imm8 (0F C4): reg [gpr (0-3) | mm (4-6) | lane (8-9)],
# gret 1; mem [meta][disp][next_ip][lane], gret 4
.gadget amd64_mmx_pinsrw_reg
    ldr  x8, [_ip]
    and  x9, x8, 0xf
    ubfx x10, x8, 4, 3
    ubfx x12, x8, 8, 2
    add  x11, _cpu, CPU_amd64_regs
    ldr  x13, [x11, x9, lsl 3]
    add  x11, _cpu, CPU_fp
    add  x11, x11, x10, lsl 4
    strh w13, [x11, x12, lsl 1]
    gret_nomem 1
.gadget amd64_mmx_pinsrw_mem
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 3
    amd64_vmem_addr
    amd64_vread_prep 2, mmx_pinsrw_mem
    ldrh w13, [x9]
    ldr  x12, [_ip, 24]
    and  x12, x12, 3
    add  x11, _cpu, CPU_fp
    add  x11, x11, x10, lsl 4
    strh w13, [x11, x12, lsl 1]
    gret 4
    amd64_vread_bullshit 2, mmx_pinsrw_mem

# PSHUFW mm, mm/m64, imm8 (0F 70): word i = source word (imm >> 2i) & 3.
# reg [src (0-2) | dst (4-6) | imm (8-15)], gret 1; mem [meta][disp][next_ip][imm], gret 4
.macro amd64_pshufw_body               /* x13 = source, x14 = imm, x15 = dst slot */
    mov  x12, 0
.irp i, 0, 1, 2, 3
    ubfx x5, x14, (2 * \i), 2
    lsl  x5, x5, 4
    lsr  x6, x13, x5
    and  x6, x6, 0xffff
    orr  x12, x12, x6, lsl #(16 * \i)
.endr
    str  x12, [x15]
.endm
.gadget amd64_mmx_pshufw_reg
    ldr  x8, [_ip]
    and  x9, x8, 7
    ubfx x10, x8, 4, 3
    ubfx x14, x8, 8, 8
    add  x11, _cpu, CPU_fp
    add  x16, x11, x9, lsl 4
    ldr  x13, [x16]
    add  x15, x11, x10, lsl 4
    amd64_pshufw_body
    gret_nomem 1
.gadget amd64_mmx_pshufw_mem
    ldr  x8, [_ip]
    ldr  x9, [_ip, 8]
    ubfx x10, x8, 8, 3
    amd64_vmem_addr
    amd64_vread_prep 8, mmx_pshufw_mem
    ldr  x13, [x9]
    ldr  x14, [_ip, 24]
    add  x11, _cpu, CPU_fp
    add  x15, x11, x10, lsl 4
    amd64_pshufw_body
    gret 4
    amd64_vread_bullshit 8, mmx_pshufw_mem

# MASKMOVQ mm, mm (0F F7) / MASKMOVDQU xmm, xmm (66 0F F7): the bytes of the
# first operand whose mask byte (the second) has its top bit set, stored to
# [rdi] -- [edi] with 0x67, plus FS's or GS's base with an override. The
# whole width is write-prepped (a fault re-runs it) and merged. [data (0-3) |
# mask (4-7) | 0x67 (8) | FS (9) | GS (10)], gret 1 -- rip flushed, rdi in
# the register file.
.macro amd64_gen_maskmov name, vb
.gadget amd64_\name
    ldr  x8, [_ip]
    and  x24, x8, 0xf                /* x24/x25 (the flushed reg cache) survive the prep */
    ubfx x25, x8, 4, 4
    ldr  x9, [_cpu, CPU_amd64_regs + 7 * 8]   /* rdi */
    tbz  x8, 8, 1f
    mov  w9, w9
1:  tbz  x8, 9, 2f
    ldr  x14, [_cpu, CPU_tls_ptr]
    add  x9, x9, x14
2:  tbz  x8, 10, 3f
    ldr  x14, [_cpu, CPU_amd64_gs_base]
    add  x9, x9, x14
3:
    amd64_vwrite_prep \vb, \name
.if \vb == 8
    add  x11, _cpu, CPU_fp
    add  x16, x11, x24, lsl 4
    ldr  d0, [x16]
    add  x16, x11, x25, lsl 4
    ldr  d1, [x16]
    ldr  d2, [x9]
    cmlt v1.8b, v1.8b, 0
    bsl  v1.8b, v0.8b, v2.8b
    str  d1, [x9]
.else
    add  x11, _cpu, CPU_xmm
    add  x12, x11, x24, lsl 4
    ldr  q0, [x12]
    add  x12, x11, x25, lsl 4
    ldr  q1, [x12]
    ldr  q2, [x9]
    cmlt v1.16b, v1.16b, 0
    bsl  v1.16b, v0.16b, v2.16b
    str  q1, [x9]
.endif
    amd64_vwrite_done \vb, \name
    gret 1
    amd64_vwrite_bullshit \vb, \name
.endm
amd64_gen_maskmov maskmovq, 8
amd64_gen_maskmov maskmovdqu, 16
