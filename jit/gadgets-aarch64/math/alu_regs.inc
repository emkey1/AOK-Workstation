# Part of math.S, which #includes it here: the amd64 register ALU through the
# register cache: its reads and writes, IMUL, shifts and rotates, logic,
# MOVZX/MOVSX and the flush-style arithmetic. Not assembled on its own: the
# pieces share math.S's macros, defined as it goes, and its AMD64_NF switch, so
# they are assembled in order as one file into libish_emu_math.

.macro amd64_cached_read id, dst
    cmp \id, 0
    b.ne .Lamd64_cached_read_1_\@
    mov \dst, x20
    b .Lamd64_cached_read_done_\@
.Lamd64_cached_read_1_\@: cmp \id, 1
    b.ne .Lamd64_cached_read_2_\@
    mov \dst, x22
    b .Lamd64_cached_read_done_\@
.Lamd64_cached_read_2_\@: cmp \id, 2
    b.ne .Lamd64_cached_read_3_\@
    mov \dst, x23
    b .Lamd64_cached_read_done_\@
.Lamd64_cached_read_3_\@: cmp \id, 3
    b.ne .Lamd64_cached_read_4_\@
    mov \dst, x21
    b .Lamd64_cached_read_done_\@
.Lamd64_cached_read_4_\@: cmp \id, 4
    b.ne .Lamd64_cached_read_5_\@
    mov \dst, x27
    b .Lamd64_cached_read_done_\@
.Lamd64_cached_read_5_\@: cmp \id, 5
    b.ne .Lamd64_cached_read_6_\@
    mov \dst, x26
    b .Lamd64_cached_read_done_\@
.Lamd64_cached_read_6_\@: cmp \id, 6
    b.ne .Lamd64_cached_read_7_\@
    mov \dst, x24
    b .Lamd64_cached_read_done_\@
.Lamd64_cached_read_7_\@: mov \dst, x25
.Lamd64_cached_read_done_\@:
.endm

.macro amd64_cached_write_one reg
    cmp x11, 64
    b.eq .Lamd64_cached_write_one_64_\@
    cmp x11, 32
    b.eq .Lamd64_cached_write_one_32_\@
    cmp x11, 16
    b.eq .Lamd64_cached_write_one_16_\@
    bfi \reg, x12, 0, 8
    b .Lamd64_cached_write_one_done_\@
.Lamd64_cached_write_one_64_\@: mov \reg, x12
    b .Lamd64_cached_write_one_done_\@
.Lamd64_cached_write_one_32_\@: ubfx \reg, x12, 0, 32
    b .Lamd64_cached_write_one_done_\@
.Lamd64_cached_write_one_16_\@: bfi \reg, x12, 0, 16
.Lamd64_cached_write_one_done_\@:
.endm

.macro amd64_cached_write id, src, size
    mov x11, \size
    mov x12, \src
    cmp \id, 0
    b.ne .Lamd64_cached_write_1_\@
    amd64_cached_write_one x20
    b .Lamd64_cached_write_done_\@
.Lamd64_cached_write_1_\@: cmp \id, 1
    b.ne .Lamd64_cached_write_2_\@
    amd64_cached_write_one x22
    b .Lamd64_cached_write_done_\@
.Lamd64_cached_write_2_\@: cmp \id, 2
    b.ne .Lamd64_cached_write_3_\@
    amd64_cached_write_one x23
    b .Lamd64_cached_write_done_\@
.Lamd64_cached_write_3_\@: cmp \id, 3
    b.ne .Lamd64_cached_write_4_\@
    amd64_cached_write_one x21
    b .Lamd64_cached_write_done_\@
.Lamd64_cached_write_4_\@: cmp \id, 4
    b.ne .Lamd64_cached_write_5_\@
    amd64_cached_write_one x27
    b .Lamd64_cached_write_done_\@
.Lamd64_cached_write_5_\@: cmp \id, 5
    b.ne .Lamd64_cached_write_6_\@
    amd64_cached_write_one x26
    b .Lamd64_cached_write_done_\@
.Lamd64_cached_write_6_\@: cmp \id, 6
    b.ne .Lamd64_cached_write_7_\@
    amd64_cached_write_one x24
    b .Lamd64_cached_write_done_\@
.Lamd64_cached_write_7_\@: amd64_cached_write_one x25
.Lamd64_cached_write_done_\@:
.endm

.macro amd64_read_low_or_mem id, dst
    cmp \id, 8
    b.hs .Lamd64_read_mem_\@
    amd64_cached_read \id, \dst
    b .Lamd64_read_done_\@
.Lamd64_read_mem_\@:
    add x12, _cpu, CPU_amd64_regs
    ldr \dst, [x12, \id, lsl 3]
.Lamd64_read_done_\@:
.endm

.macro amd64_write_low_or_mem id, src, size
    mov x15, \src
    cmp \id, 8
    b.hs .Lamd64_write_mem_\@
    amd64_cached_write \id, x15, \size
    b .Lamd64_write_done_\@
.Lamd64_write_mem_\@:
    add x12, _cpu, CPU_amd64_regs
    add x12, x12, \id, lsl 3
    cmp \size, 64
    b.eq .Lamd64_write_mem_64_\@
    cmp \size, 32
    b.eq .Lamd64_write_mem_32_\@
    cmp \size, 16
    b.eq .Lamd64_write_mem_16_\@
    strb w15, [x12]
    b .Lamd64_write_done_\@
.Lamd64_write_mem_16_\@: strh w15, [x12]
    b .Lamd64_write_done_\@
.Lamd64_write_mem_32_\@: ubfx x12, x15, 0, 32
    add x13, _cpu, CPU_amd64_regs
    str x12, [x13, \id, lsl 3]
    b .Lamd64_write_done_\@
.Lamd64_write_mem_64_\@: str x15, [x12]
.Lamd64_write_done_\@:
.endm

.macro amd64_cached_mask_result result, size
    cmp \size, 64
    b.eq .Lamd64_cached_mask_done_\@
    cmp \size, 32
    b.eq .Lamd64_cached_mask_32_\@
    cmp \size, 16
    b.eq .Lamd64_cached_mask_16_\@
    and \result, \result, 0xff
    b .Lamd64_cached_mask_done_\@
.Lamd64_cached_mask_16_\@: and \result, \result, 0xffff
    b .Lamd64_cached_mask_done_\@
.Lamd64_cached_mask_32_\@: mov w15, w15
.Lamd64_cached_mask_done_\@:
.endm

.macro amd64_cached_set_logic_flags result, size
.if AMD64_NF == 0
    ldr w16, [_cpu, CPU_eflags]
    mov w17, (1 | PF_FLAG | AF_FLAG | ZF_FLAG | SF_FLAG | (1 << 11))
    bic w16, w16, w17
    strb wzr, [_cpu, CPU_cf]
    strb wzr, [_cpu, CPU_of]
    ldrb w17, [_cpu, CPU_flags_res]
    bic w17, w17, (ZF_RES | SF_RES | PF_RES | AF_OPS)
    strb w17, [_cpu, CPU_flags_res]
    cmp \result, 0
    cset w17, eq
    orr w16, w16, w17, lsl 6
    and w17, w15, 0xff
    eor w17, w17, w17, lsr 4
    eor w17, w17, w17, lsr 2
    eor w17, w17, w17, lsr 1
    mvn w17, w17
    and w17, w17, 1
    orr w16, w16, w17, lsl 2
    /* SF = bit (size - 1), without branching on the size */
    sub x17, \size, 1
    lsr x17, \result, x17
    and w17, w17, 1
    orr w16, w16, w17, lsl 7
    str w16, [_cpu, CPU_eflags]
.endif
.endm

.gadget amd64_cached_mov_reg_reg
    ldr x8, [_ip]
    and x9, x8, 0xf
    ubfx x10, x8, 4, 4
    ubfx x11, x8, 8, 7
    amd64_cached_read x9, x12
    amd64_cached_write x10, x12, x11
    gret_nomem 1

.gadget amd64_hybrid_mov_reg_reg
    ldr x8, [_ip]
    and x9, x8, 0xf
    ubfx x10, x8, 4, 4
    ubfx x11, x8, 8, 7
    amd64_read_low_or_mem x9, x15
    amd64_write_low_or_mem x10, x15, x11
    gret 1

.gadget amd64_cached_mov_imm_reg
    ldr x8, [_ip]
    ldr x12, [_ip, 8]
    and x10, x8, 0xf
    ubfx x11, x8, 4, 7
    amd64_cached_write x10, x12, x11
    gret_nomem 2

.macro def_amd64_cached_logic_reg_imm sfx
.gadget amd64_cached_logic_reg_imm\sfx
    ldr x8, [_ip]
    ldr x13, [_ip, 8]
    ubfx x9, x8, 8, 4
    ubfx x10, x8, 12, 4
    ubfx x11, x8, 16, 7
    amd64_cached_read x10, x15
    cmp x9, 4
    b.eq 1f
    cmp x9, 6
    b.eq 2f
    orr x15, x15, x13
    b 3f
1:  and x15, x15, x13
    b 3f
2:  eor x15, x15, x13
3:  amd64_cached_mask_result x15, x11
    amd64_cached_write x10, x15, x11
    amd64_cached_set_logic_flags x15, x11
    gret_nomem 2

.endm
def_amd64_cached_logic_reg_imm
.set AMD64_NF, 1
def_amd64_cached_logic_reg_imm _nf
.set AMD64_NF, 0
.purgem def_amd64_cached_logic_reg_imm
.macro amd64_cached_set_addsub_flags sign_bit
.if AMD64_NF == 0
    /* Branch-free: every flag is data, and the old per-flag branches
       mispredicted on it (24% of amd64 7-Zip samples, 2026-10-04). CF/OF test
       nonzero like the cbz they replace (some OF producers leave more than
       bit 0). PF: bit 0 of the folded low byte is the parity of bits 0-7. */
    strb w14, [_cpu, CPU_cf]
    strb w16, [_cpu, CPU_of]
    ldr w17, [_cpu, CPU_eflags]
    mov x12, (1 | PF_FLAG | AF_FLAG | ZF_FLAG | SF_FLAG | (1 << 11))
    bic w17, w17, w12
    cmp w14, 0
    cset w12, ne
    orr w17, w17, w12
    cmp w16, 0
    cset w12, ne
    orr w17, w17, w12, lsl 11
    eor x12, x13, x10
    eor x12, x12, x15
    and w12, w12, AF_FLAG
    orr w17, w17, w12
    cmp x15, 0
    cset w12, eq
    orr w17, w17, w12, lsl 6
    ubfx x12, x15, \sign_bit, 1
    orr w17, w17, w12, lsl 7
    eor w12, w15, w15, lsr 4
    eor w12, w12, w12, lsr 2
    eor w12, w12, w12, lsr 1
    mvn w12, w12, lsl 2
    and w12, w12, PF_FLAG
    orr w17, w17, w12
    ldrb w12, [_cpu, CPU_flags_res]
    bic w12, w12, (ZF_RES | SF_RES | PF_RES | AF_OPS)
    strb w12, [_cpu, CPU_flags_res]
    str w17, [_cpu, CPU_eflags]
.endif
.endm

.macro def_amd64_cached_arith_reg_imm sfx
.gadget amd64_cached_arith_reg_imm\sfx
    ldr x8, [_ip]
    ldr x10, [_ip, 8]
    ubfx x9, x8, 8, 4
    ubfx x11, x8, 12, 4
    ubfx x12, x8, 16, 7
    mov x8, x11
    mov x0, x12
    amd64_cached_read x11, x13
    cmp x12, 64
    b.eq 1f
    mov w13, w13
    mov w10, w10
    cmp x9, 0
    b.eq 2f
    subs w15, w13, w10
    cset w14, cc
    cset w16, vs
    b 3f
2:  adds w15, w13, w10
    cset w14, cs
    cset w16, vs
3:  mov w15, w15
    amd64_cached_set_addsub_flags 31
    cmp x9, 7
    b.eq 4f
    amd64_cached_write x8, x15, x0
4:  gret_nomem 2
1:  cmp x9, 0
    b.eq 5f
    subs x15, x13, x10
    cset w14, cc
    cset w16, vs
    b 6f
5:  adds x15, x13, x10
    cset w14, cs
    cset w16, vs
6:  amd64_cached_set_addsub_flags 63
    cmp x9, 7
    b.eq 7f
    amd64_cached_write x8, x15, x0
7:  gret_nomem 2
.endm
def_amd64_cached_arith_reg_imm
.set AMD64_NF, 1
def_amd64_cached_arith_reg_imm _nf
.set AMD64_NF, 0
.purgem def_amd64_cached_arith_reg_imm

# imul body: x13 = op1, x10 = op2, x9 = dst reg id, x12 = size (32/64).
# result = low N bits of the signed product -> dst; CF=OF = (product was truncated),
# matching amd64_set_mul_flags. SF/ZF/AF/PF are left untouched (undefined per spec;
# the prior op's lazy/eager flag state stays valid). Clobbers x14-x17.
.macro amd64_imul_body
    cmp x12, 64
    b.eq 8001f
    sxtw x13, w13
    sxtw x10, w10
    mul x14, x13, x10
    sxtw x15, w14
    cmp x15, x14
    cset w16, ne
    mov w15, w14
    b 8002f
8001:
    mul x15, x13, x10
    smulh x14, x13, x10
    asr x17, x15, 63
    cmp x14, x17
    cset w16, ne
8002:
    amd64_cached_write x9, x15, x12
    strb w16, [_cpu, CPU_cf]
    strb w16, [_cpu, CPU_of]
    ldr w17, [_cpu, CPU_eflags]
    mov w14, (1 | (1 << 11))
    bic w17, w17, w14
    cbz w16, 8003f
    orr w17, w17, w14
8003:
    str w17, [_cpu, CPU_eflags]
.endm

# imul reg, rm, imm (69 id / 6B ib), reg form: dst <- rm * imm (signed)
.gadget amd64_imul_imm
    ldr x8, [_ip]
    ldr x10, [_ip, 8]
    ubfx x9, x8, 8, 4
    ubfx x11, x8, 12, 4
    ubfx x12, x8, 16, 7
    amd64_cached_read x11, x13
    amd64_imul_body
    gret_nomem 2

# imul reg, rm (0F AF), reg form: dst <- dst * rm (signed)
.gadget amd64_imul_reg
    ldr x8, [_ip]
    ubfx x9, x8, 8, 4
    ubfx x11, x8, 12, 4
    ubfx x12, x8, 16, 7
    amd64_cached_read x9, x13
    amd64_cached_read x11, x10
    amd64_imul_body
    gret_nomem 1

.macro def_amd64_cached_arith_reg_reg sfx
.gadget amd64_cached_arith_reg_reg\sfx
    ldr x8, [_ip]
    and x9, x8, 0xff
    ubfx x10, x8, 8, 4
    ubfx x11, x8, 12, 4
    ubfx x12, x8, 16, 7
    mov x0, x12
    tst x9, 2
    b.ne 1f
    mov x8, x11
    amd64_cached_read x11, x13
    amd64_cached_read x10, x10
    b 2f
1:  mov x8, x10
    amd64_cached_read x10, x13
    amd64_cached_read x11, x10
2:  cmp x0, 64
    b.eq 3f
    mov w13, w13
    mov w10, w10
    cmp x9, 0x28
    b.hs 4f
    adds w15, w13, w10
    cset w14, cs
    cset w16, vs
    b 5f
4:  subs w15, w13, w10
    cset w14, cc
    cset w16, vs
5:  mov w15, w15
    amd64_cached_set_addsub_flags 31
    cmp x9, 0x38
    b.hs 6f
    amd64_cached_write x8, x15, x0
6:  gret_nomem 1
3:  cmp x9, 0x28
    b.hs 7f
    adds x15, x13, x10
    cset w14, cs
    cset w16, vs
    b 8f
7:  subs x15, x13, x10
    cset w14, cc
    cset w16, vs
8:  amd64_cached_set_addsub_flags 63
    cmp x9, 0x38
    b.hs 9f
    amd64_cached_write x8, x15, x0
9:  gret_nomem 1

.endm
def_amd64_cached_arith_reg_reg
.set AMD64_NF, 1
def_amd64_cached_arith_reg_reg _nf
.set AMD64_NF, 0
.purgem def_amd64_cached_arith_reg_reg
.macro amd64_cached_set_shift_flags sign_bit
.if AMD64_NF == 0
    /* Branch-free like amd64_cached_set_addsub_flags; AF is left clear. */
    strb w14, [_cpu, CPU_cf]
    strb w16, [_cpu, CPU_of]
    ldr w17, [_cpu, CPU_eflags]
    mov x12, (1 | PF_FLAG | AF_FLAG | ZF_FLAG | SF_FLAG | (1 << 11))
    bic w17, w17, w12
    cmp w14, 0
    cset w12, ne
    orr w17, w17, w12
    cmp w16, 0
    cset w12, ne
    orr w17, w17, w12, lsl 11
    cmp x15, 0
    cset w12, eq
    orr w17, w17, w12, lsl 6
    ubfx x12, x15, \sign_bit, 1
    orr w17, w17, w12, lsl 7
    eor w12, w15, w15, lsr 4
    eor w12, w12, w12, lsr 2
    eor w12, w12, w12, lsr 1
    mvn w12, w12, lsl 2
    and w12, w12, PF_FLAG
    orr w17, w17, w12
    ldrb w12, [_cpu, CPU_flags_res]
    bic w12, w12, (ZF_RES | SF_RES | PF_RES | AF_OPS)
    strb w12, [_cpu, CPU_flags_res]
    str w17, [_cpu, CPU_eflags]
.endif
.endm

.macro def_amd64_cached_shift_reg_count sfx
.gadget amd64_cached_shift_reg_count\sfx
    ldr x8, [_ip]
    ldr x10, [_ip, 8]
    tbnz x10, 63, 16f
    b 17f
16: and x10, x22, 0xff
17:
    ubfx x9, x8, 8, 4
    ubfx x11, x8, 12, 4
    ubfx x12, x8, 16, 7
    mov x8, x11
    mov x0, x12
    cmp x12, 64
    b.eq 1f
    and x10, x10, 0x1f
    amd64_cached_read x8, x13
    mov w13, w13
    cbnz x10, 18f
    amd64_cached_write x8, x13, x0   /* a count of 0 still writes the 32-bit */
    b 9f                             /* register: zero-extended (hardware) */
18: cmp x9, 4
    b.eq 2f
    cmp x9, 5
    b.eq 3f
    asr w15, w13, w10
    sub w12, w10, 1
    lsr w14, w13, w12
    b 4f
2:  lsl w15, w13, w10
    mov w14, w13
    mov w12, 32
    sub w12, w12, w10
    lsr w14, w14, w12
    b 4f
3:  lsr w15, w13, w10
    sub w12, w10, 1
    lsr w14, w13, w12
4:  and w14, w14, 1
    mov w16, 0
    cmp x10, 1
    b.ne 5f
    cmp x9, 4
    b.eq 6f
    cmp x9, 5
    b.eq 7f
    b 5f
6:  lsr w16, w15, 31
    eor w16, w16, w14
    b 5f
7:  lsr w16, w13, 31
5:  mov w15, w15
    amd64_cached_write x8, x15, x0
    amd64_cached_set_shift_flags 31
    gret_nomem 2
1:  and x10, x10, 0x3f
    cbz x10, 9f
    amd64_cached_read x8, x13
    cmp x9, 4
    b.eq 10f
    cmp x9, 5
    b.eq 11f
    asr x15, x13, x10
    sub x12, x10, 1
    lsr x14, x13, x12
    b 12f
10: lsl x15, x13, x10
    mov x14, x13
    mov x12, 64
    sub x12, x12, x10
    lsr x14, x14, x12
    b 12f
11: lsr x15, x13, x10
    sub x12, x10, 1
    lsr x14, x13, x12
12: and w14, w14, 1
    mov w16, 0
    cmp x10, 1
    b.ne 13f
    cmp x9, 4
    b.eq 14f
    cmp x9, 5
    b.eq 15f
    b 13f
14: lsr x16, x15, 63
    eor w16, w16, w14
    b 13f
15: lsr x16, x13, 63
13: amd64_cached_write x8, x15, x0
    amd64_cached_set_shift_flags 63
9:  gret_nomem 2
.endm
def_amd64_cached_shift_reg_count
.set AMD64_NF, 1
def_amd64_cached_shift_reg_count _nf
.set AMD64_NF, 0
.purgem def_amd64_cached_shift_reg_count

# ROL/ROR reg, imm8 (0xc1 /0 rol, /1 ror), reg form, 32/64-bit. THE SHA-512 hot op
# (Sigma/sigma are ror-chains) -- had no native gadget, bridged per-op through the
# interp (amd64_rotate_value + amd64_set_rotate_flags + sync/collapse). Flush style:
# gen.c flushes the reg cache so regs[] memory is current, and this reads/writes the
# operand straight from CPU_amd64_regs (handles r8-r15, which SHA-512 lives in). Only
# CF and OF change -- ZF/SF/PF/AF are untouched (so only eflags bits 0 and 11 are
# rewritten, lazy flags_res left intact); a rotate by count%size==0 changes nothing;
# OF is defined only for a 1-bit rotate (else left as-is). cf=x14, of=x16 match the
# interp's amd64_set_rotate_flags exactly. Operand: rm bits 0-3, subop bit 4, imm8
# bits 8-15. ARM `ror` gives ROR directly; ROL = ROR by (size-eff).
.macro amd64_gen_rotate_imm name, vbytes
.gadget amd64_\name
    ldr  x8, [_ip]
    and  x9, x8, 0xf                 /* rm reg id */
    add  x11, _cpu, CPU_amd64_regs
    add  x11, x11, x9, lsl 3         /* &regs[rm] */
    ubfx x10, x8, 8, 8               /* imm count */
.if \vbytes == 4
    and  x10, x10, 31                /* eff = count % 32 */
    cbz  x10, 9f
    ldr  w13, [x11]
    tbnz x8, 4, 1f
    mov  w12, 32                     /* ROL32: ror by 32-eff */
    sub  w12, w12, w10
    ror  w15, w13, w12
    and  w14, w15, 1                 /* cf = result & 1 */
    lsr  w16, w15, 31
    eor  w16, w16, w14               /* of = cf ^ MSB */
    b    2f
1:  ror  w15, w13, w10               /* ROR32 */
    lsr  w14, w15, 31                /* cf = MSB */
    ubfx w16, w15, 30, 1             /* next-MSB (bit 30) */
    eor  w16, w16, w14               /* ROR OF (1-bit) = MSB ^ next-MSB */
2:  ubfx x12, x15, 0, 32
    str  x12, [x11]
.else
    and  x10, x10, 63                /* eff = count % 64 */
    cbz  x10, 9f
    ldr  x13, [x11]
    tbnz x8, 4, 1f
    mov  x12, 64                     /* ROL64 */
    sub  x12, x12, x10
    ror  x15, x13, x12
    and  x14, x15, 1
    lsr  x16, x15, 63
    eor  x16, x16, x14
    b    2f
1:  ror  x15, x13, x10               /* ROR64 */
    lsr  x14, x15, 63
    ubfx x16, x15, 62, 1             /* next-MSB (bit 62) */
    eor  x16, x16, x14               /* ROR OF (1-bit) = MSB ^ next-MSB */
2:  str  x15, [x11]
.endif
    strb w14, [_cpu, CPU_cf]
    ldr  w17, [_cpu, CPU_eflags]
    bic  w17, w17, 1
    orr  w17, w17, w14               /* eflags CF (bit 0) */
    cmp  x10, 1
    b.ne 8f                          /* OF defined only for 1-bit rotate */
    strb w16, [_cpu, CPU_of]
    bic  w17, w17, (1 << 11)
    orr  w17, w17, w16, lsl 11       /* eflags OF (bit 11) */
8:  str  w17, [_cpu, CPU_eflags]
9:  gret_nomem 1
.endm

amd64_gen_rotate_imm rotate_imm32, 4
amd64_gen_rotate_imm rotate_imm64, 8

# SHL (/4) / SHR (/5) / SAR (/7) reg, imm8 (0xc1), 32/64-bit, flush style so it covers
# r8-r15 (SHA-512's sigma functions do `shr r8,imm`; cached_shift_reg_count is low-8
# only). Mirrors cached_shift_reg_count's per-op result/CF/OF math exactly (CF = last
# bit shifted out; OF defined only for a 1-bit shift: SHL = MSB(res)^CF, SHR =
# MSB(src), SAR = 0) and reuses amd64_cached_set_shift_flags (cache-agnostic: writes
# CPU_*). Shift count%size==0 -> no change. Operand: rm bits 0-3, group bits 4-7,
# imm8 bits 8-15.
.macro amd64_gen_shift_imm name, vbytes
.gadget amd64_\name
    ldr  x8, [_ip]
    and  x11, x8, 0xf                /* rm id */
    ubfx x9, x8, 4, 4                /* group (4 shl / 5 shr / 7 sar) */
    ubfx x10, x8, 8, 8              /* imm count */
    add  x13, _cpu, CPU_amd64_regs
    add  x11, x13, x11, lsl 3       /* &regs[rm] */
.if \vbytes == 4
    and  x10, x10, 31
    cbz  x10, 9f
    ldr  w13, [x11]
    cmp  x9, 4
    b.eq 2f
    cmp  x9, 5
    b.eq 3f
    asr  w15, w13, w10              /* SAR */
    sub  w12, w10, 1
    lsr  w14, w13, w12
    b    4f
2:  lsl  w15, w13, w10             /* SHL */
    mov  w14, w13
    mov  w12, 32
    sub  w12, w12, w10
    lsr  w14, w14, w12
    b    4f
3:  lsr  w15, w13, w10             /* SHR */
    sub  w12, w10, 1
    lsr  w14, w13, w12
4:  and  w14, w14, 1
    mov  w16, 0
    cmp  x10, 1
    b.ne 5f
    cmp  x9, 4
    b.eq 6f
    cmp  x9, 5
    b.eq 7f
    b    5f
6:  lsr  w16, w15, 31
    eor  w16, w16, w14
    b    5f
7:  lsr  w16, w13, 31
5:  mov  w15, w15
    ubfx x12, x15, 0, 32
    str  x12, [x11]
    amd64_cached_set_shift_flags 31
.else
    and  x10, x10, 63
    cbz  x10, 9f
    ldr  x13, [x11]
    cmp  x9, 4
    b.eq 2f
    cmp  x9, 5
    b.eq 3f
    asr  x15, x13, x10             /* SAR */
    sub  x12, x10, 1
    lsr  x14, x13, x12
    b    4f
2:  lsl  x15, x13, x10            /* SHL */
    mov  x14, x13
    mov  x12, 64
    sub  x12, x12, x10
    lsr  x14, x14, x12
    b    4f
3:  lsr  x15, x13, x10            /* SHR */
    sub  x12, x10, 1
    lsr  x14, x13, x12
4:  and  w14, w14, 1
    mov  w16, 0
    cmp  x10, 1
    b.ne 5f
    cmp  x9, 4
    b.eq 6f
    cmp  x9, 5
    b.eq 7f
    b    5f
6:  lsr  x16, x15, 63
    eor  w16, w16, w14
    b    5f
7:  lsr  x16, x13, 63
5:  str  x15, [x11]
    amd64_cached_set_shift_flags 63
.endif
9:  gret_nomem 1
.endm

amd64_gen_shift_imm shift_imm32, 4
amd64_gen_shift_imm shift_imm64, 8

# ROL (/0) / ROR (/1) reg, CL (0xd3) or reg, 1 (0xd1), 32/64, flush style (covers all
# regs incl r8-r15 AND low-8, since rotate-by-cl/1 had NO native path -- group 0/1 always
# bridged). Identical result/CF/OF math to amd64_gen_rotate_imm; the ONLY difference is
# the count source: bit8 of the operand (use_cl) selects CL (= regs[rcx]=regs[1] low byte)
# vs the literal 1. Count is masked %size; effective==0 -> NO flag change (x86); OF defined
# only for effective==1; matches interp amd64_set_rotate_flags (which uses count%size for
# both the no-op and the ==1 checks). Operand: rm bits0-3, group bit4 (0=ROL/1=ROR), use_cl
# bit8.
.macro amd64_gen_rotate_count name, vbytes
.gadget amd64_\name
    ldr  x8, [_ip]
    and  x9, x8, 0xf                 /* rm reg id */
    add  x11, _cpu, CPU_amd64_regs
    add  x11, x11, x9, lsl 3         /* &regs[rm] */
    tbz  x8, 8, 12f                  /* use_cl? */
    ldr  x10, [_cpu, (CPU_amd64_regs + 8)]  /* CL = low byte of rcx=regs[1] */
    and  x10, x10, 0xff
    b    13f
12: mov  x10, 1                      /* reg,1 form */
13:
.if \vbytes == 4
    and  x10, x10, 31                /* effective = count % 32 */
    ldr  w13, [x11]
    cbnz x10, 3f
    str  x13, [x11]                  /* a count of 0 still writes the 32-bit */
    b    9f                          /* register: zero-extended (hardware) */
3:  tbnz x8, 4, 1f
    mov  w12, 32                     /* ROL32: ror by 32-eff */
    sub  w12, w12, w10
    ror  w15, w13, w12
    and  w14, w15, 1                 /* cf = result & 1 */
    lsr  w16, w15, 31
    eor  w16, w16, w14               /* of = cf ^ MSB */
    b    2f
1:  ror  w15, w13, w10               /* ROR32 */
    lsr  w14, w15, 31                /* cf = MSB */
    ubfx w16, w15, 30, 1             /* next-MSB (bit 30) */
    eor  w16, w16, w14               /* ROR OF (1-bit) = MSB ^ next-MSB */
2:  ubfx x12, x15, 0, 32
    str  x12, [x11]
.else
    and  x10, x10, 63                /* effective = count % 64 */
    cbz  x10, 9f
    ldr  x13, [x11]
    tbnz x8, 4, 1f
    mov  x12, 64                     /* ROL64 */
    sub  x12, x12, x10
    ror  x15, x13, x12
    and  x14, x15, 1
    lsr  x16, x15, 63
    eor  x16, x16, x14
    b    2f
1:  ror  x15, x13, x10               /* ROR64 */
    lsr  x14, x15, 63
    ubfx x16, x15, 62, 1             /* next-MSB (bit 62) */
    eor  x16, x16, x14               /* ROR OF (1-bit) = MSB ^ next-MSB */
2:  str  x15, [x11]
.endif
    strb w14, [_cpu, CPU_cf]
    ldr  w17, [_cpu, CPU_eflags]
    bic  w17, w17, 1
    orr  w17, w17, w14               /* eflags CF (bit 0) */
    cmp  x10, 1
    b.ne 8f                          /* OF defined only for 1-bit rotate */
    strb w16, [_cpu, CPU_of]
    bic  w17, w17, (1 << 11)
    orr  w17, w17, w16, lsl 11       /* eflags OF (bit 11) */
8:  str  w17, [_cpu, CPU_eflags]
9:  gret_nomem 1
.endm

amd64_gen_rotate_count rotate_count32, 4
amd64_gen_rotate_count rotate_count64, 8

# SHL (/4) / SHR (/5) / SAR (/7) reg, CL (0xd3) or reg, 1 (0xd1), 32/64, flush style for
# r8-r15 (low-8 already native via cached_shift_reg_count). Identical result/CF/OF math to
# amd64_gen_shift_imm; only the count source differs (bit8 use_cl -> CL=regs[1] low byte,
# otherwise literal 1). count%size==0 -> no change/no flags. Operand: rm bits0-3, group
# bits4-7, use_cl bit8.
.macro amd64_gen_shift_count name, vbytes
.gadget amd64_\name
    ldr  x8, [_ip]
    and  x11, x8, 0xf                /* rm id */
    ubfx x9, x8, 4, 4               /* group (4 shl / 5 shr / 7 sar) */
    add  x13, _cpu, CPU_amd64_regs
    add  x11, x13, x11, lsl 3       /* &regs[rm] */
    tbz  x8, 8, 12f                 /* use_cl? */
    ldr  x10, [_cpu, (CPU_amd64_regs + 8)]  /* CL */
    and  x10, x10, 0xff
    b    13f
12: mov  x10, 1
13:
.if \vbytes == 4
    and  x10, x10, 31
    cbz  x10, 9f
    ldr  w13, [x11]
    cmp  x9, 4
    b.eq 2f
    cmp  x9, 5
    b.eq 3f
    asr  w15, w13, w10              /* SAR */
    sub  w12, w10, 1
    lsr  w14, w13, w12
    b    4f
2:  lsl  w15, w13, w10             /* SHL */
    mov  w14, w13
    mov  w12, 32
    sub  w12, w12, w10
    lsr  w14, w14, w12
    b    4f
3:  lsr  w15, w13, w10             /* SHR */
    sub  w12, w10, 1
    lsr  w14, w13, w12
4:  and  w14, w14, 1
    mov  w16, 0
    cmp  x10, 1
    b.ne 5f
    cmp  x9, 4
    b.eq 6f
    cmp  x9, 5
    b.eq 7f
    b    5f
6:  lsr  w16, w15, 31
    eor  w16, w16, w14
    b    5f
7:  lsr  w16, w13, 31
5:  mov  w15, w15
    ubfx x12, x15, 0, 32
    str  x12, [x11]
    amd64_cached_set_shift_flags 31
.else
    and  x10, x10, 63
    cbz  x10, 9f
    ldr  x13, [x11]
    cmp  x9, 4
    b.eq 2f
    cmp  x9, 5
    b.eq 3f
    asr  x15, x13, x10             /* SAR */
    sub  x12, x10, 1
    lsr  x14, x13, x12
    b    4f
2:  lsl  x15, x13, x10            /* SHL */
    mov  x14, x13
    mov  x12, 64
    sub  x12, x12, x10
    lsr  x14, x14, x12
    b    4f
3:  lsr  x15, x13, x10            /* SHR */
    sub  x12, x10, 1
    lsr  x14, x13, x12
4:  and  w14, w14, 1
    mov  w16, 0
    cmp  x10, 1
    b.ne 5f
    cmp  x9, 4
    b.eq 6f
    cmp  x9, 5
    b.eq 7f
    b    5f
6:  lsr  x16, x15, 63
    eor  w16, w16, w14
    b    5f
7:  lsr  x16, x13, 63
5:  str  x15, [x11]
    amd64_cached_set_shift_flags 63
.endif
9:  gret_nomem 1
.endm

amd64_gen_shift_count shift_count32, 4
amd64_gen_shift_count shift_count64, 8

.macro def_amd64_cached_logic_reg_reg sfx
.gadget amd64_cached_logic_reg_reg\sfx
    ldr x8, [_ip]
    and x9, x8, 0xff
    ubfx x10, x8, 8, 4
    ubfx x11, x8, 12, 4
    ubfx x12, x8, 16, 7
    mov x0, x12
    tbnz x9, 1, 1f
    mov x14, x11
    mov x13, x10
    b 2f
1:  mov x14, x10
    mov x13, x11
2:  amd64_cached_read x14, x15
    amd64_cached_read x13, x16
    cmp x9, 0x20
    b.hs 3f
    orr x15, x15, x16
    b 5f
3:  cmp x9, 0x30
    b.hs 4f
    and x15, x15, x16
    b 5f
4:  eor x15, x15, x16
5:  amd64_cached_mask_result x15, x0
    amd64_cached_write x14, x15, x0
    amd64_cached_set_logic_flags x15, x0
    gret_nomem 1

.endm
def_amd64_cached_logic_reg_reg
.set AMD64_NF, 1
def_amd64_cached_logic_reg_reg _nf
.set AMD64_NF, 0
.purgem def_amd64_cached_logic_reg_reg
.gadget amd64_hybrid_logic_reg_reg
    ldr x8, [_ip]
    and x9, x8, 0xff
    ubfx x10, x8, 8, 4
    ubfx x11, x8, 12, 4
    ubfx x12, x8, 16, 7
    mov x0, x12
    tbnz x9, 1, 1f
    mov x14, x11
    mov x13, x10
    b 2f
1:  mov x14, x10
    mov x13, x11
2:  amd64_read_low_or_mem x14, x15
    amd64_read_low_or_mem x13, x16
    cmp x9, 0x20
    b.hs 3f
    orr x15, x15, x16
    b 5f
3:  cmp x9, 0x30
    b.hs 4f
    and x15, x15, x16
    b 5f
4:  eor x15, x15, x16
5:  amd64_cached_mask_result x15, x0
    amd64_write_low_or_mem x14, x15, x0
    amd64_cached_set_logic_flags x15, x0
    gret 1

.gadget amd64_cached_test_reg_reg
    ldr x8, [_ip]
    and x9, x8, 0xf
    ubfx x10, x8, 4, 4
    ubfx x11, x8, 8, 7
    amd64_cached_read x9, x13
    amd64_cached_read x10, x14
    and x15, x13, x14
    amd64_cached_mask_result x15, x11
    amd64_cached_set_logic_flags x15, x11
    gret_nomem 1

.gadget amd64_hybrid_test_reg_reg
    ldr x8, [_ip]
    and x9, x8, 0xf
    ubfx x10, x8, 4, 4
    ubfx x11, x8, 8, 7
    amd64_read_low_or_mem x9, x13
    amd64_read_low_or_mem x10, x14
    and x15, x13, x14
    amd64_cached_mask_result x15, x11
    amd64_cached_set_logic_flags x15, x11
    gret_nomem 1

.gadget amd64_cached_test_reg_imm
    ldr x8, [_ip]
    ldr x10, [_ip, 8]
    and x9, x8, 0xf
    ubfx x11, x8, 4, 7
    amd64_cached_read x9, x13
    and x15, x13, x10
    amd64_cached_mask_result x15, x11
    amd64_cached_set_logic_flags x15, x11
    gret_nomem 2

.gadget amd64_cached_xor_zero_reg
    ldr x8, [_ip]
    and x10, x8, 0xf
    ubfx x11, x8, 4, 7
    mov x12, 0
    amd64_cached_write x10, x12, x11
    ldr w12, [_cpu, CPU_eflags]
    mov w13, (1 | PF_FLAG | AF_FLAG | SF_FLAG | (1 << 11))
    bic w12, w12, w13
    orr w12, w12, PF_FLAG
    orr w12, w12, ZF_FLAG
    strb wzr, [_cpu, CPU_cf]
    strb wzr, [_cpu, CPU_of]
    ldrb w13, [_cpu, CPU_flags_res]
    bic w13, w13, (ZF_RES | SF_RES | PF_RES | AF_OPS)
    strb w13, [_cpu, CPU_flags_res]
    str w12, [_cpu, CPU_eflags]
    gret_nomem 1

.gadget amd64_mov64_reg_reg
    ldr x8, [_ip]
    and x9, x8, 0xf
    ubfx x10, x8, 4, 4
    add x11, _cpu, CPU_amd64_regs
    ldr x12, [x11, x9, lsl 3]
    str x12, [x11, x10, lsl 3]
    gret_nomem 1

.gadget amd64_mov32_reg_reg
    ldr x8, [_ip]
    and x9, x8, 0xf
    ubfx x10, x8, 4, 4
    add x11, _cpu, CPU_amd64_regs
    add x13, x11, x9, lsl 3
    ldr w12, [x13]
    str x12, [x11, x10, lsl 3]
    gret_nomem 1

.gadget amd64_mov16_reg_reg
    ldr x8, [_ip]
    and x9, x8, 0xf
    ubfx x10, x8, 4, 4
    add x11, _cpu, CPU_amd64_regs
    add x13, x11, x9, lsl 3
    ldrh w12, [x13]
    add x13, x11, x10, lsl 3
    strh w12, [x13]
    gret_nomem 1

.gadget amd64_mov8_reg_reg
    ldr x8, [_ip]
    and x9, x8, 0xf
    ubfx x10, x8, 4, 4
    add x11, _cpu, CPU_amd64_regs
    add x13, x11, x9, lsl 3
    ldrb w12, [x13]
    add x13, x11, x10, lsl 3
    strb w12, [x13]
    gret_nomem 1

.gadget amd64_mov_imm_reg
    ldr x8, [_ip]
    ldr x9, [_ip, 8]
    and x10, x8, 0xf
    ubfx x11, x8, 4, 7
    add x12, _cpu, CPU_amd64_regs
    add x12, x12, x10, lsl 3
    cmp x11, 64
    b.eq 1f
    cmp x11, 32
    b.eq 2f
    ldr x13, [x12]
    bfi x13, x9, 0, 16
    str x13, [x12]
    gret_nomem 2
1:
    str x9, [x12]
    gret_nomem 2
2:
    str x9, [x12]
    gret_nomem 2

.gadget amd64_mov_imm8_reg
    ldr x8, [_ip]
    ldr x9, [_ip, 8]
    and x10, x8, 0xf
    add x11, _cpu, CPU_amd64_regs
    add x11, x11, x10, lsl 3
    strb w9, [x11]
    gret_nomem 2

.gadget amd64_xchg_rax_reg
    ldr x8, [_ip]
    and x9, x8, 0xf
    ubfx x10, x8, 4, 7
    add x11, _cpu, CPU_amd64_regs
    ldr x12, [x11]
    ldr x13, [x11, x9, lsl 3]
    cmp x10, 64
    b.eq 1f
    cmp x10, 32
    b.eq 2f
    strh w13, [x11]
    add x14, x11, x9, lsl 3
    strh w12, [x14]
    gret_nomem 1
1:
    str x13, [x11]
    str x12, [x11, x9, lsl 3]
    gret_nomem 1
2:
    mov w12, w12
    mov w13, w13
    str x13, [x11]
    str x12, [x11, x9, lsl 3]
    gret_nomem 1

.gadget amd64_xchg_reg_reg
    ldr x8, [_ip]
    and x9, x8, 0xf
    ubfx x10, x8, 4, 4
    ubfx x11, x8, 8, 7
    add x12, _cpu, CPU_amd64_regs
    add x13, x12, x9, lsl 3
    add x14, x12, x10, lsl 3
    tbz x8, 15, 4f                  /* a byte form's AH..BH: the second byte */
    add x13, x13, 1
4:  tbz x8, 16, 5f
    add x14, x14, 1
5:
    cmp x11, 64
    b.eq 1f
    cmp x11, 32
    b.eq 2f
    cmp x11, 16
    b.eq 3f
    ldrb w15, [x13]
    ldrb w16, [x14]
    strb w16, [x13]
    strb w15, [x14]
    gret_nomem 1
1:
    ldr x15, [x13]
    ldr x16, [x14]
    str x16, [x13]
    str x15, [x14]
    gret_nomem 1
2:
    ldr w15, [x13]
    ldr w16, [x14]
    str x16, [x13]
    str x15, [x14]
    gret_nomem 1
3:
    ldrh w15, [x13]
    ldrh w16, [x14]
    strh w16, [x13]
    strh w15, [x14]
    gret_nomem 1

.gadget amd64_sign_extend
    ldr x8, [_ip]
    and x9, x8, 0xff
    ubfx x10, x8, 8, 7
    add x11, _cpu, CPU_amd64_regs
    ldr x12, [x11]
    cmp x9, 0x99
    b.eq 3f
    cmp x10, 64
    b.eq 1f
    cmp x10, 32
    b.eq 2f
    sxtb w13, w12
    strh w13, [x11]
    gret_nomem 1
1:
    sxtw x12, w12
    str x12, [x11]
    gret_nomem 1
2:
    sxth w12, w12
    str x12, [x11]
    gret_nomem 1
3:
    cmp x10, 64
    b.eq 4f
    cmp x10, 32
    b.eq 5f
    sxth w13, w12
    asr w13, w13, 15
    strh w13, [x11, 16]
    gret_nomem 1
4:
    asr x12, x12, 63
    str x12, [x11, 16]
    gret_nomem 1
5:
    asr w12, w12, 31
    str x12, [x11, 16]
    gret_nomem 1

.gadget amd64_movx_reg_reg
    ldr x8, [_ip]
    and x9, x8, 0xff
    ubfx x10, x8, 8, 4
    ubfx x11, x8, 12, 4
    ubfx x12, x8, 16, 7
    add x13, _cpu, CPU_amd64_regs
    add x14, x13, x10, lsl 3
    cmp x9, 0xb7
    b.eq 2f
    cmp x9, 0xbf
    b.eq 3f
    ldrb w15, [x14]
    cmp x9, 0xbe
    b.ne 4f
    sxtb x15, w15
    b 4f
2:
    ldrh w15, [x14]
    b 4f
3:
    ldrsh x15, [x14]
4:
    cmp x12, 64
    b.eq 5f
    mov w15, w15
5:
    str x15, [x13, x11, lsl 3]
    gret_nomem 1

# MOVZX/MOVSX between any registers, every destination width, AH..BH
# sources. packed(0) = op2 (0-7) | src (8-11) | dst (12-15) | dst size (16-22) |
# src is AH..BH (24). gret 1.
.gadget amd64_movx_any
    ldr  x8, [_ip]
    and  x9, x8, 0xff
    ubfx x10, x8, 8, 4
    ubfx x11, x8, 12, 4
    ubfx x12, x8, 16, 7
    add  x13, _cpu, CPU_amd64_regs
    ldr  x15, [x13, x10, lsl 3]
    tbz  x8, 24, 1f
    lsr  x15, x15, 8
1:  cmp  x9, 0xb7
    b.eq 2f
    cmp  x9, 0xbf
    b.eq 3f
    cmp  x9, 0xbe
    b.eq 4f
    and  x15, x15, 0xff              /* B6 */
    b    6f
4:  sxtb x15, w15                    /* BE */
    b    6f
2:  and  x15, x15, 0xffff            /* B7 */
    b    6f
3:  sxth x15, w15                    /* BF */
6:  cmp  x12, 64
    b.eq 8f
    cmp  x12, 32
    b.eq 7f
    ldr  x14, [x13, x11, lsl 3]      /* 16: the low word only */
    bfi  x14, x15, 0, 16
    mov  x15, x14
    b    8f
7:  mov  w15, w15
8:  str  x15, [x13, x11, lsl 3]
    gret_nomem 1

.gadget amd64_movsxd_reg_reg
    ldr x8, [_ip]
    and x9, x8, 0xf
    ubfx x10, x8, 4, 4
    ubfx x11, x8, 8, 7
    add x12, _cpu, CPU_amd64_regs
    add x13, x12, x9, lsl 3
    cmp x11, 64
    b.eq 1f
    ldrsh w14, [x13]
    str x14, [x12, x10, lsl 3]
    gret_nomem 1
1:
    ldrsw x14, [x13]
    str x14, [x12, x10, lsl 3]
    gret_nomem 1

.gadget amd64_lea_reg_mem
    ldr x8, [_ip]
    ldr x9, [_ip, 8]
    ubfx x10, x8, 8, 4
    ubfx x11, x8, 12, 8
    ubfx x12, x8, 20, 4
    add x13, _cpu, CPU_amd64_regs
    tbz x8, 30, 1f
    ldr x14, [x13, x12, lsl 3]
    add x9, x9, x14
1:
    tbz x8, 31, 2f
    ubfx x12, x8, 24, 4
    ubfx x15, x8, 28, 2
    ldr x14, [x13, x12, lsl 3]
    lsl x14, x14, x15
    add x9, x9, x14
2:
    tbz x8, 32, 3f
    ldr x14, [_ip, 16]
    add x9, x9, x14
3:
    tbz x8, 45, 6f                       /* a 0x67 address: 32 bits */
    mov w9, w9
6:
    cmp x11, 64
    b.eq 4f
    cmp x11, 32
    b.eq 5f
    add x12, x13, x10, lsl 3
    strh w9, [x12]
    gret_nomem 3
4:
    str x9, [x13, x10, lsl 3]
    gret_nomem 3
5:
    add x12, x13, x10, lsl 3
    mov w9, w9
    str x9, [x12]
    gret_nomem 3

.gadget amd64_cached_lea_reg_mem
    ldr x8, [_ip]
    ldr x9, [_ip, 8]
    ubfx x10, x8, 8, 4
    ubfx x11, x8, 12, 8
    tbz x8, 30, 1f
    ubfx x0, x8, 20, 4
    amd64_read_low_or_mem x0, x14
    add x9, x9, x14
1:
    tbz x8, 31, 2f
    ubfx x0, x8, 24, 4
    ubfx x15, x8, 28, 2
    amd64_read_low_or_mem x0, x14
    lsl x14, x14, x15
    add x9, x9, x14
2:
    tbz x8, 32, 3f
    ldr x14, [_ip, 16]
    add x9, x9, x14
3:
    tbz x8, 45, 6f                       /* a 0x67 address: 32 bits */
    mov w9, w9
6:
    amd64_write_low_or_mem x10, x9, x11
    gret 3

.gadget amd64_bswap_reg
    ldr x8, [_ip]
    and x9, x8, 0xf
    ubfx x10, x8, 4, 7
    add x11, _cpu, CPU_amd64_regs
    ldr x12, [x11, x9, lsl 3]
    cmp x10, 64
    b.eq 1f
    rev w12, w12
    str x12, [x11, x9, lsl 3]
    gret_nomem 1
1:
    rev x12, x12
    str x12, [x11, x9, lsl 3]
    gret_nomem 1

.gadget amd64_test_reg_reg
    ldr x8, [_ip]
    and x9, x8, 0xf
    ubfx x10, x8, 4, 4
    ubfx x11, x8, 8, 7
    add x12, _cpu, CPU_amd64_regs
    ldr x13, [x12, x9, lsl 3]
    ldr x14, [x12, x10, lsl 3]
    and x15, x13, x14
    cmp x11, 64
    b.eq 1f
    cmp x11, 32
    b.eq 2f
    cmp x11, 16
    b.eq 4f
    and w15, w15, 0xff
    b 3f
4:
    uxth w15, w15
    b 3f
2:
    mov w15, w15
3:
1:
    ldr w16, [_cpu, CPU_eflags]
    mov w17, (1 | PF_FLAG | AF_FLAG | ZF_FLAG | SF_FLAG | (1 << 11))
    bic w16, w16, w17
    strb wzr, [_cpu, CPU_cf]
    strb wzr, [_cpu, CPU_of]
    ldrb w17, [_cpu, CPU_flags_res]
    bic w17, w17, (ZF_RES | SF_RES | PF_RES | AF_OPS)
    strb w17, [_cpu, CPU_flags_res]
    cmp x15, 0
    cset w17, eq
    orr w16, w16, w17, lsl 6
    and w17, w15, 0xff
    eor w17, w17, w17, lsr 4
    eor w17, w17, w17, lsr 2
    eor w17, w17, w17, lsr 1
    mvn w17, w17
    and w17, w17, 1
    orr w16, w16, w17, lsl 2
    cmp x11, 64
    b.eq 4f
    cmp x11, 32
    b.eq 5f
    cmp x11, 16
    b.eq 8f
    tst w15, 0x80
    b.eq 6f
    orr w16, w16, SF_FLAG
    b 6f
8:
    tst w15, 0x8000
    b.eq 6f
    orr w16, w16, SF_FLAG
    b 6f
5:
    tbnz w15, 31, 7f
    b 6f
4:
    tbnz x15, 63, 7f
    b 6f
7:
    orr w16, w16, SF_FLAG
6:
    str w16, [_cpu, CPU_eflags]
    gret_nomem 1

.gadget amd64_test_reg_imm
    ldr x8, [_ip]
    ldr x10, [_ip, 8]
    and x9, x8, 0xf
    ubfx x11, x8, 4, 7
    add x12, _cpu, CPU_amd64_regs
    ldr x13, [x12, x9, lsl 3]
    and x15, x13, x10
    cmp x11, 64
    b.eq 1f
    cmp x11, 32
    b.eq 2f
    cmp x11, 16
    b.eq 4f
    and w15, w15, 0xff
    b 3f
4:
    uxth w15, w15
    b 3f
2:
    mov w15, w15
3:
1:
    ldr w16, [_cpu, CPU_eflags]
    mov w17, (1 | PF_FLAG | AF_FLAG | ZF_FLAG | SF_FLAG | (1 << 11))
    bic w16, w16, w17
    strb wzr, [_cpu, CPU_cf]
    strb wzr, [_cpu, CPU_of]
    ldrb w17, [_cpu, CPU_flags_res]
    bic w17, w17, (ZF_RES | SF_RES | PF_RES | AF_OPS)
    strb w17, [_cpu, CPU_flags_res]
    cmp x15, 0
    cset w17, eq
    orr w16, w16, w17, lsl 6
    and w17, w15, 0xff
    eor w17, w17, w17, lsr 4
    eor w17, w17, w17, lsr 2
    eor w17, w17, w17, lsr 1
    mvn w17, w17
    and w17, w17, 1
    orr w16, w16, w17, lsl 2
    cmp x11, 64
    b.eq 4f
    cmp x11, 32
    b.eq 5f
    cmp x11, 16
    b.eq 8f
    tst w15, 0x80
    b.eq 6f
    orr w16, w16, SF_FLAG
    b 6f
8:
    tst w15, 0x8000
    b.eq 6f
    orr w16, w16, SF_FLAG
    b 6f
5:
    tbnz w15, 31, 7f
    b 6f
4:
    tbnz x15, 63, 7f
    b 6f
7:
    orr w16, w16, SF_FLAG
6:
    str w16, [_cpu, CPU_eflags]
    gret_nomem 2

.gadget amd64_logic_reg_reg
    ldr x8, [_ip]
    and x9, x8, 0xff
    ubfx x10, x8, 8, 4
    ubfx x11, x8, 12, 4
    ubfx x12, x8, 16, 7
    tbnz x9, 1, 1f
    mov x14, x11
    mov x15, x10
    b 2f
1:
    mov x14, x10
    mov x15, x11
2:
    add x13, _cpu, CPU_amd64_regs
    ldr x16, [x13, x14, lsl 3]
    ldr x17, [x13, x15, lsl 3]
    cmp x9, 0x20
    b.hs 3f
    orr x15, x16, x17
    b 5f
3:
    cmp x9, 0x30
    b.hs 4f
    and x15, x16, x17
    b 5f
4:
    eor x15, x16, x17
5:
    add x14, x13, x14, lsl 3
    cmp x12, 64
    b.eq 6f
    cmp x12, 32
    b.eq 7f
    cmp x12, 16
    b.eq 8f
    strb w15, [x14]
    and w15, w15, 0xff
    b 9f
8:
    strh w15, [x14]
    uxth w15, w15
    b 9f
7:
    mov w15, w15
    str x15, [x14]
    b 9f
6:
    str x15, [x14]
9:
    ldr w16, [_cpu, CPU_eflags]
    mov w17, (1 | PF_FLAG | AF_FLAG | ZF_FLAG | SF_FLAG | (1 << 11))
    bic w16, w16, w17
    strb wzr, [_cpu, CPU_cf]
    strb wzr, [_cpu, CPU_of]
    ldrb w17, [_cpu, CPU_flags_res]
    bic w17, w17, (ZF_RES | SF_RES | PF_RES | AF_OPS)
    strb w17, [_cpu, CPU_flags_res]
    cmp x15, 0
    cset w17, eq
    orr w16, w16, w17, lsl 6
    and w17, w15, 0xff
    eor w17, w17, w17, lsr 4
    eor w17, w17, w17, lsr 2
    eor w17, w17, w17, lsr 1
    mvn w17, w17
    and w17, w17, 1
    orr w16, w16, w17, lsl 2
    cmp x12, 64
    b.eq 10f
    cmp x12, 32
    b.eq 11f
    cmp x12, 16
    b.eq 12f
    tst w15, 0x80
    b.eq 13f
    orr w16, w16, SF_FLAG
    b 13f
12:
    tst w15, 0x8000
    b.eq 13f
    orr w16, w16, SF_FLAG
    b 13f
11:
    tbnz w15, 31, 14f
    b 13f
10:
    tbnz x15, 63, 14f
    b 13f
14:
    orr w16, w16, SF_FLAG
13:
    str w16, [_cpu, CPU_eflags]
    gret_nomem 1

# Flush-style ADD/SUB/CMP reg,reg (0x00-03/28-2b/38-3b), 32/64 -- the high-reg
# sibling of cached_arith_reg_reg (which is low-8 only). SHA-512's `add r8,r9` was the
# top remaining C bridge (amd64_jit_reg_reg_op); arith had a cached path but, unlike
# logic, no flush/hybrid fallback, so any r8-r15 operand bridged. gen.c flushes the
# cache, this reads/writes operands straight from CPU_amd64_regs. Same add/sub math +
# eager addsub flags as cached_arith_reg_reg; CMP (>=0x38) sets flags but no write.
# Operand: opcode bits 0-7, reg bits 8-11, rm bits 12-15, size bits 16-22.
.macro def_amd64_arith_reg_reg sfx
.gadget amd64_arith_reg_reg\sfx
    ldr  x8, [_ip]
    and  x9, x8, 0xff
    ubfx x10, x8, 8, 4
    ubfx x11, x8, 12, 4
    ubfx x0, x8, 16, 7
    add  x12, _cpu, CPU_amd64_regs
    tst  x9, 2
    b.ne 1f
    mov  x8, x11                     /* d=0: dst = rm */
    ldr  x13, [x12, x11, lsl 3]
    ldr  x10, [x12, x10, lsl 3]
    b    2f
1:  mov  x8, x10                     /* d=1: dst = reg */
    ldr  x13, [x12, x10, lsl 3]
    ldr  x10, [x12, x11, lsl 3]
2:  cmp  x0, 64
    b.eq 3f
    mov  w13, w13
    mov  w10, w10
    cmp  x9, 0x28
    b.hs 4f
    adds w15, w13, w10
    cset w14, cs
    cset w16, vs
    b    5f
4:  subs w15, w13, w10
    cset w14, cc
    cset w16, vs
5:  mov  w15, w15
    amd64_cached_set_addsub_flags 31
    cmp  x9, 0x38
    b.hs 8f
    add  x12, _cpu, CPU_amd64_regs
    ubfx x13, x15, 0, 32
    str  x13, [x12, x8, lsl 3]
8:  gret_nomem 1
3:  cmp  x9, 0x28
    b.hs 6f
    adds x15, x13, x10
    cset w14, cs
    cset w16, vs
    b    7f
6:  subs x15, x13, x10
    cset w14, cc
    cset w16, vs
7:  amd64_cached_set_addsub_flags 63
    cmp  x9, 0x38
    b.hs 9f
    add  x12, _cpu, CPU_amd64_regs
    str  x15, [x12, x8, lsl 3]
9:  gret_nomem 1
.endm
def_amd64_arith_reg_reg
.set AMD64_NF, 1
def_amd64_arith_reg_reg _nf
.set AMD64_NF, 0
.purgem def_amd64_arith_reg_reg

# Flush-style ADD/SUB/CMP reg,imm (0x81/0x83 /0,/5,/7), 32/64 -- high-reg sibling of
# cached_arith_reg_imm (low-8 only); arith reg-imm had no flush fallback (logic does),
# so r8-r15 bridged via amd64_jit_reg_imm_op. Operand: group bits 8-11 (0 add/5 sub/
# 7 cmp), rm bits 12-15, size bits 16-22; imm = operand 1. CMP (/7) sets flags, no write.
.macro def_amd64_arith_reg_imm sfx
.gadget amd64_arith_reg_imm\sfx
    ldr  x8, [_ip]
    ldr  x10, [_ip, 8]
    ubfx x9, x8, 8, 4
    ubfx x11, x8, 12, 4
    ubfx x0, x8, 16, 7
    add  x12, _cpu, CPU_amd64_regs
    ldr  x13, [x12, x11, lsl 3]
    mov  x8, x11
    cmp  x0, 64
    b.eq 1f
    mov  w13, w13
    mov  w10, w10
    cmp  x9, 0
    b.eq 2f
    subs w15, w13, w10
    cset w14, cc
    cset w16, vs
    b    3f
2:  adds w15, w13, w10
    cset w14, cs
    cset w16, vs
3:  mov  w15, w15
    amd64_cached_set_addsub_flags 31
    cmp  x9, 7
    b.eq 4f
    add  x12, _cpu, CPU_amd64_regs
    ubfx x13, x15, 0, 32
    str  x13, [x12, x8, lsl 3]
4:  gret_nomem 2
1:  cmp  x9, 0
    b.eq 5f
    subs x15, x13, x10
    cset w14, cc
    cset w16, vs
    b    6f
5:  adds x15, x13, x10
    cset w14, cs
    cset w16, vs
6:  amd64_cached_set_addsub_flags 63
    cmp  x9, 7
    b.eq 7f
    add  x12, _cpu, CPU_amd64_regs
    str  x15, [x12, x8, lsl 3]
7:  gret_nomem 2

.endm
def_amd64_arith_reg_imm
.set AMD64_NF, 1
def_amd64_arith_reg_imm _nf
.set AMD64_NF, 0
.purgem def_amd64_arith_reg_imm
.gadget amd64_logic_reg_imm
    ldr x8, [_ip]
    ldr x10, [_ip, 8]
    ubfx x9, x8, 8, 4
    ubfx x11, x8, 12, 4
    ubfx x12, x8, 16, 7
    add x13, _cpu, CPU_amd64_regs
    add x14, x13, x11, lsl 3
    ldr x15, [x14]
    cmp x9, 4
    b.eq 1f
    cmp x9, 6
    b.eq 2f
    orr x15, x15, x10
    b 3f
1:
    and x15, x15, x10
    b 3f
2:
    eor x15, x15, x10
3:
    cmp x12, 64
    b.eq 4f
    cmp x12, 32
    b.eq 5f
    cmp x12, 16
    b.eq 6f
    strb w15, [x14]
    and w15, w15, 0xff
    b 7f
6:
    strh w15, [x14]
    uxth w15, w15
    b 7f
5:
    mov w15, w15
    str x15, [x14]
    b 7f
4:
    str x15, [x14]
7:
    ldr w16, [_cpu, CPU_eflags]
    mov w17, (1 | PF_FLAG | AF_FLAG | ZF_FLAG | SF_FLAG | (1 << 11))
    bic w16, w16, w17
    strb wzr, [_cpu, CPU_cf]
    strb wzr, [_cpu, CPU_of]
    ldrb w17, [_cpu, CPU_flags_res]
    bic w17, w17, (ZF_RES | SF_RES | PF_RES | AF_OPS)
    strb w17, [_cpu, CPU_flags_res]
    cmp x15, 0
    cset w17, eq
    orr w16, w16, w17, lsl 6
    and w17, w15, 0xff
    eor w17, w17, w17, lsr 4
    eor w17, w17, w17, lsr 2
    eor w17, w17, w17, lsr 1
    mvn w17, w17
    and w17, w17, 1
    orr w16, w16, w17, lsl 2
    cmp x12, 64
    b.eq 8f
    cmp x12, 32
    b.eq 9f
    cmp x12, 16
    b.eq 10f
    tst w15, 0x80
    b.eq 11f
    orr w16, w16, SF_FLAG
    b 11f
10:
    tst w15, 0x8000
    b.eq 11f
    orr w16, w16, SF_FLAG
    b 11f
9:
    tbnz w15, 31, 12f
    b 11f
8:
    tbnz x15, 63, 12f
    b 11f
12:
    orr w16, w16, SF_FLAG
11:
    str w16, [_cpu, CPU_eflags]
    gret_nomem 2

.gadget amd64_xor_zero_reg
    ldr x8, [_ip]
    and x9, x8, 0xf
    ubfx x10, x8, 4, 7
    add x11, _cpu, CPU_amd64_regs
    add x11, x11, x9, lsl 3
    cmp x10, 64
    b.eq 1f
    cmp x10, 32
    b.eq 2f
    strh wzr, [x11]
    b 3f
1:
    str xzr, [x11]
    b 3f
2:
    str xzr, [x11]
3:
    ldr w12, [_cpu, CPU_eflags]
    mov w13, (1 | PF_FLAG | AF_FLAG | SF_FLAG | (1 << 11))
    bic w12, w12, w13
    orr w12, w12, PF_FLAG
    orr w12, w12, ZF_FLAG
    strb wzr, [_cpu, CPU_cf]
    strb wzr, [_cpu, CPU_of]
    ldrb w13, [_cpu, CPU_flags_res]
    bic w13, w13, (ZF_RES | SF_RES | PF_RES | AF_OPS)
    strb w13, [_cpu, CPU_flags_res]
    str w12, [_cpu, CPU_eflags]
    gret_nomem 1
